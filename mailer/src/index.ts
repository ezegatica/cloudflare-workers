import { WorkerEntrypoint } from 'cloudflare:workers';
import {
  createApiKeyRecord,
  listApiKeyRecords,
  revokeApiKeyRecord,
  type CreateApiKeyInput,
  type MailerApiKeyRecord,
} from './api-keys';
import { handleSendHttpRequest } from './http-send';
import { resolveEffectiveMode, type EmailEnvironment } from './mode';
export type { EmailEnvironment, CreateApiKeyInput, MailerApiKeyRecord };
import { isLocalPreviewAllowed, handleLocalPreview } from './preview';
import {
  isValidSenderId,
  resolveSenderAddress,
  SENDERS,
  type SenderId,
} from './senders';
import {
  getTemplateVersions,
  isValidTemplateId,
  isValidTemplateVersion,
  renderTemplateVersion,
  TEMPLATES,
  type ModeOverride,
  type PreviewMode,
  type TemplateId,
  type TemplateParamsMap,
} from './templates/registry';

export interface Env {
  MAILER_DB: D1Database;
  RESEND_KEY?: string;
  INTERCEPT_REDIRECT_TO?: string;
  ENABLE_LOCAL_PREVIEW?: string;
}

export type EmailLogStatus = 'sent' | 'failed' | 'intercepted' | 'redirected';

export interface SendEmailInput<T extends TemplateId = TemplateId> {
  template: T;
  templateVersion: number;
  params: TemplateParamsMap[T];
  to: string | string[];
  sender?: SenderId;
  sourceApp: string;
  environment?: EmailEnvironment;
  idempotencyKey?: string;
  replyTo?: string;
}

export interface SendEmailResult {
  ok: boolean;
  logId: string;
  status: EmailLogStatus;
  resendId?: string;
  error?: string;
}

export interface ListLogsFilters {
  limit?: number;
  offset?: number;
  status?: string;
  sourceApp?: string;
  templateId?: string;
  search?: string;
  onlyIssues?: boolean;
}

export interface EmailLogSummary {
  id: string;
  createdAt: number;
  sourceApp: string;
  environment: string;
  templateId: string;
  templateVersion: number;
  senderId: string;
  fromAddress: string;
  originalTo: string;
  actualTo: string;
  subject: string;
  status: EmailLogStatus;
  deliveryStatus: string | null;
  deliveryUpdatedAt: number | null;
  resendId: string | null;
  errorMessage: string | null;
  retryOfId: string | null;
  allowRetry: boolean;
}

export interface EmailLogDetail extends EmailLogSummary {
  paramsJson: string;
  htmlBody: string | null;
  textBody: string | null;
  resendLiveStatus?: {
    lastEvent: string | null;
    createdAt: string | null;
    error?: string;
  } | null;
}

export interface EmailMetrics7d {
  sent7d: number;
  delivered7d: number;
  failed7d: number;
  intercepted7d: number;
  deliveryRate: number | null;
}

interface EmailLogRow {
  id: string;
  created_at: number;
  source_app: string;
  environment: string;
  template_id: string;
  template_version: number;
  sender_id: string;
  from_address: string;
  original_to: string;
  actual_to: string;
  subject: string;
  params_json: string;
  html_body: string | null;
  text_body: string | null;
  status: EmailLogStatus;
  delivery_status: string | null;
  delivery_updated_at: number | null;
  resend_id: string | null;
  error_message: string | null;
  retry_of_id: string | null;
  allow_retry: number;
}

const VALID_MODE_OVERRIDES = new Set<ModeOverride>([
  'default',
  'sink',
  'redirect',
  'disabled',
]);

function rowToSummary(row: EmailLogRow): EmailLogSummary {
  return {
    id: row.id,
    createdAt: row.created_at,
    sourceApp: row.source_app,
    environment: row.environment,
    templateId: row.template_id,
    templateVersion: row.template_version ?? 1,
    senderId: row.sender_id,
    fromAddress: row.from_address,
    originalTo: row.original_to,
    actualTo: row.actual_to,
    subject: row.subject,
    status: row.status,
    deliveryStatus: row.delivery_status,
    deliveryUpdatedAt: row.delivery_updated_at,
    resendId: row.resend_id,
    errorMessage: row.error_message,
    retryOfId: row.retry_of_id,
    allowRetry: row.allow_retry === 1,
  };
}

function normalizeRecipients(to: string | string[]): string[] {
  const arr = Array.isArray(to) ? to : [to];
  return arr
    .map((r) => String(r).trim())
    .filter((r) => r && r.length <= 320 && !/[\r\n\u0000-\u001f\u007f]/.test(r));
}

function sanitizeTagValue(value: string): string {
  return value.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 256) || 'unknown';
}

const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;
const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;

export default class MailerWorker extends WorkerEntrypoint<Env> {
  async fetch(request: Request): Promise<Response> {
    if (isLocalPreviewAllowed(request, this.env.ENABLE_LOCAL_PREVIEW)) {
      return handleLocalPreview(request);
    }
    return handleSendHttpRequest(request, {
      db: this.env.MAILER_DB,
      waitUntil: (promise) => this.ctx.waitUntil(promise),
      send: (input) => this.send(input),
    });
  }

  async send<T extends TemplateId>(
    input: SendEmailInput<T>
  ): Promise<SendEmailResult> {
    return this.sendInternal(input, {});
  }

  private async sendInternal<T extends TemplateId>(
    input: SendEmailInput<T>,
    opts: { retryOfId?: string; forceSend?: boolean; forceMode?: 'send' | 'sink' }
  ): Promise<SendEmailResult> {
    const logId = crypto.randomUUID();
    const now = Date.now();
    const environment: EmailEnvironment = input.environment ?? 'production';

    if (!isValidTemplateId(input.template)) {
      console.error(
        JSON.stringify({ event: 'mailer_invalid_template', template: input.template })
      );
      return {
        ok: false,
        logId,
        status: 'failed',
        error: `Unknown template: ${String(input.template)}`,
      };
    }

    const templateDef = TEMPLATES[input.template];
    const templateVersion = input.templateVersion;
    if (
      typeof templateVersion !== 'number' ||
      !Number.isInteger(templateVersion) ||
      !isValidTemplateVersion(input.template, templateVersion)
    ) {
      return {
        ok: false,
        logId,
        status: 'failed',
        error: `Missing or unknown templateVersion (${String(
          templateVersion
        )}) for template: ${String(input.template)}`,
      };
    }

    const senderId: SenderId = input.sender ?? templateDef.defaultSender;
    if (!isValidSenderId(senderId)) {
      console.error(
        JSON.stringify({ event: 'mailer_invalid_sender', sender: senderId })
      );
      return {
        ok: false,
        logId,
        status: 'failed',
        error: `Unknown sender: ${String(senderId)}`,
      };
    }

    const originalRecipients = normalizeRecipients(input.to);
    if (originalRecipients.length === 0) {
      return {
        ok: false,
        logId,
        status: 'failed',
        error: 'At least one recipient is required',
      };
    }

    const fromAddress = resolveSenderAddress(senderId);
    const rendered = renderTemplateVersion(
      input.template,
      templateVersion,
      input.params,
      now
    );

    const overrideRow = await this.env.MAILER_DB.prepare(
      'SELECT mode_override FROM template_settings WHERE template_id = ?'
    )
      .bind(input.template)
      .first<{ mode_override: string }>();

    const modeOverride: ModeOverride =
      overrideRow && VALID_MODE_OVERRIDES.has(overrideRow.mode_override as ModeOverride)
        ? (overrideRow.mode_override as ModeOverride)
        : 'default';

    const effectiveMode = opts.forceMode
      ? opts.forceMode
      : opts.forceSend
      ? 'send'
      : resolveEffectiveMode({
          environment,
          defaultPreviewMode: templateDef.defaultPreviewMode,
          modeOverride,
        });

    const originalToStr = originalRecipients.join(', ');
    const allowRetryInt = templateDef.allowRetry ? 1 : 0;

    if (effectiveMode === 'sink' || effectiveMode === 'disabled') {
      const errorMessage =
        effectiveMode === 'disabled'
          ? 'Template disabled via dashboard override'
          : null;

      await this.env.MAILER_DB.prepare(
        `INSERT INTO email_logs (
          id, created_at, source_app, environment, template_id, template_version, sender_id, from_address,
          original_to, actual_to, subject, params_json, html_body, text_body,
          status, resend_id, error_message, retry_of_id, allow_retry
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL, ?, ?, ?)`
      )
        .bind(
          logId,
          now,
          input.sourceApp,
          environment,
          input.template,
          templateVersion,
          senderId,
          fromAddress,
          originalToStr,
          '(intercepted)',
          rendered.subject,
          rendered.persistedParamsJson,
          'intercepted',
          errorMessage,
          opts.retryOfId ?? null,
          allowRetryInt
        )
        .run();

      console.log(
        JSON.stringify({
          event: 'mailer_intercepted',
          logId,
          template: input.template,
          sourceApp: input.sourceApp,
          environment,
          reason: effectiveMode,
        })
      );

      return { ok: true, logId, status: 'intercepted' };
    }

    let actualRecipients = originalRecipients;
    let finalSubject = rendered.subject;
    let finalStatus: EmailLogStatus = 'sent';

    if (effectiveMode === 'redirect') {
      const redirectTo = this.env.INTERCEPT_REDIRECT_TO?.trim();
      if (!redirectTo) {
        // Safe fallback to sink if redirect target is not configured
        await this.env.MAILER_DB.prepare(
          `INSERT INTO email_logs (
            id, created_at, source_app, environment, template_id, template_version, sender_id, from_address,
            original_to, actual_to, subject, params_json, html_body, text_body,
            status, resend_id, error_message, retry_of_id, allow_retry
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL, ?, ?, ?)`
        )
          .bind(
            logId,
            now,
            input.sourceApp,
            environment,
            input.template,
            templateVersion,
            senderId,
            fromAddress,
            originalToStr,
            '(intercepted)',
            rendered.subject,
            rendered.persistedParamsJson,
            'intercepted',
            'INTERCEPT_REDIRECT_TO not configured; fell back to sink',
            opts.retryOfId ?? null,
            allowRetryInt
          )
          .run();

        console.log(
          JSON.stringify({
            event: 'mailer_redirect_fallback_sink',
            logId,
            template: input.template,
          })
        );
        return { ok: true, logId, status: 'intercepted' };
      }

      actualRecipients = [redirectTo];
      finalSubject = `[${environment.toUpperCase()} → ${originalToStr}] ${rendered.subject}`;
      finalStatus = 'redirected';
    }

    const actualToStr = actualRecipients.join(', ');

    if (!this.env.RESEND_KEY) {
      const errorMsg = 'RESEND_KEY is not configured in mailer worker';
      await this.env.MAILER_DB.prepare(
        `INSERT INTO email_logs (
          id, created_at, source_app, environment, template_id, template_version, sender_id, from_address,
          original_to, actual_to, subject, params_json, html_body, text_body,
          status, resend_id, error_message, retry_of_id, allow_retry
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 'failed', NULL, ?, ?, ?)`
      )
        .bind(
          logId,
          now,
          input.sourceApp,
          environment,
          input.template,
          templateVersion,
          senderId,
          fromAddress,
          originalToStr,
          actualToStr,
          finalSubject,
          rendered.persistedParamsJson,
          errorMsg,
          opts.retryOfId ?? null,
          allowRetryInt
        )
        .run();

      console.error(JSON.stringify({ event: 'mailer_missing_key', logId }));
      return { ok: false, logId, status: 'failed', error: errorMsg };
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.env.RESEND_KEY}`,
      'Content-Type': 'application/json',
    };
    if (input.idempotencyKey && !opts.retryOfId) {
      headers['Idempotency-Key'] = input.idempotencyKey.slice(0, 256);
    }

    let resendId: string | null = null;
    let errorMessage: string | null = null;
    let ok = false;

    try {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          from: fromAddress,
          to: actualRecipients,
          subject: finalSubject,
          html: rendered.html,
          text: rendered.text,
          ...(input.replyTo ? { reply_to: input.replyTo } : {}),
          tags: [
            { name: 'template', value: sanitizeTagValue(input.template) },
            { name: 'source_app', value: sanitizeTagValue(input.sourceApp) },
            { name: 'environment', value: sanitizeTagValue(environment) },
          ],
        }),
      });

      const rawText = await res.text();
      let parsed: { id?: string; message?: string; name?: string } | null = null;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = null;
      }

      if (res.ok && parsed?.id) {
        resendId = parsed.id;
        ok = true;
      } else {
        errorMessage =
          parsed?.message ??
          (rawText ? rawText.slice(0, 500) : `Resend HTTP ${res.status}`);
      }
    } catch (err) {
      errorMessage = err instanceof Error ? err.message : String(err);
    }

    const storedStatus: EmailLogStatus = ok ? finalStatus : 'failed';

    await this.env.MAILER_DB.prepare(
      `INSERT INTO email_logs (
        id, created_at, source_app, environment, template_id, template_version, sender_id, from_address,
        original_to, actual_to, subject, params_json, html_body, text_body,
        status, resend_id, error_message, retry_of_id, allow_retry
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?)`
    )
      .bind(
        logId,
        now,
        input.sourceApp,
        environment,
        input.template,
        templateVersion,
        senderId,
        fromAddress,
        originalToStr,
        actualToStr,
        finalSubject,
        rendered.persistedParamsJson,
        storedStatus,
        resendId,
        errorMessage,
        opts.retryOfId ?? null,
        allowRetryInt
      )
      .run();

    console.log(
      JSON.stringify({
        event: ok ? 'mailer_sent' : 'mailer_send_failed',
        logId,
        template: input.template,
        sourceApp: input.sourceApp,
        environment,
        status: storedStatus,
        resendId,
        error: errorMessage,
      })
    );

    return {
      ok,
      logId,
      status: storedStatus,
      ...(resendId ? { resendId } : {}),
      ...(errorMessage ? { error: errorMessage } : {}),
    };
  }

  async listLogs(filters: ListLogsFilters = {}): Promise<{
    items: EmailLogSummary[];
    total: number;
    metrics: EmailMetrics7d;
  }> {
    const limit = Math.min(100, Math.max(1, filters.limit ?? 30));
    const offset = Math.max(0, filters.offset ?? 0);

    const clauses: string[] = [];
    const bindings: Array<string | number> = [];

    if (filters.onlyIssues) {
      clauses.push("(status IN ('failed', 'intercepted') OR delivery_status IN ('bounced', 'complained'))");
    } else if (filters.status && filters.status !== 'all') {
      clauses.push('status = ?');
      bindings.push(filters.status);
    }

    if (filters.sourceApp && filters.sourceApp !== 'all') {
      clauses.push('source_app = ?');
      bindings.push(filters.sourceApp);
    }

    if (filters.templateId && filters.templateId !== 'all') {
      clauses.push('template_id = ?');
      bindings.push(filters.templateId);
    }

    if (filters.search && filters.search.trim()) {
      const pattern = `%${filters.search.trim()}%`;
      clauses.push(
        '(original_to LIKE ? OR actual_to LIKE ? OR subject LIKE ? OR template_id LIKE ?)'
      );
      bindings.push(pattern, pattern, pattern, pattern);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const since7d = Date.now() - SEVEN_DAYS_MS;

    const [rowsRes, countRes, metricsRes] = await Promise.all([
      this.env.MAILER_DB.prepare(
        `SELECT id, created_at, source_app, environment, template_id, template_version, sender_id, from_address,
                original_to, actual_to, subject, params_json, NULL as html_body, NULL as text_body,
                status, delivery_status, delivery_updated_at, resend_id, error_message, retry_of_id, allow_retry
         FROM email_logs ${whereSql}
         ORDER BY created_at DESC
         LIMIT ? OFFSET ?`
      )
        .bind(...bindings, limit, offset)
        .all<EmailLogRow>(),
      this.env.MAILER_DB.prepare(
        `SELECT COUNT(*) AS total FROM email_logs ${whereSql}`
      )
        .bind(...bindings)
        .first<{ total: number }>(),
      this.env.MAILER_DB.prepare(
        `SELECT
           SUM(CASE WHEN status IN ('sent', 'redirected') THEN 1 ELSE 0 END) AS sent7d,
           SUM(CASE WHEN delivery_status = 'delivered' THEN 1 ELSE 0 END) AS delivered7d,
           SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed7d,
           SUM(CASE WHEN status = 'intercepted' THEN 1 ELSE 0 END) AS intercepted7d
         FROM email_logs
         WHERE created_at >= ?`
      )
        .bind(since7d)
        .first<{
          sent7d: number | null;
          delivered7d: number | null;
          failed7d: number | null;
          intercepted7d: number | null;
        }>(),
    ]);

    const sent7d = metricsRes?.sent7d ?? 0;
    const delivered7d = metricsRes?.delivered7d ?? 0;
    const failed7d = metricsRes?.failed7d ?? 0;
    const intercepted7d = metricsRes?.intercepted7d ?? 0;
    const deliveryRate =
      sent7d > 0 ? Math.round((delivered7d / sent7d) * 100) : null;

    return {
      items: (rowsRes.results ?? []).map(rowToSummary),
      total: countRes?.total ?? 0,
      metrics: {
        sent7d,
        delivered7d,
        failed7d,
        intercepted7d,
        deliveryRate,
      },
    };
  }

  async getLog(
    id: string,
    options: { includeResendStatus?: boolean } = {}
  ): Promise<EmailLogDetail | null> {
    const row = await this.env.MAILER_DB.prepare(
      'SELECT * FROM email_logs WHERE id = ?'
    )
      .bind(id)
      .first<EmailLogRow>();

    if (!row) return null;

    let resendLiveStatus: EmailLogDetail['resendLiveStatus'] = null;
    if (
      options.includeResendStatus &&
      row.resend_id &&
      this.env.RESEND_KEY &&
      Date.now() - row.created_at < THIRTY_DAYS_MS
    ) {
      try {
        const res = await fetch(
          `https://api.resend.com/emails/${encodeURIComponent(row.resend_id)}`,
          {
            headers: { Authorization: `Bearer ${this.env.RESEND_KEY}` },
          }
        );
        if (res.ok) {
          const data = (await res.json()) as {
            last_event?: string;
            created_at?: string;
          };
          resendLiveStatus = {
            lastEvent: data.last_event ?? null,
            createdAt: data.created_at ?? null,
          };
        } else {
          resendLiveStatus = {
            lastEvent: null,
            createdAt: null,
            error: `HTTP ${res.status}`,
          };
        }
      } catch (err) {
        resendLiveStatus = {
          lastEvent: null,
          createdAt: null,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }

    let htmlBody = row.html_body;
    let textBody = row.text_body;
    const version = row.template_version ?? 1;

    if (isValidTemplateId(row.template_id) && isValidTemplateVersion(row.template_id, version)) {
      try {
        const parsedParams = JSON.parse(row.params_json) as TemplateParamsMap[TemplateId];
        const reRendered = renderTemplateVersion(
          row.template_id,
          version,
          parsedParams,
          row.created_at
        );
        htmlBody = reRendered.html;
        textBody = reRendered.text;
      } catch (err) {
        console.error(
          JSON.stringify({
            event: 'mailer_rerender_failed',
            logId: row.id,
            templateId: row.template_id,
            version,
            error: err instanceof Error ? err.message : String(err),
          })
        );
      }
    }

    return {
      ...rowToSummary(row),
      paramsJson: row.params_json,
      htmlBody,
      textBody,
      resendLiveStatus,
    };
  }

  async retryLog(
    id: string,
    options: { forceSend?: boolean } = {}
  ): Promise<SendEmailResult> {
    const row = await this.env.MAILER_DB.prepare(
      'SELECT * FROM email_logs WHERE id = ?'
    )
      .bind(id)
      .first<EmailLogRow>();

    if (!row) {
      return {
        ok: false,
        logId: '',
        status: 'failed',
        error: 'Email log not found',
      };
    }

    if (row.allow_retry !== 1) {
      return {
        ok: false,
        logId: '',
        status: 'failed',
        error: 'Retry disabled for sensitive templates',
      };
    }

    if (!isValidTemplateId(row.template_id)) {
      return {
        ok: false,
        logId: '',
        status: 'failed',
        error: `Template no longer registered: ${row.template_id}`,
      };
    }

    let parsedParams: TemplateParamsMap[TemplateId];
    try {
      parsedParams = JSON.parse(row.params_json);
    } catch {
      return {
        ok: false,
        logId: '',
        status: 'failed',
        error: 'Stored params_json could not be parsed',
      };
    }

    const recipients = row.original_to
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    return this.sendInternal(
      {
        template: row.template_id,
        templateVersion: row.template_version ?? 1,
        params: parsedParams,
        to: recipients,
        sender: isValidSenderId(row.sender_id) ? row.sender_id : undefined,
        sourceApp: row.source_app,
        environment: (row.environment as EmailEnvironment) || 'production',
      },
      { retryOfId: row.id, forceSend: Boolean(options.forceSend) }
    );
  }

  async sendTestEmail(input: {
    templateId: string;
    variant?: string;
    to: string;
    mode?: 'send' | 'sink';
    triggeredBy: string;
  }): Promise<SendEmailResult> {
    if (!isValidTemplateId(input.templateId)) {
      return {
        ok: false,
        logId: '',
        status: 'failed',
        error: `Unknown template: ${input.templateId}`,
      };
    }
    const def = TEMPLATES[input.templateId];
    const variantKeys = Object.keys(def.sampleVariants);
    const activeKey =
      input.variant && variantKeys.includes(input.variant)
        ? input.variant
        : variantKeys[0];
    const sampleParams = def.sampleVariants[activeKey].params;

    const result = await this.sendInternal(
      {
        template: input.templateId,
        templateVersion: def.latestVersion,
        params: sampleParams as TemplateParamsMap[typeof input.templateId],
        to: input.to,
        sourceApp: 'dashboard-test',
        environment: 'development',
      },
      { forceMode: input.mode === 'send' ? 'send' : 'sink' }
    );

    console.log(
      JSON.stringify({
        event: 'mailer_test_triggered',
        templateId: input.templateId,
        variant: activeKey,
        mode: input.mode ?? 'sink',
        triggeredBy: input.triggeredBy,
        logId: result.logId,
      })
    );

    return result;
  }

  async listTemplates(): Promise<{
    senders: typeof SENDERS;
    templates: Array<{
      id: TemplateId;
      name: string;
      description: string;
      defaultSender: SenderId;
      defaultSenderAddress: string;
      defaultPreviewMode: PreviewMode;
      modeOverride: ModeOverride;
      sensitive: boolean;
      allowRetry: boolean;
      latestVersion: number;
      versions: number[];
      variants: Array<{ key: string; label: string }>;
    }>;
  }> {
    const settingsRes = await this.env.MAILER_DB.prepare(
      'SELECT template_id, mode_override FROM template_settings'
    ).all<{ template_id: string; mode_override: string }>();

    const overrides = new Map<string, ModeOverride>();
    for (const row of settingsRes.results ?? []) {
      if (VALID_MODE_OVERRIDES.has(row.mode_override as ModeOverride)) {
        overrides.set(row.template_id, row.mode_override as ModeOverride);
      }
    }

    const templates = Object.values(TEMPLATES).map((t) => ({
      id: t.id,
      name: t.name,
      description: t.description,
      defaultSender: t.defaultSender,
      defaultSenderAddress: SENDERS[t.defaultSender],
      defaultPreviewMode: t.defaultPreviewMode,
      modeOverride: overrides.get(t.id) ?? 'default',
      sensitive: t.sensitive,
      allowRetry: t.allowRetry,
      latestVersion: t.latestVersion,
      versions: getTemplateVersions(t.id),
      variants: Object.entries(t.sampleVariants).map(([key, v]) => ({
        key,
        label: v.label,
      })),
    }));

    return { senders: SENDERS, templates };
  }

  async setTemplateOverride(
    templateId: string,
    modeOverride: ModeOverride,
    updatedBy: string
  ): Promise<{ ok: boolean; error?: string }> {
    if (!isValidTemplateId(templateId)) {
      return { ok: false, error: `Unknown template: ${templateId}` };
    }
    if (!VALID_MODE_OVERRIDES.has(modeOverride)) {
      return { ok: false, error: `Invalid modeOverride: ${modeOverride}` };
    }

    await this.env.MAILER_DB.prepare(
      `INSERT INTO template_settings (template_id, mode_override, updated_at, updated_by)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(template_id) DO UPDATE SET
         mode_override = excluded.mode_override,
         updated_at = excluded.updated_at,
         updated_by = excluded.updated_by`
    )
      .bind(templateId, modeOverride, Date.now(), updatedBy)
      .run();

    console.log(
      JSON.stringify({
        event: 'mailer_template_override_updated',
        templateId,
        modeOverride,
        updatedBy,
      })
    );

    return { ok: true };
  }

  async recordWebhookEvent(input: {
    resendId: string;
    eventType: string;
    timestampMs: number;
  }): Promise<{ ok: boolean; updated: number }> {
    const map: Record<string, string> = {
      'email.sent': 'sent',
      'email.delivered': 'delivered',
      'email.delivery_delayed': 'delayed',
      'email.bounced': 'bounced',
      'email.complained': 'complained',
    };
    const deliveryStatus = map[input.eventType] ?? input.eventType;

    const res = await this.env.MAILER_DB.prepare(
      'UPDATE email_logs SET delivery_status = ?, delivery_updated_at = ? WHERE resend_id = ?'
    )
      .bind(deliveryStatus, input.timestampMs, input.resendId)
      .run();

    return { ok: true, updated: res.meta?.changes ?? 0 };
  }

  async createApiKey(
    input: CreateApiKeyInput
  ): Promise<{ ok: true; record: MailerApiKeyRecord } | { ok: false; error: string }> {
    return createApiKeyRecord(this.env.MAILER_DB, input);
  }

  async listApiKeys(): Promise<MailerApiKeyRecord[]> {
    return listApiKeyRecords(this.env.MAILER_DB);
  }

  async revokeApiKey(
    id: string
  ): Promise<{ ok: true; revoked: true } | { ok: false; status: 404; error: string }> {
    return revokeApiKeyRecord(this.env.MAILER_DB, id);
  }
}
