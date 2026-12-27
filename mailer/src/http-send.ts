import {
  checkAppRateLimit,
  touchApiKeyLastUsed,
  verifySendKey,
} from './api-keys';
import type { EmailEnvironment } from './mode';
import { isValidSenderId, type SenderId } from './senders';
import {
  isValidTemplateId,
  isValidTemplateVersion,
  TEMPLATES,
  type TemplateId,
  type TemplateParamsMap,
} from './templates/registry';

export const MAX_SEND_BODY_BYTES = 16 * 1024;
export const MAX_RECIPIENTS = 20;

export interface HttpSendDeps {
  db: D1Database;
  nowMs?: () => number;
  waitUntil?: (promise: Promise<unknown>) => void;
  send: (input: {
    template: TemplateId;
    templateVersion: number;
    params: TemplateParamsMap[TemplateId];
    to: string[];
    sender: SenderId;
    sourceApp: string;
    environment: EmailEnvironment;
    idempotencyKey?: string;
    replyTo?: string;
  }) => Promise<{
    ok: boolean;
    logId: string;
    status: string;
    error?: string;
  }>;
}

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
};

function jsonResponse(
  body: Record<string, unknown>,
  status: number,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasControlChars(value: string): boolean {
  return /[\r\n\u0000-\u001f\u007f]/.test(value);
}

function parseRecipients(to: unknown): string[] | null {
  const rawList = Array.isArray(to) ? to : typeof to === 'string' ? [to] : null;
  if (!rawList) return null;

  const cleaned: string[] = [];
  for (const item of rawList) {
    if (typeof item !== 'string') return null;
    const trimmed = item.trim();
    if (!trimmed || trimmed.length > 320 || hasControlChars(trimmed)) return null;
    cleaned.push(trimmed);
  }
  if (cleaned.length < 1 || cleaned.length > MAX_RECIPIENTS) return null;
  return cleaned;
}

export async function handleSendHttpRequest(
  request: Request,
  deps: HttpSendDeps
): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname !== '/api/send' || request.method !== 'POST') {
    return new Response('Not Found', { status: 404, headers: SECURITY_HEADERS });
  }

  const now = deps.nowMs ? deps.nowMs() : Date.now();

  const authResult = await verifySendKey(
    deps.db,
    request.headers.get('Authorization'),
    now
  );
  if (!authResult.ok) {
    return jsonResponse(
      { ok: false, error: authResult.error },
      authResult.status
    );
  }
  const apiKey = authResult.key;

  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredLength = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredLength) && declaredLength > MAX_SEND_BODY_BYTES) {
      return jsonResponse(
        { ok: false, error: 'Payload too large (max 16 KB)' },
        413
      );
    }
  }

  const rawBytes = await request.arrayBuffer();
  if (rawBytes.byteLength > MAX_SEND_BODY_BYTES) {
    return jsonResponse(
      { ok: false, error: 'Payload too large (max 16 KB)' },
      413
    );
  }

  let body: unknown;
  try {
    const rawText = new TextDecoder().decode(rawBytes);
    body = JSON.parse(rawText);
  } catch {
    return jsonResponse({ ok: false, error: 'Invalid JSON body' }, 400);
  }

  if (!isPlainObject(body)) {
    return jsonResponse(
      { ok: false, error: 'Request body must be a JSON object' },
      400
    );
  }

  const template = typeof body.template === 'string' ? body.template.trim() : '';
  if (!template) {
    return jsonResponse({ ok: false, error: 'template is required' }, 400);
  }

  const templateVersion = body.templateVersion;
  if (
    typeof templateVersion !== 'number' ||
    !Number.isInteger(templateVersion) ||
    templateVersion < 1
  ) {
    return jsonResponse(
      { ok: false, error: 'templateVersion must be a positive integer' },
      400
    );
  }

  if (
    body.sender !== undefined &&
    body.sender !== null &&
    (typeof body.sender !== 'string' || !body.sender.trim())
  ) {
    return jsonResponse(
      { ok: false, error: 'sender must be a non-empty string if provided' },
      400
    );
  }

  if (
    body.environment !== undefined &&
    body.environment !== null &&
    (typeof body.environment !== 'string' || !body.environment.trim())
  ) {
    return jsonResponse(
      {
        ok: false,
        error: 'environment must be a non-empty string if provided',
      },
      400
    );
  }
  const environment =
    typeof body.environment === 'string'
      ? body.environment.trim()
      : 'production';

  const to = parseRecipients(body.to);
  if (!to) {
    return jsonResponse(
      {
        ok: false,
        error: `to must contain between 1 and ${MAX_RECIPIENTS} non-empty email addresses`,
      },
      400
    );
  }

  if (!isPlainObject(body.params)) {
    return jsonResponse(
      { ok: false, error: 'params must be a JSON object' },
      400
    );
  }

  if (
    body.idempotencyKey !== undefined &&
    body.idempotencyKey !== null &&
    (typeof body.idempotencyKey !== 'string' ||
      body.idempotencyKey.length > 256 ||
      hasControlChars(body.idempotencyKey))
  ) {
    return jsonResponse(
      { ok: false, error: 'idempotencyKey must be a valid string (max 256 chars) if provided' },
      400
    );
  }

  if (
    body.replyTo !== undefined &&
    body.replyTo !== null &&
    (typeof body.replyTo !== 'string' ||
      body.replyTo.length > 320 ||
      hasControlChars(body.replyTo))
  ) {
    return jsonResponse(
      { ok: false, error: 'replyTo must be a valid email string if provided' },
      400
    );
  }

  // Enforce immutable scopes before inspecting template/sender details
  if (!apiKey.allowedTemplates.includes(template)) {
    return jsonResponse(
      { ok: false, error: `Template "${template}" is not allowed for this API key` },
      403
    );
  }

  if (!apiKey.allowedEnvironments.includes(environment)) {
    return jsonResponse(
      {
        ok: false,
        error: `Environment "${environment}" is not allowed for this API key`,
      },
      403
    );
  }

  if (!isValidTemplateId(template)) {
    return jsonResponse(
      { ok: false, error: `Unknown template: ${template}` },
      400
    );
  }

  if (!isValidTemplateVersion(template, templateVersion)) {
    return jsonResponse(
      {
        ok: false,
        error: `Unknown version v${templateVersion} for template "${template}"`,
      },
      400
    );
  }

  const resolvedSender =
    typeof body.sender === 'string'
      ? body.sender.trim()
      : TEMPLATES[template].defaultSender;

  if (!apiKey.allowedSenders.includes(resolvedSender)) {
    return jsonResponse(
      {
        ok: false,
        error: `Sender "${resolvedSender}" is not allowed for this API key`,
      },
      403
    );
  }

  if (!isValidSenderId(resolvedSender)) {
    return jsonResponse(
      { ok: false, error: `Unknown sender: ${resolvedSender}` },
      400
    );
  }

  const rateLimit = await checkAppRateLimit(deps.db, apiKey.sourceApp, now);
  if (!rateLimit.allowed) {
    return jsonResponse(
      { ok: false, error: 'Rate limit exceeded' },
      429,
      { 'Retry-After': String(rateLimit.retryAfterSec) }
    );
  }

  const touchPromise = touchApiKeyLastUsed(deps.db, apiKey.id, now).catch(
    (err) => {
      console.error(
        JSON.stringify({
          event: 'mailer_api_key_touch_failed',
          keyId: apiKey.id,
          error: err instanceof Error ? err.message : String(err),
        })
      );
    }
  );
  if (deps.waitUntil) {
    deps.waitUntil(touchPromise);
  } else {
    void touchPromise;
  }

  // Always force sourceApp from the API key (ignore any sourceApp in request body)
  const result = await deps.send({
    template,
    templateVersion,
    params: body.params as unknown as TemplateParamsMap[TemplateId],
    to,
    sender: resolvedSender,
    sourceApp: apiKey.sourceApp,
    environment: environment as EmailEnvironment,
    ...(typeof body.idempotencyKey === 'string'
      ? { idempotencyKey: body.idempotencyKey }
      : {}),
    ...(typeof body.replyTo === 'string' ? { replyTo: body.replyTo } : {}),
  });

  return jsonResponse(
    {
      ok: result.ok,
      logId: result.logId,
      status: result.status,
      ...(result.error ? { error: result.error } : {}),
    },
    result.ok ? 200 : 502
  );
}
