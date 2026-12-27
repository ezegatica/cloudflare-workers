import { describe, expect, it, vi } from 'vitest';
import {
  createApiKeyRecord,
  listApiKeyRecords,
  parseBearerMailerKey,
  RATE_LIMIT_PER_DAY,
  RATE_LIMIT_PER_MIN,
  revokeApiKeyRecord,
  sha256Hex,
  timingSafeEqual,
  verifySendKey,
} from '../src/api-keys';
import { handleSendHttpRequest } from '../src/http-send';
import { isValidSenderId, resolveSenderAddress } from '../src/senders';
import { htmlToPlainText, sanitizeUrl } from '../src/templates/shared/layout';
import {
  renderTemplate,
  renderTemplateVersion,
  TEMPLATES,
} from '../src/templates/registry';
import { resolveEffectiveMode } from '../src/mode';

interface StoredKeyRow {
  id: string;
  name: string;
  source_app: string;
  key_prefix: string;
  key_hash: string;
  allowed_templates_json: string;
  allowed_senders_json: string;
  allowed_environments_json: string;
  created_by: string;
  created_at: number;
  expires_at: number | null;
  last_used_at: number | null;
  revoked_at: number | null;
}

interface StoredLogRow {
  source_app: string;
  created_at: number;
}

function createMockD1() {
  const keys = new Map<string, StoredKeyRow>();
  const logs: StoredLogRow[] = [];

  const db = {
    prepare(sql: string) {
      let args: unknown[] = [];
      const stmt = {
        bind(...nextArgs: unknown[]) {
          args = nextArgs;
          return stmt;
        },
        async first<T>() {
          if (sql.includes('FROM mailer_api_keys') && sql.includes('WHERE id = ?')) {
            const id = String(args[0]);
            const row = keys.get(id);
            return (row ? { ...row } : null) as T | null;
          }
          if (sql.includes('FROM email_logs') && sql.includes('source_app = ?')) {
            const minStart = Number(args[0]);
            const sourceApp = String(args[2]);
            const dayStart = Number(args[3]);
            const dayRows = logs.filter(
              (l) => l.source_app === sourceApp && l.created_at >= dayStart
            );
            const minRows = dayRows.filter((l) => l.created_at >= minStart);
            return {
              min_count: minRows.length,
              min_oldest: minRows.length
                ? Math.min(...minRows.map((r) => r.created_at))
                : null,
              day_count: dayRows.length,
              day_oldest: dayRows.length
                ? Math.min(...dayRows.map((r) => r.created_at))
                : null,
            } as T;
          }
          throw new Error(`Unhandled first() SQL in mock D1: ${sql}`);
        },
        async all<T>() {
          if (sql.includes('FROM mailer_api_keys') && sql.includes('ORDER BY created_at DESC')) {
            const rows = [...keys.values()]
              .sort((a, b) => b.created_at - a.created_at)
              .map(({ key_hash: _omit, ...rest }) => ({ ...rest }));
            return { results: rows as T[] };
          }
          throw new Error(`Unhandled all() SQL in mock D1: ${sql}`);
        },
        async run() {
          if (sql.includes('INSERT INTO mailer_api_keys')) {
            const id = String(args[0]);
            if (keys.has(id)) {
              throw new Error('UNIQUE constraint failed: mailer_api_keys.id');
            }
            keys.set(id, {
              id,
              name: String(args[1]),
              source_app: String(args[2]),
              key_prefix: String(args[3]),
              key_hash: String(args[4]),
              allowed_templates_json: String(args[5]),
              allowed_senders_json: String(args[6]),
              allowed_environments_json: String(args[7]),
              created_by: String(args[8]),
              created_at: Number(args[9]),
              expires_at: args[10] === null ? null : Number(args[10]),
              last_used_at: null,
              revoked_at: null,
            });
            return { meta: { changes: 1 } };
          }
          if (sql.includes('UPDATE mailer_api_keys SET revoked_at = ?')) {
            const revokedAt = Number(args[0]);
            const id = String(args[1]);
            const row = keys.get(id);
            if (!row || row.revoked_at !== null) {
              return { meta: { changes: 0 } };
            }
            row.revoked_at = revokedAt;
            return { meta: { changes: 1 } };
          }
          if (sql.includes('UPDATE mailer_api_keys SET last_used_at = ?')) {
            const lastUsedAt = Number(args[0]);
            const id = String(args[1]);
            const row = keys.get(id);
            if (row) {
              row.last_used_at = lastUsedAt;
              return { meta: { changes: 1 } };
            }
            return { meta: { changes: 0 } };
          }
          throw new Error(`Unhandled run() SQL in mock D1: ${sql}`);
        },
      };
      return stmt;
    },
  } as unknown as D1Database;

  return { db, keys, logs };
}

describe('mailer senders', () => {
  it('accepts known SenderIds and rejects literal emails', () => {
    expect(isValidSenderId('alerts-robot')).toBe(true);
    expect(isValidSenderId('no-reply-auth')).toBe(true);
    expect(isValidSenderId('alerts@robot.ezegatica.com')).toBe(false);
    expect(resolveSenderAddress('alerts-spotify')).toContain('alerts@robot.ezegatica.com');
  });
});

describe('mailer templates and versioning', () => {
  it('redacts sensitive auth tokens in persisted params and re-renders redacted HTML', () => {
    const rendered = renderTemplate('auth-verify-email', {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'super-secret-token-123',
      appId: 'dashboard',
    });
    expect(rendered.version).toBe(1);
    expect(rendered.html).toContain('super-secret-token-123');
    expect(rendered.persistedParamsJson).not.toContain('super-secret-token-123');

    const reRendered = renderTemplateVersion(
      'auth-verify-email',
      rendered.version,
      JSON.parse(rendered.persistedParamsJson)
    );
    expect(reRendered.html).not.toContain('super-secret-token-123');
    expect(reRendered.html).toContain('%5BREDACTED%5D');
    expect(reRendered.text).toContain('Verificar correo');
  });

  it('redacts password reset tokens in persisted params', () => {
    const rendered = renderTemplate('auth-reset-password', {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'reset-secret-xyz',
    });
    expect(rendered.html).toContain('reset-secret-xyz');
    expect(rendered.persistedParamsJson).not.toContain('reset-secret-xyz');

    const reRendered = renderTemplateVersion(
      'auth-reset-password',
      rendered.version,
      JSON.parse(rendered.persistedParamsJson)
    );
    expect(reRendered.html).not.toContain('reset-secret-xyz');
    expect(reRendered.html).toContain('%5BREDACTED%5D');
  });

  it('normalizes checkedAtIso deterministically for healthy-qmp-alert', () => {
    const sample = { ...TEMPLATES['healthy-qmp-alert'].sampleVariants.prodDown.params };
    delete (sample as { checkedAtIso?: string }).checkedAtIso;

    const fixedMs = Date.UTC(2026, 11, 20, 15, 0, 0);
    const rendered = renderTemplateVersion('healthy-qmp-alert', 1, sample, fixedMs);
    const persisted = JSON.parse(rendered.persistedParamsJson) as typeof sample;

    expect(persisted.checkedAtIso).toBe('2026-12-20T15:00:00.000Z');
    const reRendered = renderTemplateVersion(
      'healthy-qmp-alert',
      1,
      persisted,
      Date.UTC(2027, 5, 1, 0, 0, 0)
    );
    expect(reRendered.html).toBe(rendered.html);
  });

  it('throws on unknown template version', () => {
    expect(() =>
      renderTemplateVersion(
        'spotify-token-alert',
        99,
        TEMPLATES['spotify-token-alert'].sampleVariants.revoked.params
      )
    ).toThrow(/Unknown version v99/);
  });

  it('renders healthy QMP alert and spotify alert cleanly with plain text fallback', () => {
    const healthy = renderTemplate(
      'healthy-qmp-alert',
      TEMPLATES['healthy-qmp-alert'].sampleVariants.prodDown.params
    );
    expect(healthy.subject).toContain('QMP');
    expect(healthy.html).toContain('PrismaClientInitializationError');
    expect(healthy.text).toContain('production');

    const spotify = renderTemplate(
      'spotify-token-alert',
      TEMPLATES['spotify-token-alert'].sampleVariants.revoked.params
    );
    expect(spotify.subject).toContain('revocado');
    expect(spotify.html).toContain('https://walter.eze.net.ar/admin');
    expect(spotify.text).toContain('invalid_grant');
  });

  it('converts HTML to readable plain text', () => {
    const txt = htmlToPlainText(
      '<style>.a{color:red}</style><p>Hola <b>mundo</b><br><a href="https://ezegatica.com">Entrar</a></p>'
    );
    expect(txt).toContain('Hola mundo');
    expect(txt).toContain('Entrar (https://ezegatica.com)');
    expect(txt).not.toContain('color:red');
  });

  it('registers no-reply-gastos sender and renders gastos-trip-invite with token redaction', () => {
    expect(isValidSenderId('no-reply-gastos')).toBe(true);
    expect(resolveSenderAddress('no-reply-gastos')).toBe(
      'Gastos <no-reply@robot.ezegatica.com>'
    );

    const secretToken = 'tok_super_secret_invite_999';
    const rendered = renderTemplate('gastos-trip-invite', {
      inviterName: 'Ana',
      tripName: 'Bariloche <2027>',
      startDateLabel: '12 mar 2027',
      endDateLabel: '19 mar 2027',
      inviteUrl: `https://gastos.ezegatica.com/invitar/${secretToken}?src=${secretToken}`,
      inviteToken: secretToken,
      expiresAtIso: '2027-01-10T15:00:00.000Z',
    });

    expect(rendered.subject).toContain('Bariloche <2027>');
    expect(rendered.html).toContain(secretToken);
    expect(rendered.html).toContain('Bariloche &lt;2027&gt;');
    expect(rendered.html).toContain('#4B5842');
    expect(rendered.html).toContain('#B7CE63');
    expect(rendered.persistedParamsJson).not.toContain(secretToken);

    const persisted = JSON.parse(rendered.persistedParamsJson) as {
      inviteToken: string;
      inviteUrl: string;
    };
    expect(persisted.inviteToken).toBe('[REDACTED]');
    expect(persisted.inviteUrl).toBe(
      'https://gastos.ezegatica.com/invitar/[REDACTED]?src=[REDACTED]'
    );

    const reRendered = renderTemplateVersion(
      'gastos-trip-invite',
      rendered.version,
      persisted as never
    );
    expect(reRendered.html).not.toContain(secretToken);
    expect(reRendered.html).toContain('[REDACTED]');
  });

  it('renders gastos-settlement-summary for outgoing (with/without paymentDetails), incoming, and settled states', () => {
    const mixed = renderTemplate(
      'gastos-settlement-summary',
      TEMPLATES['gastos-settlement-summary'].sampleVariants.mixed.params
    );
    expect(mixed.subject).toContain('Liquidación final');
    expect(mixed.html).toContain('Tenés que transferir');
    expect(mixed.html).toContain('Vas a recibir');
    expect(mixed.html).toContain('Alias: ana.viaje.mp');
    expect(mixed.html).toContain('CBU: 0000003100000000000001');
    expect(mixed.html).toContain('Lucas');
    expect(mixed.html).toContain('Sofía');
    expect(mixed.html).toContain('#4B5842');
    expect(mixed.html).toContain('#B7CE63');
    expect(mixed.text).toContain('Tenés que transferir');
    expect(mixed.text).toContain('Vas a recibir');

    const settled = renderTemplate(
      'gastos-settlement-summary',
      TEMPLATES['gastos-settlement-summary'].sampleVariants.settled.params
    );
    expect(settled.html).toContain('Estás al día');
    expect(settled.html).not.toContain('Tenés que transferir');
    expect(settled.html).not.toContain('Vas a recibir');
  });
});

describe('mailer API keys', () => {
  const keyId = '0123456789abcdef';
  const keySecret = 'a'.repeat(64);
  const bearerHeader = `Bearer tuco_mk_${keyId}.${keySecret}`;

  it('parses bearer keys strictly and compares strings in constant time', () => {
    expect(parseBearerMailerKey(bearerHeader)).toEqual({
      id: keyId,
      secret: keySecret,
    });
    expect(parseBearerMailerKey(`Bearer tuco_mk_SHORT.${keySecret}`)).toBeNull();
    expect(parseBearerMailerKey('Bearer invalid')).toBeNull();
    expect(parseBearerMailerKey(null)).toBeNull();
    expect(timingSafeEqual('abc', 'abc')).toBe(true);
    expect(timingSafeEqual('abc', 'abd')).toBe(false);
    expect(timingSafeEqual('abc', 'abcd')).toBe(false);
  });

  it('creates key with keyHash only, lists without leaking keyHash, and revokes', async () => {
    const { db } = createMockD1();
    const keyHash = await sha256Hex(keySecret);
    const now = Date.UTC(2026, 11, 27, 1, 0, 0);

    const created = await createApiKeyRecord(
      db,
      {
        id: keyId,
        keyHash,
        name: 'Gastos prod',
        sourceApp: 'gastos',
        allowedTemplates: ['gastos-trip-invite', 'gastos-settlement-summary'],
        allowedSenders: ['no-reply-gastos'],
        allowedEnvironments: ['production'],
        createdBy: 'admin@example.com',
        expiresAt: now + 86_400_000,
      },
      now
    );

    expect(created.ok).toBe(true);
    if (!created.ok) return;
    expect(created.record.keyPrefix).toBe(`tuco_mk_${keyId}`);
    expect('keyHash' in created.record).toBe(false);
    expect('key_hash' in created.record).toBe(false);

    const list = await listApiKeyRecords(db);
    expect(list).toHaveLength(1);
    expect(list[0].id).toBe(keyId);
    expect('keyHash' in list[0]).toBe(false);
    expect('key_hash' in list[0]).toBe(false);

    const verified = await verifySendKey(db, bearerHeader, now);
    expect(verified.ok).toBe(true);

    const revoked = await revokeApiKeyRecord(db, keyId, now + 1000);
    expect(revoked).toEqual({ ok: true, revoked: true });

    const doubleRevoke = await revokeApiKeyRecord(db, keyId, now + 2000);
    expect(doubleRevoke.ok).toBe(false);
    if (!doubleRevoke.ok) expect(doubleRevoke.status).toBe(404);

    const afterRevoke = await verifySendKey(db, bearerHeader, now + 3000);
    expect(afterRevoke.ok).toBe(false);
    if (!afterRevoke.ok) expect(afterRevoke.status).toBe(401);
  });

  it('rejects invalid createApiKey inputs', async () => {
    const { db } = createMockD1();
    const keyHash = await sha256Hex(keySecret);
    const now = Date.UTC(2026, 11, 27, 1, 0, 0);

    const base = {
      id: keyId,
      keyHash,
      name: 'Test key',
      sourceApp: 'gastos',
      allowedTemplates: ['gastos-trip-invite'],
      allowedSenders: ['no-reply-gastos'],
      allowedEnvironments: ['production'],
      createdBy: 'admin@example.com',
    };

    expect((await createApiKeyRecord(db, { ...base, id: 'bad' }, now)).ok).toBe(false);
    expect((await createApiKeyRecord(db, { ...base, keyHash: 'bad' }, now)).ok).toBe(false);
    expect((await createApiKeyRecord(db, { ...base, allowedTemplates: ['nope'] }, now)).ok).toBe(false);
    expect((await createApiKeyRecord(db, { ...base, allowedSenders: ['nope'] }, now)).ok).toBe(false);
    expect((await createApiKeyRecord(db, { ...base, allowedEnvironments: ['staging'] }, now)).ok).toBe(false);
    expect((await createApiKeyRecord(db, { ...base, expiresAt: now - 1 }, now)).ok).toBe(false);
  });
});

describe('POST /api/send HTTP endpoint', () => {
  const keyId = 'fedcba9876543210';
  const keySecret = 'b'.repeat(64);
  const bearerHeader = `Bearer tuco_mk_${keyId}.${keySecret}`;
  const fixedNow = Date.UTC(2026, 11, 27, 2, 0, 0);

  async function setup(overrides?: {
    allowedTemplates?: string[];
    allowedSenders?: string[];
    allowedEnvironments?: string[];
    expiresAt?: number | null;
  }) {
    const mock = createMockD1();
    const keyHash = await sha256Hex(keySecret);
    const created = await createApiKeyRecord(
      mock.db,
      {
        id: keyId,
        keyHash,
        name: 'Gastos HTTP Key',
        sourceApp: 'gastos',
        allowedTemplates: overrides?.allowedTemplates ?? ['gastos-trip-invite'],
        allowedSenders: overrides?.allowedSenders ?? ['no-reply-gastos'],
        allowedEnvironments: overrides?.allowedEnvironments ?? ['production'],
        createdBy: 'admin@example.com',
        expiresAt: overrides?.expiresAt ?? null,
      },
      fixedNow - 10_000
    );
    expect(created.ok).toBe(true);

    const pendingPromises: Promise<unknown>[] = [];
    const sendSpy = vi.fn(async () => ({
      ok: true,
      logId: 'log-123',
      status: 'sent',
    }));

    const call = (request: Request) =>
      handleSendHttpRequest(request, {
        db: mock.db,
        nowMs: () => fixedNow,
        waitUntil: (p) => pendingPromises.push(p),
        send: sendSpy,
      });

    return { mock, sendSpy, call, pendingPromises };
  }

  it('returns 404 on GET / and GET /api/send', async () => {
    const { call } = await setup();
    expect((await call(new Request('https://tuco.eze.net.ar/'))).status).toBe(404);
    expect((await call(new Request('https://tuco.eze.net.ar/api/send'))).status).toBe(404);
  });

  it('returns 200 for valid send, forces key sourceApp, and updates last_used_at', async () => {
    const { mock, sendSpy, call, pendingPromises } = await setup();
    const res = await call(
      new Request('https://tuco.eze.net.ar/api/send', {
        method: 'POST',
        headers: {
          Authorization: bearerHeader,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          template: 'gastos-trip-invite',
          templateVersion: 1,
          sourceApp: 'spoofed-app',
          to: 'user@example.com',
          params: TEMPLATES['gastos-trip-invite'].sampleVariants.default.params,
        }),
      })
    );

    expect(res.status).toBe(200);
    const json = (await res.json()) as { ok: boolean; logId: string; status: string };
    expect(json).toEqual({ ok: true, logId: 'log-123', status: 'sent' });
    expect(sendSpy).toHaveBeenCalledTimes(1);
    expect(sendSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        sourceApp: 'gastos',
        sender: 'no-reply-gastos',
        environment: 'production',
        to: ['user@example.com'],
      })
    );

    await Promise.all(pendingPromises);
    expect(mock.keys.get(keyId)?.last_used_at).toBe(fixedNow);
  });

  it('returns 401 for missing, wrong secret, revoked, and expired keys', async () => {
    const { mock, call } = await setup();

    const makeReq = (auth?: string) =>
      new Request('https://tuco.eze.net.ar/api/send', {
        method: 'POST',
        headers: auth ? { Authorization: auth } : {},
        body: '{}',
      });

    expect((await call(makeReq())).status).toBe(401);
    expect(
      (await call(makeReq(`Bearer tuco_mk_${keyId}.${'c'.repeat(64)}`))).status
    ).toBe(401);

    await revokeApiKeyRecord(mock.db, keyId, fixedNow - 1);
    expect((await call(makeReq(bearerHeader))).status).toBe(401);

    const expired = await setup({ expiresAt: fixedNow - 1 });
    expect((await expired.call(makeReq(bearerHeader))).status).toBe(401);
  });

  it('returns 403 for out-of-scope template, sender (explicit and default), or environment', async () => {
    const s1 = await setup();
    const post = (call: (r: Request) => Promise<Response>, payload: Record<string, unknown>) =>
      call(
        new Request('https://tuco.eze.net.ar/api/send', {
          method: 'POST',
          headers: {
            Authorization: bearerHeader,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(payload),
        })
      );

    expect(
      (
        await post(s1.call, {
          template: 'spotify-token-alert',
          templateVersion: 1,
          to: 'user@example.com',
          params: {},
        })
      ).status
    ).toBe(403);

    expect(
      (
        await post(s1.call, {
          template: 'gastos-trip-invite',
          templateVersion: 1,
          sender: 'alerts-robot',
          to: 'user@example.com',
          params: {},
        })
      ).status
    ).toBe(403);

    expect(
      (
        await post(s1.call, {
          template: 'gastos-trip-invite',
          templateVersion: 1,
          environment: 'preview',
          to: 'user@example.com',
          params: {},
        })
      ).status
    ).toBe(403);

    const s2 = await setup({ allowedSenders: ['alerts-robot'] });
    expect(
      (
        await post(s2.call, {
          template: 'gastos-trip-invite',
          templateVersion: 1,
          to: 'user@example.com',
          params: {},
        })
      ).status
    ).toBe(403);
  });

  it('returns 400 for >20 recipients or invalid JSON and 413 for >16KB body', async () => {
    const { call } = await setup();

    const badJson = await call(
      new Request('https://tuco.eze.net.ar/api/send', {
        method: 'POST',
        headers: { Authorization: bearerHeader },
        body: '{not-json',
      })
    );
    expect(badJson.status).toBe(400);

    const tooMany = await call(
      new Request('https://tuco.eze.net.ar/api/send', {
        method: 'POST',
        headers: { Authorization: bearerHeader },
        body: JSON.stringify({
          template: 'gastos-trip-invite',
          templateVersion: 1,
          to: Array.from({ length: 21 }, (_, i) => `u${i}@example.com`),
          params: {},
        }),
      })
    );
    expect(tooMany.status).toBe(400);

    const oversizedBody = JSON.stringify({
      template: 'gastos-trip-invite',
      templateVersion: 1,
      to: 'user@example.com',
      params: { pad: 'x'.repeat(17 * 1024) },
    });
    const tooLarge = await call(
      new Request('https://tuco.eze.net.ar/api/send', {
        method: 'POST',
        headers: { Authorization: bearerHeader },
        body: oversizedBody,
      })
    );
    expect(tooLarge.status).toBe(413);
  });

  it('returns 429 with Retry-After when per-minute or per-day rate limit is exceeded', async () => {
    const { mock, call } = await setup();
    for (let i = 0; i < RATE_LIMIT_PER_MIN; i++) {
      mock.logs.push({ source_app: 'gastos', created_at: fixedNow - 10_000 });
    }

    const req = () =>
      new Request('https://tuco.eze.net.ar/api/send', {
        method: 'POST',
        headers: { Authorization: bearerHeader },
        body: JSON.stringify({
          template: 'gastos-trip-invite',
          templateVersion: 1,
          to: 'user@example.com',
          params: {},
        }),
      });

    const minRes = await call(req());
    expect(minRes.status).toBe(429);
    expect(Number(minRes.headers.get('Retry-After'))).toBeGreaterThanOrEqual(1);

    mock.logs.length = 0;
    for (let i = 0; i < RATE_LIMIT_PER_DAY; i++) {
      mock.logs.push({ source_app: 'gastos', created_at: fixedNow - 3_600_000 });
    }
    const dayRes = await call(req());
    expect(dayRes.status).toBe(429);
    expect(Number(dayRes.headers.get('Retry-After'))).toBeGreaterThanOrEqual(1);
  });
});

describe('effective mode resolution', () => {
  it('applies default preview mode only outside production', () => {
    expect(
      resolveEffectiveMode({
        environment: 'production',
        defaultPreviewMode: 'sink',
        modeOverride: 'default',
      })
    ).toBe('send');

    expect(
      resolveEffectiveMode({
        environment: 'preview',
        defaultPreviewMode: 'sink',
        modeOverride: 'default',
      })
    ).toBe('sink');

    expect(
      resolveEffectiveMode({
        environment: 'preview',
        defaultPreviewMode: 'redirect',
        modeOverride: 'default',
      })
    ).toBe('redirect');
  });

  it('lets dashboard overrides win in any environment', () => {
    expect(
      resolveEffectiveMode({
        environment: 'production',
        defaultPreviewMode: 'send',
        modeOverride: 'disabled',
      })
    ).toBe('disabled');

    expect(
      resolveEffectiveMode({
        environment: 'production',
        defaultPreviewMode: 'send',
        modeOverride: 'sink',
      })
    ).toBe('sink');
  });
});

describe('mailer security hardening', () => {
  it('sanitizes non-http(s) URLs in templates and escapes dangerous characters', () => {
    expect(sanitizeUrl('javascript:alert(1)')).toBe('#');
    expect(sanitizeUrl('data:text/html,<script>alert(1)</script>')).toBe('#');
    expect(sanitizeUrl('https://gastos.ezegatica.com/viaje/1')).toBe(
      'https://gastos.ezegatica.com/viaje/1'
    );

    const rendered = renderTemplate('gastos-trip-invite', {
      inviterName: '<b>Ana</b>',
      tripName: 'Trip',
      startDateLabel: '1 mar',
      endDateLabel: '2 mar',
      inviteUrl: 'javascript:alert(1)',
      inviteToken: 'tok',
      expiresAtIso: '2027-01-10T15:00:00.000Z',
    });
    expect(rendered.html).not.toContain('javascript:');
    expect(rendered.html).toContain('href="#"');
    expect(rendered.html).toContain('&lt;b&gt;Ana&lt;/b&gt;');
  });

  it('adds security headers and rejects CRLF injection on POST /api/send', async () => {
    const keyId = '1122334455667788';
    const keySecret = 'd'.repeat(64);
    const mock = createMockD1();
    const fixedNow = Date.UTC(2026, 11, 27, 2, 0, 0);
    await createApiKeyRecord(
      mock.db,
      {
        id: keyId,
        keyHash: await sha256Hex(keySecret),
        name: 'Sec key',
        sourceApp: 'gastos',
        allowedTemplates: ['gastos-trip-invite'],
        allowedSenders: ['no-reply-gastos'],
        allowedEnvironments: ['production'],
        createdBy: 'admin@example.com',
      },
      fixedNow - 10_000
    );

    const res404 = await handleSendHttpRequest(new Request('https://tuco.eze.net.ar/'), {
      db: mock.db,
      nowMs: () => fixedNow,
      send: async () => ({ ok: true, logId: 'x', status: 'sent' }),
    });
    expect(res404.status).toBe(404);
    expect(res404.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res404.headers.get('X-Frame-Options')).toBe('DENY');

    const crlfRes = await handleSendHttpRequest(
      new Request('https://tuco.eze.net.ar/api/send', {
        method: 'POST',
        headers: {
          Authorization: `Bearer tuco_mk_${keyId}.${keySecret}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          template: 'gastos-trip-invite',
          templateVersion: 1,
          to: 'victim@example.com\r\nBcc: evil@example.com',
          params: {},
        }),
      }),
      {
        db: mock.db,
        nowMs: () => fixedNow,
        send: async () => ({ ok: true, logId: 'x', status: 'sent' }),
      }
    );
    expect(crlfRes.status).toBe(400);
    expect(crlfRes.headers.get('X-Content-Type-Options')).toBe('nosniff');
  });
});
