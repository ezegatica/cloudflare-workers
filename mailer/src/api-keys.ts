import type { EmailEnvironment } from './mode';
import { isValidSenderId } from './senders';
import { isValidTemplateId } from './templates/registry';

export const ALLOWED_ENVIRONMENTS: readonly EmailEnvironment[] = [
  'production',
  'preview',
  'development',
];
const ALLOWED_ENVIRONMENTS_SET = new Set<string>(ALLOWED_ENVIRONMENTS);

export const RATE_LIMIT_PER_MIN = 60;
export const RATE_LIMIT_PER_DAY = 1000;

const KEY_ID_REGEX = /^[0-9a-f]{16}$/;
const KEY_HASH_REGEX = /^[0-9a-f]{64}$/;
const BEARER_KEY_REGEX = /^Bearer\s+tuco_mk_([0-9a-f]{16})\.([0-9a-f]{64})$/;
const SOURCE_APP_REGEX = /^[a-z0-9][a-z0-9-_]{1,63}$/;

export interface MailerApiKeyRecord {
  id: string;
  name: string;
  sourceApp: string;
  keyPrefix: string;
  allowedTemplates: string[];
  allowedSenders: string[];
  allowedEnvironments: string[];
  createdBy: string;
  createdAt: number;
  expiresAt: number | null;
  lastUsedAt: number | null;
  revokedAt: number | null;
}

export interface CreateApiKeyInput {
  id: string;
  keyPrefix?: string;
  keyHash: string;
  name: string;
  sourceApp: string;
  allowedTemplates: string[];
  allowedSenders: string[];
  allowedEnvironments: string[];
  createdBy: string;
  expiresAt?: number | null;
}

interface MailerApiKeyRow {
  id: string;
  name: string;
  source_app: string;
  key_prefix: string;
  key_hash?: string;
  allowed_templates_json: string;
  allowed_senders_json: string;
  allowed_environments_json: string;
  created_by: string;
  created_at: number;
  expires_at: number | null;
  last_used_at: number | null;
  revoked_at: number | null;
}

function parseJsonStringArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === 'string')
      : [];
  } catch {
    return [];
  }
}

function rowToRecord(row: MailerApiKeyRow): MailerApiKeyRecord {
  return {
    id: row.id,
    name: row.name,
    sourceApp: row.source_app,
    keyPrefix: row.key_prefix,
    allowedTemplates: parseJsonStringArray(row.allowed_templates_json),
    allowedSenders: parseJsonStringArray(row.allowed_senders_json),
    allowedEnvironments: parseJsonStringArray(row.allowed_environments_json),
    createdBy: row.created_by,
    createdAt: row.created_at,
    expiresAt: row.expires_at ?? null,
    lastUsedAt: row.last_used_at ?? null,
    revokedAt: row.revoked_at ?? null,
  };
}

export function parseBearerMailerKey(
  authHeader: string | null
): { id: string; secret: string } | null {
  if (!authHeader) return null;
  const match = BEARER_KEY_REGEX.exec(authHeader.trim());
  if (!match) return null;
  return { id: match[1], secret: match[2] };
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(input)
  );
  const bytes = new Uint8Array(digest);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifySendKey(
  db: D1Database,
  authHeader: string | null,
  nowMs = Date.now()
): Promise<
  | { ok: true; key: MailerApiKeyRecord }
  | { ok: false; status: 401; error: string }
> {
  const parsed = parseBearerMailerKey(authHeader);
  if (!parsed) {
    return {
      ok: false,
      status: 401,
      error: 'Missing or invalid Authorization header',
    };
  }

  const row = await db
    .prepare(
      `SELECT id, name, source_app, key_prefix, key_hash,
              allowed_templates_json, allowed_senders_json, allowed_environments_json,
              created_by, created_at, expires_at, last_used_at, revoked_at
       FROM mailer_api_keys
       WHERE id = ?`
    )
    .bind(parsed.id)
    .first<MailerApiKeyRow & { key_hash: string }>();

  if (!row || !row.key_hash) {
    return { ok: false, status: 401, error: 'Invalid API key' };
  }

  const computedHash = await sha256Hex(parsed.secret);
  if (!timingSafeEqual(computedHash, row.key_hash)) {
    return { ok: false, status: 401, error: 'Invalid API key' };
  }

  if (row.revoked_at !== null) {
    return { ok: false, status: 401, error: 'API key has been revoked' };
  }

  if (row.expires_at !== null && row.expires_at <= nowMs) {
    return { ok: false, status: 401, error: 'API key has expired' };
  }

  return { ok: true, key: rowToRecord(row) };
}

export async function touchApiKeyLastUsed(
  db: D1Database,
  id: string,
  nowMs = Date.now()
): Promise<void> {
  await db
    .prepare('UPDATE mailer_api_keys SET last_used_at = ? WHERE id = ?')
    .bind(nowMs, id)
    .run();
}

export async function checkAppRateLimit(
  db: D1Database,
  sourceApp: string,
  nowMs = Date.now()
): Promise<{ allowed: true } | { allowed: false; retryAfterSec: number }> {
  const minWindowStart = nowMs - 60_000;
  const dayWindowStart = nowMs - 86_400_000;

  const row = await db
    .prepare(
      `SELECT
         SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS min_count,
         MIN(CASE WHEN created_at >= ? THEN created_at ELSE NULL END) AS min_oldest,
         COUNT(*) AS day_count,
         MIN(created_at) AS day_oldest
       FROM email_logs
       WHERE source_app = ? AND created_at >= ?`
    )
    .bind(minWindowStart, minWindowStart, sourceApp, dayWindowStart)
    .first<{
      min_count: number | null;
      min_oldest: number | null;
      day_count: number | null;
      day_oldest: number | null;
    }>();

  const minCount = row?.min_count ?? 0;
  if (minCount >= RATE_LIMIT_PER_MIN) {
    const oldest = row?.min_oldest ?? nowMs;
    const retryAfterSec = Math.max(
      1,
      Math.ceil((oldest + 60_000 - nowMs) / 1000)
    );
    return { allowed: false, retryAfterSec };
  }

  const dayCount = row?.day_count ?? 0;
  if (dayCount >= RATE_LIMIT_PER_DAY) {
    const oldest = row?.day_oldest ?? nowMs;
    const retryAfterSec = Math.max(
      1,
      Math.ceil((oldest + 86_400_000 - nowMs) / 1000)
    );
    return { allowed: false, retryAfterSec };
  }

  return { allowed: true };
}

function normalizeStringList(values: unknown): string[] | null {
  if (!Array.isArray(values)) return null;
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of values) {
    if (typeof item !== 'string') return null;
    const trimmed = item.trim();
    if (!trimmed) return null;
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export async function createApiKeyRecord(
  db: D1Database,
  input: CreateApiKeyInput,
  nowMs = Date.now()
): Promise<
  | { ok: true; record: MailerApiKeyRecord }
  | { ok: false; error: string }
> {
  if (typeof input.id !== 'string' || !KEY_ID_REGEX.test(input.id)) {
    return { ok: false, error: 'id must be 16 lowercase hex characters' };
  }

  if (typeof input.keyHash !== 'string' || !KEY_HASH_REGEX.test(input.keyHash)) {
    return { ok: false, error: 'keyHash must be 64 lowercase hex characters' };
  }

  const name = typeof input.name === 'string' ? input.name.trim() : '';
  if (name.length < 1 || name.length > 100) {
    return { ok: false, error: 'name must be between 1 and 100 characters' };
  }

  const sourceApp =
    typeof input.sourceApp === 'string' ? input.sourceApp.trim() : '';
  if (!SOURCE_APP_REGEX.test(sourceApp)) {
    return {
      ok: false,
      error: 'sourceApp must be a lowercase slug (2-64 chars, a-z, 0-9, -, _)',
    };
  }

  const allowedTemplates = normalizeStringList(input.allowedTemplates);
  if (!allowedTemplates || allowedTemplates.length === 0) {
    return {
      ok: false,
      error: 'allowedTemplates must be a non-empty array of template IDs',
    };
  }
  for (const templateId of allowedTemplates) {
    if (!isValidTemplateId(templateId)) {
      return { ok: false, error: `Unknown template in allowedTemplates: ${templateId}` };
    }
  }

  const allowedSenders = normalizeStringList(input.allowedSenders);
  if (!allowedSenders || allowedSenders.length === 0) {
    return {
      ok: false,
      error: 'allowedSenders must be a non-empty array of sender IDs',
    };
  }
  for (const senderId of allowedSenders) {
    if (!isValidSenderId(senderId)) {
      return { ok: false, error: `Unknown sender in allowedSenders: ${senderId}` };
    }
  }

  const allowedEnvironments = normalizeStringList(input.allowedEnvironments);
  if (!allowedEnvironments || allowedEnvironments.length === 0) {
    return {
      ok: false,
      error: 'allowedEnvironments must be a non-empty array of environments',
    };
  }
  for (const envName of allowedEnvironments) {
    if (!ALLOWED_ENVIRONMENTS_SET.has(envName)) {
      return {
        ok: false,
        error: `Invalid environment in allowedEnvironments: ${envName}`,
      };
    }
  }

  const createdBy =
    typeof input.createdBy === 'string' ? input.createdBy.trim() : '';
  if (!createdBy) {
    return { ok: false, error: 'createdBy is required' };
  }

  let expiresAt: number | null = null;
  if (input.expiresAt !== undefined && input.expiresAt !== null) {
    if (
      typeof input.expiresAt !== 'number' ||
      !Number.isFinite(input.expiresAt) ||
      !Number.isInteger(input.expiresAt) ||
      input.expiresAt <= nowMs
    ) {
      return {
        ok: false,
        error: 'expiresAt must be a future timestamp in milliseconds',
      };
    }
    expiresAt = input.expiresAt;
  }

  const rawPrefix =
    typeof input.keyPrefix === 'string' ? input.keyPrefix.trim() : '';
  const keyPrefix =
    rawPrefix && rawPrefix.startsWith('tuco_mk_') && rawPrefix.length <= 40
      ? rawPrefix
      : `tuco_mk_${input.id}`;

  try {
    await db
      .prepare(
        `INSERT INTO mailer_api_keys (
          id, name, source_app, key_prefix, key_hash,
          allowed_templates_json, allowed_senders_json, allowed_environments_json,
          created_by, created_at, expires_at, last_used_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`
      )
      .bind(
        input.id,
        name,
        sourceApp,
        keyPrefix,
        input.keyHash,
        JSON.stringify(allowedTemplates),
        JSON.stringify(allowedSenders),
        JSON.stringify(allowedEnvironments),
        createdBy,
        nowMs,
        expiresAt
      )
      .run();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.toLowerCase().includes('unique')) {
      return { ok: false, error: 'An API key with that id already exists' };
    }
    return { ok: false, error: message };
  }

  return {
    ok: true,
    record: {
      id: input.id,
      name,
      sourceApp,
      keyPrefix,
      allowedTemplates,
      allowedSenders,
      allowedEnvironments,
      createdBy,
      createdAt: nowMs,
      expiresAt,
      lastUsedAt: null,
      revokedAt: null,
    },
  };
}

export async function listApiKeyRecords(
  db: D1Database
): Promise<MailerApiKeyRecord[]> {
  const res = await db
    .prepare(
      `SELECT id, name, source_app, key_prefix,
              allowed_templates_json, allowed_senders_json, allowed_environments_json,
              created_by, created_at, expires_at, last_used_at, revoked_at
       FROM mailer_api_keys
       ORDER BY created_at DESC`
    )
    .all<MailerApiKeyRow>();

  return (res.results ?? []).map(rowToRecord);
}

export async function revokeApiKeyRecord(
  db: D1Database,
  id: string,
  nowMs = Date.now()
): Promise<
  | { ok: true; revoked: true }
  | { ok: false; status: 404; error: string }
> {
  const res = await db
    .prepare(
      'UPDATE mailer_api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL'
    )
    .bind(nowMs, id)
    .run();

  if ((res.meta?.changes ?? 0) === 0) {
    return {
      ok: false,
      status: 404,
      error: 'API key not found or already revoked',
    };
  }

  return { ok: true, revoked: true };
}
