import { timingSafeEqual } from './crypto';
import { errorResponse, jsonResponse } from './http';
import { authenticateRequest } from './session.helper';

const SVIX_MAX_SKEW_SECONDS = 300;
const MAX_WEBHOOK_BYTES = 256 * 1024;
const VALID_MODE_OVERRIDES = new Set(['default', 'sink', 'redirect', 'disabled']);
const KEY_ID_REGEX = /^[0-9a-f]{16}$/;
const KEY_HASH_REGEX = /^[0-9a-f]{64}$/;

function decodeBase64(b64: string): Uint8Array {
	const bin = atob(b64);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) {
		out[i] = bin.charCodeAt(i);
	}
	return out;
}

function encodeBase64(bytes: ArrayBuffer): string {
	const arr = new Uint8Array(bytes);
	let bin = '';
	for (let i = 0; i < arr.length; i++) {
		bin += String.fromCharCode(arr[i]);
	}
	return btoa(bin);
}

async function verifySvixSignature(
	rawBody: string,
	headers: Headers,
	secret: string
): Promise<boolean> {
	const svixId = headers.get('svix-id');
	const svixTimestamp = headers.get('svix-timestamp');
	const svixSignature = headers.get('svix-signature');
	if (!svixId || !svixTimestamp || !svixSignature) return false;

	const ts = Number.parseInt(svixTimestamp, 10);
	if (!Number.isFinite(ts)) return false;
	const nowSec = Math.floor(Date.now() / 1000);
	if (Math.abs(nowSec - ts) > SVIX_MAX_SKEW_SECONDS) return false;

	const normalizedSecret = secret.startsWith('whsec_') ? secret.slice(6) : secret;
	let keyBytes: Uint8Array;
	try {
		keyBytes = decodeBase64(normalizedSecret);
	} catch {
		return false;
	}

	const key = await crypto.subtle.importKey(
		'raw',
		keyBytes,
		{ name: 'HMAC', hash: 'SHA-256' },
		false,
		['sign']
	);

	const signedContent = `${svixId}.${svixTimestamp}.${rawBody}`;
	const sigBuffer = await crypto.subtle.sign(
		'HMAC',
		key,
		new TextEncoder().encode(signedContent)
	);
	const expectedB64 = encodeBase64(sigBuffer);

	const candidates = svixSignature
		.split(' ')
		.map((part) => part.trim())
		.filter(Boolean);

	for (const candidate of candidates) {
		const [version, sig] = candidate.split(',');
		if (version === 'v1' && sig && timingSafeEqual(sig, expectedB64)) {
			return true;
		}
	}
	return false;
}

export async function handleResendWebhook(
	request: Request,
	env: Env
): Promise<Response> {
	if (request.method !== 'POST') {
		return errorResponse('Method Not Allowed', 405, request);
	}
	if (!env.RESEND_WEBHOOK_SECRET) {
		return errorResponse('Webhook secret not configured', 503, request);
	}

	const contentLength = Number.parseInt(request.headers.get('Content-Length') || '', 10);
	if (Number.isFinite(contentLength) && contentLength > MAX_WEBHOOK_BYTES) {
		return errorResponse('Payload too large', 413, request);
	}

	const rawBytes = await request.arrayBuffer();
	if (rawBytes.byteLength > MAX_WEBHOOK_BYTES) {
		return errorResponse('Payload too large', 413, request);
	}
	const rawBody = new TextDecoder().decode(rawBytes);
	const valid = await verifySvixSignature(
		rawBody,
		request.headers,
		env.RESEND_WEBHOOK_SECRET
	);
	if (!valid) {
		return errorResponse('Invalid webhook signature', 401, request);
	}

	let payload: {
		type?: string;
		created_at?: string;
		data?: { email_id?: string };
	} | null = null;
	try {
		payload = JSON.parse(rawBody);
	} catch {
		return errorResponse('Invalid JSON payload', 400, request);
	}

	const eventType = payload?.type;
	const resendId = payload?.data?.email_id;
	if (!eventType || !resendId) {
		return jsonResponse({ ok: true, ignored: true }, 200, request);
	}

	const parsedTs = payload?.created_at ? Date.parse(payload.created_at) : Number.NaN;
	const timestampMs = Number.isFinite(parsedTs) ? parsedTs : Date.now();

	const res = await env.MAILER.recordWebhookEvent({
		resendId,
		eventType,
		timestampMs,
	});

	return jsonResponse({ ok: true, updated: res.updated }, 200, request);
}

export async function handleEmailsRoute(
	request: Request,
	env: Env,
	url: URL
): Promise<Response> {
	const auth = await authenticateRequest(request, env, { requireAdmin: true });
	if (!auth) {
		return errorResponse('Admin access required', 401, request);
	}

	const { pathname, searchParams } = url;

	if (pathname === '/api/admin/emails' && request.method === 'GET') {
		const rawLimit = Number.parseInt(searchParams.get('limit') || '30', 10);
		const rawOffset = Number.parseInt(searchParams.get('offset') || '0', 10);
		const limit = Number.isFinite(rawLimit) ? Math.min(100, Math.max(1, rawLimit)) : 30;
		const offset = Number.isFinite(rawOffset) ? Math.min(100_000, Math.max(0, rawOffset)) : 0;
		const data = await env.MAILER.listLogs({
			limit,
			offset,
			status: searchParams.get('status') || undefined,
			sourceApp: searchParams.get('sourceApp') || undefined,
			templateId: searchParams.get('templateId') || undefined,
			search: searchParams.get('search') || undefined,
			onlyIssues: searchParams.get('onlyIssues') === 'true',
		});
		return jsonResponse(data, 200, request);
	}

	if (pathname === '/api/admin/emails/templates' && request.method === 'GET') {
		const data = await env.MAILER.listTemplates();
		return jsonResponse(data, 200, request);
	}

	if (pathname === '/api/admin/emails/keys' && request.method === 'GET') {
		const keys = await env.MAILER.listApiKeys();
		return jsonResponse({ keys }, 200, request);
	}

	if (pathname === '/api/admin/emails/keys' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			id?: unknown;
			keyPrefix?: unknown;
			keyHash?: unknown;
			name?: unknown;
			sourceApp?: unknown;
			allowedTemplates?: unknown;
			allowedSenders?: unknown;
			allowedEnvironments?: unknown;
			expiresInDays?: unknown;
		} | null;

		if (!body || typeof body !== 'object') {
			return errorResponse('Invalid JSON payload', 400, request);
		}
		if (typeof body.id !== 'string' || !KEY_ID_REGEX.test(body.id)) {
			return errorResponse('id must be 16 lowercase hex characters', 400, request);
		}
		if (typeof body.keyHash !== 'string' || !KEY_HASH_REGEX.test(body.keyHash)) {
			return errorResponse('keyHash must be 64 lowercase hex characters', 400, request);
		}

		let expiresAt: number | null = null;
		if (body.expiresInDays !== undefined && body.expiresInDays !== null) {
			if (
				typeof body.expiresInDays !== 'number' ||
				!Number.isFinite(body.expiresInDays) ||
				body.expiresInDays <= 0
			) {
				return errorResponse('expiresInDays must be a positive number', 400, request);
			}
			expiresAt = Date.now() + Math.floor(body.expiresInDays * 86_400_000);
		}

		const res = await env.MAILER.createApiKey({
			id: body.id,
			keyPrefix: typeof body.keyPrefix === 'string' ? body.keyPrefix : undefined,
			keyHash: body.keyHash,
			name: typeof body.name === 'string' ? body.name : '',
			sourceApp: typeof body.sourceApp === 'string' ? body.sourceApp : '',
			allowedTemplates: Array.isArray(body.allowedTemplates)
				? (body.allowedTemplates as string[])
				: [],
			allowedSenders: Array.isArray(body.allowedSenders)
				? (body.allowedSenders as string[])
				: [],
			allowedEnvironments: Array.isArray(body.allowedEnvironments)
				? (body.allowedEnvironments as string[])
				: [],
			createdBy: auth.user.email,
			expiresAt,
		});

		if (!res.ok) {
			return errorResponse(res.error || 'Failed to create API key', 400, request);
		}
		return jsonResponse({ record: res.record }, 201, request);
	}

	const keyMatch = /^\/api\/admin\/emails\/keys\/([0-9a-f]{16})$/.exec(pathname);
	if (keyMatch && request.method === 'DELETE') {
		const id = keyMatch[1];
		const res = await env.MAILER.revokeApiKey(id);
		if (!res.ok) {
			return errorResponse(res.error || 'API key not found', res.status || 404, request);
		}
		return jsonResponse({ revoked: true, id }, 200, request);
	}

	const templateMatch = /^\/api\/admin\/emails\/templates\/([a-z0-9-]+)$/.exec(pathname);
	if (templateMatch && request.method === 'PUT') {
		const templateId = templateMatch[1];
		const body = (await request.json().catch(() => null)) as {
			modeOverride?: string;
		} | null;
		const modeOverride = body?.modeOverride || '';
		if (!VALID_MODE_OVERRIDES.has(modeOverride)) {
			return errorResponse('Invalid modeOverride', 400, request);
		}
		const res = await env.MAILER.setTemplateOverride(
			templateId,
			modeOverride as 'default' | 'sink' | 'redirect' | 'disabled',
			auth.user.email
		);
		if (!res.ok) {
			return errorResponse(res.error || 'Failed to update template override', 400, request);
		}
		return jsonResponse({ ok: true, templateId, modeOverride }, 200, request);
	}

	if (pathname === '/api/admin/emails/test' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			templateId?: string;
			variant?: string;
			to?: string;
			mode?: 'send' | 'sink';
		} | null;
		if (!body?.templateId || !body?.to) {
			return errorResponse('templateId and to are required', 400, request);
		}
		const res = await env.MAILER.sendTestEmail({
			templateId: body.templateId,
			variant: body.variant,
			to: body.to,
			mode: body.mode === 'send' ? 'send' : 'sink',
			triggeredBy: auth.user.email,
		});
		return jsonResponse(res, res.ok ? 200 : 502, request);
	}

	const retryMatch = /^\/api\/admin\/emails\/([a-zA-Z0-9-]+)\/retry$/.exec(pathname);
	if (retryMatch && request.method === 'POST') {
		const id = retryMatch[1];
		const body = (await request.json().catch(() => null)) as {
			forceSend?: boolean;
		} | null;
		const res = await env.MAILER.retryLog(id, {
			forceSend: Boolean(body?.forceSend),
		});
		return jsonResponse(res, res.ok ? 200 : 400, request);
	}

	const detailMatch = /^\/api\/admin\/emails\/([a-zA-Z0-9-]+)$/.exec(pathname);
	if (detailMatch && request.method === 'GET') {
		const id = detailMatch[1];
		const includeResendStatus = searchParams.get('includeResendStatus') !== 'false';
		const detail = await env.MAILER.getLog(id, { includeResendStatus });
		if (!detail) {
			return errorResponse('Email log not found', 404, request);
		}
		return jsonResponse(detail, 200, request);
	}

	return errorResponse('Not Found', 404, request);
}
