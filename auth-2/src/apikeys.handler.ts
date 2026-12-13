import { randomToken, sha256Hex } from './crypto';
import { errorResponse, jsonResponse } from './http';
import { authenticateRequest } from './session.helper';

interface ApiKeyRow {
	id: string;
	user_id: string;
	name: string;
	key_prefix: string;
	scopes: string;
	last_used_at: number | null;
	expires_at: number | null;
	revoked: number;
	created_at: number;
	owner_email?: string;
}

function toPublicApiKey(row: ApiKeyRow) {
	return {
		id: row.id,
		name: row.name,
		keyPrefix: row.key_prefix,
		scopes: row.scopes,
		lastUsedAt: row.last_used_at,
		expiresAt: row.expires_at,
		revoked: row.revoked === 1,
		createdAt: row.created_at,
		ownerEmail: row.owner_email || null,
	};
}

export async function handleApiKeysRoute(
	request: Request,
	env: Env,
	pathname: string
): Promise<Response> {
	const auth = await authenticateRequest(request, env, { requireAdmin: true });
	if (!auth) {
		return errorResponse('Admin access required', 401, request);
	}

	if ((pathname === '/api/api-keys' || pathname === '/api/api-keys/') && request.method === 'GET') {
		const { results } = await env.USERS_DB.prepare(
			`SELECT k.id, k.user_id, k.name, k.key_prefix, k.scopes, k.last_used_at, k.expires_at, k.revoked, k.created_at, u.email AS owner_email
			 FROM api_keys k
			 LEFT JOIN users u ON u.id = k.user_id
			 ORDER BY k.created_at DESC`
		).all<ApiKeyRow>();

		return jsonResponse({ keys: (results || []).map(toPublicApiKey) }, 200, request);
	}

	if ((pathname === '/api/api-keys' || pathname === '/api/api-keys/') && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			name?: string;
			expiresInDays?: number | null;
		} | null;
		const name = body?.name?.trim();
		if (!name) {
			return errorResponse('API key name is required', 400, request);
		}

		const id = crypto.randomUUID().replace(/-/g, '').slice(0, 16);
		const secret = randomToken(32);
		const fullKey = `gati_ak_${id}.${secret}`;
		const keyPrefix = `gati_ak_${id}...`;
		const keyHash = await sha256Hex(secret);
		const now = Math.floor(Date.now() / 1000);
		const expiresAt =
			typeof body?.expiresInDays === 'number' && body.expiresInDays > 0
				? now + Math.floor(body.expiresInDays * 86400)
				: null;

		await env.USERS_DB.prepare(
			`INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes, expires_at, revoked, created_at)
			 VALUES (?, ?, ?, ?, ?, 'admin', ?, 0, ?)`
		)
			.bind(id, auth.user.id, name.slice(0, 80), keyPrefix, keyHash, expiresAt, now)
			.run();

		return jsonResponse(
			{
				apiKey: fullKey,
				record: {
					id,
					name: name.slice(0, 80),
					keyPrefix,
					scopes: 'admin',
					lastUsedAt: null,
					expiresAt,
					revoked: false,
					createdAt: now,
					ownerEmail: auth.user.email,
				},
			},
			201,
			request
		);
	}

	const deleteMatch = /^\/api\/api-keys\/([^/]+)\/?$/.exec(pathname);
	if (deleteMatch && request.method === 'DELETE') {
		const id = decodeURIComponent(deleteMatch[1]);
		const res = await env.USERS_DB.prepare('UPDATE api_keys SET revoked = 1 WHERE id = ?')
			.bind(id)
			.run();
		if ((res.meta.changes ?? 0) === 0) {
			return errorResponse('API key not found', 404, request);
		}
		return jsonResponse({ revoked: true, id }, 200, request);
	}

	return errorResponse('Not Found', 404, request);
}
