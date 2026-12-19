import { errorResponse, handleOptions, jsonResponse } from './cors';
import {
	mergeSyncState,
	sanitizeIncomingItems,
	sanitizeIncomingTombstones,
	type PatenteRow,
} from './sync';

interface AuthRpcResult {
	valid: boolean;
	user?: {
		id: string;
		email: string;
		role: string;
	};
}

interface Env {
	PATENTES_DB: D1Database;
	SSO_APP_NAME: string;
	AUTH: {
		verifySSO(token: string, appName: string): Promise<AuthRpcResult>;
	};
}

function getBearerToken(request: Request): string | null {
	const header = request.headers.get('Authorization');
	if (!header) return null;
	const match = /^Bearer\s+(.+)$/i.exec(header.trim());
	return match ? match[1].trim() : null;
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		if (request.method === 'OPTIONS') {
			return handleOptions(request);
		}

		const url = new URL(request.url);
		const { pathname } = url;

		if ((pathname === '/' || pathname === '/health') && request.method === 'GET') {
			return jsonResponse({ service: 'patentes', domain: 'saul.eze.net.ar', status: 'ok' }, 200, request);
		}

		if (pathname === '/api/sync' && request.method === 'POST') {
			const token = getBearerToken(request);
			if (!token) {
				return errorResponse('Missing Authorization Bearer token', 401, request);
			}

			const auth = await env.AUTH.verifySSO(token, env.SSO_APP_NAME || 'patentes');
			if (!auth.valid || !auth.user?.id) {
				return errorResponse('Invalid or unauthorized SSO token', 401, request);
			}

			const body = (await request.json().catch(() => null)) as {
				items?: unknown;
				tombstones?: unknown;
			} | null;

			if (!body || typeof body !== 'object') {
				return errorResponse('Invalid JSON body', 400, request);
			}

			const nowIso = new Date().toISOString();
			let incomingItems;
			let incomingTombstones;
			try {
				incomingItems = sanitizeIncomingItems(body.items ?? [], nowIso);
				incomingTombstones = sanitizeIncomingTombstones(body.tombstones ?? [], nowIso);
			} catch (err) {
				return errorResponse(
					err instanceof Error ? err.message : 'Invalid sync payload',
					400,
					request
				);
			}

			const userId = auth.user.id;
			const [{ results: existingRows }, syncStateRow] = await Promise.all([
				env.PATENTES_DB.prepare('SELECT * FROM patentes_items WHERE user_id = ?')
					.bind(userId)
					.all<PatenteRow>(),
				env.PATENTES_DB.prepare('SELECT version FROM user_sync_state WHERE user_id = ?')
					.bind(userId)
					.first<{ version: number }>(),
			]);

			const merged = mergeSyncState(
				existingRows || [],
				incomingItems,
				incomingTombstones,
				nowIso
			);

			let nextVersion = syncStateRow?.version ?? 0;
			if (merged.changed || !syncStateRow) {
				if (merged.changed) {
					nextVersion += 1;
				}
				const statements: D1PreparedStatement[] = merged.upserts.map((u) =>
					env.PATENTES_DB.prepare(
						`INSERT INTO patentes_items (user_id, item_id, patente, country, car_make, car_model, lat, lon, date, updated_at, deleted_at)
						 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
						 ON CONFLICT(user_id, item_id) DO UPDATE SET
						   patente = excluded.patente,
						   country = excluded.country,
						   car_make = excluded.car_make,
						   car_model = excluded.car_model,
						   lat = excluded.lat,
						   lon = excluded.lon,
						   date = excluded.date,
						   updated_at = excluded.updated_at,
						   deleted_at = excluded.deleted_at`
					).bind(
						userId,
						u.item_id,
						u.patente,
						u.country,
						u.car_make,
						u.car_model,
						u.lat,
						u.lon,
						u.date,
						u.updated_at,
						u.deleted_at
					)
				);

				statements.push(
					env.PATENTES_DB.prepare(
						`INSERT INTO user_sync_state (user_id, version, updated_at)
						 VALUES (?, ?, ?)
						 ON CONFLICT(user_id) DO UPDATE SET
						   version = excluded.version,
						   updated_at = excluded.updated_at`
					).bind(userId, nextVersion, nowIso)
				);

				await env.PATENTES_DB.batch(statements);
			}

			return jsonResponse(
				{
					ok: true,
					version: nextVersion,
					syncedAt: nowIso,
					items: merged.activeItems,
					stats: merged.stats,
				},
				200,
				request
			);
		}

		return errorResponse('Not Found', 404, request);
	},
};
