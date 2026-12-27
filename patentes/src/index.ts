import {
	computeBacktrackedAchievements,
	computeLeaderboardMetrics,
	generateInviteCode,
	type AchievementItemInput,
} from './achievements';
import { errorResponse, handleOptions, jsonResponse } from './cors';
import {
	mergeSyncState,
	sanitizeIncomingItems,
	sanitizeIncomingTombstones,
	type PatenteRow,
} from './sync';

interface AuthUser {
	id: string;
	email: string;
	role: string;
	displayName?: string | null;
	avatarUrl?: string | null;
}

interface AuthRpcResult {
	valid: boolean;
	user?: AuthUser;
}

interface Env {
	PATENTES_DB: D1Database;
	SSO_APP_NAME: string;
	AUTH: {
		verifySSO(token: string, appName: string): Promise<AuthRpcResult>;
	};
}

interface UserProfileRow {
	user_id: string;
	email: string;
	display_name: string | null;
	avatar_url: string | null;
	updated_at: string;
}

interface GroupRow {
	id: string;
	name: string;
	invite_code: string;
	created_by: string;
	created_at: string;
}

interface GroupInviteRow {
	id: string;
	group_id: string;
	email_lower: string;
	invited_by: string;
	status: string;
	created_at: string;
	accepted_at: string | null;
}

function getBearerToken(request: Request): string | null {
	const header = request.headers.get('Authorization');
	if (!header) return null;
	const match = /^Bearer\s+(.+)$/i.exec(header.trim());
	return match ? match[1].trim() : null;
}

async function requireAuth(request: Request, env: Env): Promise<{ user: AuthUser } | { response: Response }> {
	const token = getBearerToken(request);
	if (!token) {
		return { response: errorResponse('Missing Authorization Bearer token', 401, request) };
	}
	const auth = await env.AUTH.verifySSO(token, env.SSO_APP_NAME || 'patentes');
	if (!auth.valid || !auth.user?.id) {
		return { response: errorResponse('Invalid or unauthorized SSO token', 401, request) };
	}
	return { user: auth.user };
}

function normalizeEmail(email: string): string {
	return String(email || '').trim().toLowerCase();
}

function isValidEmail(email: string): boolean {
	return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}

/**
 * Upsert caller's profile and automatically accept any pending group invites matching their email.
 */
async function upsertUserProfileAndResolveInvites(
	env: Env,
	user: AuthUser,
	nowIso: string
): Promise<Array<{ id: string; name: string }>> {
	const emailLower = normalizeEmail(user.email);
	const displayName = user.displayName ? String(user.displayName).trim().slice(0, 80) : null;
	const avatarUrl = user.avatarUrl ? String(user.avatarUrl).trim().slice(0, 500) : null;

	await env.PATENTES_DB.prepare(
		`INSERT INTO user_profiles (user_id, email, display_name, avatar_url, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET
		   email = excluded.email,
		   display_name = COALESCE(excluded.display_name, user_profiles.display_name),
		   avatar_url = COALESCE(excluded.avatar_url, user_profiles.avatar_url),
		   updated_at = excluded.updated_at`
	)
		.bind(user.id, emailLower, displayName, avatarUrl, nowIso)
		.run();

	if (!emailLower) return [];

	const { results: pendingInvites } = await env.PATENTES_DB.prepare(
		`SELECT gi.id, gi.group_id, g.name AS group_name
		 FROM group_invites gi
		 JOIN groups g ON g.id = gi.group_id
		 WHERE gi.email_lower = ? AND gi.status = 'pending'`
	)
		.bind(emailLower)
		.all<{ id: string; group_id: string; group_name: string }>();

	if (!pendingInvites || pendingInvites.length === 0) return [];

	const statements: D1PreparedStatement[] = [];
	for (const invite of pendingInvites) {
		statements.push(
			env.PATENTES_DB.prepare(
				`INSERT OR IGNORE INTO group_members (group_id, user_id, role, joined_at)
				 VALUES (?, ?, 'member', ?)`
			).bind(invite.group_id, user.id, nowIso)
		);
		statements.push(
			env.PATENTES_DB.prepare(
				`UPDATE group_invites SET status = 'accepted', accepted_at = ? WHERE id = ?`
			).bind(nowIso, invite.id)
		);
	}
	await env.PATENTES_DB.batch(statements);

	return pendingInvites.map((i) => ({ id: i.group_id, name: i.group_name }));
}

/**
 * Recompute achievements from active captures chronologically, persist any newly unlocked ones,
 * and return the full map plus list of newly unlocked IDs.
 */
async function syncUserAchievements(
	env: Env,
	userId: string,
	activeItems: AchievementItemInput[]
): Promise<{ achievements: Record<string, string>; newlyUnlocked: string[] }> {
	const { results: existingRows } = await env.PATENTES_DB.prepare(
		'SELECT achievement_id, unlocked_at FROM user_achievements WHERE user_id = ?'
	)
		.bind(userId)
		.all<{ achievement_id: string; unlocked_at: string }>();

	const existingMap: Record<string, string> = {};
	for (const row of existingRows || []) {
		existingMap[row.achievement_id] = row.unlocked_at;
	}

	const computed = computeBacktrackedAchievements(activeItems);
	const newlyUnlocked: string[] = [];
	const statements: D1PreparedStatement[] = [];

	for (const ach of computed) {
		if (!existingMap[ach.achievementId]) {
			existingMap[ach.achievementId] = ach.unlockedAt;
			newlyUnlocked.push(ach.achievementId);
			statements.push(
				env.PATENTES_DB.prepare(
					`INSERT OR IGNORE INTO user_achievements (user_id, achievement_id, unlocked_at)
					 VALUES (?, ?, ?)`
				).bind(userId, ach.achievementId, ach.unlockedAt)
			);
		}
	}

	if (statements.length > 0) {
		await env.PATENTES_DB.batch(statements);
	}

	return { achievements: existingMap, newlyUnlocked };
}

function getDisplayLabel(profile: UserProfileRow | undefined, fallbackId: string): string {
	if (profile?.display_name && profile.display_name.trim()) return profile.display_name.trim();
	if (profile?.email) return profile.email.split('@')[0];
	return fallbackId.slice(0, 8);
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

		// --- Sync ---
		if (pathname === '/api/sync' && request.method === 'POST') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const MAX_SYNC_BYTES = 5 * 1024 * 1024;
			const contentLength = Number.parseInt(request.headers.get('Content-Length') || '', 10);
			if (Number.isFinite(contentLength) && contentLength > MAX_SYNC_BYTES) {
				return errorResponse('Payload too large (max 5 MB)', 413, request);
			}
			const rawBytes = await request.arrayBuffer();
			if (rawBytes.byteLength > MAX_SYNC_BYTES) {
				return errorResponse('Payload too large (max 5 MB)', 413, request);
			}

			let body: { items?: unknown; tombstones?: unknown } | null = null;
			try {
				body = JSON.parse(new TextDecoder().decode(rawBytes));
			} catch {
				return errorResponse('Invalid JSON body', 400, request);
			}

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
			const [{ results: existingRows }, syncStateRow, autoJoinedGroups] = await Promise.all([
				env.PATENTES_DB.prepare('SELECT * FROM patentes_items WHERE user_id = ?')
					.bind(userId)
					.all<PatenteRow>(),
				env.PATENTES_DB.prepare('SELECT version FROM user_sync_state WHERE user_id = ?')
					.bind(userId)
					.first<{ version: number }>(),
				upsertUserProfileAndResolveInvites(env, auth.user, nowIso),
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

			const { achievements, newlyUnlocked } = await syncUserAchievements(
				env,
				userId,
				merged.activeItems
			);

			return jsonResponse(
				{
					ok: true,
					version: nextVersion,
					syncedAt: nowIso,
					items: merged.activeItems,
					stats: merged.stats,
					achievements,
					newlyUnlocked,
					autoJoinedGroups,
				},
				200,
				request
			);
		}

		// --- Achievements ---
		if (pathname === '/api/achievements' && request.method === 'GET') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const { results } = await env.PATENTES_DB.prepare(
				'SELECT achievement_id, unlocked_at FROM user_achievements WHERE user_id = ?'
			)
				.bind(auth.user.id)
				.all<{ achievement_id: string; unlocked_at: string }>();

			const achievements: Record<string, string> = {};
			for (const row of results || []) {
				achievements[row.achievement_id] = row.unlocked_at;
			}
			return jsonResponse({ ok: true, achievements }, 200, request);
		}

		// --- Admin backfill for all active users ---
		if (pathname === '/api/admin/backfill-achievements' && request.method === 'POST') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;
			if (auth.user.role !== 'admin') {
				return errorResponse('Forbidden', 403, request);
			}

			const { results: users } = await env.PATENTES_DB.prepare(
				'SELECT DISTINCT user_id FROM patentes_items WHERE deleted_at IS NULL'
			).all<{ user_id: string }>();

			let totalInserted = 0;
			const processedUsers: string[] = [];

			for (const u of users || []) {
				const { results: rows } = await env.PATENTES_DB.prepare(
					`SELECT patente, car_make, car_model, date
					 FROM patentes_items
					 WHERE user_id = ? AND deleted_at IS NULL
					 ORDER BY date ASC`
				)
					.bind(u.user_id)
					.all<{ patente: string; car_make: string | null; car_model: string | null; date: string }>();

				const items: AchievementItemInput[] = (rows || []).map((r) => ({
					patente: r.patente,
					carMake: r.car_make,
					carModel: r.car_model,
					date: r.date,
				}));

				const { newlyUnlocked } = await syncUserAchievements(env, u.user_id, items);
				totalInserted += newlyUnlocked.length;
				processedUsers.push(u.user_id);
			}

			return jsonResponse(
				{ ok: true, usersProcessed: processedUsers.length, achievementsInserted: totalInserted },
				200,
				request
			);
		}

		// --- Groups: list caller's groups ---
		if (pathname === '/api/groups' && request.method === 'GET') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const nowIso = new Date().toISOString();
			const autoJoinedGroups = await upsertUserProfileAndResolveInvites(env, auth.user, nowIso);

			const { results } = await env.PATENTES_DB.prepare(
				`SELECT g.id, g.name, g.invite_code, g.created_by, g.created_at,
				        gm.role,
				        (SELECT COUNT(*) FROM group_members m2 WHERE m2.group_id = g.id) AS member_count,
				        (SELECT COUNT(*) FROM group_invites gi WHERE gi.group_id = g.id AND gi.status = 'pending') AS pending_count
				 FROM group_members gm
				 JOIN groups g ON g.id = gm.group_id
				 WHERE gm.user_id = ?
				 ORDER BY g.created_at DESC`
			)
				.bind(auth.user.id)
				.all<{
					id: string;
					name: string;
					invite_code: string;
					created_by: string;
					created_at: string;
					role: string;
					member_count: number;
					pending_count: number;
				}>();

			const groups = (results || []).map((g) => ({
				id: g.id,
				name: g.name,
				inviteCode: g.invite_code,
				createdBy: g.created_by,
				createdAt: g.created_at,
				role: g.role,
				memberCount: Number(g.member_count || 1),
				pendingCount: Number(g.pending_count || 0),
			}));

			return jsonResponse({ ok: true, groups, autoJoinedGroups }, 200, request);
		}

		// --- Groups: create ---
		if (pathname === '/api/groups' && request.method === 'POST') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const body = (await request.json().catch(() => null)) as { name?: unknown } | null;
			const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 60) : '';
			if (name.length < 2) {
				return errorResponse('El nombre del grupo debe tener al menos 2 caracteres', 400, request);
			}

			const nowIso = new Date().toISOString();
			await upsertUserProfileAndResolveInvites(env, auth.user, nowIso);

			const id = crypto.randomUUID();
			let inviteCode = generateInviteCode(name);

			// Ensure uniqueness (retry once if collision)
			const existing = await env.PATENTES_DB.prepare('SELECT id FROM groups WHERE invite_code = ?')
				.bind(inviteCode)
				.first<{ id: string }>();
			if (existing) {
				inviteCode = generateInviteCode(name);
			}

			await env.PATENTES_DB.batch([
				env.PATENTES_DB.prepare(
					`INSERT INTO groups (id, name, invite_code, created_by, created_at)
					 VALUES (?, ?, ?, ?, ?)`
				).bind(id, name, inviteCode, auth.user.id, nowIso),
				env.PATENTES_DB.prepare(
					`INSERT INTO group_members (group_id, user_id, role, joined_at)
					 VALUES (?, ?, 'owner', ?)`
				).bind(id, auth.user.id, nowIso),
			]);

			return jsonResponse(
				{
					ok: true,
					group: {
						id,
						name,
						inviteCode,
						createdBy: auth.user.id,
						createdAt: nowIso,
						role: 'owner',
						memberCount: 1,
						pendingCount: 0,
					},
				},
				201,
				request
			);
		}

		// --- Groups: join by invite code ---
		if (pathname === '/api/groups/join' && request.method === 'POST') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const body = (await request.json().catch(() => null)) as { inviteCode?: unknown } | null;
			const inviteCode =
				typeof body?.inviteCode === 'string' ? body.inviteCode.trim().toLowerCase() : '';
			if (!inviteCode) {
				return errorResponse('Código de invitación requerido', 400, request);
			}

			const nowIso = new Date().toISOString();
			await upsertUserProfileAndResolveInvites(env, auth.user, nowIso);

			const group = await env.PATENTES_DB.prepare(
				'SELECT * FROM groups WHERE LOWER(invite_code) = ?'
			)
				.bind(inviteCode)
				.first<GroupRow>();

			if (!group) {
				return errorResponse('No encontramos un grupo con ese código', 404, request);
			}

			const emailLower = normalizeEmail(auth.user.email);
			await env.PATENTES_DB.batch([
				env.PATENTES_DB.prepare(
					`INSERT OR IGNORE INTO group_members (group_id, user_id, role, joined_at)
					 VALUES (?, ?, 'member', ?)`
				).bind(group.id, auth.user.id, nowIso),
				env.PATENTES_DB.prepare(
					`UPDATE group_invites SET status = 'accepted', accepted_at = ?
					 WHERE group_id = ? AND email_lower = ? AND status = 'pending'`
				).bind(nowIso, group.id, emailLower),
			]);

			return jsonResponse(
				{
					ok: true,
					group: {
						id: group.id,
						name: group.name,
						inviteCode: group.invite_code,
						createdBy: group.created_by,
						createdAt: group.created_at,
					},
				},
				200,
				request
			);
		}

		// --- Groups: detail + leaderboard + activity feed ---
		const groupDetailMatch = /^\/api\/groups\/([^/]+)$/.exec(pathname);
		if (groupDetailMatch && request.method === 'GET') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const groupId = decodeURIComponent(groupDetailMatch[1]);
			const membership = await env.PATENTES_DB.prepare(
				'SELECT role FROM group_members WHERE group_id = ? AND user_id = ?'
			)
				.bind(groupId, auth.user.id)
				.first<{ role: string }>();

			if (!membership) {
				return errorResponse('No pertenecés a este grupo', 403, request);
			}

			const group = await env.PATENTES_DB.prepare('SELECT * FROM groups WHERE id = ?')
				.bind(groupId)
				.first<GroupRow>();
			if (!group) {
				return errorResponse('Grupo no encontrado', 404, request);
			}

			const [{ results: members }, { results: pendingInvites }] = await Promise.all([
				env.PATENTES_DB.prepare(
					`SELECT gm.user_id, gm.role, gm.joined_at,
					        up.email, up.display_name, up.avatar_url, up.updated_at
					 FROM group_members gm
					 LEFT JOIN user_profiles up ON up.user_id = gm.user_id
					 WHERE gm.group_id = ?`
				)
					.bind(groupId)
					.all<{
						user_id: string;
						role: string;
						joined_at: string;
						email: string | null;
						display_name: string | null;
						avatar_url: string | null;
						updated_at: string | null;
					}>(),
				env.PATENTES_DB.prepare(
					`SELECT id, email_lower, created_at
					 FROM group_invites
					 WHERE group_id = ? AND status = 'pending'
					 ORDER BY created_at DESC`
				)
					.bind(groupId)
					.all<{ id: string; email_lower: string; created_at: string }>(),
			]);

			const memberIds = (members || []).map((m) => m.user_id);
			const profileById = new Map<string, UserProfileRow>();
			for (const m of members || []) {
				profileById.set(m.user_id, {
					user_id: m.user_id,
					email: m.email || '',
					display_name: m.display_name,
					avatar_url: m.avatar_url,
					updated_at: m.updated_at || '',
				});
			}

			const leaderboard = [];
			const activityEvents: Array<{
				type: 'capture' | 'achievement';
				userId: string;
				displayName: string;
				avatarUrl: string | null;
				date: string;
				patente?: string;
				country?: string | null;
				carMake?: string | null;
				carModel?: string | null;
				achievementId?: string;
			}> = [];

			if (memberIds.length > 0) {
				const placeholders = memberIds.map(() => '?').join(', ');
				const [{ results: allCaptures }, { results: allAchievements }] = await Promise.all([
					env.PATENTES_DB.prepare(
						`SELECT user_id, patente, country, car_make, car_model, date
						 FROM patentes_items
						 WHERE user_id IN (${placeholders}) AND deleted_at IS NULL
						 ORDER BY date DESC`
					)
						.bind(...memberIds)
						.all<{
							user_id: string;
							patente: string;
							country: string | null;
							car_make: string | null;
							car_model: string | null;
							date: string;
						}>(),
					env.PATENTES_DB.prepare(
						`SELECT user_id, achievement_id, unlocked_at
						 FROM user_achievements
						 WHERE user_id IN (${placeholders})
						 ORDER BY unlocked_at DESC`
					)
						.bind(...memberIds)
						.all<{ user_id: string; achievement_id: string; unlocked_at: string }>(),
				]);

				const capturesByUser = new Map<string, typeof allCaptures>();
				const achCountByUser = new Map<string, number>();

				for (const c of allCaptures || []) {
					const arr = capturesByUser.get(c.user_id) || [];
					arr.push(c);
					capturesByUser.set(c.user_id, arr);
				}
				for (const a of allAchievements || []) {
					achCountByUser.set(a.user_id, (achCountByUser.get(a.user_id) || 0) + 1);
				}

				for (const m of members || []) {
					const profile = profileById.get(m.user_id);
					const userCaptures = capturesByUser.get(m.user_id) || [];
					const achCount = achCountByUser.get(m.user_id) || 0;
					const metrics = computeLeaderboardMetrics(
						userCaptures.map((c) => ({
							patente: c.patente,
							carMake: c.car_make,
							carModel: c.car_model,
							date: c.date,
						})),
						achCount
					);
					leaderboard.push({
						userId: m.user_id,
						displayName: getDisplayLabel(profile, m.user_id),
						avatarUrl: profile?.avatar_url || null,
						role: m.role,
						isYou: m.user_id === auth.user.id,
						...metrics,
					});
				}

				leaderboard.sort(
					(a, b) =>
						b.points - a.points ||
						b.uniqueCountries - a.uniqueCountries ||
						b.totalCaptures - a.totalCaptures
				);

				// Privacy-safe activity feed (no GPS coordinates ever included)
				for (const c of (allCaptures || []).slice(0, 25)) {
					const profile = profileById.get(c.user_id);
					activityEvents.push({
						type: 'capture',
						userId: c.user_id,
						displayName: getDisplayLabel(profile, c.user_id),
						avatarUrl: profile?.avatar_url || null,
						date: c.date,
						patente: c.patente,
						country: c.country,
						carMake: c.car_make,
						carModel: c.car_model,
					});
				}
				for (const a of (allAchievements || []).slice(0, 20)) {
					const profile = profileById.get(a.user_id);
					activityEvents.push({
						type: 'achievement',
						userId: a.user_id,
						displayName: getDisplayLabel(profile, a.user_id),
						avatarUrl: profile?.avatar_url || null,
						date: a.unlocked_at,
						achievementId: a.achievement_id,
					});
				}
				activityEvents.sort((a, b) => (Date.parse(b.date) || 0) - (Date.parse(a.date) || 0));
			}

			return jsonResponse(
				{
					ok: true,
					group: {
						id: group.id,
						name: group.name,
						inviteCode: group.invite_code,
						createdBy: group.created_by,
						createdAt: group.created_at,
						role: membership.role,
					},
					leaderboard,
					activity: activityEvents.slice(0, 5),
					pendingInvites: (pendingInvites || []).map((i) => ({
						id: i.id,
						email: i.email_lower,
						createdAt: i.created_at,
					})),
				},
				200,
				request
			);
		}

		// --- Groups: invite user by email ---
		const groupInviteMatch = /^\/api\/groups\/([^/]+)\/invite$/.exec(pathname);
		if (groupInviteMatch && request.method === 'POST') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const groupId = decodeURIComponent(groupInviteMatch[1]);
			const membership = await env.PATENTES_DB.prepare(
				'SELECT role FROM group_members WHERE group_id = ? AND user_id = ?'
			)
				.bind(groupId, auth.user.id)
				.first<{ role: string }>();

			if (!membership) {
				return errorResponse('No pertenecés a este grupo', 403, request);
			}

			const group = await env.PATENTES_DB.prepare('SELECT * FROM groups WHERE id = ?')
				.bind(groupId)
				.first<GroupRow>();
			if (!group) {
				return errorResponse('Grupo no encontrado', 404, request);
			}

			const body = (await request.json().catch(() => null)) as { email?: unknown } | null;
			const emailLower = typeof body?.email === 'string' ? normalizeEmail(body.email) : '';
			if (!isValidEmail(emailLower)) {
				return errorResponse('Ingresá un email válido', 400, request);
			}

			const nowIso = new Date().toISOString();
			const existingProfile = await env.PATENTES_DB.prepare(
				'SELECT user_id, email, display_name FROM user_profiles WHERE email = ?'
			)
				.bind(emailLower)
				.first<{ user_id: string; email: string; display_name: string | null }>();

			if (existingProfile) {
				const already = await env.PATENTES_DB.prepare(
					'SELECT user_id FROM group_members WHERE group_id = ? AND user_id = ?'
				)
					.bind(groupId, existingProfile.user_id)
					.first<{ user_id: string }>();

				if (already) {
					return jsonResponse(
						{
							ok: true,
							status: 'already_member',
							email: emailLower,
							groupName: group.name,
							inviteCode: group.invite_code,
						},
						200,
						request
					);
				}

				await env.PATENTES_DB.batch([
					env.PATENTES_DB.prepare(
						`INSERT OR IGNORE INTO group_members (group_id, user_id, role, joined_at)
						 VALUES (?, ?, 'member', ?)`
					).bind(groupId, existingProfile.user_id, nowIso),
					env.PATENTES_DB.prepare(
						`UPDATE group_invites SET status = 'accepted', accepted_at = ?
						 WHERE group_id = ? AND email_lower = ?`
					).bind(nowIso, groupId, emailLower),
				]);

				return jsonResponse(
					{
						ok: true,
						status: 'added',
						email: emailLower,
						displayName: existingProfile.display_name || emailLower.split('@')[0],
						groupName: group.name,
						inviteCode: group.invite_code,
					},
					200,
					request
				);
			}

			// User doesn't have a synced SSO account yet -> save as pending invite
			const existingInvite = await env.PATENTES_DB.prepare(
				'SELECT id, status FROM group_invites WHERE group_id = ? AND email_lower = ?'
			)
				.bind(groupId, emailLower)
				.first<Pick<GroupInviteRow, 'id' | 'status'>>();

			const inviteId = existingInvite?.id || crypto.randomUUID();
			await env.PATENTES_DB.prepare(
				`INSERT INTO group_invites (id, group_id, email_lower, invited_by, status, created_at, accepted_at)
				 VALUES (?, ?, ?, ?, 'pending', ?, NULL)
				 ON CONFLICT(group_id, email_lower) DO UPDATE SET
				   status = 'pending',
				   invited_by = excluded.invited_by,
				   created_at = excluded.created_at,
				   accepted_at = NULL`
			)
				.bind(inviteId, groupId, emailLower, auth.user.id, nowIso)
				.run();

			return jsonResponse(
				{
					ok: true,
					status: 'pending',
					inviteId,
					email: emailLower,
					groupName: group.name,
					inviteCode: group.invite_code,
				},
				200,
				request
			);
		}

		// --- Groups: cancel pending invite ---
		const cancelInviteMatch = /^\/api\/groups\/([^/]+)\/invites\/([^/]+)$/.exec(pathname);
		if (cancelInviteMatch && request.method === 'DELETE') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const groupId = decodeURIComponent(cancelInviteMatch[1]);
			const inviteId = decodeURIComponent(cancelInviteMatch[2]);

			const membership = await env.PATENTES_DB.prepare(
				'SELECT role FROM group_members WHERE group_id = ? AND user_id = ?'
			)
				.bind(groupId, auth.user.id)
				.first<{ role: string }>();
			if (!membership) {
				return errorResponse('No pertenecés a este grupo', 403, request);
			}

			await env.PATENTES_DB.prepare(
				'DELETE FROM group_invites WHERE id = ? AND group_id = ?'
			)
				.bind(inviteId, groupId)
				.run();

			return jsonResponse({ ok: true }, 200, request);
		}

		// --- Groups: leave (deletes group if empty) ---
		const leaveGroupMatch = /^\/api\/groups\/([^/]+)\/leave$/.exec(pathname);
		if (leaveGroupMatch && request.method === 'DELETE') {
			const auth = await requireAuth(request, env);
			if ('response' in auth) return auth.response;

			const groupId = decodeURIComponent(leaveGroupMatch[1]);
			await env.PATENTES_DB.prepare(
				'DELETE FROM group_members WHERE group_id = ? AND user_id = ?'
			)
				.bind(groupId, auth.user.id)
				.run();

			const remaining = await env.PATENTES_DB.prepare(
				'SELECT COUNT(*) AS cnt FROM group_members WHERE group_id = ?'
			)
				.bind(groupId)
				.first<{ cnt: number }>();

			if (!remaining || Number(remaining.cnt) === 0) {
				await env.PATENTES_DB.batch([
					env.PATENTES_DB.prepare('DELETE FROM group_invites WHERE group_id = ?').bind(groupId),
					env.PATENTES_DB.prepare('DELETE FROM groups WHERE id = ?').bind(groupId),
				]);
			}

			return jsonResponse({ ok: true }, 200, request);
		}

		return errorResponse('Not Found', 404, request);
	},
};
