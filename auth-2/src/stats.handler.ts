import { errorResponse, jsonResponse } from './http';
import { authenticateRequest } from './session.helper';

export type AuthEventType =
	| 'register'
	| 'sso_session'
	| 'oauth_grant'
	| 'token_refresh';

export type StatsRange = '7d' | '30d' | '90d' | '12m';

export async function recordAuthEvent(
	env: Env,
	params: {
		userId: string;
		eventType: AuthEventType;
		appId?: string | null;
	}
): Promise<void> {
	try {
		const now = Math.floor(Date.now() / 1000);
		await env.USERS_DB.prepare(
			'INSERT INTO auth_events (user_id, event_type, app_id, created_at) VALUES (?, ?, ?, ?)'
		)
			.bind(params.userId, params.eventType, params.appId || null, now)
			.run();
	} catch (err) {
		console.warn(
			JSON.stringify({
				event: 'auth_event_write_failed',
				eventType: params.eventType,
				message: err instanceof Error ? err.message : String(err),
			})
		);
	}
}

function parseRange(raw: string | null): { range: StatsRange; days: number } {
	switch (raw) {
		case '7d':
			return { range: '7d', days: 7 };
		case '90d':
			return { range: '90d', days: 90 };
		case '12m':
			return { range: '12m', days: 365 };
		case '30d':
		default:
			return { range: '30d', days: 30 };
	}
}

function isoDayUtc(unixSeconds: number): string {
	return new Date(unixSeconds * 1000).toISOString().slice(0, 10);
}

function isoMonthUtc(unixSeconds: number): string {
	return new Date(unixSeconds * 1000).toISOString().slice(0, 7);
}

function buildDayKeys(days: number, nowSec: number): string[] {
	const keys: string[] = [];
	const todayUtc = new Date(nowSec * 1000);
	todayUtc.setUTCHours(0, 0, 0, 0);
	for (let i = days - 1; i >= 0; i--) {
		const d = new Date(todayUtc.getTime() - i * 86400 * 1000);
		keys.push(d.toISOString().slice(0, 10));
	}
	return keys;
}

function buildMonthKeys(months: number, nowSec: number): string[] {
	const keys: string[] = [];
	const now = new Date(nowSec * 1000);
	for (let i = months - 1; i >= 0; i--) {
		const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
		keys.push(d.toISOString().slice(0, 7));
	}
	return keys;
}

export async function handleStatsRoute(
	request: Request,
	env: Env,
	pathname: string
): Promise<Response> {
	const auth = await authenticateRequest(request, env, { requireAdmin: true });
	if (!auth) {
		return errorResponse('Admin access required', 401, request);
	}

	const subPath = pathname.replace(/^\/api\/stats/, '') || '/';
	if ((subPath !== '/' && subPath !== '') || request.method !== 'GET') {
		return errorResponse('Not Found', 404, request);
	}

	const url = new URL(request.url);
	const { range, days } = parseRange(url.searchParams.get('range'));
	const now = Math.floor(Date.now() / 1000);
	const dayStartUtc = Math.floor(
		Date.UTC(
			new Date(now * 1000).getUTCFullYear(),
			new Date(now * 1000).getUTCMonth(),
			new Date(now * 1000).getUTCDate()
		) / 1000
	);
	const rangeStart = dayStartUtc - (days - 1) * 86400;
	const thirtyDaysAgo = now - 30 * 86400;
	const twelveMonthsStart = Math.floor(
		Date.UTC(
			new Date(now * 1000).getUTCFullYear(),
			new Date(now * 1000).getUTCMonth() - 11,
			1
		) / 1000
	);

	const [
		userTotals,
		passkeyUsersRow,
		activeSessionsRow,
		appsRows,
		dauTodayRow,
		mau30dRow,
		dailyEventsRes,
		dailyNewUsersRes,
		monthlyEventsRes,
		monthlyNewUsersRes,
		appEventsRes,
		appSessionsRes,
	] = await Promise.all([
		env.USERS_DB.prepare(
			`SELECT
				COUNT(*) AS total_users,
				SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS new_users_30d,
				SUM(CASE WHEN email_verified = 1 THEN 1 ELSE 0 END) AS verified_users,
				SUM(CASE WHEN is_disabled = 1 THEN 1 ELSE 0 END) AS disabled_users,
				SUM(CASE WHEN totp_enabled = 1 THEN 1 ELSE 0 END) AS totp_enabled_users,
				SUM(CASE WHEN google_id IS NOT NULL THEN 1 ELSE 0 END) AS google_users,
				SUM(CASE WHEN password IS NOT NULL THEN 1 ELSE 0 END) AS password_users
			 FROM users`
		)
			.bind(thirtyDaysAgo)
			.first<{
				total_users: number;
				new_users_30d: number;
				verified_users: number;
				disabled_users: number;
				totp_enabled_users: number;
				google_users: number;
				password_users: number;
			}>(),

		env.USERS_DB.prepare('SELECT COUNT(DISTINCT user_id) AS cnt FROM passkeys').first<{
			cnt: number;
		}>(),

		env.USERS_DB.prepare(
			'SELECT COUNT(*) AS cnt FROM tokens WHERE revoked = 0 AND expires_at > ?'
		)
			.bind(now)
			.first<{ cnt: number }>(),

		env.USERS_DB.prepare('SELECT id, title, is_active FROM apps ORDER BY title ASC').all<{
			id: string;
			title: string;
			is_active: number;
		}>(),

		env.USERS_DB.prepare(
			`SELECT COUNT(DISTINCT user_id) AS cnt FROM auth_events
			 WHERE created_at >= ? AND event_type IN ('sso_session', 'oauth_grant', 'token_refresh')`
		)
			.bind(dayStartUtc)
			.first<{ cnt: number }>(),

		env.USERS_DB.prepare(
			`SELECT COUNT(DISTINCT user_id) AS cnt FROM auth_events
			 WHERE created_at >= ? AND event_type IN ('sso_session', 'oauth_grant', 'token_refresh')`
		)
			.bind(thirtyDaysAgo)
			.first<{ cnt: number }>(),

		env.USERS_DB.prepare(
			`SELECT
				strftime('%Y-%m-%d', created_at, 'unixepoch') AS day,
				COUNT(DISTINCT CASE WHEN event_type IN ('sso_session', 'oauth_grant', 'token_refresh') THEN user_id END) AS active_users,
				SUM(CASE WHEN event_type IN ('sso_session', 'oauth_grant') THEN 1 ELSE 0 END) AS logins,
				SUM(CASE WHEN event_type = 'token_refresh' THEN 1 ELSE 0 END) AS refreshes
			 FROM auth_events
			 WHERE created_at >= ?
			 GROUP BY day
			 ORDER BY day ASC`
		)
			.bind(rangeStart)
			.all<{
				day: string;
				active_users: number;
				logins: number;
				refreshes: number;
			}>(),

		env.USERS_DB.prepare(
			`SELECT
				strftime('%Y-%m-%d', created_at, 'unixepoch') AS day,
				COUNT(*) AS new_users
			 FROM users
			 WHERE created_at >= ?
			 GROUP BY day`
		)
			.bind(rangeStart)
			.all<{ day: string; new_users: number }>(),

		env.USERS_DB.prepare(
			`SELECT
				strftime('%Y-%m', created_at, 'unixepoch') AS month,
				COUNT(DISTINCT CASE WHEN event_type IN ('sso_session', 'oauth_grant', 'token_refresh') THEN user_id END) AS active_users,
				SUM(CASE WHEN event_type IN ('sso_session', 'oauth_grant', 'token_refresh') THEN 1 ELSE 0 END) AS events
			 FROM auth_events
			 WHERE created_at >= ?
			 GROUP BY month
			 ORDER BY month ASC`
		)
			.bind(twelveMonthsStart)
			.all<{ month: string; active_users: number; events: number }>(),

		env.USERS_DB.prepare(
			`SELECT
				strftime('%Y-%m', created_at, 'unixepoch') AS month,
				COUNT(*) AS new_users
			 FROM users
			 WHERE created_at >= ?
			 GROUP BY month`
		)
			.bind(twelveMonthsStart)
			.all<{ month: string; new_users: number }>(),

		env.USERS_DB.prepare(
			`SELECT
				COALESCE(app_id, 'sso') AS app_id,
				COUNT(DISTINCT user_id) AS unique_users,
				SUM(CASE WHEN event_type IN ('oauth_grant', 'sso_session') THEN 1 ELSE 0 END) AS grants,
				SUM(CASE WHEN event_type = 'token_refresh' THEN 1 ELSE 0 END) AS refreshes
			 FROM auth_events
			 WHERE created_at >= ? AND event_type IN ('oauth_grant', 'sso_session', 'token_refresh')
			 GROUP BY COALESCE(app_id, 'sso')`
		)
			.bind(rangeStart)
			.all<{
				app_id: string;
				unique_users: number;
				grants: number;
				refreshes: number;
			}>(),

		env.USERS_DB.prepare(
			`SELECT
				COALESCE(app_id, 'sso') AS app_id,
				COUNT(*) AS active_sessions
			 FROM tokens
			 WHERE revoked = 0 AND expires_at > ?
			 GROUP BY COALESCE(app_id, 'sso')`
		)
			.bind(now)
			.all<{ app_id: string; active_sessions: number }>(),
	]);

	// Fill daily series with zeros for continuous charts
	const dailyEvMap = new Map(
		(dailyEventsRes.results ?? []).map((r) => [r.day, r])
	);
	const dailyNewMap = new Map(
		(dailyNewUsersRes.results ?? []).map((r) => [r.day, r.new_users])
	);
	const daily = buildDayKeys(days, now).map((day) => {
		const ev = dailyEvMap.get(day);
		return {
			day,
			activeUsers: Number(ev?.active_users ?? 0),
			logins: Number(ev?.logins ?? 0),
			refreshes: Number(ev?.refreshes ?? 0),
			newUsers: Number(dailyNewMap.get(day) ?? 0),
		};
	});

	// Fill monthly series (last 12 months)
	const monthlyEvMap = new Map(
		(monthlyEventsRes.results ?? []).map((r) => [r.month, r])
	);
	const monthlyNewMap = new Map(
		(monthlyNewUsersRes.results ?? []).map((r) => [r.month, r.new_users])
	);
	const monthly = buildMonthKeys(12, now).map((month) => {
		const ev = monthlyEvMap.get(month);
		return {
			month,
			activeUsers: Number(ev?.active_users ?? 0),
			newUsers: Number(monthlyNewMap.get(month) ?? 0),
			events: Number(ev?.events ?? 0),
		};
	});

	// Merge app metadata with usage & active sessions
	const appsMap = new Map((appsRows.results ?? []).map((a) => [a.id, a]));
	const appEventsMap = new Map(
		(appEventsRes.results ?? []).map((r) => [r.app_id, r])
	);
	const appSessionsMap = new Map(
		(appSessionsRes.results ?? []).map((r) => [r.app_id, Number(r.active_sessions)])
	);

	const allAppIds = new Set<string>([
		...appsMap.keys(),
		...appEventsMap.keys(),
		...appSessionsMap.keys(),
	]);

	const byApp = Array.from(allAppIds)
		.map((appId) => {
			const meta = appsMap.get(appId);
			const ev = appEventsMap.get(appId);
			const activeSessions = appSessionsMap.get(appId) ?? 0;
			const grants = Number(ev?.grants ?? 0);
			const refreshes = Number(ev?.refreshes ?? 0);
			const uniqueUsers = Number(ev?.unique_users ?? 0);
			return {
				appId,
				title:
					meta?.title ??
					(appId === 'sso' ? 'SSO / Centro de Cuentas' : appId),
				isActive: meta ? meta.is_active === 1 : true,
				activeSessions,
				uniqueUsers,
				grants,
				refreshes,
			};
		})
		.filter((a) => a.grants > 0 || a.refreshes > 0 || a.activeSessions > 0 || a.isActive)
		.sort(
			(a, b) =>
				b.grants + b.refreshes + b.activeSessions -
				(a.grants + a.refreshes + a.activeSessions)
		);

	const eventsInRange = daily.reduce((sum, d) => sum + d.logins, 0);
	const totalUsers = Number(userTotals?.total_users ?? 0);
	const activeAppsCount = (appsRows.results ?? []).filter(
		(a) => a.is_active === 1
	).length;

	return jsonResponse(
		{
			range,
			generatedAt: now,
			today: isoDayUtc(now),
			currentMonth: isoMonthUtc(now),
			summary: {
				totalUsers,
				newUsers30d: Number(userTotals?.new_users_30d ?? 0),
				verifiedUsers: Number(userTotals?.verified_users ?? 0),
				disabledUsers: Number(userTotals?.disabled_users ?? 0),
				totpEnabledUsers: Number(userTotals?.totp_enabled_users ?? 0),
				passkeyUsers: Number(passkeyUsersRow?.cnt ?? 0),
				googleUsers: Number(userTotals?.google_users ?? 0),
				passwordUsers: Number(userTotals?.password_users ?? 0),
				activeSessionsNow: Number(activeSessionsRow?.cnt ?? 0),
				activeAppsCount,
				dauToday: Number(dauTodayRow?.cnt ?? 0),
				mau30d: Number(mau30dRow?.cnt ?? 0),
				eventsInRange,
			},
			daily,
			monthly,
			byApp,
			authMethods: {
				google: Number(userTotals?.google_users ?? 0),
				password: Number(userTotals?.password_users ?? 0),
				passkey: Number(passkeyUsersRow?.cnt ?? 0),
				totpEnabled: Number(userTotals?.totp_enabled_users ?? 0),
				verified: Number(userTotals?.verified_users ?? 0),
				totalUsers,
			},
		},
		200,
		request
	);
}
