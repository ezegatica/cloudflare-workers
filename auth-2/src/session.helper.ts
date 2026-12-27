import {
	randomToken,
	sha256Hex,
	signAccessToken,
	timingSafeEqual,
	toPublicUser,
	verifyRS256Token,
} from './crypto';
import {
	assertSameOriginOrAllowed,
	getBearerToken,
	isAllowedOrigin,
	isSafeHttpUrl,
	parseCookies,
} from './http';
import { recordAuthEvent } from './stats.handler';
import type { AppEnvironmentRow, AppRow, PublicAppConfig, UserRow } from './types';
import { parseAllowedRedirectUrls, toPublicApp } from './types';

export const SSO_COOKIE_NAME = 'sso_session';
export const SESSION_TTL_SECONDS = 90 * 24 * 3600; // 90 days
export const AUTH_CODE_TTL_SECONDS = 60;

export async function getAppRow(env: Env, appId: string): Promise<AppRow | null> {
	return env.USERS_DB.prepare('SELECT * FROM apps WHERE id = ? AND is_active = 1')
		.bind(appId)
		.first<AppRow>();
}

export async function getAppEnvironments(
	env: Env,
	appId: string
): Promise<AppEnvironmentRow[]> {
	const { results } = await env.USERS_DB.prepare(
		'SELECT * FROM app_environments WHERE app_id = ? ORDER BY is_default DESC, name ASC'
	)
		.bind(appId)
		.all<AppEnvironmentRow>();
	return results || [];
}

export async function buildPublicApp(
	env: Env,
	row: AppRow,
	environment?: string | null
): Promise<PublicAppConfig> {
	const envs = await getAppEnvironments(env, row.id);
	return toPublicApp(row, envs, environment);
}

export async function getAppConfig(
	env: Env,
	appId: string,
	environment?: string | null
): Promise<PublicAppConfig | null> {
	const row = await getAppRow(env, appId);
	return row ? buildPublicApp(env, row, environment) : null;
}

export async function resolveRedirectUri(
	env: Env,
	app: AppRow,
	requestedUri?: string | null,
	environment?: string | null
): Promise<string | null> {
	const envs = await getAppEnvironments(env, app.id);
	const matchedEnv =
		(environment ? envs.find((e) => e.name === environment) : undefined) ||
		envs.find((e) => e.is_default === 1) ||
		envs[0];

	if (!requestedUri) {
		return matchedEnv?.redirect_url || app.redirect_url;
	}

	const allowed = new Set<string>(parseAllowedRedirectUrls(app.allowed_redirect_urls, app.redirect_url));
	for (const e of envs) allowed.add(e.redirect_url);
	if (!allowed.has(requestedUri) || !isSafeHttpUrl(requestedUri)) return null;
	return requestedUri;
}

export async function getUserById(env: Env, userId: string): Promise<UserRow | null> {
	return env.USERS_DB.prepare('SELECT * FROM users WHERE id = ?')
		.bind(userId)
		.first<UserRow>();
}

export async function isEmailWhitelistedForApp(
	env: Env,
	appId: string,
	email: string
): Promise<boolean> {
	const row = await env.USERS_DB.prepare(
		'SELECT 1 AS ok FROM app_whitelist WHERE app_id = ? AND LOWER(email) = LOWER(?)'
	)
		.bind(appId, email.trim())
		.first<{ ok: number }>();
	return Boolean(row);
}

export async function isUserInAppGroups(
	env: Env,
	appId: string,
	userId: string,
	envName?: string
): Promise<boolean> {
	const row = envName
		? await env.USERS_DB.prepare(
				`SELECT 1 AS ok
				 FROM app_group_whitelist agw
				 JOIN user_group_members ugm ON ugm.group_id = agw.group_id
				 WHERE agw.app_id = ?
				   AND ugm.user_id = ?
				   AND (agw.env_name = '*' OR agw.env_name = ?)
				 LIMIT 1`
			)
				.bind(appId, userId, envName)
				.first<{ ok: number }>()
		: await env.USERS_DB.prepare(
				`SELECT 1 AS ok
				 FROM app_group_whitelist agw
				 JOIN user_group_members ugm ON ugm.group_id = agw.group_id
				 WHERE agw.app_id = ?
				   AND ugm.user_id = ?
				   AND agw.env_name = '*'
				 LIMIT 1`
			)
				.bind(appId, userId)
				.first<{ ok: number }>();
	return Boolean(row);
}

export async function canUserAccessEnvironment(
	env: Env,
	user: UserRow,
	app: AppRow,
	targetEnv?: AppEnvironmentRow
): Promise<{ allowed: boolean; reason?: 'ADMIN_REQUIRED' | 'WHITELIST_REQUIRED' }> {
	if (user.role === 'admin') {
		return { allowed: true };
	}
	if (app.admin_only === 1) {
		return { allowed: false, reason: 'ADMIN_REQUIRED' };
	}
	if (app.whitelist_only === 1 || targetEnv?.whitelist_only === 1) {
		const emailOk = await isEmailWhitelistedForApp(env, app.id, user.email);
		if (emailOk) {
			return { allowed: true };
		}
		const groupOk = await isUserInAppGroups(env, app.id, user.id, targetEnv?.name);
		if (groupOk) {
			return { allowed: true };
		}
		return { allowed: false, reason: 'WHITELIST_REQUIRED' };
	}
	return { allowed: true };
}

export async function canUserAccessApp(
	env: Env,
	user: UserRow,
	app: AppRow,
	environmentName?: string | null
): Promise<{ allowed: boolean; reason?: 'ADMIN_REQUIRED' | 'WHITELIST_REQUIRED' }> {
	if (user.role === 'admin') {
		return { allowed: true };
	}
	if (app.admin_only === 1) {
		return { allowed: false, reason: 'ADMIN_REQUIRED' };
	}
	const envs = await getAppEnvironments(env, app.id);
	const targetEnv =
		(environmentName ? envs.find((e) => e.name === environmentName) : undefined) ||
		envs.find((e) => e.is_default === 1) ||
		envs[0];
	return canUserAccessEnvironment(env, user, app, targetEnv);
}

export async function getAccessibleAppsForUser(
	env: Env,
	user: UserRow
): Promise<PublicAppConfig[]> {
	const { results } = await env.USERS_DB.prepare(
		'SELECT * FROM apps WHERE is_active = 1 ORDER BY title ASC'
	).all<AppRow>();

	const accessible: PublicAppConfig[] = [];
	for (const app of results || []) {
		if (user.role === 'admin') {
			accessible.push(await buildPublicApp(env, app));
			continue;
		}
		if (app.admin_only === 1) {
			continue;
		}
		const envs = await getAppEnvironments(env, app.id);
		if (envs.length === 0) {
			const check = await canUserAccessEnvironment(env, user, app, undefined);
			if (check.allowed) {
				accessible.push(toPublicApp(app, []));
			}
			continue;
		}
		const allowedEnvs: AppEnvironmentRow[] = [];
		for (const e of envs) {
			const check = await canUserAccessEnvironment(env, user, app, e);
			if (check.allowed) {
				allowedEnvs.push(e);
			}
		}
		if (allowedEnvs.length > 0) {
			accessible.push(toPublicApp(app, allowedEnvs));
		}
	}
	return accessible;
}

export async function getUserByEmail(env: Env, email: string): Promise<UserRow | null> {
	return env.USERS_DB.prepare('SELECT * FROM users WHERE LOWER(email) = LOWER(?)')
		.bind(email.trim())
		.first<UserRow>();
}

export async function createSessionToken(
	env: Env,
	user: UserRow,
	type: 'sso_session' | 'refresh',
	userAgent?: string | null,
	meta?: { appId?: string | null; parentJti?: string | null }
): Promise<{ token: string; jti: string; expiresAt: number }> {
	const jti = crypto.randomUUID();
	const now = Math.floor(Date.now() / 1000);
	const expiresAt = now + SESSION_TTL_SECONDS;
	const publicUser = await toPublicUser(user);

	await env.USERS_DB.prepare(
		'INSERT INTO tokens (jti, user_id, expires_at, revoked, type, user_agent, app_id, parent_jti, created_at) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)'
	)
		.bind(
			jti,
			user.id,
			expiresAt,
			type,
			userAgent || null,
			meta?.appId || null,
			meta?.parentJti || null,
			now
		)
		.run();

	await recordAuthEvent(env, {
		userId: user.id,
		eventType: type === 'sso_session' ? 'sso_session' : 'token_refresh',
		appId: meta?.appId || null,
	});

	if (type === 'sso_session') {
		const jwt = await signAccessToken(env, publicUser, jti, '90d');
		return { token: jwt, jti, expiresAt };
	}

	// Opaque refresh token formatted as `<jti>.<secret>` so lookup is O(1) by primary key
	const secret = randomToken(32);
	const secretHash = await sha256Hex(secret);
	await env.USERS_KV.put(`rt_hash:${jti}`, secretHash, {
		expirationTtl: SESSION_TTL_SECONDS,
	});
	return { token: `${jti}.${secret}`, jti, expiresAt };
}

export async function createAuthCodeRedirect(params: {
	env: Env;
	user: UserRow;
	app: AppRow;
	redirectUri: string;
	state?: string | null;
	codeChallenge?: string | null;
	codeChallengeMethod?: string | null;
	ssoJti?: string | null;
}): Promise<string> {
	const code = randomToken(32);
	const codeHash = await sha256Hex(code);
	const expiresAt = Math.floor(Date.now() / 1000) + AUTH_CODE_TTL_SECONDS;

	await params.env.USERS_DB.prepare(
		'INSERT INTO auth_codes (code_hash, user_id, app_id, redirect_uri, code_challenge, code_challenge_method, sso_jti, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
	)
		.bind(
			codeHash,
			params.user.id,
			params.app.id,
			params.redirectUri,
			params.codeChallenge || null,
			params.codeChallengeMethod || null,
			params.ssoJti || null,
			expiresAt
		)
		.run();

	await recordAuthEvent(params.env, {
		userId: params.user.id,
		eventType: 'oauth_grant',
		appId: params.app.id,
	});

	const url = new URL(params.redirectUri);
	url.searchParams.set('code', code);
	if (params.state) url.searchParams.set('state', params.state);
	return url.toString();
}

export async function verifySessionJwt(
	env: Env,
	token: string,
	options: { checkRevocation?: boolean; requiredApp?: string } = {}
): Promise<{ valid: boolean; user?: UserRow; jti?: string }> {
	const res = await verifyRS256Token(env, token);
	if (!res.valid || !res.payload?.sub) return { valid: false };

	const userId = String(res.payload.sub);
	const jti = typeof res.payload.jti === 'string' ? res.payload.jti : undefined;
	const now = Math.floor(Date.now() / 1000);

	if (options.checkRevocation && jti) {
		const row = await env.USERS_DB.prepare(
			'SELECT revoked, expires_at, parent_jti FROM tokens WHERE jti = ?'
		)
			.bind(jti)
			.first<{ revoked: number; expires_at: number; parent_jti: string | null }>();
		if (!row || row.revoked === 1 || row.expires_at < now) {
			return { valid: false };
		}
		if (row.parent_jti) {
			const parent = await env.USERS_DB.prepare(
				'SELECT revoked, expires_at FROM tokens WHERE jti = ?'
			)
				.bind(row.parent_jti)
				.first<{ revoked: number; expires_at: number }>();
			if (!parent || parent.revoked === 1 || parent.expires_at < now) {
				return { valid: false };
			}
		}
	}

	const user = await getUserById(env, userId);
	if (!user || user.is_disabled === 1) return { valid: false };

	if (options.requiredApp) {
		const app = await getAppRow(env, options.requiredApp);
		if (!app) return { valid: false };
		const access = await canUserAccessApp(env, user, app);
		if (!access.allowed) {
			return { valid: false };
		}
	}

	return { valid: true, user, jti };
}

export async function verifyApiKey(
	env: Env,
	rawKey: string,
	options: { requireAdmin?: boolean; requiredApp?: string } = {}
): Promise<{ valid: boolean; user?: UserRow }> {
	if (!rawKey.startsWith('gati_ak_')) return { valid: false };
	const dotIdx = rawKey.indexOf('.');
	if (dotIdx === -1) return { valid: false };
	const id = rawKey.slice('gati_ak_'.length, dotIdx);
	const secret = rawKey.slice(dotIdx + 1);
	if (!id || !secret) return { valid: false };

	const row = await env.USERS_DB.prepare(
		'SELECT id, user_id, key_hash, scopes, expires_at, revoked FROM api_keys WHERE id = ? AND revoked = 0'
	)
		.bind(id)
		.first<{
			id: string;
			user_id: string;
			key_hash: string;
			scopes: string;
			expires_at: number | null;
			revoked: number;
		}>();

	if (!row) return { valid: false };
	const now = Math.floor(Date.now() / 1000);
	if (row.expires_at !== null && row.expires_at < now) return { valid: false };
	if (!timingSafeEqual(await sha256Hex(secret), row.key_hash)) return { valid: false };

	const user = await getUserById(env, row.user_id);
	if (!user || user.is_disabled === 1) return { valid: false };
	if (options.requireAdmin && user.role !== 'admin') return { valid: false };

	if (options.requiredApp) {
		const app = await getAppRow(env, options.requiredApp);
		if (!app) return { valid: false };
		const access = await canUserAccessApp(env, user, app);
		if (!access.allowed) return { valid: false };
	}

	await env.USERS_DB.prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?')
		.bind(now, row.id)
		.run();

	return { valid: true, user };
}

export async function authenticateRequest(
	request: Request,
	env: Env,
	options: { requireAdmin?: boolean } = {}
): Promise<{ user: UserRow; jti?: string } | null> {
	const bearer = getBearerToken(request);
	if (bearer && bearer.startsWith('gati_ak_')) {
		const res = await verifyApiKey(env, bearer, { requireAdmin: options.requireAdmin });
		if (!res.valid || !res.user) return null;
		return { user: res.user };
	}

	const cookies = parseCookies(request);
	const token = bearer || cookies[SSO_COOKIE_NAME] || cookies['access_token'];
	if (!token) return null;

	if (!bearer && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) {
		if (!assertSameOriginOrAllowed(request)) {
			return null;
		}
	}

	// Enforce DB revocation for cookie sessions and all admin requests
	const checkRevocation = !bearer || Boolean(options.requireAdmin);
	const verified = await verifySessionJwt(env, token, { checkRevocation });
	if (!verified.valid || !verified.user) return null;
	if (options.requireAdmin && verified.user.role !== 'admin') return null;

	return { user: verified.user, jti: verified.jti };
}

export function getOriginForWebAuthn(request: Request, env: Env): string {
	const reqOrigin = request.headers.get('Origin');
	if (reqOrigin) {
		try {
			if (isAllowedOrigin(reqOrigin) || new URL(request.url).origin === reqOrigin) {
				return reqOrigin;
			}
		} catch {
			// fall back to configured origin
		}
	}
	if (env.SSO_ORIGIN) return env.SSO_ORIGIN.replace(/\/$/, '');
	return new URL(request.url).origin;
}

export function getRpId(request: Request, env: Env): string {
	if (env.RP_ID) return env.RP_ID;
	const host = new URL(request.url).hostname;
	return host || 'localhost';
}
