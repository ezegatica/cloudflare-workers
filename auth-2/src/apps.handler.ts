import { errorResponse, isSafeHttpUrl, jsonResponse } from './http';
import { authenticateRequest, buildPublicApp, getAppEnvironments } from './session.helper';
import type { AppRow } from './types';

function isValidHexColor(val: unknown): val is string {
	return typeof val === 'string' && /^#[0-9a-fA-F]{6}$/.test(val.trim());
}

function sanitizeAllowedUrls(input: unknown, fallbackPrimary: string): string {
	const set = new Set<string>([fallbackPrimary]);
	if (Array.isArray(input)) {
		for (const raw of input) {
			if (typeof raw === 'string') {
				const trimmed = raw.trim();
				if (isSafeHttpUrl(trimmed)) {
					set.add(trimmed);
				}
			}
		}
	}
	return JSON.stringify(Array.from(set));
}

interface EnvInput {
	name: string;
	redirectUrl: string;
	appUrl?: string;
	loginUrl?: string | null;
	isDefault?: boolean;
	whitelistOnly?: boolean;
}

function sanitizeOptionalUrl(raw: unknown): string | null {
	if (typeof raw !== 'string') return null;
	const trimmed = raw.trim();
	if (!trimmed || !isSafeHttpUrl(trimmed)) return null;
	return new URL(trimmed).toString();
}

function normalizeEnvironments(
	raw: unknown,
	fallbackRedirectUrl: string,
	fallbackAppUrl: string
): EnvInput[] {
	const list: EnvInput[] = [];
	if (Array.isArray(raw)) {
		for (const item of raw) {
			if (!item || typeof item !== 'object') continue;
			const r = item as Record<string, unknown>;
			const name = typeof r.name === 'string' ? r.name.trim().toLowerCase() : '';
			const redirectUrl = typeof r.redirectUrl === 'string' ? r.redirectUrl.trim() : '';
			if (!/^[a-z0-9-]+$/.test(name) || !isSafeHttpUrl(redirectUrl)) continue;
			const parsed = new URL(redirectUrl);
			const candidateAppUrl =
				typeof r.appUrl === 'string' && r.appUrl.trim() && isSafeHttpUrl(r.appUrl.trim())
					? r.appUrl.trim()
					: parsed.origin;
			list.push({
				name,
				redirectUrl,
				appUrl: candidateAppUrl,
				loginUrl: sanitizeOptionalUrl(r.loginUrl),
				isDefault: Boolean(r.isDefault),
				whitelistOnly: Boolean(r.whitelistOnly),
			});
		}
	}
	if (list.length === 0) {
		list.push({
			name: 'production',
			redirectUrl: fallbackRedirectUrl,
			appUrl: fallbackAppUrl,
			loginUrl: null,
			isDefault: true,
			whitelistOnly: false,
		});
	}
	if (!list.some((e) => e.isDefault)) {
		list[0].isDefault = true;
	}
	return list;
}

async function syncAppEnvironments(env: Env, appId: string, envs: EnvInput[]) {
	await env.USERS_DB.prepare('DELETE FROM app_environments WHERE app_id = ?')
		.bind(appId)
		.run();
	for (const e of envs) {
		await env.USERS_DB.prepare(
			'INSERT INTO app_environments (app_id, name, redirect_url, app_url, login_url, is_default, whitelist_only) VALUES (?, ?, ?, ?, ?, ?, ?)'
		)
			.bind(
				appId,
				e.name,
				e.redirectUrl,
				e.appUrl || null,
				e.loginUrl || null,
				e.isDefault ? 1 : 0,
				e.whitelistOnly ? 1 : 0
			)
			.run();
	}
}

async function listAppGroupAssignments(env: Env, appId: string, envName?: string) {
	if (envName) {
		const { results } = await env.USERS_DB.prepare(
			`SELECT g.id, g.name, g.description, agw.env_name
			 FROM app_group_whitelist agw
			 JOIN user_groups g ON g.id = agw.group_id
			 WHERE agw.app_id = ? AND agw.env_name = ?
			 ORDER BY g.name ASC`
		)
			.bind(appId, envName)
			.all<{ id: string; name: string; description: string | null; env_name: string }>();
		return results || [];
	}
	const { results } = await env.USERS_DB.prepare(
		`SELECT g.id, g.name, g.description, agw.env_name
		 FROM app_group_whitelist agw
		 JOIN user_groups g ON g.id = agw.group_id
		 WHERE agw.app_id = ?
		 ORDER BY agw.env_name ASC, g.name ASC`
	)
		.bind(appId)
		.all<{ id: string; name: string; description: string | null; env_name: string }>();
	return results || [];
}

async function listWhitelistEntries(env: Env, appId: string) {
	const { results } = await env.USERS_DB.prepare(
		'SELECT email, added_by, created_at FROM app_whitelist WHERE app_id = ? ORDER BY created_at DESC'
	)
		.bind(appId)
		.all<{ email: string; added_by: string | null; created_at: number }>();
	return (results || []).map((r) => ({
		email: r.email,
		addedBy: r.added_by,
		createdAt: r.created_at,
	}));
}

export async function handleAppsRoute(
	request: Request,
	env: Env,
	pathname: string
): Promise<Response> {
	const url = new URL(request.url);
	const requestedEnv = url.searchParams.get('environment') || url.searchParams.get('env');

	// Public endpoint for login UI theming: GET /api/apps/:id(?environment=...)
	const publicAppMatch = /^\/api\/apps\/([^/]+)\/?$/.exec(pathname);
	if (request.method === 'GET' && publicAppMatch) {
		const id = decodeURIComponent(publicAppMatch[1]);
		if (!id) return errorResponse('Missing app id', 400, request);

		const row = await env.USERS_DB.prepare('SELECT * FROM apps WHERE id = ?')
			.bind(id)
			.first<AppRow>();
		if (!row || row.is_active !== 1) {
			return errorResponse('Application not found', 404, request);
		}
		return jsonResponse(await buildPublicApp(env, row, requestedEnv), 200, request);
	}

	// Admin-only routes below
	const auth = await authenticateRequest(request, env, { requireAdmin: true });
	if (!auth) {
		return errorResponse('Admin access required', 401, request);
	}

	// Whitelist sub-routes: /api/apps/:id/whitelist(/:email)
	const whitelistItemMatch = /^\/api\/apps\/([^/]+)\/whitelist\/([^/]+)\/?$/.exec(pathname);
	if (whitelistItemMatch && request.method === 'DELETE') {
		const appId = decodeURIComponent(whitelistItemMatch[1]);
		const email = decodeURIComponent(whitelistItemMatch[2]).trim().toLowerCase();
		await env.USERS_DB.prepare('DELETE FROM app_whitelist WHERE app_id = ? AND email = ?')
			.bind(appId, email)
			.run();
		return jsonResponse({ deleted: true, email, entries: await listWhitelistEntries(env, appId) }, 200, request);
	}

	const whitelistMatch = /^\/api\/apps\/([^/]+)\/whitelist\/?$/.exec(pathname);
	if (whitelistMatch) {
		const appId = decodeURIComponent(whitelistMatch[1]);
		const appExists = await env.USERS_DB.prepare('SELECT id FROM apps WHERE id = ?')
			.bind(appId)
			.first<{ id: string }>();
		if (!appExists) return errorResponse('App not found', 404, request);

		if (request.method === 'GET') {
			return jsonResponse({ appId, entries: await listWhitelistEntries(env, appId) }, 200, request);
		}

		if (request.method === 'POST') {
			const body = (await request.json().catch(() => null)) as {
				email?: string;
				emails?: string[];
			} | null;
			const rawList = [
				...(body?.email ? [body.email] : []),
				...(Array.isArray(body?.emails) ? body.emails : []),
			];
			const emails = Array.from(
				new Set(
					rawList
						.map((e) => String(e).trim().toLowerCase())
						.filter((e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e))
				)
			);
			if (emails.length === 0) {
				return errorResponse('At least one valid email is required', 400, request);
			}

			const now = Math.floor(Date.now() / 1000);
			for (const email of emails) {
				await env.USERS_DB.prepare(
					'INSERT OR IGNORE INTO app_whitelist (app_id, email, added_by, created_at) VALUES (?, ?, ?, ?)'
				)
					.bind(appId, email, auth.user.email, now)
					.run();
			}
			return jsonResponse(
				{ appId, entries: await listWhitelistEntries(env, appId) },
				201,
				request
			);
		}
		return errorResponse('Method Not Allowed', 405, request);
	}

	// Group whitelist sub-routes:
	// /api/apps/:id/groups (app-wide '*' or ?env=<name>)
	// /api/apps/:id/environments/:env/groups
	const envGroupsMatch = /^\/api\/apps\/([^/]+)\/environments\/([^/]+)\/groups\/?$/.exec(pathname);
	const appGroupsMatch = /^\/api\/apps\/([^/]+)\/groups\/?$/.exec(pathname);
	if (envGroupsMatch || appGroupsMatch) {
		const appId = decodeURIComponent((envGroupsMatch || appGroupsMatch)![1]);
		const app = await env.USERS_DB.prepare('SELECT id FROM apps WHERE id = ?')
			.bind(appId)
			.first<{ id: string }>();
		if (!app) {
			return errorResponse('App not found', 404, request);
		}

		const urlObj = new URL(request.url);
		const targetEnvName = envGroupsMatch
			? decodeURIComponent(envGroupsMatch[2]).trim().toLowerCase()
			: urlObj.searchParams.get('env')?.trim().toLowerCase() || undefined;

		if (request.method === 'GET') {
			const groups = await listAppGroupAssignments(env, appId, targetEnvName);
			return jsonResponse(
				{
					appId,
					envName: targetEnvName ?? null,
					groups: groups.map((g) => ({
						id: g.id,
						name: g.name,
						description: g.description,
						envName: g.env_name,
					})),
				},
				200,
				request
			);
		}

		if (request.method === 'PUT') {
			const body = (await request.json().catch(() => null)) as {
				groupIds?: unknown;
				envName?: string;
			} | null;
			const resolvedEnv = targetEnvName || body?.envName?.trim().toLowerCase() || '*';
			const rawIds = Array.isArray(body?.groupIds) ? body.groupIds : [];
			const groupIds = Array.from(
				new Set(
					rawIds
						.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
						.map((v) => v.trim())
				)
			);

			await env.USERS_DB.prepare(
				'DELETE FROM app_group_whitelist WHERE app_id = ? AND env_name = ?'
			)
				.bind(appId, resolvedEnv)
				.run();

			const now = Math.floor(Date.now() / 1000);
			for (const gid of groupIds) {
				await env.USERS_DB.prepare(
					'INSERT OR IGNORE INTO app_group_whitelist (app_id, env_name, group_id, added_by, created_at) VALUES (?, ?, ?, ?, ?)'
				)
					.bind(appId, resolvedEnv, gid, auth.user.email, now)
					.run();
			}

			const groups = await listAppGroupAssignments(env, appId, resolvedEnv);
			return jsonResponse(
				{
					appId,
					envName: resolvedEnv,
					groups: groups.map((g) => ({
						id: g.id,
						name: g.name,
						description: g.description,
						envName: g.env_name,
					})),
				},
				200,
				request
			);
		}
		return errorResponse('Method Not Allowed', 405, request);
	}

	if (pathname === '/api/apps' || pathname === '/api/apps/') {
		if (request.method === 'GET') {
			const { results } = await env.USERS_DB.prepare(
				'SELECT * FROM apps ORDER BY admin_only DESC, whitelist_only DESC, id ASC'
			).all<AppRow>();
			const enriched = await Promise.all((results || []).map((r) => buildPublicApp(env, r)));
			return jsonResponse(enriched, 200, request);
		}

		if (request.method === 'POST') {
			const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
			if (!body) return errorResponse('Invalid JSON body', 400, request);

			const id = typeof body.id === 'string' ? body.id.trim().toLowerCase() : '';
			const title = typeof body.title === 'string' ? body.title.trim() : '';
			const redirectUrlInput = typeof body.redirectUrl === 'string' ? body.redirectUrl.trim() : '';

			if (!/^[a-z0-9-]+$/.test(id) || !title || !isSafeHttpUrl(redirectUrlInput)) {
				return errorResponse(
					'id (lowercase alphanumeric/dash), title, and valid http(s) redirectUrl are required',
					400,
					request
				);
			}

			const existing = await env.USERS_DB.prepare('SELECT id FROM apps WHERE id = ?')
				.bind(id)
				.first<{ id: string }>();
			if (existing) {
				return errorResponse('App ID already exists', 409, request);
			}

			const appUrlInput =
				typeof body.appUrl === 'string' && body.appUrl.trim() && isSafeHttpUrl(body.appUrl.trim())
					? body.appUrl.trim()
					: new URL(redirectUrlInput).origin;

			const envs = normalizeEnvironments(body.environments, redirectUrlInput, appUrlInput);
			const defaultEnv = envs.find((e) => e.isDefault) || envs[0];

			const backgroundColor = isValidHexColor(body.backgroundColor)
				? body.backgroundColor.trim()
				: '#111827';
			const logoUrl =
				typeof body.logoUrl === 'string' && isSafeHttpUrl(body.logoUrl.trim())
					? body.logoUrl.trim()
					: 'https://ezegatica.com/assets/images/logo-256.png';
			const adminOnly = body.adminOnly ? 1 : 0;
			const whitelistOnly = body.whitelistOnly ? 1 : 0;
			const isActive = body.isActive === false ? 0 : 1;
			const allowedUrls = sanitizeAllowedUrls(
				[...(Array.isArray(body.allowedRedirectUrls) ? body.allowedRedirectUrls : []), ...envs.map((e) => e.redirectUrl)],
				defaultEnv.redirectUrl
			);
			const now = Math.floor(Date.now() / 1000);

			const loginUrlInput = defaultEnv.loginUrl || sanitizeOptionalUrl(body.loginUrl);

			await env.USERS_DB.prepare(
				`INSERT INTO apps (id, title, redirect_url, allowed_redirect_urls, background_color, logo_url, admin_only, whitelist_only, app_url, login_url, is_active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
			)
				.bind(
					id,
					title,
					defaultEnv.redirectUrl,
					allowedUrls,
					backgroundColor,
					logoUrl,
					adminOnly,
					whitelistOnly,
					defaultEnv.appUrl || appUrlInput,
					loginUrlInput,
					isActive,
					now,
					now
				)
				.run();

			await syncAppEnvironments(env, id, envs);

			const created = await env.USERS_DB.prepare('SELECT * FROM apps WHERE id = ?')
				.bind(id)
				.first<AppRow>();
			return jsonResponse(await buildPublicApp(env, created!), 201, request);
		}
		return errorResponse('Method Not Allowed', 405, request);
	}

	const appIdMatch = /^\/api\/apps\/([^/]+)\/?$/.exec(pathname);
	if (!appIdMatch) return errorResponse('Not Found', 404, request);
	const targetId = decodeURIComponent(appIdMatch[1]);

	const existing = await env.USERS_DB.prepare('SELECT * FROM apps WHERE id = ?')
		.bind(targetId)
		.first<AppRow>();
	if (!existing) return errorResponse('App not found', 404, request);

	if (request.method === 'PUT' || request.method === 'PATCH') {
		const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
		if (!body) return errorResponse('Invalid JSON body', 400, request);

		const title =
			typeof body.title === 'string' && body.title.trim() ? body.title.trim() : existing.title;
		const redirectUrlInput =
			typeof body.redirectUrl === 'string' && body.redirectUrl.trim()
				? body.redirectUrl.trim()
				: existing.redirect_url;
		if (!isSafeHttpUrl(redirectUrlInput)) {
			return errorResponse('Invalid redirectUrl', 400, request);
		}

		const existingEnvs = await getAppEnvironments(env, targetId);
		const appUrlInput =
			typeof body.appUrl === 'string'
				? body.appUrl.trim() && isSafeHttpUrl(body.appUrl.trim())
					? body.appUrl.trim()
					: new URL(redirectUrlInput).origin
				: existing.app_url || new URL(redirectUrlInput).origin;

		let nextEnvs: EnvInput[];
		if (Array.isArray(body.environments) && body.environments.length > 0) {
			nextEnvs = normalizeEnvironments(body.environments, redirectUrlInput, appUrlInput);
		} else if (existingEnvs.length > 0) {
			nextEnvs = existingEnvs.map((e) => ({
				name: e.name,
				redirectUrl: e.is_default === 1 && body.redirectUrl ? redirectUrlInput : e.redirect_url,
				appUrl: e.is_default === 1 && body.appUrl ? appUrlInput : e.app_url || undefined,
				loginUrl: e.is_default === 1 && body.loginUrl !== undefined ? sanitizeOptionalUrl(body.loginUrl) : e.login_url,
				isDefault: e.is_default === 1,
				whitelistOnly: e.whitelist_only === 1,
			}));
		} else {
			nextEnvs = normalizeEnvironments([], redirectUrlInput, appUrlInput);
		}
		const defaultEnv = nextEnvs.find((e) => e.isDefault) || nextEnvs[0];

		const backgroundColor = isValidHexColor(body.backgroundColor)
			? body.backgroundColor.trim()
			: existing.background_color;
		const logoUrl =
			typeof body.logoUrl === 'string' && isSafeHttpUrl(body.logoUrl.trim())
				? body.logoUrl.trim()
				: existing.logo_url;
		const adminOnly =
			typeof body.adminOnly === 'boolean' ? (body.adminOnly ? 1 : 0) : existing.admin_only;
		const whitelistOnly =
			typeof body.whitelistOnly === 'boolean'
				? body.whitelistOnly
					? 1
					: 0
				: existing.whitelist_only;
		const isActive =
			typeof body.isActive === 'boolean' ? (body.isActive ? 1 : 0) : existing.is_active;

		const baseAllowed = body.allowedRedirectUrls
			? body.allowedRedirectUrls
			: JSON.parse(existing.allowed_redirect_urls || '[]');
		const allowedUrls = sanitizeAllowedUrls(
			[...(Array.isArray(baseAllowed) ? baseAllowed : []), ...nextEnvs.map((e) => e.redirectUrl)],
			defaultEnv.redirectUrl
		);
		const now = Math.floor(Date.now() / 1000);

		const loginUrlInput =
			defaultEnv.loginUrl ??
			(body.loginUrl !== undefined ? sanitizeOptionalUrl(body.loginUrl) : existing.login_url);

		await env.USERS_DB.prepare(
			`UPDATE apps
       SET title = ?, redirect_url = ?, allowed_redirect_urls = ?, background_color = ?, logo_url = ?, admin_only = ?, whitelist_only = ?, app_url = ?, login_url = ?, is_active = ?, updated_at = ?
       WHERE id = ?`
		)
			.bind(
				title,
				defaultEnv.redirectUrl,
				allowedUrls,
				backgroundColor,
				logoUrl,
				adminOnly,
				whitelistOnly,
				defaultEnv.appUrl || appUrlInput,
				loginUrlInput,
				isActive,
				now,
				targetId
			)
			.run();

		await syncAppEnvironments(env, targetId, nextEnvs);

		const updated = await env.USERS_DB.prepare('SELECT * FROM apps WHERE id = ?')
			.bind(targetId)
			.first<AppRow>();
		return jsonResponse(await buildPublicApp(env, updated!), 200, request);
	}

	if (request.method === 'DELETE') {
		if (targetId === 'dashboard') {
			return errorResponse('Core dashboard app cannot be deleted', 400, request);
		}
		await env.USERS_DB.prepare('DELETE FROM apps WHERE id = ?').bind(targetId).run();
		return jsonResponse({ deleted: true, id: targetId }, 200, request);
	}

	return errorResponse('Method Not Allowed', 405, request);
}
