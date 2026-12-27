import { computeGravatarUrl } from './crypto';
import { errorResponse, jsonResponse } from './http';
import { authenticateRequest } from './session.helper';
import type { AvatarType, UserRole } from './types';

interface AdminUserQueryRow {
	id: string;
	email: string;
	role: UserRole;
	display_name: string | null;
	email_verified: number;
	is_disabled: number;
	avatar_type: AvatarType;
	avatar_value: string | null;
	google_picture: string | null;
	totp_enabled: number;
	created_at: number;
	has_google: number;
	has_password: number;
	passkeys_count: number;
	active_sessions: number;
}

export async function handleUsersRoute(
	request: Request,
	env: Env,
	pathname: string
): Promise<Response> {
	const auth = await authenticateRequest(request, env, { requireAdmin: true });
	if (!auth) {
		return errorResponse('Admin access required', 401, request);
	}

	const subPath = pathname.replace(/^\/api\/users/, '').replace(/^\/users/, '') || '/';

	if ((subPath === '/' || subPath === '') && request.method === 'GET') {
		const now = Math.floor(Date.now() / 1000);
		const query = await env.USERS_DB.prepare(
			`SELECT
        u.id,
        u.email,
        u.role,
        u.display_name,
        u.email_verified,
        u.is_disabled,
        u.avatar_type,
        u.avatar_value,
        u.google_picture,
        u.totp_enabled,
        u.created_at,
        CASE WHEN u.google_id IS NOT NULL THEN 1 ELSE 0 END AS has_google,
        CASE WHEN u.password IS NOT NULL THEN 1 ELSE 0 END AS has_password,
        (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkeys_count,
        (SELECT COUNT(*) FROM tokens t WHERE t.user_id = u.id AND t.revoked = 0 AND t.expires_at > ?) AS active_sessions
      FROM users u
      ORDER BY u.created_at DESC`
		)
			.bind(now)
			.all<AdminUserQueryRow>();

		if (!query.success) {
			console.error(JSON.stringify({ event: 'admin_list_users_failed', error: query.error }));
			return errorResponse('Failed to fetch users', 500, request);
		}

		const enriched = await Promise.all(
			(query.results || []).map(async (u) => {
				let loginMethod = 'none';
				if (u.has_google && u.has_password) loginMethod = 'both';
				else if (u.has_google) loginMethod = 'google';
				else if (u.has_password) loginMethod = 'password';

				let avatarUrl: string | null = null;
				if (u.avatar_type === 'google' && u.google_picture) {
					avatarUrl = u.google_picture;
				} else if (u.avatar_type !== 'emoji') {
					avatarUrl = await computeGravatarUrl(u.email);
				}

				return {
					id: u.id,
					email: u.email,
					role: u.role,
					displayName: u.display_name,
					emailVerified: u.email_verified === 1,
					isDisabled: u.is_disabled === 1,
					avatarType: u.avatar_type || 'gravatar',
					avatarValue: u.avatar_value,
					avatarUrl,
					totpEnabled: u.totp_enabled === 1,
					passkeysCount: u.passkeys_count || 0,
					activeSessions: u.active_sessions || 0,
					loginMethod,
					createdAt: u.created_at,
				};
			})
		);

		return jsonResponse(enriched, 200, request);
	}

	const tokensMatch = /^\/([^/]+)\/tokens\/?$/.exec(subPath);
	if (tokensMatch) {
		const id = decodeURIComponent(tokensMatch[1]);
		if (request.method === 'GET') {
			const query = await env.USERS_DB.prepare(
				'SELECT jti, user_id, expires_at, revoked, type, user_agent, created_at FROM tokens WHERE user_id = ? ORDER BY created_at DESC'
			)
				.bind(id)
				.all();
			return jsonResponse(query.results || [], 200, request);
		}
		if (request.method === 'DELETE') {
			await env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE user_id = ?')
				.bind(id)
				.run();
			return jsonResponse({ message: 'All user sessions revoked' }, 200, request);
		}
	}

	const roleMatch = /^\/([^/]+)\/change-role\/?$/.exec(subPath);
	if (roleMatch && request.method === 'POST') {
		const id = decodeURIComponent(roleMatch[1]);
		const body = (await request.json().catch(() => null)) as { role?: string } | null;
		const role = body?.role;
		if (!role || !['admin', 'user'].includes(role)) {
			return errorResponse('Invalid role provided', 400, request);
		}
		if (id === auth.user.id && role !== 'admin') {
			return errorResponse('You cannot remove your own admin role', 400, request);
		}

		const user = await env.USERS_DB.prepare('SELECT id FROM users WHERE id = ?')
			.bind(id)
			.first<{ id: string }>();
		if (!user) return errorResponse(`User with id ${id} not found`, 404, request);

		await env.USERS_DB.prepare('UPDATE users SET role = ? WHERE id = ?')
			.bind(role, id)
			.run();
		if (role !== 'admin') {
			await env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE user_id = ?')
				.bind(id)
				.run();
		}
		return jsonResponse({ message: `User role updated to ${role}` }, 200, request);
	}

	const verifyMatch = /^\/([^/]+)\/verify\/?$/.exec(subPath);
	if (verifyMatch && request.method === 'POST') {
		const id = decodeURIComponent(verifyMatch[1]);
		const now = Math.floor(Date.now() / 1000);
		await env.USERS_DB.prepare(
			'UPDATE users SET email_verified = 1, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?'
		)
			.bind(now, id)
			.run();
		return jsonResponse({ message: 'User verified' }, 200, request);
	}

	const unverifyMatch = /^\/([^/]+)\/unverify\/?$/.exec(subPath);
	if (unverifyMatch && request.method === 'POST') {
		const id = decodeURIComponent(unverifyMatch[1]);
		await env.USERS_DB.prepare(
			'UPDATE users SET email_verified = 0, email_verified_at = NULL WHERE id = ?'
		)
			.bind(id)
			.run();
		return jsonResponse({ message: 'User email unverified' }, 200, request);
	}

	const statusMatch = /^\/([^/]+)\/status\/?$/.exec(subPath);
	if (statusMatch && request.method === 'POST') {
		const id = decodeURIComponent(statusMatch[1]);
		if (id === auth.user.id) {
			return errorResponse('You cannot disable your own account', 400, request);
		}
		const body = (await request.json().catch(() => null)) as { disabled?: boolean } | null;
		if (typeof body?.disabled !== 'boolean') {
			return errorResponse('disabled boolean is required', 400, request);
		}
		const disabledInt = body.disabled ? 1 : 0;
		await env.USERS_DB.prepare('UPDATE users SET is_disabled = ? WHERE id = ?')
			.bind(disabledInt, id)
			.run();
		if (body.disabled) {
			await env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE user_id = ?')
				.bind(id)
				.run();
		}
		return jsonResponse({ id, isDisabled: body.disabled }, 200, request);
	}

	const disable2faMatch = /^\/([^/]+)\/disable-2fa\/?$/.exec(subPath);
	if (disable2faMatch && request.method === 'POST') {
		const id = decodeURIComponent(disable2faMatch[1]);
		await env.USERS_DB.prepare(
			'UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, totp_recovery_codes = NULL WHERE id = ?'
		)
			.bind(id)
			.run();
		return jsonResponse({ id, totpEnabled: false }, 200, request);
	}

	const deleteMatch = /^\/([^/]+)\/?$/.exec(subPath);
	if (deleteMatch && request.method === 'DELETE') {
		const id = decodeURIComponent(deleteMatch[1]);
		if (id === auth.user.id) {
			return errorResponse('You cannot delete your own account', 400, request);
		}
		const existing = await env.USERS_DB.prepare('SELECT id FROM users WHERE id = ?')
			.bind(id)
			.first<{ id: string }>();
		if (!existing) return errorResponse('User not found', 404, request);

		await env.USERS_DB.prepare('DELETE FROM tokens WHERE user_id = ?').bind(id).run();
		await env.USERS_DB.prepare('DELETE FROM auth_codes WHERE user_id = ?').bind(id).run();
		await env.USERS_DB.prepare('DELETE FROM email_tokens WHERE user_id = ?').bind(id).run();
		await env.USERS_DB.prepare('DELETE FROM passkeys WHERE user_id = ?').bind(id).run();
		await env.USERS_DB.prepare('DELETE FROM users WHERE id = ?').bind(id).run();
		return jsonResponse({ deleted: true, id }, 200, request);
	}

	return errorResponse('Not Found', 404, request);
}
