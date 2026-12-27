import bcrypt from 'bcryptjs';
import {
	buildOtpAuthUri,
	decryptSecret,
	encryptSecret,
	generateRecoveryCodes,
	generateTotpSecret,
	sha256Hex,
	timingSafeEqual,
	toPublicUser,
	verifyTotpCode,
} from './crypto';
import { errorResponse, jsonResponse } from './http';
import {
	authenticateRequest,
	getAccessibleAppsForUser,
	getOriginForWebAuthn,
	getRpId,
	getUserById,
} from './session.helper';
import type { AvatarType, PasskeyRow, TokenRow } from './types';
import {
	generatePasskeyRegistrationOptions,
	verifyPasskeyRegistration,
	type PasskeyRegistrationPayload,
} from './webauthn';

function parseTransports(raw: string | null): string[] | undefined {
	if (!raw) return undefined;
	try {
		const arr = JSON.parse(raw);
		return Array.isArray(arr) ? (arr as string[]) : undefined;
	} catch {
		return undefined;
	}
}

export async function handleAccountRoute(
	request: Request,
	env: Env,
	pathname: string
): Promise<Response> {
	const auth = await authenticateRequest(request, env);
	if (!auth) {
		return errorResponse('Authentication required', 401, request);
	}
	const { user, jti: currentJti } = auth;
	const subPath = pathname.replace(/^\/api\/account/, '') || '/';

	// GET /api/account/me
	if (subPath === '/me' && request.method === 'GET') {
		return jsonResponse(await toPublicUser(user), 200, request);
	}

	// GET /api/account/apps - Apps enabled for the current user
	if (subPath === '/apps' && request.method === 'GET') {
		return jsonResponse(await getAccessibleAppsForUser(env, user), 200, request);
	}

	// PATCH /api/account/profile
	if (subPath === '/profile' && (request.method === 'PATCH' || request.method === 'PUT')) {
		const body = (await request.json().catch(() => null)) as {
			displayName?: string | null;
			avatarType?: AvatarType;
			avatarValue?: string | null;
		} | null;
		if (!body) return errorResponse('Invalid JSON body', 400, request);

		const displayName =
			body.displayName !== undefined
				? body.displayName?.trim().slice(0, 60) || null
				: user.display_name;

		let avatarType = user.avatar_type || 'gravatar';
		if (body.avatarType) {
			if (!['emoji', 'gravatar', 'google'].includes(body.avatarType)) {
				return errorResponse('Invalid avatarType', 400, request);
			}
			if (body.avatarType === 'google' && !user.google_id) {
				return errorResponse('Google account is not linked', 400, request);
			}
			avatarType = body.avatarType;
		}

		let avatarValue = user.avatar_value;
		if (body.avatarValue !== undefined) {
			avatarValue = body.avatarValue ? String(body.avatarValue).trim().slice(0, 16) : null;
		}
		if (avatarType === 'emoji' && !avatarValue) {
			avatarValue = '🚀';
		}

		await env.USERS_DB.prepare(
			'UPDATE users SET display_name = ?, avatar_type = ?, avatar_value = ? WHERE id = ?'
		)
			.bind(displayName, avatarType, avatarValue, user.id)
			.run();

		const updated = await getUserById(env, user.id);
		return jsonResponse(await toPublicUser(updated!), 200, request);
	}

	// POST /api/account/password
	if (subPath === '/password' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			currentPassword?: string;
			newPassword?: string;
		} | null;
		if (!body?.newPassword || body.newPassword.length < 8 || body.newPassword.length > 128) {
			return errorResponse('New password must be between 8 and 128 characters', 400, request);
		}

		if (user.password) {
			if (!body.currentPassword) {
				return errorResponse('Current password is required', 400, request);
			}
			const ok = await bcrypt.compare(body.currentPassword, user.password);
			if (!ok) {
				return errorResponse('Current password is incorrect', 401, request);
			}
		}

		const hashed = await bcrypt.hash(body.newPassword, 10);
		await env.USERS_DB.prepare('UPDATE users SET password = ? WHERE id = ?')
			.bind(hashed, user.id)
			.run();
		return jsonResponse({ message: 'Password updated', hasPassword: true }, 200, request);
	}

	// DELETE /api/account/google
	if (subPath === '/google' && request.method === 'DELETE') {
		if (!user.google_id) {
			return errorResponse('Google account is not linked', 400, request);
		}
		const passkeys = await env.USERS_DB.prepare(
			'SELECT COUNT(*) as count FROM passkeys WHERE user_id = ?'
		)
			.bind(user.id)
			.first<{ count: number }>();
		if (!user.password && (!passkeys || passkeys.count === 0)) {
			return errorResponse(
				'Set a password or passkey before unlinking Google so you do not lose access',
				400,
				request
			);
		}

		const nextAvatarType = user.avatar_type === 'google' ? 'gravatar' : user.avatar_type;
		await env.USERS_DB.prepare(
			'UPDATE users SET google_id = NULL, google_picture = NULL, avatar_type = ? WHERE id = ?'
		)
			.bind(nextAvatarType, user.id)
			.run();
		const updated = await getUserById(env, user.id);
		return jsonResponse(await toPublicUser(updated!), 200, request);
	}

	// --- Passkeys ---

	// GET /api/account/passkeys
	if (subPath === '/passkeys' && request.method === 'GET') {
		const { results } = await env.USERS_DB.prepare(
			'SELECT id, name, device_type, backed_up, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at DESC'
		)
			.bind(user.id)
			.all<{
				id: string;
				name: string;
				device_type: string | null;
				backed_up: number;
				created_at: number;
				last_used_at: number | null;
			}>();

		return jsonResponse(
			(results || []).map((r) => ({
				id: r.id,
				name: r.name,
				deviceType: r.device_type,
				backedUp: r.backed_up === 1,
				createdAt: r.created_at,
				lastUsedAt: r.last_used_at,
			})),
			200,
			request
		);
	}

	// POST /api/account/passkeys/register/options
	if (subPath === '/passkeys/register/options' && request.method === 'POST') {
		const { results } = await env.USERS_DB.prepare(
			'SELECT id, transports FROM passkeys WHERE user_id = ?'
		)
			.bind(user.id)
			.all<{ id: string; transports: string | null }>();

		const options = generatePasskeyRegistrationOptions({
			rpName: env.RP_NAME || 'Gati Auth',
			rpID: getRpId(request, env),
			userId: user.id,
			userName: user.email,
			userDisplayName: user.display_name || user.email,
			excludeCredentials: (results || []).map((pk) => ({
				id: pk.id,
				transports: parseTransports(pk.transports),
			})),
		});

		await env.USERS_KV.put(`webauthn_reg:${user.id}`, options.challenge, {
			expirationTtl: 300,
		});

		return jsonResponse(options, 200, request);
	}

	// POST /api/account/passkeys/register/verify
	if (subPath === '/passkeys/register/verify' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			response?: PasskeyRegistrationPayload;
			name?: string;
		} | null;
		if (!body?.response) {
			return errorResponse('Missing WebAuthn registration response', 400, request);
		}

		const expectedChallenge = await env.USERS_KV.get(`webauthn_reg:${user.id}`);
		if (!expectedChallenge) {
			return errorResponse('Passkey registration challenge expired', 400, request);
		}

		try {
			const reg = await verifyPasskeyRegistration({
				response: body.response,
				expectedChallenge,
				expectedOrigin: getOriginForWebAuthn(request, env),
				expectedRPID: getRpId(request, env),
			});

			await env.USERS_KV.delete(`webauthn_reg:${user.id}`);

			const name = body.name?.trim().slice(0, 48) || 'Passkey';
			const now = Math.floor(Date.now() / 1000);

			await env.USERS_DB.prepare(
				`INSERT INTO passkeys (id, user_id, public_key, counter, device_type, backed_up, transports, name, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
			)
				.bind(
					reg.credentialId,
					user.id,
					reg.publicKeySerialized,
					reg.counter,
					reg.deviceType,
					reg.backedUp ? 1 : 0,
					JSON.stringify(reg.transports),
					name,
					now
				)
				.run();

			return jsonResponse(
				{
					id: reg.credentialId,
					name,
					deviceType: reg.deviceType,
					backedUp: reg.backedUp,
					createdAt: now,
				},
				201,
				request
			);
		} catch (err) {
			return errorResponse(
				err instanceof Error ? err.message : 'Invalid passkey response',
				400,
				request
			);
		}
	}

	// DELETE /api/account/passkeys/:id
	const passkeyDeleteMatch = /^\/passkeys\/([^/]+)\/?$/.exec(subPath);
	if (passkeyDeleteMatch && request.method === 'DELETE') {
		const passkeyId = decodeURIComponent(passkeyDeleteMatch[1]);
		const row = await env.USERS_DB.prepare(
			'SELECT id FROM passkeys WHERE id = ? AND user_id = ?'
		)
			.bind(passkeyId, user.id)
			.first<PasskeyRow>();
		if (!row) return errorResponse('Passkey not found', 404, request);

		await env.USERS_DB.prepare('DELETE FROM passkeys WHERE id = ? AND user_id = ?')
			.bind(passkeyId, user.id)
			.run();
		return jsonResponse({ deleted: true, id: passkeyId }, 200, request);
	}

	// --- 2FA (TOTP) ---

	// POST /api/account/2fa/setup
	if (subPath === '/2fa/setup' && request.method === 'POST') {
		if (user.totp_enabled === 1) {
			return errorResponse('2FA is already enabled', 400, request);
		}
		const secret = generateTotpSecret();
		await env.USERS_KV.put(`totp_pending:${user.id}`, secret, { expirationTtl: 600 });
		const otpauthUri = buildOtpAuthUri(user.email, secret, env.RP_NAME || 'Gati Auth');
		return jsonResponse({ secret, otpauthUri }, 200, request);
	}

	// POST /api/account/2fa/enable
	if (subPath === '/2fa/enable' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as { code?: string } | null;
		if (!body?.code) return errorResponse('Verification code is required', 400, request);

		const secret = await env.USERS_KV.get(`totp_pending:${user.id}`);
		if (!secret) {
			return errorResponse('2FA setup expired; please start setup again', 400, request);
		}

		const valid = await verifyTotpCode(secret, body.code);
		if (!valid) return errorResponse('Invalid 6-digit code', 400, request);

		await env.USERS_KV.delete(`totp_pending:${user.id}`);
		const encrypted = await encryptSecret(env, secret);
		const { plainCodes, hashedCodes } = await generateRecoveryCodes(8);

		await env.USERS_DB.prepare(
			'UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, totp_recovery_codes = ? WHERE id = ?'
		)
			.bind(encrypted, JSON.stringify(hashedCodes), user.id)
			.run();

		return jsonResponse({ enabled: true, recoveryCodes: plainCodes }, 200, request);
	}

	// POST /api/account/2fa/disable
	if (subPath === '/2fa/disable' && request.method === 'POST') {
		if (user.totp_enabled !== 1 || !user.totp_secret_enc) {
			return errorResponse('2FA is not enabled', 400, request);
		}
		const body = (await request.json().catch(() => null)) as { code?: string } | null;
		if (!body?.code) return errorResponse('Current 2FA or recovery code is required', 400, request);

		const secret = await decryptSecret(env, user.totp_secret_enc);
		let verified = await verifyTotpCode(secret, body.code);

		if (!verified && user.totp_recovery_codes) {
			const codeHash = await sha256Hex(body.code.trim().toUpperCase());
			try {
				const list = JSON.parse(user.totp_recovery_codes) as string[];
				if (Array.isArray(list)) {
					for (const candidate of list) {
						if (typeof candidate === 'string' && timingSafeEqual(candidate, codeHash)) {
							verified = true;
						}
					}
				}
			} catch {
				verified = false;
			}
		}
		if (!verified) return errorResponse('Invalid 2FA code', 401, request);

		await env.USERS_DB.prepare(
			'UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, totp_recovery_codes = NULL WHERE id = ?'
		)
			.bind(user.id)
			.run();
		return jsonResponse({ enabled: false }, 200, request);
	}

	// --- Active Sessions ---

	// GET /api/account/sessions
	if (subPath === '/sessions' && request.method === 'GET') {
		const now = Math.floor(Date.now() / 1000);
		const { results } = await env.USERS_DB.prepare(
			`SELECT t.jti, t.type, t.user_agent, t.app_id, t.parent_jti, t.created_at, t.expires_at, a.title AS app_title
			 FROM tokens t
			 LEFT JOIN apps a ON a.id = t.app_id
			 WHERE t.user_id = ? AND t.revoked = 0 AND t.expires_at > ?
			 ORDER BY t.created_at DESC`
		)
			.bind(user.id, now)
			.all<TokenRow & { app_title: string | null }>();

		return jsonResponse(
			(results || []).map((t) => ({
				jti: t.jti,
				type: t.type,
				userAgent: t.user_agent,
				appId: t.app_id,
				appTitle: t.app_title,
				parentJti: t.parent_jti,
				createdAt: t.created_at,
				expiresAt: t.expires_at,
				isCurrent: currentJti === t.jti,
			})),
			200,
			request
		);
	}

	// DELETE /api/account/sessions (revoke all except optionally current, or all)
	if (subPath === '/sessions' && request.method === 'DELETE') {
		await env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE user_id = ?')
			.bind(user.id)
			.run();
		return jsonResponse({ revokedAll: true }, 200, request);
	}

	// DELETE /api/account/sessions/:jti
	const sessionDelMatch = /^\/sessions\/([^/]+)\/?$/.exec(subPath);
	if (sessionDelMatch && request.method === 'DELETE') {
		const targetJti = decodeURIComponent(sessionDelMatch[1]);
		await env.USERS_DB.prepare(
			'UPDATE tokens SET revoked = 1 WHERE (jti = ? OR parent_jti = ?) AND user_id = ?'
		)
			.bind(targetJti, targetJti, user.id)
			.run();
		return jsonResponse({ revoked: true, jti: targetJti }, 200, request);
	}

	return errorResponse('Not Found', 404, request);
}
