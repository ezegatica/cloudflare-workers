import bcrypt from 'bcryptjs';
import { recordAuthEvent } from './stats.handler';
import {
	decryptSecret,
	getJWKS,
	randomToken,
	sha256Base64Url,
	sha256Hex,
	signAccessToken,
	timingSafeEqual,
	toPublicUser,
	verifyTotpCode,
} from './crypto';
import {
	generatePasskeyAuthenticationOptions,
	verifyPasskeyAuthentication,
	type PasskeyAuthenticationPayload,
	type PasskeyDescriptor,
} from './webauthn';
import {
	checkEmailRateLimit,
	sendPasswordResetEmail,
	sendVerificationEmail,
} from './email.service';
import {
	buildCorsHeaders,
	clearSsoCookiesOnHeaders,
	errorResponse,
	isAllowedOrigin,
	jsonResponse,
	parseCookies,
	SECURITY_HEADERS,
	serializeCookie,
} from './http';
import {
	authenticateRequest,
	canUserAccessApp,
	getAppEnvironments,
	createAuthCodeRedirect,
	createSessionToken,
	getAppRow,
	getOriginForWebAuthn,
	getRpId,
	getUserByEmail,
	getUserById,
	isEmailWhitelistedForApp,
	resolveRedirectUri,
	SESSION_TTL_SECONDS,
	SSO_COOKIE_NAME,
	verifySessionJwt,
} from './session.helper';
import type { AppRow, AuthCodeRow, EmailTokenRow, PasskeyRow, UserRow } from './types';

interface OAuthStatePayload {
	mode: 'login' | 'link';
	userId?: string;
	appId?: string;
	environment?: string;
	redirectUri?: string;
	state?: string;
	codeChallenge?: string;
	codeChallengeMethod?: string;
}

interface MfaChallengePayload {
	userId: string;
	appId?: string;
	environment?: string;
	redirectUri?: string;
	state?: string;
	codeChallenge?: string;
	codeChallengeMethod?: string;
	attempts?: number;
}

const MFA_MAX_ATTEMPTS = 5;

function getClientIp(request: Request): string {
	return (
		request.headers.get('CF-Connecting-IP') ||
		request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
		'unknown'
	);
}

async function checkAuthRateLimit(
	env: Env,
	bucket: string,
	identifier: string,
	maxAttempts: number,
	windowSeconds: number
): Promise<boolean> {
	const windowId = Math.floor(Date.now() / 1000 / windowSeconds);
	const key = `auth_rl:${bucket}:${identifier}:${windowId}`;
	const raw = await env.USERS_KV.get(key);
	const count = raw ? Number.parseInt(raw, 10) : 0;
	if (Number.isFinite(count) && count >= maxAttempts) {
		return false;
	}
	await env.USERS_KV.put(key, String((Number.isFinite(count) ? count : 0) + 1), {
		expirationTtl: Math.max(60, windowSeconds * 2),
	});
	return true;
}

interface PasskeyChallengePayload {
	challenge: string;
	appId?: string;
	environment?: string;
	redirectUri?: string;
	state?: string;
	codeChallenge?: string;
	codeChallengeMethod?: string;
}

function getSsoOrigin(request: Request, env: Env): string {
	return (env.SSO_ORIGIN || new URL(request.url).origin).replace(/\/$/, '');
}

async function completeLoginResponse(params: {
	request: Request;
	env: Env;
	user: UserRow;
	appId?: string | null;
	environment?: string | null;
	redirectUri?: string | null;
	state?: string | null;
	codeChallenge?: string | null;
	codeChallengeMethod?: string | null;
}): Promise<Response> {
	const { request, env, user } = params;
	if (user.is_disabled === 1) {
		return errorResponse('Your account has been disabled', 403, request, 'ACCOUNT_DISABLED');
	}
	let app: AppRow | null = null;
	let targetRedirect: string | null = null;

	if (params.appId) {
		app = await getAppRow(env, params.appId);
		if (!app) return errorResponse('Invalid or inactive application', 400, request);
		const access = await canUserAccessApp(env, user, app, params.environment);
		if (!access.allowed) {
			return errorResponse(
				access.reason === 'WHITELIST_REQUIRED'
					? 'Access restricted to beta whitelist'
					: 'Admin access required',
				403,
				request,
				access.reason
			);
		}
		targetRedirect = await resolveRedirectUri(env, app, params.redirectUri, params.environment);
		if (!targetRedirect) {
			return errorResponse('Unauthorized redirect_uri', 400, request);
		}
	}

	const userAgent = request.headers.get('User-Agent');
	const session = await createSessionToken(env, user, 'sso_session', userAgent);
	const cookie = serializeCookie(SSO_COOKIE_NAME, session.token, request, SESSION_TTL_SECONDS);

	let redirect: string | null = null;
	if (app && targetRedirect) {
		redirect = await createAuthCodeRedirect({
			env,
			user,
			app,
			redirectUri: targetRedirect,
			state: params.state,
			codeChallenge: params.codeChallenge,
			codeChallengeMethod: params.codeChallengeMethod,
			ssoJti: session.jti,
		});
	}

	return jsonResponse(
		{
			authenticated: true,
			redirect,
			user: await toPublicUser(user),
		},
		200,
		request,
		{ 'Set-Cookie': cookie }
	);
}

export async function handleAuthRoute(
	request: Request,
	env: Env,
	url: URL
): Promise<Response> {
	const { pathname } = url;

	// --- Public Discovery & Key Endpoints ---
	if (pathname === '/.well-known/jwks.json' && request.method === 'GET') {
		const jwks = await getJWKS(env);
		return jsonResponse(jwks, 200, request, {
			'Cache-Control': 'public, max-age=3600',
		});
	}

	if (pathname === '/public-key' && request.method === 'GET') {
		return new Response(env.PUBLIC_KEY, {
			headers: {
				'Content-Type': 'text/plain',
				'Cache-Control': 'public, max-age=3600',
				...SECURITY_HEADERS,
				...buildCorsHeaders(request),
			},
		});
	}

	if (pathname === '/cert.pem' && request.method === 'GET') {
		if (!env.CERT_PEM) return errorResponse('Certificate not found', 404, request);
		return new Response(env.CERT_PEM, {
			headers: {
				'Content-Type': 'text/plain',
				...SECURITY_HEADERS,
				...buildCorsHeaders(request),
			},
		});
	}

	// --- Silent Session Check (GET /api/auth/session) ---
	if (pathname === '/api/auth/session' && request.method === 'GET') {
		const auth = await authenticateRequest(request, env);
		if (!auth) {
			return jsonResponse({ authenticated: false }, 200, request);
		}
		if (auth.user.email_verified !== 1) {
			return jsonResponse({ authenticated: false }, 200, request);
		}

		const appId = url.searchParams.get('app');
		const environment = url.searchParams.get('environment') || url.searchParams.get('env');
		const redirectUri = url.searchParams.get('redirect_uri');
		const state = url.searchParams.get('state');
		const codeChallenge = url.searchParams.get('code_challenge');
		const codeChallengeMethod = url.searchParams.get('code_challenge_method');

		if (appId) {
			const app = await getAppRow(env, appId);
			if (!app) {
				return errorResponse('Invalid application', 400, request);
			}
			const access = await canUserAccessApp(env, auth.user, app, environment);
			if (!access.allowed) {
				return jsonResponse(
					{
						authenticated: true,
						authorized: false,
						error:
							access.reason === 'WHITELIST_REQUIRED'
								? 'Access restricted to beta whitelist'
								: 'Admin access required',
						code: access.reason,
						user: await toPublicUser(auth.user),
					},
					200,
					request
				);
			}
			const resolved = await resolveRedirectUri(env, app, redirectUri, environment);
			if (!resolved) {
				return errorResponse('Unauthorized redirect_uri', 400, request);
			}
			const redirect = await createAuthCodeRedirect({
				env,
				user: auth.user,
				app,
				redirectUri: resolved,
				state,
				codeChallenge,
				codeChallengeMethod,
				ssoJti: auth.jti,
			});
			return jsonResponse(
				{
					authenticated: true,
					authorized: true,
					redirect,
					user: await toPublicUser(auth.user),
				},
				200,
				request
			);
		}

		return jsonResponse(
			{ authenticated: true, authorized: true, user: await toPublicUser(auth.user) },
			200,
			request
		);
	}

	// --- Register (POST /api/auth/register) ---
	if (pathname === '/api/auth/register' && request.method === 'POST') {
		const ip = getClientIp(request);
		if (!(await checkAuthRateLimit(env, 'register_ip', ip, 10, 3600))) {
			return errorResponse('Too many registration attempts. Please try again later.', 429, request);
		}
		const body = (await request.json().catch(() => null)) as {
			email?: string;
			password?: string;
			displayName?: string;
			app?: string;
		} | null;

		const email = body?.email?.trim().toLowerCase() || '';
		const password = body?.password || '';
		const appId = body?.app || null;

		if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
			return errorResponse('Invalid email address', 400, request);
		}
		if (password.length < 8 || password.length > 128) {
			return errorResponse('Password must be between 8 and 128 characters', 400, request);
		}

		if (appId) {
			const app = await getAppRow(env, appId);
			if (!app) return errorResponse('Invalid application', 400, request);
			if (app.admin_only === 1) {
				return errorResponse('Admin access required', 403, request, 'ADMIN_REQUIRED');
			}
			if (app.whitelist_only === 1) {
				const invited = await isEmailWhitelistedForApp(env, app.id, email);
				if (!invited) {
					return errorResponse(
						'Registration is restricted to invited beta users',
						403,
						request,
						'WHITELIST_REQUIRED'
					);
				}
			}
		}

		const existing = await getUserByEmail(env, email);
		if (existing) {
			return errorResponse('User already exists', 409, request);
		}

		const id = crypto.randomUUID();
		const hashedPassword = await bcrypt.hash(password, 10);
		const displayName = body?.displayName?.trim().slice(0, 60) || null;
		const now = Math.floor(Date.now() / 1000);

		await env.USERS_DB.prepare(
			`INSERT INTO users (id, email, password, role, email_verified, display_name, avatar_type, created_at)
       VALUES (?, ?, ?, 'user', 0, ?, 'gravatar', ?)`
		)
			.bind(id, email, hashedPassword, displayName, now)
			.run();

		await recordAuthEvent(env, { userId: id, eventType: 'register', appId });

		const rawToken = randomToken(32);
		const tokenHash = await sha256Hex(rawToken);
		await env.USERS_DB.prepare(
			'INSERT INTO email_tokens (token_hash, user_id, type, app_id, expires_at) VALUES (?, ?, ?, ?, ?)'
		)
			.bind(tokenHash, id, 'verify_email', appId, now + 24 * 3600)
			.run();

		await checkEmailRateLimit(env, 'verify', email, 60);
		const mailRes = await sendVerificationEmail(env, email, rawToken, appId);

		return jsonResponse(
			{
				requiresVerification: true,
				email,
				emailSent: mailRes.sent,
			},
			201,
			request
		);
	}

	// --- Login (POST /api/auth/login) ---
	if (pathname === '/api/auth/login' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			email?: string;
			password?: string;
			app?: string;
			environment?: string;
			redirectUri?: string;
			state?: string;
			codeChallenge?: string;
			codeChallengeMethod?: string;
		} | null;

		const email = body?.email?.trim().toLowerCase() || '';
		const password = body?.password || '';
		if (!email || !password || password.length > 128) {
			return errorResponse('Email and password are required', 400, request);
		}

		const ip = getClientIp(request);
		const ipAllowed = await checkAuthRateLimit(env, 'login_ip', ip, 30, 60);
		if (!ipAllowed) {
			return errorResponse('Too many login attempts. Please wait a minute.', 429, request);
		}
		const userAllowed = await checkAuthRateLimit(env, 'login_user', `${ip}:${email}`, 15, 300);
		if (!userAllowed) {
			return errorResponse('Too many login attempts for this account. Please wait a few minutes.', 429, request);
		}

		const user = await getUserByEmail(env, email);
		if (!user) {
			return errorResponse('Invalid credentials', 401, request);
		}
		if (user.is_disabled === 1) {
			return errorResponse('Your account has been disabled', 403, request, 'ACCOUNT_DISABLED');
		}
		if (!user.password) {
			return errorResponse(
				'This account uses Google or Passkey sign-in',
				401,
				request,
				'NO_PASSWORD_SET'
			);
		}

		const match = await bcrypt.compare(password, user.password);
		if (!match) {
			return errorResponse('Invalid credentials', 401, request);
		}

		if (user.email_verified !== 1) {
			return errorResponse(
				'Please verify your email address before signing in',
				403,
				request,
				'EMAIL_NOT_VERIFIED'
			);
		}

		if (user.totp_enabled === 1) {
			const mfaToken = randomToken(24);
			const payload: MfaChallengePayload = {
				userId: user.id,
				appId: body?.app,
				environment: body?.environment,
				redirectUri: body?.redirectUri,
				state: body?.state,
				codeChallenge: body?.codeChallenge,
				codeChallengeMethod: body?.codeChallengeMethod,
			};
			await env.USERS_KV.put(`mfa_challenge:${mfaToken}`, JSON.stringify(payload), {
				expirationTtl: 300,
			});
			return jsonResponse({ requires2FA: true, mfaToken }, 200, request);
		}

		return completeLoginResponse({
			request,
			env,
			user,
			appId: body?.app,
			environment: body?.environment,
			redirectUri: body?.redirectUri,
			state: body?.state,
			codeChallenge: body?.codeChallenge,
			codeChallengeMethod: body?.codeChallengeMethod,
		});
	}

	// --- 2FA Challenge Verification (POST /api/auth/2fa/verify) ---
	if (pathname === '/api/auth/2fa/verify' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			mfaToken?: string;
			code?: string;
		} | null;
		if (!body?.mfaToken || !body?.code) {
			return errorResponse('mfaToken and code are required', 400, request);
		}

		const raw = await env.USERS_KV.get(`mfa_challenge:${body.mfaToken}`);
		if (!raw) return errorResponse('2FA session expired', 400, request);
		let challenge: MfaChallengePayload;
		try {
			challenge = JSON.parse(raw) as MfaChallengePayload;
		} catch {
			await env.USERS_KV.delete(`mfa_challenge:${body.mfaToken}`);
			return errorResponse('2FA session expired', 400, request);
		}

		const user = await getUserById(env, challenge.userId);
		if (!user || !user.totp_secret_enc) {
			return errorResponse('2FA configuration not found', 400, request);
		}

		const secret = await decryptSecret(env, user.totp_secret_enc);
		let verified = await verifyTotpCode(secret, body.code);

		if (!verified && user.totp_recovery_codes) {
			const codeHash = await sha256Hex(body.code.trim().toUpperCase());
			try {
				const codes = JSON.parse(user.totp_recovery_codes) as string[];
				if (Array.isArray(codes)) {
					let matchedIdx = -1;
					for (let i = 0; i < codes.length; i++) {
						if (typeof codes[i] === 'string' && timingSafeEqual(codes[i], codeHash)) {
							matchedIdx = i;
						}
					}
					if (matchedIdx !== -1) {
						verified = true;
						codes.splice(matchedIdx, 1);
						await env.USERS_DB.prepare('UPDATE users SET totp_recovery_codes = ? WHERE id = ?')
							.bind(JSON.stringify(codes), user.id)
							.run();
					}
				}
			} catch {
				verified = false;
			}
		}

		if (!verified) {
			const nextAttempts = (challenge.attempts ?? 0) + 1;
			if (nextAttempts >= MFA_MAX_ATTEMPTS) {
				await env.USERS_KV.delete(`mfa_challenge:${body.mfaToken}`);
				return errorResponse('Too many invalid 2FA attempts. Please sign in again.', 429, request);
			}
			await env.USERS_KV.put(
				`mfa_challenge:${body.mfaToken}`,
				JSON.stringify({ ...challenge, attempts: nextAttempts }),
				{ expirationTtl: 300 }
			);
			return errorResponse('Invalid 2FA code', 401, request);
		}

		await env.USERS_KV.delete(`mfa_challenge:${body.mfaToken}`);
		return completeLoginResponse({
			request,
			env,
			user,
			appId: challenge.appId,
			environment: challenge.environment,
			redirectUri: challenge.redirectUri,
			state: challenge.state,
			codeChallenge: challenge.codeChallenge,
			codeChallengeMethod: challenge.codeChallengeMethod,
		});
	}

	// --- Email Verification (POST /api/auth/verify-email) ---
	if (pathname === '/api/auth/verify-email' && request.method === 'POST') {
		const ip = getClientIp(request);
		if (!(await checkAuthRateLimit(env, 'verify_email_ip', ip, 20, 60))) {
			return errorResponse('Too many verification attempts. Please wait a minute.', 429, request);
		}
		const body = (await request.json().catch(() => null)) as { token?: string } | null;
		if (!body?.token) return errorResponse('Verification token is required', 400, request);

		const tokenHash = await sha256Hex(body.token);
		const now = Math.floor(Date.now() / 1000);
		const row = await env.USERS_DB.prepare(
			"SELECT * FROM email_tokens WHERE token_hash = ? AND type = 'verify_email'"
		)
			.bind(tokenHash)
			.first<EmailTokenRow>();

		if (!row || row.used_at !== null || row.expires_at < now) {
			return errorResponse('Verification link is invalid or expired', 400, request);
		}

		await Promise.all([
			env.USERS_DB.prepare('UPDATE email_tokens SET used_at = ? WHERE token_hash = ?')
				.bind(now, tokenHash)
				.run(),
			env.USERS_DB.prepare(
				'UPDATE users SET email_verified = 1, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?'
			)
				.bind(now, row.user_id)
				.run(),
		]);

		return jsonResponse({ verified: true, appId: row.app_id }, 200, request);
	}

	// --- Resend Verification (POST /api/auth/resend-verification) ---
	if (pathname === '/api/auth/resend-verification' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			email?: string;
			app?: string;
		} | null;
		const email = body?.email?.trim().toLowerCase() || '';
		if (!email) return errorResponse('Email is required', 400, request);

		const allowed = await checkEmailRateLimit(env, 'verify', email, 60);
		if (!allowed) {
			return errorResponse('Please wait 60 seconds before requesting another email', 429, request);
		}

		const user = await getUserByEmail(env, email);
		if (user && user.email_verified !== 1) {
			const now = Math.floor(Date.now() / 1000);
			const rawToken = randomToken(32);
			const tokenHash = await sha256Hex(rawToken);
			await env.USERS_DB.prepare(
				'INSERT INTO email_tokens (token_hash, user_id, type, app_id, expires_at) VALUES (?, ?, ?, ?, ?)'
			)
				.bind(tokenHash, user.id, 'verify_email', body?.app || null, now + 24 * 3600)
				.run();
			await sendVerificationEmail(env, user.email, rawToken, body?.app || null);
		}

		return jsonResponse({
			message: 'If your account exists and is unverified, a verification email was sent.',
		}, 200, request);
	}

	// --- Forgot Password (POST /api/auth/forgot-password) ---
	if (pathname === '/api/auth/forgot-password' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			email?: string;
			app?: string;
		} | null;
		const email = body?.email?.trim().toLowerCase() || '';
		if (!email) return errorResponse('Email is required', 400, request);

		const allowed = await checkEmailRateLimit(env, 'reset', email, 60);
		if (!allowed) {
			return errorResponse('Please wait 60 seconds before requesting another reset', 429, request);
		}

		const user = await getUserByEmail(env, email);
		if (user) {
			const now = Math.floor(Date.now() / 1000);
			const rawToken = randomToken(32);
			const tokenHash = await sha256Hex(rawToken);
			await env.USERS_DB.prepare(
				'INSERT INTO email_tokens (token_hash, user_id, type, app_id, expires_at) VALUES (?, ?, ?, ?, ?)'
			)
				.bind(tokenHash, user.id, 'reset_password', body?.app || null, now + 3600)
				.run();
			await sendPasswordResetEmail(env, user.email, rawToken, body?.app || null);
		}

		return jsonResponse({
			message: 'If an account matches that email, a password reset link was sent.',
		}, 200, request);
	}

	// --- Reset Password (POST /api/auth/reset-password) ---
	if (pathname === '/api/auth/reset-password' && request.method === 'POST') {
		const ip = getClientIp(request);
		if (!(await checkAuthRateLimit(env, 'reset_password_ip', ip, 20, 60))) {
			return errorResponse('Too many reset attempts. Please wait a minute.', 429, request);
		}
		const body = (await request.json().catch(() => null)) as {
			token?: string;
			newPassword?: string;
		} | null;
		if (!body?.token || !body?.newPassword || body.newPassword.length < 8 || body.newPassword.length > 128) {
			return errorResponse('Token and password (8-128 chars) are required', 400, request);
		}

		const tokenHash = await sha256Hex(body.token);
		const now = Math.floor(Date.now() / 1000);
		const row = await env.USERS_DB.prepare(
			"SELECT * FROM email_tokens WHERE token_hash = ? AND type = 'reset_password'"
		)
			.bind(tokenHash)
			.first<EmailTokenRow>();

		if (!row || row.used_at !== null || row.expires_at < now) {
			return errorResponse('Reset link is invalid or expired', 400, request);
		}

		const hashed = await bcrypt.hash(body.newPassword, 10);
		await Promise.all([
			env.USERS_DB.prepare('UPDATE email_tokens SET used_at = ? WHERE token_hash = ?')
				.bind(now, tokenHash)
				.run(),
			env.USERS_DB.prepare(
				'UPDATE users SET password = ?, email_verified = 1, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?'
			)
				.bind(hashed, now, row.user_id)
				.run(),
			// Revoke all existing sessions on password reset
			env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE user_id = ?')
				.bind(row.user_id)
				.run(),
		]);

		return jsonResponse({ reset: true, appId: row.app_id }, 200, request);
	}

	// --- Google OAuth Start (GET /api/auth/google & /auth/google) ---
	if (
		(pathname === '/api/auth/google' || pathname === '/auth/google') &&
		request.method === 'GET'
	) {
		const mode = url.searchParams.get('mode') === 'link' ? 'link' : 'login';
		const appId = url.searchParams.get('app') || undefined;
		let userId: string | undefined;

		if (mode === 'link') {
			const auth = await authenticateRequest(request, env);
			if (!auth) return errorResponse('Authentication required to link Google', 401, request);
			userId = auth.user.id;
		} else if (appId) {
			const app = await getAppRow(env, appId);
			if (!app) return errorResponse('Invalid application', 400, request);
		}

		const oauthState = crypto.randomUUID();
		const statePayload: OAuthStatePayload = {
			mode,
			userId,
			appId,
			environment: url.searchParams.get('environment') || url.searchParams.get('env') || undefined,
			redirectUri: url.searchParams.get('redirect_uri') || undefined,
			state: url.searchParams.get('state') || undefined,
			codeChallenge: url.searchParams.get('code_challenge') || undefined,
			codeChallengeMethod: url.searchParams.get('code_challenge_method') || undefined,
		};

		await env.USERS_KV.put(`oauth_state_${oauthState}`, JSON.stringify(statePayload), {
			expirationTtl: 300,
		});

		const params = new URLSearchParams({
			response_type: 'code',
			client_id: env.GOOGLE_CLIENT_ID,
			redirect_uri: env.GOOGLE_REDIRECT_URI,
			scope: 'openid email profile',
			state: oauthState,
			prompt: 'select_account',
		});

		return Response.redirect(
			`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
			302
		);
	}

	// --- Google OAuth Callback (GET /api/auth/google/callback & /auth/google/callback) ---
	if (
		(pathname === '/api/auth/google/callback' || pathname === '/auth/google/callback') &&
		request.method === 'GET'
	) {
		const code = url.searchParams.get('code');
		const oauthState = url.searchParams.get('state');
		const ssoOrigin = getSsoOrigin(request, env);

		if (!code || !oauthState) {
			return Response.redirect(`${ssoOrigin}/login?error=missing_oauth_params`, 302);
		}

		const rawState = await env.USERS_KV.get(`oauth_state_${oauthState}`);
		if (!rawState) {
			return Response.redirect(`${ssoOrigin}/login?error=invalid_oauth_state`, 302);
		}
		await env.USERS_KV.delete(`oauth_state_${oauthState}`);

		let parsedState: OAuthStatePayload;
		try {
			parsedState = JSON.parse(rawState) as OAuthStatePayload;
		} catch {
			// Fallback if legacy plain string stored in KV
			parsedState = { mode: 'login', appId: rawState };
		}

		const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				code,
				client_id: env.GOOGLE_CLIENT_ID,
				client_secret: env.GOOGLE_CLIENT_SECRET,
				redirect_uri: env.GOOGLE_REDIRECT_URI,
				grant_type: 'authorization_code',
			}),
		});

		if (!tokenRes.ok) {
			return Response.redirect(`${ssoOrigin}/login?error=google_token_exchange_failed`, 302);
		}

		const tokenJson = (await tokenRes.json()) as { access_token?: string };
		if (!tokenJson.access_token) {
			return Response.redirect(`${ssoOrigin}/login?error=google_no_access_token`, 302);
		}

		const userinfoRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
			headers: { Authorization: `Bearer ${tokenJson.access_token}` },
		});
		if (!userinfoRes.ok) {
			return Response.redirect(`${ssoOrigin}/login?error=google_userinfo_failed`, 302);
		}

		const info = (await userinfoRes.json()) as {
			sub?: string;
			email?: string;
			email_verified?: boolean;
			picture?: string;
			name?: string;
		};
		if (!info.sub || !info.email) {
			return Response.redirect(`${ssoOrigin}/login?error=google_missing_profile`, 302);
		}

		const googleId = info.sub;
		const email = info.email.trim().toLowerCase();
		const googlePicture = info.picture || null;
		const now = Math.floor(Date.now() / 1000);

		// Mode: Link Google to an existing logged-in account from Accounts Center
		if (parsedState.mode === 'link' && parsedState.userId) {
			const sessionAuth = await authenticateRequest(request, env);
			if (!sessionAuth || sessionAuth.user.id !== parsedState.userId) {
				return Response.redirect(`${ssoOrigin}/account?tab=security&error=link_session_mismatch`, 302);
			}
			const existingGoogleOwner = await env.USERS_DB.prepare(
				'SELECT id FROM users WHERE google_id = ? AND id != ?'
			)
				.bind(googleId, parsedState.userId)
				.first<{ id: string }>();
			if (existingGoogleOwner) {
				return Response.redirect(`${ssoOrigin}/account?tab=security&error=google_already_linked`, 302);
			}
			await env.USERS_DB.prepare(
				'UPDATE users SET google_id = ?, google_picture = ? WHERE id = ?'
			)
				.bind(googleId, googlePicture, parsedState.userId)
				.run();
			return Response.redirect(`${ssoOrigin}/account?tab=security&linked=google`, 302);
		}

		// Mode: Login / Auto-link by verified email
		let user = await env.USERS_DB.prepare(
			'SELECT * FROM users WHERE google_id = ? OR LOWER(email) = LOWER(?)'
		)
			.bind(googleId, email)
			.first<UserRow>();

		if (user) {
			// Auto-link Google if user previously registered via password with matching email
			if (!user.google_id && info.email_verified === false) {
				return Response.redirect(`${ssoOrigin}/login?error=google_email_unverified`, 302);
			}
			await env.USERS_DB.prepare(
				`UPDATE users
         SET google_id = COALESCE(google_id, ?),
             google_picture = ?,
             email_verified = 1,
             email_verified_at = COALESCE(email_verified_at, ?),
             display_name = COALESCE(display_name, ?)
         WHERE id = ?`
			)
				.bind(googleId, googlePicture, now, info.name || null, user.id)
				.run();
			user = (await getUserById(env, user.id))!;
		} else {
			const id = crypto.randomUUID();
			await env.USERS_DB.prepare(
				`INSERT INTO users (id, email, google_id, google_picture, role, email_verified, email_verified_at, display_name, avatar_type, created_at)
         VALUES (?, ?, ?, ?, 'user', 1, ?, ?, ?, ?)`
			)
				.bind(
					id,
					email,
					googleId,
					googlePicture,
					now,
					info.name || null,
					googlePicture ? 'google' : 'gravatar',
					now
				)
				.run();
			await recordAuthEvent(env, {
				userId: id,
				eventType: 'register',
				appId: parsedState.appId || null,
			});
			user = (await getUserById(env, id))!;
		}

		if (user.is_disabled === 1) {
			const appQuery = parsedState.appId ? `app=${encodeURIComponent(parsedState.appId)}&` : '';
			return Response.redirect(`${ssoOrigin}/login?${appQuery}error=account_disabled`, 302);
		}

		const appQuery = parsedState.appId ? `app=${encodeURIComponent(parsedState.appId)}&` : '';

		// Enforce admin_only / whitelist BEFORE minting session or auth_code
		let app: AppRow | null = null;
		let targetRedirect: string | null = null;
		if (parsedState.appId) {
			app = await getAppRow(env, parsedState.appId);
			if (!app) {
				return Response.redirect(`${ssoOrigin}/login?error=invalid_app`, 302);
			}
			const access = await canUserAccessApp(env, user, app, parsedState.environment);
			if (!access.allowed) {
				const errCode =
					access.reason === 'WHITELIST_REQUIRED' ? 'whitelist_required' : 'admin_required';
				return Response.redirect(`${ssoOrigin}/login?${appQuery}error=${errCode}`, 302);
			}
			targetRedirect = await resolveRedirectUri(
				env,
				app,
				parsedState.redirectUri,
				parsedState.environment
			);
			if (!targetRedirect) {
				return Response.redirect(`${ssoOrigin}/login?${appQuery}error=invalid_redirect`, 302);
			}
		}

		// Enforce optional 2FA even when signing in via Google
		if (user.totp_enabled === 1) {
			const mfaToken = randomToken(24);
			const mfaPayload: MfaChallengePayload = {
				userId: user.id,
				appId: parsedState.appId,
				environment: parsedState.environment,
				redirectUri: parsedState.redirectUri,
				state: parsedState.state,
				codeChallenge: parsedState.codeChallenge,
				codeChallengeMethod: parsedState.codeChallengeMethod,
			};
			await env.USERS_KV.put(`mfa_challenge:${mfaToken}`, JSON.stringify(mfaPayload), {
				expirationTtl: 300,
			});
			return Response.redirect(
				`${ssoOrigin}/login?${appQuery}mfaToken=${encodeURIComponent(mfaToken)}`,
				302
			);
		}

		const session = await createSessionToken(
			env,
			user,
			'sso_session',
			request.headers.get('User-Agent')
		);
		const cookie = serializeCookie(SSO_COOKIE_NAME, session.token, request, SESSION_TTL_SECONDS);

		let destination = `${ssoOrigin}/account`;
		if (app && targetRedirect) {
			destination = await createAuthCodeRedirect({
				env,
				user,
				app,
				redirectUri: targetRedirect,
				state: parsedState.state,
				codeChallenge: parsedState.codeChallenge,
				codeChallengeMethod: parsedState.codeChallengeMethod,
				ssoJti: session.jti,
			});
		}

		return new Response(null, {
			status: 302,
			headers: {
				Location: destination,
				'Set-Cookie': cookie,
			},
		});
	}

	// --- Passkey Passwordless Login Options (POST /api/auth/passkey/login/options) ---
	if (pathname === '/api/auth/passkey/login/options' && request.method === 'POST') {
		const body = (await request.json().catch(() => ({}))) as {
			email?: string;
			app?: string;
			environment?: string;
			redirectUri?: string;
			state?: string;
			codeChallenge?: string;
			codeChallengeMethod?: string;
		};

		let allowCredentials: PasskeyDescriptor[] | undefined;
		if (body.email?.trim()) {
			const user = await getUserByEmail(env, body.email);
			if (user) {
				const { results } = await env.USERS_DB.prepare(
					'SELECT id, transports FROM passkeys WHERE user_id = ?'
				)
					.bind(user.id)
					.all<{ id: string; transports: string | null }>();
				allowCredentials = (results || []).map((pk) => {
					let transports: string[] | undefined;
					if (pk.transports) {
						try {
							transports = JSON.parse(pk.transports);
						} catch {
							transports = undefined;
						}
					}
					return { id: pk.id, transports };
				});
			}
		}

		const options = generatePasskeyAuthenticationOptions({
			rpID: getRpId(request, env),
			allowCredentials,
		});

		const challengeId = randomToken(20);
		const payload: PasskeyChallengePayload = {
			challenge: options.challenge,
			appId: body.app,
			environment: body.environment,
			redirectUri: body.redirectUri,
			state: body.state,
			codeChallenge: body.codeChallenge,
			codeChallengeMethod: body.codeChallengeMethod,
		};
		await env.USERS_KV.put(`webauthn_auth:${challengeId}`, JSON.stringify(payload), {
			expirationTtl: 300,
		});

		return jsonResponse({ options, challengeId }, 200, request);
	}

	// --- Passkey Passwordless Login Verify (POST /api/auth/passkey/login/verify) ---
	if (pathname === '/api/auth/passkey/login/verify' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			challengeId?: string;
			response?: PasskeyAuthenticationPayload;
		} | null;
		if (!body?.challengeId || !body?.response?.id) {
			return errorResponse('challengeId and response are required', 400, request);
		}

		const raw = await env.USERS_KV.get(`webauthn_auth:${body.challengeId}`);
		if (!raw) return errorResponse('Passkey login challenge expired', 400, request);
		const stored = JSON.parse(raw) as PasskeyChallengePayload;

		const pkRow = await env.USERS_DB.prepare('SELECT * FROM passkeys WHERE id = ?')
			.bind(body.response.id)
			.first<PasskeyRow>();
		if (!pkRow) return errorResponse('Passkey not recognized', 401, request);

		const user = await getUserById(env, pkRow.user_id);
		if (!user) return errorResponse('User not found', 401, request);

		try {
			const verification = await verifyPasskeyAuthentication({
				response: body.response,
				expectedChallenge: stored.challenge,
				expectedOrigin: getOriginForWebAuthn(request, env),
				expectedRPID: getRpId(request, env),
				storedPublicKey: pkRow.public_key,
				storedCounter: pkRow.counter,
			});

			if (!verification.verified) {
				return errorResponse('Passkey authentication failed', 401, request);
			}

			await env.USERS_KV.delete(`webauthn_auth:${body.challengeId}`);
			const now = Math.floor(Date.now() / 1000);
			await env.USERS_DB.prepare(
				'UPDATE passkeys SET counter = ?, backed_up = ?, last_used_at = ? WHERE id = ?'
			)
				.bind(
					verification.newCounter,
					verification.backedUp ? 1 : 0,
					now,
					pkRow.id
				)
				.run();

			return completeLoginResponse({
				request,
				env,
				user,
				appId: stored.appId,
				environment: stored.environment,
				redirectUri: stored.redirectUri,
				state: stored.state,
				codeChallenge: stored.codeChallenge,
				codeChallengeMethod: stored.codeChallengeMethod,
			});
		} catch (err) {
			return errorResponse(
				err instanceof Error ? err.message : 'Passkey verification error',
				401,
				request
			);
		}
	}

	// --- OAuth2 Token Exchange & Refresh (POST /api/auth/token) ---
	if (pathname === '/api/auth/token' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as {
			grant_type?: string;
			code?: string;
			code_verifier?: string;
			redirect_uri?: string;
			refresh_token?: string;
			app?: string;
		} | null;

		if (!body?.grant_type) {
			return errorResponse('Missing grant_type', 400, request);
		}

		const now = Math.floor(Date.now() / 1000);

		if (body.grant_type === 'authorization_code') {
			if (!body.code) return errorResponse('Missing code', 400, request);
			const codeHash = await sha256Hex(body.code);
			const row = await env.USERS_DB.prepare('SELECT * FROM auth_codes WHERE code_hash = ?')
				.bind(codeHash)
				.first<AuthCodeRow>();

			if (!row || row.expires_at < now) {
				return errorResponse('Invalid or expired authorization code', 400, request);
			}

			// Single-use code: delete immediately
			await env.USERS_DB.prepare('DELETE FROM auth_codes WHERE code_hash = ?')
				.bind(codeHash)
				.run();

			if (body.redirect_uri && body.redirect_uri !== row.redirect_uri) {
				return errorResponse('redirect_uri mismatch', 400, request);
			}

			if (row.code_challenge) {
				if (!body.code_verifier) {
					return errorResponse('code_verifier is required for PKCE', 400, request);
				}
				const method = (row.code_challenge_method || 'S256').toUpperCase();
				if (method !== 'S256') {
					return errorResponse('Unsupported code_challenge_method', 400, request);
				}
				const computed = await sha256Base64Url(body.code_verifier);
				if (!timingSafeEqual(computed, row.code_challenge)) {
					return errorResponse('Invalid PKCE code_verifier', 400, request);
				}
			}

			const [user, app] = await Promise.all([
				getUserById(env, row.user_id),
				getAppRow(env, row.app_id),
			]);
			if (!user || !app) return errorResponse('Invalid user or application', 401, request);
			if (user.is_disabled === 1) {
				return errorResponse('Your account has been disabled', 403, request, 'ACCOUNT_DISABLED');
			}
			const envs = await getAppEnvironments(env, app.id);
			const matchedEnv = envs.find((e) => e.redirect_url === row.redirect_uri);
			const access = await canUserAccessApp(env, user, app, matchedEnv?.name);
			if (!access.allowed) {
				return errorResponse(
					access.reason === 'WHITELIST_REQUIRED'
						? 'Access restricted to beta whitelist'
						: 'Admin access required',
					403,
					request,
					access.reason
				);
			}

			const publicUser = await toPublicUser(user);
			const refresh = await createSessionToken(
				env,
				user,
				'refresh',
				request.headers.get('User-Agent'),
				{ appId: row.app_id, parentJti: row.sso_jti }
			);
			const accessToken = await signAccessToken(env, publicUser, refresh.jti, '15m');

			return jsonResponse(
				{
					access_token: accessToken,
					refresh_token: refresh.token,
					token_type: 'Bearer',
					expires_in: 900,
					user: publicUser,
				},
				200,
				request
			);
		}

		if (body.grant_type === 'refresh_token') {
			if (!body.refresh_token) return errorResponse('Missing refresh_token', 400, request);
			const dotIdx = body.refresh_token.indexOf('.');
			if (dotIdx === -1) return errorResponse('Malformed refresh_token', 401, request);

			const jti = body.refresh_token.slice(0, dotIdx);
			const secret = body.refresh_token.slice(dotIdx + 1);

			const [tokRow, storedHash] = await Promise.all([
				env.USERS_DB.prepare(
					'SELECT jti, user_id, expires_at, revoked, app_id, parent_jti FROM tokens WHERE jti = ?'
				)
					.bind(jti)
					.first<{
						jti: string;
						user_id: string;
						expires_at: number;
						revoked: number;
						app_id: string | null;
						parent_jti: string | null;
					}>(),
				env.USERS_KV.get(`rt_hash:${jti}`),
			]);

			if (!tokRow || tokRow.revoked === 1 || tokRow.expires_at < now || !storedHash) {
				return errorResponse('Refresh token expired or revoked', 401, request);
			}
			if (tokRow.parent_jti) {
				const parent = await env.USERS_DB.prepare(
					'SELECT revoked, expires_at FROM tokens WHERE jti = ?'
				)
					.bind(tokRow.parent_jti)
					.first<{ revoked: number; expires_at: number }>();
				if (!parent || parent.revoked === 1 || parent.expires_at < now) {
					return errorResponse('Parent SSO session revoked', 401, request);
				}
			}

			const candidateHash = await sha256Hex(secret);
			if (!timingSafeEqual(candidateHash, storedHash)) {
				// Possible token reuse: revoke immediately
				await env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE jti = ?')
					.bind(jti)
					.run();
				return errorResponse('Invalid refresh token', 401, request);
			}

			const user = await getUserById(env, tokRow.user_id);
			if (!user || user.is_disabled === 1) {
				return errorResponse('User not found or disabled', 401, request);
			}

			if (body.app) {
				const app = await getAppRow(env, body.app);
				if (!app) return errorResponse('Invalid app', 401, request);
				const access = await canUserAccessApp(
					env,
					user,
					app,
					(body as { environment?: string }).environment
				);
				if (!access.allowed) {
					return errorResponse(
						access.reason === 'WHITELIST_REQUIRED'
							? 'Access restricted to beta whitelist'
							: 'Admin access required',
						403,
						request,
						access.reason
					);
				}
			}

			// Rotate refresh token
			await Promise.all([
				env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE jti = ?').bind(jti).run(),
				env.USERS_KV.delete(`rt_hash:${jti}`),
			]);

			const publicUser = await toPublicUser(user);
			const nextRefresh = await createSessionToken(
				env,
				user,
				'refresh',
				request.headers.get('User-Agent'),
				{ appId: tokRow.app_id, parentJti: tokRow.parent_jti }
			);
			const accessToken = await signAccessToken(env, publicUser, nextRefresh.jti, '15m');

			return jsonResponse(
				{
					access_token: accessToken,
					refresh_token: nextRefresh.token,
					token_type: 'Bearer',
					expires_in: 900,
					user: publicUser,
				},
				200,
				request
			);
		}

		return errorResponse('Unsupported grant_type', 400, request);
	}

	// --- Logout & Revoke ---
	if (
		(pathname === '/api/auth/logout' || pathname === '/logout') &&
		(request.method === 'POST' || request.method === 'GET')
	) {
		const body =
			request.method === 'POST'
				? ((await request.json().catch(() => ({}))) as {
						access_token?: string;
						refresh_token?: string;
					})
				: {};
		const cookies = parseCookies(request);

		// Revoke sso_session cookie if present
		const cookieToken = cookies[SSO_COOKIE_NAME] || cookies['access_token'];
		if (cookieToken) {
			const res = await verifySessionJwt(env, cookieToken);
			if (res.jti) {
				await env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE jti = ? OR parent_jti = ?')
					.bind(res.jti, res.jti)
					.run();
			}
		}

		// Revoke refresh_token only if secret matches KV hash
		if (body.refresh_token && body.refresh_token.includes('.')) {
			const dotIdx = body.refresh_token.indexOf('.');
			const jti = body.refresh_token.slice(0, dotIdx);
			const secret = body.refresh_token.slice(dotIdx + 1);
			const storedHash = await env.USERS_KV.get(`rt_hash:${jti}`);
			if (storedHash && timingSafeEqual(await sha256Hex(secret), storedHash)) {
				await Promise.all([
					env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE jti = ?').bind(jti).run(),
					env.USERS_KV.delete(`rt_hash:${jti}`),
				]);
			}
		}

		// Revoke access_token jti if provided
		if (body.access_token) {
			const res = await verifySessionJwt(env, body.access_token);
			if (res.jti) {
				await env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE jti = ?')
					.bind(res.jti)
					.run();
			}
		}

		if (request.method === 'GET') {
			const ssoOrigin = getSsoOrigin(request, env);
			const returnTo = url.searchParams.get('return_to');
			let target = `${ssoOrigin}/login`;
			if (returnTo) {
				try {
					const parsed = new URL(returnTo);
					if (
						isAllowedOrigin(parsed.origin) &&
						!parsed.username &&
						!parsed.password &&
						!returnTo.includes('\\')
					) {
						target = parsed.toString();
					}
				} catch {
					// keep default login URL
				}
			}
			const headers = new Headers({
				Location: target,
				...SECURITY_HEADERS,
			});
			clearSsoCookiesOnHeaders(headers, request);
			return new Response(null, { status: 302, headers });
		}

		const headers = new Headers({
			'Content-Type': 'application/json',
			...SECURITY_HEADERS,
			'Cache-Control': 'no-store',
			...buildCorsHeaders(request),
		});
		clearSsoCookiesOnHeaders(headers, request);
		return new Response(JSON.stringify({ message: 'Logged out' }), { status: 200, headers });
	}

	if (
		(pathname === '/api/auth/revoke' || pathname === '/revoke') &&
		request.method === 'POST'
	) {
		const body = (await request.json().catch(() => ({}))) as {
			access_token?: string;
			refresh_token?: string;
		};
		if (body.refresh_token && body.refresh_token.includes('.')) {
			const dotIdx = body.refresh_token.indexOf('.');
			const jti = body.refresh_token.slice(0, dotIdx);
			const secret = body.refresh_token.slice(dotIdx + 1);
			const storedHash = await env.USERS_KV.get(`rt_hash:${jti}`);
			if (!storedHash || !timingSafeEqual(await sha256Hex(secret), storedHash)) {
				return errorResponse('Invalid refresh token', 401, request);
			}
			await Promise.all([
				env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE jti = ?').bind(jti).run(),
				env.USERS_KV.delete(`rt_hash:${jti}`),
			]);
			return jsonResponse({ message: 'Token revoked' }, 200, request);
		}
		if (body.access_token) {
			const res = await verifySessionJwt(env, body.access_token);
			if (res.jti) {
				await env.USERS_DB.prepare('UPDATE tokens SET revoked = 1 WHERE jti = ?')
					.bind(res.jti)
					.run();
				return jsonResponse({ message: 'Token revoked' }, 200, request);
			}
		}
		return errorResponse('Failed to revoke token', 400, request);
	}

	// --- Backwards-compatible HTTP /validate endpoint ---
	if (pathname === '/validate' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as { token?: string } | null;
		const appName = url.searchParams.get('app');
		if (!body?.token || !appName) {
			return errorResponse('Missing token or app', 400, request);
		}
		const res = await verifySessionJwt(env, body.token, {
			checkRevocation: true,
			requiredApp: appName,
		});
		return jsonResponse({ valid: res.valid }, 200, request);
	}

	return errorResponse('Not Found', 404, request);
}
