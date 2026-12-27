import { env, createExecutionContext, waitOnExecutionContext, SELF } from 'cloudflare:test';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import worker from '../src/index';
import { sha256Base64Url, sha256Hex, base64UrlEncode, sha256Bytes } from '../src/crypto';
import migration0001 from '../migrations/0001_initial.sql?raw';
import migration0002 from '../migrations/0002_sso_complete.sql?raw';
import migration0003 from '../migrations/0003_whitelist_and_apps.sql?raw';
import migration0004 from '../migrations/0004_app_environments_and_user_status.sql?raw';
import migration0005 from '../migrations/0005_user_groups_and_env_whitelist.sql?raw';
import migration0006 from '../migrations/0006_login_url_and_api_keys.sql?raw';
import migration0007 from '../migrations/0007_token_app_and_parent.sql?raw';
import migration0008 from '../migrations/0008_auth_events.sql?raw';

async function runSqlStatements(sql: string) {
	const cleaned = sql
		.split('\n')
		.filter((l) => !l.trim().startsWith('--'))
		.join('\n');
	const statements = cleaned
		.split(';')
		.map((s) => s.trim())
		.filter(Boolean);
	for (const stmt of statements) {
		await env.USERS_DB.prepare(stmt).run();
	}
}

async function computeTestTotp(secret: string): Promise<string> {
	const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
	let bits = 0;
	let value = 0;
	const bytes: number[] = [];
	for (const ch of secret.toUpperCase()) {
		const idx = ALPHABET.indexOf(ch);
		if (idx === -1) continue;
		value = (value << 5) | idx;
		bits += 5;
		if (bits >= 8) {
			bytes.push((value >>> (bits - 8)) & 255);
			bits -= 8;
		}
	}
	const key = await crypto.subtle.importKey(
		'raw',
		new Uint8Array(bytes),
		{ name: 'HMAC', hash: 'SHA-1' },
		false,
		['sign']
	);
	const step = Math.floor(Date.now() / 1000 / 30);
	const buf = new ArrayBuffer(8);
	const view = new DataView(buf);
	view.setUint32(0, Math.floor(step / 0x100000000), false);
	view.setUint32(4, step >>> 0, false);
	const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
	const offset = sig[sig.length - 1] & 0x0f;
	const code =
		((sig[offset] & 0x7f) << 24) |
		((sig[offset + 1] & 0xff) << 16) |
		((sig[offset + 2] & 0xff) << 8) |
		(sig[offset + 3] & 0xff);
	return (code % 1_000_000).toString().padStart(6, '0');
}

describe('auth-2 SSO Worker', () => {
	const originalFetch = globalThis.fetch;

	const sentMailCalls: Array<Record<string, unknown>> = [];

	beforeAll(async () => {
		Object.defineProperty(env, 'MAILER', {
			configurable: true,
			value: {
				send: async (input: Record<string, unknown>) => {
					sentMailCalls.push(input);
					return { ok: true, logId: 'mock-log-id', status: 'sent', resendId: 'mock-email-id' };
				},
				listLogs: async () => ({ items: [], total: 0, metrics: { sent7d: 0, delivered7d: 0, failed7d: 0, intercepted7d: 0, deliveryRate: null } }),
				getLog: async () => null,
				retryLog: async () => ({ ok: true, logId: 'mock-retry-id', status: 'sent' }),
				sendTestEmail: async () => ({ ok: true, logId: 'mock-test-id', status: 'intercepted' }),
				listTemplates: async () => ({ senders: {}, templates: [] }),
				setTemplateOverride: async () => ({ ok: true }),
				recordWebhookEvent: async () => ({ ok: true, updated: 1 }),
			},
		});

		globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
			if (url.startsWith('https://api.resend.com/')) {
				return new Response(JSON.stringify({ id: 'mock-email-id' }), {
					status: 200,
					headers: { 'content-type': 'application/json' },
				});
			}
			throw new Error(`Blocked unexpected outbound fetch in tests: ${url}`);
		}) as typeof fetch;

		await runSqlStatements(migration0001);
		await runSqlStatements(migration0002);
		await runSqlStatements(migration0003);
		await runSqlStatements(migration0004);
		await runSqlStatements(migration0005);
		await runSqlStatements(migration0006);
		await runSqlStatements(migration0007);
		await runSqlStatements(migration0008);
	});

	afterAll(() => {
		globalThis.fetch = originalFetch;
	});

	it('serves service metadata and JWKS', async () => {
		const rootRes = await SELF.fetch('https://sso.eze.net.ar/');
		expect(rootRes.status).toBe(200);
		const rootJson = (await rootRes.json()) as { service: string; jwks: string };
		expect(rootJson.service).toBe('auth-2');

		const jwksRes = await SELF.fetch('https://sso.eze.net.ar/.well-known/jwks.json');
		expect(jwksRes.status).toBe(200);
		const jwks = (await jwksRes.json()) as { keys: Array<{ alg: string; kty: string; kid: string }> };
		expect(jwks.keys).toHaveLength(1);
		expect(['ES256', 'RS256']).toContain(jwks.keys[0].alg);
		expect(['EC', 'RSA']).toContain(jwks.keys[0].kty);
		expect(jwks.keys[0].kid).toBeTruthy();
	});

	it('returns public app theming from D1', async () => {
		const dashRes = await SELF.fetch('https://sso.eze.net.ar/api/apps/dashboard');
		expect(dashRes.status).toBe(200);
		const dash = (await dashRes.json()) as { title: string; backgroundColor: string; adminOnly: boolean };
		expect(dash.title).toBe('Dashboard');
		expect(dash.backgroundColor).toBe('#052e16');
		expect(dash.adminOnly).toBe(true);

		const qmpRes = await SELF.fetch('https://sso.eze.net.ar/api/apps/que-me-pongo');
		expect(qmpRes.status).toBe(200);
		const qmp = (await qmpRes.json()) as { backgroundColor: string; adminOnly: boolean };
		expect(qmp.backgroundColor).toBe('#111827');
		expect(qmp.adminOnly).toBe(false);
	});

	it('completes register -> email verification -> PKCE login -> token exchange -> refresh rotation', async () => {
		// 1. Register user on non-admin app
		const regRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/register', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				email: 'alice@example.com',
				password: 'SuperSecretPassword123',
				displayName: 'Alice',
				app: 'app-1',
			}),
		});
		expect(regRes.status).toBe(201);
		const regJson = (await regRes.json()) as { requiresVerification: boolean };
		expect(regJson.requiresVerification).toBe(true);

		// 2. Unverified login should be blocked
		const blockedLogin = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				email: 'alice@example.com',
				password: 'SuperSecretPassword123',
				app: 'app-1',
			}),
		});
		expect(blockedLogin.status).toBe(403);
		const blockedJson = (await blockedLogin.json()) as { code: string };
		expect(blockedJson.code).toBe('EMAIL_NOT_VERIFIED');

		// 3. Verify email using stored token hash replacement for test
		const userRow = await env.USERS_DB.prepare('SELECT id FROM users WHERE email = ?')
			.bind('alice@example.com')
			.first<{ id: string }>();
		expect(userRow).toBeTruthy();

		const rawVerifyToken = 'test-verify-token-alice';
		await env.USERS_DB.prepare(
			"INSERT INTO email_tokens (token_hash, user_id, type, app_id, expires_at) VALUES (?, ?, 'verify_email', 'app-1', ?)"
		)
			.bind(await sha256Hex(rawVerifyToken), userRow!.id, Math.floor(Date.now() / 1000) + 3600)
			.run();

		const verifyRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/verify-email', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ token: rawVerifyToken }),
		});
		expect(verifyRes.status).toBe(200);

		// 4. Login with PKCE S256
		const verifier = 'verifier-secret-string-for-pkce-testing-1234567890';
		const challenge = await sha256Base64Url(verifier);
		const loginRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				email: 'alice@example.com',
				password: 'SuperSecretPassword123',
				app: 'app-1',
				redirectUri: 'https://app-1.ezegatica.com/api/auth/callback',
				state: 'xyz-state',
				codeChallenge: challenge,
				codeChallengeMethod: 'S256',
			}),
		});
		expect(loginRes.status).toBe(200);
		const loginJson = (await loginRes.json()) as { redirect: string };
		const redirectUrl = new URL(loginJson.redirect);
		const code = redirectUrl.searchParams.get('code');
		expect(code).toBeTruthy();
		expect(redirectUrl.searchParams.get('state')).toBe('xyz-state');

		// 5. Exchange code for tokens (wrong verifier fails)
		const badTokenRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				grant_type: 'authorization_code',
				code,
				code_verifier: 'wrong-verifier',
				redirect_uri: 'https://app-1.ezegatica.com/api/auth/callback',
			}),
		});
		expect(badTokenRes.status).toBe(400);

		// Re-issue code via silent session cookie for valid exchange
		const setCookie = loginRes.headers.get('Set-Cookie')!;
		const ssoCookie = setCookie.split(';')[0];
		const sessionRes = await SELF.fetch(
			`https://sso.eze.net.ar/api/auth/session?app=app-1&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`,
			{ headers: { Cookie: ssoCookie } }
		);
		expect(sessionRes.status).toBe(200);
		const sessionJson = (await sessionRes.json()) as { redirect: string };
		const freshCode = new URL(sessionJson.redirect).searchParams.get('code')!;

		const tokenRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				grant_type: 'authorization_code',
				code: freshCode,
				code_verifier: verifier,
				redirect_uri: 'https://app-1.ezegatica.com/api/auth/callback',
			}),
		});
		expect(tokenRes.status).toBe(200);
		const tokens = (await tokenRes.json()) as {
			access_token: string;
			refresh_token: string;
			user: { email: string; role: string; emailVerified: boolean };
		};
		expect(tokens.access_token).toBeTruthy();
		expect(tokens.refresh_token).toContain('.');
		expect(tokens.user.email).toBe('alice@example.com');

		// 6. Refresh token rotation
		const refreshRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				grant_type: 'refresh_token',
				refresh_token: tokens.refresh_token,
			}),
		});
		expect(refreshRes.status).toBe(200);
		const rotated = (await refreshRes.json()) as { refresh_token: string };
		expect(rotated.refresh_token).not.toBe(tokens.refresh_token);

		// Reusing old refresh token must fail
		const reuseRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				grant_type: 'refresh_token',
				refresh_token: tokens.refresh_token,
			}),
		});
		expect(reuseRes.status).toBe(401);
	});

	it('supports 2FA TOTP, admin apps CRUD, RPC validateSSO, and cron cleanup', async () => {
		// Seed verified admin user for this isolated test DB
		const bcrypt = await import('bcryptjs');
		const adminHash = await bcrypt.default.hash('SuperSecretPassword123', 4);
		await env.USERS_DB.prepare(
			"INSERT INTO users (id, email, password, role, email_verified, email_verified_at) VALUES (?, ?, ?, 'admin', 1, strftime('%s','now'))"
		)
			.bind(crypto.randomUUID(), 'admin@example.com', adminHash)
			.run();

		// Login as admin to get session cookie & Bearer token
		const loginRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				email: 'admin@example.com',
				password: 'SuperSecretPassword123',
				app: 'dashboard',
			}),
		});
		expect(loginRes.status).toBe(200);
		const cookieHeader = loginRes.headers.get('Set-Cookie')!.split(';')[0];
		const code = new URL(((await loginRes.json()) as { redirect: string }).redirect).searchParams.get('code')!;

		const tokenRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ grant_type: 'authorization_code', code }),
		});
		const { access_token: adminBearer } = (await tokenRes.json()) as { access_token: string };

		// Setup & enable 2FA
		const setupRes = await SELF.fetch('https://sso.eze.net.ar/api/account/2fa/setup', {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}` },
		});
		expect(setupRes.status).toBe(200);
		const { secret } = (await setupRes.json()) as { secret: string };
		const totpCode = await computeTestTotp(secret);

		const enableRes = await SELF.fetch('https://sso.eze.net.ar/api/account/2fa/enable', {
			method: 'POST',
			headers: {
				Authorization: `Bearer ${adminBearer}`,
				'Content-Type': 'application/json',
			},
			body: JSON.stringify({ code: totpCode }),
		});
		expect(enableRes.status).toBe(200);
		const { recoveryCodes } = (await enableRes.json()) as { recoveryCodes: string[] };
		expect(recoveryCodes).toHaveLength(8);

		// Login now triggers 2FA challenge
		const mfaLoginRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				email: 'admin@example.com',
				password: 'SuperSecretPassword123',
				app: 'dashboard',
			}),
		});
		expect(mfaLoginRes.status).toBe(200);
		const mfaJson = (await mfaLoginRes.json()) as { requires2FA: boolean; mfaToken: string };
		expect(mfaJson.requires2FA).toBe(true);

		const verify2faRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/2fa/verify', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ mfaToken: mfaJson.mfaToken, code: recoveryCodes[0] }),
		});
		expect(verify2faRes.status).toBe(200);

		// Admin CRUD on /api/apps
		const createAppRes = await SELF.fetch('https://sso.eze.net.ar/api/apps', {
			method: 'POST',
			headers: {
				Authorization: `Bearer ${adminBearer}`,
				'Content-Type': 'application/json',
			},
			body: JSON.stringify({
				id: 'ventas',
				title: 'Ventas Admin',
				redirectUrl: 'https://ventas.ezegatica.com/api/auth/callback',
				backgroundColor: '#1e293b',
				adminOnly: true,
			}),
		});
		expect(createAppRes.status).toBe(201);

		// RPC validateSSO check (used by url-shortener)
		const ctx = createExecutionContext();
		const entrypoint = new worker(ctx, env);
		const isValidDashboard = await entrypoint.validateSSO(adminBearer, 'dashboard');
		await waitOnExecutionContext(ctx);
		expect(isValidDashboard).toBe(true);

		// Cron cleanup removes expired tokens
		await env.USERS_DB.prepare(
			"INSERT INTO tokens (jti, user_id, expires_at, revoked, type) VALUES ('expired-jti', (SELECT id FROM users LIMIT 1), 1000, 0, 'refresh')"
		).run();
		await entrypoint.scheduled({ cron: '0 4 * * *', scheduledTime: Date.now(), noRetry() {} });
		const gone = await env.USERS_DB.prepare("SELECT jti FROM tokens WHERE jti = 'expired-jti'").first();
		expect(gone).toBeNull();

		// Passkey WebAuthn registration + passwordless login with P-256 WebCrypto key
		const keyPair = (await crypto.subtle.generateKey(
			{ name: 'ECDSA', namedCurve: 'P-256' },
			true,
			['sign', 'verify']
		)) as CryptoKeyPair;
		const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));

		const regOptsRes = await SELF.fetch('https://sso.eze.net.ar/api/account/passkeys/register/options', {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, Origin: 'https://sso.eze.net.ar' },
		});
		expect(regOptsRes.status).toBe(200);
		const regOpts = (await regOptsRes.json()) as { challenge: string };

		const rpHash = await sha256Bytes(env.RP_ID || 'sso.eze.net.ar');
		const authData = new Uint8Array(37);
		authData.set(rpHash, 0);
		authData[32] = 0x01 | 0x04 | 0x08 | 0x10; // UP + UV + BE + BS
		authData[36] = 1; // counter = 1

		const regClientData = new TextEncoder().encode(
			JSON.stringify({
				type: 'webauthn.create',
				challenge: regOpts.challenge,
				origin: 'https://sso.eze.net.ar',
			})
		);
		const credId = 'test-passkey-cred-1';
		const regVerifyRes = await SELF.fetch('https://sso.eze.net.ar/api/account/passkeys/register/verify', {
			method: 'POST',
			headers: {
				Authorization: `Bearer ${adminBearer}`,
				Origin: 'https://sso.eze.net.ar',
				'Content-Type': 'application/json',
			},
			body: JSON.stringify({
				name: 'Laptop TouchID',
				response: {
					id: credId,
					type: 'public-key',
					response: {
						clientDataJSON: base64UrlEncode(regClientData),
						authenticatorData: base64UrlEncode(authData),
						publicKey: base64UrlEncode(spki),
						publicKeyAlgorithm: -7,
						transports: ['internal'],
					},
				},
			}),
		});
		expect(regVerifyRes.status).toBe(201);

		const authOptsRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/passkey/login/options', {
			method: 'POST',
			headers: { Origin: 'https://sso.eze.net.ar', 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'admin@example.com', app: 'dashboard' }),
		});
		expect(authOptsRes.status).toBe(200);
		const { options: authOpts, challengeId } = (await authOptsRes.json()) as {
			options: { challenge: string };
			challengeId: string;
		};

		const loginAuthData = new Uint8Array(37);
		loginAuthData.set(rpHash, 0);
		loginAuthData[32] = 0x05;
		loginAuthData[36] = 2;
		const loginClientData = new TextEncoder().encode(
			JSON.stringify({
				type: 'webauthn.get',
				challenge: authOpts.challenge,
				origin: 'https://sso.eze.net.ar',
			})
		);
		const loginClientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', loginClientData));
		const signedPayload = new Uint8Array(loginAuthData.length + loginClientHash.length);
		signedPayload.set(loginAuthData, 0);
		signedPayload.set(loginClientHash, loginAuthData.length);
		const sig = new Uint8Array(
			await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, signedPayload)
		);

		const authVerifyRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/passkey/login/verify', {
			method: 'POST',
			headers: { Origin: 'https://sso.eze.net.ar', 'Content-Type': 'application/json' },
			body: JSON.stringify({
				challengeId,
				response: {
					id: credId,
					type: 'public-key',
					response: {
						clientDataJSON: base64UrlEncode(loginClientData),
						authenticatorData: base64UrlEncode(loginAuthData),
						signature: base64UrlEncode(sig),
					},
				},
			}),
		});
		expect(authVerifyRes.status).toBe(200);
	});

	it('enforces app whitelist (beta) access and lists enabled apps in /api/account/apps', async () => {
		const bcrypt = await import('bcryptjs');
		const passHash = await bcrypt.default.hash('BetaPassword123', 4);
		await Promise.all([
			env.USERS_DB.prepare(
				"INSERT INTO users (id, email, password, role, email_verified, email_verified_at) VALUES (?, ?, ?, 'admin', 1, strftime('%s','now'))"
			)
				.bind(crypto.randomUUID(), 'owner@example.com', passHash)
				.run(),
			env.USERS_DB.prepare(
				"INSERT INTO users (id, email, password, role, email_verified, email_verified_at) VALUES (?, ?, ?, 'user', 1, strftime('%s','now'))"
			)
				.bind(crypto.randomUUID(), 'beta-tester@example.com', passHash)
				.run(),
			env.USERS_DB.prepare(
				"INSERT INTO users (id, email, password, role, email_verified, email_verified_at) VALUES (?, ?, ?, 'user', 1, strftime('%s','now'))"
			)
				.bind(crypto.randomUUID(), 'outsider@example.com', passHash)
				.run(),
		]);

		// Login as admin to create a whitelist-only beta app
		const adminLogin = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'owner@example.com', password: 'BetaPassword123', app: 'dashboard' }),
		});
		const adminCode = new URL(((await adminLogin.json()) as { redirect: string }).redirect).searchParams.get('code')!;
		const adminTok = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ grant_type: 'authorization_code', code: adminCode }),
		});
		const { access_token: adminBearer } = (await adminTok.json()) as { access_token: string };

		const createBetaRes = await SELF.fetch('https://sso.eze.net.ar/api/apps', {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({
				id: 'beta-app',
				title: 'Beta App',
				redirectUrl: 'https://beta.ezegatica.com/api/auth/callback',
				appUrl: 'https://beta.ezegatica.com',
				whitelistOnly: true,
			}),
		});
		expect(createBetaRes.status).toBe(201);

		// Outsider cannot login to beta-app
		const outsiderLogin = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'outsider@example.com', password: 'BetaPassword123', app: 'beta-app' }),
		});
		expect(outsiderLogin.status).toBe(403);
		const outsiderErr = (await outsiderLogin.json()) as { code: string };
		expect(outsiderErr.code).toBe('WHITELIST_REQUIRED');

		// Add beta-tester@example.com to whitelist
		const wlAdd = await SELF.fetch('https://sso.eze.net.ar/api/apps/beta-app/whitelist', {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'beta-tester@example.com' }),
		});
		expect(wlAdd.status).toBe(201);

		// Beta tester can login and sees beta-app in /api/account/apps (without admin apps)
		const betaLogin = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'beta-tester@example.com', password: 'BetaPassword123', app: 'beta-app' }),
		});
		expect(betaLogin.status).toBe(200);
		const betaCookie = betaLogin.headers.get('Set-Cookie')!.split(';')[0];

		const betaAppsRes = await SELF.fetch('https://sso.eze.net.ar/api/account/apps', {
			headers: { Cookie: betaCookie },
		});
		expect(betaAppsRes.status).toBe(200);
		const betaApps = (await betaAppsRes.json()) as Array<{ id: string }>;
		expect(betaApps.some((a) => a.id === 'beta-app')).toBe(true);
		expect(betaApps.some((a) => a.id === 'dashboard')).toBe(false);

		// Outsider does NOT see beta-app in /api/account/apps
		const outsiderAccountLogin = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'outsider@example.com', password: 'BetaPassword123' }),
		});
		const outsiderCookie = outsiderAccountLogin.headers.get('Set-Cookie')!.split(';')[0];
		const outsiderAppsRes = await SELF.fetch('https://sso.eze.net.ar/api/account/apps', {
			headers: { Cookie: outsiderCookie },
		});
		const outsiderApps = (await outsiderAppsRes.json()) as Array<{ id: string }>;
		expect(outsiderApps.some((a) => a.id === 'beta-app')).toBe(false);
	});

	it('resolves app environments and supports admin disable/unverify/delete user controls', async () => {
		const dashProd = await SELF.fetch('https://sso.eze.net.ar/api/apps/dashboard');
		expect(dashProd.status).toBe(200);
		const prodJson = (await dashProd.json()) as {
			redirectUrl: string;
			environment: string;
			environments: Array<{ name: string; redirectUrl: string }>;
		};
		expect(prodJson.environment).toBe('production');
		expect(prodJson.redirectUrl).toBe('https://admin.ezegatica.com/api/auth/callback');
		expect(prodJson.environments.some((e) => e.name === 'local')).toBe(true);

		const dashLocal = await SELF.fetch('https://sso.eze.net.ar/api/apps/dashboard?environment=local');
		expect(dashLocal.status).toBe(200);
		const localJson = (await dashLocal.json()) as { redirectUrl: string; environment: string };
		expect(localJson.environment).toBe('local');
		expect(localJson.redirectUrl).toBe('http://localhost:3000/api/auth/callback');

		const bcrypt = await import('bcryptjs');
		const passHash = await bcrypt.default.hash('UserPass1234', 4);
		const adminId = crypto.randomUUID();
		const targetId = crypto.randomUUID();
		await Promise.all([
			env.USERS_DB.prepare(
				"INSERT INTO users (id, email, password, role, email_verified, email_verified_at) VALUES (?, ?, ?, 'admin', 1, strftime('%s','now'))"
			)
				.bind(adminId, 'root-admin@example.com', passHash)
				.run(),
			env.USERS_DB.prepare(
				"INSERT INTO users (id, email, password, role, email_verified, email_verified_at) VALUES (?, ?, ?, 'user', 1, strftime('%s','now'))"
			)
				.bind(targetId, 'target-user@example.com', passHash)
				.run(),
		]);

		const adminLogin = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'root-admin@example.com', password: 'UserPass1234', app: 'dashboard' }),
		});
		const adminCode = new URL(((await adminLogin.json()) as { redirect: string }).redirect).searchParams.get('code')!;
		const adminTok = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ grant_type: 'authorization_code', code: adminCode }),
		});
		const { access_token: adminBearer } = (await adminTok.json()) as { access_token: string };

		// Self-disable must be rejected
		const selfDisable = await SELF.fetch(`https://sso.eze.net.ar/api/users/${adminId}/status`, {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({ disabled: true }),
		});
		expect(selfDisable.status).toBe(400);

		// Disable target user -> login blocked with ACCOUNT_DISABLED
		const disableRes = await SELF.fetch(`https://sso.eze.net.ar/api/users/${targetId}/status`, {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({ disabled: true }),
		});
		expect(disableRes.status).toBe(200);

		const disabledLogin = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'target-user@example.com', password: 'UserPass1234' }),
		});
		expect(disabledLogin.status).toBe(403);
		expect(((await disabledLogin.json()) as { code: string }).code).toBe('ACCOUNT_DISABLED');

		// Unverify & delete target user
		const unverifyRes = await SELF.fetch(`https://sso.eze.net.ar/api/users/${targetId}/unverify`, {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}` },
		});
		expect(unverifyRes.status).toBe(200);

		const delRes = await SELF.fetch(`https://sso.eze.net.ar/api/users/${targetId}`, {
			method: 'DELETE',
			headers: { Authorization: `Bearer ${adminBearer}` },
		});
		expect(delRes.status).toBe(200);
	});

	it('enforces per-environment whitelist via userGroups and filters /api/account/apps environments', async () => {
		const bcrypt = await import('bcryptjs');
		const passHash = await bcrypt.default.hash('UserPass1234', 4);
		const adminId = crypto.randomUUID();
		const memberId = crypto.randomUUID();
		const outsiderId = crypto.randomUUID();

		await env.USERS_DB.prepare(
			"INSERT INTO users (id, email, password, role, email_verified) VALUES (?, ?, ?, 'admin', 1), (?, ?, ?, 'user', 1), (?, ?, ?, 'user', 1)"
		)
			.bind(
				adminId,
				'grp-admin@example.com',
				passHash,
				memberId,
				'grp-member@example.com',
				passHash,
				outsiderId,
				'grp-outsider@example.com',
				passHash
			)
			.run();

		// Login as admin to obtain Bearer token
		const adminLogin = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'grp-admin@example.com', password: 'UserPass1234', app: 'dashboard' }),
		});
		const adminCode = new URL(((await adminLogin.json()) as { redirect: string }).redirect).searchParams.get('code')!;
		const adminTok = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ grant_type: 'authorization_code', code: adminCode }),
		});
		const { access_token: adminBearer } = (await adminTok.json()) as { access_token: string };

		// Create a public app with public 'production' env and restricted 'staging' env
		const createAppRes = await SELF.fetch('https://sso.eze.net.ar/api/apps', {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({
				id: 'portal-app',
				title: 'Portal App',
				redirectUrl: 'https://portal.example.com/callback',
				adminOnly: false,
				whitelistOnly: false,
				environments: [
					{
						name: 'production',
						redirectUrl: 'https://portal.example.com/callback',
						appUrl: 'https://portal.example.com',
						isDefault: true,
						whitelistOnly: false,
					},
					{
						name: 'staging',
						redirectUrl: 'https://staging.portal.example.com/callback',
						appUrl: 'https://staging.portal.example.com',
						isDefault: false,
						whitelistOnly: true,
					},
				],
			}),
		});
		expect(createAppRes.status).toBe(201);

		// Create user group 'beta-testers' and add grp-member
		const createGroupRes = await SELF.fetch('https://sso.eze.net.ar/api/groups', {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({ name: 'Beta Testers', description: 'Staging access' }),
		});
		expect(createGroupRes.status).toBe(201);
		const { group } = (await createGroupRes.json()) as { group: { id: string } };

		const addMemberRes = await SELF.fetch(`https://sso.eze.net.ar/api/groups/${group.id}/members`, {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({ userId: memberId }),
		});
		expect(addMemberRes.status).toBe(200);

		// Assign group to 'staging' environment of 'portal-app'
		const assignGroupRes = await SELF.fetch(
			'https://sso.eze.net.ar/api/apps/portal-app/environments/staging/groups',
			{
				method: 'PUT',
				headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
				body: JSON.stringify({ groupIds: [group.id] }),
			}
		);
		expect(assignGroupRes.status).toBe(200);

		// Outsider: allowed on production, denied on staging, sees only production in /api/account/apps
		const outsiderStaging = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				email: 'grp-outsider@example.com',
				password: 'UserPass1234',
				app: 'portal-app',
				environment: 'staging',
			}),
		});
		expect(outsiderStaging.status).toBe(403);
		expect(((await outsiderStaging.json()) as { code: string }).code).toBe('WHITELIST_REQUIRED');

		const outsiderProd = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				email: 'grp-outsider@example.com',
				password: 'UserPass1234',
				app: 'portal-app',
				environment: 'production',
			}),
		});
		expect(outsiderProd.status).toBe(200);
		const outsiderCode = new URL(((await outsiderProd.json()) as { redirect: string }).redirect).searchParams.get('code')!;
		const outsiderTok = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ grant_type: 'authorization_code', code: outsiderCode }),
		});
		const { access_token: outsiderBearer } = (await outsiderTok.json()) as { access_token: string };

		const outsiderAppsRes = await SELF.fetch('https://sso.eze.net.ar/api/account/apps', {
			headers: { Authorization: `Bearer ${outsiderBearer}` },
		});
		const outsiderApps = (await outsiderAppsRes.json()) as Array<{
			id: string;
			environments?: Array<{ name: string }>;
		}>;
		const outsiderPortal = outsiderApps.find((a) => a.id === 'portal-app');
		expect(outsiderPortal?.environments?.map((e) => e.name)).toEqual(['production']);

		// Member: allowed on staging and sees both production and staging in /api/account/apps
		const memberStaging = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				email: 'grp-member@example.com',
				password: 'UserPass1234',
				app: 'portal-app',
				environment: 'staging',
			}),
		});
		expect(memberStaging.status).toBe(200);
		const memberCode = new URL(((await memberStaging.json()) as { redirect: string }).redirect).searchParams.get('code')!;
		const memberTok = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ grant_type: 'authorization_code', code: memberCode }),
		});
		const { access_token: memberBearer } = (await memberTok.json()) as { access_token: string };

		const memberAppsRes = await SELF.fetch('https://sso.eze.net.ar/api/account/apps', {
			headers: { Authorization: `Bearer ${memberBearer}` },
		});
		const memberApps = (await memberAppsRes.json()) as Array<{
			id: string;
			environments?: Array<{ name: string }>;
		}>;
		const memberPortal = memberApps.find((a) => a.id === 'portal-app');
		expect(memberPortal?.environments?.map((e) => e.name)).toEqual(['production', 'staging']);
	});

	it('blocks untrusted CORS origins with credentials and validates refresh token secret on revoke', async () => {
		const res = await SELF.fetch('https://sso.eze.net.ar/api/auth/session', {
			headers: { Origin: 'https://evil-attacker.example' },
		});
		expect(res.headers.get('Access-Control-Allow-Origin')).toBeNull();
		expect(res.headers.get('Access-Control-Allow-Credentials')).toBeNull();

		const allowedRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/session', {
			headers: { Origin: 'https://dashboard-git-feat-sso-gati.vercel.app' },
		});
		expect(allowedRes.headers.get('Access-Control-Allow-Origin')).toBe(
			'https://dashboard-git-feat-sso-gati.vercel.app'
		);
		expect(allowedRes.headers.get('Access-Control-Allow-Credentials')).toBe('true');

		const badRevoke = await SELF.fetch('https://sso.eze.net.ar/api/auth/revoke', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ refresh_token: 'nonexistent-jti.wrong-secret' }),
		});
		expect(badRevoke.status).toBe(401);
	});

	it('supports admin API keys, loginUrl per app/env, and thorough logout cookie clearing', async () => {
		const bcrypt = await import('bcryptjs');
		const passHash = await bcrypt.default.hash('AdminPass1234', 4);
		const adminId = crypto.randomUUID();
		await env.USERS_DB.prepare(
			"INSERT INTO users (id, email, password, role, email_verified) VALUES (?, ?, ?, 'admin', 1)"
		)
			.bind(adminId, 'ak-admin@example.com', passHash)
			.run();

		const loginRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'ak-admin@example.com', password: 'AdminPass1234', app: 'dashboard' }),
		});
		const code = new URL(((await loginRes.json()) as { redirect: string }).redirect).searchParams.get('code')!;
		const tokRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ grant_type: 'authorization_code', code }),
		});
		const { access_token: adminBearer } = (await tokRes.json()) as { access_token: string };

		// Create API key
		const createKeyRes = await SELF.fetch('https://sso.eze.net.ar/api/api-keys', {
			method: 'POST',
			headers: { Authorization: `Bearer ${adminBearer}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({ name: 'MCP Test Key', expiresInDays: 30 }),
		});
		expect(createKeyRes.status).toBe(201);
		const { apiKey, record } = (await createKeyRes.json()) as {
			apiKey: string;
			record: { id: string };
		};
		expect(apiKey.startsWith('gati_ak_')).toBe(true);

		// Authenticate with API key on /api/account/me & /api/apps
		const meRes = await SELF.fetch('https://sso.eze.net.ar/api/account/me', {
			headers: { Authorization: `Bearer ${apiKey}` },
		});
		expect(meRes.status).toBe(200);
		expect(((await meRes.json()) as { email: string }).email).toBe('ak-admin@example.com');

		const createAppRes = await SELF.fetch('https://sso.eze.net.ar/api/apps', {
			method: 'POST',
			headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
			body: JSON.stringify({
				id: 'direct-login-app',
				title: 'Direct Login App',
				redirectUrl: 'https://direct.example.com/api/auth/callback',
				loginUrl: 'https://direct.example.com/api/auth/login',
			}),
		});
		expect(createAppRes.status).toBe(201);
		const createdApp = (await createAppRes.json()) as { loginUrl?: string };
		expect(createdApp.loginUrl).toBe('https://direct.example.com/api/auth/login');

		// Revoke API key -> subsequent use rejected
		const revokeRes = await SELF.fetch(`https://sso.eze.net.ar/api/api-keys/${record.id}`, {
			method: 'DELETE',
			headers: { Authorization: `Bearer ${adminBearer}` },
		});
		expect(revokeRes.status).toBe(200);

		const afterRevoke = await SELF.fetch('https://sso.eze.net.ar/api/account/me', {
			headers: { Authorization: `Bearer ${apiKey}` },
		});
		expect(afterRevoke.status).toBe(401);

		// Logout clears sso_session, access_token, and refresh_token cookies
		const logoutRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/logout', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: '{}',
		});
		expect(logoutRes.status).toBe(200);
		const setCookie = logoutRes.headers.get('Set-Cookie') || '';
		expect(setCookie).toContain('sso_session=;');
		expect(setCookie).toContain('access_token=;');
		expect(setCookie).toContain('refresh_token=;');
	});

	it('links app tokens to parent sso_session with appId and cascade-revokes children', async () => {
		const bcrypt = await import('bcryptjs');
		const passHash = await bcrypt.default.hash('UserPass1234', 4);
		const userId = crypto.randomUUID();
		await env.USERS_DB.prepare(
			"INSERT INTO users (id, email, password, role, email_verified) VALUES (?, ?, ?, 'admin', 1)"
		)
			.bind(userId, 'parent-child@example.com', passHash)
			.run();

		// 1. Login creates sso_session + auth_code linked to sso_jti
		const loginRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'User-Agent': 'TestBrowser/1.0' },
			body: JSON.stringify({
				email: 'parent-child@example.com',
				password: 'UserPass1234',
				app: 'dashboard',
			}),
		});
		expect(loginRes.status).toBe(200);
		const ssoCookie = loginRes.headers.get('Set-Cookie')!.split(';')[0];
		const code = new URL(((await loginRes.json()) as { redirect: string }).redirect).searchParams.get('code')!;

		// 2. Exchange code for app token
		const tokRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/token', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'User-Agent': 'node' },
			body: JSON.stringify({ grant_type: 'authorization_code', code }),
		});
		expect(tokRes.status).toBe(200);
		const { access_token: appAccessToken } = (await tokRes.json()) as { access_token: string };

		// 3. /api/account/sessions shows sso_session parent + child dashboard token
		const sessionsRes = await SELF.fetch('https://sso.eze.net.ar/api/account/sessions', {
			headers: { Cookie: ssoCookie },
		});
		expect(sessionsRes.status).toBe(200);
		const sessions = (await sessionsRes.json()) as Array<{
			jti: string;
			type: string;
			appId?: string | null;
			appTitle?: string | null;
			parentJti?: string | null;
			isCurrent: boolean;
		}>;
		const parentSession = sessions.find((s) => s.type === 'sso_session' && s.isCurrent);
		const childToken = sessions.find((s) => s.type === 'refresh' && s.appId === 'dashboard');
		expect(parentSession).toBeDefined();
		expect(childToken).toBeDefined();
		expect(childToken?.parentJti).toBe(parentSession?.jti);
		expect(childToken?.appTitle).toBeTruthy();

		// 4. Revoking the parent sso_session cascade-revokes the child app token
		const delParent = await SELF.fetch(
			`https://sso.eze.net.ar/api/account/sessions/${parentSession!.jti}`,
			{ method: 'DELETE', headers: { Cookie: ssoCookie } }
		);
		expect(delParent.status).toBe(200);

		const validateChild = await SELF.fetch('https://sso.eze.net.ar/validate?app=dashboard', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ token: appAccessToken }),
		});
		expect(validateChild.status).toBe(200);
		expect(((await validateChild.json()) as { valid: boolean }).valid).toBe(false);
	});

	it('protects /api/stats strictly for admins and returns daily/monthly/app analytics', async () => {
		// Unauthenticated -> 401
		const unauthRes = await SELF.fetch('https://sso.eze.net.ar/api/stats?range=30d');
		expect(unauthRes.status).toBe(401);

		// Login as seeded admin
		const loginRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'root-admin@example.com', password: 'UserPass1234' }),
		});
		expect(loginRes.status).toBe(200);
		const ssoCookie = (loginRes.headers.get('Set-Cookie') || '').split(';')[0];

		const statsRes = await SELF.fetch('https://sso.eze.net.ar/api/stats?range=7d', {
			headers: { Cookie: ssoCookie },
		});
		expect(statsRes.status).toBe(200);
		const data = (await statsRes.json()) as {
			range: string;
			summary: { totalUsers: number; mau30d: number };
			daily: unknown[];
			monthly: unknown[];
			byApp: unknown[];
		};
		expect(data.range).toBe('7d');
		expect(data.summary.totalUsers).toBeGreaterThanOrEqual(1);
		expect(data.daily.length).toBe(7);
		expect(data.monthly.length).toBe(12);
		expect(Array.isArray(data.byApp)).toBe(true);
	});

	it('hardens security headers, origin checks, app URL schemes, and MFA brute-force lockout', async () => {
		const { isAllowedOrigin, isSafeHttpUrl } = await import('../src/http');
		const { timingSafeEqual } = await import('../src/crypto');

		// Origin bypass checks
		expect(isAllowedOrigin('https://evilezegatica.com')).toBe(false);
		expect(isAllowedOrigin('https://evileze.net.ar')).toBe(false);
		expect(isAllowedOrigin('https://evil.com-gati.vercel.app')).toBe(false);
		expect(isAllowedOrigin('https://user:pass@sso.eze.net.ar')).toBe(false);
		expect(isAllowedOrigin('https://app.ezegatica.com')).toBe(true);
		expect(isAllowedOrigin('https://dashboard-preview-gati.vercel.app')).toBe(true);
		expect(isAllowedOrigin('http://localhost:3000')).toBe(true);

		// URL scheme checks
		expect(isSafeHttpUrl('javascript:alert(1)')).toBe(false);
		expect(isSafeHttpUrl('data:text/html,<script>alert(1)</script>')).toBe(false);
		expect(isSafeHttpUrl('https://user:pass@example.com')).toBe(false);
		expect(isSafeHttpUrl('https://app.ezegatica.com/callback')).toBe(true);

		// Timing-safe compare
		expect(timingSafeEqual('abcdef', 'abcdef')).toBe(true);
		expect(timingSafeEqual('abcdef', 'abcdeg')).toBe(false);
		expect(timingSafeEqual('abc', 'abcd')).toBe(false);

		// Security headers on API responses
		const rootRes = await SELF.fetch('https://sso.eze.net.ar/');
		expect(rootRes.headers.get('X-Content-Type-Options')).toBe('nosniff');
		expect(rootRes.headers.get('X-Frame-Options')).toBe('DENY');
		expect(rootRes.headers.get('Referrer-Policy')).toBe('strict-origin-when-cross-origin');

		// Reject javascript: redirectUrl on POST /api/apps
		const loginRes = await SELF.fetch('https://sso.eze.net.ar/api/auth/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ email: 'root-admin@example.com', password: 'UserPass1234' }),
		});
		expect(loginRes.status).toBe(200);
		const ssoCookie = (loginRes.headers.get('Set-Cookie') || '').split(';')[0];

		const badAppRes = await SELF.fetch('https://sso.eze.net.ar/api/apps', {
			method: 'POST',
			headers: { Cookie: ssoCookie, 'Content-Type': 'application/json' },
			body: JSON.stringify({
				id: 'xss-app',
				title: 'XSS App',
				redirectUrl: 'javascript:alert(1)',
			}),
		});
		expect(badAppRes.status).toBe(400);

		// MFA lockout after 5 invalid attempts
		const testMfaToken = 'lockout-test-token-12345';
		const adminRow = await env.USERS_DB.prepare(
			"SELECT id FROM users WHERE email = 'admin@example.com'"
		).first<{ id: string }>();
		if (adminRow) {
			await env.USERS_KV.put(
				`mfa_challenge:${testMfaToken}`,
				JSON.stringify({ userId: adminRow.id }),
				{ expirationTtl: 300 }
			);
			for (let i = 0; i < 4; i++) {
				const attempt = await SELF.fetch('https://sso.eze.net.ar/api/auth/2fa/verify', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ mfaToken: testMfaToken, code: '000000' }),
				});
				expect(attempt.status).toBe(401);
			}
			const finalAttempt = await SELF.fetch('https://sso.eze.net.ar/api/auth/2fa/verify', {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ mfaToken: testMfaToken, code: '000000' }),
			});
			expect(finalAttempt.status).toBe(429);
			expect(await env.USERS_KV.get(`mfa_challenge:${testMfaToken}`)).toBeNull();
		}
	});
});
