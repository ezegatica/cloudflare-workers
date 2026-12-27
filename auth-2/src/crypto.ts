import { SignJWT, jwtVerify, importPKCS8, importSPKI, exportJWK, type JWK } from 'jose';
import type { PublicUser, UserRow } from './types';

function normalizePem(pem: string, label: 'PRIVATE KEY' | 'PUBLIC KEY'): string {
	const trimmed = pem.trim();
	const header = `-----BEGIN ${label}-----`;
	const footer = `-----END ${label}-----`;
	const body = trimmed
		.replace(header, '')
		.replace(footer, '')
		.replace(/\s+/g, '');
	const lines = body.match(/.{1,64}/g) ?? [body];
	return `${header}\n${lines.join('\n')}\n${footer}`;
}

export function timingSafeEqual(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
	}
	return diff === 0;
}

export async function sha256Bytes(input: string): Promise<Uint8Array> {
	const data = new TextEncoder().encode(input);
	const digest = await crypto.subtle.digest('SHA-256', data);
	return new Uint8Array(digest);
}

export async function sha256Hex(input: string): Promise<string> {
	const bytes = await sha256Bytes(input);
	return Array.from(bytes)
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
}

export function base64UrlEncode(bytes: Uint8Array): string {
	let binary = '';
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(input: string): Uint8Array<ArrayBuffer> {
	const base64 = input.replace(/-/g, '+').replace(/_/g, '/');
	const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
	const binary = atob(padded);
	const buffer = new ArrayBuffer(binary.length);
	const bytes = new Uint8Array(buffer);
	for (let i = 0; i < binary.length; i++) {
		bytes[i] = binary.charCodeAt(i);
	}
	return bytes;
}

export async function sha256Base64Url(input: string): Promise<string> {
	return base64UrlEncode(await sha256Bytes(input));
}

export function randomToken(byteLength = 32): string {
	const bytes = new Uint8Array(byteLength);
	crypto.getRandomValues(bytes);
	return base64UrlEncode(bytes);
}

export async function computeGravatarUrl(email: string): Promise<string> {
	const hash = await sha256Hex(email.trim().toLowerCase());
	return `https://www.gravatar.com/avatar/${hash}?s=200&d=identicon`;
}

export async function toPublicUser(row: UserRow): Promise<PublicUser> {
	let avatarUrl: string | null = null;
	if (row.avatar_type === 'google' && row.google_picture) {
		avatarUrl = row.google_picture;
	} else if (row.avatar_type !== 'emoji') {
		avatarUrl = await computeGravatarUrl(row.email);
	}

	return {
		id: row.id,
		email: row.email,
		role: row.role,
		displayName: row.display_name,
		emailVerified: row.email_verified === 1,
		avatarType: row.avatar_type || 'gravatar',
		avatarValue: row.avatar_value,
		avatarUrl,
		googleLinked: Boolean(row.google_id),
		googlePicture: row.google_picture,
		hasPassword: Boolean(row.password),
		totpEnabled: row.totp_enabled === 1,
		isDisabled: row.is_disabled === 1,
		createdAt: row.created_at,
	};
}

export async function getKeyPair(env: Env) {
	if (!env.PRIVATE_KEY_SECRET?.trim() || !env.PUBLIC_KEY?.trim()) {
		throw new Error('Signing keys (PRIVATE_KEY_SECRET / PUBLIC_KEY) are not configured');
	}
	const privPem = normalizePem(env.PRIVATE_KEY_SECRET, 'PRIVATE KEY');
	const pubPem = normalizePem(env.PUBLIC_KEY, 'PUBLIC KEY');
	const kidPromise = sha256Base64Url(pubPem).then((h) => h.slice(0, 16));

	let alg: 'ES256' | 'RS256' = 'ES256';
	let privateKey: Awaited<ReturnType<typeof importPKCS8>>;
	let publicKey: Awaited<ReturnType<typeof importSPKI>>;

	try {
		[privateKey, publicKey] = await Promise.all([
			importPKCS8(privPem, 'ES256'),
			importSPKI(pubPem, 'ES256', { extractable: true }),
		]);
	} catch {
		alg = 'RS256';
		[privateKey, publicKey] = await Promise.all([
			importPKCS8(privPem, 'RS256'),
			importSPKI(pubPem, 'RS256', { extractable: true }),
		]);
	}

	const kid = await kidPromise;
	return { privateKey, publicKey, kid, alg };
}

export async function getJWKS(env: Env): Promise<{ keys: JWK[] }> {
	const { publicKey, kid, alg } = await getKeyPair(env);
	const jwk = await exportJWK(publicKey);
	return {
		keys: [
			{
				...jwk,
				kid,
				use: 'sig',
				alg,
			},
		],
	};
}

export async function signAccessToken(
	env: Env,
	user: PublicUser,
	jti: string,
	expiresIn = '15m'
): Promise<string> {
	const { privateKey, kid, alg } = await getKeyPair(env);
	const issuer = env.SSO_ORIGIN || 'https://sso.eze.net.ar';
	return new SignJWT({
		sub: user.id,
		email: user.email,
		role: user.role,
		name: user.displayName,
		avatarType: user.avatarType,
		avatarValue: user.avatarValue,
		avatarUrl: user.avatarUrl,
		emailVerified: user.emailVerified,
		jti,
	})
		.setProtectedHeader({ alg, typ: 'JWT', kid })
		.setIssuer(issuer)
		.setIssuedAt()
		.setExpirationTime(expiresIn)
		.sign(privateKey);
}

export async function verifyRS256Token(
	env: Env,
	token: string
): Promise<{ valid: boolean; payload?: Record<string, unknown> }> {
	try {
		const { publicKey, alg } = await getKeyPair(env);
		const issuer = env.SSO_ORIGIN || 'https://sso.eze.net.ar';
		const { payload } = await jwtVerify(token, publicKey, {
			algorithms: [alg],
			issuer,
		});
		return { valid: true, payload: payload as Record<string, unknown> };
	} catch {
		return { valid: false };
	}
}

export async function verifyLegacyHS256Token(
	env: Env,
	token: string
): Promise<{ valid: boolean; payload?: Record<string, unknown> }> {
	try {
		const secret = await env.USERS_KV.get('secret');
		if (!secret || !secret.trim()) return { valid: false };
		const { payload } = await jwtVerify(token, new TextEncoder().encode(secret), {
			algorithms: ['HS256'],
		});
		return { valid: true, payload: payload as Record<string, unknown> };
	} catch {
		return { valid: false };
	}
}

// --- AES-256-GCM Secret Encryption (for TOTP secrets stored in D1) ---

async function deriveAesKey(env: Env): Promise<CryptoKey> {
	const rawMaterial = env.ENCRYPTION_KEY?.trim() || env.PRIVATE_KEY_SECRET?.trim();
	if (!rawMaterial) {
		throw new Error('ENCRYPTION_KEY or PRIVATE_KEY_SECRET must be configured');
	}
	const keyBytes = await sha256Bytes(rawMaterial);
	return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [
		'encrypt',
		'decrypt',
	]);
}

export async function encryptSecret(env: Env, plaintext: string): Promise<string> {
	const key = await deriveAesKey(env);
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const encrypted = await crypto.subtle.encrypt(
		{ name: 'AES-GCM', iv },
		key,
		new TextEncoder().encode(plaintext)
	);
	const combined = new Uint8Array(iv.length + encrypted.byteLength);
	combined.set(iv, 0);
	combined.set(new Uint8Array(encrypted), iv.length);
	return `v1:${base64UrlEncode(combined)}`;
}

export async function decryptSecret(env: Env, encoded: string): Promise<string> {
	const raw = encoded.startsWith('v1:') ? encoded.slice(3) : encoded;
	const base64 = raw.replace(/-/g, '+').replace(/_/g, '/');
	const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
	const binary = atob(padded);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
	const iv = bytes.slice(0, 12);
	const ciphertext = bytes.slice(12);
	const key = await deriveAesKey(env);
	const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
	return new TextDecoder().decode(decrypted);
}

// --- RFC 6238 TOTP (WebCrypto HMAC-SHA1) ---

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(bytes: Uint8Array): string {
	let bits = 0;
	let value = 0;
	let output = '';
	for (let i = 0; i < bytes.length; i++) {
		value = (value << 8) | bytes[i];
		bits += 8;
		while (bits >= 5) {
			output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	if (bits > 0) {
		output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
	}
	return output;
}

export function base32Decode(input: string): Uint8Array {
	const cleaned = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
	let bits = 0;
	let value = 0;
	const out: number[] = [];
	for (const ch of cleaned) {
		const idx = BASE32_ALPHABET.indexOf(ch);
		if (idx === -1) continue;
		value = (value << 5) | idx;
		bits += 5;
		if (bits >= 8) {
			out.push((value >>> (bits - 8)) & 255);
			bits -= 8;
		}
	}
	return new Uint8Array(out);
}

export function generateTotpSecret(): string {
	const bytes = new Uint8Array(20);
	crypto.getRandomValues(bytes);
	return base32Encode(bytes);
}

async function hotp(secret: string, counter: number): Promise<string> {
	const keyBytes = base32Decode(secret);
	const key = await crypto.subtle.importKey(
		'raw',
		keyBytes,
		{ name: 'HMAC', hash: 'SHA-1' },
		false,
		['sign']
	);
	const counterBuf = new ArrayBuffer(8);
	const view = new DataView(counterBuf);
	view.setUint32(0, Math.floor(counter / 0x100000000), false);
	view.setUint32(4, counter >>> 0, false);
	const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBuf));
	const offset = sig[sig.length - 1] & 0x0f;
	const code =
		((sig[offset] & 0x7f) << 24) |
		((sig[offset + 1] & 0xff) << 16) |
		((sig[offset + 2] & 0xff) << 8) |
		(sig[offset + 3] & 0xff);
	return (code % 1_000_000).toString().padStart(6, '0');
}

export async function verifyTotpCode(
	secret: string,
	code: string,
	window = 1
): Promise<boolean> {
	const normalized = code.replace(/\s+/g, '');
	if (!/^\d{6}$/.test(normalized)) return false;
	const step = Math.floor(Date.now() / 1000 / 30);
	let matched = false;
	for (let offset = -window; offset <= window; offset++) {
		const expected = await hotp(secret, step + offset);
		if (timingSafeEqual(expected, normalized)) matched = true;
	}
	return matched;
}

export function buildOtpAuthUri(email: string, secret: string, issuer = 'Gati Auth'): string {
	const label = encodeURIComponent(`${issuer}:${email}`);
	const params = new URLSearchParams({
		secret,
		issuer,
		algorithm: 'SHA1',
		digits: '6',
		period: '30',
	});
	return `otpauth://totp/${label}?${params.toString()}`;
}

export async function generateRecoveryCodes(
	count = 8
): Promise<{ plainCodes: string[]; hashedCodes: string[] }> {
	const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
	const plainCodes: string[] = [];
	const hashedCodes: string[] = [];
	for (let i = 0; i < count; i++) {
		const bytes = new Uint8Array(8);
		crypto.getRandomValues(bytes);
		let raw = '';
		for (let j = 0; j < 8; j++) raw += chars[bytes[j] % chars.length];
		const formatted = `${raw.slice(0, 4)}-${raw.slice(4)}`;
		plainCodes.push(formatted);
		hashedCodes.push(await sha256Hex(formatted));
	}
	return { plainCodes, hashedCodes };
}
