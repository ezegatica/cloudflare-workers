const ALLOWED_METHODS = 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS';
const DEFAULT_HEADERS = 'Content-Type, Authorization, Accept';
const GATI_VERCEL_PREVIEW_REGEX = /^[a-z0-9-]+-gati\.vercel\.app$/;

export const SECURITY_HEADERS: Record<string, string> = {
	'X-Content-Type-Options': 'nosniff',
	'X-Frame-Options': 'DENY',
	'Referrer-Policy': 'strict-origin-when-cross-origin',
};

export function isSafeHttpUrl(raw: string): boolean {
	if (!raw || raw.length > 2048 || /[\u0000-\u001f\u007f\\]/.test(raw)) return false;
	try {
		const parsed = new URL(raw);
		return (
			(parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
			!parsed.username &&
			!parsed.password
		);
	} catch {
		return false;
	}
}

export function isAllowedOrigin(origin: string): boolean {
	try {
		const parsed = new URL(origin);
		const { protocol, hostname } = parsed;
		if (parsed.username || parsed.password) {
			return false;
		}
		if (protocol === 'http:' && (hostname === 'localhost' || hostname === '127.0.0.1')) {
			return true;
		}
		if (protocol !== 'https:') {
			return false;
		}
		if (
			hostname === 'eze.net.ar' ||
			hostname.endsWith('.eze.net.ar') ||
			hostname === 'ezegatica.com' ||
			hostname.endsWith('.ezegatica.com') ||
			hostname.endsWith('.ezeg.workers.dev') ||
			GATI_VERCEL_PREVIEW_REGEX.test(hostname)
		) {
			return true;
		}
		return false;
	} catch {
		return false;
	}
}

export function assertSameOriginOrAllowed(request: Request): boolean {
	const origin = request.headers.get('Origin');
	if (!origin) return true;
	if (isAllowedOrigin(origin)) return true;
	try {
		return new URL(request.url).origin === origin;
	} catch {
		return false;
	}
}

export function buildCorsHeaders(request?: Request): Record<string, string> {
	const origin = request?.headers.get('Origin');
	if (!origin) {
		return {
			'Access-Control-Allow-Origin': '*',
			'Access-Control-Allow-Methods': ALLOWED_METHODS,
			'Access-Control-Allow-Headers': DEFAULT_HEADERS,
		};
	}
	if (!isAllowedOrigin(origin)) {
		return {
			'Access-Control-Allow-Methods': ALLOWED_METHODS,
			'Access-Control-Allow-Headers': request?.headers.get('Access-Control-Request-Headers') || DEFAULT_HEADERS,
			Vary: 'Origin',
		};
	}
	return {
		'Access-Control-Allow-Origin': origin,
		'Access-Control-Allow-Credentials': 'true',
		'Access-Control-Allow-Methods': ALLOWED_METHODS,
		'Access-Control-Allow-Headers': request?.headers.get('Access-Control-Request-Headers') || DEFAULT_HEADERS,
		Vary: 'Origin',
	};
}

export function handleOptions(request: Request): Response {
	return new Response(null, {
		status: 204,
		headers: {
			...SECURITY_HEADERS,
			...buildCorsHeaders(request),
			'Access-Control-Max-Age': '86400',
		},
	});
}

export function jsonResponse(
	data: unknown,
	status = 200,
	request?: Request,
	extraHeaders: Record<string, string> = {}
): Response {
	return new Response(JSON.stringify(data), {
		status,
		headers: {
			'Content-Type': 'application/json',
			...SECURITY_HEADERS,
			'Cache-Control': 'no-store',
			...buildCorsHeaders(request),
			...extraHeaders,
		},
	});
}

export function errorResponse(
	message: string,
	status = 400,
	request?: Request,
	code?: string
): Response {
	return jsonResponse(code ? { error: message, code } : { error: message }, status, request);
}

export function parseCookies(request: Request): Record<string, string> {
	const header = request.headers.get('Cookie');
	if (!header) return {};
	const cookies: Record<string, string> = {};
	for (const part of header.split(';')) {
		const eqIdx = part.indexOf('=');
		if (eqIdx === -1) continue;
		const key = part.slice(0, eqIdx).trim();
		const val = part.slice(eqIdx + 1).trim();
		if (key) {
			try {
				cookies[key] = decodeURIComponent(val);
			} catch {
				cookies[key] = val;
			}
		}
	}
	return cookies;
}

export function serializeCookie(
	name: string,
	value: string,
	request: Request,
	maxAgeSeconds: number
): string {
	const url = new URL(request.url);
	const isHttps = url.protocol === 'https:' || request.headers.get('x-forwarded-proto') === 'https';
	const parts = [
		`${name}=${encodeURIComponent(value)}`,
		'HttpOnly',
		'Path=/',
		`Max-Age=${maxAgeSeconds}`,
		'SameSite=Lax',
	];
	if (maxAgeSeconds <= 0) {
		parts.push('Expires=Thu, 01 Jan 1970 00:00:00 GMT');
	}
	if (isHttps) parts.push('Secure');
	return parts.join('; ');
}

export function clearSsoCookiesOnHeaders(headers: Headers, request: Request) {
	for (const cookieName of ['sso_session', 'access_token', 'refresh_token']) {
		headers.append('Set-Cookie', serializeCookie(cookieName, '', request, 0));
	}
}

export function getBearerToken(request: Request): string | null {
	const header = request.headers.get('Authorization');
	if (!header) return null;
	const match = /^Bearer\s+(.+)$/i.exec(header.trim());
	return match ? match[1].trim() : null;
}
