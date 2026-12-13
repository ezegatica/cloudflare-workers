const ALLOWED_METHODS = 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS';
const DEFAULT_HEADERS = 'Content-Type, Authorization, Accept';

export function buildCorsHeaders(request?: Request): Record<string, string> {
	const origin = request?.headers.get('Origin');
	if (!origin) {
		return {
			'Access-Control-Allow-Origin': '*',
			'Access-Control-Allow-Methods': ALLOWED_METHODS,
			'Access-Control-Allow-Headers': DEFAULT_HEADERS,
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
	if (isHttps) parts.push('Secure');
	return parts.join('; ');
}

export function getBearerToken(request: Request): string | null {
	const header = request.headers.get('Authorization');
	if (!header) return null;
	const match = /^Bearer\s+(.+)$/i.exec(header.trim());
	return match ? match[1].trim() : null;
}
