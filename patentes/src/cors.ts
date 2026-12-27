const ALLOWED_METHODS = 'GET, POST, DELETE, OPTIONS';
const DEFAULT_HEADERS = 'Content-Type, Authorization, Accept';
const GATI_VERCEL_PREVIEW_REGEX = /^[a-z0-9-]+-gati\.vercel\.app$/;
const SECURITY_HEADERS: Record<string, string> = {
	'X-Content-Type-Options': 'nosniff',
	'X-Frame-Options': 'DENY',
	'Referrer-Policy': 'strict-origin-when-cross-origin',
};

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
		return (
			hostname === 'eze.net.ar' ||
			hostname.endsWith('.eze.net.ar') ||
			hostname === 'ezegatica.com' ||
			hostname.endsWith('.ezegatica.com') ||
			GATI_VERCEL_PREVIEW_REGEX.test(hostname)
		);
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
			'Access-Control-Allow-Headers':
				request?.headers.get('Access-Control-Request-Headers') || DEFAULT_HEADERS,
			Vary: 'Origin',
		};
	}
	return {
		'Access-Control-Allow-Origin': origin,
		'Access-Control-Allow-Methods': ALLOWED_METHODS,
		'Access-Control-Allow-Headers':
			request?.headers.get('Access-Control-Request-Headers') || DEFAULT_HEADERS,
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
			...buildCorsHeaders(request),
			...extraHeaders,
		},
	});
}

export function errorResponse(message: string, status = 400, request?: Request): Response {
	return jsonResponse({ ok: false, error: message }, status, request);
}
