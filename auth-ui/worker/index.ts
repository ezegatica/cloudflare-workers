interface Env {
	ASSETS: Fetcher;
	AUTH: Fetcher;
}

const SECURITY_HEADERS: Record<string, string> = {
	'X-Content-Type-Options': 'nosniff',
	'X-Frame-Options': 'DENY',
	'Referrer-Policy': 'strict-origin-when-cross-origin',
};

function withSecurityHeaders(response: Response): Response {
	const headers = new Headers(response.headers);
	for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
		if (!headers.has(k)) headers.set(k, v);
	}
	return new Response(response.body, {
		status: response.status,
		statusText: response.statusText,
		headers,
	});
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		const url = new URL(request.url);
		const isBackendPath =
			url.pathname.startsWith('/api/') ||
			url.pathname.startsWith('/.well-known/') ||
			url.pathname.startsWith('/users') ||
			url.pathname.startsWith('/auth/') ||
			url.pathname === '/validate' ||
			url.pathname === '/public-key' ||
			url.pathname === '/cert.pem';

		if (isBackendPath) {
			return env.AUTH.fetch(request);
		}

		if (url.pathname === '/widget.js') {
			const assetResponse = await env.ASSETS.fetch(request);
			const headers = new Headers(assetResponse.headers);
			headers.set('Access-Control-Allow-Origin', '*');
			headers.set('Access-Control-Allow-Methods', 'GET, OPTIONS');
			headers.set('Cache-Control', 'public, max-age=300');
			for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
				headers.set(k, v);
			}
			if (!headers.has('Content-Type')) {
				headers.set('Content-Type', 'application/javascript; charset=utf-8');
			}
			return new Response(assetResponse.body, {
				status: assetResponse.status,
				statusText: assetResponse.statusText,
				headers,
			});
		}

		return withSecurityHeaders(await env.ASSETS.fetch(request));
	},
};
