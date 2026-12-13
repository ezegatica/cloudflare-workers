interface Env {
	ASSETS: Fetcher;
	AUTH: Fetcher;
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
			if (!headers.has('Content-Type')) {
				headers.set('Content-Type', 'application/javascript; charset=utf-8');
			}
			return new Response(assetResponse.body, {
				status: assetResponse.status,
				statusText: assetResponse.statusText,
				headers,
			});
		}

		return env.ASSETS.fetch(request);
	},
};
