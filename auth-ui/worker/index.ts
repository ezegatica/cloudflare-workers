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

		return env.ASSETS.fetch(request);
	},
};
