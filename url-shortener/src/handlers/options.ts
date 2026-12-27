import { BaseHandler } from './base';

const GATI_VERCEL_PREVIEW_REGEX = /^[a-z0-9-]+-gati\.vercel\.app$/;

function isAllowedOrigin(origin: string): boolean {
	try {
		const parsed = new URL(origin);
		if (parsed.username || parsed.password) return false;
		const { protocol, hostname } = parsed;
		if (protocol === 'http:' && (hostname === 'localhost' || hostname === '127.0.0.1')) {
			return true;
		}
		if (protocol !== 'https:') return false;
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

export class OptionsHandler extends BaseHandler {
	async fetch(): Promise<Response> {
		const origin = this.request.headers.get('Origin');
		if (
			origin !== null &&
			this.request.headers.get('Access-Control-Request-Method') !== null &&
			this.request.headers.get('Access-Control-Request-Headers') !== null
		) {
			const headers: Record<string, string> = {
				'Access-Control-Allow-Methods': 'GET,HEAD,POST,DELETE,OPTIONS',
				'Access-Control-Max-Age': '86400',
				'Access-Control-Allow-Headers': this.request.headers.get(
					'Access-Control-Request-Headers'
				) as string,
				'X-Content-Type-Options': 'nosniff',
				Vary: 'Origin',
			};
			if (isAllowedOrigin(origin)) {
				headers['Access-Control-Allow-Origin'] = origin;
			}
			return new Response(null, { headers });
		}
		return new Response(null, {
			headers: {
				Allow: 'GET, HEAD, POST, DELETE, OPTIONS',
				'X-Content-Type-Options': 'nosniff',
			},
		});
	}
}
