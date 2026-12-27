import { InternalServerErrorException, MissingFieldsException, UnauthorizedException } from '../exceptions';
import { BaseHandler } from './base';
import { Router } from '@tsndr/cloudflare-worker-router';
import { Metadata, RequestBody } from '../types';

const router = new Router<Env>();

export const MAX_URL_LENGTH = 2048;
const MAX_BODY_BYTES = 8 * 1024;
const SLUG_REGEX = /^[A-Za-z0-9._-]{1,128}$/;
const RESERVED_SLUGS = new Set(['api', '.', '..']);
const SECURITY_HEADERS: Record<string, string> = {
	'X-Content-Type-Options': 'nosniff',
	'X-Frame-Options': 'DENY',
	'Referrer-Policy': 'strict-origin-when-cross-origin',
};

export function isSafeRedirectUrl(raw: unknown): raw is string {
	if (typeof raw !== 'string') return false;
	const trimmed = raw.trim();
	if (!trimmed || trimmed.length > MAX_URL_LENGTH || /[\u0000-\u001f\u007f]/.test(trimmed)) {
		return false;
	}
	try {
		const parsed = new URL(trimmed);
		return parsed.protocol === 'http:' || parsed.protocol === 'https:';
	} catch {
		return false;
	}
}

router.use(async ({ env, req }) => {
	try {
		const header = req.headers.get('Authorization');
		const match = header ? /^Bearer\s+(.+)$/i.exec(header.trim()) : null;
		const token = match?.[1]?.trim();
		if (!token) {
			console.warn('No Bearer token provided');
			throw new UnauthorizedException();
		}
		const isValidToken = await env.AUTH.validateSSO(token, env.SSO_APP_NAME || 'dashboard');
		if (!isValidToken) {
			console.warn('Invalid SSO token rejected');
			throw new UnauthorizedException();
		}
	} catch (error) {
		if (error instanceof Response) {
			return error;
		}
		console.error(error instanceof Error ? error.message : String(error));
		return new InternalServerErrorException();
	}
});

router.get('/url', async ({ req, env }) => {
	const rawLimit = Number.parseInt(req.query.limit || '1000', 10);
	const limit = Number.isFinite(rawLimit) ? Math.min(1000, Math.max(1, rawLimit)) : 1000;
	const cursor = req.query.cursor || undefined;
	const list = await env.URLS_BINDING.list({ limit, cursor });
	return Response.json(list.keys, { status: 200, headers: SECURITY_HEADERS });
});

router.post('/url', async ({ req, env }) => {
	const contentLength = Number.parseInt(req.headers.get('Content-Length') || '', 10);
	if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
		return new Response('Payload too large', { status: 413, headers: SECURITY_HEADERS });
	}
	let body: RequestBody | null = null;
	try {
		const rawBytes = await req.raw.arrayBuffer();
		if (rawBytes.byteLength > MAX_BODY_BYTES) {
			return new Response('Payload too large', { status: 413, headers: SECURITY_HEADERS });
		}
		body = JSON.parse(new TextDecoder().decode(rawBytes)) as RequestBody;
	} catch {
		return new Response('Invalid JSON', { status: 400, headers: SECURITY_HEADERS });
	}

	if (!body || !body.url || !body.slug) {
		return new MissingFieldsException();
	}

	const url = typeof body.url === 'string' ? body.url.trim() : '';
	const slug = typeof body.slug === 'string' ? body.slug.trim() : '';

	if (!SLUG_REGEX.test(slug) || RESERVED_SLUGS.has(slug.toLowerCase())) {
		return new Response('Slug invalido o reservado', { status: 400, headers: SECURITY_HEADERS });
	}

	if (!isSafeRedirectUrl(url)) {
		return new Response('Invalid URL (only http and https up to 2048 chars allowed)', {
			status: 400,
			headers: SECURITY_HEADERS,
		});
	}

	const existing = await env.URLS_BINDING.get(slug);
	if (existing) {
		return new Response('URL con ese slug ya existe', { status: 400, headers: SECURITY_HEADERS });
	}

	await env.URLS_BINDING.put(slug, url, {
		metadata: {
			created: new Date().toISOString(),
			count: 0,
		} satisfies Metadata,
	});
	return Response.json({ status: 201 }, { status: 201, headers: SECURITY_HEADERS });
});

router.delete('/url/:slug', async ({ req, env }) => {
	const { slug } = req.params;
	const existing = await env.URLS_BINDING.get(slug);
	if (!existing) {
		return new Response('URL no existe', { status: 404, headers: SECURITY_HEADERS });
	}

	await env.URLS_BINDING.delete(slug);
	return Response.json({ status: 200 }, { status: 200, headers: SECURITY_HEADERS });
});

export class ApiHandler extends BaseHandler {
	async fetch(): Promise<Response> {
		const targetUrl = new URL(this.request.url);
		if (targetUrl.pathname.startsWith('/api')) {
			targetUrl.pathname = targetUrl.pathname.slice(4) || '/';
		}
		return router.handle(new Request(targetUrl.toString(), this.request), this.env);
	}
}
