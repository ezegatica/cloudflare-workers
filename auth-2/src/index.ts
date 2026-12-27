import { WorkerEntrypoint } from 'cloudflare:workers';
import { handleAccountRoute } from './account.handler';
import { handleApiKeysRoute } from './apikeys.handler';
import { handleAppsRoute } from './apps.handler';
import { handleAuthRoute } from './auth.handler';
import { toPublicUser, verifyLegacyHS256Token } from './crypto';
import { runCleanupCron } from './cron';
import { errorResponse, handleOptions, jsonResponse } from './http';
import { verifyApiKey, verifySessionJwt } from './session.helper';
import { handleEmailsRoute, handleResendWebhook } from './emails.handler';
import { handleGroupsRoute } from './groups.handler';
import { handleStatsRoute } from './stats.handler';
import { handleUsersRoute } from './users.handler';
import type { PublicUser } from './types';

export default class AuthWorker extends WorkerEntrypoint<Env> {
	async fetch(request: Request): Promise<Response> {
		if (request.method === 'OPTIONS') {
			return handleOptions(request);
		}

		const url = new URL(request.url);
		const { pathname } = url;

		if (pathname === '/' && request.method === 'GET') {
			return jsonResponse(
				{
					service: 'auth-2',
					status: 'ok',
					jwks: '/.well-known/jwks.json',
				},
				200,
				request
			);
		}

		if (pathname.startsWith('/api/apps')) {
			return handleAppsRoute(request, this.env, pathname);
		}

		if (pathname.startsWith('/api/account')) {
			return handleAccountRoute(request, this.env, pathname);
		}

		if (pathname.startsWith('/api/users') || pathname.startsWith('/users')) {
			return handleUsersRoute(request, this.env, pathname);
		}

		if (pathname.startsWith('/api/groups')) {
			return handleGroupsRoute(request, this.env, pathname);
		}

		if (pathname.startsWith('/api/api-keys')) {
			return handleApiKeysRoute(request, this.env, pathname);
		}

		if (pathname.startsWith('/api/stats')) {
			return handleStatsRoute(request, this.env, pathname);
		}

		if (pathname.startsWith('/api/admin/emails')) {
			return handleEmailsRoute(request, this.env, url);
		}

		if (pathname === '/api/webhooks/resend') {
			return handleResendWebhook(request, this.env);
		}

		if (
			pathname.startsWith('/api/auth') ||
			pathname.startsWith('/auth/google') ||
			pathname === '/.well-known/jwks.json' ||
			pathname === '/public-key' ||
			pathname === '/cert.pem' ||
			pathname === '/validate' ||
			pathname === '/logout' ||
			pathname === '/revoke'
		) {
			return handleAuthRoute(request, this.env, url);
		}

		// Friendly redirect if old /login or /register URLs hit the backend directly
		if ((pathname === '/login' || pathname === '/register') && request.method === 'GET') {
			if (this.env.SSO_ORIGIN) {
				try {
					const ssoUrl = new URL(this.env.SSO_ORIGIN);
					if (
						(ssoUrl.protocol === 'https:' || ssoUrl.protocol === 'http:') &&
						ssoUrl.origin !== url.origin
					) {
						const target = new URL(pathname, ssoUrl.origin);
						target.search = url.search;
						return Response.redirect(target.toString(), 302);
					}
				} catch {
					// fall through to 404
				}
			}
		}

		return errorResponse('Not Found', 404, request);
	}

	async scheduled(_controller: ScheduledController): Promise<void> {
		await runCleanupCron(this.env);
	}

	// --- Service Binding RPC Methods (used by url-shortener and internal Workers) ---

	getPublicKey(): string {
		return this.env.PUBLIC_KEY;
	}

	async validateSSO(token: string, appName: string): Promise<boolean> {
		const res = await this.verifySSO(token, appName);
		return res.valid;
	}

	async verifySSO(
		token: string,
		appName: string
	): Promise<{ valid: boolean; user?: PublicUser }> {
		if (token.startsWith('gati_ak_')) {
			const res = await verifyApiKey(this.env, token, { requiredApp: appName });
			if (!res.valid || !res.user) return { valid: false };
			return { valid: true, user: await toPublicUser(res.user) };
		}
		const res = await verifySessionJwt(this.env, token, {
			checkRevocation: true,
			requiredApp: appName,
		});
		if (!res.valid || !res.user) return { valid: false };
		return { valid: true, user: await toPublicUser(res.user) };
	}

	async validate(token: string): Promise<boolean> {
		const res = await verifyLegacyHS256Token(this.env, token);
		return res.valid;
	}
}
