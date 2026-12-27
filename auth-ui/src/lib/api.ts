export interface AppEnvironment {
	name: string;
	redirectUrl: string;
	appUrl: string;
	loginUrl?: string | null;
	isDefault: boolean;
	whitelistOnly?: boolean;
}

export interface PublicAppConfig {
	id: string;
	title: string;
	redirectUrl: string;
	allowedRedirectUrls: string[];
	backgroundColor: string;
	logoUrl: string;
	adminOnly: boolean;
	whitelistOnly: boolean;
	appUrl: string;
	loginUrl?: string | null;
	isActive: boolean;
	environment?: string;
	environments?: AppEnvironment[];
}

export type AvatarType = 'emoji' | 'gravatar' | 'google';

export interface PublicUser {
	id: string;
	email: string;
	role: 'admin' | 'user';
	displayName: string | null;
	emailVerified: boolean;
	avatarType: AvatarType;
	avatarValue: string | null;
	avatarUrl: string | null;
	googleLinked: boolean;
	googlePicture: string | null;
	hasPassword: boolean;
	totpEnabled: boolean;
	createdAt: number;
}

export interface PasskeyItem {
	id: string;
	name: string;
	deviceType: string | null;
	backedUp: boolean;
	createdAt: number;
	lastUsedAt: number | null;
}

export interface SessionItem {
	jti: string;
	type: string;
	userAgent: string | null;
	appId?: string | null;
	appTitle?: string | null;
	parentJti?: string | null;
	createdAt: number;
	expiresAt: number;
	isCurrent: boolean;
}

export class ApiError extends Error {
	constructor(
		message: string,
		public readonly status: number,
		public readonly code?: string
	) {
		super(message);
	}
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
	const res = await fetch(path, {
		...init,
		credentials: 'include',
		headers: {
			'Content-Type': 'application/json',
			...(init.headers || {}),
		},
	});
	const data = (await res.json().catch(() => ({}))) as T & { error?: string; code?: string };
	if (!res.ok) {
		throw new ApiError(data.error || `Error ${res.status}`, res.status, data.code);
	}
	return data;
}

const GATI_VERCEL_PREVIEW_REGEX = /^[a-z0-9-]+-gati\.vercel\.app$/;

export function sanitizeHttpUrl(raw: string | null | undefined): string | null {
	if (!raw || typeof raw !== 'string') return null;
	const trimmed = raw.trim();
	if (!trimmed || /[\u0000-\u001f\u007f\\]/.test(trimmed)) return null;
	if (trimmed.startsWith('/') && !trimmed.startsWith('//')) return trimmed;
	try {
		const parsed = new URL(trimmed);
		if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
			return parsed.toString();
		}
		return null;
	} catch {
		return null;
	}
}

export function isSafeReturnUrl(raw: string | null | undefined): raw is string {
	if (!raw || typeof raw !== 'string') return false;
	const trimmed = raw.trim();
	if (!trimmed || /[\u0000-\u001f\u007f\\]/.test(trimmed)) return false;
	if (trimmed.startsWith('/') && !trimmed.startsWith('//')) {
		return true;
	}
	try {
		const parsed = new URL(trimmed);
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
			hostname.endsWith('.ezeg.workers.dev') ||
			GATI_VERCEL_PREVIEW_REGEX.test(hostname)
		);
	} catch {
		return false;
	}
}

export const DEFAULT_APP_CONFIG: PublicAppConfig = {
	id: 'default',
	title: 'Gati Auth',
	redirectUrl: '/account',
	allowedRedirectUrls: [],
	backgroundColor: '#111827',
	logoUrl: 'https://ezegatica.com/assets/images/logo-256.png',
	adminOnly: false,
	whitelistOnly: false,
	appUrl: '/account',
	isActive: true,
};
