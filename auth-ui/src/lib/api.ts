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
