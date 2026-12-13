export type UserRole = 'admin' | 'user';
export type AvatarType = 'emoji' | 'gravatar' | 'google';
export type EmailTokenType = 'verify_email' | 'reset_password';

export interface UserRow {
	id: string;
	email: string;
	password: string | null;
	google_id: string | null;
	google_picture: string | null;
	role: UserRole;
	email_verified: number;
	email_verified_at: number | null;
	display_name: string | null;
	avatar_type: AvatarType;
	avatar_value: string | null;
	totp_secret_enc: string | null;
	totp_enabled: number;
	totp_recovery_codes: string | null;
	is_disabled: number;
	created_at: number;
}

export interface PublicUser {
	id: string;
	email: string;
	role: UserRole;
	displayName: string | null;
	emailVerified: boolean;
	avatarType: AvatarType;
	avatarValue: string | null;
	avatarUrl: string | null;
	googleLinked: boolean;
	googlePicture: string | null;
	hasPassword: boolean;
	totpEnabled: boolean;
	isDisabled: boolean;
	createdAt: number;
}

export interface AppRow {
	id: string;
	title: string;
	redirect_url: string;
	allowed_redirect_urls: string;
	background_color: string;
	logo_url: string;
	admin_only: number;
	whitelist_only: number;
	app_url: string | null;
	login_url: string | null;
	is_active: number;
	created_at: number;
	updated_at: number;
}

export interface AppEnvironmentRow {
	app_id: string;
	name: string;
	redirect_url: string;
	app_url: string | null;
	login_url: string | null;
	is_default: number;
	whitelist_only: number;
	created_at: number;
}

export interface AppEnvironment {
	name: string;
	redirectUrl: string;
	appUrl: string;
	loginUrl?: string | null;
	isDefault: boolean;
	whitelistOnly: boolean;
}

export interface UserGroupRow {
	id: string;
	name: string;
	description: string | null;
	created_at: number;
}

export interface UserGroup {
	id: string;
	name: string;
	description: string | null;
	memberCount: number;
	createdAt: number;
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

export interface PasskeyRow {
	id: string;
	user_id: string;
	public_key: string;
	counter: number;
	device_type: string | null;
	backed_up: number;
	transports: string | null;
	name: string;
	created_at: number;
	last_used_at: number | null;
}

export interface TokenRow {
	jti: string;
	user_id: string;
	expires_at: number;
	revoked: number;
	type: string;
	user_agent: string | null;
	app_id: string | null;
	parent_jti: string | null;
	created_at: number;
}

export interface AuthCodeRow {
	code_hash: string;
	user_id: string;
	app_id: string;
	redirect_uri: string;
	code_challenge: string | null;
	code_challenge_method: string | null;
	sso_jti: string | null;
	expires_at: number;
}

export interface EmailTokenRow {
	token_hash: string;
	user_id: string;
	type: EmailTokenType;
	app_id: string | null;
	expires_at: number;
	used_at: number | null;
}

export function parseAllowedRedirectUrls(raw: string | null | undefined, primary: string): string[] {
	const set = new Set<string>([primary]);
	if (raw) {
		try {
			const parsed = JSON.parse(raw);
			if (Array.isArray(parsed)) {
				for (const item of parsed) {
					if (typeof item === 'string' && item.trim()) set.add(item.trim());
				}
			}
		} catch {
			// Ignore malformed JSON
		}
	}
	return Array.from(set);
}

export function toPublicApp(
	row: AppRow,
	envRows: AppEnvironmentRow[] = [],
	requestedEnv?: string | null
): PublicAppConfig {
	const toOrigin = (u: string) => {
		try {
			return new URL(u).origin;
		} catch {
			return u;
		}
	};

	const environments: AppEnvironment[] = envRows.map((e) => ({
		name: e.name,
		redirectUrl: e.redirect_url,
		appUrl: e.app_url || toOrigin(e.redirect_url),
		loginUrl: e.login_url || null,
		isDefault: e.is_default === 1,
		whitelistOnly: e.whitelist_only === 1,
	}));

	const selectedEnv =
		(requestedEnv ? environments.find((e) => e.name === requestedEnv) : undefined) ||
		environments.find((e) => e.isDefault) ||
		environments[0];

	const redirectUrl = selectedEnv?.redirectUrl || row.redirect_url;
	const appUrl = selectedEnv?.appUrl || row.app_url || toOrigin(redirectUrl);
	const loginUrl = selectedEnv?.loginUrl || row.login_url || null;

	const allowedSet = new Set<string>(parseAllowedRedirectUrls(row.allowed_redirect_urls, redirectUrl));
	for (const e of environments) allowedSet.add(e.redirectUrl);

	return {
		id: row.id,
		title: row.title,
		redirectUrl,
		allowedRedirectUrls: Array.from(allowedSet),
		backgroundColor: row.background_color,
		logoUrl: row.logo_url,
		adminOnly: row.admin_only === 1,
		whitelistOnly: row.whitelist_only === 1 || Boolean(selectedEnv?.whitelistOnly),
		appUrl,
		loginUrl,
		isActive: row.is_active === 1,
		environment: selectedEnv?.name,
		environments,
	};
}
