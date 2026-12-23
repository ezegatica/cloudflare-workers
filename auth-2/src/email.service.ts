function getOrigin(env: Env): string {
	return (env.SSO_ORIGIN || 'https://sso.eze.net.ar').replace(/\/$/, '');
}

function getEnvironment(env: Env): 'production' | 'preview' | 'development' {
	if (env.APP_ENV === 'preview') return 'preview';
	if (env.APP_ENV === 'development') return 'development';
	return 'production';
}

export async function checkEmailRateLimit(
	env: Env,
	type: 'verify' | 'reset',
	email: string,
	cooldownSeconds = 60
): Promise<boolean> {
	const key = `email_rl:${type}:${email.toLowerCase()}`;
	const existing = await env.USERS_KV.get(key);
	if (existing) return false;
	await env.USERS_KV.put(key, '1', { expirationTtl: cooldownSeconds });
	return true;
}

export async function sendVerificationEmail(
	env: Env,
	to: string,
	rawToken: string,
	appId?: string | null
): Promise<{ sent: boolean; error?: string }> {
	const res = await env.MAILER.send({
		template: 'auth-verify-email',
		templateVersion: 1,
		sender: 'no-reply-auth',
		sourceApp: 'auth-2',
		environment: getEnvironment(env),
		to,
		idempotencyKey: `auth-verify-${to.toLowerCase()}-${rawToken.slice(0, 16)}`,
		params: {
			origin: getOrigin(env),
			rawToken,
			appId: appId || null,
		},
	});
	if (!res.ok) {
		console.error('Mailer verification email error:', res.error);
		return { sent: false, error: res.error };
	}
	return { sent: true };
}

export async function sendPasswordResetEmail(
	env: Env,
	to: string,
	rawToken: string,
	appId?: string | null
): Promise<{ sent: boolean; error?: string }> {
	const res = await env.MAILER.send({
		template: 'auth-reset-password',
		templateVersion: 1,
		sender: 'no-reply-auth',
		sourceApp: 'auth-2',
		environment: getEnvironment(env),
		to,
		idempotencyKey: `auth-reset-${to.toLowerCase()}-${rawToken.slice(0, 16)}`,
		params: {
			origin: getOrigin(env),
			rawToken,
			appId: appId || null,
		},
	});
	if (!res.ok) {
		console.error('Mailer reset email error:', res.error);
		return { sent: false, error: res.error };
	}
	return { sent: true };
}
