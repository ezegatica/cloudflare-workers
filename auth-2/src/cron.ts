export interface CleanupStats {
	deletedTokens: number;
	deletedAuthCodes: number;
	deletedEmailTokens: number;
	executedAt: number;
}

export async function runCleanupCron(env: Env): Promise<CleanupStats> {
	const now = Math.floor(Date.now() / 1000);

	const [tokensRes, authCodesRes, emailTokensRes] = await Promise.all([
		env.USERS_DB.prepare('DELETE FROM tokens WHERE expires_at < ? OR revoked = 1')
			.bind(now)
			.run(),
		env.USERS_DB.prepare('DELETE FROM auth_codes WHERE expires_at < ?')
			.bind(now)
			.run(),
		env.USERS_DB.prepare(
			'DELETE FROM email_tokens WHERE expires_at < ? OR used_at IS NOT NULL'
		)
			.bind(now)
			.run(),
	]);

	const stats: CleanupStats = {
		deletedTokens: tokensRes.meta?.changes ?? 0,
		deletedAuthCodes: authCodesRes.meta?.changes ?? 0,
		deletedEmailTokens: emailTokensRes.meta?.changes ?? 0,
		executedAt: now,
	};

	console.log(JSON.stringify({ event: 'auth_cron_cleanup', ...stats }));
	return stats;
}
