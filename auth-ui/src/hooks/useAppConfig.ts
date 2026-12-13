import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { apiFetch, DEFAULT_APP_CONFIG, type PublicAppConfig } from '../lib/api';

export function useAppConfig() {
	const [searchParams] = useSearchParams();
	const appId = searchParams.get('app');
	const environment = searchParams.get('environment') || searchParams.get('env');
	const redirectUri = searchParams.get('redirect_uri');
	const state = searchParams.get('state');
	const codeChallenge = searchParams.get('code_challenge');
	const codeChallengeMethod = searchParams.get('code_challenge_method');

	const [app, setApp] = useState<PublicAppConfig>(DEFAULT_APP_CONFIG);
	const [appLoading, setAppLoading] = useState(Boolean(appId));
	const [appError, setAppError] = useState<string | null>(null);

	useEffect(() => {
		if (!appId) {
			setApp(DEFAULT_APP_CONFIG);
			setAppLoading(false);
			return;
		}
		let cancelled = false;
		setAppLoading(true);
		const envQuery = environment ? `?environment=${encodeURIComponent(environment)}` : '';
		apiFetch<PublicAppConfig>(`/api/apps/${encodeURIComponent(appId)}${envQuery}`)
			.then((data) => {
				if (!cancelled) {
					setApp(data);
					setAppError(null);
					document.title = `${data.title} — Gati Auth`;
				}
			})
			.catch((err) => {
				if (!cancelled) {
					setAppError(err instanceof Error ? err.message : 'Aplicación inválida');
				}
			})
			.finally(() => {
				if (!cancelled) setAppLoading(false);
			});
		return () => {
			cancelled = true;
		};
	}, [appId, environment]);

	const oauthQueryString = useMemo(() => {
		const params = new URLSearchParams();
		if (appId) params.set('app', appId);
		if (environment) params.set('environment', environment);
		if (redirectUri) params.set('redirect_uri', redirectUri);
		if (state) params.set('state', state);
		if (codeChallenge) params.set('code_challenge', codeChallenge);
		if (codeChallengeMethod) params.set('code_challenge_method', codeChallengeMethod);
		return params.toString();
	}, [appId, environment, redirectUri, state, codeChallenge, codeChallengeMethod]);

	return {
		appId,
		environment,
		redirectUri,
		state,
		codeChallenge,
		codeChallengeMethod,
		app,
		appLoading,
		appError,
		oauthQueryString,
	};
}
