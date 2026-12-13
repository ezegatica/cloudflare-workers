import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { startAuthentication } from '@simplewebauthn/browser';
import { KeyRound, Loader2, MailCheck, ShieldAlert } from 'lucide-react';
import { AuthShell } from '../components/AuthShell';
import { GoogleButton } from '../components/GoogleButton';
import { useAppConfig } from '../hooks/useAppConfig';
import { ApiError, apiFetch } from '../lib/api';

const ERROR_MESSAGES: Record<string, string> = {
	admin_required: 'Esta aplicación requiere rol de administrador.',
	whitelist_required: 'Esta aplicación está en beta privada y tu correo no está en la whitelist.',
	account_disabled: 'Tu cuenta fue deshabilitada por un administrador.',
	missing_oauth_params: 'Faltaron parámetros al volver de Google.',
	invalid_oauth_state: 'La sesión de Google OAuth expiró. Intentá de nuevo.',
	google_email_unverified: 'Tu cuenta de Google no tiene el email verificado.',
	invalid_app: 'La aplicación solicitada no existe o está inactiva.',
};

export function LoginPage() {
	const navigate = useNavigate();
	const [searchParams] = useSearchParams();
	const {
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
	} = useAppConfig();

	const hasErrParam = Boolean(searchParams.get('error'));
	const hasMfaParam = Boolean(searchParams.get('mfaToken'));

	const [email, setEmail] = useState('');
	const [password, setPassword] = useState('');
	const [mfaToken, setMfaToken] = useState<string | null>(() => searchParams.get('mfaToken'));
	const [mfaCode, setMfaCode] = useState('');
	const [loading, setLoading] = useState(false);
	const [checkingSession, setCheckingSession] = useState(true);
	const [redirecting, setRedirecting] = useState(false);
	const [needsVerification, setNeedsVerification] = useState(false);
	const [info, setInfo] = useState<string | null>(null);
	const [error, setError] = useState<string | null>(() => {
		const errParam = searchParams.get('error');
		return errParam ? ERROR_MESSAGES[errParam] || errParam : null;
	});

	// Silent SSO check if user already has an active sso_session cookie
	useEffect(() => {
		if (hasErrParam || hasMfaParam) {
			setCheckingSession(false);
			return;
		}
		const controller = new AbortController();
		let isRedirecting = false;
		apiFetch<{ authenticated: boolean; authorized?: boolean; redirect?: string; code?: string }>(
			`/api/auth/session${oauthQueryString ? `?${oauthQueryString}` : ''}`,
			{ signal: controller.signal }
		)
			.then((res) => {
				if (controller.signal.aborted) return;
				if (res.authenticated && res.redirect) {
					isRedirecting = true;
					setRedirecting(true);
					window.location.href = res.redirect;
					return;
				}
				if (res.authenticated && res.code === 'ADMIN_REQUIRED') {
					setError(ERROR_MESSAGES.admin_required);
				} else if (res.authenticated && res.code === 'WHITELIST_REQUIRED') {
					setError(ERROR_MESSAGES.whitelist_required);
				} else if (res.authenticated && !appId) {
					isRedirecting = true;
					setRedirecting(true);
					navigate('/account', { replace: true });
					return;
				}
			})
			.catch((err) => {
				if (controller.signal.aborted) return;
				if (err instanceof ApiError) {
					setError(err.message);
				}
			})
			.finally(() => {
				if (!controller.signal.aborted && !isRedirecting) setCheckingSession(false);
			});

		return () => {
			controller.abort();
		};
	}, [appId, hasErrParam, hasMfaParam, navigate, oauthQueryString]);

	async function handleLogin(e: FormEvent) {
		e.preventDefault();
		setError(null);
		setInfo(null);
		setNeedsVerification(false);
		setLoading(true);

		try {
			const res = await apiFetch<{
				requires2FA?: boolean;
				mfaToken?: string;
				redirect?: string | null;
			}>('/api/auth/login', {
				method: 'POST',
				body: JSON.stringify({
					email,
					password,
					app: appId || undefined,
					environment: environment || undefined,
					redirectUri: redirectUri || undefined,
					state: state || undefined,
					codeChallenge: codeChallenge || undefined,
					codeChallengeMethod: codeChallengeMethod || undefined,
				}),
			});

			if (res.requires2FA && res.mfaToken) {
				setMfaToken(res.mfaToken);
				return;
			}

			if (res.redirect) {
				setRedirecting(true);
				window.location.href = res.redirect;
			} else {
				navigate('/account');
			}
		} catch (err) {
			if (err instanceof ApiError && err.code === 'EMAIL_NOT_VERIFIED') {
				setNeedsVerification(true);
				setError('Tu correo todavía no fue verificado. Revisá tu bandeja o reenviá el enlace.');
			} else {
				setError(err instanceof Error ? err.message : 'No se pudo iniciar sesión');
			}
		} finally {
			setLoading(false);
		}
	}

	async function handleVerify2FA(e: FormEvent) {
		e.preventDefault();
		if (!mfaToken) return;
		setError(null);
		setLoading(true);
		try {
			const res = await apiFetch<{ redirect?: string | null }>('/api/auth/2fa/verify', {
				method: 'POST',
				body: JSON.stringify({ mfaToken, code: mfaCode }),
			});
			if (res.redirect) {
				setRedirecting(true);
				window.location.href = res.redirect;
			} else navigate('/account');
		} catch (err) {
			setError(err instanceof Error ? err.message : 'Código inválido');
		} finally {
			setLoading(false);
		}
	}

	async function handlePasskeyLogin() {
		setError(null);
		setInfo(null);
		setLoading(true);
		try {
			const { options, challengeId } = await apiFetch<{
				options: Parameters<typeof startAuthentication>[0]['optionsJSON'];
				challengeId: string;
			}>('/api/auth/passkey/login/options', {
				method: 'POST',
				body: JSON.stringify({
					email: email.trim() || undefined,
					app: appId || undefined,
					environment: environment || undefined,
					redirectUri: redirectUri || undefined,
					state: state || undefined,
					codeChallenge: codeChallenge || undefined,
					codeChallengeMethod: codeChallengeMethod || undefined,
				}),
			});

			const response = await startAuthentication({ optionsJSON: options });
			const res = await apiFetch<{ redirect?: string | null }>('/api/auth/passkey/login/verify', {
				method: 'POST',
				body: JSON.stringify({ challengeId, response }),
			});

			if (res.redirect) {
				setRedirecting(true);
				window.location.href = res.redirect;
			} else navigate('/account');
		} catch (err) {
			setError(err instanceof Error ? err.message : 'No se pudo autenticar con Passkey');
		} finally {
			setLoading(false);
		}
	}

	async function handleResendVerification() {
		if (!email) return;
		setLoading(true);
		setError(null);
		try {
			await apiFetch('/api/auth/resend-verification', {
				method: 'POST',
				body: JSON.stringify({ email, app: appId || undefined }),
			});
			setInfo('Te enviamos un nuevo correo de verificación.');
			setNeedsVerification(false);
		} catch (err) {
			setError(err instanceof Error ? err.message : 'No se pudo reenviar el correo');
		} finally {
			setLoading(false);
		}
	}

	function handleGoogleLogin() {
		window.location.href = `/api/auth/google${oauthQueryString ? `?${oauthQueryString}` : ''}`;
	}

	if (appLoading || checkingSession || redirecting) {
		return (
			<AuthShell
				title={app.title}
				logoUrl={app.logoUrl}
				backgroundColor={app.backgroundColor}
			>
				<div className="flex flex-col items-center justify-center py-8 text-center text-gray-600">
					<Loader2 className="h-8 w-8 animate-spin text-gray-900" />
					{redirecting ? (
						<>
							<p className="mt-3 text-sm font-medium text-gray-900">
								Sesión activa detectada
							</p>
							<p className="mt-1 text-xs text-gray-500">
								Redirigiendo automáticamente a {app.title}...
							</p>
						</>
					) : (
						<p className="mt-3 text-sm">Verificando sesión...</p>
					)}
				</div>
			</AuthShell>
		);
	}

	if (appError) {
		return (
			<AuthShell
				title="Gati Auth"
				logoUrl={app.logoUrl}
				backgroundColor={app.backgroundColor}
			>
				<div className="flex items-start gap-3 rounded-md bg-red-50 p-4 text-sm text-red-800">
					<ShieldAlert className="h-5 w-5 shrink-0 text-red-600" />
					<div>
						<p className="font-semibold">Aplicación no disponible</p>
						<p className="mt-1">{appError}</p>
					</div>
				</div>
			</AuthShell>
		);
	}

	return (
		<AuthShell
			title={app.title}
			logoUrl={app.logoUrl}
			backgroundColor={app.backgroundColor}
			adminOnly={app.adminOnly}
			whitelistOnly={app.whitelistOnly}
			footer={
				<div className="flex items-center justify-center gap-4">
					{!app.adminOnly && (
						<Link
							to={`/register${oauthQueryString ? `?${oauthQueryString}` : ''}`}
							className="font-medium text-white underline-offset-4 hover:underline"
						>
							Crear cuenta nueva
						</Link>
					)}
					<Link to="/account" className="text-white/75 underline-offset-4 hover:text-white hover:underline">
						Centro de Cuentas
					</Link>
				</div>
			}
		>
			{error && (
				<div className="mb-5 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700">
					<p>{error}</p>
					{needsVerification && (
						<button
							type="button"
							onClick={handleResendVerification}
							className="mt-2 inline-flex items-center gap-1.5 font-semibold text-red-900 underline"
						>
							<MailCheck className="h-4 w-4" /> Reenviar correo de verificación
						</button>
					)}
				</div>
			)}

			{info && (
				<div className="mb-5 rounded-md border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-800">
					{info}
				</div>
			)}

			{mfaToken ? (
				<form onSubmit={handleVerify2FA} className="space-y-4">
					<div>
						<h3 className="text-base font-semibold text-gray-900">Verificación en 2 pasos</h3>
						<p className="mt-1 text-sm text-gray-600">
							Ingresá el código de 6 dígitos de tu app autenticadora o un código de recuperación.
						</p>
					</div>
					<div>
						<label htmlFor="mfa-code" className="block text-sm font-medium text-gray-700">
							Código 2FA
						</label>
						<input
							id="mfa-code"
							type="text"
							autoFocus
							required
							value={mfaCode}
							onChange={(e) => setMfaCode(e.target.value)}
							placeholder="123456 o ABCD-EFGH"
							className="mt-1 block w-full rounded-md border-gray-300 text-center text-lg tracking-widest shadow-sm focus:border-gray-900 focus:ring-gray-900"
						/>
					</div>
					<button
						type="submit"
						disabled={loading}
						className="flex w-full justify-center rounded-md bg-gray-900 px-3 py-2 text-sm font-semibold text-white shadow-sm hover:bg-black disabled:opacity-50"
					>
						{loading ? 'Verificando...' : 'Confirmar código'}
					</button>
					<button
						type="button"
						onClick={() => {
							setMfaToken(null);
							setMfaCode('');
						}}
						className="w-full text-center text-xs text-gray-500 hover:text-gray-800"
					>
						Volver al inicio de sesión
					</button>
				</form>
			) : (
				<>
					<form onSubmit={handleLogin} className="space-y-4">
						<div>
							<label htmlFor="email" className="block text-sm font-medium text-gray-700">
								Correo electrónico
							</label>
							<input
								id="email"
								type="email"
								autoComplete="email webauthn"
								required
								value={email}
								onChange={(e) => setEmail(e.target.value)}
								className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
							/>
						</div>

						<div>
							<div className="flex items-center justify-between">
								<label htmlFor="password" className="block text-sm font-medium text-gray-700">
									Contraseña
								</label>
								<Link
									to={`/forgot-password${oauthQueryString ? `?${oauthQueryString}` : ''}`}
									className="text-xs font-medium text-gray-600 hover:text-gray-900"
								>
									¿Olvidaste tu contraseña?
								</Link>
							</div>
							<input
								id="password"
								type="password"
								autoComplete="current-password"
								required
								value={password}
								onChange={(e) => setPassword(e.target.value)}
								className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
							/>
						</div>

						<button
							type="submit"
							disabled={loading}
							className="flex w-full items-center justify-center rounded-md bg-gray-900 px-3 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-black disabled:opacity-50"
						>
							{loading ? 'Ingresando...' : 'Iniciar sesión'}
						</button>
					</form>

					<div className="relative mt-6">
						<div className="absolute inset-0 flex items-center" aria-hidden="true">
							<div className="w-full border-t border-gray-200" />
						</div>
						<div className="relative flex justify-center text-sm font-medium leading-6">
							<span className="bg-white px-4 text-gray-700">O continuar con</span>
						</div>
					</div>

					<div className="mt-5 grid grid-cols-1 gap-3">
						<GoogleButton onClick={handleGoogleLogin} disabled={loading} />
						<button
							type="button"
							disabled={loading}
							onClick={handlePasskeyLogin}
							className="flex w-full items-center justify-center gap-2.5 rounded-md border border-gray-300 bg-white px-3 py-2 text-sm font-semibold text-gray-800 shadow-sm transition hover:bg-gray-50 disabled:opacity-50"
						>
							<KeyRound className="h-4 w-4 text-gray-700" />
							Passkey (sin contraseña)
						</button>
					</div>
				</>
			)}
		</AuthShell>
	);
}
