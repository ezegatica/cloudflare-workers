import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { CheckCircle2, Loader2, XCircle } from 'lucide-react';
import { AuthShell } from '../components/AuthShell';
import { useAppConfig } from '../hooks/useAppConfig';
import { apiFetch } from '../lib/api';

export function VerifyEmailPage() {
	const [searchParams] = useSearchParams();
	const token = searchParams.get('token');
	const { app, oauthQueryString } = useAppConfig();

	const [status, setStatus] = useState<'loading' | 'success' | 'error'>(token ? 'loading' : 'error');
	const [message, setMessage] = useState(
		token ? 'Verificando tu correo...' : 'Falta el token de verificación.'
	);

	useEffect(() => {
		if (!token) return;
		apiFetch<{ verified: boolean }>('/api/auth/verify-email', {
			method: 'POST',
			body: JSON.stringify({ token }),
		})
			.then(() => {
				setStatus('success');
				setMessage('¡Correo verificado con éxito! Ya podés iniciar sesión.');
			})
			.catch((err) => {
				setStatus('error');
				setMessage(err instanceof Error ? err.message : 'El enlace expiró o ya fue utilizado.');
			});
	}, [token]);

	return (
		<AuthShell
			title={app.title}
			logoUrl={app.logoUrl}
			backgroundColor={app.backgroundColor}
		>
			<div className="space-y-4 text-center">
				{status === 'loading' && <Loader2 className="mx-auto h-10 w-10 animate-spin text-gray-900" />}
				{status === 'success' && <CheckCircle2 className="mx-auto h-10 w-10 text-emerald-600" />}
				{status === 'error' && <XCircle className="mx-auto h-10 w-10 text-red-600" />}
				<p className="text-sm text-gray-700">{message}</p>
				<Link
					to={`/login${oauthQueryString ? `?${oauthQueryString}` : ''}`}
					className="inline-flex w-full justify-center rounded-md bg-gray-900 px-3 py-2 text-sm font-semibold text-white hover:bg-black"
				>
					Ir al inicio de sesión
				</Link>
			</div>
		</AuthShell>
	);
}
