import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Mail } from 'lucide-react';
import { AuthShell } from '../components/AuthShell';
import { useAppConfig } from '../hooks/useAppConfig';
import { apiFetch } from '../lib/api';

export function ForgotPasswordPage() {
	const { appId, app, oauthQueryString } = useAppConfig();
	const [email, setEmail] = useState('');
	const [loading, setLoading] = useState(false);
	const [sent, setSent] = useState(false);
	const [error, setError] = useState<string | null>(null);

	async function handleSubmit(e: FormEvent) {
		e.preventDefault();
		setLoading(true);
		setError(null);
		try {
			await apiFetch('/api/auth/forgot-password', {
				method: 'POST',
				body: JSON.stringify({ email, app: appId || undefined }),
			});
			setSent(true);
		} catch (err) {
			setError(err instanceof Error ? err.message : 'Error al enviar solicitud');
		} finally {
			setLoading(false);
		}
	}

	return (
		<AuthShell
			title="Recuperar contraseña"
			logoUrl={app.logoUrl}
			backgroundColor={app.backgroundColor}
			footer={
				<Link
					to={`/login${oauthQueryString ? `?${oauthQueryString}` : ''}`}
					className="font-medium text-white underline-offset-4 hover:underline"
				>
					Volver al login
				</Link>
			}
		>
			{sent ? (
				<div className="space-y-4 text-center">
					<div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-gray-100 text-gray-900">
						<Mail className="h-6 w-6" />
					</div>
					<p className="text-sm text-gray-700">
						Si existe una cuenta asociada a <span className="font-semibold">{email}</span>, enviamos
						un enlace para restablecer tu contraseña.
					</p>
				</div>
			) : (
				<form onSubmit={handleSubmit} className="space-y-4">
					{error && (
						<div className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700">
							{error}
						</div>
					)}
					<p className="text-sm text-gray-600">
						Ingresá tu correo y te enviaremos un enlace válido por 1 hora.
					</p>
					<div>
						<label htmlFor="forgot-email" className="block text-sm font-medium text-gray-700">
							Correo electrónico
						</label>
						<input
							id="forgot-email"
							type="email"
							required
							value={email}
							onChange={(e) => setEmail(e.target.value)}
							className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
						/>
					</div>
					<button
						type="submit"
						disabled={loading}
						className="flex w-full justify-center rounded-md bg-gray-900 px-3 py-2 text-sm font-semibold text-white hover:bg-black disabled:opacity-50"
					>
						{loading ? 'Enviando...' : 'Enviar enlace'}
					</button>
				</form>
			)}
		</AuthShell>
	);
}
