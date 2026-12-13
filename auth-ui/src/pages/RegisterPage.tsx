import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { MailCheck } from 'lucide-react';
import { AuthShell } from '../components/AuthShell';
import { GoogleButton } from '../components/GoogleButton';
import { useAppConfig } from '../hooks/useAppConfig';
import { apiFetch } from '../lib/api';

export function RegisterPage() {
	const { appId, app, oauthQueryString } = useAppConfig();
	const [displayName, setDisplayName] = useState('');
	const [email, setEmail] = useState('');
	const [password, setPassword] = useState('');
	const [loading, setLoading] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [createdEmail, setCreatedEmail] = useState<string | null>(null);

	async function handleSubmit(e: FormEvent) {
		e.preventDefault();
		setError(null);
		setLoading(true);
		try {
			await apiFetch('/api/auth/register', {
				method: 'POST',
				body: JSON.stringify({
					displayName: displayName.trim() || undefined,
					email,
					password,
					app: appId || undefined,
				}),
			});
			setCreatedEmail(email);
		} catch (err) {
			setError(err instanceof Error ? err.message : 'No se pudo registrar la cuenta');
		} finally {
			setLoading(false);
		}
	}

	return (
		<AuthShell
			title={`Crear cuenta — ${app.title}`}
			logoUrl={app.logoUrl}
			backgroundColor={app.backgroundColor}
			adminOnly={app.adminOnly}
			footer={
				<Link
					to={`/login${oauthQueryString ? `?${oauthQueryString}` : ''}`}
					className="font-medium text-white underline-offset-4 hover:underline"
				>
					¿Ya tenés cuenta? Iniciá sesión
				</Link>
			}
		>
			{app.adminOnly ? (
				<div className="rounded-md bg-amber-50 p-4 text-sm text-amber-800">
					El registro público está deshabilitado para aplicaciones exclusivas de administradores.
				</div>
			) : createdEmail ? (
				<div className="space-y-4 text-center">
					<div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-100 text-emerald-700">
						<MailCheck className="h-6 w-6" />
					</div>
					<h3 className="text-lg font-semibold text-gray-900">Revisá tu correo</h3>
					<p className="text-sm text-gray-600">
						Enviamos un enlace de verificación a <span className="font-semibold">{createdEmail}</span>.
						Confirmá tu email para poder iniciar sesión.
					</p>
					<Link
						to={`/login${oauthQueryString ? `?${oauthQueryString}` : ''}`}
						className="inline-flex w-full justify-center rounded-md bg-gray-900 px-3 py-2 text-sm font-semibold text-white hover:bg-black"
					>
						Ir al login
					</Link>
				</div>
			) : (
				<>
					{error && (
						<div className="mb-4 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700">
							{error}
						</div>
					)}
					<form onSubmit={handleSubmit} className="space-y-4">
						<div>
							<label htmlFor="name" className="block text-sm font-medium text-gray-700">
								Nombre (opcional)
							</label>
							<input
								id="name"
								type="text"
								value={displayName}
								onChange={(e) => setDisplayName(e.target.value)}
								className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
							/>
						</div>
						<div>
							<label htmlFor="reg-email" className="block text-sm font-medium text-gray-700">
								Correo electrónico
							</label>
							<input
								id="reg-email"
								type="email"
								required
								value={email}
								onChange={(e) => setEmail(e.target.value)}
								className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
							/>
						</div>
						<div>
							<label htmlFor="reg-password" className="block text-sm font-medium text-gray-700">
								Contraseña (mínimo 8 caracteres)
							</label>
							<input
								id="reg-password"
								type="password"
								minLength={8}
								required
								value={password}
								onChange={(e) => setPassword(e.target.value)}
								className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
							/>
						</div>
						<button
							type="submit"
							disabled={loading}
							className="flex w-full justify-center rounded-md bg-gray-900 px-3 py-2 text-sm font-semibold text-white hover:bg-black disabled:opacity-50"
						>
							{loading ? 'Creando cuenta...' : 'Registrarme'}
						</button>
					</form>

					<div className="relative mt-6">
						<div className="absolute inset-0 flex items-center" aria-hidden="true">
							<div className="w-full border-t border-gray-200" />
						</div>
						<div className="relative flex justify-center text-sm font-medium leading-6">
							<span className="bg-white px-4 text-gray-700">O registrarse con</span>
						</div>
					</div>
					<div className="mt-5">
						<GoogleButton
							onClick={() => {
								window.location.href = `/api/auth/google${oauthQueryString ? `?${oauthQueryString}` : ''}`;
							}}
						/>
					</div>
				</>
			)}
		</AuthShell>
	);
}
