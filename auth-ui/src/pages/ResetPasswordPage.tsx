import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { CheckCircle2 } from 'lucide-react';
import { AuthShell } from '../components/AuthShell';
import { useAppConfig } from '../hooks/useAppConfig';
import { apiFetch } from '../lib/api';

export function ResetPasswordPage() {
	const [searchParams] = useSearchParams();
	const token = searchParams.get('token');
	const { app, oauthQueryString } = useAppConfig();

	const [newPassword, setNewPassword] = useState('');
	const [confirm, setConfirm] = useState('');
	const [loading, setLoading] = useState(false);
	const [done, setDone] = useState(false);
	const [error, setError] = useState<string | null>(null);

	async function handleSubmit(e: FormEvent) {
		e.preventDefault();
		if (!token) {
			setError('Token faltante');
			return;
		}
		if (newPassword !== confirm) {
			setError('Las contraseñas no coinciden');
			return;
		}
		setLoading(true);
		setError(null);
		try {
			await apiFetch('/api/auth/reset-password', {
				method: 'POST',
				body: JSON.stringify({ token, newPassword }),
			});
			setDone(true);
		} catch (err) {
			setError(err instanceof Error ? err.message : 'No se pudo actualizar la contraseña');
		} finally {
			setLoading(false);
		}
	}

	return (
		<AuthShell
			title="Nueva contraseña"
			logoUrl={app.logoUrl}
			backgroundColor={app.backgroundColor}
		>
			{done ? (
				<div className="space-y-4 text-center">
					<CheckCircle2 className="mx-auto h-10 w-10 text-emerald-600" />
					<p className="text-sm text-gray-700">Tu contraseña se actualizó correctamente.</p>
					<Link
						to={`/login${oauthQueryString ? `?${oauthQueryString}` : ''}`}
						className="inline-flex w-full justify-center rounded-md bg-gray-900 px-3 py-2 text-sm font-semibold text-white hover:bg-black"
					>
						Iniciar sesión
					</Link>
				</div>
			) : (
				<form onSubmit={handleSubmit} className="space-y-4">
					{error && (
						<div className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700">
							{error}
						</div>
					)}
					<div>
						<label htmlFor="new-pass" className="block text-sm font-medium text-gray-700">
							Nueva contraseña (mínimo 8 caracteres)
						</label>
						<input
							id="new-pass"
							type="password"
							minLength={8}
							required
							value={newPassword}
							onChange={(e) => setNewPassword(e.target.value)}
							className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
						/>
					</div>
					<div>
						<label htmlFor="confirm-pass" className="block text-sm font-medium text-gray-700">
							Repetir contraseña
						</label>
						<input
							id="confirm-pass"
							type="password"
							minLength={8}
							required
							value={confirm}
							onChange={(e) => setConfirm(e.target.value)}
							className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
						/>
					</div>
					<button
						type="submit"
						disabled={loading}
						className="flex w-full justify-center rounded-md bg-gray-900 px-3 py-2 text-sm font-semibold text-white hover:bg-black disabled:opacity-50"
					>
						{loading ? 'Guardando...' : 'Cambiar contraseña'}
					</button>
				</form>
			)}
		</AuthShell>
	);
}
