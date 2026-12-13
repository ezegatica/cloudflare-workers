import { useEffect, useState } from 'react';
import { Monitor, Trash2 } from 'lucide-react';
import { apiFetch, type SessionItem } from '../lib/api';

export function AccountSessionsTab({
	onError,
	onSuccess,
	onLoggedOutAll,
}: {
	onError: (msg: string) => void;
	onSuccess: (msg: string) => void;
	onLoggedOutAll: () => void;
}) {
	const [sessions, setSessions] = useState<SessionItem[]>([]);
	const [loading, setLoading] = useState(true);

	useEffect(() => {
		apiFetch<SessionItem[]>('/api/account/sessions')
			.then(setSessions)
			.catch((err) => onError(err instanceof Error ? err.message : 'Error cargando sesiones'))
			.finally(() => setLoading(false));
	}, [onError]);

	async function revokeOne(jti: string) {
		try {
			await apiFetch(`/api/account/sessions/${encodeURIComponent(jti)}`, { method: 'DELETE' });
			setSessions((prev) => prev.filter((s) => s.jti !== jti));
			onSuccess('Sesión revocada.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'No se pudo revocar');
		}
	}

	async function revokeAll() {
		try {
			await apiFetch('/api/account/sessions', { method: 'DELETE' });
			onLoggedOutAll();
		} catch (err) {
			onError(err instanceof Error ? err.message : 'Error al cerrar sesiones');
		}
	}

	if (loading) return <p className="text-sm text-gray-500">Cargando sesiones activas...</p>;

	return (
		<div className="space-y-4">
			<div className="flex items-center justify-between">
				<p className="text-sm text-gray-600">{sessions.length} sesión(es) activa(s)</p>
				{sessions.length > 0 && (
					<button
						type="button"
						onClick={revokeAll}
						className="text-xs font-semibold text-red-600 hover:text-red-800"
					>
						Cerrar todas las sesiones
					</button>
				)}
			</div>

			<ul className="divide-y divide-gray-200 rounded-md border border-gray-200">
				{sessions.map((s) => (
					<li key={s.jti} className="flex items-start justify-between gap-3 p-3 text-sm">
						<div className="flex items-start gap-2.5">
							<Monitor className="mt-0.5 h-4 w-4 shrink-0 text-gray-500" />
							<div>
								<p className="font-medium text-gray-900">
									{s.type === 'sso_session' ? 'Sesión SSO Web' : 'Token de App'}
									{s.isCurrent && (
										<span className="ml-2 rounded bg-emerald-100 px-1.5 py-0.5 text-[11px] font-medium text-emerald-800">
											Actual
										</span>
									)}
								</p>
								<p className="line-clamp-1 text-xs text-gray-500">
									{s.userAgent || 'Navegador / Cliente API'}
								</p>
								<p className="text-xs text-gray-400">
									Expira {new Date(s.expiresAt * 1000).toLocaleDateString('es-AR')}
								</p>
							</div>
						</div>
						<button
							type="button"
							onClick={() => void revokeOne(s.jti)}
							className="text-gray-400 hover:text-red-600"
							title="Revocar sesión"
						>
							<Trash2 className="h-4 w-4" />
						</button>
					</li>
				))}
			</ul>
		</div>
	);
}
