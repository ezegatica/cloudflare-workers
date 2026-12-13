import { useEffect, useState } from 'react';
import { AppWindow, Monitor, Trash2 } from 'lucide-react';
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
			const target = sessions.find((s) => s.jti === jti);
			await apiFetch(`/api/account/sessions/${encodeURIComponent(jti)}`, { method: 'DELETE' });
			if (target?.isCurrent) {
				onLoggedOutAll();
				return;
			}
			setSessions((prev) => prev.filter((s) => s.jti !== jti && s.parentJti !== jti));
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

	const parentIds = new Set(sessions.filter((s) => s.type === 'sso_session').map((s) => s.jti));
	const childrenByParent = new Map<string, SessionItem[]>();
	const topLevel: SessionItem[] = [];

	for (const s of sessions) {
		if (s.parentJti && parentIds.has(s.parentJti)) {
			const list = childrenByParent.get(s.parentJti) || [];
			list.push(s);
			childrenByParent.set(s.parentJti, list);
		} else {
			topLevel.push(s);
		}
	}

	function renderTitle(s: SessionItem) {
		if (s.type === 'sso_session') return 'Sesión SSO Web';
		return `App: ${s.appTitle || s.appId || 'Token de App'}`;
	}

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
				{topLevel.map((s) => {
					const children = childrenByParent.get(s.jti) || [];
					return (
						<li key={s.jti} className="p-3 text-sm space-y-2.5">
							<div className="flex items-start justify-between gap-3">
								<div className="flex min-w-0 items-start gap-2.5">
									<Monitor className="mt-0.5 h-4 w-4 shrink-0 text-gray-500" />
									<div className="min-w-0">
										<p className="font-medium text-gray-900">
											{renderTitle(s)}
											{s.isCurrent && (
												<span className="ml-2 rounded bg-emerald-100 px-1.5 py-0.5 text-[11px] font-medium text-emerald-800">
													Actual
												</span>
											)}
										</p>
										<p
											title={s.userAgent || undefined}
											className="truncate text-xs text-gray-500"
										>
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
									className="shrink-0 text-gray-400 hover:text-red-600"
									title="Revocar sesión"
								>
									<Trash2 className="h-4 w-4" />
								</button>
							</div>

							{children.length > 0 && (
								<ul className="ml-6 space-y-1.5 border-l border-gray-200 pl-3">
									{children.map((child) => (
										<li
											key={child.jti}
											className="flex items-center justify-between gap-2 rounded bg-gray-50 px-2.5 py-1.5 text-xs"
										>
											<div className="flex min-w-0 items-center gap-2">
												<AppWindow className="h-3.5 w-3.5 shrink-0 text-gray-400" />
												<div className="min-w-0">
													<p className="font-medium text-gray-800">{renderTitle(child)}</p>
													<p
														title={child.userAgent || undefined}
														className="truncate text-[11px] text-gray-400"
													>
														{child.userAgent || 'Cliente'} · Expira{' '}
														{new Date(child.expiresAt * 1000).toLocaleDateString('es-AR')}
													</p>
												</div>
											</div>
											<button
												type="button"
												onClick={() => void revokeOne(child.jti)}
												className="shrink-0 text-gray-400 hover:text-red-600"
												title="Revocar sesión de esta app"
											>
												<Trash2 className="h-3.5 w-3.5" />
											</button>
										</li>
									))}
								</ul>
							)}
						</li>
					);
				})}
			</ul>
		</div>
	);
}
