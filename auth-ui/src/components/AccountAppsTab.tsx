import { useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, ExternalLink, Globe, Loader2 } from 'lucide-react';
import { apiFetch, sanitizeHttpUrl, type PublicAppConfig } from '../lib/api';

export function AccountAppsTab({ onError }: { onError: (msg: string) => void }) {
	const [apps, setApps] = useState<PublicAppConfig[]>([]);
	const [loading, setLoading] = useState(true);
	const [expandedAppId, setExpandedAppId] = useState<string | null>(null);

	useEffect(() => {
		apiFetch<PublicAppConfig[]>('/api/account/apps')
			.then(setApps)
			.catch((err) => onError(err instanceof Error ? err.message : 'No se pudieron cargar las apps'))
			.finally(() => setLoading(false));
	}, [onError]);

	if (loading) {
		return (
			<div className="flex items-center gap-2 py-6 text-sm text-gray-500">
				<Loader2 className="h-4 w-4 animate-spin" /> Cargando aplicaciones habilitadas...
			</div>
		);
	}

	if (apps.length === 0) {
		return (
			<p className="py-4 text-sm text-gray-500">
				No tenés aplicaciones habilitadas en tu cuenta por el momento.
			</p>
		);
	}

	return (
		<div className="space-y-3">
			<p className="text-xs text-gray-500">
				Aplicaciones habilitadas para tu cuenta ({apps.length}):
			</p>
			<div className="grid grid-cols-1 gap-3">
				{apps.map((app) => {
					const envs = app.environments && app.environments.length > 0 ? app.environments : [];
					const hasMultipleEnvs = envs.length > 1;
					const isExpanded = expandedAppId === app.id;
					const singleUrl =
						sanitizeHttpUrl(envs[0]?.loginUrl || app.loginUrl || envs[0]?.appUrl || app.appUrl) || '#';

					const headerContent = (
						<>
							<div className="flex items-center gap-3">
								<img
									src={sanitizeHttpUrl(app.logoUrl) || 'https://ezegatica.com/assets/images/logo-256.png'}
									alt={app.title}
									className="h-10 w-10 rounded-lg object-contain p-1.5"
									style={{ backgroundColor: app.backgroundColor }}
								/>
								<div>
									<p className="text-sm font-semibold text-gray-900">{app.title}</p>
									{(() => {
										const showAccessBadge = app.adminOnly || app.whitelistOnly;
										const showSingleNonProdEnv =
											!hasMultipleEnvs &&
											envs.length === 1 &&
											!envs[0].isDefault &&
											envs[0].name !== 'production';
										if (!showAccessBadge && !hasMultipleEnvs && !showSingleNonProdEnv) {
											return null;
										}
										return (
											<div className="mt-0.5 flex flex-wrap items-center gap-1.5">
												{showAccessBadge && (
													<span
														className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ${app.adminOnly
																? 'bg-amber-100 text-amber-800'
																: 'bg-purple-100 text-purple-800'
															}`}
													>
														{app.adminOnly ? 'Admin' : 'Whitelist'}
													</span>
												)}
												{hasMultipleEnvs ? (
													<span className="inline-flex items-center gap-1 rounded-full bg-gray-100 px-2 py-0.5 text-[11px] font-medium text-gray-700">
														<Globe className="h-3 w-3" /> {envs.length} ambientes
													</span>
												) : showSingleNonProdEnv ? (
													<span className="inline-flex rounded-full bg-gray-100 px-2 py-0.5 text-[11px] font-medium text-gray-600">
														{envs[0].name}
													</span>
												) : null}
											</div>
										);
									})()}
								</div>
							</div>
							{hasMultipleEnvs ? (
								<span className="inline-flex items-center gap-1 text-xs font-medium text-gray-600 group-hover:text-gray-900">
									Elegir ambiente{' '}
									{isExpanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
								</span>
							) : (
								<span className="inline-flex items-center gap-1 text-xs font-medium text-gray-600 group-hover:text-gray-900">
									Abrir <ExternalLink className="h-3.5 w-3.5" />
								</span>
							)}
						</>
					);

					if (!hasMultipleEnvs) {
						return (
							<a
								key={app.id}
								href={singleUrl}
								target="_blank"
								rel="noreferrer"
								className="group flex items-center justify-between rounded-lg border border-gray-200 p-3 transition hover:border-gray-400 hover:bg-gray-50"
							>
								{headerContent}
							</a>
						);
					}

					return (
						<div
							key={app.id}
							className="overflow-hidden rounded-lg border border-gray-200 transition hover:border-gray-300"
						>
							<button
								type="button"
								onClick={() => setExpandedAppId(isExpanded ? null : app.id)}
								className="group flex w-full items-center justify-between p-3 text-left transition hover:bg-gray-50"
							>
								{headerContent}
							</button>
							{isExpanded && (
								<div className="divide-y divide-gray-100 border-t border-gray-100 bg-gray-50/70">
									{envs.map((envItem) => (
										<a
											key={envItem.name}
											href={sanitizeHttpUrl(envItem.loginUrl || envItem.appUrl) || '#'}
											target="_blank"
											rel="noreferrer"
											className="flex items-center justify-between px-4 py-2.5 text-sm transition hover:bg-white"
										>
											<div className="min-w-0">
												<div className="flex items-center gap-2">
													<span className="font-mono text-xs font-semibold text-gray-900">
														{envItem.name}
													</span>
													{envItem.isDefault && (
														<span className="rounded bg-blue-100 px-1.5 py-0.5 text-[10px] font-medium text-blue-800">
															default
														</span>
													)}
													{envItem.whitelistOnly && (
														<span className="rounded bg-purple-100 px-1.5 py-0.5 text-[10px] font-medium text-purple-800">
															restringido
														</span>
													)}
												</div>
												<p className="truncate text-xs text-gray-500">{envItem.appUrl}</p>
											</div>
											<span className="ml-3 inline-flex shrink-0 items-center gap-1 text-xs font-medium text-gray-700 hover:text-gray-950">
												Abrir <ExternalLink className="h-3.5 w-3.5" />
											</span>
										</a>
									))}
								</div>
							)}
						</div>
					);
				})}
			</div>
		</div>
	);
}
