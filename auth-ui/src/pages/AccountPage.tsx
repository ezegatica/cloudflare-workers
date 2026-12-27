import { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowLeft, Loader2, LogOut } from 'lucide-react';
import { AuthShell } from '../components/AuthShell';
import { AccountAppsTab } from '../components/AccountAppsTab';
import { AccountProfileTab } from '../components/AccountProfileTab';
import { AccountSecurityTab } from '../components/AccountSecurityTab';
import { AccountSessionsTab } from '../components/AccountSessionsTab';
import { useAppConfig } from '../hooks/useAppConfig';
import { apiFetch, isSafeReturnUrl, type PublicUser } from '../lib/api';

type Tab = 'profile' | 'apps' | 'security' | 'sessions';

export function AccountPage() {
	const navigate = useNavigate();
	const [searchParams] = useSearchParams();
	const { app } = useAppConfig();
	const rawReturnTo = searchParams.get('return_to');
	const returnTo = isSafeReturnUrl(rawReturnTo) ? rawReturnTo : null;

	const [tab, setTab] = useState<Tab>(() => {
		const t = searchParams.get('tab');
		return t === 'apps' || t === 'security' || t === 'sessions' ? t : 'profile';
	});
	const [user, setUser] = useState<PublicUser | null>(null);
	const [loading, setLoading] = useState(true);
	const [error, setError] = useState('');
	const [success, setSuccess] = useState(() =>
		searchParams.get('linked') === 'google' ? 'Cuenta de Google vinculada correctamente.' : ''
	);

	useEffect(() => {
		apiFetch<PublicUser>('/api/account/me')
			.then(setUser)
			.catch(() => navigate('/login', { replace: true }))
			.finally(() => setLoading(false));
	}, [navigate]);

	async function handleLogout() {
		await apiFetch('/api/auth/logout', { method: 'POST', body: '{}' }).catch(() => undefined);
		navigate('/login', { replace: true });
	}

	if (loading || !user) {
		return (
			<AuthShell
				title="Centro de Cuentas"
				logoUrl={app.logoUrl}
				backgroundColor={app.backgroundColor}
			>
				<div className="flex justify-center py-8">
					<Loader2 className="h-7 w-7 animate-spin text-gray-900" />
				</div>
			</AuthShell>
		);
	}

	return (
		<AuthShell
			title="Centro de Cuentas"
			subtitle="Administrá tu perfil, métodos de acceso y sesiones activas"
			logoUrl={app.logoUrl}
			backgroundColor={app.backgroundColor}
			footer={
				<div className="flex items-center justify-center gap-4">
					{returnTo && (
						<a
							href={returnTo}
							className="inline-flex items-center gap-1.5 font-medium text-white hover:underline"
						>
							<ArrowLeft className="h-4 w-4" /> Volver a {app.title}
						</a>
					)}
					<button
						type="button"
						onClick={handleLogout}
						className="inline-flex items-center gap-1.5 text-white/80 hover:text-white"
					>
						<LogOut className="h-4 w-4" /> Cerrar sesión
					</button>
				</div>
			}
		>
			{/* Tabs */}
			<div className="mb-6 flex overflow-x-auto overflow-y-hidden border-b border-gray-200">
				{(
					[
						['profile', 'Perfil'],
						['apps', 'Apps'],
						['security', 'Seguridad'],
						['sessions', 'Sesiones'],
					] as const
				).map(([id, label]) => (
					<button
						key={id}
						type="button"
						onClick={() => {
							setTab(id);
							setError('');
							setSuccess('');
						}}
						className={`whitespace-nowrap border-b-2 px-4 py-2 text-sm font-medium transition ${
							tab === id
								? 'border-gray-900 text-gray-900'
								: 'border-transparent text-gray-500 hover:text-gray-800'
						}`}
					>
						{label}
					</button>
				))}
			</div>

			{error && (
				<div className="mb-4 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-700">
					{error}
				</div>
			)}
			{success && (
				<div className="mb-4 rounded-md border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-800">
					{success}
				</div>
			)}

			{tab === 'profile' && (
				<AccountProfileTab
					user={user}
					onUpdated={setUser}
					onError={setError}
					onSuccess={setSuccess}
				/>
			)}
			{tab === 'apps' && <AccountAppsTab onError={setError} />}
			{tab === 'security' && (
				<AccountSecurityTab
					user={user}
					onUpdated={setUser}
					onError={setError}
					onSuccess={setSuccess}
				/>
			)}
			{tab === 'sessions' && (
				<AccountSessionsTab
					onError={setError}
					onSuccess={setSuccess}
					onLoggedOutAll={() => navigate('/login', { replace: true })}
				/>
			)}
		</AuthShell>
	);
}
