import { useEffect, useState, type FormEvent } from 'react';
import { startRegistration } from '@simplewebauthn/browser';
import QRCode from 'qrcode';
import { KeyRound, ShieldCheck, Trash2 } from 'lucide-react';
import { apiFetch, type PasskeyItem, type PublicUser } from '../lib/api';
import { GoogleButton } from './GoogleButton';

export function AccountSecurityTab({
	user,
	onUpdated,
	onError,
	onSuccess,
}: {
	user: PublicUser;
	onUpdated: (next: PublicUser) => void;
	onError: (msg: string) => void;
	onSuccess: (msg: string) => void;
}) {
	const [currentPassword, setCurrentPassword] = useState('');
	const [newPassword, setNewPassword] = useState('');
	const [passkeys, setPasskeys] = useState<PasskeyItem[]>([]);
	const [passkeyName, setPasskeyName] = useState('');
	const [busy, setBusy] = useState(false);

	// 2FA state
	const [totpSetup, setTotpSetup] = useState<{ secret: string; qrDataUrl: string } | null>(null);
	const [totpCode, setTotpCode] = useState('');
	const [disableCode, setDisableCode] = useState('');
	const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

	useEffect(() => {
		apiFetch<PasskeyItem[]>('/api/account/passkeys')
			.then(setPasskeys)
			.catch(() => undefined);
	}, []);

	async function handlePasswordSave(e: FormEvent) {
		e.preventDefault();
		setBusy(true);
		onError('');
		try {
			await apiFetch('/api/account/password', {
				method: 'POST',
				body: JSON.stringify({
					currentPassword: user.hasPassword ? currentPassword : undefined,
					newPassword,
				}),
			});
			setCurrentPassword('');
			setNewPassword('');
			onUpdated({ ...user, hasPassword: true });
			onSuccess('Contraseña actualizada.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'Error al actualizar contraseña');
		} finally {
			setBusy(false);
		}
	}

	async function handleUnlinkGoogle() {
		setBusy(true);
		onError('');
		try {
			const updated = await apiFetch<PublicUser>('/api/account/google', { method: 'DELETE' });
			onUpdated(updated);
			onSuccess('Cuenta de Google desvinculada.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'No se pudo desvincular Google');
		} finally {
			setBusy(false);
		}
	}

	async function handleRegisterPasskey() {
		setBusy(true);
		onError('');
		try {
			const options = await apiFetch<Parameters<typeof startRegistration>[0]['optionsJSON']>(
				'/api/account/passkeys/register/options',
				{ method: 'POST' }
			);
			const response = await startRegistration({ optionsJSON: options });
			const created = await apiFetch<PasskeyItem>('/api/account/passkeys/register/verify', {
				method: 'POST',
				body: JSON.stringify({
					response,
					name: passkeyName.trim() || navigator.platform || 'Passkey',
				}),
			});
			setPasskeys((prev) => [created, ...prev]);
			setPasskeyName('');
			onSuccess('Passkey agregada.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'No se pudo registrar la Passkey');
		} finally {
			setBusy(false);
		}
	}

	async function handleDeletePasskey(id: string) {
		setBusy(true);
		onError('');
		try {
			await apiFetch(`/api/account/passkeys/${encodeURIComponent(id)}`, { method: 'DELETE' });
			setPasskeys((prev) => prev.filter((p) => p.id !== id));
			onSuccess('Passkey eliminada.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'No se pudo eliminar');
		} finally {
			setBusy(false);
		}
	}

	async function handleStart2FA() {
		setBusy(true);
		onError('');
		try {
			const data = await apiFetch<{ secret: string; otpauthUri: string }>('/api/account/2fa/setup', {
				method: 'POST',
			});
			const qrDataUrl = await QRCode.toDataURL(data.otpauthUri, { width: 180, margin: 1 });
			setTotpSetup({ secret: data.secret, qrDataUrl });
		} catch (err) {
			onError(err instanceof Error ? err.message : 'No se pudo iniciar configuración 2FA');
		} finally {
			setBusy(false);
		}
	}

	async function handleEnable2FA(e: FormEvent) {
		e.preventDefault();
		setBusy(true);
		onError('');
		try {
			const res = await apiFetch<{ enabled: boolean; recoveryCodes: string[] }>(
				'/api/account/2fa/enable',
				{
					method: 'POST',
					body: JSON.stringify({ code: totpCode }),
				}
			);
			setRecoveryCodes(res.recoveryCodes);
			setTotpSetup(null);
			setTotpCode('');
			onUpdated({ ...user, totpEnabled: true });
			onSuccess('Autenticación en 2 pasos activada.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'Código 2FA inválido');
		} finally {
			setBusy(false);
		}
	}

	async function handleDisable2FA(e: FormEvent) {
		e.preventDefault();
		setBusy(true);
		onError('');
		try {
			await apiFetch('/api/account/2fa/disable', {
				method: 'POST',
				body: JSON.stringify({ code: disableCode }),
			});
			setDisableCode('');
			setRecoveryCodes(null);
			onUpdated({ ...user, totpEnabled: false });
			onSuccess('2FA desactivada.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'No se pudo desactivar 2FA');
		} finally {
			setBusy(false);
		}
	}

	return (
		<div className="space-y-8">
			{/* Password */}
			<section className="space-y-3 border-b border-gray-200 pb-6">
				<h3 className="text-sm font-semibold text-gray-900">
					{user.hasPassword ? 'Cambiar contraseña' : 'Configurar contraseña'}
				</h3>
				<form onSubmit={handlePasswordSave} className="space-y-3">
					{user.hasPassword && (
						<input
							type="password"
							required
							placeholder="Contraseña actual"
							value={currentPassword}
							onChange={(e) => setCurrentPassword(e.target.value)}
							className="block w-full rounded-md border-gray-300 text-sm shadow-sm focus:border-gray-900 focus:ring-gray-900"
						/>
					)}
					<input
						type="password"
						required
						minLength={8}
						placeholder="Nueva contraseña (mínimo 8 caracteres)"
						value={newPassword}
						onChange={(e) => setNewPassword(e.target.value)}
						className="block w-full rounded-md border-gray-300 text-sm shadow-sm focus:border-gray-900 focus:ring-gray-900"
					/>
					<button
						type="submit"
						disabled={busy}
						className="rounded-md bg-gray-900 px-3 py-1.5 text-sm font-semibold text-white hover:bg-black disabled:opacity-50"
					>
						{user.hasPassword ? 'Actualizar contraseña' : 'Guardar contraseña'}
					</button>
				</form>
			</section>

			{/* Google Account Link */}
			<section className="space-y-3 border-b border-gray-200 pb-6">
				<h3 className="text-sm font-semibold text-gray-900">Cuenta de Google</h3>
				{user.googleLinked ? (
					<div className="flex items-center justify-between rounded-md bg-gray-50 p-3">
						<span className="text-sm text-emerald-700 font-medium">Google vinculado</span>
						<button
							type="button"
							disabled={busy}
							onClick={handleUnlinkGoogle}
							className="rounded-md border border-gray-300 bg-white px-3 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50"
						>
							Desvincular
						</button>
					</div>
				) : (
					<GoogleButton
						label="Vincular con Google"
						disabled={busy}
						onClick={() => {
							window.location.href = '/api/auth/google?mode=link';
						}}
					/>
				)}
			</section>

			{/* Passkeys */}
			<section className="space-y-3 border-b border-gray-200 pb-6">
				<h3 className="flex items-center gap-2 text-sm font-semibold text-gray-900">
					<KeyRound className="h-4 w-4" /> Passkeys (WebAuthn)
				</h3>
				<div className="flex gap-2">
					<input
						type="text"
						placeholder="Nombre (ej. MacBook, Celular)"
						value={passkeyName}
						onChange={(e) => setPasskeyName(e.target.value)}
						className="block w-full rounded-md border-gray-300 text-sm shadow-sm focus:border-gray-900 focus:ring-gray-900"
					/>
					<button
						type="button"
						disabled={busy}
						onClick={handleRegisterPasskey}
						className="shrink-0 rounded-md bg-gray-900 px-3 py-1.5 text-sm font-semibold text-white hover:bg-black disabled:opacity-50"
					>
						Agregar
					</button>
				</div>
				{passkeys.length > 0 && (
					<ul className="divide-y divide-gray-200 rounded-md border border-gray-200">
						{passkeys.map((pk) => (
							<li key={pk.id} className="flex items-center justify-between px-3 py-2 text-sm">
								<div>
									<p className="font-medium text-gray-900">{pk.name}</p>
									<p className="text-xs text-gray-500">
										Creada {new Date(pk.createdAt * 1000).toLocaleDateString('es-AR')}
									</p>
								</div>
								<button
									type="button"
									onClick={() => void handleDeletePasskey(pk.id)}
									className="text-red-600 hover:text-red-800"
									title="Eliminar Passkey"
								>
									<Trash2 className="h-4 w-4" />
								</button>
							</li>
						))}
					</ul>
				)}
			</section>

			{/* Optional 2FA */}
			<section className="space-y-3">
				<h3 className="flex items-center gap-2 text-sm font-semibold text-gray-900">
					<ShieldCheck className="h-4 w-4" /> Autenticación en 2 pasos (TOTP)
				</h3>

				{recoveryCodes && (
					<div className="rounded-md border border-amber-300 bg-amber-50 p-4 text-sm">
						<p className="font-semibold text-amber-900">
							Guardá estos códigos de recuperación (solo se muestran una vez):
						</p>
						<div className="mt-2 grid grid-cols-2 gap-1.5 font-mono text-xs text-amber-950">
							{recoveryCodes.map((c) => (
								<div key={c} className="rounded bg-white px-2 py-1 ring-1 ring-amber-200">
									{c}
								</div>
							))}
						</div>
					</div>
				)}

				{user.totpEnabled ? (
					<form onSubmit={handleDisable2FA} className="space-y-3 rounded-md bg-gray-50 p-3">
						<p className="text-sm font-medium text-emerald-700">2FA activa en tu cuenta</p>
						<div className="flex gap-2">
							<input
								type="text"
								required
								placeholder="Código actual o de recuperación"
								value={disableCode}
								onChange={(e) => setDisableCode(e.target.value)}
								className="block w-full rounded-md border-gray-300 text-sm shadow-sm"
							/>
							<button
								type="submit"
								disabled={busy}
								className="shrink-0 rounded-md border border-red-300 bg-white px-3 py-1.5 text-xs font-semibold text-red-700 hover:bg-red-50"
							>
								Desactivar
							</button>
						</div>
					</form>
				) : totpSetup ? (
					<form onSubmit={handleEnable2FA} className="space-y-3 rounded-md border border-gray-200 p-4">
						<p className="text-xs text-gray-600">
							Escaneá el QR con Google Authenticator, 1Password o Bitwarden e ingresá el código:
						</p>
						<img src={totpSetup.qrDataUrl} alt="QR 2FA" className="mx-auto rounded border" />
						<p className="break-all text-center font-mono text-xs text-gray-500">
							Secreto: {totpSetup.secret}
						</p>
						<div className="flex gap-2">
							<input
								type="text"
								required
								placeholder="Código 6 dígitos"
								value={totpCode}
								onChange={(e) => setTotpCode(e.target.value)}
								className="block w-full rounded-md border-gray-300 text-center text-sm tracking-widest shadow-sm"
							/>
							<button
								type="submit"
								disabled={busy}
								className="shrink-0 rounded-md bg-gray-900 px-3 py-1.5 text-sm font-semibold text-white hover:bg-black"
							>
								Activar
							</button>
						</div>
					</form>
				) : (
					<button
						type="button"
						disabled={busy}
						onClick={handleStart2FA}
						className="rounded-md border border-gray-300 bg-white px-3 py-1.5 text-sm font-semibold text-gray-800 hover:bg-gray-50"
					>
						Configurar 2FA opcional
					</button>
				)}
			</section>
		</div>
	);
}
