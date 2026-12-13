import { useState, type FormEvent } from 'react';
import { CheckCircle2, MailWarning } from 'lucide-react';
import { apiFetch, type AvatarType, type PublicUser } from '../lib/api';
import { UserAvatar } from './UserAvatar';

const EMOJI_PRESETS = ['🚀', '🦊', '🐱', '🐼', '⚡', '🌿', '🎧', '💻', '🧠', '🔥', '🌈', '☕'];

async function gravatarUrlFor(email: string): Promise<string> {
	const buf = await crypto.subtle.digest(
		'SHA-256',
		new TextEncoder().encode(email.trim().toLowerCase())
	);
	const hex = Array.from(new Uint8Array(buf))
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
	return `https://www.gravatar.com/avatar/${hex}?s=200&d=identicon`;
}

export function AccountProfileTab({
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
	const [displayName, setDisplayName] = useState(user.displayName || '');
	const [avatarType, setAvatarType] = useState<AvatarType>(user.avatarType);
	const [avatarValue, setAvatarValue] = useState(user.avatarValue || '🚀');
	const [gravatarPreview, setGravatarPreview] = useState<string | null>(
		user.avatarType === 'gravatar' ? user.avatarUrl : null
	);
	const [saving, setSaving] = useState(false);
	const [resending, setResending] = useState(false);

	async function handleResendVerification() {
		setResending(true);
		onError('');
		try {
			await apiFetch('/api/auth/resend-verification', {
				method: 'POST',
				body: JSON.stringify({ email: user.email }),
			});
			onSuccess('Te enviamos un correo de verificación.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'No se pudo reenviar el correo');
		} finally {
			setResending(false);
		}
	}

	async function selectAvatarType(next: AvatarType) {
		setAvatarType(next);
		if (next === 'gravatar' && !gravatarPreview) {
			setGravatarPreview(await gravatarUrlFor(user.email));
		}
	}

	async function handleSave(e: FormEvent) {
		e.preventDefault();
		setSaving(true);
		onError('');
		try {
			const updated = await apiFetch<PublicUser>('/api/account/profile', {
				method: 'PATCH',
				body: JSON.stringify({
					displayName: displayName.trim() || null,
					avatarType,
					avatarValue: avatarType === 'emoji' ? avatarValue || '🚀' : null,
				}),
			});
			onUpdated(updated);
			onSuccess('Perfil actualizado.');
		} catch (err) {
			onError(err instanceof Error ? err.message : 'No se pudo guardar el perfil');
		} finally {
			setSaving(false);
		}
	}

	const previewUser = {
		email: user.email,
		displayName: displayName || user.email,
		avatarType,
		avatarValue,
		avatarUrl:
			avatarType === 'google'
				? user.googlePicture || null
				: avatarType === 'gravatar'
					? gravatarPreview || user.avatarUrl
					: null,
	};

	return (
		<form onSubmit={handleSave} className="space-y-6">
			<div className="flex items-center gap-4">
				<UserAvatar user={previewUser} size="lg" />
				<div>
					<p className="text-base font-semibold text-gray-900">
						{displayName || user.email}
					</p>
					<p className="text-sm text-gray-500">{user.email}</p>
					<div className="mt-1.5 flex flex-wrap items-center gap-1.5">
						<span className="inline-block rounded bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700">
							Rol: {user.role}
						</span>
						{user.emailVerified ? (
							<span className="inline-flex items-center gap-1 rounded bg-emerald-100 px-2 py-0.5 text-xs font-medium text-emerald-800">
								<CheckCircle2 className="h-3 w-3" /> Correo verificado
							</span>
						) : (
							<span className="inline-flex items-center gap-1 rounded bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800">
								<MailWarning className="h-3 w-3" /> Sin verificar
								<button
									type="button"
									disabled={resending}
									onClick={handleResendVerification}
									className="ml-1 underline hover:text-amber-950 disabled:opacity-50"
								>
									{resending ? 'Enviando...' : 'Reenviar'}
								</button>
							</span>
						)}
					</div>
				</div>
			</div>

			<div>
				<label htmlFor="display-name" className="block text-sm font-medium text-gray-700">
					Nombre para mostrar
				</label>
				<input
					id="display-name"
					type="text"
					maxLength={60}
					value={displayName}
					onChange={(e) => setDisplayName(e.target.value)}
					placeholder="Tu nombre"
					className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-gray-900 focus:ring-gray-900 sm:text-sm"
				/>
			</div>

			<div>
				<span className="block text-sm font-medium text-gray-700">Foto de perfil</span>
				<div className="mt-2 grid grid-cols-3 gap-2">
					<button
						type="button"
						onClick={() => void selectAvatarType('emoji')}
						className={`rounded-md border px-3 py-2 text-sm font-medium transition ${
							avatarType === 'emoji'
								? 'border-gray-900 bg-gray-900 text-white'
								: 'border-gray-200 bg-white text-gray-700 hover:bg-gray-50'
						}`}
					>
						Emoji
					</button>
					<button
						type="button"
						onClick={() => void selectAvatarType('gravatar')}
						className={`rounded-md border px-3 py-2 text-sm font-medium transition ${
							avatarType === 'gravatar'
								? 'border-gray-900 bg-gray-900 text-white'
								: 'border-gray-200 bg-white text-gray-700 hover:bg-gray-50'
						}`}
					>
						Gravatar
					</button>
					<button
						type="button"
						disabled={!user.googleLinked}
						onClick={() => void selectAvatarType('google')}
						title={
							user.googleLinked
								? 'Usar foto de perfil de Google'
								: 'Vinculá Google en Seguridad para habilitar esta opción'
						}
						className={`rounded-md border px-3 py-2 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${
							avatarType === 'google'
								? 'border-gray-900 bg-gray-900 text-white'
								: 'border-gray-200 bg-white text-gray-700 hover:bg-gray-50'
						}`}
					>
						Google
					</button>
				</div>

				{avatarType === 'emoji' && (
					<div className="mt-3 rounded-lg border border-gray-200 bg-gray-50 p-3">
						<div className="flex flex-wrap gap-2">
							{EMOJI_PRESETS.map((em) => (
								<button
									key={em}
									type="button"
									onClick={() => setAvatarValue(em)}
									className={`flex h-9 w-9 items-center justify-center rounded-md text-lg transition ${
										avatarValue === em
											? 'bg-gray-900 ring-2 ring-gray-900 ring-offset-1'
											: 'bg-white hover:bg-gray-100'
									}`}
								>
									{em}
								</button>
							))}
							<input
								type="text"
								maxLength={8}
								value={avatarValue}
								onChange={(e) => setAvatarValue(e.target.value)}
								aria-label="Emoji personalizado"
								className="h-9 w-16 rounded-md border-gray-300 text-center text-lg shadow-sm focus:border-gray-900 focus:ring-gray-900"
							/>
						</div>
					</div>
				)}

				{avatarType === 'gravatar' && (
					<p className="mt-2 text-xs text-gray-500">
						Se genera automáticamente usando tu correo ({user.email}) vía Gravatar.
					</p>
				)}

				{avatarType === 'google' && (
					<p className="mt-2 text-xs text-gray-500">
						Usa tu foto actual de tu cuenta vinculada de Google.
					</p>
				)}
			</div>

			<button
				type="submit"
				disabled={saving}
				className="rounded-md bg-gray-900 px-4 py-2 text-sm font-semibold text-white hover:bg-black disabled:opacity-50"
			>
				{saving ? 'Guardando...' : 'Guardar perfil'}
			</button>
		</form>
	);
}
