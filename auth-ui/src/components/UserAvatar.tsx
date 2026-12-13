import type { PublicUser } from '../lib/api';

export function UserAvatar({
	user,
	size = 'md',
}: {
	user: Pick<PublicUser, 'avatarType' | 'avatarValue' | 'avatarUrl' | 'email' | 'displayName'>;
	size?: 'sm' | 'md' | 'lg';
}) {
	const dims =
		size === 'lg'
			? 'h-20 w-20 text-4xl'
			: size === 'sm'
				? 'h-9 w-9 text-lg'
				: 'h-12 w-12 text-2xl';

	if (user.avatarType === 'emoji') {
		return (
			<div
				className={`${dims} flex shrink-0 items-center justify-center rounded-full bg-gray-100 ring-1 ring-gray-200 select-none`}
			>
				<span>{user.avatarValue || '🚀'}</span>
			</div>
		);
	}

	if (user.avatarUrl) {
		return (
			<img
				src={user.avatarUrl}
				alt={user.displayName || user.email}
				className={`${dims} shrink-0 rounded-full object-cover ring-1 ring-gray-200`}
			/>
		);
	}

	const initial = (user.displayName || user.email || '?')[0].toUpperCase();
	return (
		<div
			className={`${dims} flex shrink-0 items-center justify-center rounded-full bg-gray-900 font-semibold text-white`}
		>
			{initial}
		</div>
	);
}
