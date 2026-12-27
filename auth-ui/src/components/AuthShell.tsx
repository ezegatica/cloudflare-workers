import type { ReactNode } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';
import { sanitizeHttpUrl } from '../lib/api';
import { AsciiBackground } from './AsciiBackground';

interface AuthShellProps {
	title: string;
	logoUrl: string;
	backgroundColor: string;
	adminOnly?: boolean;
	whitelistOnly?: boolean;
	subtitle?: string;
	children: ReactNode;
	footer?: ReactNode;
}

export function AuthShell({
	title,
	logoUrl,
	backgroundColor,
	adminOnly = false,
	whitelistOnly = false,
	subtitle,
	children,
	footer,
}: AuthShellProps) {
	return (
		<div
			className="relative flex min-h-full flex-1 flex-col justify-center px-4 py-12 transition-colors duration-300 sm:px-6 lg:px-8"
			style={{ backgroundColor }}
		>
			<AsciiBackground backgroundColor={backgroundColor} />
			<div className="relative z-10 sm:mx-auto sm:w-full sm:max-w-md">
				<img
					className="mx-auto h-24 w-auto rounded-xl object-contain"
					src={sanitizeHttpUrl(logoUrl) || 'https://ezegatica.com/assets/images/logo-256.png'}
					alt={title}
				/>
				<h2 className="mt-6 text-center text-2xl font-bold leading-9 tracking-tight text-white">
					{title}
				</h2>
				{adminOnly && (
					<div className="mt-2 flex justify-center">
						<span className="inline-flex items-center gap-1.5 rounded-full bg-white/15 px-3 py-0.5 text-xs font-medium text-white/95 ring-1 ring-inset ring-white/25 backdrop-blur-sm">
							<ShieldCheck className="h-3.5 w-3.5" />
							Acceso exclusivo administradores
						</span>
					</div>
				)}
				{!adminOnly && whitelistOnly && (
					<div className="mt-2 flex justify-center">
						<span className="inline-flex items-center gap-1.5 rounded-full bg-white/15 px-3 py-0.5 text-xs font-medium text-white/95 ring-1 ring-inset ring-white/25 backdrop-blur-sm">
							<Lock className="h-3.5 w-3.5" />
							Beta privada (Whitelist)
						</span>
					</div>
				)}
				{subtitle && (
					<p className="mt-2 text-center text-sm text-white/80">{subtitle}</p>
				)}
			</div>

			<div className="relative z-10 mt-8 sm:mx-auto sm:w-full sm:max-w-[480px]">
				<div className="bg-white px-6 py-8 shadow-xl sm:rounded-lg sm:px-12">
					{children}
				</div>
				{footer && <div className="mt-6 text-center text-sm text-white/80">{footer}</div>}
				<div className="mt-6 flex items-center justify-center gap-2 text-xs text-white/60">
					<Link to="/privacidad" className="underline-offset-4 transition hover:text-white/90 hover:underline">
						Política de privacidad
					</Link>
					<span aria-hidden="true">·</span>
					<Link to="/terminos" className="underline-offset-4 transition hover:text-white/90 hover:underline">
						Condiciones de servicio
					</Link>
				</div>
			</div>
		</div>
	);
}
