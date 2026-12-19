import { ArrowLeft } from 'lucide-react';
import { Link } from 'react-router-dom';
import { AsciiBackground } from '../components/AsciiBackground';

const BACKGROUND_COLOR = '#111827';

export function TermsPage() {
	return (
		<div
			className="relative flex min-h-full flex-col px-4 py-10 sm:px-6 lg:px-8"
			style={{ backgroundColor: BACKGROUND_COLOR }}
		>
			<AsciiBackground backgroundColor={BACKGROUND_COLOR} />

			<div className="relative z-10 mx-auto w-full max-w-3xl">
				<div className="mb-6 flex items-center justify-between text-sm text-white/80">
					<Link
						to="/login"
						className="inline-flex items-center gap-1.5 font-medium text-white transition hover:text-white/80"
					>
						<ArrowLeft className="h-4 w-4" />
						Volver al inicio de sesión
					</Link>
					<Link
						to="/privacidad"
						className="underline underline-offset-4 transition hover:text-white"
					>
						Política de privacidad
					</Link>
				</div>

				<article className="rounded-xl bg-white px-6 py-8 shadow-xl sm:px-10 sm:py-10">
					<header className="border-b border-gray-200 pb-6">
						<p className="text-xs font-semibold uppercase tracking-wider text-indigo-600">
							Gati Auth · sso.eze.net.ar
						</p>
						<h1 className="mt-2 text-2xl font-bold tracking-tight text-gray-900 sm:text-3xl">
							Condiciones de Servicio
						</h1>
						<p className="mt-2 text-sm text-gray-500">
							Última actualización: 19 de diciembre de 2026
						</p>
					</header>

					<div className="mt-6 space-y-6 text-sm leading-6 text-gray-700">
						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">1. Objeto del servicio</h2>
							<p>
								Gati Auth (<strong>sso.eze.net.ar</strong>) es una plataforma de autenticación única
								(SSO) operada por Ezequiel Gatica que permite acceder con una misma cuenta a las
								aplicaciones y servicios asociados (como <em>¿Qué me pongo?</em>). Al registrarte o
								utilizar Gati Auth, aceptás estas Condiciones de Servicio y nuestra{' '}
								<Link
									to="/privacidad"
									className="font-medium text-indigo-600 underline underline-offset-2 hover:text-indigo-500"
								>
									Política de Privacidad
								</Link>
								.
							</p>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								2. Registro y seguridad de la cuenta
							</h2>
							<ul className="list-disc space-y-1.5 pl-5">
								<li>
									Sos responsable de proporcionar una dirección de correo válida y de mantener la
									confidencialidad de tus credenciales (contraseña, códigos de recuperación 2FA y
									dispositivos con Passkeys).
								</li>
								<li>
									Recomendamos habilitar la verificación en dos pasos (2FA) o una Passkey para
									reforzar la seguridad de tu cuenta.
								</li>
								<li>
									Si sospechás de un acceso no autorizado, revocá tus sesiones desde el Centro de
									Cuentas y avisanos de inmediato a{' '}
									<a
										href="mailto:contacto@ezegatica.com"
										className="font-medium text-indigo-600 underline underline-offset-2 hover:text-indigo-500"
									>
										contacto@ezegatica.com
									</a>
									.
								</li>
							</ul>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">3. Uso aceptable</h2>
							<p>Te comprometés a no utilizar Gati Auth ni las aplicaciones conectadas para:</p>
							<ul className="list-disc space-y-1.5 pl-5">
								<li>Intentar acceder a cuentas ajenas o eludir controles de seguridad y permisos.</li>
								<li>Automatizar ataques, abusar de los endpoints de autenticación o afectar la disponibilidad del servicio.</li>
								<li>Realizar actividades ilegales o que vulneren derechos de terceros.</li>
							</ul>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								4. Aplicaciones conectadas y accesos
							</h2>
							<p>
								Algunas aplicaciones conectadas pueden restringir el acceso a usuarios invitados (
								<em>whitelist</em>) o administradores. Desde el Centro de Cuentas podés ver tus
								sesiones activas y cerrar sesión en los dispositivos o aplicaciones vinculados.
							</p>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								5. Disponibilidad y garantía
							</h2>
							<p>
								Gati Auth se ofrece &quot;tal cual&quot; y sin garantías expresas o implícitas de
								disponibilidad ininterrumpida. Realizamos esfuerzos razonables para mantener el
								servicio operativo y seguro, pero pueden producirse interrupciones por mantenimiento
								o causas técnicas ajenas a nuestro control.
							</p>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								6. Suspensión y baja de cuentas
							</h2>
							<p>
								Podemos suspender o deshabilitar temporal o definitivamente cuentas que incumplan
								estas condiciones o representen un riesgo de seguridad. Podés solicitar la baja
								voluntaria y eliminación de tu cuenta en cualquier momento escribiendo a{' '}
								<a
									href="mailto:contacto@ezegatica.com"
									className="font-medium text-indigo-600 underline underline-offset-2 hover:text-indigo-500"
								>
									contacto@ezegatica.com
								</a>
								.
							</p>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								7. Modificaciones y contacto
							</h2>
							<p>
								Podemos actualizar estas Condiciones de Servicio periódicamente. El uso continuado
								del servicio tras la publicación de cambios implica su aceptación. Ante cualquier
								duda, escribinos a{' '}
								<a
									href="mailto:contacto@ezegatica.com"
									className="font-medium text-indigo-600 underline underline-offset-2 hover:text-indigo-500"
								>
									contacto@ezegatica.com
								</a>
								.
							</p>
						</section>
					</div>
				</article>
			</div>
		</div>
	);
}
