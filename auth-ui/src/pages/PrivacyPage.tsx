import { ArrowLeft } from 'lucide-react';
import { Link } from 'react-router-dom';
import { AsciiBackground } from '../components/AsciiBackground';

const BACKGROUND_COLOR = '#111827';

export function PrivacyPage() {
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
						to="/terminos"
						className="underline underline-offset-4 transition hover:text-white"
					>
						Condiciones de servicio
					</Link>
				</div>

				<article className="rounded-xl bg-white px-6 py-8 shadow-xl sm:px-10 sm:py-10">
					<header className="border-b border-gray-200 pb-6">
						<p className="text-xs font-semibold uppercase tracking-wider text-indigo-600">
							Gati Auth · sso.eze.net.ar
						</p>
						<h1 className="mt-2 text-2xl font-bold tracking-tight text-gray-900 sm:text-3xl">
							Política de Privacidad
						</h1>
						<p className="mt-2 text-sm text-gray-500">
							Última actualización: 19 de diciembre de 2026
						</p>
					</header>

					<div className="mt-6 space-y-6 text-sm leading-6 text-gray-700">
						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">1. Introducción</h2>
							<p>
								Gati Auth (<strong>sso.eze.net.ar</strong>) es el servicio centralizado de
								autenticación única (SSO) para las aplicaciones desarrolladas y operadas por
								Ezequiel Gatica (como <em>¿Qué me pongo?</em> y otros servicios del ecosistema).
								En esta Política de Privacidad explicamos qué datos recopilamos, cómo los
								utilizamos, cómo los protegemos y cuáles son tus derechos. Al crear una cuenta o
								iniciar sesión en Gati Auth, aceptás las prácticas descritas en este documento.
							</p>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								2. Información que recopilamos
							</h2>
							<ul className="list-disc space-y-1.5 pl-5">
								<li>
									<strong>Datos de identidad y perfil:</strong> dirección de correo electrónico,
									identificador único de usuario, nombre visible y avatar elegido (emoji, Gravatar o
									imagen de perfil de Google).
								</li>
								<li>
									<strong>Credenciales de autenticación:</strong> si elegís usar contraseña,
									almacenamos únicamente su hash criptográfico (nunca en texto plano).
								</li>
								<li>
									<strong>Inicio de sesión con Google (OAuth 2.0):</strong> si vinculás o iniciás
									sesión con Google, recibimos únicamente tu perfil básico (nombre, foto e
									identificador de cuenta) y tu dirección de correo electrónico verificada. El uso y
									transferencia de la información recibida de las APIs de Google cumple con la{' '}
									<a
										href="https://developers.google.com/terms/api-services-user-data-policy"
										target="_blank"
										rel="noopener noreferrer"
										className="font-medium text-indigo-600 underline underline-offset-2 hover:text-indigo-500"
									>
										Política de Datos de Usuario de los Servicios API de Google
									</a>
									, incluidos los requisitos de uso limitado.
								</li>
								<li>
									<strong>Seguridad de la cuenta (2FA y Passkeys):</strong> secretos de
									autenticación en dos pasos (TOTP) y llaves públicas de Passkeys (WebAuthn),
									siempre bajo tu configuración voluntaria.
								</li>
								<li>
									<strong>Metadatos de sesiones activas:</strong> navegador/dispositivo (
									<em>User-Agent</em>), aplicación conectada, fechas de inicio y expiración de cada
									sesión para que puedas auditarlas y revocarlas desde el Centro de Cuentas.
								</li>
							</ul>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">3. Uso de la información</h2>
							<p>Utilizamos la información recopilada exclusivamente para:</p>
							<ul className="list-disc space-y-1.5 pl-5">
								<li>Autenticarte de forma segura en las aplicaciones conectadas del ecosistema.</li>
								<li>Mantener y gestionar tus sesiones activas, preferencias de perfil y métodos de 2FA.</li>
								<li>
									Enviarte correos estrictamente transaccionales (verificación de correo,
									restablecimiento de contraseña o alertas de seguridad de la cuenta).
								</li>
								<li>Prevenir accesos no autorizados, abuso o fraude en el servicio.</li>
							</ul>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								4. Compartir datos con terceros y aplicaciones conectadas
							</h2>
							<p>
								<strong>No vendemos, alquilamos ni compartimos</strong> tus datos personales con
								terceros con fines publicitarios o comerciales.
							</p>
							<p>
								Cuando iniciás sesión en una aplicación conectada a Gati Auth (por ejemplo,{' '}
								<em>¿Qué me pongo?</em>), solo compartimos con esa aplicación los datos mínimos
								necesarios para identificarte (identificador de usuario, correo, nombre visible y
								avatar). Cada aplicación puede además tratar datos propios de su funcionalidad,
								sujetos a su propia política de privacidad.
							</p>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								5. Almacenamiento y seguridad
							</h2>
							<p>
								Tus datos se almacenan en infraestructura privada con cifrado en tránsito (HTTPS/TLS)
								y controles de acceso restringidos. Las sesiones se emiten mediante tokens firmados
								y cookies seguras (<code>HttpOnly</code>). Las llaves privadas biométricas o de
								Passkeys permanecen siempre en tu dispositivo y nunca llegan a nuestros servidores.
							</p>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								6. Retención y eliminación de datos
							</h2>
							<p>
								Conservamos tus datos mientras tu cuenta permanezca activa. Podés revocar sesiones,
								modificar tu perfil o eliminar métodos de autenticación desde{' '}
								<Link
									to="/account"
									className="font-medium text-indigo-600 underline underline-offset-2 hover:text-indigo-500"
								>
									el Centro de Cuentas
								</Link>
								. Cuando solicites la eliminación definitiva de tu cuenta, borraremos tus datos
								personales y sesiones asociadas de forma inmediata.
							</p>
						</section>

						<section className="space-y-2">
							<h2 className="text-base font-semibold text-gray-900">
								7. Derechos de los usuarios y marco legal
							</h2>
							<p>
								Nos comprometemos a respetar la{' '}
								<strong>Ley 25.326 de Protección de Datos Personales</strong> de la República
								Argentina y las buenas prácticas internacionales de privacidad. Sea cual sea tu
								país de residencia, tenés derecho a acceder, rectificar, actualizar y solicitar la
								eliminación de tus datos personales en cualquier momento escribiendo a{' '}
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
							<h2 className="text-base font-semibold text-gray-900">8. Cambios y contacto</h2>
							<p>
								Si realizamos cambios relevantes en esta Política de Privacidad, actualizaremos la
								fecha al inicio de esta página y, cuando corresponda, te lo notificaremos por correo
								electrónico o mediante un aviso en la aplicación.
							</p>
							<p>
								Para consultas o solicitudes relacionadas con privacidad, contactanos en{' '}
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
