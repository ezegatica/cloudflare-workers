import { Resend } from 'resend';

function getSender(env: Env): string {
	return env.RESEND_FROM || 'Gati Auth <no-reply@robot.ezegatica.com>';
}

function getOrigin(env: Env): string {
	return (env.SSO_ORIGIN || 'https://sso.eze.net.ar').replace(/\/$/, '');
}

export async function checkEmailRateLimit(
	env: Env,
	type: 'verify' | 'reset',
	email: string,
	cooldownSeconds = 60
): Promise<boolean> {
	const key = `email_rl:${type}:${email.toLowerCase()}`;
	const existing = await env.USERS_KV.get(key);
	if (existing) return false;
	await env.USERS_KV.put(key, '1', { expirationTtl: cooldownSeconds });
	return true;
}

function renderEmailShell(params: {
	title: string;
	heading: string;
	body: string;
	ctaText: string;
	ctaUrl: string;
	footerNote: string;
}): string {
	return `<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:32px 16px;background-color:#111827;font-family:'Noto Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#111827;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:480px;margin:0 auto;">
    <tr>
      <td style="text-align:center;padding-bottom:24px;">
        <img src="https://ezegatica.com/assets/images/logo-256.png" width="64" height="64" alt="Gati Auth" style="display:inline-block;border-radius:12px;">
        <h1 style="margin:12px 0 0;font-size:20px;font-weight:700;color:#ffffff;">${params.title}</h1>
      </td>
    </tr>
    <tr>
      <td style="background-color:#ffffff;border-radius:12px;padding:32px;box-shadow:0 4px 16px rgba(0,0,0,0.2);">
        <h2 style="margin:0 0 12px;font-size:18px;font-weight:700;color:#111827;">${params.heading}</h2>
        <p style="margin:0 0 24px;font-size:14px;line-height:1.6;color:#374151;">${params.body}</p>
        <a href="${params.ctaUrl}" style="display:inline-block;width:100%;box-sizing:border-box;text-align:center;background-color:#111827;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;padding:12px 18px;border-radius:8px;">${params.ctaText}</a>
        <p style="margin:20px 0 0;font-size:12px;line-height:1.5;color:#6b7280;">Si el botón no funciona, copiá y pegá este enlace en tu navegador:<br><span style="word-break:break-all;color:#374151;">${params.ctaUrl}</span></p>
        <hr style="border:none;border-top:1px solid #e5e7eb;margin:24px 0 16px;">
        <p style="margin:0;font-size:12px;color:#6b7280;">${params.footerNote}</p>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

export async function sendVerificationEmail(
	env: Env,
	to: string,
	rawToken: string,
	appId?: string | null
): Promise<{ sent: boolean; error?: string }> {
	if (!env.RESEND_KEY) {
		return { sent: false, error: 'RESEND_KEY is not configured' };
	}
	const url = new URL(`${getOrigin(env)}/verify-email`);
	url.searchParams.set('token', rawToken);
	if (appId) url.searchParams.set('app', appId);

	const resend = new Resend(env.RESEND_KEY);
	const { error } = await resend.emails.send({
		from: getSender(env),
		to,
		subject: 'Verificá tu correo electrónico — Gati Auth',
		html: renderEmailShell({
			title: 'Gati Auth',
			heading: 'Confirmá tu dirección de correo',
			body: 'Creaste una cuenta en el SSO de Gati. Hacé clic en el botón de abajo para verificar tu correo y activar el inicio de sesión.',
			ctaText: 'Verificar correo',
			ctaUrl: url.toString(),
			footerNote: 'Este enlace vence en 24 horas. Si no creaste esta cuenta, podés ignorar este mensaje.',
		}),
	});
	if (error) {
		console.error('Resend verification email error:', JSON.stringify(error));
		return { sent: false, error: error.message };
	}
	return { sent: true };
}

export async function sendPasswordResetEmail(
	env: Env,
	to: string,
	rawToken: string,
	appId?: string | null
): Promise<{ sent: boolean; error?: string }> {
	if (!env.RESEND_KEY) {
		return { sent: false, error: 'RESEND_KEY is not configured' };
	}
	const url = new URL(`${getOrigin(env)}/reset-password`);
	url.searchParams.set('token', rawToken);
	if (appId) url.searchParams.set('app', appId);

	const resend = new Resend(env.RESEND_KEY);
	const { error } = await resend.emails.send({
		from: getSender(env),
		to,
		subject: 'Restablecé tu contraseña — Gati Auth',
		html: renderEmailShell({
			title: 'Gati Auth',
			heading: 'Restablecer contraseña',
			body: 'Recibimos una solicitud para cambiar tu contraseña. Hacé clic en el botón para elegir una nueva clave.',
			ctaText: 'Elegir nueva contraseña',
			ctaUrl: url.toString(),
			footerNote: 'Este enlace vence en 1 hora y puede usarse una sola vez. Si no lo solicitaste, ignorá este correo.',
		}),
	});
	if (error) {
		console.error('Resend reset email error:', JSON.stringify(error));
		return { sent: false, error: error.message };
	}
	return { sent: true };
}
