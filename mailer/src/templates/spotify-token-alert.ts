import { escapeHtml, formatDateOnlyAR, sanitizeUrl } from './shared/layout';

export type SpotifyAlertReason = 'expiring' | 'expired' | 'revoked';

export interface SpotifyTokenAlertParams {
  reason: SpotifyAlertReason;
  daysLeft: number | null;
  expiresAt: number | null;
  loginLink: string;
}

export function renderSpotifyTokenAlert(params: SpotifyTokenAlertParams): {
  subject: string;
  html: string;
} {
  const expiryLabel = params.expiresAt
    ? formatDateOnlyAR(params.expiresAt)
    : 'desconocida';
  const safeLoginLink = sanitizeUrl(params.loginLink);
  const safeDaysLeft = escapeHtml(String(params.daysLeft ?? ''));

  let subject = 'Acción requerida: renová el token de Spotify';
  let headline = 'El token de Spotify necesita renovación';
  let detail =
    'El refresh token de Spotify necesita ser reautorizado para que ezegatica.com siga mostrando lo que estás escuchando.';

  if (params.reason === 'revoked') {
    subject = 'Alerta: refresh token de Spotify revocado';
    headline = 'El refresh token fue revocado (invalid_grant)';
    detail =
      'Spotify rechazó el refresh token actual con <code>invalid_grant</code>. Entrá al link para generar un nuevo par de tokens.';
  } else if (params.reason === 'expired') {
    subject = 'Alerta: el token de Spotify venció';
    headline = 'El refresh token de Spotify llegó a los 180 días';
    detail = `Fecha de vencimiento estimada: <strong>${escapeHtml(
      expiryLabel
    )}</strong>. Entrá al link para renovar ambos tokens.`;
  } else if (params.reason === 'expiring') {
    subject = `Recordatorio: el token de Spotify vence en ${safeDaysLeft} día(s)`;
    headline = `El refresh token vence en ${safeDaysLeft} día(s)`;
    detail = `Fecha de vencimiento estimada: <strong>${escapeHtml(
      expiryLabel
    )}</strong>. Entrá al link antes del vencimiento para evitar interrupciones.`;
  }

  const html = `<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="font-family: system-ui, -apple-system, sans-serif; background:#0b0f14; color:#f3f4f6; padding:24px;">
  <div style="max-width:520px; margin:0 auto; background:#141a22; border:1px solid #243040; border-top:4px solid #1db954; border-radius:12px; padding:24px;">
    <h2 style="margin:0 0 12px; color:#f8fafc;">${escapeHtml(headline)}</h2>
    <p style="margin:0 0 18px; color:#cbd5e1; line-height:1.5;">${detail}</p>
    <p style="margin:0 0 20px;">
      <a href="${safeLoginLink}" style="display:inline-block; background:#1db954; color:#071015; text-decoration:none; font-weight:700; padding:10px 18px; border-radius:8px;">
        Revalidar Spotify ahora
      </a>
    </p>
    <p style="margin:0; font-size:12px; color:#94a3b8;">
      O abrí directamente: <a href="${safeLoginLink}" style="color:#4ade80;">${safeLoginLink}</a>
    </p>
  </div>
</body>
</html>`;

  return { subject, html };
}

export const spotifyTokenAlertSamples = {
  expiring: {
    label: 'Por vencer (7 días)',
    params: {
      reason: 'expiring',
      daysLeft: 7,
      expiresAt: Date.now() + 7 * 86_400_000,
      loginLink: 'https://walter.eze.net.ar/admin',
    } satisfies SpotifyTokenAlertParams,
  },
  expired: {
    label: 'Vencido (180 días)',
    params: {
      reason: 'expired',
      daysLeft: 0,
      expiresAt: Date.now() - 86_400_000,
      loginLink: 'https://walter.eze.net.ar/admin',
    } satisfies SpotifyTokenAlertParams,
  },
  revoked: {
    label: 'Revocado (invalid_grant)',
    params: {
      reason: 'revoked',
      daysLeft: null,
      expiresAt: null,
      loginLink: 'https://walter.eze.net.ar/admin',
    } satisfies SpotifyTokenAlertParams,
  },
};
