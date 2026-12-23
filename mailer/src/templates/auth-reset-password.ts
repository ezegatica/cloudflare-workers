import { renderAuthEmailShell } from './shared/layout';

export interface AuthResetPasswordParams {
  origin: string;
  rawToken: string;
  appId?: string | null;
}

export function buildResetPasswordUrl(params: AuthResetPasswordParams): string {
  const base = params.origin.replace(/\/$/, '');
  const url = new URL(`${base}/reset-password`);
  url.searchParams.set('token', params.rawToken);
  if (params.appId) url.searchParams.set('app', params.appId);
  return url.toString();
}

export function renderAuthResetPassword(params: AuthResetPasswordParams): {
  subject: string;
  html: string;
} {
  const resetUrl = buildResetPasswordUrl(params);
  return {
    subject: 'Restablecé tu contraseña — Gati Auth',
    html: renderAuthEmailShell({
      title: 'Gati Auth',
      heading: 'Restablecer contraseña',
      body: 'Recibimos una solicitud para cambiar tu contraseña. Hacé clic en el botón para elegir una nueva clave.',
      ctaText: 'Elegir nueva contraseña',
      ctaUrl: resetUrl,
      footerNote:
        'Este enlace vence en 1 hora y puede usarse una sola vez. Si no lo solicitaste, ignorá este correo.',
    }),
  };
}

export function redactAuthResetPasswordParams(
  params: AuthResetPasswordParams
): AuthResetPasswordParams {
  return {
    ...params,
    rawToken: '[REDACTED]',
  };
}

export const authResetPasswordSamples = {
  default: {
    label: 'Reset estándar',
    params: {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'tok_sample_reset_1234567890',
      appId: 'dashboard',
    } satisfies AuthResetPasswordParams,
  },
  patentes: {
    label: 'Desde app Patentes',
    params: {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'tok_sample_reset_patentes',
      appId: 'patentes',
    } satisfies AuthResetPasswordParams,
  },
};
