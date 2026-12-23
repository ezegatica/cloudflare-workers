import { renderAuthEmailShell } from './shared/layout';

export interface AuthVerifyEmailParams {
  origin: string;
  rawToken: string;
  appId?: string | null;
}

export function buildVerifyEmailUrl(params: AuthVerifyEmailParams): string {
  const base = params.origin.replace(/\/$/, '');
  const url = new URL(`${base}/verify-email`);
  url.searchParams.set('token', params.rawToken);
  if (params.appId) url.searchParams.set('app', params.appId);
  return url.toString();
}

export function renderAuthVerifyEmail(params: AuthVerifyEmailParams): {
  subject: string;
  html: string;
} {
  const verifyUrl = buildVerifyEmailUrl(params);
  return {
    subject: 'Verificá tu correo electrónico — Gati Auth',
    html: renderAuthEmailShell({
      title: 'Gati Auth',
      heading: 'Confirmá tu dirección de correo',
      body: 'Creaste una cuenta en el SSO de Gati. Hacé clic en el botón de abajo para verificar tu correo y activar el inicio de sesión.',
      ctaText: 'Verificar correo',
      ctaUrl: verifyUrl,
      footerNote:
        'Este enlace vence en 24 horas. Si no creaste esta cuenta, podés ignorar este mensaje.',
    }),
  };
}

export function redactAuthVerifyEmailParams(
  params: AuthVerifyEmailParams
): AuthVerifyEmailParams {
  return {
    ...params,
    rawToken: '[REDACTED]',
  };
}

export const authVerifyEmailSamples = {
  default: {
    label: 'Registro estándar',
    params: {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'tok_sample_verify_1234567890',
      appId: 'que-me-pongo',
    } satisfies AuthVerifyEmailParams,
  },
  sinApp: {
    label: 'Sin appId',
    params: {
      origin: 'https://sso.eze.net.ar',
      rawToken: 'tok_sample_verify_0987654321',
    } satisfies AuthVerifyEmailParams,
  },
};
