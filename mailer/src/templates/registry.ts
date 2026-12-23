import type { SenderId } from '../senders';
import {
  authResetPasswordSamples,
  redactAuthResetPasswordParams,
  renderAuthResetPassword,
  type AuthResetPasswordParams,
} from './auth-reset-password';
import {
  authVerifyEmailSamples,
  redactAuthVerifyEmailParams,
  renderAuthVerifyEmail,
  type AuthVerifyEmailParams,
} from './auth-verify-email';
import {
  healthyQmpAlertSamples,
  renderHealthyQmpAlert,
  type HealthyQmpAlertParams,
} from './healthy-qmp-alert';
import {
  renderSpotifyTokenAlert,
  spotifyTokenAlertSamples,
  type SpotifyTokenAlertParams,
} from './spotify-token-alert';
import { htmlToPlainText } from './shared/layout';

export type PreviewMode = 'sink' | 'redirect' | 'send';
export type ModeOverride = 'default' | 'sink' | 'redirect' | 'disabled';

export interface TemplateParamsMap {
  'auth-verify-email': AuthVerifyEmailParams;
  'auth-reset-password': AuthResetPasswordParams;
  'healthy-qmp-alert': HealthyQmpAlertParams;
  'spotify-token-alert': SpotifyTokenAlertParams;
}

export type TemplateId = keyof TemplateParamsMap;

export interface TemplateDefinition<T extends TemplateId = TemplateId> {
  id: T;
  name: string;
  description: string;
  defaultSender: SenderId;
  defaultPreviewMode: PreviewMode;
  sensitive: boolean;
  allowRetry: boolean;
  render: (params: TemplateParamsMap[T]) => { subject: string; html: string };
  redactParams?: (params: TemplateParamsMap[T]) => TemplateParamsMap[T];
  sampleVariants: Record<string, { label: string; params: TemplateParamsMap[T] }>;
}

export const TEMPLATES: { [K in TemplateId]: TemplateDefinition<K> } = {
  'auth-verify-email': {
    id: 'auth-verify-email',
    name: 'Verificación de correo (Gati Auth)',
    description: 'Enlace de un solo uso para confirmar el correo electrónico al registrarse.',
    defaultSender: 'no-reply-auth',
    defaultPreviewMode: 'sink',
    sensitive: true,
    allowRetry: false,
    render: renderAuthVerifyEmail,
    redactParams: redactAuthVerifyEmailParams,
    sampleVariants: authVerifyEmailSamples,
  },
  'auth-reset-password': {
    id: 'auth-reset-password',
    name: 'Restablecer contraseña (Gati Auth)',
    description: 'Enlace de un solo uso para elegir una nueva contraseña.',
    defaultSender: 'no-reply-auth',
    defaultPreviewMode: 'sink',
    sensitive: true,
    allowRetry: false,
    render: renderAuthResetPassword,
    redactParams: redactAuthResetPasswordParams,
    sampleVariants: authResetPasswordSamples,
  },
  'healthy-qmp-alert': {
    id: 'healthy-qmp-alert',
    name: 'Alerta DB caída (healthy / QMP)',
    description: 'Reporte de fallo de healthcheck de QMP con estado de Neon compute.',
    defaultSender: 'alerts-qmp',
    defaultPreviewMode: 'redirect',
    sensitive: false,
    allowRetry: true,
    render: renderHealthyQmpAlert,
    sampleVariants: healthyQmpAlertSamples,
  },
  'spotify-token-alert': {
    id: 'spotify-token-alert',
    name: 'Alerta token Spotify (walter)',
    description: 'Recordatorio de vencimiento o revocación del refresh token de Spotify.',
    defaultSender: 'alerts-spotify',
    defaultPreviewMode: 'redirect',
    sensitive: false,
    allowRetry: true,
    render: renderSpotifyTokenAlert,
    sampleVariants: spotifyTokenAlertSamples,
  },
};

export function isValidTemplateId(value: string): value is TemplateId {
  return Object.prototype.hasOwnProperty.call(TEMPLATES, value);
}

export interface RenderedTemplate {
  subject: string;
  html: string;
  text: string;
  persistedParamsJson: string;
  persistedHtml: string;
  persistedText: string;
}

export function renderTemplate<T extends TemplateId>(
  templateId: T,
  params: TemplateParamsMap[T]
): RenderedTemplate {
  const def = TEMPLATES[templateId];
  const { subject, html } = def.render(params);
  const text = htmlToPlainText(html);

  if (def.redactParams) {
    const redactedParams = def.redactParams(params);
    const redactedRendered = def.render(redactedParams);
    return {
      subject,
      html,
      text,
      persistedParamsJson: JSON.stringify(redactedParams),
      persistedHtml: redactedRendered.html,
      persistedText: htmlToPlainText(redactedRendered.html),
    };
  }

  return {
    subject,
    html,
    text,
    persistedParamsJson: JSON.stringify(params),
    persistedHtml: html,
    persistedText: text,
  };
}
