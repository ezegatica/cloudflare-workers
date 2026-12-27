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
  gastosSettlementSummarySamples,
  renderGastosSettlementSummary,
  type GastosSettlementSummaryParams,
} from './gastos-settlement-summary';
import {
  gastosTripInviteSamples,
  redactGastosTripInviteParams,
  renderGastosTripInvite,
  type GastosTripInviteParams,
} from './gastos-trip-invite';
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
  'gastos-trip-invite': GastosTripInviteParams;
  'gastos-settlement-summary': GastosSettlementSummaryParams;
}

export type TemplateId = keyof TemplateParamsMap;

export interface TemplateVersionHandler<P> {
  render: (params: P) => { subject: string; html: string };
  normalizeParams?: (params: P, nowMs: number) => P;
  redactParams?: (params: P) => P;
}

export interface TemplateDefinition<T extends TemplateId = TemplateId> {
  id: T;
  name: string;
  description: string;
  defaultSender: SenderId;
  defaultPreviewMode: PreviewMode;
  sensitive: boolean;
  allowRetry: boolean;
  latestVersion: number;
  versions: Record<number, TemplateVersionHandler<TemplateParamsMap[T]>>;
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
    latestVersion: 1,
    versions: {
      1: {
        render: renderAuthVerifyEmail,
        redactParams: redactAuthVerifyEmailParams,
      },
    },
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
    latestVersion: 1,
    versions: {
      1: {
        render: renderAuthResetPassword,
        redactParams: redactAuthResetPasswordParams,
      },
    },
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
    latestVersion: 1,
    versions: {
      1: {
        render: renderHealthyQmpAlert,
        normalizeParams: (params, nowMs) => ({
          ...params,
          checkedAtIso: params.checkedAtIso ?? new Date(nowMs).toISOString(),
        }),
      },
    },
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
    latestVersion: 1,
    versions: {
      1: {
        render: renderSpotifyTokenAlert,
      },
    },
    sampleVariants: spotifyTokenAlertSamples,
  },
  'gastos-trip-invite': {
    id: 'gastos-trip-invite',
    name: 'Invitación a viaje (Gastos)',
    description: 'Enlace de un solo uso para invitar a una persona a un viaje en Gastos.',
    defaultSender: 'no-reply-gastos',
    defaultPreviewMode: 'redirect',
    sensitive: true,
    allowRetry: false,
    latestVersion: 1,
    versions: {
      1: {
        render: renderGastosTripInvite,
        redactParams: redactGastosTripInviteParams,
      },
    },
    sampleVariants: gastosTripInviteSamples,
  },
  'gastos-settlement-summary': {
    id: 'gastos-settlement-summary',
    name: 'Resumen de liquidación (Gastos)',
    description: 'Resumen con transferencias a realizar y a recibir de una liquidación en Gastos.',
    defaultSender: 'no-reply-gastos',
    defaultPreviewMode: 'redirect',
    sensitive: false,
    allowRetry: true,
    latestVersion: 1,
    versions: {
      1: {
        render: renderGastosSettlementSummary,
      },
    },
    sampleVariants: gastosSettlementSummarySamples,
  },
};

export function isValidTemplateId(value: string): value is TemplateId {
  return Object.prototype.hasOwnProperty.call(TEMPLATES, value);
}

export function getTemplateVersions(templateId: TemplateId): number[] {
  return Object.keys(TEMPLATES[templateId].versions)
    .map((k) => Number.parseInt(k, 10))
    .filter((n) => Number.isFinite(n))
    .sort((a, b) => a - b);
}

export function isValidTemplateVersion(
  templateId: TemplateId,
  version: number
): boolean {
  return Object.prototype.hasOwnProperty.call(
    TEMPLATES[templateId].versions,
    version
  );
}

export interface RenderedTemplate {
  version: number;
  subject: string;
  html: string;
  text: string;
  persistedParamsJson: string;
}

export function renderTemplateVersion<T extends TemplateId>(
  templateId: T,
  version: number,
  params: TemplateParamsMap[T],
  nowMs = Date.now()
): RenderedTemplate {
  const def = TEMPLATES[templateId];
  const handler = def.versions[version];
  if (!handler) {
    throw new Error(`Unknown version v${version} for template "${templateId}"`);
  }

  const normalizedParams = handler.normalizeParams
    ? handler.normalizeParams(params, nowMs)
    : params;
  const { subject, html } = handler.render(normalizedParams);
  const text = htmlToPlainText(html);

  const persistedParams = handler.redactParams
    ? handler.redactParams(normalizedParams)
    : normalizedParams;

  return {
    version,
    subject,
    html,
    text,
    persistedParamsJson: JSON.stringify(persistedParams),
  };
}

export function renderTemplate<T extends TemplateId>(
  templateId: T,
  params: TemplateParamsMap[T],
  nowMs = Date.now()
): RenderedTemplate {
  return renderTemplateVersion(
    templateId,
    TEMPLATES[templateId].latestVersion,
    params,
    nowMs
  );
}
