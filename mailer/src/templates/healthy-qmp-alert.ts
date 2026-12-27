import { escapeHtml, formatDateAR, sanitizeUrl } from './shared/layout';

export interface HealthyApiResponse {
  message: string;
  result: Array<{ '?column?': number }> | null;
  error?: {
    name?: string;
    message?: string;
    prismaCode?: string;
    clientVersion?: string;
    failedStep?: string;
  };
  durationMs?: number;
  region?: string;
  vercelEnv?: string;
}

export interface HealthyTarget {
  environment: 'production' | 'preview';
  url: string;
  appUrl: string;
  neonBranchId: string;
  neonBranchName: string;
}

export interface HealthyCheckResult {
  target: HealthyTarget;
  ok: boolean;
  attempts: number;
  recoveredOnRetry: boolean;
  httpStatus?: number;
  fetchMs?: number;
  vercelId?: string | null;
  cfRay?: string | null;
  detail: string;
  body?: HealthyApiResponse;
}

export interface HealthyNeonComputeInfo {
  state?: string;
  lastActive?: string;
  lastStartAt?: string;
  lastStartMs?: number;
  lastSuspendAt?: string;
  error?: string;
}

export interface HealthyQmpAlertParams {
  cron: string;
  neonProjectId: string;
  maxAttempts?: number;
  all: HealthyCheckResult[];
  failed: HealthyCheckResult[];
  neon: Record<string, HealthyNeonComputeInfo | undefined>;
  checkedAtIso?: string;
}

function renderSection(
  r: HealthyCheckResult,
  neon: HealthyNeonComputeInfo | undefined,
  maxAttempts: number
): string {
  const status = r.ok
    ? `✅ OK${r.recoveredOnRetry ? ' (se recuperó en el reintento)' : ''}`
    : `❌ FALLÓ (${r.attempts}/${maxAttempts} intentos)`;
  const err = r.body?.error;
  const lines = [
    `Estado: ${status}`,
    `HTTP: ${r.httpStatus ?? 'n/a'} | Tiempo de respuesta: ${r.fetchMs ?? '?'}ms`,
    `x-vercel-id: ${r.vercelId ?? 'n/a'} | cf-ray: ${r.cfRay ?? 'n/a'}`,
  ];
  if (r.body?.durationMs != null) {
    lines.push(`Duración en el endpoint: ${r.body.durationMs}ms`);
  }
  if (r.body?.region) {
    lines.push(`Región de la función: ${r.body.region}`);
  }
  if (err) {
    lines.push(
      `Error: ${err.name ?? ''} ${err.prismaCode ? `[${err.prismaCode}]` : ''} (paso: ${err.failedStep ?? '?'})`
    );
    if (err.message) lines.push(`Mensaje:\n${err.message}`);
  }
  if (!r.ok) lines.push(`Detalle:\n${r.detail}`);

  lines.push('', `Neon compute (${r.target.neonBranchName}):`);
  if (!neon) {
    lines.push('  sin datos (Neon no configurado)');
  } else if (neon.error) {
    lines.push(`  no se pudo consultar: ${neon.error}`);
  } else {
    lines.push(
      `  Estado: ${neon.state ?? 'n/a'} | Última actividad: ${formatDateAR(neon.lastActive)}`,
      `  Último start_compute: ${formatDateAR(neon.lastStartAt)} (${neon.lastStartMs ?? '?'}ms)`,
      `  Última suspensión: ${formatDateAR(neon.lastSuspendAt)}`
    );
  }
  return `<h3>${escapeHtml(r.target.environment)}</h3><pre>${escapeHtml(
    lines.join('\n')
  )}</pre>`;
}

export function renderHealthyQmpAlert(params: HealthyQmpAlertParams): {
  subject: string;
  html: string;
} {
  const maxAttempts = params.maxAttempts ?? 2;
  const envNames = params.failed.map((f) => f.target.environment).join(' + ');
  const safeEnvNames = escapeHtml(envNames);
  const safeCron = escapeHtml(params.cron);
  const safeProjectId = escapeHtml(params.neonProjectId);
  const checkedAt = formatDateAR(params.checkedAtIso ?? new Date());

  const encodedProjectId = encodeURIComponent(params.neonProjectId);

  const links = params.failed
    .flatMap((f) => [
      `<a href="https://console.neon.tech/app/projects/${escapeHtml(encodedProjectId)}/branches/${escapeHtml(
        encodeURIComponent(f.target.neonBranchId)
      )}">Neon (${escapeHtml(f.target.neonBranchName)})</a>`,
      `<a href="${sanitizeUrl(f.target.appUrl)}">QMP ${escapeHtml(
        f.target.environment
      )}</a>`,
    ])
    .join(' | ');

  return {
    subject: `Base de datos de QMP caída (${envNames})`,
    html: `<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px;background:#0b0f14;color:#f3f4f6;font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;">
  <div style="max-width:640px;margin:0 auto;background:#141a22;border:1px solid #243040;border-top:4px solid #ef4444;border-radius:12px;padding:24px;">
    <h2 style="margin:0 0 12px;color:#f8fafc;">Base de datos de QMP caída (${safeEnvNames})</h2>
    <p style="margin:0 0 8px;color:#cbd5e1;">La pegada de hank (healthy) tiró error para: <b>${safeEnvNames}</b></p>
    <p style="margin:0 0 12px;color:#94a3b8;font-size:13px;">Hora (AR): ${escapeHtml(
      checkedAt
    )} | Cron: <code>${safeCron}</code></p>
    <p style="margin:0 0 16px;color:#cbd5e1;font-size:13px;line-height:1.5;">Posible causa si el error es de inicialización/timeout: cold start de Neon (la compute escala a cero tras 5 min sin uso). Mirá abajo la duración del último <code>start_compute</code>.</p>
    <div style="background:#0d1218;border:1px solid #1f2a37;border-radius:8px;padding:12px 14px;color:#e2e8f0;font-size:13px;overflow-x:auto;">
      ${params.all
        .map((r) => renderSection(r, params.neon[r.target.environment], maxAttempts))
        .join('<hr style="border:none;border-top:1px solid #243040;margin:16px 0;">')}
    </div>
    <hr style="border:none;border-top:1px solid #243040;margin:20px 0 14px;">
    <p style="margin:0;font-size:13px;line-height:1.7;">
      <a style="color:#60a5fa;" href="https://dash.cloudflare.com/c0d489e9d849b2347d806c2556279c9c/ezegatica.com">Link a Cloudflare</a> |
      ${links} |
      <a style="color:#60a5fa;" href="https://vercel.com/gati/qmp/logs">Logs de Vercel</a> |
      <a style="color:#60a5fa;" href="https://console.neon.tech/app/projects/${escapeHtml(encodedProjectId)}/monitoring">Monitoreo Neon</a> |
      <a style="color:#60a5fa;" href="https://neonstatus.com">Status de Neon</a>
    </p>
  </div>
</body>
</html>`,
  };
}

export const healthyQmpAlertSamples = {
  prodDown: {
    label: 'Producción caída (preview OK)',
    params: {
      cron: '0 */3 * * *',
      neonProjectId: 'sample-project-id',
      maxAttempts: 2,
      checkedAtIso: '2026-12-23T12:00:00.000Z',
      all: [
        {
          target: {
            environment: 'production',
            url: 'https://qmp.ezegatica.com/api/health/db',
            appUrl: 'https://qmp.ezegatica.com/app',
            neonBranchId: 'br-prod-123',
            neonBranchName: 'main',
          },
          ok: false,
          attempts: 2,
          recoveredOnRetry: false,
          httpStatus: 503,
          fetchMs: 10240,
          vercelId: 'gru1::abcde-12345',
          cfRay: '90abcdef12345678-GRU',
          detail: 'Timeout waiting for database connection',
          body: {
            message: 'error',
            result: null,
            durationMs: 10002,
            region: 'gru1',
            error: {
              name: 'PrismaClientInitializationError',
              prismaCode: 'P1001',
              failedStep: 'connect',
              message: "Can't reach database server",
            },
          },
        },
        {
          target: {
            environment: 'preview',
            url: 'https://qmp.preview.ezegatica.com/api/health/db',
            appUrl: 'https://qmp.preview.ezegatica.com',
            neonBranchId: 'br-dev-456',
            neonBranchName: 'dev',
          },
          ok: true,
          attempts: 1,
          recoveredOnRetry: false,
          httpStatus: 200,
          fetchMs: 420,
          vercelId: 'gru1::fghij-67890',
          cfRay: '90fedcba87654321-GRU',
          detail: 'ok',
          body: { message: 'ok', result: [{ '?column?': 1 }], durationMs: 185, region: 'gru1' },
        },
      ],
      failed: [
        {
          target: {
            environment: 'production',
            url: 'https://qmp.ezegatica.com/api/health/db',
            appUrl: 'https://qmp.ezegatica.com/app',
            neonBranchId: 'br-prod-123',
            neonBranchName: 'main',
          },
          ok: false,
          attempts: 2,
          recoveredOnRetry: false,
          httpStatus: 503,
          fetchMs: 10240,
          detail: 'Timeout waiting for database connection',
        },
      ],
      neon: {
        production: {
          state: 'suspended',
          lastActive: '2026-12-23T11:45:00.000Z',
          lastStartAt: '2026-12-23T09:00:00.000Z',
          lastStartMs: 3240,
          lastSuspendAt: '2026-12-23T11:50:00.000Z',
        },
        preview: {
          state: 'ready',
          lastActive: '2026-12-23T11:59:50.000Z',
          lastStartAt: '2026-12-23T11:59:40.000Z',
          lastStartMs: 1810,
          lastSuspendAt: '2026-12-23T11:10:00.000Z',
        },
      },
    } satisfies HealthyQmpAlertParams,
  },
};
