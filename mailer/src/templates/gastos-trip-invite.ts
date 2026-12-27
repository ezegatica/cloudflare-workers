import { escapeHtml, formatDateAR, sanitizeUrl } from './shared/layout';

export interface GastosTripInviteParams {
  inviterName: string;
  tripName: string;
  startDateLabel: string;
  endDateLabel: string;
  inviteUrl: string;
  inviteToken: string;
  expiresAtIso: string;
}

export function renderGastosTripInvite(params: GastosTripInviteParams): {
  subject: string;
  html: string;
} {
  const safeInviter = escapeHtml(params.inviterName);
  const safeTrip = escapeHtml(params.tripName);
  const safeStart = escapeHtml(params.startDateLabel);
  const safeEnd = escapeHtml(params.endDateLabel);
  const safeUrl = sanitizeUrl(params.inviteUrl);
  const safeExpires = escapeHtml(formatDateAR(params.expiresAtIso));

  const html = `<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:32px 16px;background-color:#f4f6f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#1f2937;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;margin:0 auto;">
    <tr>
      <td style="padding-bottom:16px;text-align:center;">
        <span style="display:inline-block;background-color:#4B5842;color:#B7CE63;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;padding:6px 14px;border-radius:999px;">Gastos</span>
      </td>
    </tr>
    <tr>
      <td style="background-color:#ffffff;border:1px solid #e2e8d9;border-top:4px solid #4B5842;border-radius:14px;padding:32px;box-shadow:0 4px 16px rgba(75,88,66,0.08);">
        <h1 style="margin:0 0 12px;font-size:22px;line-height:1.3;font-weight:700;color:#2f3a28;">Te invitaron a ${safeTrip}</h1>
        <p style="margin:0 0 20px;font-size:15px;line-height:1.6;color:#374151;">
          <strong>${safeInviter}</strong> te invitó a sumarte al viaje <strong>${safeTrip}</strong> para cargar y dividir gastos compartidos.
        </p>
        <div style="background-color:#f7f9f2;border:1px solid #dce5c9;border-left:4px solid #B7CE63;border-radius:8px;padding:14px 16px;margin:0 0 24px;">
          <div style="font-size:12px;font-weight:600;color:#4B5842;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:4px;">Fechas del viaje</div>
          <div style="font-size:15px;font-weight:600;color:#1f2937;">${safeStart} — ${safeEnd}</div>
        </div>
        <a href="${safeUrl}" style="display:inline-block;width:100%;box-sizing:border-box;text-align:center;background-color:#4B5842;color:#ffffff;text-decoration:none;font-weight:600;font-size:15px;padding:13px 20px;border-radius:10px;">
          Aceptar invitación
        </a>
        <p style="margin:20px 0 0;font-size:12px;line-height:1.5;color:#6b7280;">
          Si el botón no funciona, copiá y pegá este enlace en tu navegador:<br>
          <span style="word-break:break-all;color:#4B5842;">${safeUrl}</span>
        </p>
        <hr style="border:none;border-top:1px solid #e5e7eb;margin:24px 0 16px;">
        <p style="margin:0;font-size:12px;line-height:1.5;color:#6b7280;">
          Esta invitación vence el ${safeExpires}. Si no esperabas este correo, podés ignorarlo.
        </p>
      </td>
    </tr>
  </table>
</body>
</html>`;

  return {
    subject: `${params.inviterName} te invitó a "${params.tripName}" en Gastos`,
    html,
  };
}

export function redactGastosTripInviteParams(
  params: GastosTripInviteParams
): GastosTripInviteParams {
  let redactedUrl = params.inviteUrl.replace(
    /(\/invitar\/)([^/?#]+)/i,
    '$1[REDACTED]'
  );
  if (params.inviteToken) {
    redactedUrl = redactedUrl.split(params.inviteToken).join('[REDACTED]');
    const encoded = encodeURIComponent(params.inviteToken);
    if (encoded && encoded !== params.inviteToken) {
      redactedUrl = redactedUrl.split(encoded).join('[REDACTED]');
    }
  }
  return {
    ...params,
    inviteUrl: redactedUrl,
    inviteToken: '[REDACTED]',
  };
}

export const gastosTripInviteSamples = {
  default: {
    label: 'Invitación estándar',
    params: {
      inviterName: 'Ana',
      tripName: 'Bariloche 2027',
      startDateLabel: '12 mar 2027',
      endDateLabel: '19 mar 2027',
      inviteUrl: 'https://gastos.ezegatica.com/invitar/sample-token',
      inviteToken: 'sample-token',
      expiresAtIso: '2027-01-10T15:00:00.000Z',
    } satisfies GastosTripInviteParams,
  },
};
