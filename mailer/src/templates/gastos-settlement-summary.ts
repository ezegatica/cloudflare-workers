import { escapeHtml, sanitizeUrl } from './shared/layout';

export interface GastosSettlementOutgoingItem {
  toName: string;
  amountFormatted: string;
  paymentDetails?: string | null;
}

export interface GastosSettlementIncomingItem {
  fromName: string;
  amountFormatted: string;
}

export interface GastosSettlementSummaryParams {
  recipientName: string;
  tripName: string;
  settlementLabel: string;
  isFinal: boolean;
  currency: string;
  outgoing: GastosSettlementOutgoingItem[];
  incoming: GastosSettlementIncomingItem[];
  tripUrl: string;
}

export function renderGastosSettlementSummary(
  params: GastosSettlementSummaryParams
): { subject: string; html: string } {
  const safeRecipient = escapeHtml(params.recipientName);
  const safeTrip = escapeHtml(params.tripName);
  const safeLabel = escapeHtml(params.settlementLabel);
  const safeCurrency = escapeHtml(params.currency);
  const safeTripUrl = sanitizeUrl(params.tripUrl);
  const badgeText = params.isFinal ? 'Liquidación final' : 'Liquidación parcial';

  const hasOutgoing = params.outgoing.length > 0;
  const hasIncoming = params.incoming.length > 0;

  let bodySectionsHtml = '';

  if (!hasOutgoing && !hasIncoming) {
    bodySectionsHtml = `
        <div style="background-color:#f7f9f2;border:1px solid #dce5c9;border-left:4px solid #B7CE63;border-radius:10px;padding:18px 20px;margin:0 0 24px;text-align:center;">
          <div style="font-size:17px;font-weight:700;color:#2f3a28;margin-bottom:4px;">Estás al día</div>
          <div style="font-size:14px;color:#4B5842;">No tenés transferencias pendientes para realizar ni para recibir en esta liquidación.</div>
        </div>`;
  } else {
    if (hasOutgoing) {
      const itemsHtml = params.outgoing
        .map((item) => {
          const paymentBlock = item.paymentDetails?.trim()
            ? `<div style="margin-top:8px;padding:10px 12px;background-color:#f3f4f6;border:1px solid #e5e7eb;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12px;line-height:1.5;color:#111827;white-space:pre-wrap;word-break:break-all;">${escapeHtml(
                item.paymentDetails.trim()
              )}</div>`
            : '';
          return `
            <div style="padding:14px 16px;border:1px solid #e2e8d9;border-radius:10px;background-color:#fafbf8;margin-bottom:10px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                <tr>
                  <td style="font-size:14px;color:#374151;">Transferir a <strong style="color:#1f2937;">${escapeHtml(
                    item.toName
                  )}</strong></td>
                  <td style="font-size:15px;font-weight:700;color:#4B5842;text-align:right;white-space:nowrap;">${escapeHtml(
                    item.amountFormatted
                  )}</td>
                </tr>
              </table>
              ${paymentBlock}
            </div>`;
        })
        .join('');

      bodySectionsHtml += `
        <div style="margin:0 0 22px;">
          <h2 style="margin:0 0 10px;font-size:15px;font-weight:700;color:#2f3a28;text-transform:uppercase;letter-spacing:0.04em;">Tenés que transferir</h2>
          ${itemsHtml}
        </div>`;
    }

    if (hasIncoming) {
      const itemsHtml = params.incoming
        .map(
          (item) => `
            <div style="padding:12px 16px;border:1px solid #dce5c9;border-left:4px solid #B7CE63;border-radius:10px;background-color:#f7f9f2;margin-bottom:10px;">
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                <tr>
                  <td style="font-size:14px;color:#374151;">De <strong style="color:#1f2937;">${escapeHtml(
                    item.fromName
                  )}</strong></td>
                  <td style="font-size:15px;font-weight:700;color:#2f3a28;text-align:right;white-space:nowrap;">${escapeHtml(
                    item.amountFormatted
                  )}</td>
                </tr>
              </table>
            </div>`
        )
        .join('');

      bodySectionsHtml += `
        <div style="margin:0 0 22px;">
          <h2 style="margin:0 0 10px;font-size:15px;font-weight:700;color:#2f3a28;text-transform:uppercase;letter-spacing:0.04em;">Vas a recibir</h2>
          ${itemsHtml}
        </div>`;
    }
  }

  const html = `<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:32px 16px;background-color:#f4f6f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#1f2937;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:540px;margin:0 auto;">
    <tr>
      <td style="padding-bottom:16px;text-align:center;">
        <span style="display:inline-block;background-color:#4B5842;color:#B7CE63;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;padding:6px 14px;border-radius:999px;">${escapeHtml(
          badgeText
        )}</span>
      </td>
    </tr>
    <tr>
      <td style="background-color:#ffffff;border:1px solid #e2e8d9;border-top:4px solid #4B5842;border-radius:14px;padding:32px;box-shadow:0 4px 16px rgba(75,88,66,0.08);">
        <h1 style="margin:0 0 8px;font-size:22px;line-height:1.3;font-weight:700;color:#2f3a28;">Resumen de ${safeTrip}</h1>
        <p style="margin:0 0 22px;font-size:14px;line-height:1.6;color:#4b5563;">
          Hola <strong>${safeRecipient}</strong>, este es tu resumen para <strong>${safeLabel}</strong> (${safeCurrency}).
        </p>
        ${bodySectionsHtml}
        <a href="${safeTripUrl}" style="display:inline-block;width:100%;box-sizing:border-box;text-align:center;background-color:#4B5842;color:#ffffff;text-decoration:none;font-weight:600;font-size:15px;padding:13px 20px;border-radius:10px;">
          Ver detalle en Gastos
        </a>
        <hr style="border:none;border-top:1px solid #e5e7eb;margin:24px 0 16px;">
        <p style="margin:0;font-size:12px;line-height:1.5;color:#6b7280;">
          Podés consultar y marcar tus transferencias directamente desde <a href="${safeTripUrl}" style="color:#4B5842;">${safeTripUrl}</a>.
        </p>
      </td>
    </tr>
  </table>
</body>
</html>`;

  const subject = params.isFinal
    ? `Liquidación final de "${params.tripName}" — ${params.settlementLabel}`
    : `Resumen de gastos en "${params.tripName}" — ${params.settlementLabel}`;

  return { subject, html };
}

export const gastosSettlementSummarySamples = {
  mixed: {
    label: 'Transferir y recibir',
    params: {
      recipientName: 'Martín',
      tripName: 'Bariloche 2027',
      settlementLabel: 'Cierre final',
      isFinal: true,
      currency: 'ARS',
      outgoing: [
        {
          toName: 'Ana',
          amountFormatted: '$ 42.500',
          paymentDetails: 'Alias: ana.viaje.mp\nCBU: 0000003100000000000001',
        },
        {
          toName: 'Lucas',
          amountFormatted: '$ 8.200',
          paymentDetails: null,
        },
      ],
      incoming: [
        {
          fromName: 'Sofía',
          amountFormatted: '$ 15.000',
        },
      ],
      tripUrl: 'https://gastos.ezegatica.com/viajes/bariloche-2027',
    } satisfies GastosSettlementSummaryParams,
  },
  settled: {
    label: 'Al día (sin pendientes)',
    params: {
      recipientName: 'Ana',
      tripName: 'Bariloche 2027',
      settlementLabel: 'Corte semanal',
      isFinal: false,
      currency: 'ARS',
      outgoing: [],
      incoming: [],
      tripUrl: 'https://gastos.ezegatica.com/viajes/bariloche-2027',
    } satisfies GastosSettlementSummaryParams,
  },
};
