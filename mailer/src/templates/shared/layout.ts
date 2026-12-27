export function escapeHtml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeUrl(raw: string): string {
  const value = String(raw ?? '').trim();
  if (!value || /[\u0000-\u001f\u007f\\]/.test(value)) return '#';
  try {
    const parsed = new URL(value);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return escapeHtml(parsed.toString());
    }
  } catch {
    // ignore invalid URL
  }
  return '#';
}

export function formatDateAR(input?: number | string | Date | null): string {
  if (input == null) return 'n/a';
  const date = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(date.getTime())) return 'n/a';
  return date.toLocaleString('es-AR', {
    timeZone: 'America/Argentina/Buenos_Aires',
  });
}

export function formatDateOnlyAR(input?: number | string | Date | null): string {
  if (input == null) return 'n/a';
  const date = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(date.getTime())) return 'n/a';
  return date.toLocaleDateString('es-AR', {
    timeZone: 'America/Argentina/Buenos_Aires',
    year: 'numeric',
    month: 'long',
    day: 'numeric',
  });
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#(\d+);/g, (_m, code) => String.fromCharCode(Number(code)));
}

export function htmlToPlainText(html: string): string {
  let out = html
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '');

  // Preserve hrefs for links when label differs from URL
  out = out.replace(
    /<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi,
    (_m, href: string, label: string) => {
      const cleanLabel = label.replace(/<[^>]+>/g, '').trim();
      const cleanHref = href.trim();
      if (!cleanLabel || cleanLabel === cleanHref) return cleanHref;
      return `${cleanLabel} (${cleanHref})`;
    }
  );

  out = out
    .replace(/<hr\b[^>]*\/?>/gi, '\n----------------------------------------\n')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|h1|h2|h3|h4|li|tr|pre)>/gi, '\n')
    .replace(/<[^>]+>/g, '');

  out = decodeHtmlEntities(out);

  return out
    .split('\n')
    .map((line) => line.replace(/[ \t]+/g, ' ').trimEnd())
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export function renderAuthEmailShell(params: {
  title: string;
  heading: string;
  body: string;
  ctaText: string;
  ctaUrl: string;
  footerNote: string;
}): string {
  const safeTitle = escapeHtml(params.title);
  const safeHeading = escapeHtml(params.heading);
  const safeBody = escapeHtml(params.body);
  const safeCtaText = escapeHtml(params.ctaText);
  const safeCtaUrl = sanitizeUrl(params.ctaUrl);
  const safeFooter = escapeHtml(params.footerNote);

  return `<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:32px 16px;background-color:#111827;font-family:'Noto Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#111827;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:480px;margin:0 auto;">
    <tr>
      <td style="text-align:center;padding-bottom:24px;">
        <img src="https://ezegatica.com/assets/images/logo-256.png" width="64" height="64" alt="${safeTitle}" style="display:inline-block;border-radius:12px;">
        <h1 style="margin:12px 0 0;font-size:20px;font-weight:700;color:#ffffff;">${safeTitle}</h1>
      </td>
    </tr>
    <tr>
      <td style="background-color:#ffffff;border-radius:12px;padding:32px;box-shadow:0 4px 16px rgba(0,0,0,0.2);">
        <h2 style="margin:0 0 12px;font-size:18px;font-weight:700;color:#111827;">${safeHeading}</h2>
        <p style="margin:0 0 24px;font-size:14px;line-height:1.6;color:#374151;">${safeBody}</p>
        <a href="${safeCtaUrl}" style="display:inline-block;width:100%;box-sizing:border-box;text-align:center;background-color:#111827;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;padding:12px 18px;border-radius:8px;">${safeCtaText}</a>
        <p style="margin:20px 0 0;font-size:12px;line-height:1.5;color:#6b7280;">Si el botón no funciona, copiá y pegá este enlace en tu navegador:<br><span style="word-break:break-all;color:#374151;">${safeCtaUrl}</span></p>
        <hr style="border:none;border-top:1px solid #e5e7eb;margin:24px 0 16px;">
        <p style="margin:0;font-size:12px;color:#6b7280;">${safeFooter}</p>
      </td>
    </tr>
  </table>
</body>
</html>`;
}
