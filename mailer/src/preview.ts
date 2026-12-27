import { SENDERS } from './senders';
import {
  getTemplateVersions,
  isValidTemplateId,
  isValidTemplateVersion,
  renderTemplateVersion,
  TEMPLATES,
  type TemplateId,
  type TemplateParamsMap,
} from './templates/registry';
import { escapeHtml } from './templates/shared/layout';

export function isLocalPreviewAllowed(
  request: Request,
  enableLocalPreview?: string
): boolean {
  if (enableLocalPreview !== 'true') return false;
  const hostname = new URL(request.url).hostname;
  return hostname === '127.0.0.1' || hostname === 'localhost';
}

function renderIndexPage(
  selectedId: TemplateId,
  selectedVariant: string,
  requestedVersion: number | null
): string {
  const templateList = Object.values(TEMPLATES);
  const activeDef = TEMPLATES[selectedId];
  const availableVersions = getTemplateVersions(selectedId);
  const activeVersion =
    requestedVersion && isValidTemplateVersion(selectedId, requestedVersion)
      ? requestedVersion
      : activeDef.latestVersion;
  const variantKeys = Object.keys(activeDef.sampleVariants);
  const activeVariantKey = variantKeys.includes(selectedVariant)
    ? selectedVariant
    : variantKeys[0];
  const sample = activeDef.sampleVariants[activeVariantKey];
  const rendered = renderTemplateVersion(
    selectedId,
    activeVersion,
    sample.params as TemplateParamsMap[typeof selectedId]
  );

  const sidebarHtml = templateList
    .map((t) => {
      const active = t.id === selectedId ? 'active' : '';
      return `<a class="nav-item ${active}" href="/?template=${encodeURIComponent(
        t.id
      )}">
        <div class="nav-title">${escapeHtml(t.name)}</div>
        <div class="nav-meta">${escapeHtml(t.id)} · v${t.latestVersion} · ${escapeHtml(
        t.defaultPreviewMode
      )}</div>
      </a>`;
    })
    .join('');

  const versionsHtml = availableVersions
    .map((v) => {
      const active = v === activeVersion ? 'active' : '';
      return `<a class="chip ${active}" href="/?template=${encodeURIComponent(
        selectedId
      )}&version=${v}&variant=${encodeURIComponent(activeVariantKey)}">v${v}</a>`;
    })
    .join('');

  const variantsHtml = variantKeys
    .map((key) => {
      const v = activeDef.sampleVariants[key];
      const active = key === activeVariantKey ? 'active' : '';
      return `<a class="chip ${active}" href="/?template=${encodeURIComponent(
        selectedId
      )}&version=${activeVersion}&variant=${encodeURIComponent(key)}">${escapeHtml(v.label)}</a>`;
    })
    .join('');

  const previewUrl = `/preview/${encodeURIComponent(
    selectedId
  )}?version=${activeVersion}&variant=${encodeURIComponent(activeVariantKey)}`;

  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Mailer Local Preview</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #090d12; color: #e2e8f0; display: grid; grid-template-columns: 290px 1fr; height: 100vh; }
    aside { background: #0f151d; border-right: 1px solid #1e293b; padding: 16px; overflow-y: auto; }
    aside h1 { font-size: 1rem; margin: 0 0 4px; }
    aside p.sub { font-size: 0.78rem; color: #64748b; margin: 0 0 16px; }
    .nav-item { display: block; padding: 10px 12px; border-radius: 8px; text-decoration: none; color: #cbd5e1; margin-bottom: 6px; border: 1px solid transparent; }
    .nav-item:hover { background: #161f2c; }
    .nav-item.active { background: #1a2636; border-color: #334155; color: #fff; }
    .nav-title { font-size: 0.88rem; font-weight: 600; }
    .nav-meta { font-size: 0.72rem; color: #94a3b8; margin-top: 2px; }
    main { display: flex; flex-direction: column; overflow: hidden; }
    header { padding: 14px 18px; border-bottom: 1px solid #1e293b; background: #0f151d; }
    .meta-row { display: flex; justify-content: space-between; gap: 12px; align-items: center; flex-wrap: wrap; margin-bottom: 8px; }
    .subject { font-weight: 700; font-size: 1rem; }
    .badge { font-size: 0.72rem; padding: 3px 8px; border-radius: 999px; background: #1e293b; color: #93c5fd; }
    .controls { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
    .chip { font-size: 0.78rem; padding: 5px 10px; border-radius: 999px; text-decoration: none; color: #cbd5e1; border: 1px solid #334155; background: transparent; cursor: pointer; }
    .chip.active { background: #e2e8f0; color: #0f172a; border-color: #e2e8f0; font-weight: 600; }
    .spacer { flex: 1; }
    .stage { flex: 1; overflow: auto; padding: 20px; display: flex; justify-content: center; background: #090d12; }
    iframe { width: 100%; max-width: 720px; height: 100%; min-height: 620px; border: 1px solid #334155; border-radius: 10px; background: #fff; transition: max-width 0.2s ease; }
    iframe.mobile { max-width: 390px; }
    pre { width: 100%; max-width: 900px; margin: 0; padding: 16px; background: #0f151d; border: 1px solid #1e293b; border-radius: 10px; overflow: auto; font-size: 0.8rem; line-height: 1.5; white-space: pre-wrap; word-break: break-word; display: none; }
    pre.visible { display: block; }
    .hidden { display: none !important; }
  </style>
</head>
<body>
  <aside>
    <h1>mailer · local preview</h1>
    <p class="sub">Solo disponible en 127.0.0.1 / localhost</p>
    ${sidebarHtml}
  </aside>
  <main>
    <header>
      <div class="meta-row">
        <div>
          <div class="subject">${escapeHtml(rendered.subject)}</div>
          <div style="font-size:0.78rem;color:#94a3b8;margin-top:2px;">
            From: ${escapeHtml(SENDERS[activeDef.defaultSender])} (${escapeHtml(activeDef.defaultSender)})
          </div>
        </div>
        <span class="badge">${
          activeDef.sensitive ? 'Sensible (token redactado en DB)' : 'Reenviable'
        }</span>
      </div>
      <div class="controls">
        ${versionsHtml}
        <span style="color:#334155;">|</span>
        ${variantsHtml}
        <div class="spacer"></div>
        <button class="chip active" id="btn-desktop" onclick="setView('desktop')">Desktop</button>
        <button class="chip" id="btn-mobile" onclick="setView('mobile')">Mobile</button>
        <button class="chip" id="btn-html" onclick="setView('html')">HTML</button>
        <button class="chip" id="btn-text" onclick="setView('text')">Texto plano</button>
      </div>
    </header>
    <div class="stage">
      <iframe id="frame" sandbox="" src="${previewUrl}"></iframe>
      <pre id="raw-html">${escapeHtml(rendered.html)}</pre>
      <pre id="raw-text">${escapeHtml(rendered.text)}</pre>
    </div>
  </main>
  <script>
    function setView(mode) {
      const frame = document.getElementById('frame');
      const rawHtml = document.getElementById('raw-html');
      const rawText = document.getElementById('raw-text');
      ['btn-desktop', 'btn-mobile', 'btn-html', 'btn-text'].forEach(id => {
        document.getElementById(id).classList.remove('active');
      });
      document.getElementById('btn-' + mode).classList.add('active');
      frame.classList.add('hidden');
      rawHtml.classList.remove('visible');
      rawText.classList.remove('visible');
      if (mode === 'desktop') {
        frame.classList.remove('hidden', 'mobile');
      } else if (mode === 'mobile') {
        frame.classList.remove('hidden');
        frame.classList.add('mobile');
      } else if (mode === 'html') {
        rawHtml.classList.add('visible');
      } else if (mode === 'text') {
        rawText.classList.add('visible');
      }
    }
  </script>
</body>
</html>`;
}

export function handleLocalPreview(request: Request): Response {
  const url = new URL(request.url);
  if (url.pathname === '/') {
    const requestedTemplate = url.searchParams.get('template') ?? '';
    const allIds = Object.keys(TEMPLATES) as TemplateId[];
    const selectedId = isValidTemplateId(requestedTemplate)
      ? requestedTemplate
      : allIds[0];
    const selectedVariant = url.searchParams.get('variant') ?? '';
    const versionParam = Number.parseInt(url.searchParams.get('version') ?? '', 10);
    const requestedVersion = Number.isFinite(versionParam) ? versionParam : null;
    return new Response(
      renderIndexPage(selectedId, selectedVariant, requestedVersion),
      {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
      },
    });
  }

  const match = /^\/preview\/([a-z0-9-]+)$/.exec(url.pathname);
  if (match) {
    const templateId = match[1];
    if (!isValidTemplateId(templateId)) {
      return new Response('Template not found', { status: 404 });
    }
    const def = TEMPLATES[templateId];
    const variantKey = url.searchParams.get('variant') ?? '';
    const variantKeys = Object.keys(def.sampleVariants);
    const activeKey = variantKeys.includes(variantKey) ? variantKey : variantKeys[0];
    const versionParam = Number.parseInt(url.searchParams.get('version') ?? '', 10);
    const activeVersion =
      Number.isFinite(versionParam) && isValidTemplateVersion(templateId, versionParam)
        ? versionParam
        : def.latestVersion;
    const rendered = renderTemplateVersion(
      templateId,
      activeVersion,
      def.sampleVariants[activeKey].params as TemplateParamsMap[typeof templateId]
    );
    return new Response(rendered.html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'SAMEORIGIN',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
      },
    });
  }

  return new Response('Not Found', { status: 404 });
}
