export interface Env {
  SPOTIFY_CLIENT_ID: string;
  SPOTIFY_CLIENT_SECRET: string;
  SPOTIFY_REFRESH_TOKEN: string;
  SPOTIFY_KV: KVNamespace;
  AUTH: {
    fetch(request: Request): Promise<Response>;
    verifySSO(
      token: string,
      appName: string
    ): Promise<{
      valid: boolean;
      user?: {
        id: string;
        email: string;
        role: string;
        displayName?: string | null;
      };
    }>;
  };
  SSO_APP_NAME: string;
  SSO_ORIGIN: string;
  PUBLIC_ORIGIN: string;
  RESEND_FROM: string;
  RESEND_KEY?: string;
  ALERT_EMAIL?: string;
}

const ACCESS_TOKEN_KEY = "spotify:access_token";
const REFRESH_TOKEN_KEY = "spotify:refresh_token";
const REFRESH_META_KEY = "spotify:refresh_token_meta";
const CURRENTLY_PLAYING_CACHE_KEY = "spotify:currently_playing_cache";
const SSO_STATE_PREFIX = "sso:state:";
const SPOTIFY_STATE_PREFIX = "spotify:oauth_state:";
const ADMIN_SESSION_COOKIE = "walter_admin_session";
const ADMIN_SESSION_PREFIX = "walter:admin_session:";
const ADMIN_SESSION_TTL_SECONDS = 1800;
const REFRESH_TOKEN_LIFETIME_DAYS = 180;
const ALERT_THRESHOLD_DAYS = 14;
const ALERT_COOLDOWN_MS = 20 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const OAUTH_STATE_TTL_SECONDS = 600;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

function jsonResponse(
  payload: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  const response = Response.json(payload, { status });
  for (const [key, value] of Object.entries(CORS_HEADERS)) {
    response.headers.set(key, value);
  }
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      response.headers.set(key, value);
    }
  }
  return response;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function htmlResponse(
  html: string,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  const headers: Record<string, string> = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
  };
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      headers[key] = value;
    }
  }
  return new Response(html, {
    status,
    headers,
  });
}

function parseCookie(request: Request, name: string): string | null {
  const cookieHeader = request.headers.get("Cookie");
  if (!cookieHeader) return null;
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    if (key === name) {
      return decodeURIComponent(pair.slice(idx + 1).trim());
    }
  }
  return null;
}

function buildSessionCookie(sid: string, maxAge: number): string {
  return `${ADMIN_SESSION_COOKIE}=${encodeURIComponent(
    sid
  )}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

function formatDateAR(timestamp: number): string {
  return new Date(timestamp).toLocaleString("es-AR", {
    timeZone: "America/Argentina/Buenos_Aires",
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function renderStatusPage(params: {
  title: string;
  heading: string;
  message: string;
  accent?: string;
  detailsHtml?: string;
  linksHtml?: string;
}): string {
  const accent = params.accent ?? "#1db954";
  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(params.title)}</title>
  <style>
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #0b0f14;
      color: #f3f4f6;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      padding: 24px;
    }
    .card {
      max-width: 480px;
      width: 100%;
      background: #141a22;
      border: 1px solid #243040;
      border-top: 4px solid ${accent};
      border-radius: 14px;
      padding: 28px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
    }
    h1 { margin: 0 0 12px; font-size: 1.35rem; }
    p { margin: 0 0 14px; color: #cbd5e1; line-height: 1.5; }
    .details {
      background: #0d1218;
      border: 1px solid #1f2a37;
      border-radius: 8px;
      padding: 12px 14px;
      font-size: 0.9rem;
      color: #e2e8f0;
      margin: 16px 0;
    }
    .links { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 18px; }
    a {
      display: inline-block;
      text-decoration: none;
      padding: 9px 14px;
      border-radius: 8px;
      background: ${accent};
      color: #071015;
      font-weight: 600;
      font-size: 0.9rem;
    }
    a.secondary {
      background: transparent;
      color: #e2e8f0;
      border: 1px solid #334155;
    }
  </style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(params.heading)}</h1>
    <p>${escapeHtml(params.message)}</p>
    ${params.detailsHtml ? `<div class="details">${params.detailsHtml}</div>` : ""}
    ${params.linksHtml ? `<div class="links">${params.linksHtml}</div>` : ""}
  </main>
</body>
</html>`;
}

function safeJsonParse<T>(text: string): T | null {
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

type TokenResult =
  | { ok: true; accessToken: string; fromCache: boolean }
  | { ok: false; status: number; error: string; description: string };

type SpotifyTokenPayload = {
  access_token?: string;
  token_type?: string;
  expires_in?: number;
  refresh_token?: string;
  scope?: string;
  error?: string;
  error_description?: string;
};

type RefreshTokenMeta = {
  issuedAt: number;
  expiresAt: number;
  authorizedBy: string;
  lastAlertSentAt: number | null;
};

type SpotifyOAuthState = {
  userId: string;
  email: string;
  createdAt: number;
};

type AdminSession = {
  userId: string;
  email: string;
  role: string;
  createdAt: number;
};

async function getAdminSession(
  request: Request,
  env: Env
): Promise<AdminSession | null> {
  const sid = parseCookie(request, ADMIN_SESSION_COOKIE);
  if (!sid) return null;
  const raw = await env.SPOTIFY_KV.get(`${ADMIN_SESSION_PREFIX}${sid}`);
  if (!raw) return null;
  const parsed = safeJsonParse<AdminSession>(raw);
  if (!parsed || parsed.role !== "admin") return null;
  return parsed;
}

type CachedCurrentlyPlaying = {
  fetchedAt: number;
  expiresAt: number;
  status: number;
  data: SpotifyResponse | null;
};

type SsoTokenExchangeResponse = {
  access_token?: string;
  refresh_token?: string;
  error?: string;
  message?: string;
};

async function getAccessToken(
  env: Env,
  forceRefresh = false
): Promise<TokenResult> {
  if (!forceRefresh) {
    const cachedToken = await env.SPOTIFY_KV.get(ACCESS_TOKEN_KEY);
    if (cachedToken) {
      console.log(JSON.stringify({ event: "token_cache_hit" }));
      return { ok: true, accessToken: cachedToken, fromCache: true };
    }
  }

  console.log(JSON.stringify({ event: "token_cache_miss", forceRefresh }));

  const kvRefreshToken = await env.SPOTIFY_KV.get(REFRESH_TOKEN_KEY);
  const refreshToken = kvRefreshToken || env.SPOTIFY_REFRESH_TOKEN;

  if (!env.SPOTIFY_CLIENT_ID || !env.SPOTIFY_CLIENT_SECRET || !refreshToken) {
    console.error(
      JSON.stringify({
        event: "missing_credentials",
        hasClientId: Boolean(env.SPOTIFY_CLIENT_ID),
        hasClientSecret: Boolean(env.SPOTIFY_CLIENT_SECRET),
        hasRefreshToken: Boolean(refreshToken),
      })
    );
    return {
      ok: false,
      status: 500,
      error: "missing_credentials",
      description: "Missing required Spotify credentials",
    };
  }

  const res = await fetch("https://accounts.spotify.com/api/token", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${btoa(
        `${env.SPOTIFY_CLIENT_ID}:${env.SPOTIFY_CLIENT_SECRET}`
      )}`,
    },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    }).toString(),
  });

  const rawText = await res.text();
  const parsed = safeJsonParse<SpotifyTokenPayload>(rawText);

  if (!res.ok || !parsed?.access_token) {
    const errorCode = parsed?.error ?? "token_error";
    const errorDescription =
      parsed?.error_description ??
      (rawText
        ? rawText.slice(0, 300)
        : "Failed to refresh Spotify access token");

    console.error(
      JSON.stringify({
        event: "spotify_token_error",
        status: res.status,
        spotifyError: parsed?.error ?? null,
        spotifyErrorDescription:
          parsed?.error_description ?? rawText.slice(0, 300),
        refreshTokenSource: kvRefreshToken ? "kv" : "env",
      })
    );

    return {
      ok: false,
      status: res.status,
      error: errorCode,
      description: errorDescription,
    };
  }

  const expiresIn =
    typeof parsed.expires_in === "number" ? parsed.expires_in : 3600;
  const ttl = Math.max(60, expiresIn - 300);

  await env.SPOTIFY_KV.put(ACCESS_TOKEN_KEY, parsed.access_token, {
    expirationTtl: ttl,
  });

  if (parsed.refresh_token) {
    await env.SPOTIFY_KV.put(REFRESH_TOKEN_KEY, parsed.refresh_token);
  }

  console.log(
    JSON.stringify({
      event: "spotify_token_refreshed",
      expiresIn,
      ttl,
      rotatedRefreshToken: Boolean(parsed.refresh_token),
    })
  );

  return { ok: true, accessToken: parsed.access_token, fromCache: false };
}

type CurrentlyPlayingResult = {
  status: number;
  data: SpotifyResponse | null;
  retryAfterSeconds?: number;
};

async function fetchCurrentlyPlaying(
  accessToken: string
): Promise<CurrentlyPlayingResult> {
  const res = await fetch(
    "https://api.spotify.com/v1/me/player/currently-playing?market=ES",
    {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    }
  );

  const retryAfterHeader = res.headers.get("Retry-After");
  const parsedRetryAfter = retryAfterHeader
    ? Number.parseInt(retryAfterHeader, 10)
    : Number.NaN;
  const retryAfterSeconds = Number.isFinite(parsedRetryAfter)
    ? parsedRetryAfter
    : undefined;

  if (res.status === 204) {
    console.log(
      JSON.stringify({
        event: "spotify_currently_playing",
        status: 204,
        hasItem: false,
        isPlaying: false,
        error: null,
      })
    );
    return { status: 204, data: null };
  }

  const rawText = await res.text();
  const data = safeJsonParse<SpotifyResponse>(rawText);

  if (!data) {
    console.error(
      JSON.stringify({
        event: "spotify_currently_playing_parse_error",
        status: res.status,
        bodyPreview: rawText.slice(0, 300),
      })
    );
    return {
      status: res.status,
      data: {
        error: {
          status: res.status >= 400 ? res.status : 502,
          message: rawText.slice(0, 300) || "Invalid JSON from Spotify API",
        },
      } as SpotifyResponse,
      retryAfterSeconds,
    };
  }

  console.log(
    JSON.stringify({
      event: "spotify_currently_playing",
      status: res.status,
      hasItem: Boolean(data?.item),
      isPlaying: data?.is_playing ?? null,
      error: data?.error ?? null,
      retryAfterSeconds: retryAfterSeconds ?? null,
    })
  );

  return { status: res.status, data, retryAfterSeconds };
}

function computeCacheSeconds(apiRes: CurrentlyPlayingResult): number {
  const { status, data, retryAfterSeconds } = apiRes;

  if (status === 429) {
    return Math.min(120, Math.max(10, retryAfterSeconds ?? 30));
  }

  if (status === 401 || status >= 500 || data?.error) {
    return 0;
  }

  if (status === 204 || !data?.item) {
    return 30;
  }

  if (status === 200) {
    if (!data.is_playing) {
      return 60;
    }
    const durationMs = data.item.duration_ms ?? 0;
    const progressMs = data.progress_ms ?? 0;
    const remainingSec = Math.floor((durationMs - progressMs) / 1000);
    if (remainingSec > 30) {
      return Math.min(60, Math.max(20, Math.floor(remainingSec / 3)));
    }
    if (remainingSec > 5) {
      return Math.max(5, remainingSec - 2);
    }
    return 5;
  }

  return 0;
}

function buildCurrentlyPlayingResponse(
  request: Request,
  status: number,
  data: SpotifyResponse | null,
  cacheHeaders: Record<string, string>
): Response {
  if (data?.error) {
    return jsonResponse(
      { error: data.error },
      data.error.status || status || 500,
      cacheHeaders
    );
  }

  const item = data?.item;
  if (status === 204 || !item) {
    return jsonResponse(
      { error: { status: 404, message: "No music playing" } },
      404,
      cacheHeaders
    );
  }

  const isRaw = request.url.includes("raw");
  if (isRaw) {
    return jsonResponse(data, 200, cacheHeaders);
  }

  const albumImages = item.album?.images ?? [];
  const albumArt =
    albumImages[2]?.url ?? albumImages[1]?.url ?? albumImages[0]?.url ?? "";

  return jsonResponse(
    {
      title: item.name,
      artist: item.artists?.[0]?.name ?? "Unknown Artist",
      album: item.album?.name ?? "",
      albumArt,
      link: item.external_urls?.spotify ?? "",
    },
    200,
    cacheHeaders
  );
}

async function handleAuthLogin(env: Env): Promise<Response> {
  const ssoState = crypto.randomUUID();
  await env.SPOTIFY_KV.put(`${SSO_STATE_PREFIX}${ssoState}`, "1", {
    expirationTtl: OAUTH_STATE_TTL_SECONDS,
  });

  const ssoOrigin = env.SSO_ORIGIN || "https://sso.eze.net.ar";
  const publicOrigin = env.PUBLIC_ORIGIN || "https://walter.eze.net.ar";
  const loginUrl = new URL("/login", ssoOrigin);
  loginUrl.searchParams.set("app", env.SSO_APP_NAME || "spotify");
  loginUrl.searchParams.set("redirect_uri", `${publicOrigin}/auth/sso-callback`);
  loginUrl.searchParams.set("state", ssoState);

  console.log(JSON.stringify({ event: "sso_login_redirect" }));
  return Response.redirect(loginUrl.toString(), 302);
}

async function handleSsoCallback(url: URL, env: Env): Promise<Response> {
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");

  if (!code || !state) {
    return htmlResponse(
      renderStatusPage({
        title: "Error SSO",
        heading: "Faltan parámetros de SSO",
        message: "No se recibió el código o el estado desde Gati Auth.",
        accent: "#ef4444",
        linksHtml: `<a href="/auth/login">Reintentar login</a>`,
      }),
      400
    );
  }

  const stateKey = `${SSO_STATE_PREFIX}${state}`;
  const storedState = await env.SPOTIFY_KV.get(stateKey);
  await env.SPOTIFY_KV.delete(stateKey);

  if (!storedState) {
    console.error(JSON.stringify({ event: "sso_invalid_state" }));
    return htmlResponse(
      renderStatusPage({
        title: "Estado SSO inválido",
        heading: "Estado SSO inválido o expirado",
        message: "La sesión de inicio expiró o ya fue utilizada.",
        accent: "#ef4444",
        linksHtml: `<a href="/auth/login">Iniciar sesión nuevamente</a>`,
      }),
      403
    );
  }

  const publicOrigin = env.PUBLIC_ORIGIN || "https://walter.eze.net.ar";
  const ssoRedirectUri = `${publicOrigin}/auth/sso-callback`;
  const appName = env.SSO_APP_NAME || "spotify";

  const tokenRes = await env.AUTH.fetch(
    new Request("https://auth-2/api/auth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code,
        redirect_uri: ssoRedirectUri,
      }),
    })
  );

  const tokenRaw = await tokenRes.text();
  const tokenData = safeJsonParse<SsoTokenExchangeResponse>(tokenRaw);

  if (!tokenRes.ok || !tokenData?.access_token) {
    console.error(
      JSON.stringify({
        event: "sso_exchange_error",
        status: tokenRes.status,
      })
    );
    return htmlResponse(
      renderStatusPage({
        title: "Error SSO",
        heading: "No se pudo validar la sesión SSO",
        message: "El intercambio de código con Gati Auth falló.",
        accent: "#ef4444",
        linksHtml: `<a href="/auth/login">Reintentar</a>`,
      }),
      403
    );
  }

  const verified = await env.AUTH.verifySSO(tokenData.access_token, appName);
  if (!verified.valid || verified.user?.role !== "admin") {
    console.error(
      JSON.stringify({
        event: "sso_admin_denied",
        valid: verified.valid,
        role: verified.user?.role ?? null,
      })
    );
    return htmlResponse(
      renderStatusPage({
        title: "Acceso denegado",
        heading: "Acceso restringido a administradores",
        message: "Tu cuenta no tiene permisos de administrador para reautorizar Spotify.",
        accent: "#ef4444",
      }),
      403
    );
  }

  const sid = crypto.randomUUID();
  const session: AdminSession = {
    userId: verified.user.id,
    email: verified.user.email,
    role: verified.user.role,
    createdAt: Date.now(),
  };

  await env.SPOTIFY_KV.put(
    `${ADMIN_SESSION_PREFIX}${sid}`,
    JSON.stringify(session),
    { expirationTtl: ADMIN_SESSION_TTL_SECONDS }
  );

  console.log(
    JSON.stringify({
      event: "admin_session_created",
      email: verified.user.email,
    })
  );

  return new Response(null, {
    status: 302,
    headers: {
      Location: `${publicOrigin}/admin`,
      "Set-Cookie": buildSessionCookie(sid, ADMIN_SESSION_TTL_SECONDS),
      "Cache-Control": "no-store",
    },
  });
}

async function handleStartSpotifyOAuth(
  request: Request,
  env: Env
): Promise<Response> {
  const publicOrigin = env.PUBLIC_ORIGIN || "https://walter.eze.net.ar";
  const session = await getAdminSession(request, env);
  if (!session) {
    return Response.redirect(`${publicOrigin}/auth/login`, 303);
  }

  const spotifyState = crypto.randomUUID();
  const oauthStatePayload: SpotifyOAuthState = {
    userId: session.userId,
    email: session.email,
    createdAt: Date.now(),
  };
  await env.SPOTIFY_KV.put(
    `${SPOTIFY_STATE_PREFIX}${spotifyState}`,
    JSON.stringify(oauthStatePayload),
    { expirationTtl: OAUTH_STATE_TTL_SECONDS }
  );

  const authorizeUrl = new URL("https://accounts.spotify.com/authorize");
  authorizeUrl.searchParams.set("client_id", env.SPOTIFY_CLIENT_ID);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("redirect_uri", `${publicOrigin}/auth/callback`);
  authorizeUrl.searchParams.set("scope", "user-read-currently-playing");
  authorizeUrl.searchParams.set("state", spotifyState);
  authorizeUrl.searchParams.set("show_dialog", "true");

  console.log(
    JSON.stringify({
      event: "spotify_authorize_redirect",
      authorizedBy: session.email,
    })
  );
  return Response.redirect(authorizeUrl.toString(), 303);
}

async function handleClearCache(request: Request, env: Env): Promise<Response> {
  const publicOrigin = env.PUBLIC_ORIGIN || "https://walter.eze.net.ar";
  const session = await getAdminSession(request, env);
  if (!session) {
    return Response.redirect(`${publicOrigin}/auth/login`, 303);
  }

  await env.SPOTIFY_KV.delete(CURRENTLY_PLAYING_CACHE_KEY);
  console.log(
    JSON.stringify({
      event: "currently_playing_cache_cleared",
      clearedBy: session.email,
    })
  );
  return Response.redirect(`${publicOrigin}/admin?cache_cleared=1`, 303);
}

async function handleLogout(request: Request, env: Env): Promise<Response> {
  const sid = parseCookie(request, ADMIN_SESSION_COOKIE);
  if (sid) {
    await env.SPOTIFY_KV.delete(`${ADMIN_SESSION_PREFIX}${sid}`);
  }
  console.log(JSON.stringify({ event: "admin_session_logged_out" }));

  return htmlResponse(
    renderStatusPage({
      title: "Sesión cerrada",
      heading: "Sesión cerrada",
      message: "Tu sesión en el panel de Walter se cerró correctamente.",
      accent: "#1db954",
      linksHtml: `<a href="/admin">Volver a ingresar</a>`,
    }),
    200,
    { "Set-Cookie": buildSessionCookie("", 0) }
  );
}

async function handleAdminDashboard(
  request: Request,
  url: URL,
  env: Env
): Promise<Response> {
  const publicOrigin = env.PUBLIC_ORIGIN || "https://walter.eze.net.ar";
  const session = await getAdminSession(request, env);
  if (!session) {
    return Response.redirect(`${publicOrigin}/auth/login`, 302);
  }

  const [rawMeta, cachedAccessToken, kvRefreshToken, rawCache] =
    await Promise.all([
      env.SPOTIFY_KV.get(REFRESH_META_KEY),
      env.SPOTIFY_KV.get(ACCESS_TOKEN_KEY),
      env.SPOTIFY_KV.get(REFRESH_TOKEN_KEY),
      env.SPOTIFY_KV.get(CURRENTLY_PLAYING_CACHE_KEY),
    ]);

  const now = Date.now();
  const meta = rawMeta ? safeJsonParse<RefreshTokenMeta>(rawMeta) : null;
  const cached = rawCache
    ? safeJsonParse<CachedCurrentlyPlaying>(rawCache)
    : null;

  let badgeLabel = "Sin token";
  let badgeColor = "#ef4444";
  let headlineText = "No hay refresh token configurado";
  let subText = "Usá el botón de abajo para autorizar tu cuenta de Spotify.";
  let progressPercent = 0;
  let daysLeft: number | null = null;

  if (meta) {
    daysLeft = Math.ceil((meta.expiresAt - now) / DAY_MS);
    const totalMs = Math.max(1, meta.expiresAt - meta.issuedAt);
    const remainingMs = Math.max(0, meta.expiresAt - now);
    progressPercent = Math.min(100, Math.max(0, Math.round((remainingMs / totalMs) * 100)));

    if (daysLeft <= 0) {
      badgeLabel = "Vencido";
      badgeColor = "#ef4444";
      headlineText = "0 días restantes";
      subText = "El refresh token alcanzó los 180 días. Renovalo para restablecer la API.";
    } else if (daysLeft <= ALERT_THRESHOLD_DAYS) {
      badgeLabel = "Por vencer";
      badgeColor = "#f59e0b";
      headlineText = `${daysLeft} día${daysLeft === 1 ? "" : "s"} restante${daysLeft === 1 ? "" : "s"}`;
      subText = "Falta poco para los 180 días. Conviene renovarlo ahora.";
    } else {
      badgeLabel = "Activo";
      badgeColor = "#1db954";
      headlineText = `${daysLeft} días restantes`;
      subText = `Vigencia estimada de ${REFRESH_TOKEN_LIFETIME_DAYS} días desde la última autorización.`;
    }
  } else if (kvRefreshToken || env.SPOTIFY_REFRESH_TOKEN) {
    badgeLabel = "Sin fecha registrada";
    badgeColor = "#f59e0b";
    headlineText = "Sin metadata en KV";
    subText = "Hay un token cargado, pero no se autorizó todavía desde este panel.";
  }

  const refreshSourceLabel = kvRefreshToken
    ? "Cloudflare KV"
    : env.SPOTIFY_REFRESH_TOKEN
    ? "Secret env (legacy)"
    : "No configurado";

  let cacheSummary = "Vacía o expirada";
  if (cached && now < cached.expiresAt) {
    const ttlLeft = Math.max(1, Math.ceil((cached.expiresAt - now) / 1000));
    if (cached.status === 200 && cached.data?.item?.name) {
      const artistName =
        cached.data.item.artists?.[0]?.name ?? "Artista desconocido";
      const playState = cached.data.is_playing ? "Reproduciendo" : "En pausa";
      cacheSummary = `${playState}: ${artistName} — ${cached.data.item.name} (${ttlLeft}s restantes)`;
    } else if (cached.status === 204 || !cached.data?.item) {
      cacheSummary = `Sin música sonando (${ttlLeft}s restantes)`;
    } else {
      cacheSummary = `HTTP ${cached.status} (${ttlLeft}s restantes)`;
    }
  }

  let bannerHtml = "";
  if (url.searchParams.get("updated") === "1") {
    bannerHtml = `<div class="banner success">Tokens de Spotify actualizados por 180 días.</div>`;
  } else if (url.searchParams.get("cache_cleared") === "1") {
    bannerHtml = `<div class="banner success">Caché de reproducción limpiada.</div>`;
  }

  const issuedLabel = meta ? formatDateAR(meta.issuedAt) : "—";
  const expiresLabel = meta ? formatDateAR(meta.expiresAt) : "—";
  const authorizedByLabel = meta?.authorizedBy ?? "—";
  const accessTokenLabel = cachedAccessToken
    ? "Activo en caché KV"
    : "Sin cachear (se pedirá en la próxima consulta)";

  const html = `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Walter — Panel Admin</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background: #0b0f14;
      color: #f3f4f6;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      padding: 32px 16px;
    }
    .container {
      max-width: 680px;
      margin: 0 auto;
    }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 20px;
      flex-wrap: wrap;
    }
    .brand {
      font-size: 1.15rem;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    .brand span { color: #1db954; }
    .user-chip {
      font-size: 0.85rem;
      color: #94a3b8;
      background: #141a22;
      border: 1px solid #243040;
      padding: 6px 12px;
      border-radius: 999px;
    }
    .banner {
      padding: 12px 16px;
      border-radius: 10px;
      margin-bottom: 16px;
      font-size: 0.92rem;
      font-weight: 500;
    }
    .banner.success {
      background: rgba(29, 185, 84, 0.14);
      border: 1px solid rgba(29, 185, 84, 0.45);
      color: #86efac;
    }
    .card {
      background: #141a22;
      border: 1px solid #243040;
      border-radius: 16px;
      padding: 24px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35);
    }
    .status-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 8px;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 5px 12px;
      border-radius: 999px;
      font-size: 0.82rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid ${badgeColor};
      color: ${badgeColor};
    }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: ${badgeColor};
    }
    h1 {
      margin: 8px 0 6px;
      font-size: 2rem;
      letter-spacing: -0.02em;
    }
    .subtitle {
      margin: 0 0 18px;
      color: #94a3b8;
      font-size: 0.95rem;
      line-height: 1.45;
    }
    .progress-track {
      height: 10px;
      width: 100%;
      background: #0d1218;
      border: 1px solid #1f2a37;
      border-radius: 999px;
      overflow: hidden;
      margin-bottom: 24px;
    }
    .progress-fill {
      height: 100%;
      width: ${progressPercent}%;
      background: ${badgeColor};
      transition: width 0.3s ease;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
      margin-bottom: 24px;
    }
    .meta-item {
      background: #0d1218;
      border: 1px solid #1f2a37;
      border-radius: 10px;
      padding: 12px 14px;
    }
    .meta-label {
      font-size: 0.75rem;
      color: #64748b;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 4px;
    }
    .meta-value {
      font-size: 0.92rem;
      color: #e2e8f0;
      word-break: break-word;
      line-height: 1.4;
    }
    .cta-form { margin: 0 0 14px; }
    .cta {
      width: 100%;
      padding: 15px 20px;
      border: none;
      border-radius: 12px;
      background: #1db954;
      color: #04130a;
      font-size: 1.02rem;
      font-weight: 800;
      cursor: pointer;
      transition: transform 0.12s ease, filter 0.12s ease;
    }
    .cta:hover { filter: brightness(1.08); transform: translateY(-1px); }
    .cta:active { transform: translateY(0); }
    .actions {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      align-items: center;
      margin-top: 10px;
    }
    .actions form { margin: 0; }
    .btn-secondary {
      display: inline-block;
      padding: 9px 14px;
      border-radius: 9px;
      background: transparent;
      color: #cbd5e1;
      border: 1px solid #334155;
      font-size: 0.88rem;
      font-weight: 600;
      text-decoration: none;
      cursor: pointer;
    }
    .btn-secondary:hover { border-color: #64748b; color: #f8fafc; }
    .spacer { flex: 1; }
  </style>
</head>
<body>
  <div class="container">
    <header class="header">
      <div class="brand">walter<span>.eze.net.ar</span> / admin</div>
      <div class="user-chip">${escapeHtml(session.email)}</div>
    </header>

    ${bannerHtml}

    <section class="card">
      <div class="status-row">
        <span class="badge"><span class="dot"></span>${escapeHtml(badgeLabel)}</span>
        <span style="font-size:0.82rem;color:#64748b;">${progressPercent}% de vigencia</span>
      </div>

      <h1>${escapeHtml(headlineText)}</h1>
      <p class="subtitle">${escapeHtml(subText)}</p>

      <div class="progress-track">
        <div class="progress-fill"></div>
      </div>

      <div class="grid">
        <div class="meta-item">
          <div class="meta-label">Refresh token creado</div>
          <div class="meta-value">${escapeHtml(issuedLabel)}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Vencimiento estimado</div>
          <div class="meta-value">${escapeHtml(expiresLabel)}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Autorizado por</div>
          <div class="meta-value">${escapeHtml(authorizedByLabel)}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Fuente del refresh token</div>
          <div class="meta-value">${escapeHtml(refreshSourceLabel)}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Access token</div>
          <div class="meta-value">${escapeHtml(accessTokenLabel)}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Caché de reproducción</div>
          <div class="meta-value">${escapeHtml(cacheSummary)}</div>
        </div>
      </div>

      <form class="cta-form" method="POST" action="/auth/spotify">
        <button type="submit" class="cta">Renovar tokens en Spotify</button>
      </form>

      <div class="actions">
        <form method="POST" action="/admin/clear-cache">
          <button type="submit" class="btn-secondary">Limpiar caché</button>
        </form>
        <a class="btn-secondary" href="/" target="_blank" rel="noopener">Ver /</a>
        <a class="btn-secondary" href="/raw" target="_blank" rel="noopener">Ver /raw</a>
        <div class="spacer"></div>
        <form method="POST" action="/auth/logout">
          <button type="submit" class="btn-secondary">Cerrar sesión</button>
        </form>
      </div>
    </section>
  </div>
</body>
</html>`;

  return htmlResponse(html, 200);
}

async function handleSpotifyCallback(url: URL, env: Env): Promise<Response> {
  const oauthError = url.searchParams.get("error");
  if (oauthError) {
    console.error(
      JSON.stringify({ event: "spotify_oauth_denied", error: oauthError })
    );
    return htmlResponse(
      renderStatusPage({
        title: "Autorización cancelada",
        heading: "Spotify rechazó la autorización",
        message: `Error recibido: ${oauthError}`,
        accent: "#ef4444",
        linksHtml: `<a href="/auth/login">Reintentar</a>`,
      }),
      400
    );
  }

  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");

  if (!code || !state) {
    return htmlResponse(
      renderStatusPage({
        title: "Parámetros faltantes",
        heading: "Faltan parámetros de Spotify",
        message: "No se recibió el código o el estado de autorización.",
        accent: "#ef4444",
        linksHtml: `<a href="/auth/login">Iniciar desde /auth/login</a>`,
      }),
      400
    );
  }

  const stateKey = `${SPOTIFY_STATE_PREFIX}${state}`;
  const rawState = await env.SPOTIFY_KV.get(stateKey);
  await env.SPOTIFY_KV.delete(stateKey);

  const stateData = rawState
    ? safeJsonParse<SpotifyOAuthState>(rawState)
    : null;
  if (!stateData) {
    console.error(JSON.stringify({ event: "spotify_oauth_invalid_state" }));
    return htmlResponse(
      renderStatusPage({
        title: "Estado inválido",
        heading: "Estado de autorización inválido o expirado",
        message: "Iniciá sesión nuevamente desde /auth/login.",
        accent: "#ef4444",
        linksHtml: `<a href="/auth/login">Ir a /auth/login</a>`,
      }),
      403
    );
  }

  const publicOrigin = env.PUBLIC_ORIGIN || "https://walter.eze.net.ar";
  const redirectUri = `${publicOrigin}/auth/callback`;

  const res = await fetch("https://accounts.spotify.com/api/token", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${btoa(
        `${env.SPOTIFY_CLIENT_ID}:${env.SPOTIFY_CLIENT_SECRET}`
      )}`,
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
    }).toString(),
  });

  const rawText = await res.text();
  const parsed = safeJsonParse<SpotifyTokenPayload>(rawText);

  if (!res.ok || !parsed?.access_token || !parsed?.refresh_token) {
    console.error(
      JSON.stringify({
        event: "spotify_oauth_exchange_error",
        status: res.status,
        spotifyError: parsed?.error ?? null,
        spotifyErrorDescription: parsed?.error_description ?? null,
      })
    );
    return htmlResponse(
      renderStatusPage({
        title: "Error al intercambiar token",
        heading: "Spotify no devolvió los tokens esperados",
        message:
          parsed?.error_description ??
          parsed?.error ??
          `HTTP ${res.status} al intercambiar el código.`,
        accent: "#ef4444",
        linksHtml: `<a href="/auth/login">Reintentar</a>`,
      }),
      502
    );
  }

  const now = Date.now();
  const expiresIn =
    typeof parsed.expires_in === "number" ? parsed.expires_in : 3600;
  const accessTtl = Math.max(60, expiresIn - 300);
  const refreshExpiresAt = now + REFRESH_TOKEN_LIFETIME_DAYS * DAY_MS;

  const meta: RefreshTokenMeta = {
    issuedAt: now,
    expiresAt: refreshExpiresAt,
    authorizedBy: stateData.email,
    lastAlertSentAt: null,
  };

  await Promise.all([
    env.SPOTIFY_KV.put(ACCESS_TOKEN_KEY, parsed.access_token, {
      expirationTtl: accessTtl,
    }),
    env.SPOTIFY_KV.put(REFRESH_TOKEN_KEY, parsed.refresh_token),
    env.SPOTIFY_KV.put(REFRESH_META_KEY, JSON.stringify(meta)),
    env.SPOTIFY_KV.delete(CURRENTLY_PLAYING_CACHE_KEY),
  ]);

  console.log(
    JSON.stringify({
      event: "spotify_oauth_reauthorized",
      authorizedBy: stateData.email,
      expiresAt: refreshExpiresAt,
      accessTtl,
    })
  );

  return Response.redirect(`${publicOrigin}/admin?updated=1`, 302);
}

type AlertReason = "expiring" | "expired" | "revoked";

async function sendAlertEmail(
  env: Env,
  params: {
    reason: AlertReason;
    daysLeft: number | null;
    expiresAt: number | null;
  }
): Promise<boolean> {
  if (!env.RESEND_KEY || !env.ALERT_EMAIL) {
    console.log(
      JSON.stringify({
        event: "cron_alert_missing_email_config",
        hasResendKey: Boolean(env.RESEND_KEY),
        hasAlertEmail: Boolean(env.ALERT_EMAIL),
      })
    );
    return false;
  }

  const publicOrigin = env.PUBLIC_ORIGIN || "https://walter.eze.net.ar";
  const loginLink = `${publicOrigin}/admin`;
  const expiryLabel = params.expiresAt
    ? new Date(params.expiresAt).toLocaleDateString("es-AR", {
        timeZone: "America/Argentina/Buenos_Aires",
        year: "numeric",
        month: "long",
        day: "numeric",
      })
    : "desconocida";

  let subject = "Acción requerida: renová el token de Spotify";
  let headline = "El token de Spotify necesita renovación";
  let detail =
    "El refresh token de Spotify necesita ser reautorizado para que ezegatica.com siga mostrando lo que estás escuchando.";

  if (params.reason === "revoked") {
    subject = "Alerta: refresh token de Spotify revocado";
    headline = "El refresh token fue revocado (invalid_grant)";
    detail =
      "Spotify rechazó el refresh token actual con <code>invalid_grant</code>. Entrá al link para generar un nuevo par de tokens.";
  } else if (params.reason === "expired") {
    subject = "Alerta: el token de Spotify venció";
    headline = "El refresh token de Spotify llegó a los 180 días";
    detail = `Fecha de vencimiento estimada: <strong>${escapeHtml(
      expiryLabel
    )}</strong>. Entrá al link para renovar ambos tokens.`;
  } else if (params.reason === "expiring") {
    subject = `Recordatorio: el token de Spotify vence en ${params.daysLeft} día(s)`;
    headline = `El refresh token vence en ${params.daysLeft} día(s)`;
    detail = `Fecha de vencimiento estimada: <strong>${escapeHtml(
      expiryLabel
    )}</strong>. Entrá al link antes del vencimiento para evitar interrupciones.`;
  }

  const html = `<!doctype html>
<html lang="es">
<body style="font-family: system-ui, -apple-system, sans-serif; background:#0b0f14; color:#f3f4f6; padding:24px;">
  <div style="max-width:520px; margin:0 auto; background:#141a22; border:1px solid #243040; border-top:4px solid #1db954; border-radius:12px; padding:24px;">
    <h2 style="margin:0 0 12px; color:#f8fafc;">${escapeHtml(headline)}</h2>
    <p style="margin:0 0 18px; color:#cbd5e1; line-height:1.5;">${detail}</p>
    <p style="margin:0 0 20px;">
      <a href="${escapeHtml(loginLink)}" style="display:inline-block; background:#1db954; color:#071015; text-decoration:none; font-weight:700; padding:10px 18px; border-radius:8px;">
        Revalidar Spotify ahora
      </a>
    </p>
    <p style="margin:0; font-size:12px; color:#94a3b8;">
      O abrí directamente: <a href="${escapeHtml(loginLink)}" style="color:#4ade80;">${escapeHtml(loginLink)}</a>
    </p>
  </div>
</body>
</html>`;

  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.RESEND_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: env.RESEND_FROM || "Alertas Sistemas: spotify <alerts@robot.ezegatica.com>",
      to: env.ALERT_EMAIL,
      subject,
      html,
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    console.error(
      JSON.stringify({
        event: "cron_alert_send_failed",
        status: res.status,
        bodyPreview: errText.slice(0, 300),
      })
    );
    return false;
  }

  return true;
}

export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx: ExecutionContext
  ): Promise<Response> {
    if (request.method === "OPTIONS") {
      return this.handleOptions(request);
    }

    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "GET" && pathname === "/admin") {
      return handleAdminDashboard(request, url, env);
    }

    if (request.method === "POST" && pathname === "/admin/clear-cache") {
      return handleClearCache(request, env);
    }

    if (request.method === "GET" && pathname === "/auth/login") {
      return handleAuthLogin(env);
    }

    if (request.method === "GET" && pathname === "/auth/sso-callback") {
      return handleSsoCallback(url, env);
    }

    if (request.method === "POST" && pathname === "/auth/spotify") {
      return handleStartSpotifyOAuth(request, env);
    }

    if (request.method === "GET" && pathname === "/auth/callback") {
      return handleSpotifyCallback(url, env);
    }

    if (request.method === "POST" && pathname === "/auth/logout") {
      return handleLogout(request, env);
    }

    const now = Date.now();
    const rawCache = await env.SPOTIFY_KV.get(CURRENTLY_PLAYING_CACHE_KEY);
    const cached = rawCache
      ? safeJsonParse<CachedCurrentlyPlaying>(rawCache)
      : null;

    if (cached && now < cached.expiresAt) {
      const remainingCacheSeconds = Math.max(
        1,
        Math.ceil((cached.expiresAt - now) / 1000)
      );
      let payload = cached.data;

      if (
        cached.status === 200 &&
        payload?.item &&
        payload.is_playing &&
        typeof payload.progress_ms === "number"
      ) {
        const elapsedMs = Math.max(0, now - cached.fetchedAt);
        const durationMs = payload.item.duration_ms;
        const interpolated = payload.progress_ms + elapsedMs;
        payload = {
          ...payload,
          progress_ms:
            typeof durationMs === "number"
              ? Math.min(durationMs, interpolated)
              : interpolated,
        };
      }

      console.log(
        JSON.stringify({
          event: "currently_playing_cache_hit",
          remainingCacheSeconds,
          status: cached.status,
        })
      );

      return buildCurrentlyPlayingResponse(request, cached.status, payload, {
        "X-Cache": "HIT",
        "X-Cache-TTL": String(remainingCacheSeconds),
        "Cache-Control": `public, max-age=${remainingCacheSeconds}`,
      });
    }

    const tokenRes = await getAccessToken(env, false);
    if (!tokenRes.ok) {
      return jsonResponse(
        {
          error: {
            status: tokenRes.status,
            message: tokenRes.description,
            code: tokenRes.error,
          },
        },
        tokenRes.status >= 400 ? tokenRes.status : 502,
        { "X-Cache": "MISS", "Cache-Control": "no-store" }
      );
    }

    let apiRes = await fetchCurrentlyPlaying(tokenRes.accessToken);

    if (apiRes.status === 401 && tokenRes.fromCache) {
      console.log(JSON.stringify({ event: "cached_token_rejected_retrying" }));
      await env.SPOTIFY_KV.delete(ACCESS_TOKEN_KEY);

      const retryTokenRes = await getAccessToken(env, true);
      if (!retryTokenRes.ok) {
        return jsonResponse(
          {
            error: {
              status: retryTokenRes.status,
              message: retryTokenRes.description,
              code: retryTokenRes.error,
            },
          },
          retryTokenRes.status >= 400 ? retryTokenRes.status : 502,
          { "X-Cache": "MISS", "Cache-Control": "no-store" }
        );
      }

      apiRes = await fetchCurrentlyPlaying(retryTokenRes.accessToken);
    }

    const cacheSeconds = computeCacheSeconds(apiRes);
    const cacheHeaders: Record<string, string> = { "X-Cache": "MISS" };

    if (cacheSeconds > 0) {
      const fetchNow = Date.now();
      const cacheEntry: CachedCurrentlyPlaying = {
        fetchedAt: fetchNow,
        expiresAt: fetchNow + cacheSeconds * 1000,
        status: apiRes.status,
        data: apiRes.data,
      };
      await env.SPOTIFY_KV.put(
        CURRENTLY_PLAYING_CACHE_KEY,
        JSON.stringify(cacheEntry),
        { expirationTtl: Math.max(60, cacheSeconds) }
      );
      cacheHeaders["X-Cache-TTL"] = String(cacheSeconds);
      cacheHeaders["Cache-Control"] = `public, max-age=${cacheSeconds}`;
    } else {
      cacheHeaders["Cache-Control"] = "no-store";
    }

    return buildCurrentlyPlayingResponse(
      request,
      apiRes.status,
      apiRes.data,
      cacheHeaders
    );
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    _ctx: ExecutionContext
  ): Promise<void> {
    const now = Date.now();
    const rawMeta = await env.SPOTIFY_KV.get(REFRESH_META_KEY);
    const meta = rawMeta ? safeJsonParse<RefreshTokenMeta>(rawMeta) : null;

    let reason: AlertReason | null = null;
    let daysLeft: number | null = null;

    if (meta) {
      daysLeft = Math.ceil((meta.expiresAt - now) / DAY_MS);
      if (daysLeft <= 0) {
        reason = "expired";
      } else if (daysLeft <= ALERT_THRESHOLD_DAYS) {
        reason = "expiring";
      }
    }

    if (!reason) {
      const tokenCheck = await getAccessToken(env, false);
      if (!tokenCheck.ok && tokenCheck.error === "invalid_grant") {
        reason = "revoked";
      } else if (!meta && tokenCheck.ok) {
        console.log(JSON.stringify({ event: "cron_ok_no_meta" }));
        return;
      } else if (tokenCheck.ok) {
        console.log(JSON.stringify({ event: "cron_ok", daysLeft }));
        return;
      } else {
        console.error(
          JSON.stringify({
            event: "cron_token_check_non_fatal_error",
            error: tokenCheck.error,
            status: tokenCheck.status,
          })
        );
        return;
      }
    }

    if (meta?.lastAlertSentAt && now - meta.lastAlertSentAt < ALERT_COOLDOWN_MS) {
      console.log(
        JSON.stringify({
          event: "cron_alert_cooldown",
          reason,
          daysLeft,
        })
      );
      return;
    }

    const sent = await sendAlertEmail(env, {
      reason,
      daysLeft,
      expiresAt: meta?.expiresAt ?? null,
    });

    if (sent) {
      if (meta) {
        await env.SPOTIFY_KV.put(
          REFRESH_META_KEY,
          JSON.stringify({ ...meta, lastAlertSentAt: now })
        );
      }
      console.log(
        JSON.stringify({
          event: "cron_alert_sent",
          reason,
          daysLeft,
        })
      );
    }
  },

  async handleOptions(request: Request): Promise<Response> {
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET,HEAD,POST,OPTIONS",
      "Access-Control-Max-Age": "86400",
    };
    if (
      request.headers.get("Origin") !== null &&
      request.headers.get("Access-Control-Request-Method") !== null &&
      request.headers.get("Access-Control-Request-Headers") !== null
    ) {
      return new Response(null, {
        headers: {
          ...corsHeaders,
          "Access-Control-Allow-Headers": request.headers.get(
            "Access-Control-Request-Headers"
          ) as string,
        },
      });
    } else {
      return new Response(null, {
        headers: {
          Allow: "GET, HEAD, POST, OPTIONS",
        },
      });
    }
  },
};

type SpotifyResponse = {
  timestamp?: number;
  is_playing?: boolean;
  context?: {
    external_urls: {
      spotify: string;
    };
    href: string;
    type: string;
    uri: string;
  };
  progress_ms?: number;
  item?: {
    album?: {
      album_group?: string;
      album_type?: string;
      artists?: {
        external_urls: {
          spotify: string;
        };
        href: string;
        id: string;
        name: string;
        type: string;
        uri: string;
      }[];
      external_urls?: {
        spotify: string;
      };
      href?: string;
      id?: string;
      images?: {
        height: number;
        url: string;
        width: number;
      }[];
      is_playable?: boolean;
      name?: string;
      release_date?: string;
      release_date_precision?: string;
      total_tracks?: number;
      type?: string;
      uri?: string;
    };
    artists?: {
      external_urls: {
        spotify: string;
      };
      href: string;
      id: string;
      name: string;
      type: string;
      uri: string;
    }[];
    disc_number?: number;
    duration_ms?: number;
    explicit?: boolean;
    external_ids?: {
      isrc: string;
    };
    external_urls?: {
      spotify: string;
    };
    href?: string;
    id?: string;
    is_local?: boolean;
    is_playable?: boolean;
    name?: string;
    popularity?: number;
    preview_url?: string | null;
    track_number?: number;
    type?: string;
    uri?: string;
  };
  error?: {
    status: number;
    message: string;
    error?: unknown;
  };
};
