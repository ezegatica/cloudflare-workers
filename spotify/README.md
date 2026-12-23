# `spotify` (`walter.eze.net.ar`)

Cloudflare Worker que expone el track actual de Spotify para `ezegatica.com` y `ezegatica.com/spotify`, con caché en KV, panel `/admin` protegido por Gati Auth SSO y alertas diarias de vencimiento enviadas vía `mailer`.

---

## 1. Endpoints

| Ruta | Auth | Descripción |
| :--- | :--- | :--- |
| `GET /` | Pública (CORS `*`) | Track formateado (`{ title, artist, album, albumArt, link }`) para `ezegatica.com`. |
| `GET /raw` | Pública (CORS `*`) | Payload crudo de `/v1/me/player/currently-playing` para `ezegatica.com/spotify`. |
| `GET /admin` | Cookie SSO admin | Mini-dashboard con estado del `refresh_token`, fecha de creación, vencimiento estimado (180 días), caché actual y CTA para renovar tokens. |
| `POST /admin/clear-cache` | Cookie SSO admin | Limpia `spotify:currently_playing_cache` en KV. |
| `GET /auth/login` | Pública | Inicia login OAuth contra Gati Auth (`app=spotify`, admin-only) con `state` CSRF en KV. |
| `GET /auth/sso-callback` | Callback SSO | Valida `state`, intercambia `code` en `env.AUTH`, verifica `role === 'admin'`, crea sesión `walter_admin_session` (`HttpOnly; Secure; SameSite=Lax`, 30 min) y redirige a `/admin`. |
| `POST /auth/spotify` | Cookie SSO admin | Inicia el flujo OAuth en `accounts.spotify.com/authorize` (`scope: user-read-currently-playing`, `show_dialog: true`). |
| `GET /auth/callback` | `state` CSRF en KV | Intercambia el `code` de Spotify por `access_token` + `refresh_token`, persiste ambos + metadata (180 días) en KV y redirige a `/admin?updated=1`. |
| `POST /auth/logout` | Cookie SSO admin | Elimina la sesión en KV y borra la cookie. |

---

## 2. Caché en Cloudflare KV (`SPOTIFY_KV`)

Namespace: `a9114329d84e4341953de7c6ff23481e`

- **`spotify:access_token`**: guardado con TTL `expires_in - 300s` (mínimo 60s). Si Spotify responde `401`, invalida la clave, refresca una vez y reintenta.
- **`spotify:refresh_token`**: soporta rotación automática (si Spotify devuelve un nuevo refresh token al refrescar, se actualiza en KV y tiene prioridad sobre el secret `env.SPOTIFY_REFRESH_TOKEN`).
- **`spotify:refresh_token_meta`**: `{ issuedAt, expiresAt, authorizedBy, lastAlertSentAt }` para el panel `/admin` y el cron diario.
- **`spotify:currently_playing_cache`**: caché dinámica con headers `X-Cache: HIT|MISS`, `X-Cache-TTL` y `Cache-Control: public, max-age=...`:
  - Reproduciendo (`>30s` restantes): `clamp(20s, 60s, floor(restante / 3))`.
  - Cerca del final: `5s–28s`.
  - En pausa: `60s`.
  - Sin música (`204`): `30s`.
  - Rate limit (`429`): respeta `Retry-After` (`10s–120s`).
  - Errores `401`/`5xx`: no se cachean (`no-store`).
  - En cada `HIT` con música sonando, interpola `progress_ms` sumando el tiempo transcurrido desde `fetchedAt`.

---

## 3. Cron Diario de Alertas (`0 12 * * *`)

Corre todos los días a las **12:00 UTC (09:00 ART)**:
- Avisa si faltan **14 días o menos** para los 180 días (`expiring`), si ya venció (`expired`), o si Spotify devolvió `invalid_grant` (`revoked`).
- Envía el mail vía **`env.MAILER.send(...)`** usando el template pinneado `spotify-token-alert` **`v1`** y sender `alerts-spotify`, con link directo a `https://walter.eze.net.ar/admin` y cooldown de 20 h.

---

## 4. Bindings, Secrets y Redirect URIs

### Bindings (`wrangler.toml`)
- `env.SPOTIFY_KV` → KV `spotify-tokens`
- `env.AUTH` → Worker `auth-2`
- `env.MAILER` → Worker `mailer`
- `[observability]` y `[observability.traces]` habilitados

### Secrets
- `SPOTIFY_CLIENT_ID`
- `SPOTIFY_CLIENT_SECRET`
- `SPOTIFY_REFRESH_TOKEN` (fallback legacy si `spotify:refresh_token` no existe en KV)
- `ALERT_EMAIL` (casilla destino de alertas, configurada como secret)

### Redirect URIs registrados
- **Spotify Developer Dashboard:** `https://walter.eze.net.ar/auth/callback`
- **Gati Auth (app `spotify`, `adminOnly: true`):** `https://walter.eze.net.ar/auth/sso-callback`

### Comandos
```powershell
cd d:\Git\cloudflare-workers\spotify
npx tsc --noEmit
npm run deploy
```
