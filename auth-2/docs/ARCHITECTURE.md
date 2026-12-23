# Arquitectura del Ecosistema Gati SSO

## 1. Visión General

El sistema de autenticación está dividido en 3 capas desacopladas diseñadas para operar **100% dentro de los Free Tiers** de Cloudflare, Vercel y Resend:

| Componente | Ubicación | Tecnología | Rol |
| :--- | :--- | :--- | :--- |
| **Backend SSO (`auth-2`)** | `d:\Git\cloudflare-workers\auth-2` | Cloudflare Worker + D1 (`user-sso`) + KV (`USERS_KV`) + Service Binding (`env.MAILER`) | Emisión/rotación de tokens, OAuth2 PKCE, Passkeys WebAuthn, TOTP 2FA, Google OAuth, gestión de apps y usuarios, gateway admin de emails y webhook de Resend, Cron diario |
| **Frontend SSO (`auth-ui`)** | `d:\Git\cloudflare-workers\auth-ui` | React 19 + Vite + Tailwind + Workers Static Assets + Service Binding (`env.AUTH`) | Pantallas de Login, Registro, Verificación de Email, Recuperación de Contraseña y **Centro de Cuentas (`/account`)** |
| **Librería SDK (`@gati/auth`)** | `d:\Git\gati` | TypeScript + `tsup` (ESM/CJS) + `jose` | Cliente universal (`@gati/auth`), React hooks (`@gati/auth/react`) y helpers Next.js (`@gati/auth/nextjs`) |
| **Primer Cliente (`dashboard`)** | `d:\Git\dashboard` | Next.js 15 + React 19 + Prisma 6 | Panel de control admin con CRUD dinámico de apps (`/dashboard/apps`) y usuarios (`/dashboard/users`) |

---

## 2. Flujo de Autenticación (`Authorization Code + PKCE S256 + JWKS`)

1. La app cliente (`@gati/auth`) genera un `code_verifier`, su `code_challenge` (`SHA-256` base64url) y un `state` aleatorio, y redirige a `auth-ui` (`/login?app=<id>&redirect_uri=...&code_challenge=...&state=...`).
2. `auth-ui` consulta `GET /api/apps/:id` para aplicar el tema de la app (`title`, `backgroundColor`, `logoUrl`, `adminOnly`).
3. Si el usuario ya tiene cookie `sso_session` válida (`GET /api/auth/session`), `auth-2` emite directamente un `auth_code` de 60 segundos y redirige sin pedir credenciales.
4. Si no tiene sesión, puede ingresar por:
   - **Email + Contraseña** (requiere `email_verified = 1`, soporta paso opcional de **2FA TOTP** o código de recuperación).
   - **Google OAuth** (`/api/auth/google` -> `/api/auth/google/callback`, vinculando automáticamente cuentas existentes con el mismo email verificado).
   - **Passkeys / WebAuthn** (`/api/auth/passkey/login/*`, pure WebCrypto ES256/RS256).
5. La app cliente intercambia el `code` + `code_verifier` en `POST /api/auth/token` por:
   - `access_token` JWT (`RS256`, **15 minutos** de vida, verificado localmente por cualquier app vía `GET /.well-known/jwks.json`).
   - `refresh_token` opaco (**90 días**, guardado en D1 `tokens` con rotación en cada uso).

---

## 3. Base de Datos D1 (`user-sso`) y Limpieza Automática

### Tablas principales
- `users`: `id`, `email`, `password` (bcrypt), `google_id`, `google_picture`, `role` (`admin` | `user`), `email_verified`, `display_name`, `avatar_type` (`emoji` | `gravatar` | `google`), `avatar_value`, `totp_secret_enc` (AES-256-GCM), `totp_enabled`, `totp_recovery_codes` (SHA-256).
- `apps`: Registro dinámico de aplicaciones (`id`, `title`, `redirect_url`, `allowed_redirect_urls`, `background_color`, `logo_url`, `admin_only`, `is_active`).
- `tokens`: Sesiones `sso_session` y `refresh` tokens (`jti`, `user_id`, `expires_at`, `revoked`, `type`, `user_agent`).
- `auth_codes`: Códigos efímeros (60s, SHA-256) con `code_challenge` PKCE.
- `email_tokens`: Tokens de un solo uso (SHA-256) para `verify_email` (24h) y `reset_password` (1h).
- `passkeys`: Credenciales WebAuthn (`id`, `user_id`, `public_key` SPKI+alg, `counter`, `device_type`, `backed_up`, `transports`, `name`).

### Cron Trigger Diario (`0 4 * * *`)
El handler `scheduled()` en `auth-2/src/cron.ts` elimina diariamente filas vencidas o revocadas en `tokens`, `auth_codes` y `email_tokens`. Probar localmente:
```powershell
curl "http://localhost:8787/__scheduled?cron=0+4+*+*+*"
```

---

## 4. Desarrollo Local vs. Remoto (`--local` vs `--remote`)

> **Importante**: `wrangler dev` corre por defecto contra **SQLite local** en `.wrangler/state/v3/d1/`, **NO** contra tu D1 remoto de Cloudflare.

### Comandos útiles para D1 local (`d:\Git\cloudflare-workers\auth-2`)
```powershell
# Aplicar migraciones en local
npx wrangler d1 migrations apply user-sso --local

# Ver usuarios locales
npx wrangler d1 execute user-sso --local --command "SELECT id, email, role, email_verified FROM users;"

# Promover un usuario local a admin
npx wrangler d1 execute user-sso --local --command "UPDATE users SET role = 'admin', email_verified = 1 WHERE email = 'tu@email.com';"
```

### Levantar el stack completo en local
1. `d:\Git\cloudflare-workers\auth-2`: `npm run dev` (`http://localhost:8787`)
2. `d:\Git\cloudflare-workers\auth-ui`: `npm run dev` (`http://localhost:5173`, proxea `/api/*` al 8787)
3. `d:\Git\dashboard`: `npm run dev` (`http://localhost:3000`)

---

## 5. Presupuesto Free Tier

- **Cloudflare Workers & Static Assets**: 100.000 requests/día a Workers + requests de assets estáticos ilimitados (gratis).
- **Cloudflare D1**: 5M lecturas/día + 100k escrituras/día + 5 GB.
- **Cloudflare KV**: 100k lecturas/día + 1.000 escrituras/día (usado solo para estados efímeros OAuth/MFA/WebAuthn y hashes de refresh tokens).
- **Cloudflare Cron Triggers**: Hasta 5 crons gratis por cuenta (1 en `healthy`, 1 en `auth-2`).
- **Passkeys (WebAuthn) y 2FA (TOTP)**: **\$0** (implementados 100% con WebCrypto nativo y D1).
- **Resend Free Tier**: 3.000 emails/mes (100/día), con rate-limit de 60s en KV por usuario/acción.

---

## 6. Integración con `mailer` (Emails Centralizados)

`auth-2` no contiene `RESEND_KEY` ni templates HTML; delega todos los envíos al Worker privado **`mailer`** (`d:\Git\cloudflare-workers\mailer\README.md`) mediante el Service Binding `env.MAILER` (pinneando `templateVersion: 1`).

- **Gateway admin para `dashboard` (`/api/admin/emails/*`):** protegido con `authenticateRequest(..., { requireAdmin: true })` para mantener `mailer` sin URL pública.
- **Webhook de Resend (`POST /api/webhooks/resend`):** valida firma Svix (`HMAC-SHA256` con secret `RESEND_WEBHOOK_SECRET`) y actualiza `delivery_status` en `mailer-db` vía `env.MAILER.recordWebhookEvent(...)`.

---

## 6. Checklist para Desplegar a Producción (cuando decidas publicar)

1. **GCP Console (`que-me-pongo-399216`)**:
   En el cliente OAuth `163824509962-5d8n9p8jct2akopcjb8lfkf858uol6qb...`, agregar sin borrar las URIs de `qmp.ezegatica.com`:
   - Authorized JS origins: `http://localhost:8787`, `http://localhost:5173`, `https://sso.eze.net.ar`
   - Authorized redirect URIs: `http://localhost:8787/api/auth/google/callback`, `http://127.0.0.1:8787/api/auth/google/callback`, `https://sso.eze.net.ar/api/auth/google/callback`
2. **D1 Remoto (`user-sso`)** — aplicar `0002_sso_complete.sql` en producción (creando primero la marca de `0001_initial.sql` si `d1_migrations` no existe aún en remoto):
   ```powershell
   npx wrangler d1 execute user-sso --remote --file=./migrations/0002_sso_complete.sql
   ```
3. **Secrets de `auth-2` en Cloudflare**:
   ```powershell
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   npx wrangler secret put RESEND_KEY
   npx wrangler secret put GOOGLE_REDIRECT_URI # https://sso.eze.net.ar/api/auth/google/callback
   ```
4. **Desplegar Workers**:
   - `auth-2`: `npm run deploy` (quitar el custom domain `sso.eze.net.ar` de `auth-2` y asignarlo a `auth-ui`).
   - `auth-ui`: `npm run deploy` (asignar custom domain `sso.eze.net.ar`, conectado a `auth-2` vía Service Binding `AUTH`).
   - `url-shortener`: `npm run deploy` (toma `SSO_APP_NAME = "dashboard"` de `wrangler.toml`).
5. **Publicar `@gati/auth` y desplegar `dashboard`**:
   - En `d:\Git\gati`: `npm publish --access public`
   - En `d:\Git\dashboard`: cambiar `"@gati/auth": "^0.1.0"` en `package.json`, `npm install`, y push a Vercel.
