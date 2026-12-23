# `mailer` — Servicio Centralizado de Mails (Privado)

Worker interno de Cloudflare encargado de **todos** los envíos de correo del ecosistema vía Resend, con templates versionados, remitentes centralizados, auditoría en D1 y visor local de desarrollo.

---

## 1. Arquitectura

- **100% privado:** `workers_dev = false`, `preview_urls = false`, sin rutas ni dominios públicos. En producción `fetch()` siempre responde `404`.
- **Comunicación interna por RPC:** expone `MailerWorker extends WorkerEntrypoint<Env>` consumido exclusivamente mediante **Service Bindings** (`env.MAILER`) desde otros Workers (`auth-2`, `healthy`, `spotify`).
- **Una sola `RESEND_KEY`:** vive únicamente como secret en `mailer`.
- **Base de datos D1 (`mailer-db`):** `6c0462e1-de0a-426f-9533-931e8b323060`
  - `email_logs`: metadata completa de auditoría + `template_version` + `params_json` (con secretos redactados). **No se guarda `html_body` ni `text_body` en D1.**
  - `template_settings`: overrides en vivo por template (`default` | `sink` | `redirect` | `disabled`).
- **Sin crons:** como el HTML/texto se reconstruye al vuelo a partir de `(template_id, template_version, params_json)`, no hace falta ningún job de limpieza.

---

## 2. Remitentes (`src/senders.ts`)

Los callers nunca pasan direcciones de correo literales; solo un `SenderId` tipado:

| `SenderId` | Dirección (`From`) |
| :--- | :--- |
| `no-reply-auth` | `Gati Auth <no-reply@robot.ezegatica.com>` |
| `alerts-robot` | `Alertas Sistemas <alerts@robot.ezegatica.com>` |
| `alerts-qmp` | `Alertas Sistemas: qmp <alerts@robot.ezegatica.com>` |
| `alerts-spotify` | `Alertas Sistemas: spotify <alerts@robot.ezegatica.com>` |
| `no-reply-gati` | `Eze Gatica <no-reply@ezegatica.com>` |

> El subdominio `robot.ezegatica.com` (separado del dominio personal `ezegatica.com`) está **100% verificado** en Resend (DKIM, SPF MX/TXT y CNAME `mail.robot` en DNS only).

Para sumar un remitente nuevo, agregalo en `SENDERS` dentro de `src/senders.ts`.

---

## 3. Templates Versionados (`src/templates/`)

Cada template se registra en `src/templates/registry.ts` con `latestVersion` y un mapa de versiones inmutables (`versions: { 1: { ... }, 2: { ... } }`).

| `templateId` | Versión actual | Sender default | Preview default | Sensible / Redacción | Reintentable |
| :--- | :---: | :--- | :--- | :--- | :---: |
| `auth-verify-email` | `v1` | `no-reply-auth` | `sink` | Sí (`rawToken` → `[REDACTED]`) | No |
| `auth-reset-password` | `v1` | `no-reply-auth` | `sink` | Sí (`rawToken` → `[REDACTED]`) | No |
| `healthy-qmp-alert` | `v1` | `alerts-qmp` | `redirect` | No (`checkedAtIso` normalizado) | Sí |
| `spotify-token-alert` | `v1` | `alerts-spotify` | `redirect` | No | Sí |

### Cómo agregar una `v2` sin romper callers existentes
1. Creá el renderer nuevo (ej. `renderXxxV2`) y sumalo bajo `versions[2]` en `src/templates/registry.ts` **sin modificar `versions[1]`**.
2. Actualizá `latestVersion: 2`.
3. Los Workers existentes que pinnean `templateVersion: 1` seguirán enviando `v1` sin romperse hasta que los actualices explícitamente a `2`.
4. Si el template usa la fecha/hora actual u otro valor dinámico, definí `normalizeParams(params, nowMs)` para que los re-renders históricos sean deterministas.

---

## 4. Intercepción en Preview y Overrides en Vivo

En `resolveEffectiveMode()` (`src/mode.ts`):
- Si existe un override en `template_settings` (`disabled`, `sink`, `redirect`), **gana siempre** en cualquier ambiente.
- Si el override es `default`:
  - `environment === 'production'` → `send` (envío real vía Resend).
  - `environment === 'preview' | 'development'` → usa `defaultPreviewMode` del template:
    - `sink`: solo guarda el log en D1 (`status: 'intercepted'`), sin llamar a Resend.
    - `redirect`: envía a `INTERCEPT_REDIRECT_TO` prefijando `[ENV → destinatario]` en el asunto (`status: 'redirected'`). Si `INTERCEPT_REDIRECT_TO` no está configurado, cae de forma segura a `sink`.

---

## 5. Contrato RPC (`MailerWorker`)

### `send(input)`
`templateVersion` es **obligatorio** para evitar cambios silenciosos entre versiones.

```ts
const res = await env.MAILER.send({
  template: 'spotify-token-alert',
  templateVersion: 1, // obligatorio (pinneado por cada caller)
  sender: 'alerts-spotify',
  sourceApp: 'spotify',
  environment: 'production', // 'production' | 'preview' | 'development'
  to: 'tu@email.com',
  idempotencyKey: 'spotify-alert-expiring-2026-12-23', // opcional
  params: {
    reason: 'expiring',
    daysLeft: 7,
    expiresAt: Date.now() + 7 * 86_400_000,
    loginLink: 'https://walter.eze.net.ar/admin',
  },
});
```

Cada envío real incluye automáticamente:
- Versión `text` (texto plano) generada desde el HTML (`htmlToPlainText`).
- `tags` en Resend: `template`, `source_app`, `environment`.
- Header `Idempotency-Key` si se envió `idempotencyKey`.

### Otros métodos RPC
- `listLogs(filters)` — lista paginada + métricas de últimos 7 días (`sent7d`, `delivered7d`, `failed7d`, `intercepted7d`, `deliveryRate`).
- `getLog(id, { includeResendStatus? })` — reconstruye `htmlBody` y `textBody` al vuelo con `(template_id, template_version, params_json)` y opcionalmente consulta `last_event` en Resend (`< 30 días`).
- `retryLog(id, { forceSend? })` — reenvía un correo fallido o interceptado usando la misma versión original (`retry_of_id`). Bloqueado si `allow_retry = 0`.
- `sendTestEmail({ templateId, variant?, to, mode?, triggeredBy })` — envía o registra en `sink` un correo de prueba con datos de ejemplo (`latestVersion`).
- `listTemplates()` — catálogo de templates, versiones, remitentes y overrides actuales.
- `setTemplateOverride(templateId, modeOverride, updatedBy)` — guarda override en D1.
- `recordWebhookEvent({ resendId, eventType, timestampMs })` — actualiza `delivery_status` cuando llega un evento del webhook de Resend.

---

## 6. Conectar un nuevo Worker

1. En el `wrangler.toml` del Worker cliente:
   ```toml
   [vars]
   APP_ENV = "production"

   [[services]]
   binding = "MAILER"
   service = "mailer"
   ```
2. Tipá `env.MAILER.send(...)` con `templateVersion: number` obligatorio y llamá siempre con un número de versión explícito (`templateVersion: 1`).
3. **Orden de deploy:** `mailer` debe existir/desplegarse antes que cualquier Worker que lo bindee.

---

## 7. Gateway Admin, Webhook y Dashboard

Para mantener `mailer` sin URL pública:
- **`auth-2`** (`sso.eze.net.ar`) actúa como puente admin-only:
  - `GET /api/admin/emails`
  - `GET /api/admin/emails/:id`
  - `POST /api/admin/emails/:id/retry`
  - `GET /api/admin/emails/templates`
  - `PUT /api/admin/emails/templates/:id`
  - `POST /api/admin/emails/test`
- **Webhook de Resend:** `POST https://sso.eze.net.ar/api/webhooks/resend` (valida firma Svix HMAC-SHA256 con `RESEND_WEBHOOK_SECRET` y llama `env.MAILER.recordWebhookEvent`).
- **Dashboard (`d:\Git\dashboard`):** `/dashboard/emails` (métricas 7d, tabla filtrable, modal visor con `<iframe sandbox="" />`, badges `v1`, overrides en vivo, "Enviar prueba") + 6 tools MCP (`emails_*`).

---

## 8. Desarrollo Local, Secrets y Deploy

### Secrets requeridos
```powershell
cd d:\Git\cloudflare-workers\mailer
npx wrangler secret put RESEND_KEY
npx wrangler secret put INTERCEPT_REDIRECT_TO
```

### Visor local de templates (solo `127.0.0.1` / `localhost`)
1. Copiá `.dev.vars.example` a `.dev.vars` (`ENABLE_LOCAL_PREVIEW=true`).
2. Corré `npm run dev`.
3. Abrí `http://127.0.0.1:8790` (selector de template, versión `v1`, variante, desktop/mobile, HTML crudo y texto plano).

### Comandos útiles
```powershell
npm run typecheck
npm test
npm run db:migrate:local
npm run db:migrate:remote
npm run deploy
```
