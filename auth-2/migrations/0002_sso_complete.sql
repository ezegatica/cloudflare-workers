-- Migration number: 0002 	 2026-12-12T00:00:00.000Z
-- Adds email verification, profile/avatar settings, TOTP 2FA, WebAuthn passkeys,
-- dynamic apps registry, PKCE auth codes, and email tokens.

ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN email_verified_at INTEGER;
ALTER TABLE users ADD COLUMN display_name TEXT;
ALTER TABLE users ADD COLUMN avatar_type TEXT NOT NULL DEFAULT 'gravatar';
ALTER TABLE users ADD COLUMN avatar_value TEXT;
ALTER TABLE users ADD COLUMN google_picture TEXT;
ALTER TABLE users ADD COLUMN totp_secret_enc TEXT;
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_recovery_codes TEXT;

-- Preserve seamless access for existing admins and Google-authenticated users
UPDATE users
SET email_verified = 1,
    email_verified_at = COALESCE(email_verified_at, strftime('%s', 'now'))
WHERE role = 'admin' OR google_id IS NOT NULL;

ALTER TABLE tokens ADD COLUMN type TEXT NOT NULL DEFAULT 'refresh';
ALTER TABLE tokens ADD COLUMN user_agent TEXT;
ALTER TABLE tokens ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_tokens_expires_at ON tokens(expires_at);

CREATE TABLE IF NOT EXISTS apps (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  redirect_url TEXT NOT NULL,
  allowed_redirect_urls TEXT NOT NULL DEFAULT '[]',
  background_color TEXT NOT NULL DEFAULT '#111827',
  logo_url TEXT NOT NULL DEFAULT 'https://ezegatica.com/assets/images/logo-256.png',
  admin_only INTEGER NOT NULL DEFAULT 0,
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
  updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

INSERT OR IGNORE INTO apps (id, title, redirect_url, allowed_redirect_urls, background_color, logo_url, admin_only) VALUES
  ('dashboard', 'Dashboard', 'https://admin.ezegatica.com/api/auth/callback', '["https://admin.ezegatica.com/api/auth/callback","https://admin.ezegatica.com/api/public/auth/redirect"]', '#052e16', 'https://ezegatica.com/assets/images/logo-256.png', 1),
  ('dashboard-local', 'Dashboard Local', 'http://localhost:3000/api/auth/callback', '["http://localhost:3000/api/auth/callback","http://localhost:3000/api/public/auth/redirect"]', '#052e16', 'https://ezegatica.com/assets/images/logo-256.png', 1),
  ('dashboard-dev', 'Dashboard Development', 'https://admin.preview.ezegatica.com/api/auth/callback', '["https://admin.preview.ezegatica.com/api/auth/callback","https://admin.preview.ezegatica.com/api/public/auth/redirect"]', '#052e16', 'https://ezegatica.com/assets/images/logo-256.png', 1),
  ('dashboard-preview', 'Dashboard (Preview)', 'https://sso.admin.preview.ezegatica.com/api/auth/callback', '["https://sso.admin.preview.ezegatica.com/api/auth/callback","https://sso.admin.preview.ezegatica.com/api/public/auth/redirect"]', '#052e16', 'https://ezegatica.com/assets/images/logo-256.png', 1),
  ('que-me-pongo', '¿Qué me pongo?', 'https://qmp.ezegatica.com/api/auth/callback', '["https://qmp.ezegatica.com/api/auth/callback","http://localhost:3000/api/auth/callback"]', '#111827', 'https://qmp.ezegatica.com/qmp.png', 0),
  ('app-1', 'App 1', 'https://app-1.ezegatica.com/api/auth/callback', '["https://app-1.ezegatica.com/api/auth/callback","https://app-1.ezegatica.com/api/auth/redirect"]', '#111827', 'https://ezegatica.com/assets/images/logo-256.png', 0),
  ('app-2', 'App 2', 'https://app-2.ezegatica.com/api/auth/callback', '["https://app-2.ezegatica.com/api/auth/callback","https://app-2.ezegatica.com/users/redirect"]', '#111827', 'https://ezegatica.com/assets/images/logo-256.png', 0);

CREATE TABLE IF NOT EXISTS auth_codes (
  code_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT,
  code_challenge_method TEXT,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_codes_expires_at ON auth_codes(expires_at);

CREATE TABLE IF NOT EXISTS email_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('verify_email', 'reset_password')),
  app_id TEXT,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_email_tokens_expires_at ON email_tokens(expires_at);

CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  device_type TEXT,
  backed_up INTEGER NOT NULL DEFAULT 0,
  transports TEXT,
  name TEXT NOT NULL DEFAULT 'Passkey',
  created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
  last_used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id);
