-- Migration number: 0004 	 2026-12-12T23:15:00.000Z
-- Adds user disable flag and multi-environment support per app (production, preview, development, local).

ALTER TABLE users ADD COLUMN is_disabled INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS app_environments (
  app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  redirect_url TEXT NOT NULL,
  app_url TEXT,
  is_default INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
  PRIMARY KEY (app_id, name)
);

-- Seed default 'production' environment for every non-duplicate app
INSERT OR IGNORE INTO app_environments (app_id, name, redirect_url, app_url, is_default)
SELECT id, 'production', redirect_url, app_url, 1
FROM apps
WHERE id NOT IN ('dashboard-local', 'dashboard-dev', 'dashboard-preview');

-- Migrate dashboard-local, dashboard-dev, dashboard-preview into environments of 'dashboard'
INSERT OR IGNORE INTO app_environments (app_id, name, redirect_url, app_url, is_default) VALUES
  ('dashboard', 'local', 'http://localhost:3000/api/auth/callback', 'http://localhost:3000', 0),
  ('dashboard', 'development', 'https://admin.preview.ezegatica.com/api/auth/callback', 'https://admin.preview.ezegatica.com', 0),
  ('dashboard', 'preview', 'https://sso.admin.preview.ezegatica.com/api/auth/callback', 'https://sso.admin.preview.ezegatica.com', 0);

-- Ensure dashboard also allows legacy redirect URLs across environments
UPDATE apps
SET allowed_redirect_urls = '["https://admin.ezegatica.com/api/auth/callback","https://admin.ezegatica.com/api/public/auth/redirect","http://localhost:3000/api/auth/callback","https://admin.preview.ezegatica.com/api/auth/callback","https://sso.admin.preview.ezegatica.com/api/auth/callback"]',
    app_url = COALESCE(app_url, 'https://admin.ezegatica.com')
WHERE id = 'dashboard';

-- Remove redundant per-environment dashboard apps
DELETE FROM apps WHERE id IN ('dashboard-local', 'dashboard-dev', 'dashboard-preview');
