-- Migration number: 0003 	 2026-12-12T22:45:00.000Z
-- Adds per-app whitelist (beta testing) support and explicit app_url for Accounts Center launcher.

ALTER TABLE apps ADD COLUMN whitelist_only INTEGER NOT NULL DEFAULT 0;
ALTER TABLE apps ADD COLUMN app_url TEXT;

CREATE TABLE IF NOT EXISTS app_whitelist (
  app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  added_by TEXT,
  created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
  PRIMARY KEY (app_id, email)
);

CREATE INDEX IF NOT EXISTS idx_app_whitelist_email ON app_whitelist(email);
