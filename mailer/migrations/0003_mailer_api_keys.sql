CREATE TABLE IF NOT EXISTS mailer_api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  source_app TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  allowed_templates_json TEXT NOT NULL,
  allowed_senders_json TEXT NOT NULL,
  allowed_environments_json TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER,
  last_used_at INTEGER,
  revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_mailer_api_keys_app ON mailer_api_keys(source_app, revoked_at);
