-- Migration: 0008_auth_events.sql
-- Persists lightweight authentication analytics events (logins, grants, refreshes, registrations)
-- separately from ephemeral tokens/auth_codes so DAU/MAU and per-app charts retain history.

CREATE TABLE IF NOT EXISTS auth_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  app_id TEXT,
  created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_auth_events_created_at ON auth_events(created_at);
CREATE INDEX IF NOT EXISTS idx_auth_events_app_created ON auth_events(app_id, created_at);
CREATE INDEX IF NOT EXISTS idx_auth_events_user_created ON auth_events(user_id, created_at);

-- Backfill registrations from users table
INSERT INTO auth_events (user_id, event_type, app_id, created_at)
SELECT id, 'register', NULL, created_at
FROM users
WHERE created_at > 0;

-- Backfill recent sessions/refreshes from currently stored tokens
INSERT INTO auth_events (user_id, event_type, app_id, created_at)
SELECT
  user_id,
  CASE WHEN type = 'sso_session' THEN 'sso_session' ELSE 'token_refresh' END,
  app_id,
  created_at
FROM tokens
WHERE created_at > 0;
