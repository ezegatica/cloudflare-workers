-- Migration: 0007_token_app_and_parent.sql
-- Links app refresh tokens to their app_id and parent sso_session jti for cascade revocation and clean UI display.

ALTER TABLE tokens ADD COLUMN app_id TEXT;
ALTER TABLE tokens ADD COLUMN parent_jti TEXT;
ALTER TABLE auth_codes ADD COLUMN sso_jti TEXT;

CREATE INDEX IF NOT EXISTS idx_tokens_parent ON tokens(parent_jti);
