-- Migration: 0005_user_groups_and_env_whitelist.sql
-- Adds per-environment whitelist restriction and userGroups access control.

ALTER TABLE app_environments ADD COLUMN whitelist_only INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS user_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE TABLE IF NOT EXISTS user_group_members (
  group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  added_by TEXT,
  created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
  PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_user_group_members_user ON user_group_members(user_id);

CREATE TABLE IF NOT EXISTS app_group_whitelist (
  app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env_name TEXT NOT NULL DEFAULT '*',
  group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
  added_by TEXT,
  created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
  PRIMARY KEY (app_id, env_name, group_id)
);

CREATE INDEX IF NOT EXISTS idx_app_group_whitelist_group ON app_group_whitelist(group_id);
