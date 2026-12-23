CREATE TABLE IF NOT EXISTS email_logs (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  source_app TEXT NOT NULL,
  environment TEXT NOT NULL DEFAULT 'production',
  template_id TEXT NOT NULL,
  sender_id TEXT NOT NULL,
  from_address TEXT NOT NULL,
  original_to TEXT NOT NULL,
  actual_to TEXT NOT NULL,
  subject TEXT NOT NULL,
  params_json TEXT NOT NULL,
  html_body TEXT,
  text_body TEXT,
  status TEXT NOT NULL,
  delivery_status TEXT,
  delivery_updated_at INTEGER,
  resend_id TEXT,
  error_message TEXT,
  retry_of_id TEXT,
  allow_retry INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_email_logs_created ON email_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_logs_status ON email_logs(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_logs_app ON email_logs(source_app, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_logs_resend ON email_logs(resend_id);

CREATE TABLE IF NOT EXISTS template_settings (
  template_id TEXT PRIMARY KEY,
  mode_override TEXT NOT NULL DEFAULT 'default',
  updated_at INTEGER NOT NULL,
  updated_by TEXT
);
