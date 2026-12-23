ALTER TABLE email_logs ADD COLUMN template_version INTEGER NOT NULL DEFAULT 1;
UPDATE email_logs SET html_body = NULL, text_body = NULL;
