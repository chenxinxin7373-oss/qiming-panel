-- 006: key/value settings (v0.2, ACME).
-- Small operator settings that must survive restarts but do not
-- deserve their own table: acme.domain, acme.email, acme.staging,
-- acme.enabled, acme.directory_url. Env vars remain the default
-- source; a DB setting, when present, overrides the env var.
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL DEFAULT '',
    updated_at DATETIME NOT NULL DEFAULT (datetime('now'))
);
