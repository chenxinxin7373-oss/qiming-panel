-- 016: TOTP 2FA + persistent sessions (v0.2, ADR-021).
--
-- users gains the TOTP state. The secret itself is NEVER stored
-- plaintext: totp_secret_enc holds the AES-256-GCM ciphertext
-- (nonce || ciphertext, base64) under a server-side key that lives
-- in <data-dir>/totp.key (0600) or QIMING_TOTP_KEY — see
-- internal/totp. A hash would be unusable here: verifying a TOTP
-- code needs the secret itself to compute the expected code.
-- totp_pending_secret_enc is the not-yet-verified secret from
-- POST /totp/setup: enabling overwrites the live secret only after
-- one code verifies, so a half-finished setup never locks the admin
-- out of the authenticator that already works.
-- totp_recovery_codes holds SHA-256 hashes of one-time recovery
-- codes (same hash-only pattern as subscription / agent tokens);
-- a used code is marked, never deleted, so reuse is detectable.
--
-- sessions replaces the in-memory session map (middleware.go
-- TODO(v0.2)): a login survives a Master restart, and every session
-- can be listed and revoked. Only the token hash is stored.
ALTER TABLE users ADD COLUMN totp_secret_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_pending_secret_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_enabled_at DATETIME;

CREATE TABLE IF NOT EXISTS sessions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash   TEXT NOT NULL UNIQUE,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    user_agent   TEXT NOT NULL DEFAULT '',
    created_at   DATETIME NOT NULL DEFAULT (datetime('now')),
    last_seen_at DATETIME NOT NULL DEFAULT (datetime('now')),
    expires_at   DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    code_hash  TEXT NOT NULL,
    used_at    DATETIME,
    created_at DATETIME NOT NULL DEFAULT (datetime('now')),
    UNIQUE (user_id, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON totp_recovery_codes(user_id);
