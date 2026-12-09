-- 022: Telegram 绑定 (v0.3, ADR-035) — 用户绑定 Telegram chat_id，
-- 供重置凭据时可选通知用户。绑定码只存 SHA-256 hash（明文只在
-- 生成时返回一次），15 分钟过期；三列全是 NULL，旧行不受影响。
ALTER TABLE users ADD COLUMN telegram_chat_id INTEGER NULL;
ALTER TABLE users ADD COLUMN telegram_bind_code_hash TEXT NULL;
ALTER TABLE users ADD COLUMN telegram_bind_expires_at DATETIME NULL;

CREATE INDEX IF NOT EXISTS idx_users_telegram_chat_id ON users(telegram_chat_id);
