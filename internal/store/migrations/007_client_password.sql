-- 007: client password credential (v0.2, ADR-009).
-- Trojan uses a password and Shadowsocks uses a password (+ method);
-- VLESS keeps using the uuid. One client row is one user's credential
-- bundle: uuid for VLESS, password for Trojan/Shadowsocks, generated
-- together at creation. Pre-existing rows get their password backfilled
-- at Master startup (BackfillClientPasswords) and lazily on first use
-- in the desired-config / subscription builders; the column stays
-- nullable so the migration itself never needs a generated value.
ALTER TABLE clients ADD COLUMN password TEXT;
