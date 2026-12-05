-- 003_add_server_address.sql — give servers a dedicated dialable address.
-- Before this migration the subscription address was taken from servers.name,
-- which is a display label. Name must never be used as a dial address.
-- New migrations only add; never edit a shipped migration (see 001).
-- 新 migration 只增不改：给 servers 加 address 列（可拨号域名/IP）。

ALTER TABLE servers ADD COLUMN address TEXT NOT NULL DEFAULT '';
