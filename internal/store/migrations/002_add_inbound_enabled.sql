-- 002_add_inbound_enabled.sql — add the soft-delete flag for inbounds.
-- The v0.1 schema (001) has no enabled column on inbounds, but disabling
-- an inbound must be a soft-disable, never a physical delete (doc §6).
-- New migrations only add; never edit a shipped migration (see 001).
-- 新 migration 只增不改：给 inbounds 加 enabled 软删除标志。

ALTER TABLE inbounds ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;
