-- 004_add_inbound_sync_detail.sql — let an inbound carry the last
-- apply failure's detail. One change: a new sync_detail TEXT column
-- (last apply error, '' on success). The list endpoint shows it when
-- sync_status = 'failed', so the operator can see why an apply failed
-- without digging through logs.
--
-- Deliberately a plain ADD COLUMN, not a table rebuild: widening the
-- sync_status CHECK to admit a persisted 'syncing' would need a
-- rebuild (RENAME + CREATE + copy + DROP), and under
-- PRAGMA foreign_keys=ON the RENAME rewrites the child tables'
-- REFERENCES to the _old name, leaving nodes/clients pointing at a
-- dropped table. 'syncing' is transient anyway — the auto-applier
-- tracks in-flight applies in memory and the list endpoint overlays
-- it — so it is never written to this column.
-- 新 migration 只增不改：inbounds 加 sync_detail 列；syncing 不落库，
-- 由下发器在内存里登记、列表接口叠加显示。

ALTER TABLE inbounds ADD COLUMN sync_detail TEXT NOT NULL DEFAULT '';
