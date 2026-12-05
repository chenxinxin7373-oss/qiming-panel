-- 012: probe history + inbound grouping (v0.2 P1, ADR-015).
-- Two unrelated additions in one migration because they ship in
-- the same slice; both are plain ADD / CREATE, never a rebuild
-- (see 001 / 004 for the rule).
--
-- inbounds.group_name: a free-text group label ("未分组" when
-- empty). One group per inbound — the panel has no groups table
-- and no group CRUD: the list filter is the distinct values in
-- this column, and create / PATCH set it. Group is display
-- metadata only: changing it never bumps config_version and never
-- triggers an apply. The legacy nodes.group_id / plans
-- .node_group_id columns are untouched (unused by the panel).
--
-- probe_history: one row per probe sample. target_type is
-- 'inbound' (a port dial / UDP bind check, latency_ms in ms) or
-- 'server' (a heartbeat-derived online snapshot, latency_ms -1 =
-- not applicable). Retention is enforced by the prober, not the
-- schema: rows older than 24h are pruned, and each target keeps
-- at most 100 rows (ADR-015 §4).
CREATE TABLE IF NOT EXISTS probe_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL CHECK (target_type IN ('inbound','server')),
    target_id   INTEGER NOT NULL,
    ok          INTEGER NOT NULL DEFAULT 0,
    latency_ms  INTEGER NOT NULL DEFAULT -1,
    error       TEXT NOT NULL DEFAULT '',
    created_at  DATETIME NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_probe_target_time ON probe_history(target_type, target_id, created_at);

ALTER TABLE inbounds ADD COLUMN group_name TEXT NOT NULL DEFAULT '';
