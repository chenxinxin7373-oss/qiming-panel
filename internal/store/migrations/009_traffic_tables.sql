-- 009: inbound-level + unattributed traffic tables (v0.2 P1, ADR-012).
-- traffic_stats (001) is per (user, node, day). These two complete the
-- picture: inbound_traffic_stats is the per-inbound daily total (from
-- Xray's inbound>>>tag counters — it includes ALL traffic on the
-- inbound, attributed or not), and unattributed_traffic is the
-- holding pen for user counters whose UUID maps to no clients row
-- (a client deleted from the panel while Xray still serves a stale
-- config, or a hand-edited config). Unattributed bytes are never
-- dropped and never counted toward any user's quota: they stay here,
-- with the counter name, until an operator reconciles them.
CREATE TABLE IF NOT EXISTS inbound_traffic_stats (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id),
    date       TEXT NOT NULL,
    up_bytes   INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT (datetime('now')),
    updated_at DATETIME NOT NULL DEFAULT (datetime('now')),
    UNIQUE (inbound_id, date)
);

CREATE TABLE IF NOT EXISTS unattributed_traffic (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id  INTEGER NOT NULL REFERENCES servers(id),
    inbound_id INTEGER REFERENCES inbounds(id),
    counter    TEXT NOT NULL,
    date       TEXT NOT NULL,
    up_bytes   INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT (datetime('now')),
    updated_at DATETIME NOT NULL DEFAULT (datetime('now')),
    UNIQUE (server_id, counter, date)
);

CREATE INDEX IF NOT EXISTS idx_inbound_traffic_inbound_date ON inbound_traffic_stats(inbound_id, date);
CREATE INDEX IF NOT EXISTS idx_unattributed_server_date ON unattributed_traffic(server_id, date);
