-- 017: probe fix + host metrics (v0.2, ADR-022).
--
-- servers gains the latest host snapshot + Agent round-trip:
-- cpu_percent / mem_percent / disk_percent are the Agent's last
-- reported values (remote) — the local row is overlaid live at read
-- time (same-machine sampler) and never written here, so a NULL on
-- the local row means "not yet collected", not "zero". metrics_at
-- is the heartbeat that carried them; rtt_ms is the Agent -> Master
-- round-trip in ms from the same heartbeat (NULL = never measured,
-- e.g. an old Agent that predates the field).
--
-- probe_history gains the same three metric columns for server
-- snapshots only (inbound rows leave them NULL): metrics history
-- then shares the probe table's retention (24h / 100 per target,
-- ADR-015 §4) with no second pruner. Server rows also stop
-- recording latency_ms = -1: the local row carries the loopback
-- dial, a remote row its heartbeat RTT (NULL metrics / -1 latency
-- on a row only means the Agent had not measured yet).
ALTER TABLE servers ADD COLUMN cpu_percent REAL;
ALTER TABLE servers ADD COLUMN mem_percent REAL;
ALTER TABLE servers ADD COLUMN disk_percent REAL;
ALTER TABLE servers ADD COLUMN metrics_at DATETIME;
ALTER TABLE servers ADD COLUMN rtt_ms INTEGER;

ALTER TABLE probe_history ADD COLUMN cpu_percent REAL;
ALTER TABLE probe_history ADD COLUMN mem_percent REAL;
ALTER TABLE probe_history ADD COLUMN disk_percent REAL;
