-- 005_agent_servers.sql — v0.2 multi-server agent transport.
-- Two new server columns, both plain ADD COLUMN (same rule as 004:
-- never rebuild the table under PRAGMA foreign_keys=ON).
--
-- is_local: 1 for the same-machine server row created on first boot
-- (cmd/master ensureLocalServer). The local server has no Agent: it is
-- served by the same-machine auto-applier, never by the WebSocket /
-- HTTP-pull transport, and the offline sweeper must never mark it
-- offline. Remote servers are is_local=0 and are served by their Agent.
--
-- xray_running: last reported Xray process state of the Agent host,
-- refreshed by every agent heartbeat. The servers list shows it so
-- the operator can tell "agent online but Xray down" apart from
-- "agent offline".
ALTER TABLE servers ADD COLUMN is_local INTEGER NOT NULL DEFAULT 0;
ALTER TABLE servers ADD COLUMN xray_running INTEGER NOT NULL DEFAULT 0;
