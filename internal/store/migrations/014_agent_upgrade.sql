-- 014: Agent upgrade state + reported platform (v0.2 P2, ADR-017).
--
-- upgrade_status is the Master-side state machine for a one-click
-- Agent upgrade: idle | pending | upgrading | failed | done.
-- upgrade_target_version is the version the admin requested;
-- upgrade_error carries the Agent's failure reason when failed.
-- agent_platform is the GOOS/GOARCH the Agent last reported
-- (e.g. linux/amd64); the Master needs it to pick the right release
-- binary for the upgrade command, and the admin needs it to know
-- which platform to upload a release for.
ALTER TABLE servers ADD COLUMN agent_platform TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN upgrade_status TEXT NOT NULL DEFAULT 'idle';
ALTER TABLE servers ADD COLUMN upgrade_target_version TEXT NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN upgrade_error TEXT NOT NULL DEFAULT '';
