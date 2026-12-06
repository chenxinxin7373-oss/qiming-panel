-- 018_inbound_sort.sql — inbound display order (ADR-023).
--
-- Inbounds had no sort column: the list, the desired-config merge and
-- the subscription order all fell back to port order (ListInboundsByServer
-- ORDER BY port). Drag-to-reorder needs a persisted order, so inbounds
-- get the same sort column nodes / outbounds / routing rules already
-- have.
--
-- Backfill is sort = port, which preserves the exact order every
-- existing install already shows (ORDER BY port). New inbounds append
-- at max(sort)+1 (see NextInboundSort); a reorder writes dense 0..n-1.
--
-- NOTE: widenInboundProtocolCheck in sqlite.go rebuilds this table
-- after the .sql migrations run, so the column AND the index must
-- also be listed there — otherwise a fresh install silently loses
-- both on first boot (the same trap the group_name comment there
-- documents).
ALTER TABLE inbounds ADD COLUMN sort INTEGER NOT NULL DEFAULT 0;
UPDATE inbounds SET sort = port;
CREATE INDEX IF NOT EXISTS idx_inbounds_server_sort ON inbounds(server_id, sort, id);
