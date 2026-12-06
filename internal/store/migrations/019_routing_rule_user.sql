-- 019: per-user routing rules (v0.2, ADR-024). routing_rules gains
-- an optional user_id: when set, the rule only matches traffic of
-- that user (Xray routing rule "user" field, matched against the
-- client email — the client UUID — on the inbound the traffic came
-- in on). NULL means "all users", exactly as before. The user is
-- resolved to client UUIDs at desired-config build time
-- (internal/api/routing.go userEmailsForRouting): a rule whose user
-- has no client on the server fails the spec build loudly instead
-- of rendering a rule that can never match.
ALTER TABLE routing_rules ADD COLUMN user_id INTEGER REFERENCES users(id);
CREATE INDEX IF NOT EXISTS idx_routing_rules_user ON routing_rules(user_id);
