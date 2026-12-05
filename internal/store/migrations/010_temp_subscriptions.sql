-- 010: temporary subscriptions (v0.2 P1, ADR-013).
-- A subscription token can now carry a use limit and/or an expiry:
--   max_uses   NULL = unlimited, otherwise the token stops working
--              once use_count reaches it.
--   use_count  incremented atomically on every /sub/ hit (see
--              ConsumeSubscription: one UPDATE with the limit in the
--              WHERE clause, so concurrent hits cannot overshoot).
--   expires_at NULL = never expires, otherwise the token stops
--              working after that time (checked before consuming).
-- Existing rows keep NULL/0/NULL, i.e. plain unlimited subscriptions.
ALTER TABLE subscriptions ADD COLUMN max_uses INTEGER;
ALTER TABLE subscriptions ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE subscriptions ADD COLUMN expires_at DATETIME;
