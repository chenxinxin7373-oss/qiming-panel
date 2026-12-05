-- 013: routing rules, custom outbounds, inbound forwarding chains
-- (v0.2 P2, ADR-016). All three are per-server: a server's routing
-- spec is the union of its enabled rows, rendered into every
-- per-inbound desired config of that server.
--
-- outbounds: custom remote outbounds only — freedom and blackhole
-- are built-ins (tags "freedom" / "blackhole"), never rows. kind is
-- the remote protocol (vless, trojan, shadowsocks, vmess);
-- settings is the protocol's client JSON (address, port, credential,
-- security), validated by xrayconf.BuildOutbound at write time and
-- again at desired-config build. The credential lives in settings
-- like the clients table's password: admin-only, never in a
-- subscription. A disabled outbound is excluded from the live
-- config, so a rule or chain may not target one (the API refuses
-- it with 409 — a live config referencing a missing outbound tag
-- would fail `xray -test` and take the whole server dark).
--
-- routing_rules: one rule per row, matched in sort order (first
-- match wins — Xray routing is first-match). kind is the match
-- dimension: domain (comma-separated patterns: plain = exact,
-- "domain:" = suffix, "keyword:" = substring, "regexp:" = RE2),
-- ip (comma-separated IPs / CIDRs), port (Xray port spec:
-- "443", "80,443", "1000-2000"), protocol (comma-separated
-- sniffed names: http, tls, bittorrent), inbound (the match is
-- inbound_id, not match_text). networks is "" (any) or a subset of
-- tcp/udp. target_kind is freedom (direct), blackhole (drop) or
-- outbound (target_outbound_id). A disabled rule is skipped at
-- build time; sort is the match order (1-based, dense).
--
-- inbound_chains: one forwarding chain per inbound at most
-- (UNIQUE inbound_id) — the inbound's traffic leaves through the
-- target instead of the default freedom outbound. target_kind is
-- blackhole (drop everything from this inbound) or outbound; a
-- chain to freedom is the same as no chain, so it is not stored.
-- A disabled chain is skipped at build time (the inbound falls
-- back to direct).
CREATE TABLE IF NOT EXISTS outbounds (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL REFERENCES servers(id),
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('vless','trojan','shadowsocks','vmess')),
    settings    TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    sort        INTEGER NOT NULL DEFAULT 0,
    created_at  DATETIME NOT NULL DEFAULT (datetime('now')),
    updated_at  DATETIME NOT NULL DEFAULT (datetime('now')),
    UNIQUE (server_id, name)
);

CREATE TABLE IF NOT EXISTS routing_rules (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id           INTEGER NOT NULL REFERENCES servers(id),
    name                TEXT NOT NULL DEFAULT '',
    kind                TEXT NOT NULL CHECK (kind IN ('domain','ip','port','protocol','inbound')),
    match_text          TEXT NOT NULL DEFAULT '',
    inbound_id          INTEGER REFERENCES inbounds(id),
    networks            TEXT NOT NULL DEFAULT '',
    target_kind         TEXT NOT NULL CHECK (target_kind IN ('freedom','blackhole','outbound')),
    target_outbound_id  INTEGER REFERENCES outbounds(id),
    enabled             INTEGER NOT NULL DEFAULT 1,
    sort                INTEGER NOT NULL DEFAULT 0,
    created_at          DATETIME NOT NULL DEFAULT (datetime('now')),
    updated_at          DATETIME NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS inbound_chains (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    inbound_id          INTEGER NOT NULL UNIQUE REFERENCES inbounds(id),
    target_kind         TEXT NOT NULL CHECK (target_kind IN ('blackhole','outbound')),
    target_outbound_id  INTEGER REFERENCES outbounds(id),
    enabled             INTEGER NOT NULL DEFAULT 1,
    created_at          DATETIME NOT NULL DEFAULT (datetime('now')),
    updated_at          DATETIME NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_outbounds_server_sort ON outbounds(server_id, sort, id);
CREATE INDEX IF NOT EXISTS idx_routing_rules_server_sort ON routing_rules(server_id, sort, id);
CREATE INDEX IF NOT EXISTS idx_chains_inbound ON inbound_chains(inbound_id);
