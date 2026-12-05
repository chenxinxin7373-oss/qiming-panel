-- 015: WARP accounts (v0.2 P2, ADR-018). One registered
-- Cloudflare WARP account per server (UNIQUE server_id): the
-- WireGuard identity the panel registered against Cloudflare's
-- client API, plus the peer to dial. The private key is stored
-- like the clients table's password — admin-only, never returned
-- by any API — because the tunnel needs it on every render.
-- client_id is the base64 account identifier whose first three
-- decoded bytes are the WireGuard "reserved" field.
--
-- The matching outbounds row (kind='warp', rendered from this
-- account by the warp package) is a normal row: routing rules and
-- chains target it, and the reference protection in the API
-- refuses to delete it while referenced. The kind CHECK widening
-- itself lives in Go (widenOutboundKindCheck, version
-- 015_outbound_kind_check) for the same reason 008/011 do: a
-- CHECK widening needs a table rebuild on a dedicated connection
-- with foreign_keys OFF.
CREATE TABLE IF NOT EXISTS warp_accounts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id       INTEGER NOT NULL UNIQUE REFERENCES servers(id),
    account_id      TEXT NOT NULL DEFAULT '',
    device_id       TEXT NOT NULL DEFAULT '',
    license_key     TEXT NOT NULL DEFAULT '',
    client_id       TEXT NOT NULL DEFAULT '',
    private_key     TEXT NOT NULL,
    public_key      TEXT NOT NULL DEFAULT '',
    ipv4            TEXT NOT NULL DEFAULT '',
    ipv6            TEXT NOT NULL DEFAULT '',
    peer_public_key TEXT NOT NULL DEFAULT '',
    endpoint        TEXT NOT NULL DEFAULT '',
    created_at      DATETIME NOT NULL DEFAULT (datetime('now')),
    updated_at      DATETIME NOT NULL DEFAULT (datetime('now'))
);
