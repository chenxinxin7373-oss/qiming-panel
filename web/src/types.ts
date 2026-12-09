// Types mirroring internal/core/types.go JSON. The backend never sends
// password_hash or subscription token hashes (both are json:"-"), so the
// UI can never display them — by construction, not by discipline.
export interface User {
  id: number
  username: string
  role: 'admin' | 'user'
  status: 'active' | 'disabled' | 'expired'
  plan_id?: number | null
  expires_at?: string | null
  traffic_limit_bytes: number
  traffic_reset_day: number
  // Downgrade state (ADR-025): original_plan_id is the plan before
  // the expiry downgrade (a renewal inside the grace period restores
  // it); grace_expires_at is the grace deadline. All absent when the
  // user never downgraded.
  original_plan_id?: number | null
  downgraded_at?: string | null
  grace_expires_at?: string | null
  // 30-day traffic total (folded / billable bytes, ADR-025), filled
  // by the list endpoint: the same window the scanner's quota check
  // uses. Raw up+down is NOT this number.
  traffic_30d_bytes?: number
  created_at: string
  updated_at: string
}

export interface Plan {
  id: number
  name: string
  traffic_limit_bytes: number
  duration_days: number
  node_group_id?: number | null
  price_note?: string
  // Billing (ADR-025): direction_multiplier 1 = 单向, 2 = 双向;
  // fallback_plan_id = expiry downgrade target (null = none);
  // grace_days = grace period in days (0 = no grace).
  direction_multiplier: number
  fallback_plan_id?: number | null
  grace_days: number
  // V3 subscription template (ADR-033): the Clash template bound
  // to this plan (null = none — the subscription falls back to the
  // system default template, then to the built-in renderer).
  template_id?: number | null
  created_at: string
  updated_at: string
}

export interface Inbound {
  id: number
  server_id: number
  protocol: string
  port: number
  settings: string
  stream_settings: string
  config_version: number
  // syncing is transient (in-memory on the Master, overlaid by the
  // list endpoint) and never persisted; sync_detail is the last apply
  // failure's reason, shown when sync_status is failed — except for a
  // successful empty apply (ADR-003), where sync_detail starts with
  // "empty:" and means the inbound is stopped because it has no
  // active clients, not that anything failed.
  sync_status: 'pending' | 'syncing' | 'synced' | 'failed'
  sync_detail?: string
  enabled: boolean
  // Node rate (ADR-025): billed traffic on this inbound is
  // (up+down) x plan direction rate x this rate. 1.0 = no markup.
  billing_multiplier: number
  // Free-text group label (migration 012, ADR-015): "" = ungrouped.
  // Display metadata only — changing it never bumps config_version.
  group: string
  // Display order on the server (migration 018, ADR-023): the list,
  // the subscription order and the desired-config merge all follow
  // (sort, id). Drag-to-reorder writes dense 0..n-1.
  sort: number
  // Enabled-client count on this inbound, filled by the list endpoint
  // (simple-mode rows show it; absent on single-inbound responses).
  client_count?: number
  // Traffic (ADR-012), filled by the list endpoint: today, and the
  // total over the retention window (90 days by default). The total
  // is the inbound's whole traffic — attributed users plus
  // unattributed bytes — from inbound_traffic_stats.
  traffic_today_bytes?: number
  traffic_total_bytes?: number
  created_at: string
  updated_at: string
}

export interface Node {
  id: number
  inbound_id: number
  name: string
  group_id?: number | null
  enabled: boolean
  sort: number
  created_at: string
  updated_at: string
}

export interface Client {
  id: number
  user_id: number
  inbound_id: number
  uuid: string
  // Password credential for Trojan / Shadowsocks inbounds (v0.2,
  // ADR-009): generated together with the uuid, one bundle per row.
  password?: string
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface Subscription {
  id: number
  user_id: number
  last_access_at?: string | null
  last_user_agent?: string
  // Temporary subscription limits (v0.2 P1, ADR-013): null = no limit.
  max_uses?: number | null
  use_count: number
  expires_at?: string | null
  remaining_uses?: number | null
  status?: 'active' | 'expired' | 'exhausted'
  created_at: string
  updated_at: string
}

export interface Server {
  id: number
  name: string
  address: string
  agent_version?: string
  last_seen_at?: string | null
  status: 'online' | 'offline'
  is_local: boolean
  xray_running: boolean
  // Agent platform (GOOS/GOARCH, ADR-017) and the one-click upgrade
  // state machine (idle | pending | upgrading | failed | done).
  agent_platform?: string
  upgrade_status?: string
  upgrade_target_version?: string
  upgrade_error?: string
  // Host snapshot + round-trip (ADR-022): the Agent's last reported
  // CPU / memory / disk (remote) or live-collected values (local);
  // null when never measured. rtt_ms is the Agent -> Master
  // round-trip (remote) or the loopback dial (local).
  cpu_percent?: number | null
  mem_percent?: number | null
  disk_percent?: number | null
  metrics_at?: string | null
  rtt_ms?: number | null
  inbound_count: number
  pending_count: number
  created_at: string
  updated_at: string
}

// AgentRelease mirrors internal/api.AgentRelease: one uploaded Agent
// version and its per-platform binaries (with SHA-256).
export interface AgentRelease {
  version: string
  binaries: { platform: string; size_bytes: number; sha256: string }[]
}

export interface RegisteredServer {
  server: Server
  // Plaintext Agent token, returned exactly once at registration (or
  // revoke). The backend stores only its SHA-256 hash, so a lost token
  // can only be replaced by revoking — never recovered or re-shown.
  token: string
}

export interface Me {
  user_id: number
  username: string
  role: string
}

// CertStatus mirrors internal/cert.Status (+ configured_domain when
// ACME is off but a domain is already set).
export interface CertStatus {
  enabled: boolean
  domain: string
  staging: boolean
  has_cert: boolean
  issuer?: string
  not_after?: string
  days_left?: number
  auto_renew: boolean
  cache_dir: string
  source?: string
  renewal_due: boolean
  configured_domain?: string
}

export interface IssuedSubscription {
  id: number
  user_id: number
  token: string
  max_uses?: number | null
  use_count: number
  expires_at?: string | null
  remaining_uses?: number | null
  status?: 'active' | 'expired' | 'exhausted'
  created_at: string
}

// RealityKeypair mirrors POST /api/v1/admin/reality/keypair: a fresh
// `xray x25519` output plus a random shortId. Nothing is persisted
// until the caller creates an inbound with it.
export interface RealityKeypair {
  private_key: string
  public_key: string
  short_id: string
}

export interface PortCheckResult {
  server_id: number
  port: number
  in_use: boolean
  suggested_port: number
  // reason is only present when in_use: why the port is taken —
  // an inbound, or the panel itself (ADR-011).
  reason?: string
}

// SuggestPortResult is GET /inbounds/suggest-port (ADR-023): one
// random free port in 10000-60000 for the simple-mode default.
export interface SuggestPortResult {
  server_id: number
  port: number
}

export interface ProbeResult {
  host: string
  ok: boolean
  latency_ms: number
  error?: string
}

export interface InboundLink {
  link: string
  client_count: number
}

export interface InboundPing {
  ok: boolean
  latency_ms: number
  error?: string
  target: string
}

// TrafficDailyPoint is one day of traffic in a detail response.
export interface TrafficDailyPoint {
  date: string
  up_bytes: number
  down_bytes: number
  // Folded (billable) traffic of the day (ADR-025).
  billed_bytes: number
}

// UserTraffic mirrors GET /api/v1/admin/users/{id}/traffic (ADR-012):
// today, the 30-day quota window, the daily history, and the quota
// verdict (the same window the scanner and the subscription gate use).
export interface UserTraffic {
  user_id: number
  today_up_bytes: number
  today_down_bytes: number
  today_billed_bytes: number
  window_up_bytes: number
  window_down_bytes: number
  window_billed_bytes: number
  window_days: number
  limit_bytes: number
  over_limit: boolean
  daily: TrafficDailyPoint[]
}

// InboundTraffic mirrors GET /api/v1/admin/inbounds/{id}/traffic
// (ADR-012): today, the retention-window total, and the daily history.
export interface InboundTraffic {
  inbound_id: number
  today_up_bytes: number
  today_down_bytes: number
  total_up_bytes: number
  total_down_bytes: number
  total_days: number
  daily: TrafficDailyPoint[]
}

// AuditLog mirrors internal/core/types.go AuditLog. Rows are
// append-only; the API never deletes them.
export interface AuditLog {
  id: number
  actor_user_id?: number | null
  action: string
  target?: string
  detail?: string
  created_at: string
}

export interface AuditListResponse {
  logs: AuditLog[]
  total: number
  limit: number
  offset: number
}

// ProbeRecord mirrors internal/core/types.go ProbeRecord (ADR-015):
// one probe sample. latency_ms is -1 when not measured yet (a server
// snapshot whose Agent never reported an RTT). cpu/mem/disk ride on
// server rows only (ADR-022); inbound rows leave them null.
export interface ProbeRecord {
  id: number
  target_type: 'inbound' | 'server'
  target_id: number
  ok: boolean
  latency_ms: number
  error?: string
  cpu_percent?: number | null
  mem_percent?: number | null
  disk_percent?: number | null
  created_at: string
}

export interface ProbeServerItem {
  id: number
  name: string
  address: string
  status: 'online' | 'offline'
  is_local: boolean
  xray_running: boolean
  // Live values (ADR-022): rtt_ms is the loopback dial for the
  // local server, the heartbeat RTT for a remote one (null when
  // never measured); cpu/mem/disk are the host snapshot.
  rtt_ms?: number | null
  cpu_percent?: number | null
  mem_percent?: number | null
  disk_percent?: number | null
  metrics_at?: string | null
  last_seen_at?: string | null
  latest?: ProbeRecord | null
}

export interface ProbeInboundItem {
  id: number
  server_id: number
  server_is_local: boolean
  name: string
  protocol: string
  port: number
  enabled: boolean
  group: string
  sync_status: Inbound['sync_status']
  latest?: ProbeRecord | null
}

export interface ProbeSummary {
  servers: ProbeServerItem[]
  inbounds: ProbeInboundItem[]
  prober: {
    enabled: boolean
    interval: string
    retention_hours: number
    max_per_target: number
  }
}

export interface ProbeRunResult {
  servers: number
  inbounds: number
  failed: number
  pruned: number
}

// Outbound mirrors internal/core/types.go Outbound (v0.2 P2,
// ADR-016): one custom remote outbound on a server. settings is
// the protocol's client JSON (address, port, credential, security)
// as a JSON string; the form pages parse it into fields and
// serialize it back. Freedom / blackhole are built-ins, never rows.
// Kind "warp" (v0.2 P2, ADR-018) is a managed WARP account: its
// settings are rendered by the warp package from a registered
// account, never hand-written — the form never offers it, and the
// row is read-only except for rename / enable.
export interface Outbound {
  id: number
  server_id: number
  name: string
  kind: 'vless' | 'trojan' | 'shadowsocks' | 'vmess' | 'warp'
  settings: string
  enabled: boolean
  sort: number
  created_at: string
  updated_at: string
}

// WarpStatus mirrors the GET /servers/{id}/warp body (v0.2 P2,
// ADR-018). The account carries no private key: the API never
// returns one.
export interface WarpAccount {
  id: number
  server_id: number
  account_id?: string
  device_id?: string
  public_key?: string
  ipv4?: string
  ipv6?: string
  peer_public_key?: string
  endpoint?: string
  created_at: string
  updated_at: string
}

export interface WarpStatus {
  account: WarpAccount
  outbound_id?: number
}

// TelegramStatus mirrors the GET /telegram/status body (v0.2 P2,
// ADR-018). The token is never in it — only whether one is set.
export interface TelegramStatus {
  configured: boolean
  enabled: boolean
  running: boolean
  username?: string
  admin_chat_ids: number[]
}

// RoutingRule mirrors internal/core/types.go RoutingRule (v0.2 P2,
// ADR-016). sort is the match order (first match wins); match_text
// is kind-specific (domain patterns / IPs / port spec / protocol
// names; empty for kind=inbound, where inbound_id is the match).
// user_id (v0.2, ADR-024) is the optional per-user scope: null =
// all users, set = only that user's traffic.
export interface RoutingRule {
  id: number
  server_id: number
  name?: string
  kind: 'domain' | 'ip' | 'port' | 'protocol' | 'inbound'
  match_text: string
  inbound_id?: number | null
  networks?: string
  target_kind: 'freedom' | 'blackhole' | 'outbound'
  target_outbound_id?: number | null
  user_id?: number | null
  enabled: boolean
  sort: number
  created_at: string
  updated_at: string
}

// InboundChain mirrors internal/core/types.go InboundChain (v0.2
// P2, ADR-016): one inbound's forwarding chain. No row means the
// inbound goes direct (freedom).
export interface InboundChain {
  id: number
  inbound_id: number
  target_kind: 'blackhole' | 'outbound'
  target_outbound_id?: number | null
  enabled: boolean
  created_at: string
  updated_at: string
}

// TOTPStatus mirrors GET /api/v1/admin/totp/status (v0.2, ADR-021).
// The secret is never in it — only whether 2FA is on and how many
// recovery codes are left.
export interface TotpStatus {
  totp_enabled: boolean
  totp_enabled_at?: string | null
  recovery_codes_remaining: number
  has_pending_setup: boolean
}

// TotpSetup mirrors POST /api/v1/admin/totp/setup: the otpauth://
// URI to scan and the base32 secret to type in by hand. Both are
// shown exactly once — the server stores only the encrypted secret.
export interface TotpSetup {
  otpauth_uri: string
  secret: string
}

// TotpEnabled mirrors POST /api/v1/admin/totp/enable: the recovery
// codes are shown exactly once — the server stores only hashes.
export interface TotpEnabled {
  totp_enabled: boolean
  recovery_codes: string[]
}

// SessionView mirrors internal/api.SessionView (v0.2, ADR-021): one
// persistent login session. No token or hash is ever in it.
export interface SessionView {
  id: number
  user_id: number
  username?: string
  user_agent?: string
  created_at: string
  last_seen_at: string
  expires_at: string
  current: boolean
}

// XrayLog mirrors GET /api/v1/admin/logs (v0.2, ADR-021).
export interface XrayLog {
  server_id: number
  source: 'local' | 'agent'
  lines: string[]
  matched: number
  truncated: boolean
  window_truncated: boolean
  exists: boolean
}

// RouteTestResult mirrors xrayconf.MatchResult: the outbound a
// test input would leave through, and what sent it there.
export interface RouteTestResult {
  outbound_tag: string
  matched: boolean
  source: 'chain' | 'rule' | 'default'
  rule_id?: number
  inbound_id?: number
}

// --- Overview (v0.2, ADR-026) ---
//
// Mirrors GET /api/v1/admin/overview (internal/api/overview.go).
// Daily is whole-inbound traffic (attributed + unattributed); the
// today/month totals are attributed user traffic, so the two can
// differ slightly — see ADR-026 §4.

export interface OverviewDailyPoint {
  date: string
  up_bytes: number
  down_bytes: number
}

export interface OverviewExpiringUser {
  user_id: number
  username: string
  expires_at: string
  days_left: number
}

export interface OverviewOverLimitUser {
  user_id: number
  username: string
  traffic_limit_bytes: number
  billed_30d_bytes: number
}

export interface OverviewFailedInbound {
  inbound_id: number
  server_id: number
  server_name: string
  protocol: string
  port: number
  sync_detail: string
}

export interface OverviewResponse {
  servers_total: number
  servers_online: number
  inbounds_total: number
  users_total: number
  users_active: number
  traffic_today_bytes: number
  traffic_month_bytes: number
  daily: OverviewDailyPoint[]
  expiring_users: OverviewExpiringUser[]
  over_limit_users: OverviewOverLimitUser[]
  failed_inbounds: OverviewFailedInbound[]
  cert: CertStatus
  recent_audit: AuditLog[]
}
