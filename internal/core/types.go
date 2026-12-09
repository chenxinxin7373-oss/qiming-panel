// Package core holds the domain types and services for Qiming.
// It has no dependency on storage or HTTP: store and api depend on it,
// never the other way round (see ADR-001 §4 module rules).
package core

import "time"

// Role is the two-level role model from the architecture doc §4.
type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

// Status is the soft-delete / enable model: users are deactivated, never
// physically deleted (ADR-001 §6).
type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
	StatusExpired  Status = "expired"
)

// User — users table. traffic_limit_bytes is the plan-derived quota in
// effect for this user; expires_at is the package expiry.
//
// Billing downgrade (v0.2, ADR-025): OriginalPlanID / DowngradedAt /
// GraceExpiresAt record a downgrade in progress. OriginalPlanID is
// the plan the user had before expiry (the plan a renewal inside the
// grace period restores); DowngradedAt is when the scanner switched
// the user to the fallback plan; GraceExpiresAt is the grace deadline
// fixed at downgrade time. All three are nil for a user that never
// downgraded; DowngradedAt/GraceExpiresAt are cleared when the grace
// period ends and the user finally expires.
//
// TOTP (v0.2, ADR-021): TOTPEnabled marks an enrolled authenticator.
// TOTPSecretEnc is the AES-256-GCM ciphertext of the base32 secret
// (never plaintext, never a hash — verification needs the secret
// itself); TOTPPendingSecretEnc is the not-yet-verified secret from
// setup, promoted to TOTPSecretEnc only after one code verifies.
type User struct {
	ID                   int64      `json:"id"`
	Username             string     `json:"username"`
	PasswordHash         string     `json:"-"`
	Role                 Role       `json:"role"`
	Status               Status     `json:"status"`
	PlanID               *int64     `json:"plan_id,omitempty"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	TrafficLimitBytes    int64      `json:"traffic_limit_bytes"`
	TrafficResetDay      int        `json:"traffic_reset_day"`
	OriginalPlanID       *int64     `json:"original_plan_id,omitempty"`
	DowngradedAt         *time.Time `json:"downgraded_at,omitempty"`
	GraceExpiresAt       *time.Time `json:"grace_expires_at,omitempty"`
	TOTPEnabled          bool       `json:"totp_enabled"`
	TOTPSecretEnc        string     `json:"-"`
	TOTPPendingSecretEnc string     `json:"-"`
	TOTPEnabledAt        *time.Time `json:"totp_enabled_at,omitempty"`
	// Telegram 绑定 (v0.3, ADR-035): chat_id 供重置通知用；绑定码
	// 只存 SHA-256 hash + 过期时间，永不进 JSON（hash 绝不向前端
	// 输出，明文码只在生成接口返回一次）。
	TelegramChatID        *int64     `json:"telegram_chat_id,omitempty"`
	TelegramBindCodeHash  string     `json:"-"`
	TelegramBindExpiresAt *time.Time `json:"-"`
	CreatedAt             time.Time  `json:"created_at"`
	UpdatedAt             time.Time  `json:"updated_at"`
}

// Session — sessions table (v0.2, ADR-021): one login session. Only
// the SHA-256 hash of the token is stored (same pattern as
// subscription / agent tokens); the plaintext lives only in the
// HttpOnly cookie. Username is joined from users for the admin
// session list and is never a stored column.
type Session struct {
	ID         int64     `json:"id"`
	TokenHash  string    `json:"-"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Plan — plans table. price_note is a note only; the open-source edition
// does no payment (architecture doc §6).
//
// Billing (v0.2, ADR-025): DirectionMultiplier is the plan's direction
// rate — 1 = 单向 (up+down ×1), 2 = 双向 (up+down ×2); billed traffic
// is (up+down) × direction × the inbound's node rate. FallbackPlanID
// is the plan an expired user downgrades to (nil = no downgrade:
// expiry stops service as before); GraceDays is the grace period in
// days during which the downgrade holds and a renewal restores the
// original plan (0 = no grace: expiry stops service directly, the
// fallback is never entered).
// TemplateID (v0.3, ADR-033) is the Clash subscription template bound
// to the plan (nil = no template: the subscription falls back to the
// system default template, then to the built-in renderer).
type Plan struct {
	ID                  int64     `json:"id"`
	Name                string    `json:"name"`
	TrafficLimitBytes   int64     `json:"traffic_limit_bytes"`
	DurationDays        int       `json:"duration_days"`
	NodeGroupID         *int64    `json:"node_group_id,omitempty"`
	PriceNote           string    `json:"price_note,omitempty"`
	DirectionMultiplier float64   `json:"direction_multiplier"`
	FallbackPlanID      *int64    `json:"fallback_plan_id,omitempty"`
	TemplateID          *int64    `json:"template_id,omitempty"`
	GraceDays           int       `json:"grace_days"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// SubTemplate — templates table (v0.3, ADR-033): a declarative Clash
// subscription template. Format is 'clash' only this round; Content
// is the raw template text with __PROXY_NODES__ / __PROXY_PROVIDERS__
// placeholders and a `proxies: null` injection point (see
// sub.RenderClashTemplated). IsDefault marks the system default
// template — at most one row has it set.
type SubTemplate struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Format    string    `json:"format"`
	Content   string    `json:"content"`
	IsDefault bool      `json:"is_default"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Server — servers table. AgentTokenHash stores only the hash of the
// per-server agent token (one server's leak must not affect others).
// Address is the dialable hostname/IP used in subscriptions; Name is
// only a display label and must never be used as the dial address
// (migration 003).
// IsLocal (migration 005) marks the same-machine server row: it has no
// Agent, is served by the same-machine auto-applier, and the offline
// sweeper never touches it. XrayRunning is the Agent's last reported
// Xray process state, refreshed by every heartbeat.
// Host metrics (migration 017, ADR-022): CPUPercent / MemPercent /
// DiskPercent are the Agent's last reported host snapshot for a
// remote server (MetricsAt is the heartbeat that carried them); the
// local row is overlaid live at read time and its stored values stay
// NULL. RTTMs is the Agent -> Master round-trip in ms from the same
// heartbeat (local row: the loopback dial, also live). A nil field
// means "never measured" — an old Agent predates the fields, and a
// first sample has no CPU baseline yet — never a zero.
type Server struct {
	ID                   int64      `json:"id"`
	Name                 string     `json:"name"`
	Address              string     `json:"address"`
	AgentTokenHash       string     `json:"-"`
	AgentVersion         string     `json:"agent_version,omitempty"`
	LastSeenAt           *time.Time `json:"last_seen_at,omitempty"`
	Status               string     `json:"status"`
	IsLocal              bool       `json:"is_local"`
	XrayRunning          bool       `json:"xray_running"`
	CPUPercent           *float64   `json:"cpu_percent,omitempty"`
	MemPercent           *float64   `json:"mem_percent,omitempty"`
	DiskPercent          *float64   `json:"disk_percent,omitempty"`
	MetricsAt            *time.Time `json:"metrics_at,omitempty"`
	RTTMs                *int64     `json:"rtt_ms,omitempty"`
	AgentPlatform        string     `json:"agent_platform,omitempty"`
	UpgradeStatus        string     `json:"upgrade_status,omitempty"`
	UpgradeTargetVersion string     `json:"upgrade_target_version,omitempty"`
	UpgradeError         string     `json:"upgrade_error,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// Inbound — inbounds table. Settings / StreamSettings are JSON blobs
// validated by xrayconf before they ever reach Xray.
// Enabled is the soft-delete flag (migration 002): a disabled inbound is
// excluded from subscriptions and from the desired config; it is never
// physically deleted (doc §6).
// Group (migration 012, ADR-015) is a free-text group label, "" =
// ungrouped. It is display metadata only: changing it never bumps
// config_version and never triggers an apply.
//
// BillingMultiplier (migration 021, ADR-025) is the inbound's node
// rate: billed traffic on this inbound is (up+down) × the user's
// plan direction rate × this rate. 1.0 = no markup; 0.1–100. It is
// billing metadata only: changing it never bumps config_version and
// never triggers an apply, and it never rewrites history — only
// traffic recorded after the change is folded at the new rate.
type Inbound struct {
	ID                int64   `json:"id"`
	ServerID          int64   `json:"server_id"`
	Protocol          string  `json:"protocol"` // v0.1: only "vless"
	Port              int     `json:"port"`
	Settings          string  `json:"settings"`        // JSON
	StreamSettings    string  `json:"stream_settings"` // JSON
	BillingMultiplier float64 `json:"billing_multiplier"`
	ConfigVersion     int64   `json:"config_version"`
	SyncStatus        string  `json:"sync_status"`           // pending | syncing | synced | failed
	SyncDetail        string  `json:"sync_detail,omitempty"` // last apply failure, '' on success
	Enabled           bool    `json:"enabled"`
	Group             string  `json:"group"`
	// Sort is the display order on a server (migration 018, ADR-023):
	// the inbound list, the subscription order and the desired-config
	// merge all follow (sort, id). New inbounds append at max(sort)+1;
	// a drag reorder writes dense 0..n-1.
	Sort      int       `json:"sort"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Node — nodes table. The inbound is the single source of truth for
// protocol parameters; a node only carries the subscription-facing
// display model and must never duplicate protocol params (doc §4).
type Node struct {
	ID        int64     `json:"id"`
	InboundID int64     `json:"inbound_id"`
	Name      string    `json:"name"`
	GroupID   *int64    `json:"group_id,omitempty"`
	Enabled   bool      `json:"enabled"`
	Sort      int       `json:"sort"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Client — clients table: the grant of a user on an inbound.
// Traffic attribution is by (user_id, inbound_id) through this row.
// A row is the user's credential bundle for that inbound: UUID for
// VLESS, Password for Trojan / Shadowsocks (v0.2, ADR-009). Both are
// generated together at creation; Password is empty only for rows
// created before migration 007, which the Master backfills at startup.
type Client struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	InboundID int64     `json:"inbound_id"`
	UUID      string    `json:"uuid"`
	Password  string    `json:"password,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TrafficStat — traffic_stats table: daily per-user, per-node aggregates.
// Agent reports land as raw rows first, then aggregate by day (doc §6).
// BilledBytes is the folded (billable) traffic of the same bytes:
// (up+down) × plan direction rate × inbound node rate, computed once
// per recorded increment at record time (ADR-025). Up/DownBytes stay
// the raw counters; BilledBytes is what the quota / over-limit check
// reads. A multiplier change never rewrites BilledBytes on old rows —
// only increments recorded after the change fold at the new rate.
type TrafficStat struct {
	ID          int64     `json:"id"`
	UserID      int64     `json:"user_id"`
	NodeID      int64     `json:"node_id"`
	Date        string    `json:"date"` // YYYY-MM-DD
	UpBytes     int64     `json:"up_bytes"`
	DownBytes   int64     `json:"down_bytes"`
	BilledBytes int64     `json:"billed_bytes"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// InboundTrafficStat — inbound_traffic_stats table (v0.2 P1, ADR-012):
// daily per-inbound totals from Xray's inbound>>>tag counters. This
// is the inbound's whole traffic — attributed users plus unattributed
// bytes — so it is the number the inbound list shows, and it never
// disagrees with the sum of the user rows by more than the
// unattributed remainder.
type InboundTrafficStat struct {
	ID        int64     `json:"id"`
	InboundID int64     `json:"inbound_id"`
	Date      string    `json:"date"` // YYYY-MM-DD
	UpBytes   int64     `json:"up_bytes"`
	DownBytes int64     `json:"down_bytes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// UnattributedTraffic — unattributed_traffic table (v0.2 P1, ADR-012):
// user-counter bytes whose email (client UUID) maps to no clients
// row. They are kept, with the counter name and the server they came
// from, instead of being dropped or charged to the wrong user.
// InboundID is set when the report carried one (Agent inbound
// samples); for a bare user counter it is nil — the counter name
// alone cannot say which inbound it belonged to.
type UnattributedTraffic struct {
	ID        int64     `json:"id"`
	ServerID  int64     `json:"server_id"`
	InboundID *int64    `json:"inbound_id,omitempty"`
	Counter   string    `json:"counter"`
	Date      string    `json:"date"` // YYYY-MM-DD
	UpBytes   int64     `json:"up_bytes"`
	DownBytes int64     `json:"down_bytes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Subscription — subscriptions table. TokenHash only; the plaintext token
// is shown exactly once at creation time.
//
// v0.2 P1 (ADR-013): a subscription can be temporary — MaxUses limits
// the number of /sub/ hits (nil = unlimited), ExpiresAt limits its
// lifetime (nil = never expires). RemainingUses and Status are derived
// at read time, never stored.
type Subscription struct {
	ID            int64      `json:"id"`
	UserID        int64      `json:"user_id"`
	TokenHash     string     `json:"-"`
	LastAccessAt  *time.Time `json:"last_access_at,omitempty"`
	LastUserAgent string     `json:"last_user_agent,omitempty"`
	MaxUses       *int       `json:"max_uses,omitempty"`
	UseCount      int        `json:"use_count"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	RemainingUses *int       `json:"remaining_uses,omitempty"`
	Status        string     `json:"status,omitempty"` // active | expired | exhausted
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// DeriveStatus fills RemainingUses and Status from the stored limit /
// count / expiry, as of now. A token is expired when its deadline has
// passed (checked before the use count: an expired token must not
// consume a use), exhausted when its uses are spent, active otherwise.
func (s *Subscription) DeriveStatus(now time.Time) {
	if s.MaxUses != nil {
		r := *s.MaxUses - s.UseCount
		if r < 0 {
			r = 0
		}
		s.RemainingUses = &r
	} else {
		s.RemainingUses = nil
	}
	switch {
	case s.ExpiresAt != nil && now.After(*s.ExpiresAt):
		s.Status = "expired"
	case s.MaxUses != nil && s.UseCount >= *s.MaxUses:
		s.Status = "exhausted"
	default:
		s.Status = "active"
	}
}

// Outbound — outbounds table (v0.2 P2, ADR-016): one custom
// remote outbound on a server. Freedom and blackhole are built-ins,
// never rows. Settings is the protocol's client JSON (address,
// port, credential, security); it is admin-only, like the clients
// table's password — the API never puts it in a subscription, and
// the frontend only shows it on the admin outbound form.
// Kind "warp" (v0.2 P2, ADR-018) is a managed WARP account: its
// settings are rendered by the warp package from warp_accounts,
// never hand-written — the manual create path refuses it, and the
// PATCH path refuses settings / kind changes on it.
// Outbound — outbounds table (v0.2 P2, ADR-016): one custom
// remote outbound on a server. Freedom and blackhole are built-ins,
// never rows. Settings is the protocol's client JSON (address,
// port, credential, security); it is admin-only, like the clients
// table's password — the API never puts it in a subscription, and
// the frontend only shows it on the admin outbound form.
// Kind "warp" (v0.2 P2, ADR-018) is a managed WARP account: its
// settings are rendered by the warp package from warp_accounts,
// never hand-written — the manual create path refuses it, and the
// PATCH path refuses settings / kind changes on it.
type Outbound struct {
	ID        int64     `json:"id"`
	ServerID  int64     `json:"server_id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`     // vless | trojan | shadowsocks | vmess | warp
	Settings  string    `json:"settings"` // JSON
	Enabled   bool      `json:"enabled"`
	Sort      int       `json:"sort"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WarpAccount — warp_accounts table (v0.2 P2, ADR-018): one
// registered Cloudflare WARP account per server. The private key
// is admin-only like the clients table's password: it is stored
// (the tunnel needs it on every render) but never returned by any
// API — the warp status response carries only the public fields.
// ClientID is the base64 account identifier whose first three
// decoded bytes are the WireGuard "reserved" field.
type WarpAccount struct {
	ID            int64     `json:"id"`
	ServerID      int64     `json:"server_id"`
	AccountID     string    `json:"account_id,omitempty"`
	DeviceID      string    `json:"device_id,omitempty"`
	LicenseKey    string    `json:"license_key,omitempty"`
	ClientID      string    `json:"-"`
	PrivateKey    string    `json:"-"`
	PublicKey     string    `json:"public_key,omitempty"`
	IPv4          string    `json:"ipv4,omitempty"`
	IPv6          string    `json:"ipv6,omitempty"`
	PeerPublicKey string    `json:"peer_public_key,omitempty"`
	Endpoint      string    `json:"endpoint,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// RoutingRule — routing_rules table (v0.2 P2, ADR-016): one routing
// rule on a server, matched in Sort order (first match wins).
// Kind is the match dimension: domain, ip, port, protocol or
// inbound. MatchText holds the kind's value (comma-separated
// patterns / IPs / port spec / protocol names); for kind=inbound
// the match is InboundID and MatchText is empty. Networks is ""
// (any) or a comma-separated subset of tcp/udp. TargetKind is
// freedom, blackhole or outbound (TargetOutboundID then holds the
// outbounds row).
//
// UserID (v0.2, ADR-024) is an optional per-user scope: when set,
// the rule only matches traffic authenticated as that user (the
// Xray routing rule "user" field, matched against the client email
// — the client UUID — on the inbound the traffic came in on).
// nil means "all users", exactly as before. The user resolves to
// their client UUIDs on the server at desired-config build time;
// a user with no client on the server makes the spec build fail
// loudly, like a rule pointing at a deleted outbound.
type RoutingRule struct {
	ID               int64     `json:"id"`
	ServerID         int64     `json:"server_id"`
	Name             string    `json:"name,omitempty"`
	Kind             string    `json:"kind"` // domain | ip | port | protocol | inbound
	MatchText        string    `json:"match_text"`
	InboundID        *int64    `json:"inbound_id,omitempty"`
	Networks         string    `json:"networks,omitempty"`
	TargetKind       string    `json:"target_kind"` // freedom | blackhole | outbound
	TargetOutboundID *int64    `json:"target_outbound_id,omitempty"`
	UserID           *int64    `json:"user_id,omitempty"`
	Enabled          bool      `json:"enabled"`
	Sort             int       `json:"sort"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// InboundChain — inbound_chains table (v0.2 P2, ADR-016): the
// forwarding chain of one inbound — its traffic leaves through the
// target instead of the default freedom outbound. At most one chain
// per inbound (UNIQUE inbound_id); a chain to freedom is the same
// as no chain and is not stored. TargetKind is blackhole or
// outbound.
type InboundChain struct {
	ID               int64     `json:"id"`
	InboundID        int64     `json:"inbound_id"`
	TargetKind       string    `json:"target_kind"` // blackhole | outbound
	TargetOutboundID *int64    `json:"target_outbound_id,omitempty"`
	Enabled          bool      `json:"enabled"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Certificate — certificates table. v0.2 only (ACME); kept in the schema
// from day one so v0.2 does not need a reshaping migration.
type Certificate struct {
	ID        int64      `json:"id"`
	Domain    string     `json:"domain"`
	Issuer    string     `json:"issuer,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	ServerIDs string     `json:"server_ids"` // JSON array of server ids
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// AuditLog — audit_logs table. Config changes and permission-sensitive
// operations must land here; ordinary users cannot see or delete them.
type AuditLog struct {
	ID          int64     `json:"id"`
	ActorUserID *int64    `json:"actor_user_id,omitempty"`
	Action      string    `json:"action"`
	Target      string    `json:"target,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// ProbeRecord — probe_history table (v0.2 P1, ADR-015): one probe
// sample. TargetType is "inbound" (a port probe: TCP dial, or a UDP
// bind check for Hysteria2 — LatencyMs is the dial time in ms) or
// "server" (an online snapshot — LatencyMs is the round-trip to the
// Master: the loopback dial for the local server, the Agent
// heartbeat's RTT for a remote one; -1 only when the Agent had not
// measured yet, ADR-022). OK=false rows carry the reason in
// Error. CPUPercent / MemPercent / DiskPercent are the host snapshot
// recorded with a server row (migration 017, ADR-022); inbound rows
// leave them nil. The prober is the only writer; the probe page reads.
type ProbeRecord struct {
	ID          int64     `json:"id"`
	TargetType  string    `json:"target_type"` // inbound | server
	TargetID    int64     `json:"target_id"`
	OK          bool      `json:"ok"`
	LatencyMs   int64     `json:"latency_ms"` // -1 = not measured yet (remote server whose Agent never reported an RTT)
	Error       string    `json:"error,omitempty"`
	CPUPercent  *float64  `json:"cpu_percent,omitempty"`
	MemPercent  *float64  `json:"mem_percent,omitempty"`
	DiskPercent *float64  `json:"disk_percent,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}
