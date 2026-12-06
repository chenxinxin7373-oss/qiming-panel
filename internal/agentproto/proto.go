// Package agentproto defines the Master-Agent protocol shared by both
// binaries (architecture doc §5). One definition, no duplicated structs.
// v0.1: the Agent runs in same-machine mode; the multi-machine WebSocket
// transport is v0.2 — the message shapes are already final here.
package agentproto

import (
	"encoding/json"
	"time"
)

// ProtocolVersion is negotiated at registration; incompatible changes
// bump it and go through version negotiation (doc §5).
const ProtocolVersion = 1

// CertBundle is one domain's TLS certificate + private key, as
// distributed to a node (v0.2 P1, ADR-014 §4). It rides on a Command
// or a PullState, over the already authenticated Master-Agent
// channel — the same channel that already carries REALITY private
// keys inside the desired config, so the trust model does not
// change. The Agent writes it to <config-dir>/certs/<domain>.crt +
// .key before applying, and never logs it.
type CertBundle struct {
	Domain  string `json:"domain"`
	CertPEM []byte `json:"cert_pem"`
	KeyPEM  []byte `json:"key_pem"`
}

// Command is one instruction from Master to Agent. It carries a unique ID
// and the target config version so re-delivery is idempotent: receiving
// the same version twice must report success without re-applying.
// Kind "upgrade" (v0.2 P2, ADR-017) is the one-click Agent upgrade:
// InboundID / ConfigVersion / DesiredConfig are meaningless for it —
// the Upgrade field carries the target version + the SHA-256 of the
// release binary the Agent must download and verify before swapping.
type Command struct {
	ID            string `json:"id"`             // unique per command
	InboundID     int64  `json:"inbound_id"`     // the inbound this command applies to
	ConfigVersion int64  `json:"config_version"` // target desired-state version
	Kind          string `json:"kind"`           // "apply_config" | "reload" | "report" | "upgrade"
	// DesiredConfig is the full Xray config JSON for "apply_config".
	DesiredConfig json.RawMessage `json:"desired_config,omitempty"`
	// Empty marks the desired state as the canonical empty config
	// (ADR-003): the inbound is disabled or has no active clients.
	// The Agent applies it like any other config; the Master records
	// the outcome with the "empty:" sync_detail marker.
	Empty    bool      `json:"empty,omitempty"`
	IssuedAt time.Time `json:"issued_at"`
	// Certs are the TLS certificates the DesiredConfig references
	// (ADR-014 §4): the Agent writes them to its certs dir before
	// applying. Empty for inbounds that do not terminate TLS.
	Certs []CertBundle `json:"certs,omitempty"`
	// Upgrade is the upgrade spec for Kind "upgrade" (ADR-017).
	Upgrade *UpgradeSpec `json:"upgrade,omitempty"`
}

// UpgradeSpec is the target of a one-click Agent upgrade (ADR-017):
// the version the Agent must end up running, and the SHA-256 of the
// release binary for the Agent's platform. The Agent downloads the
// binary from the Master, verifies this checksum, pre-flights the
// new binary (`-version`), and only then swaps it in — an upgrade
// with a wrong or missing checksum never touches the running binary.
type UpgradeSpec struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// UpgradeResult is the Agent's reply to an upgrade command
// (ADR-017). Status is "started" (download begun — the Master moves
// the server to upgrading), "succeeded" (already running the target
// version — no download needed), or "failed" (with Error). A
// successful swap is NOT reported this way: the old process execs
// the new binary, and the new process's hello — carrying the new
// AgentVersion — is what marks the upgrade done on the Master.
type UpgradeResult struct {
	CommandID     string `json:"command_id"`
	TargetVersion string `json:"target_version"`
	Status        string `json:"status"` // started | succeeded | failed
	Error         string `json:"error,omitempty"`
	AgentVersion  string `json:"agent_version"`
}

// --- v0.2 log viewing (docs/adr/ADR-021.md) ---
//
// Message types:
//   - "log_request":  Master -> Agent. Wraps a LogRequest: fetch the
//     tail of this Agent's Xray log, with the same filters and caps
//     the Master's local log endpoint applies.
//   - "log_response": Agent -> Master. Wraps a LogResponse: the
//     filtered tail, or an error. The RequestID echoes the request
//     so the Master can match an out-of-order reply to its waiter.
//
// Remote logs need the live WebSocket: the HTTP pull channel has no
// request/response round-trip for an ad-hoc read (a heartbeat answer
// can only carry desired state), so a disconnected Agent's logs are
// reported unavailable instead of silently stale.
type LogRequest struct {
	RequestID string `json:"request_id"`
	MaxLines  int    `json:"max_lines"`
	Keyword   string `json:"keyword,omitempty"`
	Level     string `json:"level,omitempty"`
}

// LogResponse is the Agent's answer to a LogRequest.
type LogResponse struct {
	RequestID       string   `json:"request_id"`
	Lines           []string `json:"lines"`
	Matched         int      `json:"matched"`
	Truncated       bool     `json:"truncated"`
	WindowTruncated bool     `json:"window_truncated"`
	Exists          bool     `json:"exists"`
	Error           string   `json:"error,omitempty"`
}

// Result is the Agent's reply to a Command.
type Result struct {
	CommandID     string `json:"command_id"`
	InboundID     int64  `json:"inbound_id,omitempty"`
	ConfigVersion int64  `json:"config_version"`
	OK            bool   `json:"ok"`
	Error         string `json:"error,omitempty"`
	// Empty echoes the Command's Empty flag so the Master records
	// the "empty:" marker without re-deriving it.
	Empty        bool      `json:"empty,omitempty"`
	AppliedAt    time.Time `json:"applied_at"`
	AgentVersion string    `json:"agent_version"`
	// Platform is the GOOS/GOARCH this Agent runs on (ADR-017):
	// the Master records it on the server row so the admin knows
	// which release binary an upgrade needs.
	Platform string `json:"platform,omitempty"`
}

// HostMetrics is one host's CPU / memory / disk usage snapshot, as
// reported by an Agent (v0.2, ADR-022). Every field is a pointer:
// nil means "not measured at this sample" — the first sample has no
// CPU baseline yet (CPU% is a delta), and an Agent on a host without
// /proc reports nothing at all — never a faked zero. The Master
// stores the last reported values on the server row (migration
// 017) and records them on the probe_history server rows. Old
// Agents simply omit the field: the heartbeat stays readable, and
// the Master keeps showing "—" for their metrics.
type HostMetrics struct {
	CPUPercent  *float64 `json:"cpu_percent,omitempty"`
	MemPercent  *float64 `json:"mem_percent,omitempty"`
	DiskPercent *float64 `json:"disk_percent,omitempty"`
}

// Report is the Agent's periodic status + traffic push.
type Report struct {
	ServerID     int64  `json:"server_id"`
	AgentVersion string `json:"agent_version"`
	Online       bool   `json:"online"`
	// Traffic is per-user bytes since the last report; the Master
	// aggregates, the Agent never decides quota (doc §6).
	Traffic []TrafficSample `json:"traffic,omitempty"`
	// Host is a minimal host snapshot; detailed probing is v0.2.
	CPUPercent float64   `json:"cpu_percent,omitempty"`
	MemPercent float64   `json:"mem_percent,omitempty"`
	ReportedAt time.Time `json:"reported_at"`
}

// TrafficSample is one user's traffic delta since the Agent's last
// report (v0.2 P1, ADR-012). The Agent keys it by the client's UUID
// — the email in the generated Xray config, which is also the stats
// counter name — because the Agent has no user ids: it never sees the
// Master's database. The Master resolves the UUID to (user, node)
// via the clients table; an unresolvable UUID is recorded as
// unattributed traffic, never dropped and never charged to a user.
type TrafficSample struct {
	UUID      string `json:"uuid"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
}

// InboundTrafficSample is one inbound's whole-traffic delta since the
// Agent's last report (v0.2 P1, ADR-012): the inbound>>>tag counter,
// which includes attributed users plus unattributed bytes. The
// Master verifies the inbound belongs to the reporting server.
type InboundTrafficSample struct {
	InboundID int64 `json:"inbound_id"`
	UpBytes   int64 `json:"up_bytes"`
	DownBytes int64 `json:"down_bytes"`
}

// Registration is the Agent's first contact: a one-time code is exchanged
// for a long-lived per-server token (doc §5). The token itself is never
// stored in plaintext on the Master — only its hash (see store.servers).
type Registration struct {
	OneTimeCode  string `json:"one_time_code"`
	AgentVersion string `json:"agent_version"`
	Hostname     string `json:"hostname,omitempty"`
}

// --- v0.2 transport (docs/adr/ADR-005.md) ---
//
// The WebSocket channel carries Envelope frames: one JSON object per
// frame, {"type": ..., "payload": ...}. HTTP pull uses the same Command
// / PullState shapes as plain JSON bodies, so the Agent applies one
// code path no matter which channel delivered the desired state.
//
// Message types:
//   - "hello":     Agent -> Master on WS connect. Carries the Agent's
//     version and the config versions it currently has applied, so the
//     Master can send exactly the final state it is missing (offline
//     agents only align to the final state, never replay history).
//   - "command":   Master -> Agent. Wraps a Command.
//   - "result":    Agent -> Master. Wraps a Result.
//   - "heartbeat": Agent -> Master. Liveness + Xray state + applied
//     versions + host metrics + Agent->Master RTT (ADR-022). The
//     Master answers with a "commands" envelope listing any desired
//     state the Agent is behind on, so a heartbeat also works as a
//     lightweight pull.
//   - "commands":  Master -> Agent. A batch of Commands (reply to a
//     hello or a heartbeat).
//   - "upgrade_result": Agent -> Master. Wraps an UpgradeResult
//     (ADR-017): the outcome of an upgrade command — started,
//     succeeded (already on the target version) or failed. A
//     successful binary swap is reported by the new process's hello
//     instead, not by this message.
//   - "log_request":  Master -> Agent. Wraps a LogRequest (ADR-021).
//   - "log_response": Agent -> Master. Wraps a LogResponse (ADR-021).
//
// HeartbeatInterval is how often the Agent reports in; OfflineAfter is
// how long without any authenticated agent contact before the Master
// marks the server offline (three missed heartbeats).
const (
	HeartbeatInterval = 30 * time.Second
	OfflineAfter      = 3 * HeartbeatInterval
)

// Envelope is one WebSocket frame.
type Envelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// MarshalEnvelope wraps v in an Envelope of the given type.
func MarshalEnvelope(msgType string, v any) ([]byte, error) {
	var raw json.RawMessage
	if v != nil {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return json.Marshal(Envelope{Type: msgType, Payload: raw})
}

// UnmarshalEnvelope splits a frame into its type and raw payload.
func UnmarshalEnvelope(b []byte) (string, json.RawMessage, error) {
	var env Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return "", nil, err
	}
	return env.Type, env.Payload, nil
}

// AppliedVersion is one inbound's state as the Agent last applied it.
// The Master compares it against the inbound's config_version to
// decide what (if anything) to send — never a full re-apply of state
// the Agent already has.
type AppliedVersion struct {
	InboundID     int64  `json:"inbound_id"`
	ConfigVersion int64  `json:"config_version"`
	SyncStatus    string `json:"sync_status,omitempty"`
}

// Hello is the Agent's first frame on a new WebSocket connection.
type Hello struct {
	ProtocolVersion int64  `json:"protocol_version"`
	AgentVersion    string `json:"agent_version"`
	Hostname        string `json:"hostname,omitempty"`
	// Platform is the GOOS/GOARCH this Agent runs on (ADR-017).
	Platform string `json:"platform,omitempty"`
	// Host is this Agent's host snapshot at connect time (ADR-022):
	// the Master populates the server row without waiting for the
	// first heartbeat. Nil when the Agent cannot measure its host.
	Host        *HostMetrics     `json:"host,omitempty"`
	XrayRunning bool             `json:"xray_running"`
	Applied     []AppliedVersion `json:"applied,omitempty"`
}

// Heartbeat is the Agent's periodic liveness report (also sent over
// HTTP POST /api/v1/agent/heartbeat when the WebSocket is down).
// Traffic / InboundTraffic ride on the heartbeat (v0.2 P1, ADR-012):
// the Agent collects its local Xray's stats deltas just before
// sending, and the Master records them. A heartbeat that carries no
// traffic (first poll after an Agent restart seeds the baselines)
// simply has empty lists — the absence is normal, not a gap.
type Heartbeat struct {
	AgentVersion string `json:"agent_version"`
	// Platform is the GOOS/GOARCH this Agent runs on (ADR-017).
	Platform       string                 `json:"platform,omitempty"`
	XrayRunning    bool                   `json:"xray_running"`
	Applied        []AppliedVersion       `json:"applied,omitempty"`
	Traffic        []TrafficSample        `json:"traffic,omitempty"`
	InboundTraffic []InboundTrafficSample `json:"inbound_traffic,omitempty"`
	// Host is this Agent's host snapshot at heartbeat time
	// (ADR-022): CPU / memory / disk usage, collected just before
	// sending, like the traffic deltas. Nil when the Agent cannot
	// measure its host; an old Agent omits it entirely and the
	// Master leaves the stored snapshot alone.
	Host *HostMetrics `json:"host,omitempty"`
	// RTTMs is the Agent -> Master round-trip in ms, measured by
	// the Agent (ADR-022): the WebSocket ping/pong time on the WS
	// path, the heartbeat POST time on the HTTP path. 0 means "not
	// measured yet" (no ping answered since connect) and is
	// omitted on the wire; the Master then leaves the stored RTT
	// alone. Old Agents omit it; their server rows keep latency -1.
	RTTMs      int64     `json:"rtt_ms,omitempty"`
	ReportedAt time.Time `json:"reported_at"`
}

// Commands is the Master's reply to a hello or heartbeat: every
// desired state the Agent is behind on, final versions only.
type Commands struct {
	Commands []Command `json:"commands"`
}

// PullInbound is one inbound's desired state in an HTTP pull response.
type PullInbound struct {
	InboundID     int64           `json:"inbound_id"`
	ConfigVersion int64           `json:"config_version"`
	Empty         bool            `json:"empty"`
	DesiredConfig json.RawMessage `json:"desired_config"`
}

// PullState is the HTTP pull response (GET /api/v1/agent/pull): the
// full final desired state of every inbound on the Agent's server.
// The Agent applies any entry whose version is newer than what it
// has applied, and reports each outcome via POST /api/v1/agent/result.
type PullState struct {
	ServerID int64         `json:"server_id"`
	Inbounds []PullInbound `json:"inbounds"`
	IssuedAt time.Time     `json:"issued_at"`
	// Certs are the TLS certificates any of the Inbounds references
	// (ADR-014 §4): the Agent writes them before applying. Empty
	// when no inbound on this server terminates TLS.
	Certs []CertBundle `json:"certs,omitempty"`
	// Upgrade is a pending one-click upgrade (ADR-017): the Agent
	// downloads the release binary for its platform and swaps it
	// in. Nil when no upgrade is pending for this server.
	Upgrade *UpgradeSpec `json:"upgrade,omitempty"`
}

// IsStale reports whether a server whose last authenticated contact
// was lastSeen should be marked offline at now. Kept pure so the
// sweeper logic is unit-testable without a clock.
func IsStale(lastSeen time.Time, now time.Time) bool {
	return now.Sub(lastSeen) > OfflineAfter
}
