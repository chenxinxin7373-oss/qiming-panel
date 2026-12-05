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

// Command is one instruction from Master to Agent. It carries a unique ID
// and the target config version so re-delivery is idempotent: receiving
// the same version twice must report success without re-applying.
type Command struct {
	ID            string `json:"id"`             // unique per command
	ConfigVersion int64  `json:"config_version"` // target desired-state version
	Kind          string `json:"kind"`           // "apply_config" | "reload" | "report"
	// DesiredConfig is the full Xray config JSON for "apply_config".
	DesiredConfig json.RawMessage `json:"desired_config,omitempty"`
	IssuedAt      time.Time       `json:"issued_at"`
}

// Result is the Agent's reply to a Command.
type Result struct {
	CommandID     string    `json:"command_id"`
	ConfigVersion int64     `json:"config_version"`
	OK            bool      `json:"ok"`
	Error         string    `json:"error,omitempty"`
	AppliedAt     time.Time `json:"applied_at"`
	AgentVersion  string    `json:"agent_version"`
}

// Report is the Agent's periodic status + traffic push.
type Report struct {
	ServerID    int64     `json:"server_id"`
	AgentVersion string   `json:"agent_version"`
	Online      bool      `json:"online"`
	// Traffic is per (user, node) bytes since the last report; the Master
	// aggregates, the Agent never decides quota (doc §6).
	Traffic     []TrafficSample `json:"traffic,omitempty"`
	// Host is a minimal host snapshot; detailed probing is v0.2.
	CPUPercent  float64   `json:"cpu_percent,omitempty"`
	MemPercent  float64   `json:"mem_percent,omitempty"`
	ReportedAt  time.Time `json:"reported_at"`
}

type TrafficSample struct {
	UserID   int64 `json:"user_id"`
	NodeID   int64 `json:"node_id"`
	UpBytes  int64 `json:"up_bytes"`
	DownBytes int64 `json:"down_bytes"`
}

// Registration is the Agent's first contact: a one-time code is exchanged
// for a long-lived per-server token (doc §5). The token itself is never
// stored in plaintext on the Master — only its hash (see store.servers).
type Registration struct {
	OneTimeCode string `json:"one_time_code"`
	AgentVersion string `json:"agent_version"`
	Hostname    string `json:"hostname,omitempty"`
}
