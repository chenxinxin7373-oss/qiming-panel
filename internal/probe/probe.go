// Package probe is the server probing / status surface.
// v0.2 only — this file intentionally contains interfaces and TODOs,
// no implementation (ADR-001).
package probe

import (
	"context"
	"time"
)

// Prober checks a server's liveness and collects host metrics.
type Prober interface {
	// Probe returns one snapshot: online, CPU / memory / disk, latency.
	Probe(ctx context.Context, serverID int64) (Snapshot, error)
	// History returns recent snapshots for trend display.
	History(ctx context.Context, serverID int64, since time.Time) ([]Snapshot, error)
}

type Snapshot struct {
	ServerID   int64
	Online     bool
	CPUPercent float64
	MemPercent float64
	DiskPercent float64
	LatencyMs  int64
	At         time.Time
}

// TODO(v0.2): implement Prober from Agent Reports (agentproto.Report)
// plus active TCP/TLS probing; store snapshots and expose trends.
