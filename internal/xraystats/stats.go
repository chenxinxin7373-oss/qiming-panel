// Package xraystats reads traffic counters from a running Xray's
// StatsService (ADR-012). It deliberately does NOT import xray-core
// or add a gRPC dependency: the collector shells out to the same
// xray binary the applier already requires
// (`xray api statsquery`), and parses the JSON it prints. The CLI is
// Xray's own supported client for this API, and the output shape is
// protobuf JSON — stable across versions. A hand-rolled gRPC client
// would be more code, more risk, and a second Xray client
// implementation to keep in sync.
//
// Counter names (verified live against xray-core 26.11.9):
//
//	user>>>EMAIL>>>traffic>>>uplink      per-client uplink bytes
//	user>>>EMAIL>>>traffic>>>downlink    per-client downlink bytes
//	inbound>>>TAG>>>traffic>>>uplink    per-inbound uplink bytes
//	inbound>>>TAG>>>traffic>>>downlink  per-inbound downlink bytes
//
// EMAIL is the client's email field in the generated config, which
// Qiming sets to the client's UUID — the attribution key. TAG is the
// inbound's Xray tag ("qiming-<inbound id>", see
// xrayconf.InboundTag). Counters are cumulative since the Xray
// process started and reset to zero when it restarts; the Poller
// turns them into per-interval deltas. Zero-value counters are
// returned too (the CLI's JSON omits a zero "value" — it decodes as
// 0), so a user with no traffic in an interval still has a counter.
package xraystats

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Stat is one counter from `xray api statsquery`. Value is 0 when
// the CLI omits it (a zero counter).
type Stat struct {
	Name  string `json:"name"`
	Value int64  `json:"value"`
}

// queryResponse is the CLI's JSON envelope.
type queryResponse struct {
	Stat []Stat `json:"stat"`
}

// Query runs `xray api statsquery` against the API at addr
// ("127.0.0.1:10085") and returns every counter Xray currently has.
// An empty pattern means "all counters"; the caller filters by
// prefix, so no regex semantics leak in from the CLI's -pattern
// flag. A missing binary, a refused connection (Xray down, or
// running the empty config with no API inbound) or a timeout is an
// error — the caller decides whether that is worth logging.
func Query(ctx context.Context, xrayBin, addr string) ([]Stat, error) {
	if xrayBin == "" {
		xrayBin = "xray"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, xrayBin, "api", "statsquery", "--server="+addr, "-t", "5")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("xraystats: xray api statsquery --server=%s: %w: %s", addr, err, strings.TrimSpace(stderr.String()))
	}
	var resp queryResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("xraystats: parse statsquery output: %w (output: %.200s)", err, stdout.String())
	}
	return resp.Stat, nil
}

// Kind is which dimension a counter belongs to.
type Kind string

const (
	KindUser    Kind = "user"
	KindInbound Kind = "inbound"
)

// Counter is a parsed counter name: kind, key (email for a user
// counter, tag for an inbound counter) and direction.
type Counter struct {
	Kind      Kind
	Key       string
	Direction string // "uplink" | "downlink"
}

// ParseCounterName splits "user>>><email>>>>traffic>>>uplink" (or the
// inbound form) into its parts. Anything else — a counter from a
// hand-edited config, a future Xray counter shape — is not an error
// here, just "not a traffic counter": ok=false and the caller skips
// it.
func ParseCounterName(name string) (Counter, bool) {
	parts := strings.Split(name, ">>>")
	if len(parts) != 4 || parts[2] != "traffic" {
		return Counter{}, false
	}
	var kind Kind
	switch parts[0] {
	case "user":
		kind = KindUser
	case "inbound":
		kind = KindInbound
	default:
		return Counter{}, false
	}
	if parts[1] == "" {
		return Counter{}, false
	}
	if parts[3] != "uplink" && parts[3] != "downlink" {
		return Counter{}, false
	}
	return Counter{Kind: kind, Key: parts[1], Direction: parts[3]}, true
}

// Delta is the up/down bytes one counter moved in one poll interval.
type Delta struct {
	Up   int64
	Down int64
}

// Snapshot is one poll's worth of deltas: per-user (keyed by email =
// client UUID) and per-inbound (keyed by tag).
type Snapshot struct {
	Users    map[string]Delta
	Inbounds map[string]Delta
}

// Poller turns cumulative Xray counters into per-interval deltas.
// It remembers the last value it saw for every counter name. A
// counter that goes DOWN means Xray restarted (counters reset to
// zero): the current value is the delta, since it is exactly the
// traffic since the restart. A counter that disappears (a user
// removed from the config) leaves a stale baseline behind; it is
// bounded by the number of clients ever seen and is re-seeded if
// the counter reappears.
//
// First-sight rule: on the Poller's FIRST poll every counter is
// only seeded (no delta) — Xray may have been running long before
// the collector started, and reporting a cumulative counter as a
// delta would backfill pre-collector traffic. But a counter first
// seen on a LATER poll was created after the previous poll (its
// value was 0 at creation), so its whole current value IS this
// interval's traffic and is reported. The distinction matters: a
// user who connects for the first time after the collector started
// must have that first traffic recorded, not swallowed as a
// baseline — the e2e-traffic run caught the old code losing exactly
// that (the inbound delta was recorded while the user's first 74
// bytes vanished).
type Poller struct {
	XrayBin string
	Addr    string

	// query is the stats source; nil means the real Query. Tests
	// inject a stub that returns canned counters.
	query func(ctx context.Context, xrayBin, addr string) ([]Stat, error)

	mu       sync.Mutex
	lastSeen map[string]int64
	primed   bool // true once one poll has completed (see Poll)
}

// PollerOption customizes a Poller. WithQuery replaces the stats
// source: tests inject a stub that returns canned counters, so the
// delta logic is testable without a running Xray.
type PollerOption func(*Poller)

// WithQuery replaces the stats source (see PollerOption).
func WithQuery(q func(ctx context.Context, xrayBin, addr string) ([]Stat, error)) PollerOption {
	return func(p *Poller) { p.query = q }
}

// NewPoller builds a Poller for one Xray's stats API.
func NewPoller(xrayBin, addr string, opts ...PollerOption) *Poller {
	p := &Poller{XrayBin: xrayBin, Addr: addr, lastSeen: map[string]int64{}}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Poll queries the stats API once and returns the deltas since the
// previous poll. An empty snapshot with a nil error means "nothing
// moved" (or "first poll — baselines seeded"). A query error returns
// no snapshot and leaves the baselines untouched, so the next poll
// still computes the delta from the last good values — a failed poll
// never loses traffic, it only delays it. A counter first seen on
// the first poll is only seeded; a counter first seen later reports
// its whole current value (it was created after the previous poll —
// see the Poller doc).
func (p *Poller) Poll(ctx context.Context) (Snapshot, error) {
	query := p.query
	if query == nil {
		query = Query
	}
	stats, err := query(ctx, p.XrayBin, p.Addr)
	if err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{Users: map[string]Delta{}, Inbounds: map[string]Delta{}}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, st := range stats {
		c, ok := ParseCounterName(st.Name)
		if !ok {
			continue
		}
		last, seen := p.lastSeen[st.Name]
		p.lastSeen[st.Name] = st.Value
		if !seen {
			if !p.primed {
				continue // first poll: seed the baseline only.
			}
			// Created since the last poll: its whole current
			// value is this interval's traffic.
			if st.Value == 0 {
				continue
			}
			var m map[string]Delta
			if c.Kind == KindUser {
				m = snap.Users
			} else {
				m = snap.Inbounds
			}
			d := m[c.Key]
			if c.Direction == "uplink" {
				d.Up += st.Value
			} else {
				d.Down += st.Value
			}
			m[c.Key] = d
			continue
		}
		delta := st.Value - last
		if delta < 0 {
			// Xray restarted (or the counter was recreated):
			// the current value is all the traffic since then.
			delta = st.Value
		}
		if delta == 0 {
			continue
		}
		var m map[string]Delta
		if c.Kind == KindUser {
			m = snap.Users
		} else {
			m = snap.Inbounds
		}
		d := m[c.Key]
		if c.Direction == "uplink" {
			d.Up += delta
		} else {
			d.Down += delta
		}
		m[c.Key] = d
	}
	p.primed = true
	return snap, nil
}
