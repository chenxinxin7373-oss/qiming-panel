// Prober (v0.2 P1, ADR-015): background observation of inbound
// liveness and server online status, persisted as probe_history.
//
//   - What is probed: every ENABLED inbound, and every server.
//     Disabled inbounds are intentionally stopped and are skipped,
//     not recorded as failures.
//   - How an inbound is probed: TCP inbounds are dialled (the
//     Master itself for a local server, the server's dial address
//     for a remote one — the same dial handleInboundPing uses).
//     Hysteria2 is UDP: a UDP dial "succeeds" even when nothing
//     listens, so a local Hysteria2 inbound is checked against the
//     kernel's bound UDP sockets (xrayconf.UDPPortBound, the same
//     check ProbeListeners uses after an apply). A remote UDP
//     inbound cannot be probed from the Master — the Master never
//     opens a connection to an Agent (ADR-005) and Agents do not
//     report port state — so it is skipped with no row, and the
//     probe page says so instead of showing a permanent failure.
//   - How a server is probed: no dial to the Agent — the Master
//     never opens a connection to an Agent (ADR-005). A server row
//     is a snapshot of the live state (liveServerState, ADR-022):
//     online when the Agent has heartbeated within the staleness
//     window (the sweeper's verdict), offline otherwise. The local
//     server is always online — its liveness is the Master's own
//     process, and the sweeper never touches it. Latency is real
//     now, not -1: the local row carries a loopback dial to the
//     Master's own listen address, a remote row the Agent -> Master
//     round-trip its heartbeat reported (-1 only when the Agent
//     never measured, e.g. an old Agent). The row also carries the
//     host snapshot (CPU / memory / disk): live-collected for the
//     local server, the last heartbeat's values for a remote one.
//   - The prober is observation only: it writes probe_history and
//   - The prober is observation only: it writes probe_history and
//     nothing else. It never touches sync_status, config_version,
//     or the desired config, and a failed probe never triggers an
//     apply — a probe failure is a reading, not a reason to push.
//   - Retention: rows older than RetentionHours (default 24) are
//     pruned, and each target keeps at most MaxPerTarget newest
//     rows (default 100), enforced at the end of every cycle.
package api

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// ProbeConfig wires the prober. Zero values get the defaults
// (Interval 5m, Timeout 3s, RetentionHours 24, MaxPerTarget 100).
// Enabled=false disables probing (and pruning).
type ProbeConfig struct {
	Enabled        bool
	Interval       time.Duration
	Timeout        time.Duration
	RetentionHours int
	MaxPerTarget   int
}

// DefaultProbeConfig is the documented default: 5-minute interval,
// 24-hour retention, 100 samples per target.
func DefaultProbeConfig() ProbeConfig {
	return ProbeConfig{
		Enabled:        true,
		Interval:       5 * time.Minute,
		Timeout:        3 * time.Second,
		RetentionHours: 24,
		MaxPerTarget:   100,
	}
}

// probeRunSummary is one ProbeOnce run: how many inbounds were
// probed and how many of them failed. Server snapshots are recorded
// too, but a server being offline is a state, not a probe failure,
// so it does not count in Failed.
type probeRunSummary struct {
	Servers  int
	Inbounds int
	Failed   int
	Pruned   int64
}

// ConfigureProber installs the prober. It does not start anything;
// call StartProber after the store is ready.
func (s *Server) ConfigureProber(cfg ProbeConfig) {
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Minute
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.RetentionHours <= 0 {
		cfg.RetentionHours = 24
	}
	if cfg.MaxPerTarget <= 0 {
		cfg.MaxPerTarget = 100
	}
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	s.probeCfg = cfg
}

// StartProber runs ProbeOnce immediately (a restart must not wait a
// full interval for the first readings) and then on a ticker, until
// StopProber is called. The Master starts it once at boot. No-op
// when the prober was never configured or is disabled.
func (s *Server) StartProber() {
	s.probeMu.Lock()
	cfg := s.probeCfg
	if cfg.Interval <= 0 || s.probeStop != nil {
		s.probeMu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.probeStop = stop
	s.probeMu.Unlock()
	if !cfg.Enabled {
		return
	}
	go func() {
		_ = s.ProbeOnce(context.Background())
		t := time.NewTicker(cfg.Interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				_ = s.ProbeOnce(context.Background())
			}
		}
	}()
}

// StopProber stops the prober goroutine (tests / shutdown).
func (s *Server) StopProber() {
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	if s.probeStop != nil {
		close(s.probeStop)
		s.probeStop = nil
	}
}

// pingInbound probes one inbound's listen socket and reports
// reachability + latency. It is the shared implementation behind
// POST /inbounds/{id}/ping and the background prober, so a manual
// ping and a scheduled probe can never disagree about what "up"
// means. target is the dialled address (or the UDP bind checked,
// for a local Hysteria2 inbound).
//
// TCP: dial the Master's localhost for a local server, the server's
// dial address for a remote one, with the prober timeout.
// UDP (Hysteria2 only): local — the kernel bind table; remote —
// not probeable from the Master (see the package doc), reported as
// ok=false with that reason, never as a dial failure.
func (s *Server) pingInbound(ctx context.Context, in *core.Inbound) (ok bool, latencyMs int64, errMsg, target string) {
	sv, _ := s.Store.GetServerByID(ctx, in.ServerID)
	local := isLocalServer(sv)
	if in.Protocol == "hysteria2" {
		if local {
			target = net.JoinHostPort("127.0.0.1", strconv.Itoa(in.Port))
			start := time.Now()
			if xrayconf.UDPPortBound(in.Port) {
				return true, time.Since(start).Milliseconds(), "", target
			}
			return false, -1, "udp port is not bound (xray is not listening)", target
		}
		address := ""
		if sv != nil {
			address = sv.DialAddress()
		}
		target = net.JoinHostPort(address, strconv.Itoa(in.Port))
		return false, -1, "remote UDP inbound cannot be probed from the Master (the Agent does not report port state)", target
	}
	target = net.JoinHostPort("127.0.0.1", strconv.Itoa(in.Port))
	if !local {
		address := ""
		if sv != nil {
			address = sv.DialAddress()
		}
		target = net.JoinHostPort(address, strconv.Itoa(in.Port))
	}
	s.probeMu.Lock()
	timeout := s.probeCfg.Timeout
	s.probeMu.Unlock()
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return false, -1, err.Error(), target
	}
	_ = conn.Close()
	return true, time.Since(start).Milliseconds(), "", target
}

// ProbeOnce probes every enabled inbound and snapshots every
// server, then prunes history past the retention policy. It is the
// ticker's body and the unit tests call it directly. A probe failure
// is recorded, never returned as an error: the run succeeds as long
// as the store writes land. The mutex serialises the ticker against
// a manual POST /probe/run, so two runs can never interleave rows.
func (s *Server) ProbeOnce(ctx context.Context) probeRunSummary {
	s.probeRunMu.Lock()
	defer s.probeRunMu.Unlock()
	s.probeMu.Lock()
	cfg := s.probeCfg
	s.probeMu.Unlock()
	var sum probeRunSummary
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		log.Printf("probe: list servers: %v", err)
		return sum
	}
	for i := range servers {
		sv := &servers[i]
		sum.Servers++
		rec := core.ProbeRecord{TargetType: "server", TargetID: sv.ID, LatencyMs: -1}
		if sv.Status == "online" {
			rec.OK = true
			// Online rows carry the live state (ADR-022): the
			// round-trip (loopback dial for the local server, the
			// heartbeat RTT for a remote one) and the host
			// snapshot. An offline row carries neither — its last
			// known values stay on the servers row, and a failed
			// snapshot must not dress stale numbers up as current.
			live := s.liveServerState(sv)
			if live.RTTMs != nil {
				rec.LatencyMs = *live.RTTMs
			}
			rec.CPUPercent, rec.MemPercent, rec.DiskPercent = live.CPUPercent, live.MemPercent, live.DiskPercent
		} else {
			rec.OK = false
			if sv.LastSeenAt == nil {
				rec.Error = "agent never connected"
			} else {
				rec.Error = fmt.Sprintf("agent offline, last seen %s", sv.LastSeenAt.Format(time.RFC3339))
			}
		}
		if err := s.Store.RecordProbe(ctx, &rec); err != nil {
			log.Printf("probe: record server %d: %v", sv.ID, err)
		}
	}
	// Inbounds are probed concurrently (one goroutine each, like
	// the REALITY dest probe): a slow dial on one inbound must not
	// delay the others past the interval.
	type job struct {
		in core.Inbound
	}
	var jobs []job
	for _, sv := range servers {
		inbounds, err := s.Store.ListInboundsByServer(ctx, sv.ID)
		if err != nil {
			log.Printf("probe: list inbounds for server %d: %v", sv.ID, err)
			continue
		}
		for _, in := range inbounds {
			if !in.Enabled {
				continue // intentionally stopped, not a failure.
			}
			jobs = append(jobs, job{in: in})
		}
	}
	var wg sync.WaitGroup
	results := make([]core.ProbeRecord, len(jobs))
	skipped := make([]bool, len(jobs))
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, in core.Inbound) {
			defer wg.Done()
			// A remote UDP inbound has no probe from the Master
			// (see pingInbound): skip it with no row, so its
			// history is not a permanent failure.
			sv, _ := s.Store.GetServerByID(ctx, in.ServerID)
			if in.Protocol == "hysteria2" && !isLocalServer(sv) {
				skipped[i] = true
				return
			}
			ok, latency, errMsg, _ := s.pingInbound(ctx, &in)
			results[i] = core.ProbeRecord{
				TargetType: "inbound", TargetID: in.ID,
				OK: ok, LatencyMs: latency, Error: errMsg,
			}
		}(i, j.in)
	}
	wg.Wait()
	for i := range jobs {
		if skipped[i] {
			continue
		}
		sum.Inbounds++
		if !results[i].OK {
			sum.Failed++
		}
		if err := s.Store.RecordProbe(ctx, &results[i]); err != nil {
			log.Printf("probe: record inbound %d: %v", results[i].TargetID, err)
		}
	}
	if cfg.RetentionHours > 0 {
		cutoff := time.Now().Add(-time.Duration(cfg.RetentionHours) * time.Hour)
		if n, err := s.Store.PruneProbeHistory(ctx, cutoff, cfg.MaxPerTarget); err != nil {
			log.Printf("probe: prune history: %v", err)
		} else {
			sum.Pruned = n
		}
	}
	if sum.Failed > 0 {
		log.Printf("probe: %d/%d inbounds unreachable", sum.Failed, sum.Inbounds)
	}
	return sum
}

// loopbackLatency times a TCP connect to the Master's own listen
// address (SetLoopbackProbeAddr, ADR-022): the local server's
// latency, the local equivalent of a remote Agent's heartbeat RTT.
// ok=false when no loopback target is configured or the dial fails:
// the caller records -1 instead of a number measured against the
// wrong host. The dial is a plain TCP connect — in ACME mode the
// target is the :443 TLS listener, and no TLS handshake is needed
// to time the connect.
func (s *Server) loopbackLatency() (int64, bool) {
	if s.loopbackAddr == "" {
		return -1, false
	}
	s.probeMu.Lock()
	timeout := s.probeCfg.Timeout
	s.probeMu.Unlock()
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", s.loopbackAddr, timeout)
	if err != nil {
		return -1, false
	}
	_ = conn.Close()
	return time.Since(start).Milliseconds(), true
}

// --- HTTP handlers ---

// probeServerItem is one server row of GET /probe: the server plus
// its newest probe snapshot (nil when never probed). XrayRunning /
// RTTMs / the host snapshot are the live values (liveServerState):
// the local row is read from this Master process, a remote row
// keeps its last heartbeat values — the same values GET /servers
// shows (ADR-022).
type probeServerItem struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	Address     string            `json:"address"`
	Status      string            `json:"status"`
	IsLocal     bool              `json:"is_local"`
	XrayRunning bool              `json:"xray_running"`
	RTTMs       *int64            `json:"rtt_ms,omitempty"`
	CPUPercent  *float64          `json:"cpu_percent,omitempty"`
	MemPercent  *float64          `json:"mem_percent,omitempty"`
	DiskPercent *float64          `json:"disk_percent,omitempty"`
	MetricsAt   *time.Time        `json:"metrics_at,omitempty"`
	LastSeenAt  *time.Time        `json:"last_seen_at,omitempty"`
	Latest      *core.ProbeRecord `json:"latest,omitempty"`
}

// probeInboundItem is one inbound row of GET /probe: the identity
// fields the page needs plus its newest probe snapshot (nil when
// never probed, e.g. a disabled inbound or a remote UDP inbound).
type probeInboundItem struct {
	ID            int64             `json:"id"`
	ServerID      int64             `json:"server_id"`
	ServerIsLocal bool              `json:"server_is_local"`
	Name          string            `json:"name"`
	Protocol      string            `json:"protocol"`
	Port          int               `json:"port"`
	Enabled       bool              `json:"enabled"`
	Group         string            `json:"group"`
	SyncStatus    string            `json:"sync_status"`
	Latest        *core.ProbeRecord `json:"latest,omitempty"`
}

// GET /probe — the probe page's summary: every server with its
// online snapshot, every inbound with its latest latency, and the
// prober's own configuration (interval / retention), so the page
// can say how fresh the numbers are.
func (s *Server) handleProbeSummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	serverLatest, err := s.Store.LatestProbes(ctx, "server")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	inboundLatest, err := s.Store.LatestProbes(ctx, "inbound")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	serverItems := make([]probeServerItem, 0, len(servers))
	for i := range servers {
		sv := &servers[i]
		live := s.liveServerState(sv)
		item := probeServerItem{
			ID: sv.ID, Name: sv.Name, Address: sv.Address,
			Status: sv.Status, IsLocal: sv.IsLocal,
			XrayRunning: live.XrayRunning, RTTMs: live.RTTMs,
			CPUPercent: live.CPUPercent, MemPercent: live.MemPercent, DiskPercent: live.DiskPercent,
			MetricsAt: live.MetricsAt, LastSeenAt: sv.LastSeenAt,
		}
		if rec, ok := serverLatest[sv.ID]; ok {
			c := rec
			item.Latest = &c
		}
		serverItems = append(serverItems, item)
	}
	inboundItems := make([]probeInboundItem, 0)
	for _, sv := range servers {
		inbounds, err := s.Store.ListInboundsByServer(ctx, sv.ID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		for i := range inbounds {
			in := &inbounds[i]
			name := fmt.Sprintf("启明-%d", in.Port)
			if node, err := s.Store.GetNodeByInboundID(ctx, in.ID); err == nil && node != nil && node.Name != "" {
				name = node.Name
			}
			item := probeInboundItem{
				ID: in.ID, ServerID: in.ServerID, ServerIsLocal: isLocalServer(&sv),
				Name: name,
				Protocol: in.Protocol, Port: in.Port,
				Enabled: in.Enabled, Group: in.Group,
				SyncStatus: in.SyncStatus,
			}
			if rec, ok := inboundLatest[in.ID]; ok {
				c := rec
				item.Latest = &c
			}
			inboundItems = append(inboundItems, item)
		}
	}
	s.probeMu.Lock()
	cfg := s.probeCfg
	s.probeMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":  serverItems,
		"inbounds": inboundItems,
		"prober": map[string]any{
			"enabled":          cfg.Enabled,
			"interval":         cfg.Interval.String(),
			"retention_hours":  cfg.RetentionHours,
			"max_per_target":   cfg.MaxPerTarget,
		},
	})
}

// POST /probe/run — manual trigger: run one probe cycle now and
// report the counts. The cycle is the same ProbeOnce the ticker
// runs; a run already in progress is serialised by the same mutex
// (the caller waits, it does not get a second concurrent run).
func (s *Server) handleProbeRun(w http.ResponseWriter, r *http.Request) {
	sum := s.ProbeOnce(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":  sum.Servers,
		"inbounds": sum.Inbounds,
		"failed":   sum.Failed,
		"pruned":   sum.Pruned,
	})
}

// GET /probe/history?target=inbound:12&limit=100 — newest-first
// samples for one target. target is "inbound:<id>" or
// "server:<id>"; limit clamps to 1..100 (default 100).
func (s *Server) handleProbeHistory(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	parts := strings.SplitN(target, ":", 2)
	if len(parts) != 2 || (parts[0] != "inbound" && parts[0] != "server") {
		http.Error(w, "target must be inbound:<id> or server:<id>", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "target id must be a positive integer", http.StatusBadRequest)
		return
	}
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		if v, err := strconv.Atoi(q); err == nil {
			limit = v
		}
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.Store.ListProbeHistory(r.Context(), parts[0], id, limit)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target": target, "rows": rows,
	})
}
