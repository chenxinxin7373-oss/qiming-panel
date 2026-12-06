// Remote mode (v0.2): the Agent as a long-running daemon that serves
// one Master. It dials out to the Master — the Master never connects
// to it — over WebSocket first, with HTTP pull as the fallback when
// the socket is down. Both channels feed the same apply path, so the
// Agent's applied state is identical no matter which channel
// delivered it.
//
// State model: the Agent keeps one applied entry per inbound
// (inbound id -> config version + desired config), persisted to
// <config-dir>/agent-state.json. On every apply it rebuilds the
// merged live config from all entries (v0.2 merges inbounds into one
// Xray config file — the single-file assumption from v0.1 now holds
// per Agent, not per inbound) and applies it through the same
// Manager.Apply + probe + rollback path as the one-shot mode.
// A command whose version is already applied is a no-op success
// (idempotent re-delivery, ADR-001 §4).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/certdist"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/hostmetrics"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xraystats"
)

// osExecutable and execSelf are indirection points for the upgrade
// path (ADR-017): tests stub them so an upgrade test never renames
// or re-execs the test binary itself. Production always uses the
// real os.Executable / syscall.Exec.
var osExecutable = os.Executable
var execSelf = syscall.Exec

// agentPlatform is this Agent's GOOS/GOARCH, reported in every
// hello / heartbeat so the Master knows which release binary an
// upgrade needs (ADR-017).
func agentPlatform() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// remoteConfig wires the remote Agent. MasterURL is the Master's
// HTTP(S) base URL; the WS URL is derived from it (http->ws,
// https->wss). InsecureTLS skips TLS verification against the Master
// — test-only (local Pebble / self-signed masters). Never use it in
// production: it lets anyone impersonate the Master and feed the
// Agent arbitrary Xray configs.
type remoteConfig struct {
	MasterURL string
	Token     string
	ConfigDir string
	XrayBin   string
	// StatsAPIPort is the localhost port of this Agent's Xray stats
	// API (ADR-012), injected into the merged live config and polled
	// by the Agent's traffic collector. 0 disables both (tests).
	StatsAPIPort      int
	ProbeTimeout      time.Duration
	HeartbeatInterval time.Duration
	PullInterval      time.Duration
	DisableWS         bool
	InsecureTLS       bool
}

// stateEntry is one inbound's applied desired state.
type stateEntry struct {
	ConfigVersion int64           `json:"config_version"`
	Config        json.RawMessage `json:"config"`
	Empty         bool            `json:"empty"`
}

// remoteAgent is the long-running Agent. It is not safe for
// concurrent use except through its own goroutines.
type remoteAgent struct {
	cfg      remoteConfig
	mgr      *xrayconf.Manager
	pm       *xrayconf.ProcessManager
	client   *http.Client
	wsDialer *websocket.Dialer

	mu      sync.Mutex
	entries map[int64]stateEntry
	// upgradeMu guards upgradeInProgress: the target version of an
	// upgrade currently being downloaded / swapped, "" when idle.
	// A duplicate upgrade command for the same version is ignored
	// (the Master re-sends a pending command on every heartbeat
	// until the Agent reports "started"); an upgrade to a different
	// version while one is in progress is refused.
	upgradeMu         sync.Mutex
	upgradeInProgress string
	// trafficPoller polls this Agent's Xray stats API (ADR-012).
	// Nil when StatsAPIPort is 0 (no stats API, no collection).
	// trafficMu serializes polls: the WS heartbeat ticker and the
	// HTTP heartbeat path both collect, and must never poll twice
	// for one interval (the second poll would see zero deltas and
	// the samples would be split across two heartbeats — harmless,
	// but the mutex keeps it to one poll per heartbeat).
	trafficMu      sync.Mutex
	trafficPoller  *xraystats.Poller
	trafficLastErr string
	// hostSampler collects this Agent host's CPU / memory / disk
	// for the heartbeat (ADR-022). Nil only when a test builds a
	// remoteAgent by hand instead of newRemoteAgent — collectHost
	// treats that as "unmeasurable".
	hostSampler *hostmetrics.Sampler
	// rttMu guards lastRTTMs / pingSentAt: the Agent -> Master
	// round-trip in ms, 0 when nothing has answered yet. The WS
	// path measures it from ping/pong, the HTTP path from the
	// heartbeat POST; both write here, heartbeat() reads it.
	rttMu      sync.Mutex
	lastRTTMs  int64
	pingSentAt time.Time
}

func newRemoteAgent(cfg remoteConfig) *remoteAgent {
	client := &http.Client{Timeout: 15 * time.Second}
	wsDialer := websocket.DefaultDialer
	if cfg.InsecureTLS {
		// Test-only: skip verification for both the HTTP pull client
		// and the WebSocket dialer (same Master, same trust decision).
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only, gated by -insecure-tls
		}
		client = &http.Client{Timeout: 15 * time.Second, Transport: transport}
		d := *websocket.DefaultDialer
		d.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test-only, gated by -insecure-tls
		wsDialer = &d
	}
	return &remoteAgent{
		cfg: cfg, mgr: &xrayconf.Manager{ConfigDir: cfg.ConfigDir, XrayBin: cfg.XrayBin},
		pm:            xrayconf.NewProcessManager(cfg.XrayBin, cfg.ConfigDir),
		client:        client,
		wsDialer:      wsDialer,
		entries:       map[int64]stateEntry{},
		trafficPoller: newTrafficPoller(cfg),
		hostSampler:   hostmetrics.NewSampler(),
	}
}

// newTrafficPoller builds the Agent's stats poller, or nil when the
// Agent runs without a stats API port (no collection, no error).
func newTrafficPoller(cfg remoteConfig) *xraystats.Poller {
	if cfg.StatsAPIPort <= 0 {
		return nil
	}
	return xraystats.NewPoller(cfg.XrayBin,
		fmt.Sprintf("127.0.0.1:%d", cfg.StatsAPIPort))
}

// heartbeat builds one heartbeat report, collecting the local Xray's
// traffic deltas first (ADR-012). The samples ride on the heartbeat
// — the Master records them — so no separate traffic endpoint is
// needed, on either channel. The first poll after an Agent restart
// only seeds the poller's baselines and returns empty samples.
// The host snapshot (ADR-022) and the last measured Agent -> Master
// round-trip ride the same way: a heartbeat with no Host means the
// Agent could not measure its host, and RTTMs 0 means no ping /
// POST has answered yet — the Master leaves the stored values alone
// in both cases.
func (a *remoteAgent) heartbeat() agentproto.Heartbeat {
	traffic, inbound := a.collectTraffic()
	return agentproto.Heartbeat{
		AgentVersion: version, Platform: agentPlatform(), XrayRunning: a.pm.IsRunning(),
		Applied: a.appliedVersions(), Traffic: traffic, InboundTraffic: inbound,
		Host: a.collectHost(), RTTMs: a.lastRTT(),
		ReportedAt: time.Now().UTC(),
	}
}

// collectHost snapshots this Agent host's CPU / memory / disk.
// Nil when nothing was measurable (non-Linux, /proc unreadable, or
// no sampler): the heartbeat then omits the field instead of
// reporting faked zeroes.
func (a *remoteAgent) collectHost() *agentproto.HostMetrics {
	if a.hostSampler == nil {
		return nil
	}
	m := a.hostSampler.Collect()
	if m.CPUPercent == nil && m.MemPercent == nil && m.DiskPercent == nil {
		return nil
	}
	return &agentproto.HostMetrics{CPUPercent: m.CPUPercent, MemPercent: m.MemPercent, DiskPercent: m.DiskPercent}
}

// lastRTT returns the last measured Agent -> Master round-trip in
// ms, 0 when nothing has answered yet.
func (a *remoteAgent) lastRTT() int64 {
	a.rttMu.Lock()
	defer a.rttMu.Unlock()
	return a.lastRTTMs
}

// recordRTT stores a fresh round-trip measurement. Only completed
// round trips are recorded (a failed dial has no latency to report).
// A completed round trip is at least 1ms for reporting: on loopback
// a ping/pong usually takes well under a millisecond, and
// Milliseconds() would truncate that to 0 — but 0 is the wire
// sentinel for "not measured yet" (Heartbeat.RTTMs omits it, the
// Master leaves the stored RTT alone), so an unclamped 0 would make
// a healthy sub-millisecond link look like it never reported.
func (a *remoteAgent) recordRTT(ms int64) {
	if ms < 1 {
		ms = 1
	}
	a.rttMu.Lock()
	a.lastRTTMs = ms
	a.rttMu.Unlock()
}

// collectTraffic polls the local Xray's stats API once and shapes
// the deltas into heartbeat samples. User samples are keyed by the
// client's UUID (the email in the generated config); the Master
// resolves it to (user, node). Inbound samples carry the inbound id
// parsed from the counter tag. The stats API's own "api" inbound is
// skipped: it only carries the collector's own queries. A failed
// poll is logged only on the reachable -> unreachable transition —
// an Agent whose Xray runs the empty config (no API inbound) must
// not log every 30 seconds.
func (a *remoteAgent) collectTraffic() ([]agentproto.TrafficSample, []agentproto.InboundTrafficSample) {
	a.trafficMu.Lock()
	defer a.trafficMu.Unlock()
	if a.trafficPoller == nil {
		return nil, nil
	}
	snap, err := a.trafficPoller.Poll(context.Background())
	if err != nil {
		if a.trafficLastErr == "" {
			log.Printf("agent: traffic collect failed: %v (will retry)", err)
		}
		a.trafficLastErr = err.Error()
		return nil, nil
	}
	if a.trafficLastErr != "" {
		log.Printf("agent: traffic collector recovered")
		a.trafficLastErr = ""
	}
	traffic := make([]agentproto.TrafficSample, 0, len(snap.Users))
	for email, d := range snap.Users {
		traffic = append(traffic, agentproto.TrafficSample{
			UUID: email, UpBytes: d.Up, DownBytes: d.Down,
		})
	}
	inbound := make([]agentproto.InboundTrafficSample, 0, len(snap.Inbounds))
	for tag, d := range snap.Inbounds {
		if tag == xrayconf.StatsAPITag {
			continue
		}
		id, ok := xrayconf.ParseInboundTag(tag)
		if !ok {
			log.Printf("agent: skipping inbound counter with foreign tag %q", tag)
			continue
		}
		inbound = append(inbound, agentproto.InboundTrafficSample{
			InboundID: id, UpBytes: d.Up, DownBytes: d.Down,
		})
	}
	return traffic, inbound
}

func (a *remoteAgent) statePath() string {
	return filepath.Join(a.cfg.ConfigDir, "agent-state.json")
}

// loadState restores the applied entries from disk (best effort: a
// missing or corrupt file means "nothing applied yet" — the Master
// re-sends the final state on hello, so the Agent re-aligns).
func (a *remoteAgent) loadState() {
	raw, err := os.ReadFile(a.statePath())
	if err != nil {
		return
	}
	var entries map[int64]stateEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		log.Printf("agent: corrupt state file %s, starting empty: %v", a.statePath(), err)
		return
	}
	a.entries = entries
}

func (a *remoteAgent) saveState() {
	raw, err := json.MarshalIndent(a.entries, "", "  ")
	if err != nil {
		log.Printf("agent: marshal state: %v", err)
		return
	}
	if err := os.MkdirAll(a.cfg.ConfigDir, 0o700); err != nil {
		log.Printf("agent: mkdir state dir: %v", err)
		return
	}
	if err := os.WriteFile(a.statePath(), raw, 0o600); err != nil {
		log.Printf("agent: write state: %v", err)
	}
}

// appliedVersions snapshots what this Agent has applied, for hello /
// heartbeat reports.
func (a *remoteAgent) appliedVersions() []agentproto.AppliedVersion {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]agentproto.AppliedVersion, 0, len(a.entries))
	for id, e := range a.entries {
		out = append(out, agentproto.AppliedVersion{InboundID: id, ConfigVersion: e.ConfigVersion})
	}
	return out
}

// mergeConfigs builds the single live Xray config from all applied
// entries. It is a thin adapter over xrayconf.MergeConfigs — the same
// merge the same-machine applier uses — so the two paths cannot drift
// (ADR-008). Entries are merged in inbound-id order, so the live file
// is deterministic. With no entries the canonical empty config is the
// merged state — Xray runs with no listeners (ADR-003). apiPort is
// the Xray stats API port injected into the merged config (ADR-012);
// 0 disables the injection.
//
// Entries marked Empty (disabled / zero active clients) contribute
// nothing to the merge — not even their routing sections: their
// stored config is the canonical empty config, which carries no
// routing, and including it would make MergeConfigs see a spec
// disagreement with the serving entries (ADR-016 §5). The local
// applier does the same (buildMerged only passes serving configs),
// so the two paths still agree.
func mergeConfigs(entries map[int64]stateEntry, apiPort int) ([]byte, error) {
	ids := make([]int64, 0, len(entries))
	for id := range entries {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	configs := make([][]byte, 0, len(ids))
	for _, id := range ids {
		if entries[id].Empty {
			continue
		}
		configs = append(configs, entries[id].Config)
	}
	return xrayconf.MergeConfigs(configs, apiPort)
}

// restampRouting stamps the routing / outbounds sections of cfg
// onto every stored entry. Routing is server-wide state (ADR-016
// §5): the newest command carries the current spec, so a routing
// change must not wait for every inbound to be re-pushed before
// the merge agrees — the first re-pushed command already carries
// the new spec, and the stale entries are restamped to it. An
// empty command (cmd.Empty) never restamps: its config is the
// canonical empty config, which carries no routing, and stamping
// that onto serving entries would strip their rules.
func restampRouting(entries map[int64]stateEntry, cfg json.RawMessage) error {
	routing, outbounds, err := xrayconf.ExtractRoutingSections(cfg)
	if err != nil {
		return err
	}
	if outbounds == nil {
		outbounds = json.RawMessage(`[{"protocol":"freedom"}]`)
	}
	for id, e := range entries {
		restamped, err := xrayconf.WithRoutingSections(e.Config, routing, outbounds)
		if err != nil {
			return err
		}
		e.Config = restamped
		entries[id] = e
	}
	return nil
}

// applyCommand applies one Command and returns its Result. It is the
// single apply path for both channels: version-gated (an already
// applied version is a no-op success), then merge -> Manager.Apply
// (xray -test, backup, write, restart) -> probe -> rollback on
// failure, mirroring the one-shot mode and the Master's realApply.
func (a *remoteAgent) applyCommand(cmd agentproto.Command) agentproto.Result {
	res := agentproto.Result{
		CommandID: cmd.ID, InboundID: cmd.InboundID,
		ConfigVersion: cmd.ConfigVersion, Empty: cmd.Empty,
		AppliedAt: time.Now().UTC(), AgentVersion: version,
		Platform: agentPlatform(),
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if cur, ok := a.entries[cmd.InboundID]; ok && cur.ConfigVersion >= cmd.ConfigVersion {
		// Idempotent re-delivery: already at (or past) this version.
		res.OK = true
		return res
	}
	// Candidate state: the command's entry plus everything already
	// applied. The live state only advances after a successful apply.
	next := make(map[int64]stateEntry, len(a.entries)+1)
	for id, e := range a.entries {
		next[id] = e
	}
	next[cmd.InboundID] = stateEntry{ConfigVersion: cmd.ConfigVersion, Config: cmd.DesiredConfig, Empty: cmd.Empty}
	// Routing restamp (ADR-016 §5): a non-empty command carries
	// the server's current routing spec — stamp it onto every
	// stored entry so the merge sees one spec, not a mix of the
	// new command and stale entries. An empty command carries no
	// routing (the canonical empty config), so it never restamps.
	if !cmd.Empty {
		if err := restampRouting(next, cmd.DesiredConfig); err != nil {
			res.Error = err.Error()
			return res
		}
	}
	// TLS certificates first (ADR-014 §4): the desired config only
	// references the files — they must exist before `xray -test`
	// runs, or the apply fails on a missing file. A bundle that is
	// already on disk unchanged is a no-op write.
	if err := a.writeCerts(cmd.Certs); err != nil {
		res.Error = err.Error()
		return res
	}
	merged, err := mergeConfigs(next, a.cfg.StatsAPIPort)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if err := a.applyMerged(merged); err != nil {
		res.Error = err.Error()
		return res
	}
	a.entries = next
	a.saveState()
	res.OK = true
	log.Printf("agent: applied inbound %d config_version=%d (empty=%v)", cmd.InboundID, cmd.ConfigVersion, cmd.Empty)
	return res
}

// writeCerts writes the pushed certificate bundles to this node's
// certs dir (ADR-014 §4). A bundle whose files are already on disk
// unchanged is a no-op. The private key is never logged.
func (a *remoteAgent) writeCerts(certs []agentproto.CertBundle) error {
	for _, b := range certs {
		if err := certdist.WriteFiles(a.cfg.ConfigDir, b.Domain, b.CertPEM, b.KeyPEM); err != nil {
			return fmt.Errorf("agent: write certificate for %q: %w", b.Domain, err)
		}
	}
	return nil
}

// applyMerged validates, writes and probes one merged config,
// rolling back on failure. The config file is restored by
// Manager.Apply / Rollback; the caller keeps the old in-memory state.
// Relative certificate paths ("certs/<domain>.crt") are resolved
// against this node's config dir first (ADR-014 §4): Xray resolves
// relative cert paths against the binary's directory, not the config
// file, so they must never reach `xray -test` unrewritten.
func (a *remoteAgent) applyMerged(merged []byte) error {
	resolved, err := certdist.ResolveCertPaths(merged, a.cfg.ConfigDir)
	if err != nil {
		return err
	}
	merged = resolved
	listeners, err := xrayconf.InboundListeners(merged)
	if err != nil {
		return err
	}
	if err := a.mgr.Apply(merged, func() error { return a.pm.Restart() }); err != nil {
		_ = a.pm.Restart()
		return err
	}
	if err := a.pm.ProbeListeners(listeners, a.cfg.ProbeTimeout); err != nil {
		detail := fmt.Sprintf("probe failed: %v", err)
		if rbErr := a.mgr.Rollback(); rbErr != nil {
			detail += fmt.Sprintf("; rollback failed: %v", rbErr)
		}
		if rerr := a.pm.Restart(); rerr != nil {
			detail += fmt.Sprintf("; restart on rolled-back config failed: %v", rerr)
		} else {
			detail += "; xray restarted on the previous config"
		}
		return fmt.Errorf("%s", detail)
	}
	return nil
}

// --- one-click upgrade (v0.2 P2, ADR-017) ---
//
// The Master triggers an upgrade by sending a Command with Kind
// "upgrade" (over the WebSocket, or as part of a heartbeat answer /
// pull response). The flow, in order:
//   1. Already on the target version -> report "succeeded", no
//      download.
//   2. Report "started" so the Master moves the server to upgrading.
//   3. Download the release binary for this platform from the
//      Master (agent-token auth), streaming a SHA-256 over the
//      bytes; a mismatch with the command's checksum aborts before
//      anything is written over the running binary.
//   4. Pre-flight the downloaded file (`<new> -version`): it must
//      exit 0 and print the target version — a corrupt binary, a
//      wrong-architecture binary, or a binary whose embedded version
//      differs from the release label all fail here, while the old
//      binary still runs.
//   5. Swap: rename the running binary aside, rename the new one
//      into place, and re-exec it with the same argv (so flags,
//      token and config dir survive). If the exec fails, the backup
//      is restored and the failure is reported — the old version
//      keeps running.
// A successful swap is reported by the NEW process's hello (it
// carries the new version), not by this function: the old process
// cannot report its own replacement. The applied config is never
// touched — agent-state.json and the live config survive the swap
// untouched, so the new process resumes serving the same state.

// handleCommand routes one incoming Command: upgrade commands go to
// the upgrader (in a goroutine — a download must not stall the
// WebSocket read loop or the pull loop), everything else to the
// config applier. reportResult / reportUpgrade are the channel's
// reply paths (WS frames or HTTP posts).
func (a *remoteAgent) handleCommand(cmd agentproto.Command, reportResult func(agentproto.Result), reportUpgrade func(agentproto.UpgradeResult)) {
	if cmd.Kind == "upgrade" {
		go a.handleUpgrade(cmd, reportUpgrade)
		return
	}
	reportResult(a.applyCommand(cmd))
}

// handleUpgrade runs one upgrade command (see the section doc above).
// A duplicate command for the version already in progress is
// ignored — the Master re-sends a pending command on every heartbeat
// until the Agent reports "started".
func (a *remoteAgent) handleUpgrade(cmd agentproto.Command, report func(agentproto.UpgradeResult)) {
	target := ""
	if cmd.Upgrade != nil {
		target = cmd.Upgrade.Version
	}
	fail := func(err error) {
		log.Printf("agent: upgrade to %s failed: %v", target, err)
		report(agentproto.UpgradeResult{CommandID: cmd.ID, TargetVersion: target, Status: "failed", Error: err.Error(), AgentVersion: version})
	}
	if cmd.Upgrade == nil || target == "" {
		fail(fmt.Errorf("upgrade command carries no target version"))
		return
	}
	if target == version {
		// Already there: nothing to download, nothing to swap.
		report(agentproto.UpgradeResult{CommandID: cmd.ID, TargetVersion: target, Status: "succeeded", AgentVersion: version})
		return
	}
	a.upgradeMu.Lock()
	if a.upgradeInProgress == target {
		a.upgradeMu.Unlock()
		return
	}
	if a.upgradeInProgress != "" {
		inProgress := a.upgradeInProgress
		a.upgradeMu.Unlock()
		fail(fmt.Errorf("upgrade to %s already in progress", inProgress))
		return
	}
	a.upgradeInProgress = target
	a.upgradeMu.Unlock()
	defer func() {
		a.upgradeMu.Lock()
		a.upgradeInProgress = ""
		a.upgradeMu.Unlock()
	}()
	report(agentproto.UpgradeResult{CommandID: cmd.ID, TargetVersion: target, Status: "started", AgentVersion: version})
	if err := a.upgradeTo(cmd); err != nil {
		fail(err)
		return
	}
	// upgradeTo execs the new binary on success and never returns.
	// Reaching here means the exec failed and the backup was restored.
	fail(fmt.Errorf("upgrade exec failed (old version restored)"))
}

// upgradeTo downloads, verifies, pre-flights and swaps in the new
// binary, then re-execs it. On success it never returns; on any
// failure it returns an error with the old binary still in place
// and the old process still running.
func (a *remoteAgent) upgradeTo(cmd agentproto.Command) error {
	target := cmd.Upgrade.Version
	wantSHA := cmd.Upgrade.SHA256
	if wantSHA == "" {
		return fmt.Errorf("upgrade command carries no SHA-256 — refusing to run an unverified binary")
	}
	// Download (streamed, with a running SHA-256 over the bytes).
	downloadPath := "/api/v1/agent/download?version=" + url.QueryEscape(target) +
		"&os=" + url.QueryEscape(runtime.GOOS) + "&arch=" + url.QueryEscape(runtime.GOARCH)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	req, err := a.authReq(ctx, http.MethodGet, downloadPath, nil)
	if err != nil {
		return fmt.Errorf("upgrade download: %w", err)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("upgrade download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upgrade download: master returned %s", resp.Status)
	}
	dir := filepath.Join(a.cfg.ConfigDir, "agent-upgrade")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("upgrade staging dir: %w", err)
	}
	tmpPath := filepath.Join(dir, "qiming-agent.new")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("upgrade staging file: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		_ = f.Close()
		return fmt.Errorf("upgrade download: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("upgrade staging file: %w", err)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if gotSHA != wantSHA {
		return fmt.Errorf("upgrade checksum mismatch: downloaded sha256 %s, want %s — refusing to run it", gotSHA, wantSHA)
	}
	// Pre-flight: the new binary must run and report the target
	// version. A corrupt file, a wrong-architecture binary, or a
	// binary built with a different embedded version all fail here,
	// while the old binary still runs.
	pctx, pcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer pcancel()
	out, err := exec.CommandContext(pctx, tmpPath, "-version").Output()
	if err != nil {
		return fmt.Errorf("new binary pre-flight failed: %v", err)
	}
	if !strings.Contains(string(out), target) {
		return fmt.Errorf("new binary reports %q, want version %q", strings.TrimSpace(string(out)), target)
	}
	// Swap: the running binary aside, the new one into place, then
	// re-exec with the same argv. Renaming a running executable is
	// allowed on Linux; the .bak stays behind so a failed exec can
	// restore it (and so an operator can roll back by hand).
	exe, err := osExecutable()
	if err != nil {
		return fmt.Errorf("locate running binary: %w", err)
	}
	backup := exe + ".bak"
	if err := os.Rename(exe, backup); err != nil {
		return fmt.Errorf("move running binary aside: %w", err)
	}
	if err := os.Rename(tmpPath, exe); err != nil {
		_ = os.Rename(backup, exe)
		return fmt.Errorf("install new binary: %w", err)
	}
	log.Printf("agent: upgrading to %s, re-executing", target)
	if err := execSelf(exe, os.Args, os.Environ()); err != nil {
		_ = os.Remove(exe)
		_ = os.Rename(backup, exe)
		return fmt.Errorf("re-exec new binary: %w", err)
	}
	return nil // unreachable: a successful exec never returns
}

// reportUpgradeResult posts one upgrade outcome (HTTP pull path; the
// WS path sends upgrade results as frames instead).
func (a *remoteAgent) reportUpgradeResult(ctx context.Context, res agentproto.UpgradeResult) {
	body, _ := json.Marshal(res)
	req, err := a.authReq(ctx, http.MethodPost, "/api/v1/agent/upgrade-result", body)
	if err != nil {
		log.Printf("agent: report upgrade result: %v", err)
		return
	}
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("agent: report upgrade result: %v", err)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("agent: report upgrade result: master returned %s", resp.Status)
	}
}

// handleLogRequest answers one Master log_request (v0.2, ADR-021):
// the tail of this Agent's own Xray log, with the Master's filters
// and caps. It only ever reads this Agent's configured log file —
// the request carries no path. A missing log file is an empty
// result (Exists=false), not an error: Xray may simply never have
// started on this node.
func (a *remoteAgent) handleLogRequest(req agentproto.LogRequest) agentproto.LogResponse {
	resp := agentproto.LogResponse{RequestID: req.RequestID}
	res, err := xrayconf.ReadLogTail(a.pm.LogPath(), xrayconf.LogReadOptions{
		MaxLines: req.MaxLines, Keyword: req.Keyword, Level: req.Level,
	})
	if err != nil {
		resp.Error = err.Error()
		return resp
	}
	resp.Lines = res.Lines
	if resp.Lines == nil {
		resp.Lines = []string{}
	}
	resp.Matched = res.Matched
	resp.Truncated = res.Truncated
	resp.WindowTruncated = res.WindowTruncated
	resp.Exists = res.Exists
	return resp
}

// --- HTTP helpers ---

func (a *remoteAgent) masterURL(path string) string {
	return strings.TrimSuffix(a.cfg.MasterURL, "/") + path
}

func (a *remoteAgent) authReq(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	var rdr *bytes.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.masterURL(path), rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// reportResult posts one apply outcome (HTTP pull path; the WS path
// sends results as frames instead).
func (a *remoteAgent) reportResult(ctx context.Context, res agentproto.Result) {
	body, _ := json.Marshal(res)
	req, err := a.authReq(ctx, http.MethodPost, "/api/v1/agent/result", body)
	if err != nil {
		log.Printf("agent: report result: %v", err)
		return
	}
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("agent: report result: %v", err)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("agent: report result: master returned %s", resp.Status)
	}
}

// pullOnce fetches the full desired state over HTTP, applies anything
// newer, and reports each outcome. It then sends a heartbeat and
// applies anything the heartbeat answer carries. A pending upgrade
// rides the pull response (ADR-017) — a WS-down Agent still upgrades.
func (a *remoteAgent) pullOnce(ctx context.Context) {
	req, err := a.authReq(ctx, http.MethodGet, "/api/v1/agent/pull?platform="+url.QueryEscape(agentPlatform()), nil)
	if err != nil {
		log.Printf("agent: pull: %v", err)
		return
	}
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("agent: pull: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("agent: pull: master returned %s", resp.Status)
		return
	}
	var state agentproto.PullState
	if err := json.NewDecoder(resp.Body).Decode(&state); err != nil {
		log.Printf("agent: pull: decode: %v", err)
		return
	}
	// TLS certificates first (ADR-014 §4), same as the command path:
	// the pulled desired configs only reference the files.
	if err := a.writeCerts(state.Certs); err != nil {
		log.Printf("agent: pull: %v", err)
		return
	}
	reportResult := func(res agentproto.Result) { a.reportResult(ctx, res) }
	reportUpgrade := func(res agentproto.UpgradeResult) { a.reportUpgradeResult(ctx, res) }
	for _, in := range state.Inbounds {
		a.handleCommand(agentproto.Command{
			ID:        fmt.Sprintf("pull-%d-v%d", in.InboundID, in.ConfigVersion),
			InboundID: in.InboundID, ConfigVersion: in.ConfigVersion,
			Kind: "apply_config", DesiredConfig: in.DesiredConfig,
			Empty: in.Empty, IssuedAt: state.IssuedAt,
		}, reportResult, reportUpgrade)
	}
	if state.Upgrade != nil {
		a.handleCommand(agentproto.Command{
			ID:   fmt.Sprintf("upgrade-pull-%s", state.Upgrade.Version),
			Kind: "upgrade", Upgrade: state.Upgrade, IssuedAt: state.IssuedAt,
		}, reportResult, reportUpgrade)
	}
	a.sendHeartbeatHTTP(ctx)
}

// sendHeartbeatHTTP posts a heartbeat and applies any Commands the
// Master returns in the answer.
func (a *remoteAgent) sendHeartbeatHTTP(ctx context.Context) {
	hb := a.heartbeat()
	body, _ := json.Marshal(hb)
	req, err := a.authReq(ctx, http.MethodPost, "/api/v1/agent/heartbeat", body)
	if err != nil {
		log.Printf("agent: heartbeat: %v", err)
		return
	}
	start := time.Now()
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("agent: heartbeat: %v", err)
		return
	}
	// The completed POST is itself the round-trip measurement on
	// this channel (ADR-022): the next heartbeat carries it. A
	// failed request has no latency to report.
	a.recordRTT(time.Since(start).Milliseconds())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("agent: heartbeat: master returned %s", resp.Status)
		return
	}
	var cmds agentproto.Commands
	if err := json.NewDecoder(resp.Body).Decode(&cmds); err != nil {
		log.Printf("agent: heartbeat: decode: %v", err)
		return
	}
	reportResult := func(res agentproto.Result) { a.reportResult(ctx, res) }
	reportUpgrade := func(res agentproto.UpgradeResult) { a.reportUpgradeResult(ctx, res) }
	for _, cmd := range cmds.Commands {
		a.handleCommand(cmd, reportResult, reportUpgrade)
	}
}

// --- WebSocket ---

func (a *remoteAgent) wsURL() (string, error) {
	u, err := url.Parse(a.masterURL("/api/v1/agent/ws"))
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	default:
		return "", fmt.Errorf("master URL scheme must be http or https, got %q", u.Scheme)
	}
	return u.String(), nil
}

// runWS dials the Master and serves the connection until it breaks
// (or the context is cancelled). It returns nil only when ctx ends;
// any transport error returns non-nil and the caller falls back to
// HTTP pull.
func (a *remoteAgent) runWS(ctx context.Context) error {
	wsURL, err := a.wsURL()
	if err != nil {
		return err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+a.cfg.Token)
	conn, _, err := a.wsDialer.DialContext(dialCtx, wsURL, header)
	if err != nil {
		return fmt.Errorf("dial master ws: %w", err)
	}
	defer conn.Close()
	log.Printf("agent: websocket connected to %s", wsURL)
	// A cancelled context must break the blocking ReadMessage
	// below; otherwise SIGINT/SIGTERM would hang until the socket
	// itself failed.
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	// Pong handler (ADR-022): the Master answers this Agent's pings
	// with a pong, and the time between the ping and its pong is the
	// Agent -> Master round-trip the heartbeat reports. The send
	// time is reset per connection (a stale value from a dead
	// socket must never time a pong on the new one).
	a.rttMu.Lock()
	a.pingSentAt = time.Time{}
	a.rttMu.Unlock()
	conn.SetPongHandler(func(string) error {
		a.rttMu.Lock()
		sent := a.pingSentAt
		a.rttMu.Unlock()
		if !sent.IsZero() {
			a.recordRTT(time.Since(sent).Milliseconds())
		}
		return nil
	})

	hostname, _ := os.Hostname()
	hello := agentproto.Hello{
		ProtocolVersion: agentproto.ProtocolVersion,
		AgentVersion:    version, Hostname: hostname,
		Platform:    agentPlatform(),
		Host:        a.collectHost(),
		XrayRunning: a.pm.IsRunning(), Applied: a.appliedVersions(),
	}
	if err := a.wsSend(conn, "hello", hello); err != nil {
		return fmt.Errorf("send hello: %w", err)
	}

	// Writer: one goroutine owns the socket's writes. It also sends
	// a ping every heartbeat interval (ADR-022): the Master answers
	// with a pong, and the pong handler times the Agent -> Master
	// round-trip the heartbeat reports. The ping doubles as the
	// Agent side's keepalive — the Master already pings the Agent
	// on the same interval, so the two directions stay symmetric.
	// A ping is a control frame, not a protocol message: no new
	// envelope type, and an old Master just answers it.
	sendCh := make(chan []byte, 16)
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		pingInterval := a.cfg.HeartbeatInterval
		if pingInterval <= 0 {
			pingInterval = agentproto.HeartbeatInterval
		}
		ping := time.NewTicker(pingInterval)
		defer ping.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case frame, ok := <-sendCh:
				if !ok {
					return
				}
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := conn.WriteMessage(websocket.TextMessage, frame); err != nil {
					return
				}
			case <-ping.C:
				// Record the send time before the write: the
				// pong handler times the round-trip from it.
				a.rttMu.Lock()
				a.pingSentAt = time.Now()
				a.rttMu.Unlock()
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					return
				}
			}
		}
	}()
	defer func() {
		close(sendCh)
		<-writeDone
	}()
	wsSend := func(msgType string, v any) error {
		frame, err := agentproto.MarshalEnvelope(msgType, v)
		if err != nil {
			return err
		}
		select {
		case sendCh <- frame:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// Heartbeat ticker: liveness + a chance for the Master to push
	// Commands the Agent is behind on.
	hbTicker := time.NewTicker(a.cfg.HeartbeatInterval)
	defer hbTicker.Stop()
	hbDone := make(chan struct{})
	stopHB := make(chan struct{})
	go func() {
		defer close(hbDone)
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopHB:
				return
			case <-hbTicker.C:
				_ = wsSend("heartbeat", a.heartbeat())
			}
		}
	}()
	defer func() { close(stopHB); <-hbDone }()

	for {
		_, frame, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("ws read: %w", err)
		}
		msgType, payload, err := agentproto.UnmarshalEnvelope(frame)
		if err != nil {
			log.Printf("agent: unreadable frame: %v", err)
			continue
		}
		switch msgType {
		case "command":
			var cmd agentproto.Command
			if err := json.Unmarshal(payload, &cmd); err != nil {
				log.Printf("agent: bad command: %v", err)
				continue
			}
			a.handleCommand(cmd,
				func(res agentproto.Result) { _ = wsSend("result", res) },
				func(res agentproto.UpgradeResult) { _ = wsSend("upgrade_result", res) })
		case "commands":
			var cmds agentproto.Commands
			if err := json.Unmarshal(payload, &cmds); err != nil {
				log.Printf("agent: bad commands: %v", err)
				continue
			}
			for _, cmd := range cmds.Commands {
				a.handleCommand(cmd,
					func(res agentproto.Result) { _ = wsSend("result", res) },
					func(res agentproto.UpgradeResult) { _ = wsSend("upgrade_result", res) })
			}
		case "log_request":
			// Remote log fetch (ADR-021): read this node's own
			// Xray log and answer on the same socket. The reply
			// carries the request id so the Master can match it
			// to the waiting admin request.
			var req agentproto.LogRequest
			if err := json.Unmarshal(payload, &req); err != nil {
				log.Printf("agent: bad log_request: %v", err)
				continue
			}
			_ = wsSend("log_response", a.handleLogRequest(req))
		default:
			log.Printf("agent: unknown message type %q", msgType)
		}
	}
}

func (a *remoteAgent) wsSend(conn *websocket.Conn, msgType string, v any) error {
	frame, err := agentproto.MarshalEnvelope(msgType, v)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return conn.WriteMessage(websocket.TextMessage, frame)
}

// run is the remote-mode main loop: WebSocket first; whenever the
// socket is down, one HTTP pull + heartbeat, then retry. A failed
// dial is not fatal — the Agent keeps serving its last applied
// config and keeps trying.
func (a *remoteAgent) run(ctx context.Context) {
	a.loadState()
	log.Printf("agent: remote mode, master %s (websocket=%v)", a.cfg.MasterURL, !a.cfg.DisableWS)
	if a.cfg.InsecureTLS {
		log.Printf("WARNING: -insecure-tls is on — TLS verification of the Master is disabled (test-only, never use in production)")
	}
	for {
		select {
		case <-ctx.Done():
			log.Printf("agent: shutting down")
			return
		default:
		}
		if !a.cfg.DisableWS {
			if err := a.runWS(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Printf("agent: websocket down (%v); falling back to HTTP pull", err)
			} else if ctx.Err() != nil {
				return
			}
		}
		a.pullOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.cfg.PullInterval):
		}
	}
}

// runRemote is the entrypoint for `qiming-agent -master ... -token ...`.
// It blocks until SIGINT/SIGTERM.
func runRemote(cfg remoteConfig) {
	if cfg.MasterURL == "" {
		log.Fatal("remote mode requires -master (e.g. http://127.0.0.1:12889)")
	}
	if cfg.Token == "" {
		log.Fatal("remote mode requires -token (issued once when the server is registered)")
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = agentproto.HeartbeatInterval
	}
	if cfg.PullInterval <= 0 {
		cfg.PullInterval = agentproto.HeartbeatInterval
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The Master serves plain HTTP in v0.1; a token over plain HTTP
	// is only safe on a trusted network (ADR-005). The Agent never
	// logs the token.
	newRemoteAgent(cfg).run(ctx)
}
