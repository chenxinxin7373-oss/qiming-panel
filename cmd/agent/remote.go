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
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/certdist"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xraystats"
)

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
func (a *remoteAgent) heartbeat() agentproto.Heartbeat {
	traffic, inbound := a.collectTraffic()
	return agentproto.Heartbeat{
		AgentVersion: version, XrayRunning: a.pm.IsRunning(),
		Applied: a.appliedVersions(), Traffic: traffic, InboundTraffic: inbound,
		ReportedAt: time.Now().UTC(),
	}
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
// applies anything the heartbeat answer carries.
func (a *remoteAgent) pullOnce(ctx context.Context) {
	req, err := a.authReq(ctx, http.MethodGet, "/api/v1/agent/pull", nil)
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
	for _, in := range state.Inbounds {
		res := a.applyCommand(agentproto.Command{
			ID: fmt.Sprintf("pull-%d-v%d", in.InboundID, in.ConfigVersion),
			InboundID: in.InboundID, ConfigVersion: in.ConfigVersion,
			Kind: "apply_config", DesiredConfig: in.DesiredConfig,
			Empty: in.Empty, IssuedAt: state.IssuedAt,
		})
		a.reportResult(ctx, res)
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
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("agent: heartbeat: %v", err)
		return
	}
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
	for _, cmd := range cmds.Commands {
		res := a.applyCommand(cmd)
		a.reportResult(ctx, res)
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

	hostname, _ := os.Hostname()
	hello := agentproto.Hello{
		ProtocolVersion: agentproto.ProtocolVersion,
		AgentVersion:    version, Hostname: hostname,
		XrayRunning: a.pm.IsRunning(), Applied: a.appliedVersions(),
	}
	if err := a.wsSend(conn, "hello", hello); err != nil {
		return fmt.Errorf("send hello: %w", err)
	}

	// Writer: one goroutine owns the socket's writes.
	sendCh := make(chan []byte, 16)
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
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
			res := a.applyCommand(cmd)
			_ = wsSend("result", res)
		case "commands":
			var cmds agentproto.Commands
			if err := json.Unmarshal(payload, &cmds); err != nil {
				log.Printf("agent: bad commands: %v", err)
				continue
			}
			for _, cmd := range cmds.Commands {
				res := a.applyCommand(cmd)
				_ = wsSend("result", res)
			}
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
