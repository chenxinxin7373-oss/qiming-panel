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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// remoteConfig wires the remote Agent. MasterURL is the Master's
// HTTP(S) base URL; the WS URL is derived from it (http->ws,
// https->wss). InsecureTLS skips TLS verification against the Master
// — test-only (local Pebble / self-signed masters). Never use it in
// production: it lets anyone impersonate the Master and feed the
// Agent arbitrary Xray configs.
type remoteConfig struct {
	MasterURL         string
	Token             string
	ConfigDir         string
	XrayBin           string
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
		pm:       xrayconf.NewProcessManager(cfg.XrayBin, cfg.ConfigDir),
		client:   client,
		wsDialer: wsDialer,
		entries:  map[int64]stateEntry{},
	}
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
// entries: every entry contributes its inbounds, and the outbounds
// collapse to one freedom outbound (all entries already carry the
// same one). With no entries the canonical empty config is the
// merged state — Xray runs with no listeners (ADR-003).
func mergeConfigs(entries map[int64]stateEntry) ([]byte, error) {
	var inbounds []json.RawMessage
	var logRaw json.RawMessage
	for _, e := range entries {
		var cfg struct {
			Log      json.RawMessage   `json:"log"`
			Inbounds []json.RawMessage `json:"inbounds"`
		}
		if err := json.Unmarshal(e.Config, &cfg); err != nil {
			return nil, fmt.Errorf("merge: unparsable desired config: %w", err)
		}
		if logRaw == nil && cfg.Log != nil {
			logRaw = cfg.Log
		}
		inbounds = append(inbounds, cfg.Inbounds...)
	}
	if len(inbounds) == 0 {
		return xrayconf.EmptyConfig(), nil
	}
	if logRaw == nil {
		logRaw = json.RawMessage(`{"loglevel":"warning"}`)
	}
	merged, err := json.Marshal(map[string]any{
		"log":       logRaw,
		"inbounds":  inbounds,
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	})
	if err != nil {
		return nil, err
	}
	return merged, nil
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
	merged, err := mergeConfigs(next)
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

// applyMerged validates, writes and probes one merged config,
// rolling back on failure. The config file is restored by
// Manager.Apply / Rollback; the caller keeps the old in-memory state.
func (a *remoteAgent) applyMerged(merged []byte) error {
	ports, err := xrayconf.InboundPorts(merged)
	if err != nil {
		return err
	}
	if err := a.mgr.Apply(merged, func() error { return a.pm.Restart() }); err != nil {
		_ = a.pm.Restart()
		return err
	}
	if err := a.pm.Probe(ports, a.cfg.ProbeTimeout); err != nil {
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
	hb := agentproto.Heartbeat{
		AgentVersion: version, XrayRunning: a.pm.IsRunning(),
		Applied: a.appliedVersions(), ReportedAt: time.Now().UTC(),
	}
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
				hb := agentproto.Heartbeat{
					AgentVersion: version, XrayRunning: a.pm.IsRunning(),
					Applied: a.appliedVersions(), ReportedAt: time.Now().UTC(),
				}
				_ = wsSend("heartbeat", hb)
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
