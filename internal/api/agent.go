// Agent transport (v0.2, docs/adr/ADR-005.md): the Master-Agent
// channel. The Agent always dials out to the Master — the Master never
// opens a connection to an Agent — so Agents can sit behind NAT and no
// inbound port needs opening on the Agent host.
//
// Two channels, one state machine:
//   - WebSocket (primary): the Agent holds /api/v1/agent/ws open,
//     authenticated once by its per-server token. The Master pushes
//     apply_config Commands; the Agent replies with Results and sends
//     periodic heartbeats. A heartbeat answer may itself carry
//     Commands the Agent is behind on, so a heartbeat doubles as a
//     lightweight pull.
//   - HTTP pull (fallback): GET /api/v1/agent/pull returns the full
//     final desired state of every inbound on the Agent's server.
//     The Agent polls it whenever the WebSocket is down, and reports
//     each outcome via POST /api/v1/agent/result.
//
// Both channels authenticate the same way (Bearer token, hash-only
// storage, same helper as subscription tokens) and both align the
// Agent to the *final* desired state only: the Agent compares
// config_version and never replays history. A command re-delivery is
// idempotent — the Agent skips versions it already applied.
//
// Security note (ADR-005): the token is a bearer credential and the
// current Master serves plain HTTP, so a token presented over an
// untrusted network can be replayed. Treat the token like a password:
// use it only over a trusted network, or behind TLS (ACME is the
// next v0.2 slice). The token is per-server and revocable, so a leak
// is contained to one server.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// agentConn is one live WebSocket connection from an Agent. Writes go
// through send (one writer goroutine owns the socket); the read loop
// lives in the HTTP handler goroutine.
type agentConn struct {
	serverID int64
	conn     *websocket.Conn
	send     chan []byte
	done     chan struct{}
}

// isLocalServer reports whether a server row is served by this
// Master itself (same-machine auto-applier), as opposed to a remote
// Agent. The local row is flagged is_local at creation (migration
// 005); rows created before that flag existed — and rows built by
// tests without it — have no Agent token either, and a server
// without a token can never have an Agent, so they are local too.
func isLocalServer(sv *core.Server) bool {
	return sv == nil || sv.IsLocal || sv.AgentTokenHash == ""
}

// liveServerValues is the read-time overlay for one server row: the
// values GET /servers and GET /probe actually show. It is the one
// place that decides "live or stored", so the two endpoints can
// never disagree about what a server's Xray state, metrics or
// latency are (ADR-022 — the probe page used to read the stored
// xray_running while the servers page overlaid the live one).
type liveServerValues struct {
	XrayRunning bool
	CPUPercent  *float64
	MemPercent  *float64
	DiskPercent *float64
	MetricsAt   *time.Time
	RTTMs       *int64
}

// liveServerState returns the live values for a server row. A remote
// row keeps its last heartbeat values from the database (the Agent
// is the only source for them); the local row is read from this
// Master process — the same-machine applier's pid file for Xray,
// the host sampler for CPU/memory/disk, the loopback dial for
// latency. A nil syncer means auto-apply was never configured, so
// the stored Xray value stands; a missing loopback target or an
// unmeasurable host leaves those fields nil, never zero.
func (s *Server) liveServerState(sv *core.Server) liveServerValues {
	if !isLocalServer(sv) {
		return liveServerValues{
			XrayRunning: sv.XrayRunning,
			CPUPercent:  sv.CPUPercent, MemPercent: sv.MemPercent, DiskPercent: sv.DiskPercent,
			MetricsAt: sv.MetricsAt, RTTMs: sv.RTTMs,
		}
	}
	live := liveServerValues{XrayRunning: sv.XrayRunning}
	if s.syncer != nil {
		live.XrayRunning = s.syncer.XrayRunning()
	}
	if s.hostSampler != nil {
		m := s.hostSampler.Collect()
		if m.CPUPercent != nil || m.MemPercent != nil || m.DiskPercent != nil {
			now := time.Now()
			live.CPUPercent, live.MemPercent, live.DiskPercent = m.CPUPercent, m.MemPercent, m.DiskPercent
			live.MetricsAt = &now
		}
	}
	if ms, ok := s.loopbackLatency(); ok {
		live.RTTMs = &ms
	}
	return live
}

// rttPtr converts a heartbeat RTT into the pointer touchAgent takes:
// 0 means "not measured yet" and stays nil so the stored value is
// left alone.
func rttPtr(ms int64) *int64 {
	if ms <= 0 {
		return nil
	}
	return &ms
}

// --- hub state on Server (router.go) ---
//
// agentMu guards agentConns; agentSweeperStop stops the offline
// sweeper goroutine. The map is keyed by server id; a reconnect
// replaces the old connection (the old writer is closed).

func (s *Server) agentRegister(serverID int64, conn *websocket.Conn) *agentConn {
	ac := &agentConn{
		serverID: serverID,
		conn:     conn,
		send:     make(chan []byte, 16),
		done:     make(chan struct{}),
	}
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	if old, ok := s.agentConns[serverID]; ok {
		old.conn.Close()
		close(old.done)
	}
	s.agentConns[serverID] = ac
	return ac
}

func (s *Server) agentUnregister(serverID int64, ac *agentConn) {
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	if cur, ok := s.agentConns[serverID]; ok && cur == ac {
		delete(s.agentConns, serverID)
	}
}

func (s *Server) agentIsConnected(serverID int64) bool {
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	_, ok := s.agentConns[serverID]
	return ok
}

// agentSend enqueues one envelope frame for the Agent. It returns
// false when the Agent is not connected (the caller then does
// nothing — the Agent pulls the same state on its next heartbeat or
// reconnect). A full send queue drops the frame instead of blocking
// the Master: the Agent re-aligns on the next heartbeat anyway.
func (s *Server) agentSend(serverID int64, msgType string, v any) bool {
	s.agentMu.Lock()
	ac, ok := s.agentConns[serverID]
	s.agentMu.Unlock()
	if !ok {
		return false
	}
	frame, err := agentproto.MarshalEnvelope(msgType, v)
	if err != nil {
		log.Printf("agent: marshal %s for server %d: %v", msgType, serverID, err)
		return false
	}
	select {
	case ac.send <- frame:
		return true
	default:
		log.Printf("agent: send queue full for server %d, dropping %s (agent re-aligns on heartbeat)", serverID, msgType)
		return false
	}
}

// --- token auth ---

// authenticateAgent resolves the Agent token on the request to its
// server row. The token comes from `Authorization: Bearer <token>`
// (preferred — the Go Agent client sets it) or the `?token=` query
// (for clients that cannot set headers). The plaintext is hashed
// with the same helper as subscription tokens; only hashes are
// stored, and a server with no token issued can never authenticate.
func (s *Server) authenticateAgent(r *http.Request) (*core.Server, bool) {
	token := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if token == "" {
		return nil, false
	}
	sv, err := s.Store.GetServerByTokenHash(r.Context(), HashToken(token))
	if err != nil || sv == nil || isLocalServer(sv) {
		return nil, false
	}
	return sv, true
}

// --- liveness ---

// touchAgent records authenticated contact from an Agent: it is
// online now, with this Agent version and Xray state. Every agent
// channel (WS hello/heartbeat/result, HTTP pull/heartbeat/result)
// goes through here, so liveness does not depend on one channel.
// xrayRunning is a pointer: nil means "this message carries no Xray
// state" (results and pulls) and the stored value is left alone.
// platform is the GOOS/GOARCH the Agent reported (ADR-017); empty
// means "this message carries no platform" and the stored value is
// left alone. host is the Agent's host snapshot (ADR-022); nil means
// "this message carries no metrics" and the stored snapshot is left
// alone — a partial sample (first CPU sample has no baseline) only
// overwrites the fields it actually measured. rttMs is the
// Agent -> Master round-trip from the heartbeat (ADR-022); nil
// leaves the stored RTT alone. A version change is also the upgrade
// reconciliation point: see maybeMarkUpgradeDone.
//
// The row is re-read before writing: the WebSocket read loop holds
// one server struct for the whole connection, and a whole-row write
// from that stale copy would clobber concurrent admin changes —
// e.g. an upgrade request's pending state, set after the Agent
// connected (ADR-017). The reload also refreshes the caller's struct,
// so maybeMarkUpgradeDone sees the current target.
func (s *Server) touchAgent(ctx context.Context, sv *core.Server, agentVersion string, xrayRunning *bool, platform string, host *agentproto.HostMetrics, rttMs *int64) {
	if fresh, err := s.Store.GetServerByID(ctx, sv.ID); err == nil && fresh != nil {
		*sv = *fresh
	}
	now := time.Now()
	sv.LastSeenAt = &now
	sv.Status = "online"
	if agentVersion != "" {
		sv.AgentVersion = agentVersion
	}
	if platform != "" {
		sv.AgentPlatform = platform
	}
	if xrayRunning != nil {
		sv.XrayRunning = *xrayRunning
	}
	if host != nil {
		if host.CPUPercent != nil {
			sv.CPUPercent = host.CPUPercent
		}
		if host.MemPercent != nil {
			sv.MemPercent = host.MemPercent
		}
		if host.DiskPercent != nil {
			sv.DiskPercent = host.DiskPercent
		}
		sv.MetricsAt = &now
	}
	if rttMs != nil {
		sv.RTTMs = rttMs
	}
	if err := s.Store.UpdateServer(ctx, sv); err != nil {
		log.Printf("agent: touch server %d: %v", sv.ID, err)
	}
}

// SweepAgentOffline marks remote servers offline when they have not
// been heard from for longer than agentproto.OfflineAfter (three
// missed heartbeats). The local server is never touched: it has no
// Agent and its liveness is the Master's own process, not a heartbeat.
// Single pass, no goroutine — the Master calls it on a ticker and
// tests call it directly.
func (s *Server) SweepAgentOffline(ctx context.Context) error {
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	for i := range servers {
		sv := &servers[i]
		if isLocalServer(sv) || sv.Status != "online" || sv.LastSeenAt == nil {
			continue
		}
		if agentproto.IsStale(*sv.LastSeenAt, now) {
			sv.Status = "offline"
			if err := s.Store.UpdateServer(ctx, sv); err != nil {
				return err
			}
			log.Printf("agent: server %d marked offline (last seen %s)", sv.ID, sv.LastSeenAt.Format(time.RFC3339))
		}
	}
	return nil
}

// StartAgentSweeper runs SweepAgentOffline on a ticker until
// StopAgentSweeper is called. The Master starts it once at boot.
func (s *Server) StartAgentSweeper(interval time.Duration) {
	if interval <= 0 {
		interval = agentproto.HeartbeatInterval
	}
	s.agentMu.Lock()
	if s.agentSweeperStop != nil {
		s.agentMu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.agentSweeperStop = stop
	s.agentMu.Unlock()
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				_ = s.SweepAgentOffline(context.Background())
			}
		}
	}()
}

// StopAgentSweeper stops the sweeper goroutine (tests / shutdown).
func (s *Server) StopAgentSweeper() {
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	if s.agentSweeperStop != nil {
		close(s.agentSweeperStop)
		s.agentSweeperStop = nil
	}
}

// --- desired-state diff ---

// agentCommandsForServer builds the apply_config Commands the Agent
// is behind on: one per inbound whose current config_version the
// Agent has not applied yet (final versions only — history is never
// replayed). applied is what the Agent reported in its hello or
// heartbeat; an empty list means "send everything". A pending
// one-click upgrade (ADR-017) is appended last — after the config
// commands, so the Agent applies its config first and only then
// re-execs itself; a re-exec mid-batch would drop the rest of the
// batch (the new process re-syncs via its hello diff anyway).
func (s *Server) agentCommandsForServer(ctx context.Context, serverID int64, applied []agentproto.AppliedVersion, platform, agentVersion string) ([]agentproto.Command, error) {
	have := map[int64]int64{}
	for _, a := range applied {
		have[a.InboundID] = a.ConfigVersion
	}
	inbounds, err := s.Store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	var cmds []agentproto.Command
	for _, in := range inbounds {
		if have[in.ID] == in.ConfigVersion {
			continue
		}
		cfg, _, empty, err := s.desiredConfigForInbound(ctx, in.ID)
		if err != nil {
			// Unbuildable desired state (unparseable settings): the
			// Agent cannot apply it either. Skip the command and
			// leave the inbound failed/pending for the operator —
			// never send a half-built config.
			log.Printf("agent: skip inbound %d for server %d: %v", in.ID, serverID, err)
			continue
		}
		cmd := agentproto.Command{
			ID:            fmt.Sprintf("cmd-%d-v%d", in.ID, in.ConfigVersion),
			InboundID:     in.ID,
			ConfigVersion: in.ConfigVersion,
			Kind:          "apply_config",
			DesiredConfig: cfg,
			Empty:         empty,
			IssuedAt:      time.Now().UTC(),
		}
		if err := s.attachCertBundle(ctx, &cmd, &in); err != nil {
			// A TLS inbound whose certificate cannot be exported
			// must not be pushed without it: the Agent would fail
			// the apply on a missing file. Skip the command and
			// leave the inbound pending — the next heartbeat
			// retries, after the operator fixes ACME.
			log.Printf("agent: skip inbound %d for server %d: %v", in.ID, serverID, err)
			continue
		}
		cmds = append(cmds, cmd)
	}
	// One-click upgrade (ADR-017): appended after the config
	// commands, so the Agent applies its config first.
	if sv, err := s.Store.GetServerByID(ctx, serverID); err == nil && sv != nil {
		if up, err := s.upgradeCommandForServer(ctx, sv, platform, agentVersion); err == nil && up != nil {
			cmds = append(cmds, *up)
		} else if err != nil {
			log.Printf("agent: server %d upgrade command: %v", serverID, err)
		}
	}
	return cmds, nil
}

// attachCertBundle adds the panel-domain certificate to a Command
// whose inbound terminates TLS (ADR-014 §4): the Agent writes it to
// its certs dir before applying. Non-TLS inbounds get nothing. An
// error means the certificate cannot be exported right now — the
// caller skips the command instead of pushing a config that cannot
// apply.
func (s *Server) attachCertBundle(ctx context.Context, cmd *agentproto.Command, in *core.Inbound) error {
	if !isTLSInbound(in.StreamSettings) {
		return nil
	}
	bundle, err := s.tlsCertBundle(ctx)
	if err != nil {
		return fmt.Errorf("inbound %d needs its TLS certificate: %w", in.ID, err)
	}
	cmd.Certs = []agentproto.CertBundle{bundle}
	return nil
}

// agentNotifyInbound pushes the current desired state of one inbound
// to its Agent over the WebSocket. It is a no-op when the Agent is
// offline — the Agent pulls the same state on its next heartbeat or
// reconnect, and the inbound stays pending until the Agent reports.
// It returns an error only when no desired config can be built (the
// manual /apply endpoint maps that to 409, like the local path).
func (s *Server) agentNotifyInbound(id int64) error {
	ctx := context.Background()
	in, err := s.Store.GetInboundByID(ctx, id)
	if err != nil {
		return err
	}
	sv, err := s.Store.GetServerByID(ctx, in.ServerID)
	if isLocalServer(sv) {
		return fmt.Errorf("inbound %d is not on a remote server", id)
	}
	cfg, _, empty, err := s.desiredConfigForInbound(ctx, id)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoDesiredConfig, err)
	}
	cmd := agentproto.Command{
		ID:            fmt.Sprintf("cmd-%d-v%d", in.ID, in.ConfigVersion),
		InboundID:     in.ID,
		ConfigVersion: in.ConfigVersion,
		Kind:          "apply_config",
		DesiredConfig: cfg,
		Empty:         empty,
		IssuedAt:      time.Now().UTC(),
	}
	if err := s.attachCertBundle(ctx, &cmd, in); err != nil {
		return err
	}
	// Best effort: when the Agent is offline the command is simply
	// not delivered, and the pull path covers it.
	s.agentSend(sv.ID, "command", cmd)
	return nil
}

// applyAgentResult records an Agent's apply outcome for one inbound,
// guarded by the command's config_version: a result for an old
// version can never overwrite a newer pending version (same CAS as
// the same-machine applier's finish). It verifies the inbound
// belongs to the reporting server, so one Agent cannot report on
// another server's inbounds.
func (s *Server) applyAgentResult(ctx context.Context, serverID int64, res agentproto.Result) error {
	in, err := s.Store.GetInboundByID(ctx, res.InboundID)
	if err != nil {
		return fmt.Errorf("inbound %d: %w", res.InboundID, err)
	}
	if in.ServerID != serverID {
		return fmt.Errorf("inbound %d does not belong to server %d", res.InboundID, serverID)
	}
	status, detail := "synced", ""
	if !res.OK {
		status, detail = "failed", truncateDetail(res.Error, 500)
	} else if res.Empty {
		// Same marker as the same-machine applier (ADR-003): the
		// apply succeeded, but the live config is empty — the
		// inbound is stopped because it has no active clients.
		detail = emptyAppliedDetail
	}
	ok, err := s.Store.UpdateInboundSyncStatus(ctx, in.ID, res.ConfigVersion, status, detail)
	if err != nil {
		return err
	}
	if !ok {
		// A newer write superseded this result; the new version is
		// re-sent on the Agent's next heartbeat.
		log.Printf("agent: result for inbound %d v%d superseded (current v%d)", in.ID, res.ConfigVersion, in.ConfigVersion)
		return nil
	}
	_ = s.Store.AppendAudit(ctx, &core.AuditLog{
		ActorUserID: nil, Action: "inbound.agent_sync",
		Target: fmt.Sprintf("inbound:%d", in.ID),
		Detail: fmt.Sprintf("server=%d config_version=%d sync_status=%s %s", serverID, res.ConfigVersion, status, detail),
	})
	log.Printf("agent: server %d inbound %d config_version=%d %s", serverID, in.ID, res.ConfigVersion, status)
	return nil
}

// --- WebSocket ---

var agentWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// The WS endpoint is agent-only and authenticated by the Bearer
	// token, not by Origin: the Go Agent client sends no Origin
	// header at all, and a browser origin check would add no
	// security here (any origin can present a stolen token — the
	// token itself is the credential, see the package doc).
	CheckOrigin: func(r *http.Request) bool { return true },
}

// GET /api/v1/agent/ws — the Agent's long-lived channel. Auth happens
// before the upgrade: an unauthenticated upgrade attempt is a plain
// 401, never a WebSocket.
func (s *Server) handleAgentWS(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.authenticateAgent(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := agentWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("agent: ws upgrade for server %d: %v", sv.ID, err)
		return
	}
	ac := s.agentRegister(sv.ID, conn)
	defer func() {
		s.agentUnregister(sv.ID, ac)
		conn.Close()
	}()
	go s.agentWriteLoop(ac)

	// Read loop: the first frame must be a hello (protocol
	// negotiation + the Agent's applied versions), then results and
	// heartbeats. A missing hello means a client that is not an
	// Agent — close it instead of guessing.
	conn.SetReadLimit(1 << 20)
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		return nil
	})
	for {
		_, frame, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		msgType, payload, err := agentproto.UnmarshalEnvelope(frame)
		if err != nil {
			log.Printf("agent: server %d sent an unreadable frame: %v", sv.ID, err)
			continue
		}
		switch msgType {
		case "hello":
			var hello agentproto.Hello
			if err := json.Unmarshal(payload, &hello); err != nil {
				log.Printf("agent: server %d sent a bad hello: %v", sv.ID, err)
				return
			}
			if hello.ProtocolVersion != agentproto.ProtocolVersion {
				log.Printf("agent: server %d protocol version %d, want %d — closing",
					sv.ID, hello.ProtocolVersion, agentproto.ProtocolVersion)
				_ = conn.WriteMessage(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "protocol version mismatch"))
				return
			}
			s.touchAgent(r.Context(), sv, hello.AgentVersion, &hello.XrayRunning, hello.Platform, hello.Host, nil)
			s.maybeMarkUpgradeDone(r.Context(), sv)
			if err := s.agentSendMissing(r.Context(), sv.ID, hello.Applied, hello.Platform, hello.AgentVersion); err != nil {
				log.Printf("agent: server %d hello diff: %v", sv.ID, err)
			}
		case "result":
			var res agentproto.Result
			if err := json.Unmarshal(payload, &res); err != nil {
				log.Printf("agent: server %d sent a bad result: %v", sv.ID, err)
				continue
			}
			s.touchAgent(r.Context(), sv, res.AgentVersion, nil, res.Platform, nil, nil)
			s.maybeMarkUpgradeDone(r.Context(), sv)
			if err := s.applyAgentResult(r.Context(), sv.ID, res); err != nil {
				log.Printf("agent: server %d result: %v", sv.ID, err)
			}
		case "upgrade_result":
			// One-click upgrade outcome (ADR-017): started /
			// succeeded / failed. A successful binary swap never
			// arrives here — the new process's hello carries the
			// new version instead (maybeMarkUpgradeDone above).
			var ures agentproto.UpgradeResult
			if err := json.Unmarshal(payload, &ures); err != nil {
				log.Printf("agent: server %d sent a bad upgrade_result: %v", sv.ID, err)
				continue
			}
			if ures.AgentVersion != "" {
				s.touchAgent(r.Context(), sv, ures.AgentVersion, nil, "", nil, nil)
				s.maybeMarkUpgradeDone(r.Context(), sv)
			}
			if err := s.applyUpgradeResult(r.Context(), sv.ID, ures); err != nil {
				log.Printf("agent: server %d upgrade result: %v", sv.ID, err)
			}
		case "log_response":
			// Remote log fetch answer (ADR-021): hand it to the
			// HTTP handler waiting on the request id. An
			// unsolicited reply (no waiter) is dropped, never
			// treated as an error.
			var lresp agentproto.LogResponse
			if err := json.Unmarshal(payload, &lresp); err != nil {
				log.Printf("agent: server %d sent a bad log_response: %v", sv.ID, err)
				continue
			}
			s.deliverAgentLogResponse(lresp)
		case "heartbeat":
			var hb agentproto.Heartbeat
			if err := json.Unmarshal(payload, &hb); err != nil {
				log.Printf("agent: server %d sent a bad heartbeat: %v", sv.ID, err)
				continue
			}
			s.touchAgent(r.Context(), sv, hb.AgentVersion, &hb.XrayRunning, hb.Platform, hb.Host, rttPtr(hb.RTTMs))
			s.maybeMarkUpgradeDone(r.Context(), sv)
			// Traffic rides on the heartbeat (ADR-012): the Agent
			// collected its local Xray's deltas just before
			// sending. Recording never fails the heartbeat — the
			// recorder logs and moves on.
			s.recordTrafficSamples(r.Context(), sv.ID, hb.Traffic)
			s.recordInboundSamples(r.Context(), sv.ID, hb.InboundTraffic)
			if err := s.agentSendMissing(r.Context(), sv.ID, hb.Applied, hb.Platform, hb.AgentVersion); err != nil {
				log.Printf("agent: server %d heartbeat diff: %v", sv.ID, err)
			}
		default:
			log.Printf("agent: server %d sent unknown message type %q", sv.ID, msgType)
		}
	}
}

// agentSendMissing diffs the Agent's applied versions against the
// Master's desired state and sends the missing Commands (if any) as
// one "commands" envelope. Shared by the hello and heartbeat paths.
// platform / agentVersion are the Agent's reported platform and
// version: they decide whether a pending upgrade command is due.
func (s *Server) agentSendMissing(ctx context.Context, serverID int64, applied []agentproto.AppliedVersion, platform, agentVersion string) error {
	cmds, err := s.agentCommandsForServer(ctx, serverID, applied, platform, agentVersion)
	if err != nil {
		return err
	}
	if len(cmds) == 0 {
		return nil
	}
	s.agentSend(serverID, "commands", agentproto.Commands{Commands: cmds})
	return nil
}

// agentWriteLoop owns the socket's writes: queued frames plus a
// periodic ping so a dead peer is noticed within ~90s (the read
// deadline). It exits when the connection is unregistered.
func (s *Server) agentWriteLoop(ac *agentConn) {
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ac.done:
			return
		case frame, ok := <-ac.send:
			if !ok {
				return
			}
			_ = ac.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := ac.conn.WriteMessage(websocket.TextMessage, frame); err != nil {
				return
			}
		case <-ping.C:
			_ = ac.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := ac.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// --- HTTP pull / heartbeat / result ---

// GET /api/v1/agent/pull — the fallback channel. Returns the full
// final desired state of every inbound on the Agent's server; the
// Agent applies any entry newer than what it has applied. The Agent
// reports its platform as ?platform=GOOS/GOARCH (ADR-017) so a
// pending upgrade can ride the pull response too.
func (s *Server) handleAgentPull(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.authenticateAgent(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	s.touchAgent(r.Context(), sv, "", nil, platform, nil, nil)
	inbounds, err := s.Store.ListInboundsByServer(r.Context(), sv.ID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	state := agentproto.PullState{ServerID: sv.ID, IssuedAt: time.Now().UTC()}
	for _, in := range inbounds {
		cfg, _, empty, err := s.desiredConfigForInbound(r.Context(), in.ID)
		if err != nil {
			log.Printf("agent: pull skips inbound %d: %v", in.ID, err)
			continue
		}
		state.Inbounds = append(state.Inbounds, agentproto.PullInbound{
			InboundID: in.ID, ConfigVersion: in.ConfigVersion,
			Empty: empty, DesiredConfig: cfg,
		})
		if isTLSInbound(in.StreamSettings) && len(state.Certs) == 0 {
			// One bundle per pull: every TLS inbound on this server
			// terminates with the same panel-domain certificate
			// (ADR-014 §4). A failed export skips the bundle, not
			// the pull — the Agent's apply then fails loudly on the
			// missing file and the inbound stays failed, which is
			// the honest outcome; the next pull retries.
			if bundle, err := s.tlsCertBundle(r.Context()); err != nil {
				log.Printf("agent: pull cannot export TLS certificate for server %d: %v", sv.ID, err)
			} else {
				state.Certs = []agentproto.CertBundle{bundle}
			}
		}
	}
	// One-click upgrade (ADR-017): a pending upgrade rides the
	// pull response, so a WS-down Agent still upgrades.
	if up, err := s.upgradeCommandForServer(r.Context(), sv, platform, sv.AgentVersion); err == nil && up != nil {
		state.Upgrade = up.Upgrade
	}
	writeJSON(w, http.StatusOK, state)
}

// POST /api/v1/agent/heartbeat — liveness over plain HTTP (used when
// the WebSocket is down). Answers with the Commands the Agent is
// behind on, so the heartbeat itself pulls the Agent forward.
func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.authenticateAgent(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var hb agentproto.Heartbeat
	if !decodeJSONBody(w, r, &hb) {
		return
	}
	s.touchAgent(r.Context(), sv, hb.AgentVersion, &hb.XrayRunning, hb.Platform, hb.Host, rttPtr(hb.RTTMs))
	s.maybeMarkUpgradeDone(r.Context(), sv)
	s.recordTrafficSamples(r.Context(), sv.ID, hb.Traffic)
	s.recordInboundSamples(r.Context(), sv.ID, hb.InboundTraffic)
	cmds, err := s.agentCommandsForServer(r.Context(), sv.ID, hb.Applied, hb.Platform, hb.AgentVersion)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if cmds == nil {
		cmds = []agentproto.Command{}
	}
	writeJSON(w, http.StatusOK, agentproto.Commands{Commands: cmds})
}

// POST /api/v1/agent/result — an Agent that applied state fetched
// over HTTP pull reports the outcome here (the WS path carries
// results as frames instead).
func (s *Server) handleAgentResult(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.authenticateAgent(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var res agentproto.Result
	if !decodeJSONBody(w, r, &res) {
		return
	}
	s.touchAgent(r.Context(), sv, res.AgentVersion, nil, res.Platform, nil, nil)
	s.maybeMarkUpgradeDone(r.Context(), sv)
	if err := s.applyAgentResult(r.Context(), sv.ID, res); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- admin: server registry ---

// ServerView is a server row plus the counts the servers page needs.
// AgentTokenHash is never serialized (core.Server hides it).
type ServerView struct {
	core.Server
	InboundCount int `json:"inbound_count"`
	PendingCount int `json:"pending_count"`
}

// GET /api/v1/admin/servers — every server, local first. The local
// server's Xray state, host metrics and latency come from this
// Master process (liveServerState), not from a heartbeat (it has no
// Agent); a remote row keeps its last heartbeat values. The probe
// summary (GET /probe) reads the same helper, so the two pages can
// never disagree about one server (ADR-022).
func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request) {
	servers, err := s.Store.ListServers(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	views := make([]ServerView, 0, len(servers))
	for i := range servers {
		sv := servers[i]
		inbounds, _ := s.Store.ListInboundsByServer(r.Context(), sv.ID)
		v := ServerView{Server: sv, InboundCount: len(inbounds)}
		for _, in := range inbounds {
			if in.SyncStatus == "pending" {
				v.PendingCount++
			}
		}
		live := s.liveServerState(&sv)
		v.XrayRunning = live.XrayRunning
		v.CPUPercent, v.MemPercent, v.DiskPercent = live.CPUPercent, live.MemPercent, live.DiskPercent
		v.MetricsAt, v.RTTMs = live.MetricsAt, live.RTTMs
		views = append(views, v)
	}
	writeJSON(w, http.StatusOK, views)
}

type registerServerRequest struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// POST /api/v1/admin/servers — register a remote server and issue
// its Agent token. The plaintext token is returned exactly once, in
// this response; the database stores only its SHA-256 hash (same
// pattern as subscription tokens). The Agent runs with:
//
//	qiming-agent -master http://<master>:12889 -token <token>
func (s *Server) handleRegisterServer(w http.ResponseWriter, r *http.Request) {
	var req registerServerRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	address := strings.TrimSpace(req.Address)
	if address != "" && !core.ValidAddress(address) {
		http.Error(w, "address is not a valid hostname/IP", http.StatusBadRequest)
		return
	}
	token, hash, err := NewSubscriptionToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sv := &core.Server{
		Name: name, Address: address,
		AgentTokenHash: hash, Status: "offline",
	}
	if err := s.Store.CreateServer(r.Context(), sv); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "server.register", fmt.Sprintf("server:%d", sv.ID),
		fmt.Sprintf("name=%s address=%s", sv.Name, sv.Address))
	writeJSON(w, http.StatusCreated, map[string]any{"server": sv, "token": token})
}

// POST /api/v1/admin/servers/{id}/revoke — rotate a server's Agent
// token: the old token stops working immediately, the new one is
// returned exactly once. The Agent must be restarted with the new
// token. Refused for the local server (it has no Agent token).
func (s *Server) handleRevokeServerToken(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	sv, err := s.Store.GetServerByID(r.Context(), id)
	if err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	if isLocalServer(sv) {
		http.Error(w, "the local server has no agent token", http.StatusBadRequest)
		return
	}
	token, hash, err := NewSubscriptionToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sv.AgentTokenHash = hash
	if err := s.Store.UpdateServer(r.Context(), sv); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "server.revoke", fmt.Sprintf("server:%d", sv.ID), "agent token rotated")
	writeJSON(w, http.StatusOK, map[string]any{"server": sv, "token": token})
}

// DELETE /api/v1/admin/servers/{id} — remove a remote server.
// Refused for the local server and for any server that still has
// inbounds (delete the inbounds first — they are the node's source
// of truth and must not be orphaned).
func (s *Server) handleDeleteServer(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	sv, err := s.Store.GetServerByID(r.Context(), id)
	if err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	if isLocalServer(sv) {
		http.Error(w, "the local server cannot be deleted", http.StatusBadRequest)
		return
	}
	inbounds, err := s.Store.ListInboundsByServer(r.Context(), id)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Any inbound blocks the delete — including disabled ones.
	// Inbound rows are never physically deleted (doc §6: soft-delete
	// preserves grant history), and the foreign key from inbounds to
	// servers forbids removing a server they reference. A server
	// that ever had inbounds therefore cannot be physically
	// deleted; revoke its token to cut the Agent off instead
	// (ADR-005). Only a server that never had inbounds deletes.
	if len(inbounds) > 0 {
		http.Error(w, "server still has inbounds; delete them first", http.StatusConflict)
		return
	}
	if err := s.Store.DeleteServer(r.Context(), id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "server.delete", fmt.Sprintf("server:%d", id), fmt.Sprintf("name=%s", sv.Name))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
