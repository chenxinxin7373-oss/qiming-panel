package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// registerRemoteServer creates a remote server through the admin API
// and returns its id and the plaintext token (shown once, as in
// production). The caller must not reuse the token after revoke.
func registerRemoteServer(t *testing.T, h http.Handler, adminCookie string) (int64, string) {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/servers",
		`{"name":"edge-1","address":"203.0.113.10"}`, adminCookie)
	expectCode(t, "register server", code, http.StatusCreated, body)
	var resp struct {
		Server core.Server `json:"server"`
		Token  string       `json:"token"`
	}
	resp = mustDecode[struct {
		Server core.Server `json:"server"`
		Token  string       `json:"token"`
	}](t, body)
	if resp.Token == "" {
		t.Fatal("register server returned an empty token")
	}
	if resp.Server.ID <= 0 {
		t.Fatal("register server returned no id")
	}
	return resp.Server.ID, resp.Token
}

// createRemoteInbound creates a VLESS+REALITY inbound on serverID
// through the admin API. No clients are granted, so its desired
// state is the empty config (ADR-003) — enough to exercise the
// transport without a full user/plan fixture.
func createRemoteInbound(t *testing.T, h http.Handler, adminCookie string, serverID int64, port int) int64 {
	t.Helper()
	body := fmt.Sprintf(`{"server_id":%d,"protocol":"vless","port":%d,"name":"edge-%d","settings":{"clients":[]},"stream_settings":%s}`,
		serverID, port, port, realitySettings)
	code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds", body, adminCookie)
	expectCode(t, "create remote inbound", code, http.StatusCreated, respBody)
	var resp struct {
		Inbound core.Inbound `json:"inbound"`
	}
	resp = mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, respBody)
	return resp.Inbound.ID
}

func TestAgentRegisterAndTokenAuth(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	// Register: token is returned once, the hash is stored.
	serverID, token := registerRemoteServer(t, h, admin)
	sv, err := st.GetServerByID(context.Background(), serverID)
	if err != nil {
		t.Fatalf("GetServerByID: %v", err)
	}
	if sv.AgentTokenHash == "" || sv.AgentTokenHash == token {
		t.Fatal("agent token must be stored as a hash, never plaintext")
	}
	if sv.AgentTokenHash != HashToken(token) {
		t.Fatal("stored hash does not match the issued token")
	}
	if sv.Status != "offline" || sv.IsLocal {
		t.Fatalf("new remote server: status=%q is_local=%v", sv.Status, sv.IsLocal)
	}

	// The token hash is never serialized in the list response.
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/servers", "", admin)
	expectCode(t, "list servers", code, http.StatusOK, body)
	if strings.Contains(body, "agent_token_hash") || strings.Contains(body, token) {
		t.Fatalf("server list leaks the token: %s", body)
	}

	// Agent auth: no token -> 401, wrong token -> 401.
	ts := httptest.NewServer(h)
	defer ts.Close()
	for _, tc := range []struct{ name, tok string }{
		{"no token", ""},
		{"wrong token", "0000000000000000000000000000000000000000000000000000000000000000"},
	} {
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1/agent/pull", nil)
		if tc.tok != "" {
			req.Header.Set("Authorization", "Bearer "+tc.tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: got %d, want 401", tc.name, resp.StatusCode)
		}
	}

	// Good token -> 200 with the server's (empty) desired state.
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/agent/pull", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pull with good token: got %d, want 200", resp.StatusCode)
	}
	var state agentproto.PullState
	if err := json.NewDecoder(resp.Body).Decode(&state); err != nil {
		t.Fatalf("decode pull state: %v", err)
	}
	if state.ServerID != serverID {
		t.Fatalf("pull state server_id = %d, want %d", state.ServerID, serverID)
	}
	// The pull itself is authenticated contact: the server is online.
	sv, _ = st.GetServerByID(context.Background(), serverID)
	if sv.Status != "online" || sv.LastSeenAt == nil {
		t.Fatalf("after pull: status=%q last_seen=%v", sv.Status, sv.LastSeenAt)
	}
}

func TestAgentWebSocketFlow(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	serverID, token := registerRemoteServer(t, h, admin)
	inboundID := createRemoteInbound(t, h, admin, serverID, 24443)

	ts := httptest.NewServer(h)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/agent/ws"

	// No token -> the upgrade is refused before it starts.
	_, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err == nil {
		t.Fatal("WS dial without a token succeeded, want 401")
	}

	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer conn.Close()

	// Hello with nothing applied: the Master must send the final
	// desired state (the empty config, version 1) as one command.
	hello, _ := agentproto.MarshalEnvelope("hello", agentproto.Hello{
		ProtocolVersion: agentproto.ProtocolVersion,
		AgentVersion:    "v0.2.0-dev", Hostname: "edge-1",
	})
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, frame, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read commands: %v", err)
	}
	msgType, payload, err := agentproto.UnmarshalEnvelope(frame)
	if err != nil {
		t.Fatalf("decode frame: %v", err)
	}
	if msgType != "commands" {
		t.Fatalf("first frame type = %q, want commands", msgType)
	}
	var cmds agentproto.Commands
	if err := json.Unmarshal(payload, &cmds); err != nil {
		t.Fatalf("decode commands: %v", err)
	}
	if len(cmds.Commands) != 1 {
		t.Fatalf("got %d commands, want 1", len(cmds.Commands))
	}
	cmd := cmds.Commands[0]
	if cmd.InboundID != inboundID || cmd.ConfigVersion != 1 || cmd.Kind != "apply_config" {
		t.Fatalf("command mismatch: %+v", cmd)
	}
	if !cmd.Empty {
		t.Fatal("zero-client inbound must arrive as the empty config")
	}

	// Report success: the Master records it version-guarded.
	res, _ := agentproto.MarshalEnvelope("result", agentproto.Result{
		CommandID: cmd.ID, InboundID: inboundID, ConfigVersion: 1,
		OK: true, Empty: true, AppliedAt: time.Now().UTC(), AgentVersion: "v0.2.0-dev",
	})
	if err := conn.WriteMessage(websocket.TextMessage, res); err != nil {
		t.Fatalf("send result: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		in, err := st.GetInboundByID(context.Background(), inboundID)
		if err != nil {
			t.Fatalf("GetInboundByID: %v", err)
		}
		if in.SyncStatus == "synced" {
			if !strings.HasPrefix(in.SyncDetail, "empty:") {
				t.Fatalf("synced empty apply must carry the empty: detail, got %q", in.SyncDetail)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("inbound never synced, status=%q", in.SyncStatus)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// A second hello with the version already applied gets no
	// commands: the Master only sends what the Agent is behind on.
	hello2, _ := agentproto.MarshalEnvelope("hello", agentproto.Hello{
		ProtocolVersion: agentproto.ProtocolVersion,
		AgentVersion:    "v0.2.0-dev",
		Applied:         []agentproto.AppliedVersion{{InboundID: inboundID, ConfigVersion: 1}},
	})
	if err := conn.WriteMessage(websocket.TextMessage, hello2); err != nil {
		t.Fatalf("send second hello: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("second hello got a frame, want silence (nothing behind)")
	}
}

func TestAgentResultVersionGuard(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	serverID, token := registerRemoteServer(t, h, admin)
	inboundID := createRemoteInbound(t, h, admin, serverID, 24443)

	// Bump the inbound to version 2 (a newer write supersedes v1).
	in, _ := st.GetInboundByID(context.Background(), inboundID)
	in.ConfigVersion = 2
	in.SyncStatus = "pending"
	if err := st.UpdateInbound(context.Background(), in); err != nil {
		t.Fatalf("UpdateInbound: %v", err)
	}
	// A late result for v1 must not mark the v2 inbound synced.
	ts := httptest.NewServer(h)
	defer ts.Close()
	resBody, _ := json.Marshal(agentproto.Result{
		CommandID: "cmd-1-v1", InboundID: inboundID, ConfigVersion: 1,
		OK: true, AppliedAt: time.Now().UTC(), AgentVersion: "v0.2.0-dev",
	})
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/agent/result", strings.NewReader(string(resBody)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post result: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post result: got %d, want 200", resp.StatusCode)
	}
	in, _ = st.GetInboundByID(context.Background(), inboundID)
	if in.SyncStatus != "pending" || in.ConfigVersion != 2 {
		t.Fatalf("stale v1 result overwrote v2: status=%q version=%d", in.SyncStatus, in.ConfigVersion)
	}

	// A result for another server's inbound is refused.
	_, token2 := registerRemoteServer(t, h, admin)
	resBody, _ = json.Marshal(agentproto.Result{
		CommandID: "cmd-1-v2", InboundID: inboundID, ConfigVersion: 2,
		OK: true, AppliedAt: time.Now().UTC(), AgentVersion: "v0.2.0-dev",
	})
	req, _ = http.NewRequest("POST", ts.URL+"/api/v1/agent/result", strings.NewReader(string(resBody)))
	req.Header.Set("Authorization", "Bearer "+token2)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post cross-server result: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-server result: got %d, want 400", resp.StatusCode)
	}
}

func TestAgentRevokeAndDelete(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	serverID, token := registerRemoteServer(t, h, admin)

	// Revoke rotates the token: the old one stops working.
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/servers/%d/revoke", serverID), "{}", admin)
	expectCode(t, "revoke token", code, http.StatusOK, body)
	var resp struct {
		Token string `json:"token"`
	}
	resp = mustDecode[struct {
		Token string `json:"token"`
	}](t, body)
	if resp.Token == "" || resp.Token == token {
		t.Fatal("revoke must return a fresh token")
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/agent/pull", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	pullResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("pull with old token: %v", err)
	}
	_ = pullResp.Body.Close()
	if pullResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old token after revoke: got %d, want 401", pullResp.StatusCode)
	}
	req, _ = http.NewRequest("GET", ts.URL+"/api/v1/agent/pull", nil)
	req.Header.Set("Authorization", "Bearer "+resp.Token)
	pullResp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("pull with new token: %v", err)
	}
	_ = pullResp.Body.Close()
	if pullResp.StatusCode != http.StatusOK {
		t.Fatalf("new token after revoke: got %d, want 200", pullResp.StatusCode)
	}

	// Delete guards: the local server cannot be deleted, and a
	// server with inbounds cannot be deleted either (inbound rows
	// are never physically deleted, so their foreign key pins the
	// server — revoke the token to cut the Agent off instead).
	code, _, _ = doReq(t, h, "DELETE", "/api/v1/admin/servers/1", "", admin)
	expectCode(t, "delete local server", code, http.StatusBadRequest, "")
	inboundID := createRemoteInbound(t, h, admin, serverID, 24443)
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/servers/%d", serverID), "", admin)
	expectCode(t, "delete server with inbound", code, http.StatusConflict, "")
	// Soft-deleting the inbound does not unpin the server either:
	// the row stays for history. A fresh server with no inbounds
	// deletes cleanly.
	_ = inboundID
	serverID2, _ := registerRemoteServer(t, h, admin)
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/servers/%d", serverID2), "", admin)
	expectCode(t, "delete server without inbounds", code, http.StatusOK, "")
	if _, err := st.GetServerByID(context.Background(), serverID2); err == nil {
		t.Fatal("server still exists after delete")
	}
}

func TestAgentSweeper(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	serverID, token := registerRemoteServer(t, h, admin)
	_ = token

	// Fake a last heartbeat 2 minutes ago: the sweeper marks it offline.
	sv, _ := st.GetServerByID(context.Background(), serverID)
	past := time.Now().Add(-2 * time.Minute)
	sv.LastSeenAt = &past
	sv.Status = "online"
	if err := st.UpdateServer(context.Background(), sv); err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}
	srv := NewServer(st, "test")
	if err := srv.SweepAgentOffline(context.Background()); err != nil {
		t.Fatalf("SweepAgentOffline: %v", err)
	}
	sv, _ = st.GetServerByID(context.Background(), serverID)
	if sv.Status != "offline" {
		t.Fatalf("stale server status = %q, want offline", sv.Status)
	}

	// The local server (id 1) is never swept, even with an ancient
	// last_seen: it has no Agent and its liveness is the Master.
	local, _ := st.GetServerByID(context.Background(), 1)
	local.LastSeenAt = &past
	local.Status = "online"
	if err := st.UpdateServer(context.Background(), local); err != nil {
		t.Fatalf("UpdateServer local: %v", err)
	}
	if err := srv.SweepAgentOffline(context.Background()); err != nil {
		t.Fatalf("SweepAgentOffline: %v", err)
	}
	local, _ = st.GetServerByID(context.Background(), 1)
	if local.Status != "online" {
		t.Fatalf("local server status = %q, want online (never swept)", local.Status)
	}
}

// TestAgentHeartbeatHostMetrics (ADR-022): a heartbeat carrying the
// host snapshot + RTT stores them on the server row; a later
// heartbeat without them (an old Agent) leaves the stored values
// alone instead of wiping them; GET /servers and GET /probe show
// the same stored values. The WS hello carries the snapshot the
// same way, so a freshly connected Agent's metrics show without
// waiting for the first heartbeat.
func TestAgentHeartbeatHostMetrics(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	ctx := context.Background()
	serverID, token := registerRemoteServer(t, h, admin)

	ts := httptest.NewServer(h)
	defer ts.Close()
	postHeartbeat := func(hb agentproto.Heartbeat) int {
		t.Helper()
		body, _ := json.Marshal(hb)
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/agent/heartbeat", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post heartbeat: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	getServer := func() *core.Server {
		t.Helper()
		sv, err := st.GetServerByID(ctx, serverID)
		if err != nil {
			t.Fatalf("GetServerByID: %v", err)
		}
		return sv
	}

	// Heartbeat with host + RTT: stored on the row.
	cpu, mem, disk := 11.0, 22.0, 33.0
	if code := postHeartbeat(agentproto.Heartbeat{
		AgentVersion: "v0.2.0-dev", XrayRunning: true, RTTMs: 42,
		Host: &agentproto.HostMetrics{CPUPercent: &cpu, MemPercent: &mem, DiskPercent: &disk},
	}); code != http.StatusOK {
		t.Fatalf("post heartbeat: got %d, want 200", code)
	}
	sv := getServer()
	if sv.CPUPercent == nil || *sv.CPUPercent != 11 || sv.MemPercent == nil || *sv.MemPercent != 22 ||
		sv.DiskPercent == nil || *sv.DiskPercent != 33 {
		t.Fatalf("stored host metrics: cpu=%v mem=%v disk=%v", sv.CPUPercent, sv.MemPercent, sv.DiskPercent)
	}
	if sv.RTTMs == nil || *sv.RTTMs != 42 {
		t.Fatalf("stored rtt_ms = %v, want 42", sv.RTTMs)
	}
	if sv.MetricsAt == nil || sv.LastSeenAt == nil || sv.Status != "online" {
		t.Fatalf("heartbeat must stamp metrics_at/last_seen and online: %+v", sv)
	}

	// A heartbeat without host / RTT (old Agent) leaves the stored
	// values alone — it must not wipe them with nils.
	if code := postHeartbeat(agentproto.Heartbeat{AgentVersion: "v0.2.0-dev", XrayRunning: true}); code != http.StatusOK {
		t.Fatalf("post bare heartbeat: got %d, want 200", code)
	}
	sv = getServer()
	if sv.CPUPercent == nil || *sv.CPUPercent != 11 || sv.RTTMs == nil || *sv.RTTMs != 42 {
		t.Fatalf("bare heartbeat wiped stored metrics: cpu=%v rtt=%v", sv.CPUPercent, sv.RTTMs)
	}

	// A partial snapshot (no CPU — first sample has no baseline)
	// updates only the fields it measured.
	mem2, disk2 := 23.0, 34.0
	if code := postHeartbeat(agentproto.Heartbeat{
		AgentVersion: "v0.2.0-dev", XrayRunning: true,
		Host: &agentproto.HostMetrics{MemPercent: &mem2, DiskPercent: &disk2},
	}); code != http.StatusOK {
		t.Fatalf("post partial heartbeat: got %d, want 200", code)
	}
	sv = getServer()
	if sv.CPUPercent == nil || *sv.CPUPercent != 11 {
		t.Fatalf("partial heartbeat must keep CPU 11: %v", sv.CPUPercent)
	}
	if sv.MemPercent == nil || *sv.MemPercent != 23 || sv.DiskPercent == nil || *sv.DiskPercent != 34 {
		t.Fatalf("partial heartbeat must update mem/disk: mem=%v disk=%v", sv.MemPercent, sv.DiskPercent)
	}

	// GET /servers and GET /probe show the same stored values.
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/servers", "", admin)
	expectCode(t, "list servers", code, http.StatusOK, body)
	servers := mustDecode[[]core.Server](t, body)
	var listed *core.Server
	for i := range servers {
		if servers[i].ID == serverID {
			listed = &servers[i]
		}
	}
	if listed == nil || listed.CPUPercent == nil || *listed.CPUPercent != 11 ||
		listed.RTTMs == nil || *listed.RTTMs != 42 {
		t.Fatalf("servers list remote metrics: %+v", listed)
	}
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/probe", "", admin)
	expectCode(t, "probe summary", code, http.StatusOK, body)
	summary := mustDecode[struct {
		Servers []probeServerItem `json:"servers"`
	}](t, body)
	var item *probeServerItem
	for i := range summary.Servers {
		if summary.Servers[i].ID == serverID {
			item = &summary.Servers[i]
		}
	}
	if item == nil || item.CPUPercent == nil || *item.CPUPercent != 11 ||
		item.RTTMs == nil || *item.RTTMs != 42 {
		t.Fatalf("probe summary remote metrics: %+v", item)
	}

	// WS hello with a host snapshot: the row is populated without
	// waiting for a heartbeat. Poll — the read loop handles the
	// hello asynchronously.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/agent/ws"
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer conn.Close()
	cpu2 := 55.0
	hello, _ := agentproto.MarshalEnvelope("hello", agentproto.Hello{
		ProtocolVersion: agentproto.ProtocolVersion,
		AgentVersion:    "v0.2.0-dev",
		Host:            &agentproto.HostMetrics{CPUPercent: &cpu2},
	})
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if sv := getServer(); sv.CPUPercent != nil && *sv.CPUPercent == 55 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hello host snapshot never landed: %+v", getServer())
		}
		time.Sleep(20 * time.Millisecond)
	}
}
