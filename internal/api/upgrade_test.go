package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// newUpgradeTestServer mirrors newWriteTestServer but keeps the
// *Server so tests can point SetAgentReleasesDir at a temp dir.
func newUpgradeTestServer(t *testing.T) (*store.SQLiteStore, *Server, http.Handler, string) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "qiming.db")
	st, err := store.OpenSQLite(dsn)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.CreateServer(ctx, &core.Server{Name: "example.com", Status: "online"}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	hash, err := HashPassword("AdminPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateUser(ctx, &core.User{
		Username: "admin", PasswordHash: hash, Role: core.RoleAdmin,
		Status: core.StatusActive, TrafficResetDay: 1,
	}); err != nil {
		t.Fatalf("CreateUser admin: %v", err)
	}
	srv := NewServer(st, "test")
	srv.SetAgentReleasesDir(t.TempDir())
	h := srv.Handler()
	return st, srv, h, login(t, h, "admin", "AdminPass123")
}

// doMultipart posts a multipart form (fields + one file) and returns
// the status + body. The file content is test-only bytes, never a
// real binary — the Master only stores and hashes it.
func doMultipartUpload(t *testing.T, h http.Handler, path string, fields map[string]string, fileField, fileName string, fileBytes []byte, cookie string) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("write field: %v", err)
		}
	}
	if fileField != "" {
		fw, err := mw.CreateFormFile(fileField, fileName)
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		if _, err := fw.Write(fileBytes); err != nil {
			t.Fatalf("write file: %v", err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	req := httptest.NewRequest("POST", path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestReleaseUploadAndList(t *testing.T) {
	_, _, h, admin := newUpgradeTestServer(t)
	binary := []byte("fake-agent-binary-v9.9.9")

	code, body := doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "v9.9.9", "platform": "linux/amd64"},
		"binary", "qiming-agent", binary, admin)
	expectCode(t, "upload release", code, http.StatusCreated, body)
	uploaded := mustDecode[struct {
		Version  string `json:"version"`
		Platform string `json:"platform"`
		Size     int64  `json:"size_bytes"`
		SHA256   string `json:"sha256"`
	}](t, body)
	if uploaded.SHA256 != sha256Hex(binary) || uploaded.Size != int64(len(binary)) {
		t.Fatalf("upload response: %+v", uploaded)
	}

	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/agent/releases", "", admin)
	expectCode(t, "list releases", code, http.StatusOK, body)
	rels := mustDecode[[]AgentRelease](t, body)
	if len(rels) != 1 || rels[0].Version != "v9.9.9" || len(rels[0].Binaries) != 1 {
		t.Fatalf("releases: %+v", rels)
	}
	if rels[0].Binaries[0].Platform != "linux/amd64" || rels[0].Binaries[0].SHA256 != sha256Hex(binary) {
		t.Fatalf("release binary: %+v", rels[0].Binaries[0])
	}

	// A second platform for the same version lists alongside it.
	code, body = doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "v9.9.9", "platform": "darwin/arm64"},
		"binary", "qiming-agent", []byte("fake-agent-binary-darwin"), admin)
	expectCode(t, "upload darwin release", code, http.StatusCreated, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/agent/releases", "", admin)
	rels = mustDecode[[]AgentRelease](t, body)
	if len(rels) != 1 || len(rels[0].Binaries) != 2 {
		t.Fatalf("releases after second platform: %+v", rels)
	}

	// Validation: path-traversal version, bad platform, no file.
	code, _ = doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "../escape", "platform": "linux/amd64"},
		"binary", "qiming-agent", binary, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("path-traversal version: got %d, want 400", code)
	}
	code, _ = doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "v9.9.9", "platform": "not-a-platform"},
		"binary", "qiming-agent", binary, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("bad platform: got %d, want 400", code)
	}
	code, _ = doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "v9.9.9", "platform": "linux/amd64"},
		"", "", nil, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("upload without a file: got %d, want 400", code)
	}
}

func TestUpgradeServerValidation(t *testing.T) {
	st, _, h, admin := newUpgradeTestServer(t)
	ctx := context.Background()
	serverID, _ := registerRemoteServer(t, h, admin)
	binary := []byte("fake-agent-binary-v9.9.9")
	code, _ := doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "v9.9.9", "platform": "linux/amd64"},
		"binary", "qiming-agent", binary, admin)
	expectCode(t, "upload release", code, http.StatusCreated, "")

	// The Agent never connected: no platform is known, so the
	// Master cannot pick a binary — 409.
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/servers/%d/upgrade", serverID),
		`{"version":"v9.9.9"}`, admin)
	if code != http.StatusConflict {
		t.Fatalf("upgrade with unknown platform: got %d, want 409", code)
	}

	// Simulate a connected Agent: platform + current version.
	sv, _ := st.GetServerByID(ctx, serverID)
	sv.AgentPlatform = "linux/amd64"
	sv.AgentVersion = "v0.2.0-dev"
	sv.Status = "online"
	if err := st.UpdateServer(ctx, sv); err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}

	// Unknown version: 404 (no such release for the platform).
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/servers/%d/upgrade", serverID),
		`{"version":"v0.0.0"}`, admin)
	if code != http.StatusNotFound {
		t.Fatalf("upgrade to un-uploaded version: got %d, want 404", code)
	}
	// Same version as the Agent runs: 409.
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/servers/%d/upgrade", serverID),
		`{"version":"v0.2.0-dev"}`, admin)
	if code != http.StatusConflict {
		t.Fatalf("upgrade to the running version: got %d, want 409", code)
	}
	// Local server: 400 (it has no Agent).
	code, _, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/upgrade",
		`{"version":"v9.9.9"}`, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("upgrade of the local server: got %d, want 400", code)
	}
	// Happy path: pending + target recorded.
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/servers/%d/upgrade", serverID),
		`{"version":"v9.9.9"}`, admin)
	expectCode(t, "upgrade request", code, http.StatusOK, body)
	sv, _ = st.GetServerByID(ctx, serverID)
	if sv.UpgradeStatus != "pending" || sv.UpgradeTargetVersion != "v9.9.9" {
		t.Fatalf("after upgrade request: status=%q target=%q", sv.UpgradeStatus, sv.UpgradeTargetVersion)
	}
}

func TestUpgradeResultStateMachine(t *testing.T) {
	st, srv, h, admin := newUpgradeTestServer(t)
	ctx := context.Background()
	serverID, _ := registerRemoteServer(t, h, admin)
	sv, _ := st.GetServerByID(ctx, serverID)
	sv.AgentPlatform = "linux/amd64"
	sv.AgentVersion = "v0.2.0-dev"
	sv.UpgradeStatus = "pending"
	sv.UpgradeTargetVersion = "v9.9.9"
	if err := st.UpdateServer(ctx, sv); err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}

	// A result for a different target is stale and ignored.
	if err := srv.applyUpgradeResult(ctx, serverID, agentproto.UpgradeResult{
		TargetVersion: "v8.8.8", Status: "failed", Error: "stale",
	}); err != nil {
		t.Fatalf("applyUpgradeResult stale: %v", err)
	}
	sv, _ = st.GetServerByID(ctx, serverID)
	if sv.UpgradeStatus != "pending" || sv.UpgradeError != "" {
		t.Fatalf("stale result changed state: %+v", sv)
	}

	// started -> upgrading.
	if err := srv.applyUpgradeResult(ctx, serverID, agentproto.UpgradeResult{
		TargetVersion: "v9.9.9", Status: "started", AgentVersion: "v0.2.0-dev",
	}); err != nil {
		t.Fatalf("applyUpgradeResult started: %v", err)
	}
	sv, _ = st.GetServerByID(ctx, serverID)
	if sv.UpgradeStatus != "upgrading" {
		t.Fatalf("after started: status=%q, want upgrading", sv.UpgradeStatus)
	}

	// failed -> failed + reason.
	if err := srv.applyUpgradeResult(ctx, serverID, agentproto.UpgradeResult{
		TargetVersion: "v9.9.9", Status: "failed", Error: "checksum mismatch", AgentVersion: "v0.2.0-dev",
	}); err != nil {
		t.Fatalf("applyUpgradeResult failed: %v", err)
	}
	sv, _ = st.GetServerByID(ctx, serverID)
	if sv.UpgradeStatus != "failed" || !strings.Contains(sv.UpgradeError, "checksum mismatch") {
		t.Fatalf("after failed: status=%q error=%q", sv.UpgradeStatus, sv.UpgradeError)
	}

	// The Agent then reports the target version (it did upgrade
	// after all — the failure report was stale): the version is
	// ground truth, so the state reconciles to done.
	sv.AgentVersion = "v9.9.9"
	srv.maybeMarkUpgradeDone(ctx, sv)
	sv, _ = st.GetServerByID(ctx, serverID)
	if sv.UpgradeStatus != "done" || sv.UpgradeError != "" {
		t.Fatalf("after version report: status=%q error=%q, want done/empty", sv.UpgradeStatus, sv.UpgradeError)
	}
}

func TestUpgradeCommandDeliveryOverWS(t *testing.T) {
	st, srv, h, admin := newUpgradeTestServer(t)
	ctx := context.Background()
	serverID, token := registerRemoteServer(t, h, admin)
	binary := []byte("fake-agent-binary-v9.9.9")
	code, _ := doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "v9.9.9", "platform": "linux/amd64"},
		"binary", "qiming-agent", binary, admin)
	expectCode(t, "upload release", code, http.StatusCreated, "")

	// Agent reports its platform + version via a heartbeat first,
	// then the admin requests the upgrade.
	sv, _ := st.GetServerByID(ctx, serverID)
	sv.AgentPlatform = "linux/amd64"
	sv.AgentVersion = "v0.2.0-dev"
	if err := st.UpdateServer(ctx, sv); err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/servers/%d/upgrade", serverID),
		`{"version":"v9.9.9"}`, admin)
	expectCode(t, "upgrade request", code, http.StatusOK, "")

	ts := httptest.NewServer(h)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/agent/ws"
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer conn.Close()

	// Hello: the Master must send the upgrade command (the server
	// has no inbounds, so it is the only command).
	hello, _ := agentproto.MarshalEnvelope("hello", agentproto.Hello{
		ProtocolVersion: agentproto.ProtocolVersion,
		AgentVersion:    "v0.2.0-dev", Platform: "linux/amd64", Hostname: "edge-1",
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
	if len(cmds.Commands) != 1 || cmds.Commands[0].Kind != "upgrade" {
		t.Fatalf("commands = %+v, want exactly one upgrade command", cmds.Commands)
	}
	up := cmds.Commands[0].Upgrade
	if up == nil || up.Version != "v9.9.9" || up.SHA256 != sha256Hex(binary) {
		t.Fatalf("upgrade spec = %+v", up)
	}

	// The Agent reports "started": the server moves to upgrading.
	ures, _ := agentproto.MarshalEnvelope("upgrade_result", agentproto.UpgradeResult{
		CommandID: cmds.Commands[0].ID, TargetVersion: "v9.9.9",
		Status: "started", AgentVersion: "v0.2.0-dev",
	})
	if err := conn.WriteMessage(websocket.TextMessage, ures); err != nil {
		t.Fatalf("send upgrade_result: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		sv, _ := st.GetServerByID(ctx, serverID)
		if sv.UpgradeStatus == "upgrading" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server never moved to upgrading, status=%q", sv.UpgradeStatus)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// The new binary reconnects and hellos with the new version:
	// the upgrade is done — without any "succeeded" result frame.
	hello2, _ := agentproto.MarshalEnvelope("hello", agentproto.Hello{
		ProtocolVersion: agentproto.ProtocolVersion,
		AgentVersion:    "v9.9.9", Platform: "linux/amd64",
	})
	if err := conn.WriteMessage(websocket.TextMessage, hello2); err != nil {
		t.Fatalf("send second hello: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		sv, _ := st.GetServerByID(ctx, serverID)
		if sv.UpgradeStatus == "done" && sv.AgentVersion == "v9.9.9" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server never marked done, status=%q version=%q", sv.UpgradeStatus, sv.AgentVersion)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// A hello from the new version gets no upgrade command again.
	_ = srv
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("hello from the upgraded agent got a frame, want silence")
	}
}

func TestUpgradeNotClobberedByHeartbeat(t *testing.T) {
	// Regression test (ADR-017): the WebSocket read loop holds one
	// server struct for the whole connection. A heartbeat that
	// touches the server must not overwrite an upgrade request the
	// admin filed after the Agent connected — the touch must
	// re-read the row instead of writing back its stale copy.
	st, _, h, admin := newUpgradeTestServer(t)
	ctx := context.Background()
	serverID, token := registerRemoteServer(t, h, admin)
	binary := []byte("fake-agent-binary-v9.9.9")
	code, _ := doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "v9.9.9", "platform": "linux/amd64"},
		"binary", "qiming-agent", binary, admin)
	expectCode(t, "upload release", code, http.StatusCreated, "")

	sv, _ := st.GetServerByID(ctx, serverID)
	sv.AgentPlatform = "linux/amd64"
	sv.AgentVersion = "v0.2.0-dev"
	if err := st.UpdateServer(ctx, sv); err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}

	ts := httptest.NewServer(h)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/agent/ws"
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer conn.Close()
	hello, _ := agentproto.MarshalEnvelope("hello", agentproto.Hello{
		ProtocolVersion: agentproto.ProtocolVersion,
		AgentVersion:    "v0.2.0-dev", Platform: "linux/amd64",
	})
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		t.Fatalf("send hello: %v", err)
	}

	// The admin requests the upgrade AFTER the Agent connected.
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/servers/%d/upgrade", serverID),
		`{"version":"v9.9.9"}`, admin)
	expectCode(t, "upgrade request", code, http.StatusOK, "")

	// The Agent's next heartbeat on the SAME connection must not
	// wipe the pending upgrade. The heartbeat is the only frame
	// that sets xray_running=true here (the hello left it false),
	// so it is the signal the heartbeat was processed.
	hb, _ := agentproto.MarshalEnvelope("heartbeat", agentproto.Heartbeat{
		AgentVersion: "v0.2.0-dev", Platform: "linux/amd64",
		XrayRunning:  true, ReportedAt: time.Now().UTC(),
	})
	if err := conn.WriteMessage(websocket.TextMessage, hb); err != nil {
		t.Fatalf("send heartbeat: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		sv, _ := st.GetServerByID(ctx, serverID)
		if sv.XrayRunning {
			// The heartbeat landed — now the upgrade state must
			// still be intact.
			if sv.UpgradeStatus != "pending" || sv.UpgradeTargetVersion != "v9.9.9" {
				t.Fatalf("heartbeat clobbered the upgrade: status=%q target=%q", sv.UpgradeStatus, sv.UpgradeTargetVersion)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("heartbeat never landed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAgentDownloadAndPullUpgrade(t *testing.T) {
	st, _, h, admin := newUpgradeTestServer(t)
	ctx := context.Background()
	serverID, token := registerRemoteServer(t, h, admin)
	binary := []byte("fake-agent-binary-v9.9.9")
	code, _ := doMultipartUpload(t, h, "/api/v1/admin/agent/releases",
		map[string]string{"version": "v9.9.9", "platform": "linux/amd64"},
		"binary", "qiming-agent", binary, admin)
	expectCode(t, "upload release", code, http.StatusCreated, "")

	sv, _ := st.GetServerByID(ctx, serverID)
	sv.AgentPlatform = "linux/amd64"
	sv.AgentVersion = "v0.2.0-dev"
	sv.UpgradeStatus = "pending"
	sv.UpgradeTargetVersion = "v9.9.9"
	if err := st.UpdateServer(ctx, sv); err != nil {
		t.Fatalf("UpdateServer: %v", err)
	}

	ts := httptest.NewServer(h)
	defer ts.Close()
	doAgent := func(method, path string, body io.Reader) (int, []byte) {
		req, _ := http.NewRequest(method, ts.URL+path, body)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// Pull carries the pending upgrade (the WS-down path).
	code, body := doAgent("GET", "/api/v1/agent/pull?platform=linux/amd64", nil)
	if code != http.StatusOK {
		t.Fatalf("pull: got %d, want 200", code)
	}
	var state agentproto.PullState
	if err := json.Unmarshal(body, &state); err != nil {
		t.Fatalf("decode pull: %v", err)
	}
	if state.Upgrade == nil || state.Upgrade.Version != "v9.9.9" || state.Upgrade.SHA256 != sha256Hex(binary) {
		t.Fatalf("pull upgrade = %+v", state.Upgrade)
	}

	// Download: the target version serves the bytes; anything else
	// is refused (a release is only fetched as part of a requested
	// upgrade), and a missing token is 401.
	code, got := doAgent("GET", "/api/v1/agent/download?version=v9.9.9&os=linux&arch=amd64", nil)
	if code != http.StatusOK || !bytes.Equal(got, binary) {
		t.Fatalf("download: got %d (%d bytes), want 200 (%d bytes)", code, len(got), len(binary))
	}
	code, _ = doAgent("GET", "/api/v1/agent/download?version=v0.0.0&os=linux&arch=amd64", nil)
	if code != http.StatusForbidden {
		t.Fatalf("download of an unrequested version: got %d, want 403", code)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/agent/download?version=v9.9.9&os=linux&arch=amd64", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("download without token: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("download without token: got %d, want 401", resp.StatusCode)
	}

	// Upgrade result over HTTP: failed -> failed + reason.
	resBody, _ := json.Marshal(agentproto.UpgradeResult{
		CommandID: "upgrade-2-v9.9.9", TargetVersion: "v9.9.9",
		Status: "failed", Error: "pre-flight failed", AgentVersion: "v0.2.0-dev",
	})
	code, _ = doAgent("POST", "/api/v1/agent/upgrade-result", bytes.NewReader(resBody))
	if code != http.StatusOK {
		t.Fatalf("upgrade-result: got %d, want 200", code)
	}
	sv, _ = st.GetServerByID(ctx, serverID)
	if sv.UpgradeStatus != "failed" || !strings.Contains(sv.UpgradeError, "pre-flight") {
		t.Fatalf("after failed result: status=%q error=%q", sv.UpgradeStatus, sv.UpgradeError)
	}
}
