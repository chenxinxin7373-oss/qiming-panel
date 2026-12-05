package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// stubApply records every apply call. fail flips the outcome at
// runtime; block makes each call wait until release is closed (the
// test uses it to hold an apply mid-flight while it writes).
type stubApply struct {
	mu      sync.Mutex
	calls   int
	cfgs    [][]byte
	fail    bool
	block   chan struct{} // non-nil: each call waits here until closed
	started chan struct{} // closed on the first blocked call
}

func (s *stubApply) apply(_ context.Context, _ int64, cfg []byte) error {
	s.mu.Lock()
	s.calls++
	cp := append([]byte(nil), cfg...)
	s.cfgs = append(s.cfgs, cp)
	fail := s.fail
	block, started := s.block, s.started
	s.mu.Unlock()
	if block != nil {
		select {
		case <-started:
		default:
			close(started)
		}
		select {
		case <-block:
		case <-time.After(10 * time.Second):
		}
	}
	if fail {
		return fmt.Errorf("stub apply failed")
	}
	return nil
}

// setBlock makes subsequent applies wait on ch until it is closed
// (and arms a fresh started channel for the next blocked call).
// Used after setup so the fixture applies run unblocked.
func (s *stubApply) setBlock(ch chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.block = ch
	s.started = make(chan struct{})
}

func (s *stubApply) setFail(f bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = f
}

func (s *stubApply) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *stubApply) lastCfg() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cfgs) == 0 {
		return nil
	}
	return s.cfgs[len(s.cfgs)-1]
}

// newSyncTestServer mirrors newWriteTestServer but returns the *Server
// so the test can configure the auto-applier (and call notifyApply).
func newSyncTestServer(t *testing.T, stub *stubApply, cfg AutoApplyConfig) (*store.SQLiteStore, *Server, http.Handler, string) {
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
	if stub != nil {
		cfg.Apply = stub.apply
	}
	srv.ConfigureAutoApply(cfg)
	h := srv.Handler()
	cookie := login(t, h, "admin", "AdminPass123")
	return st, srv, h, cookie
}

// setupSyncInbound creates a plan, two users and one VLESS+REALITY
// inbound (port 24443) with a client granted to each user — the same
// fixture as setupInboundWithClients, but on a server with the
// auto-applier configured.
func setupSyncInbound(t *testing.T, h http.Handler, cookie string) int64 {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}`, cookie)
	expectCode(t, "create plan", code, http.StatusCreated, body)
	var inboundID int64
	for i, name := range []string{"alice", "bob"} {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
			fmt.Sprintf(`{"username":%q,"password":"Pass12345","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}`, name), cookie)
		expectCode(t, "create user "+name, code, http.StatusCreated, body)
		u := mustDecode[core.User](t, body)
		if i == 0 {
			code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
				fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24443,"name":"启明-测试-01","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), cookie)
			expectCode(t, "create inbound", code, http.StatusCreated, body)
			created := mustDecode[struct {
				Inbound core.Inbound `json:"inbound"`
				Node    core.Node    `json:"node"`
			}](t, body)
			inboundID = created.Inbound.ID
		}
		code, body, _ = doReq(t, h, "POST",
			fmt.Sprintf("/api/v1/admin/users/%d/clients", u.ID),
			fmt.Sprintf(`{"inbound_id":%d}`, inboundID), cookie)
		expectCode(t, "create client "+name, code, http.StatusCreated, body)
	}
	return inboundID
}

// waitStatus polls the inbound until its sync_status is one of want
// (or the deadline passes).
func waitStatus(t *testing.T, st *store.SQLiteStore, id int64, want ...string) *core.Inbound {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		in, err := st.GetInboundByID(context.Background(), id)
		if err != nil {
			t.Fatalf("GetInboundByID: %v", err)
		}
		for _, w := range want {
			if in.SyncStatus == w {
				return in
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	in, _ := st.GetInboundByID(context.Background(), id)
	t.Fatalf("inbound %d: sync_status=%q (detail %q), want one of %v", id, in.SyncStatus, in.SyncDetail, want)
	return nil
}

func waitCalls(t *testing.T, stub *stubApply, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if stub.count() >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("stub apply calls=%d, want at least %d", stub.count(), want)
}

func syncCfg(t *testing.T, stub *stubApply, maxRetries int) AutoApplyConfig {
	t.Helper()
	return AutoApplyConfig{
		Enabled: true, XrayBin: "/nonexistent/xray",
		ConfigDir:   t.TempDir(),
		Debounce:    100 * time.Millisecond,
		MaxRetries:  maxRetries,
		RetryDelays: []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond},
	}
}

// TestAutoApplyDebounceMerges: three rapid writes (each marks the
// inbound pending) inside one debounce window produce exactly one
// apply, of the newest version.
func TestAutoApplyDebounceMerges(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	id := setupSyncInbound(t, h, cookie)
	waitStatus(t, st, id, "synced")
	base := stub.count()
	setupVersion := func() int64 {
		cur, _ := st.GetInboundByID(context.Background(), id)
		return cur.ConfigVersion
	}()

	// Three rapid PATCHes, each bumping the version and notifying.
	// All three land inside the 100ms debounce window, so they must
	// merge into a single apply of the newest version.
	for i, sni := range []string{"www.example.org", "www.example.net", "www.example.io"} {
		patched := strings.Replace(realitySettings, "www.example.com", sni, -1)
		code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", id),
			fmt.Sprintf(`{"stream_settings":%s}`, patched), cookie)
		expectCode(t, fmt.Sprintf("patch inbound %d", i), code, http.StatusOK, body)
	}
	waitCalls(t, stub, base+1)
	in := waitStatus(t, st, id, "synced")
	time.Sleep(300 * time.Millisecond)
	if got := stub.count(); got != base+1 {
		t.Fatalf("apply calls=%d, want %d (debounce did not merge)", got, base+1)
	}
	if in.ConfigVersion != setupVersion+3 {
		t.Fatalf("config_version=%d, want %d", in.ConfigVersion, setupVersion+3)
	}
	if !strings.Contains(string(stub.lastCfg()), "www.example.io") {
		t.Fatalf("merged apply config missing newest SNI: %s", stub.lastCfg())
	}
	_ = srv
}

// TestAutoApplyRetriesThenFails: an apply that keeps failing is
// retried with backoff, then stops at failed — it never loops forever,
// and the live config on disk is untouched.
func TestAutoApplyRetriesThenFails(t *testing.T) {
	stub := &stubApply{}
	cfg := syncCfg(t, stub, 2)
	// A sentinel live config: the applier must never touch it.
	sentinel := []byte(`{"inbounds":[],"outbounds":[{"protocol":"freedom"}]}`)
	if err := os.WriteFile(filepath.Join(cfg.ConfigDir, "config.json"), sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	st, _, h, cookie := newSyncTestServer(t, stub, cfg)
	id := setupSyncInbound(t, h, cookie)
	waitStatus(t, st, id, "synced")
	base := stub.count()

	// Break the apply, then make one write: exactly one run starts,
	// retries twice, and stops at failed.
	stub.setFail(true)
	patched := strings.Replace(realitySettings, "www.example.com", "www.example.org", -1)
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", id),
		fmt.Sprintf(`{"stream_settings":%s}`, patched), cookie)
	expectCode(t, "patch inbound", code, http.StatusOK, body)
	in := waitStatus(t, st, id, "failed")
	if in.SyncDetail == "" {
		t.Fatal("sync_detail is empty, want the failure reason")
	}
	if got := stub.count(); got != base+3 {
		t.Fatalf("apply calls=%d, want %d (1 + 2 retries)", got, base+3)
	}
	// No further retries after exhaustion.
	time.Sleep(500 * time.Millisecond)
	if got := stub.count(); got != base+3 {
		t.Fatalf("apply calls=%d after settle, want %d (must not loop)", got, base+3)
	}
	after, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(sentinel) {
		t.Fatalf("live config changed by failed applies: %q", after)
	}
}

// TestAutoApplyVersionStaleness: a write that lands while an apply is
// in flight must not be mislabelled synced by the in-flight apply.
// The new version re-triggers and ends synced at its own version.
func TestAutoApplyVersionStaleness(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	id := setupSyncInbound(t, h, cookie)
	waitStatus(t, st, id, "synced")
	base := stub.count()

	// Arm the block only now: the fixture applies above must run
	// unblocked, or they would sit in the stub for its 10s fallback.
	block := make(chan struct{})
	stub.setBlock(block)
	setupVersion := func() int64 {
		cur, _ := st.GetInboundByID(context.Background(), id)
		return cur.ConfigVersion
	}()

	// First write: makes the inbound pending and starts an apply that
	// blocks mid-flight in the stub.
	patched := strings.Replace(realitySettings, "www.example.com", "www.example.org", -1)
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", id),
		fmt.Sprintf(`{"stream_settings":%s}`, patched), cookie)
	expectCode(t, "patch inbound 1", code, http.StatusOK, body)
	select {
	case <-stub.started:
	case <-time.After(5 * time.Second):
		t.Fatal("apply never started")
	}
	// The list endpoint must show syncing while the apply runs.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds", "", cookie)
	expectCode(t, "list inbounds", code, http.StatusOK, body)
	list := mustDecode[[]core.Inbound](t, body)
	if len(list) != 1 || list[0].SyncStatus != "syncing" {
		t.Fatalf("list sync_status=%v, want [syncing]", list)
	}

	// A second write lands mid-apply: change the SNI again, bumping
	// config_version.
	patched2 := strings.Replace(realitySettings, "www.example.com", "www.example.net", -1)
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", id),
		fmt.Sprintf(`{"stream_settings":%s}`, patched2), cookie)
	expectCode(t, "patch inbound 2", code, http.StatusOK, body)
	mid, _ := st.GetInboundByID(context.Background(), id)
	if mid.ConfigVersion != setupVersion+2 || mid.SyncStatus != "pending" {
		t.Fatalf("after patch: version=%d status=%q, want %d/pending", mid.ConfigVersion, mid.SyncStatus, setupVersion+2)
	}

	// Release the first apply: it "succeeds", but its version is stale.
	close(block)
	waitCalls(t, stub, base+2)
	in := waitStatus(t, st, id, "synced")
	if in.ConfigVersion != setupVersion+2 {
		t.Fatalf("final config_version=%d, want %d", in.ConfigVersion, setupVersion+2)
	}
	// The second (fresh) apply carried the newest SNI.
	if !strings.Contains(string(stub.lastCfg()), "www.example.net") {
		t.Fatalf("second apply config missing newest SNI: %s", stub.lastCfg())
	}
}

// TestManualApplyEndpoint: POST /inbounds/{id}/apply — success returns
// the synced inbound, a failing apply returns 500, and an inbound
// with no clients applies the empty config and returns 200 synced
// (ADR-003), not a 409.
func TestManualApplyEndpoint(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	id := setupSyncInbound(t, h, cookie)
	waitStatus(t, st, id, "synced")

	// Success (already synced is a no-op success).
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/apply", id), "", cookie)
	expectCode(t, "manual apply", code, http.StatusOK, body)
	in := mustDecode[core.Inbound](t, body)
	if in.SyncStatus != "synced" {
		t.Fatalf("manual apply sync_status=%q, want synced", in.SyncStatus)
	}

	// Failure: make the inbound pending again, then break the apply.
	patched := strings.Replace(realitySettings, "www.example.com", "www.example.org", -1)
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", id),
		fmt.Sprintf(`{"stream_settings":%s}`, patched), cookie)
	expectCode(t, "patch inbound", code, http.StatusOK, body)
	stub.setFail(true)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/apply", id), "", cookie)
	if code != http.StatusInternalServerError {
		t.Fatalf("failing manual apply: got %d, want 500 (body %q)", code, body)
	}
	in = *waitStatus(t, st, id, "failed")
	if in.SyncDetail == "" {
		t.Fatal("failed inbound has no sync_detail")
	}
	stub.setFail(false)

	// 200: a fresh inbound with no clients applies and returns 200
	// synced (ADR-003) — zero clients is an applicable state, not a
	// failure. The apply is merged (ADR-008): the live config still
	// carries the serving first inbound, and the empty second
	// inbound contributes no listener — it ends synced with the
	// empty: marker, and the previously failed first inbound is
	// revived by the same merged apply.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24444,"name":"启明-测试-02","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), cookie)
	expectCode(t, "create second inbound", code, http.StatusCreated, body)
	second := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/apply", second.Inbound.ID), "", cookie)
	expectCode(t, "apply with no clients", code, http.StatusOK, body)
	applied := mustDecode[core.Inbound](t, body)
	if applied.SyncStatus != "synced" {
		t.Fatalf("apply with no clients sync_status=%q, want synced", applied.SyncStatus)
	}
	if !strings.HasPrefix(applied.SyncDetail, "empty:") {
		t.Fatalf("apply with no clients sync_detail=%q, want the empty marker", applied.SyncDetail)
	}
	var cfgMap map[string]any
	if err := json.Unmarshal(stub.lastCfg(), &cfgMap); err != nil {
		t.Fatalf("last apply config is not JSON: %v", err)
	}
	ins, ok := cfgMap["inbounds"].([]any)
	if !ok || len(ins) != 1 {
		t.Fatalf("merged apply config inbounds=%v, want exactly the serving inbound", cfgMap["inbounds"])
	}
	if port, _ := ins[0].(map[string]any)["port"].(float64); port != 24443 {
		t.Fatalf("merged apply config inbound port=%v, want 24443 (the serving one)", port)
	}
	first, _ := st.GetInboundByID(context.Background(), id)
	if first.SyncStatus != "synced" || first.SyncDetail != "" {
		t.Fatalf("first inbound after merged apply: status=%q detail=%q, want synced with a clear detail", first.SyncStatus, first.SyncDetail)
	}

	// 404 for an unknown inbound.
	code, _, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/999999/apply", "", cookie)
	expectCode(t, "apply unknown inbound", code, http.StatusNotFound, "")
}

// TestAutoApplyDisabled: QIMING_AUTO_APPLY=false — automatic triggers
// do nothing, but the manual /apply endpoint still works.
func TestAutoApplyDisabled(t *testing.T) {
	stub := &stubApply{}
	cfg := syncCfg(t, stub, 1)
	cfg.Enabled = false
	st, _, h, cookie := newSyncTestServer(t, stub, cfg)
	id := setupSyncInbound(t, h, cookie)
	time.Sleep(400 * time.Millisecond)
	if got := stub.count(); got != 0 {
		t.Fatalf("disabled auto-apply ran %d applies, want 0", got)
	}
	in, _ := st.GetInboundByID(context.Background(), id)
	if in.SyncStatus != "pending" {
		t.Fatalf("sync_status=%q, want pending (nothing applied)", in.SyncStatus)
	}
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/apply", id), "", cookie)
	expectCode(t, "manual apply while disabled", code, http.StatusOK, body)
	applied := mustDecode[core.Inbound](t, body)
	if applied.SyncStatus != "synced" {
		t.Fatalf("manual apply sync_status=%q, want synced", applied.SyncStatus)
	}
}

// TestAutoApplyDisabledInbound: disabling an inbound applies the empty
// config (Xray stops serving it) and ends synced.
func TestAutoApplyDisabledInbound(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	id := setupSyncInbound(t, h, cookie)
	waitStatus(t, st, id, "synced")
	base := stub.count()

	code, body, _ := doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/inbounds/%d", id), "", cookie)
	expectCode(t, "disable inbound", code, http.StatusOK, body)
	waitCalls(t, stub, base+1)
	in := waitStatus(t, st, id, "synced")
	if in.Enabled {
		t.Fatal("inbound still enabled after DELETE")
	}
	var cfgMap map[string]any
	if err := json.Unmarshal(stub.lastCfg(), &cfgMap); err != nil {
		t.Fatalf("last apply config is not JSON: %v", err)
	}
	if ins, ok := cfgMap["inbounds"].([]any); !ok || len(ins) != 0 {
		t.Fatalf("disabled inbound apply config inbounds=%v, want []", cfgMap["inbounds"])
	}
}

// TestAutoApplyStartupScan: an inbound left pending by an earlier run
// is picked up when the applier starts.
// TestAutoApplyZeroClientsStopsAndRestores (ADR-003): disabling the
// last active user applies the empty config (Xray stops serving the
// inbound) and ends synced with the empty marker — not failed, not
// stuck pending. Re-enabling the user restores its grant (the mirror
// of disableUser) and the normal config is applied again, synced.
func TestAutoApplyZeroClientsStopsAndRestores(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	id := setupSyncInbound(t, h, cookie)
	waitStatus(t, st, id, "synced")
	base := stub.count()

	// Alice's UUID, for checking the restored config later.
	grants, err := st.ListClientsByUser(context.Background(), 2)
	if err != nil || len(grants) != 1 {
		t.Fatalf("alice grants = %v, err = %v", grants, err)
	}
	aliceUUID := grants[0].UUID

	// Disable both users: the merged config loses every client.
	for _, uid := range []int64{2, 3} {
		code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/users/%d", uid),
			`{"status":"disabled"}`, cookie)
		expectCode(t, fmt.Sprintf("disable user %d", uid), code, http.StatusOK, body)
	}
	waitCalls(t, stub, base+1)
	in := waitStatus(t, st, id, "synced")
	if !strings.HasPrefix(in.SyncDetail, "empty:") {
		t.Fatalf("zero-client synced detail=%q, want the empty: marker", in.SyncDetail)
	}
	var cfgMap map[string]any
	if err := json.Unmarshal(stub.lastCfg(), &cfgMap); err != nil {
		t.Fatalf("last apply config is not JSON: %v", err)
	}
	if ins, ok := cfgMap["inbounds"].([]any); !ok || len(ins) != 0 {
		t.Fatalf("zero-client apply config inbounds=%v, want []", cfgMap["inbounds"])
	}

	// Re-enable alice: her grant is restored and the normal config —
	// with her UUID — is applied again, synced with a clear detail.
	base = stub.count()
	code, body, _ := doReq(t, h, "PATCH", "/api/v1/admin/users/2",
		`{"status":"active"}`, cookie)
	expectCode(t, "re-enable alice", code, http.StatusOK, body)
	waitCalls(t, stub, base+1)
	in = waitStatus(t, st, id, "synced")
	if in.SyncDetail != "" {
		t.Fatalf("restored inbound sync_detail=%q, want empty", in.SyncDetail)
	}
	if !strings.Contains(string(stub.lastCfg()), aliceUUID) {
		t.Fatalf("restored config missing alice UUID %s: %s", aliceUUID, stub.lastCfg())
	}
}

func TestAutoApplyStartupScan(t *testing.T) {
	stub := &stubApply{}
	// Build the server without an applier: setup leaves the inbound pending.
	st, srv, h, cookie := newSyncTestServer(t, stub, AutoApplyConfig{Enabled: false})
	id := setupSyncInbound(t, h, cookie)
	in, _ := st.GetInboundByID(context.Background(), id)
	if in.SyncStatus != "pending" {
		t.Fatalf("setup sync_status=%q, want pending", in.SyncStatus)
	}
	if got := stub.count(); got != 0 {
		t.Fatalf("stub calls=%d before start, want 0", got)
	}
	// Now configure + start: the pending inbound must be applied.
	// (syncCfg alone has no Apply func — inject the stub, or Start
	// would run a real apply against /nonexistent/xray.)
	cfg := syncCfg(t, stub, 1)
	cfg.Apply = stub.apply
	srv.ConfigureAutoApply(cfg)
	if err := srv.StartAutoApply(); err != nil {
		t.Fatalf("StartAutoApply: %v", err)
	}
	waitCalls(t, stub, 1)
	waitStatus(t, st, id, "synced")
}

// TestAutoApplyHealthReportsMissingBinary: with auto-apply on but no
// xray binary, State() says so and /health reports degraded instead
// of silently piling up pending inbounds.
func TestAutoApplyHealthReportsMissingBinary(t *testing.T) {
	// No stub here: State() must check the real binary, and a stub
	// Apply would skip that check by design.
	st, srv, h, _ := newSyncTestServer(t, nil, AutoApplyConfig{
		Enabled: true, XrayBin: "/nonexistent/xray",
		ConfigDir:   t.TempDir(),
		Debounce:    100 * time.Millisecond,
		MaxRetries:  1,
		RetryDelays: []time.Duration{5 * time.Millisecond},
	})
	code, body, _ := doReq(t, h, "GET", "/api/v1/health", "", "")
	expectCode(t, "health", code, http.StatusOK, body)
	health := mustDecode[map[string]any](t, body)
	if health["status"] != "degraded" {
		t.Fatalf("health status=%v, want degraded (xray binary is /nonexistent/xray)", health["status"])
	}
	if s, _ := health["auto_apply"].(string); !strings.HasPrefix(s, "error:") {
		t.Fatalf("health auto_apply=%v, want error: ...", health["auto_apply"])
	}

	// A real binary reports enabled.
	xrayBin, err := filepath.Abs("../../.tools/xray/xray")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(xrayBin); err != nil {
		t.Skipf("no xray binary at %s: %v", xrayBin, err)
	}
	a := NewAutoApplier(st, srv.desiredConfigForInbound, AutoApplyConfig{
		Enabled: true, XrayBin: xrayBin,
	})
	if got := a.State(); got != "enabled" {
		t.Fatalf("State()=%q, want enabled", got)
	}
}
