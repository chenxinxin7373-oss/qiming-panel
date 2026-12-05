package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// --- ADR-008: local multi-inbound merged apply ---------------------------

// setupSecondInbound creates a second VLESS+REALITY inbound (port
// 24444) on server 1 and grants alice (user 2, created by
// setupSyncInbound) a client on it.
func setupSecondInbound(t *testing.T, h http.Handler, cookie string) int64 {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24444,"name":"启明-测试-02","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), cookie)
	expectCode(t, "create second inbound", code, http.StatusCreated, body)
	second := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users/2/clients",
		fmt.Sprintf(`{"inbound_id":%d}`, second.Inbound.ID), cookie)
	expectCode(t, "grant alice on second inbound", code, http.StatusCreated, body)
	return second.Inbound.ID
}

// waitAllSynced polls until every listed inbound is synced (or the
// deadline passes). A failed inbound fails the test immediately with
// its detail — a merged apply must never leave a sibling failed
// while the trigger reports success.
func waitAllSynced(t *testing.T, st *store.SQLiteStore, ids ...int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		all := true
		for _, id := range ids {
			in, err := st.GetInboundByID(context.Background(), id)
			if err != nil {
				t.Fatalf("GetInboundByID %d: %v", id, err)
			}
			if in.SyncStatus == "failed" {
				t.Fatalf("inbound %d failed (detail %q) while waiting for all synced", id, in.SyncDetail)
			}
			if in.SyncStatus != "synced" {
				all = false
			}
		}
		if all {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, id := range ids {
		in, _ := st.GetInboundByID(context.Background(), id)
		t.Logf("inbound %d: status=%q detail=%q version=%d", id, in.SyncStatus, in.SyncDetail, in.ConfigVersion)
	}
	t.Fatalf("inbounds %v did not all reach synced within 10s", ids)
}

// mergedPorts parses the listener ports out of an applied (merged)
// config, in file order.
func mergedPorts(t *testing.T, cfg []byte) []int {
	t.Helper()
	var parsed struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("applied config is not JSON: %v", err)
	}
	ports := make([]int, 0, len(parsed.Inbounds))
	for _, in := range parsed.Inbounds {
		ports = append(ports, in.Port)
	}
	return ports
}

// TestAutoApplyMergesMultipleInbounds: two inbounds on the same
// server, each with a client, end synced from ONE merged apply whose
// live config carries both listeners.
func TestAutoApplyMergesMultipleInbounds(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	first := setupSyncInbound(t, h, cookie)
	waitStatus(t, st, first, "synced")
	firstBefore, _ := st.GetInboundByID(context.Background(), first)
	base := stub.count()

	second := setupSecondInbound(t, h, cookie)
	waitAllSynced(t, st, first, second)
	if got := stub.count(); got != base+1 {
		t.Fatalf("apply calls=%d, want %d (one merged apply for the second inbound)", got, base+1)
	}
	ports := mergedPorts(t, stub.lastCfg())
	if len(ports) != 2 || ports[0] != 24443 || ports[1] != 24444 {
		t.Fatalf("merged config ports=%v, want [24443 24444]", ports)
	}
	// The first inbound was not touched by the second inbound's
	// creation: same version, still synced, clear detail.
	firstAfter, _ := st.GetInboundByID(context.Background(), first)
	if firstAfter.ConfigVersion != firstBefore.ConfigVersion {
		t.Fatalf("first inbound version=%d, want %d (untouched by the second inbound's apply)", firstAfter.ConfigVersion, firstBefore.ConfigVersion)
	}
	if firstAfter.SyncStatus != "synced" || firstAfter.SyncDetail != "" {
		t.Fatalf("first inbound status=%q detail=%q, want synced with a clear detail", firstAfter.SyncStatus, firstAfter.SyncDetail)
	}
	secondAfter, _ := st.GetInboundByID(context.Background(), second)
	if secondAfter.SyncStatus != "synced" || secondAfter.SyncDetail != "" {
		t.Fatalf("second inbound status=%q detail=%q, want synced with a clear detail", secondAfter.SyncStatus, secondAfter.SyncDetail)
	}
}

// TestAutoApplyDeleteOneKeepsOther (the 2026-12-06 incident): with
// two inbounds synced, deleting one must leave the other serving —
// the delete's merged apply carries the surviving inbound, never an
// empty config. Before ADR-008 the delete wrote the empty config,
// Xray stopped listening on the surviving port, while the panel
// still showed it synced.
func TestAutoApplyDeleteOneKeepsOther(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	first := setupSyncInbound(t, h, cookie)
	second := setupSecondInbound(t, h, cookie)
	waitAllSynced(t, st, first, second)
	firstBefore, _ := st.GetInboundByID(context.Background(), first)
	base := stub.count()

	code, body, _ := doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/inbounds/%d", second), "", cookie)
	expectCode(t, "delete second inbound", code, http.StatusOK, body)
	waitAllSynced(t, st, first, second)
	if got := stub.count(); got != base+1 {
		t.Fatalf("apply calls=%d, want %d (one merged apply for the delete)", got, base+1)
	}
	ports := mergedPorts(t, stub.lastCfg())
	if len(ports) != 1 || ports[0] != 24443 {
		t.Fatalf("merged config after delete ports=%v, want [24443] — the surviving inbound must stay in the live config", ports)
	}
	firstAfter, _ := st.GetInboundByID(context.Background(), first)
	if firstAfter.ConfigVersion != firstBefore.ConfigVersion {
		t.Fatalf("surviving inbound version=%d, want %d (the delete must not bump it)", firstAfter.ConfigVersion, firstBefore.ConfigVersion)
	}
	if firstAfter.SyncStatus != "synced" || firstAfter.SyncDetail != "" {
		t.Fatalf("surviving inbound status=%q detail=%q, want synced with a clear detail", firstAfter.SyncStatus, firstAfter.SyncDetail)
	}
	secondAfter, _ := st.GetInboundByID(context.Background(), second)
	if secondAfter.Enabled {
		t.Fatal("deleted inbound still enabled")
	}
	if secondAfter.SyncStatus != "synced" || !strings.HasPrefix(secondAfter.SyncDetail, "empty:") {
		t.Fatalf("deleted inbound status=%q detail=%q, want synced + empty:", secondAfter.SyncStatus, secondAfter.SyncDetail)
	}
}

// TestAutoApplyMergeFailureMarksAllFailed: when the merged apply
// fails, every inbound in the batch ends failed with the reason —
// never a fake synced for the sibling that was not applied.
func TestAutoApplyMergeFailureMarksAllFailed(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	first := setupSyncInbound(t, h, cookie)
	second := setupSecondInbound(t, h, cookie)
	waitAllSynced(t, st, first, second)
	base := stub.count()

	stub.setFail(true)
	patched := strings.Replace(realitySettings, "www.example.com", "www.example.org", -1)
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", first),
		fmt.Sprintf(`{"stream_settings":%s}`, patched), cookie)
	expectCode(t, "patch first inbound", code, http.StatusOK, body)
	for _, id := range []int64{first, second} {
		waitStatus(t, st, id, "failed")
	}
	if got := stub.count(); got != base+2 {
		t.Fatalf("apply calls=%d, want %d (1 + 1 retry)", got, base+2)
	}
	for _, id := range []int64{first, second} {
		in, _ := st.GetInboundByID(context.Background(), id)
		if in.SyncDetail == "" {
			t.Fatalf("inbound %d failed with no sync_detail", id)
		}
	}
}

// TestAutoApplyBuildFailureMarksAllFailed: when one inbound's desired
// config cannot be built, the whole merged batch fails — no partial
// config is ever written — and the stub apply is never called.
func TestAutoApplyBuildFailureMarksAllFailed(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	first := setupSyncInbound(t, h, cookie)
	second := setupSecondInbound(t, h, cookie)
	waitAllSynced(t, st, first, second)
	base := stub.count()

	// Corrupt the second inbound's settings directly in the DB (the
	// write API validates, so this can only happen out-of-band —
	// exactly the case the merged build must fail loud on).
	broken, _ := st.GetInboundByID(context.Background(), second)
	broken.Settings = "not json"
	if err := st.UpdateInbound(context.Background(), broken); err != nil {
		t.Fatalf("corrupt settings in DB: %v", err)
	}
	patched := strings.Replace(realitySettings, "www.example.com", "www.example.org", -1)
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", first),
		fmt.Sprintf(`{"stream_settings":%s}`, patched), cookie)
	expectCode(t, "patch first inbound", code, http.StatusOK, body)
	for _, id := range []int64{first, second} {
		waitStatus(t, st, id, "failed")
	}
	if got := stub.count(); got != base {
		t.Fatalf("apply calls=%d, want %d (a build failure must never reach the apply)", got, base)
	}
	secondAfter, _ := st.GetInboundByID(context.Background(), second)
	if !strings.Contains(secondAfter.SyncDetail, "inbound") {
		t.Fatalf("failed detail=%q, want the unbuildable inbound named", secondAfter.SyncDetail)
	}
}

// TestAutoApplyStartupEnsureMerges: a fresh applier on the same
// store (Master restart) re-applies both inbounds in one merged
// apply at their current versions.
func TestAutoApplyStartupEnsureMerges(t *testing.T) {
	stub := &stubApply{}
	cfg := syncCfg(t, stub, 1)
	st, srv, h, cookie := newSyncTestServer(t, stub, cfg)
	first := setupSyncInbound(t, h, cookie)
	second := setupSecondInbound(t, h, cookie)
	waitAllSynced(t, st, first, second)
	firstBefore, _ := st.GetInboundByID(context.Background(), first)
	secondBefore, _ := st.GetInboundByID(context.Background(), second)

	// Simulate a Master restart: a fresh applier on the same store
	// runs the startup scan. No live file exists (stub applies write
	// nothing), so the merged ensure must run once for the server.
	srv2 := NewServer(st, "test")
	cfg2 := cfg
	cfg2.Apply = stub.apply
	srv2.ConfigureAutoApply(cfg2)
	base := stub.count()
	if err := srv2.StartAutoApply(); err != nil {
		t.Fatalf("StartAutoApply: %v", err)
	}
	waitCalls(t, stub, base+1)
	waitAllSynced(t, st, first, second)
	ports := mergedPorts(t, stub.lastCfg())
	if len(ports) != 2 || ports[0] != 24443 || ports[1] != 24444 {
		t.Fatalf("startup ensure merged config ports=%v, want [24443 24444]", ports)
	}
	for _, before := range []struct {
		id int64
		in *core.Inbound
	}{{first, firstBefore}, {second, secondBefore}} {
		after, _ := st.GetInboundByID(context.Background(), before.id)
		if after.ConfigVersion != before.in.ConfigVersion {
			t.Fatalf("inbound %d version=%d, want %d (ensure must not bump)", before.id, after.ConfigVersion, before.in.ConfigVersion)
		}
	}
	srv.StopAutoApply()
	srv2.StopAutoApply()
}

// TestManualApplyMerges: POST /inbounds/{id}/apply applies the
// merged config for the whole server, not just that inbound.
func TestManualApplyMerges(t *testing.T) {
	stub := &stubApply{}
	st, _, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 1))
	first := setupSyncInbound(t, h, cookie)
	second := setupSecondInbound(t, h, cookie)
	waitAllSynced(t, st, first, second)
	base := stub.count()

	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/apply", second), "", cookie)
	expectCode(t, "manual apply on second", code, http.StatusOK, body)
	if got := stub.count(); got != base+1 {
		t.Fatalf("apply calls=%d, want %d (manual apply runs the merged config)", got, base+1)
	}
	ports := mergedPorts(t, stub.lastCfg())
	if len(ports) != 2 || ports[0] != 24443 || ports[1] != 24444 {
		t.Fatalf("manual apply merged config ports=%v, want [24443 24444]", ports)
	}
}
