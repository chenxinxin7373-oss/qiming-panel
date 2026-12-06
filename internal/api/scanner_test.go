package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// userUUID returns the granted client's uuid for one user on one inbound.
func userUUID(t *testing.T, st interface {
	ListClientsByUser(context.Context, int64) ([]core.Client, error)
}, userID, inboundID int64) string {
	t.Helper()
	clients, err := st.ListClientsByUser(context.Background(), userID)
	if err != nil {
		t.Fatalf("ListClientsByUser: %v", err)
	}
	for _, c := range clients {
		if c.InboundID == inboundID {
			return c.UUID
		}
	}
	t.Fatalf("no client for user %d on inbound %d", userID, inboundID)
	return ""
}

func auditHas(t *testing.T, st interface {
	ListAudit(context.Context, int) ([]core.AuditLog, error)
}, action, target string) bool {
	t.Helper()
	logs, err := st.ListAudit(context.Background(), 200)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	for _, l := range logs {
		if l.Action == action && l.Target == target {
			return true
		}
	}
	return false
}

func auditCount(t *testing.T, st interface {
	ListAudit(context.Context, int) ([]core.AuditLog, error)
}) int {
	t.Helper()
	logs, err := st.ListAudit(context.Background(), 200)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	return len(logs)
}

// TestScannerExpiresAndRestoresUser: the ADR-003 §6 gap — a user whose
// package expires with no write in between must be cut by the timer,
// and must come back when the expiry is extended. The cut is proven
// on the merged config the stub applier received, not just on the
// status field.
func TestScannerExpiresAndRestoresUser(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)
	waitStatus(t, st, inboundID, "synced")

	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername alice: %v", err)
	}
	bob, err := st.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatalf("GetUserByUsername bob: %v", err)
	}
	aliceUUID := userUUID(t, st, alice.ID, inboundID)
	bobUUID := userUUID(t, st, bob.ID, inboundID)
	if !strings.Contains(string(stub.lastCfg()), aliceUUID) {
		t.Fatalf("initial config lacks alice uuid")
	}

	// Simulate time passing: move alice's expiry into the past
	// directly in the store (no PATCH — the point is that no write
	// happens) and run the scanner.
	past := time.Now().Add(-time.Hour)
	alice.ExpiresAt = &past
	if err := st.UpdateUser(ctx, alice); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	res, err := srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.Expired != 1 || res.Scanned < 2 {
		t.Fatalf("scan result %+v, want Expired=1", res)
	}
	u, _ := st.GetUserByUsername(ctx, "alice")
	if u.Status != core.StatusExpired {
		t.Fatalf("alice status=%q, want expired", u.Status)
	}
	if !auditHas(t, st, "user.expired", "alice") {
		t.Fatalf("no user.expired audit for alice")
	}
	// The re-apply must drop alice but keep bob.
	waitCalls(t, stub, 2)
	waitStatus(t, st, inboundID, "synced")
	cfg := string(stub.lastCfg())
	if strings.Contains(cfg, aliceUUID) {
		t.Fatalf("config after expiry still contains alice uuid")
	}
	if !strings.Contains(cfg, bobUUID) {
		t.Fatalf("config after expiry lost bob uuid")
	}

	// A second scan with no change writes nothing and applies nothing.
	// (Capture the settled counts after the first scan's apply, which
	// itself appends an inbound.auto_apply audit row.)
	settledAudit := auditCount(t, st)
	calls := stub.count()
	res, err = srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.changed() != 0 {
		t.Fatalf("second scan changed %+v, want no changes", res)
	}
	if auditCount(t, st) != settledAudit {
		t.Fatalf("second scan wrote audit rows")
	}
	if stub.count() != calls {
		t.Fatalf("second scan triggered an apply")
	}

	// Recovery: extend the expiry, scan again — alice is active and
	// back in the config, and the audit records the restore.
	future := time.Now().Add(time.Hour)
	u.ExpiresAt = &future
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	res, err = srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.Restored != 1 {
		t.Fatalf("scan result %+v, want Restored=1", res)
	}
	u, _ = st.GetUserByUsername(ctx, "alice")
	if u.Status != core.StatusActive {
		t.Fatalf("alice status=%q, want active", u.Status)
	}
	if !auditHas(t, st, "user.restored", "alice") {
		t.Fatalf("no user.restored audit for alice")
	}
	waitCalls(t, stub, 3)
	waitStatus(t, st, inboundID, "synced")
	if !strings.Contains(string(stub.lastCfg()), aliceUUID) {
		t.Fatalf("config after restore lacks alice uuid")
	}
}

// TestScannerOverLimitAndRecovery: traffic over the quota cuts the
// user on the next scan (config loses the uuid, audit user.over_limit),
// and raising the quota brings them back (user.under_limit). The
// status field is never "disabled" for over-limit: the cut lives in
// the desired-config filter, so recovery needs no status flip.
func TestScannerOverLimitAndRecovery(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)
	waitStatus(t, st, inboundID, "synced")

	bob, err := st.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatalf("GetUserByUsername bob: %v", err)
	}
	bobUUID := userUUID(t, st, bob.ID, inboundID)
	nodes, err := st.ListNodesByInbound(ctx, inboundID)
	if err != nil || len(nodes) == 0 {
		t.Fatalf("ListNodesByInbound: %v %d", err, len(nodes))
	}
	// Bob's limit is 100 GiB (setupSyncInbound); record 100 GiB + 1
	// byte today so the 30-day aggregate trips it.
	if err := st.RecordTraffic(ctx, &core.TrafficStat{
		UserID: bob.ID, NodeID: nodes[0].ID, Date: time.Now().Format("2006-01-02"),
		UpBytes: 107374182400 + 1, BilledBytes: 107374182400 + 1, // default rates
	}); err != nil {
		t.Fatalf("RecordTraffic: %v", err)
	}
	res, err := srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.OverLimit != 1 {
		t.Fatalf("scan result %+v, want OverLimit=1", res)
	}
	u, _ := st.GetUserByUsername(ctx, "bob")
	if u.Status != core.StatusActive {
		t.Fatalf("bob status=%q after over-limit, want active (the cut is not a status)", u.Status)
	}
	if !auditHas(t, st, "user.over_limit", "bob") {
		t.Fatalf("no user.over_limit audit for bob")
	}
	waitCalls(t, stub, 2)
	waitStatus(t, st, inboundID, "synced")
	if strings.Contains(string(stub.lastCfg()), bobUUID) {
		t.Fatalf("config after over-limit still contains bob uuid")
	}

	// Recovery: lift the quota (limit 0 = unlimited), scan again.
	u.TrafficLimitBytes = 0
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	res, err = srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.UnderLimit != 1 {
		t.Fatalf("scan result %+v, want UnderLimit=1", res)
	}
	if !auditHas(t, st, "user.under_limit", "bob") {
		t.Fatalf("no user.under_limit audit for bob")
	}
	waitCalls(t, stub, 3)
	waitStatus(t, st, inboundID, "synced")
	if !strings.Contains(string(stub.lastCfg()), bobUUID) {
		t.Fatalf("config after under-limit recovery lacks bob uuid")
	}
}

// TestScannerAutoApplyOff: with QIMING_AUTO_APPLY=false the scan
// still records (status + audit) but triggers no apply: the inbound
// keeps its version and sync status until an operator applies
// manually.
func TestScannerAutoApplyOff(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, AutoApplyConfig{
		Enabled: false, XrayBin: "/nonexistent/xray",
		ConfigDir:   t.TempDir(),
		Debounce:    100 * time.Millisecond,
		MaxRetries:  0,
		RetryDelays: []time.Duration{5 * time.Millisecond},
	})
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)

	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername alice: %v", err)
	}
	// The fixture's own writes already bumped the version (inbound
	// create + two grants); record it so the scan can be shown to
	// add nothing.
	before, err := st.GetInboundByID(ctx, inboundID)
	if err != nil {
		t.Fatalf("GetInboundByID: %v", err)
	}
	past := time.Now().Add(-time.Hour)
	alice.ExpiresAt = &past
	if err := st.UpdateUser(ctx, alice); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	res, err := srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.Expired != 1 {
		t.Fatalf("scan result %+v, want Expired=1", res)
	}
	u, _ := st.GetUserByUsername(ctx, "alice")
	if u.Status != core.StatusExpired {
		t.Fatalf("alice status=%q, want expired (scan records even with auto-apply off)", u.Status)
	}
	if !auditHas(t, st, "user.expired", "alice") {
		t.Fatalf("no user.expired audit for alice")
	}
	if stub.count() != 0 {
		t.Fatalf("stub apply called %d times with auto-apply off, want 0", stub.count())
	}
	in, err := st.GetInboundByID(ctx, inboundID)
	if err != nil {
		t.Fatalf("GetInboundByID: %v", err)
	}
	if in.ConfigVersion != before.ConfigVersion || in.SyncStatus != before.SyncStatus {
		t.Fatalf("inbound changed by the scan: version %d->%d status %q->%q (no pending mark with auto-apply off)",
			before.ConfigVersion, in.ConfigVersion, before.SyncStatus, in.SyncStatus)
	}
}

// TestScannerSkipsDisabledAndAdmin: a manually disabled user is never
// flipped by the timer (sticky), and an expired admin keeps working
// (the scanner skips admins — expiring the login gate by timer would
// lock the operator out).
func TestScannerSkipsDisabledAndAdmin(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)
	waitStatus(t, st, inboundID, "synced")

	// Disable bob via the API (manual disable), then expire him.
	bob, err := st.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatalf("GetUserByUsername bob: %v", err)
	}
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/users/%d", bob.ID),
		`{"status":"disabled"}`, cookie)
	expectCode(t, "disable bob", code, 200, body)
	// Let the disable-triggered apply settle before capturing the
	// call count, or its debounced apply lands after the capture.
	waitStatus(t, st, inboundID, "synced")
	// Re-read bob: the struct fetched before the PATCH still says
	// active, and UpdateUser would write that back over the disable.
	bob, err = st.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatalf("GetUserByUsername bob: %v", err)
	}
	past := time.Now().Add(-time.Hour)
	bob.ExpiresAt = &past
	if err := st.UpdateUser(ctx, bob); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	// Give the admin an expiry in the past too.
	admin, err := st.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatalf("GetUserByUsername admin: %v", err)
	}
	admin.ExpiresAt = &past
	if err := st.UpdateUser(ctx, admin); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	calls := stub.count()
	res, err := srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.changed() != 0 {
		t.Fatalf("scan changed %+v, want no changes (disabled user + admin skipped)", res)
	}
	// The scan must not have scheduled anything: wait out the
	// debounce window and confirm no apply landed.
	time.Sleep(300 * time.Millisecond)
	u, _ := st.GetUserByUsername(ctx, "bob")
	if u.Status != core.StatusDisabled {
		t.Fatalf("bob status=%q, want disabled (sticky)", u.Status)
	}
	u, _ = st.GetUserByUsername(ctx, "admin")
	if u.Status != core.StatusActive {
		t.Fatalf("admin status=%q, want active (scanner skips admins)", u.Status)
	}
	if stub.count() != calls {
		t.Fatalf("scan triggered an apply for skipped users")
	}
}
