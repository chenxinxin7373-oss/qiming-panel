package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// TestBilledBytesCombinations: the ADR-025 folding formula —
// (up+down) × direction × node — over the combinations the task
// names, plus the rounding and clamping rules.
func TestBilledBytesCombinations(t *testing.T) {
	cases := []struct {
		up, down  int64
		dir, node float64
		want      int64
	}{
		{1000, 2000, 1, 1, 3000},    // single direction, no markup
		{1000, 2000, 2, 1, 6000},    // dual direction
		{1000, 2000, 1, 2.5, 7500},  // node markup
		{1000, 2000, 2, 0.5, 3000},  // dual × discount node
		{1000, 2000, 2, 2.5, 15000}, // dual × markup
		{10, 5, 1, 0.1, 2},          // 15 × 0.1 = 1.5 rounds to 2, never 1
		{0, 0, 2, 100, 0},           // zero traffic bills zero
		{100, 0, 3, 1, 100},         // illegal direction clamps to 1
		{100, 0, 1, 0, 100},         // illegal node rate clamps to 1
		{100, 0, 1, 200, 10000},     // node rate clamps to 100
	}
	for _, c := range cases {
		if got := core.BilledBytes(c.up, c.down, c.dir, c.node); got != c.want {
			t.Fatalf("BilledBytes(%d,%d,%v,%v) = %d, want %d", c.up, c.down, c.dir, c.node, got, c.want)
		}
	}
	if core.ValidateDirectionMultiplier(1) != true || core.ValidateDirectionMultiplier(2) != true ||
		core.ValidateDirectionMultiplier(1.5) != false || core.ValidateDirectionMultiplier(3) != false {
		t.Fatalf("ValidateDirectionMultiplier: only exactly 1 or 2 is legal")
	}
	if core.ValidateBillingMultiplier(0.09) || !core.ValidateBillingMultiplier(0.1) ||
		!core.ValidateBillingMultiplier(100) || core.ValidateBillingMultiplier(100.1) {
		t.Fatalf("ValidateBillingMultiplier: legal range is 0.1–100 inclusive")
	}
}

// patchJSON is a small helper for the billing tests: PATCH a path and
// require 200, returning the decoded body.
func patchJSON(t *testing.T, h http.Handler, cookie, path, body string) string {
	t.Helper()
	code, resp, _ := doReq(t, h, "PATCH", path, body, cookie)
	if code != http.StatusOK {
		t.Fatalf("PATCH %s (%s): code %d, body %s", path, body, code, resp)
	}
	return resp
}

// TestBillingRecordFoldsAtRecordTime: one recorded increment folds
// with the rates in force at record time — plan direction 2 × node
// 2.5 — and a later rate change only affects later increments:
// the first row's folded value never moves.
func TestBillingRecordFoldsAtRecordTime(t *testing.T) {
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
	aliceUUID := userUUID(t, st, alice.ID, inboundID)

	patchJSON(t, h, cookie, "/api/v1/admin/plans/1", `{"direction_multiplier":2}`)
	patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/inbounds/%d", inboundID), `{"billing_multiplier":2.5}`)
	srv.recordTrafficSamples(ctx, 1, []agentproto.TrafficSample{
		{UUID: aliceUUID, UpBytes: 1000, DownBytes: 2000},
	})
	billed, err := st.SumBilledTrafficByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("SumBilledTrafficByUser: %v", err)
	}
	if billed != 15000 {
		t.Fatalf("billed after first sample = %d, want 15000 ((1000+2000) x2 x2.5)", billed)
	}
	up, down, err := st.SumTrafficByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("SumTrafficByUser: %v", err)
	}
	if up != 1000 || down != 2000 {
		t.Fatalf("raw traffic = (%d,%d), want (1000,2000): raw bytes are kept, not folded", up, down)
	}

	// Node rate drops to 1: the next increment folds at the new
	// rate, the first row's 15000 never moves.
	patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/inbounds/%d", inboundID), `{"billing_multiplier":1}`)
	srv.recordTrafficSamples(ctx, 1, []agentproto.TrafficSample{
		{UUID: aliceUUID, UpBytes: 1000, DownBytes: 0},
	})
	billed, _ = st.SumBilledTrafficByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if billed != 17000 {
		t.Fatalf("billed after rate change = %d, want 17000 (15000 history + 1000x2x1)", billed)
	}
	// Plan direction drops to 1: same — only later increments change.
	patchJSON(t, h, cookie, "/api/v1/admin/plans/1", `{"direction_multiplier":1}`)
	srv.recordTrafficSamples(ctx, 1, []agentproto.TrafficSample{
		{UUID: aliceUUID, UpBytes: 0, DownBytes: 1000},
	})
	billed, _ = st.SumBilledTrafficByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if billed != 18000 {
		t.Fatalf("billed after direction change = %d, want 18000 (17000 history + 1000x1x1)", billed)
	}
	rows, err := st.ListTrafficDailyByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("ListTrafficDailyByUser: %v", err)
	}
	var totalBilled int64
	for _, row := range rows {
		totalBilled += row.BilledBytes
	}
	if totalBilled != 18000 {
		t.Fatalf("daily rows billed total = %d, want 18000", totalBilled)
	}
}

// TestBillingOverLimitUsesBilled: the quota cut reads folded bytes.
// 60 raw bytes on a direction-2 plan bill 120 and trip a 100-byte
// limit; the same 60 raw bytes on a direction-1 plan bill 60 and do
// not.
func TestBillingOverLimitUsesBilled(t *testing.T) {
	for _, tc := range []struct {
		name      string
		direction float64
		over      bool
	}{
		{"direction-2 bills 120 over a 100 limit", 2, true},
		{"direction-1 bills 60 under a 100 limit", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			aliceUUID := userUUID(t, st, alice.ID, inboundID)
			patchJSON(t, h, cookie, "/api/v1/admin/plans/1",
				fmt.Sprintf(`{"direction_multiplier":%v}`, tc.direction))
			patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d", alice.ID),
				`{"traffic_limit_bytes":100}`)
			srv.recordTrafficSamples(ctx, 1, []agentproto.TrafficSample{
				{UUID: aliceUUID, UpBytes: 30, DownBytes: 30},
			})
			res, err := srv.ScanUserStatuses(ctx)
			if err != nil {
				t.Fatalf("ScanUserStatuses: %v", err)
			}
			if tc.over && res.OverLimit != 1 {
				t.Fatalf("OverLimit = %d, want 1 (billed 120 over limit 100)", res.OverLimit)
			}
			if !tc.over && res.OverLimit != 0 {
				t.Fatalf("OverLimit = %d, want 0 (billed 60 under limit 100)", res.OverLimit)
			}
			if tc.over && !auditHas(t, st, "user.over_limit", "alice") {
				t.Fatalf("no user.over_limit audit row for alice")
			}
		})
	}
}

// TestDowngradeFlow: expiry with a fallback plan + grace period
// downgrades instead of expiring; a renewal inside the grace period
// restores the original plan; once the grace deadline passes the
// user finally expires.
func TestDowngradeFlow(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)
	waitStatus(t, st, inboundID, "synced")

	// Fallback plan: small quota, 7-day duration.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"体验版","traffic_limit_bytes":1073741824,"duration_days":7}`, cookie)
	if code != http.StatusCreated {
		t.Fatalf("create fallback plan: code %d, body %s", code, body)
	}
	fallback := mustDecode[core.Plan](t, body)
	patchJSON(t, h, cookie, "/api/v1/admin/plans/1",
		fmt.Sprintf(`{"fallback_plan_id":%d,"grace_days":7}`, fallback.ID))

	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername alice: %v", err)
	}
	// Expire alice: PATCH expiry into the past.
	patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d", alice.ID),
		`{"expires_at":"2020-01-01T00:00:00Z"}`)
	res, err := srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.Downgraded != 1 || res.Expired != 0 {
		t.Fatalf("scan = downgraded %d expired %d, want downgraded 1 expired 0", res.Downgraded, res.Expired)
	}
	u, err := st.GetUserByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if u.Status != core.StatusActive {
		t.Fatalf("downgraded user status = %q, want active", u.Status)
	}
	if u.PlanID == nil || *u.PlanID != fallback.ID {
		t.Fatalf("downgraded user plan_id = %v, want %d", u.PlanID, fallback.ID)
	}
	if u.OriginalPlanID == nil || *u.OriginalPlanID != 1 {
		t.Fatalf("original_plan_id = %v, want 1", u.OriginalPlanID)
	}
	if u.TrafficLimitBytes != fallback.TrafficLimitBytes {
		t.Fatalf("downgraded quota = %d, want fallback quota %d", u.TrafficLimitBytes, fallback.TrafficLimitBytes)
	}
	if u.GraceExpiresAt == nil || time.Until(*u.GraceExpiresAt) < 6*24*time.Hour || time.Until(*u.GraceExpiresAt) > 8*24*time.Hour {
		t.Fatalf("grace_expires_at = %v, want ~7 days out", u.GraceExpiresAt)
	}
	if !auditHas(t, st, "user.downgraded", "alice") {
		t.Fatalf("no user.downgraded audit row for alice")
	}

	// Renewal inside the grace period restores the original plan.
	patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d", alice.ID),
		`{"expires_at":"2031-01-01T00:00:00Z"}`)
	u, _ = st.GetUserByID(ctx, alice.ID)
	if u.PlanID == nil || *u.PlanID != 1 {
		t.Fatalf("after renewal plan_id = %v, want 1 (original plan restored)", u.PlanID)
	}
	if u.OriginalPlanID != nil || u.DowngradedAt != nil || u.GraceExpiresAt != nil {
		t.Fatalf("after renewal downgrade markers not cleared: %+v", u)
	}
	if u.TrafficLimitBytes != 107374182400 {
		t.Fatalf("after renewal quota = %d, want original plan quota 107374182400", u.TrafficLimitBytes)
	}
	if u.Status != core.StatusActive {
		t.Fatalf("after renewal status = %q, want active", u.Status)
	}

	// Downgrade again, then let the grace deadline pass: the user
	// finally expires and the downgrade markers are cleared.
	patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d", alice.ID),
		`{"expires_at":"2020-01-01T00:00:00Z"}`)
	res, err = srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.Downgraded != 1 {
		t.Fatalf("second scan downgraded = %d, want 1", res.Downgraded)
	}
	u, _ = st.GetUserByID(ctx, alice.ID)
	past := time.Now().Add(-time.Hour)
	u.GraceExpiresAt = &past
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatalf("UpdateUser (force grace past): %v", err)
	}
	res, err = srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.Expired != 1 {
		t.Fatalf("after grace passed expired = %d, want 1", res.Expired)
	}
	u, _ = st.GetUserByID(ctx, alice.ID)
	if u.Status != core.StatusExpired {
		t.Fatalf("after grace passed status = %q, want expired", u.Status)
	}
	if u.OriginalPlanID != nil || u.DowngradedAt != nil || u.GraceExpiresAt != nil {
		t.Fatalf("after final expiry downgrade markers not cleared: %+v", u)
	}
}

// TestDowngradeNotTriggeredWithoutGrace: a fallback plan with
// grace_days 0 never downgrades — expiry stops service as before.
func TestDowngradeNotTriggeredWithoutGrace(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)
	waitStatus(t, st, inboundID, "synced")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"体验版","traffic_limit_bytes":1073741824,"duration_days":7}`, cookie)
	if code != http.StatusCreated {
		t.Fatalf("create fallback plan: code %d, body %s", code, body)
	}
	fallback := mustDecode[core.Plan](t, body)
	// grace_days stays 0: fallback configured, no grace.
	patchJSON(t, h, cookie, "/api/v1/admin/plans/1",
		fmt.Sprintf(`{"fallback_plan_id":%d}`, fallback.ID))
	alice, _ := st.GetUserByUsername(ctx, "alice")
	patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d", alice.ID),
		`{"expires_at":"2020-01-01T00:00:00Z"}`)
	res, err := srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.Downgraded != 0 || res.Expired != 1 {
		t.Fatalf("scan = downgraded %d expired %d, want downgraded 0 expired 1", res.Downgraded, res.Expired)
	}
	u, _ := st.GetUserByID(ctx, alice.ID)
	if u.PlanID == nil || *u.PlanID != 1 {
		t.Fatalf("plan_id = %v, want 1 (no downgrade without grace)", u.PlanID)
	}
}

// TestRenewAndResetTraffic: renewal moves only the expiry (usage is
// NOT cleared); the reset endpoint clears only the usage (expiry
// untouched) and is audit-logged.
func TestRenewAndResetTraffic(t *testing.T) {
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
	aliceUUID := userUUID(t, st, alice.ID, inboundID)
	srv.recordTrafficSamples(ctx, 1, []agentproto.TrafficSample{
		{UUID: aliceUUID, UpBytes: 2000, DownBytes: 1000},
	})
	billed, _ := st.SumBilledTrafficByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if billed != 3000 {
		t.Fatalf("billed before renewal = %d, want 3000", billed)
	}
	// Renewal: +30d from the 2030 expiry — usage must survive.
	patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d", alice.ID),
		`{"expires_at":"2030-01-31T00:00:00Z"}`)
	u, _ := st.GetUserByID(ctx, alice.ID)
	if u.ExpiresAt == nil || u.ExpiresAt.Format("2006-01-02") != "2030-01-31" {
		t.Fatalf("expires_at after renewal = %v, want 2030-01-31", u.ExpiresAt)
	}
	billed, _ = st.SumBilledTrafficByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if billed != 3000 {
		t.Fatalf("billed after renewal = %d, want 3000 (renewal must not clear usage)", billed)
	}
	// Reset: usage cleared, expiry untouched.
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/reset-traffic", alice.ID), "{}", cookie)
	if code != http.StatusOK {
		t.Fatalf("POST reset-traffic: code %d, body %s", code, body)
	}
	var resetResp struct {
		DeletedRows int64 `json:"deleted_rows"`
	}
	if err := json.Unmarshal([]byte(body), &resetResp); err != nil || resetResp.DeletedRows < 1 {
		t.Fatalf("reset-traffic response = %s, want deleted_rows >= 1", body)
	}
	billed, _ = st.SumBilledTrafficByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if billed != 0 {
		t.Fatalf("billed after reset = %d, want 0", billed)
	}
	u, _ = st.GetUserByID(ctx, alice.ID)
	if u.ExpiresAt == nil || u.ExpiresAt.Format("2006-01-02") != "2030-01-31" {
		t.Fatalf("expires_at after reset = %v, want 2030-01-31 (reset must not move expiry)", u.ExpiresAt)
	}
	if !auditHas(t, st, "user.traffic_reset", "alice") {
		t.Fatalf("no user.traffic_reset audit row for alice")
	}
	// Resetting an unknown user is a 404, not a silent success.
	code, _, _ = doReq(t, h, "POST", "/api/v1/admin/users/99999/reset-traffic", "{}", cookie)
	if code != http.StatusNotFound {
		t.Fatalf("reset-traffic for unknown user: code %d, want 404", code)
	}
}

// TestBillingValidation: the API rejects out-of-range rates, a
// self-fallback and a fallback cycle; a legal node rate persists.
func TestBillingValidation(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)
	waitStatus(t, st, inboundID, "synced")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"坏套餐","traffic_limit_bytes":100,"duration_days":30,"direction_multiplier":3}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("create plan direction 3: code %d, want 400 (body %s)", code, body)
	}
	code, body, _ = doReq(t, h, "PATCH", "/api/v1/admin/plans/1", `{"direction_multiplier":1.5}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH plan direction 1.5: code %d, want 400 (body %s)", code, body)
	}
	code, body, _ = doReq(t, h, "PATCH", "/api/v1/admin/plans/1", `{"fallback_plan_id":1}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH plan fallback=self: code %d, want 400 (body %s)", code, body)
	}
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"体验版","traffic_limit_bytes":100,"duration_days":7}`, cookie)
	if code != http.StatusCreated {
		t.Fatalf("create plan 2: code %d, body %s", code, body)
	}
	patchJSON(t, h, cookie, "/api/v1/admin/plans/2", `{"fallback_plan_id":1}`)
	code, body, _ = doReq(t, h, "PATCH", "/api/v1/admin/plans/1", `{"fallback_plan_id":2}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH plan fallback cycle 1->2->1: code %d, want 400 (body %s)", code, body)
	}
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", inboundID),
		`{"billing_multiplier":0.05}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH inbound billing 0.05: code %d, want 400 (body %s)", code, body)
	}
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", inboundID),
		`{"billing_multiplier":101}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("PATCH inbound billing 101: code %d, want 400 (body %s)", code, body)
	}
	resp := patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/inbounds/%d", inboundID),
		`{"billing_multiplier":2.5}`)
	in := mustDecode[core.Inbound](t, resp)
	if in.BillingMultiplier != 2.5 {
		t.Fatalf("inbound billing_multiplier = %v, want 2.5", in.BillingMultiplier)
	}
	// A billing-only PATCH must not bump config_version or disturb
	// the synced state: it is billing metadata, not Xray config.
	// (The fixture already bumped the version past 1, so compare
	// before/after instead of assuming 1.)
	before := in.ConfigVersion
	resp = patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/inbounds/%d", inboundID),
		`{"billing_multiplier":3}`)
	in = mustDecode[core.Inbound](t, resp)
	if in.ConfigVersion != before || in.SyncStatus != "synced" {
		t.Fatalf("billing PATCH changed config: version=%d (was %d) sync=%q, want unchanged/synced", in.ConfigVersion, before, in.SyncStatus)
	}
	// Deleting a plan that is another plan's fallback is refused.
	code, body, _ = doReq(t, h, "DELETE", "/api/v1/admin/plans/1", "", cookie)
	if code != http.StatusConflict {
		t.Fatalf("DELETE plan 1 (fallback of plan 2, used by users): code %d, want 409 (body %s)", code, body)
	}
}
