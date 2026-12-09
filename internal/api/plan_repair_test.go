package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// Plan-repair tests (ADR-036). Orphans are staged the way a direct
// DB edit or a stale restore would leave them: the plan row is
// deleted by direct SQL with foreign keys off, because the API
// refuses to delete a plan while any user references it (409 —
// see handleDeletePlan).

func createPlanForRepair(t *testing.T, h http.Handler, admin, name string) int64 {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		fmt.Sprintf(`{"name":%q,"traffic_limit_bytes":107374182400,"duration_days":30}`, name), admin)
	expectCode(t, "create plan", code, http.StatusCreated, body)
	return mustDecode[core.Plan](t, body).ID
}

func assignPlanForRepair(t *testing.T, h http.Handler, admin string, userID, planID int64) {
	t.Helper()
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/users/%d", userID),
		fmt.Sprintf(`{"plan_id":%d}`, planID), admin)
	expectCode(t, "assign plan", code, http.StatusOK, body)
}

// setUserPlanRefs writes plan_id / original_plan_id / downgrade
// markers straight through the store: the API never sets an
// original plan or a downgrade outside the scanner flow, and the
// tests need those states staged precisely.
func setUserPlanRefs(t *testing.T, st *store.SQLiteStore, userID int64, planID, originalPlanID *int64, downgraded bool) {
	t.Helper()
	ctx := context.Background()
	u, err := st.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("GetUserByID %d: %v", userID, err)
	}
	u.PlanID = planID
	u.OriginalPlanID = originalPlanID
	if downgraded {
		now := time.Now()
		grace := now.Add(7 * 24 * time.Hour)
		u.DowngradedAt = &now
		u.GraceExpiresAt = &grace
	} else {
		u.DowngradedAt = nil
		u.GraceExpiresAt = nil
	}
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatalf("UpdateUser %d: %v", userID, err)
	}
}

func deletePlanRow(t *testing.T, dsn string, planID int64) {
	t.Helper()
	sqldb := openTestDB(t, dsn)
	if _, err := sqldb.Exec(`DELETE FROM plans WHERE id=?`, planID); err != nil {
		t.Fatalf("delete plan row %d: %v", planID, err)
	}
}

func getUserForRepair(t *testing.T, st *store.SQLiteStore, userID int64) core.User {
	t.Helper()
	u, err := st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatalf("GetUserByID %d: %v", userID, err)
	}
	return *u
}

// auditDetailHas reports whether an audit row exists with the given
// action + target whose detail contains substr.
func auditDetailHas(t *testing.T, st *store.SQLiteStore, action, target, substr string) bool {
	t.Helper()
	logs, err := st.ListAudit(context.Background(), 200)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	for _, l := range logs {
		if l.Action == action && l.Target == target && strings.Contains(l.Detail, substr) {
			return true
		}
	}
	return false
}

func repairByUserField(fixed []repairRecord) map[string]repairRecord {
	m := map[string]repairRecord{}
	for _, r := range fixed {
		m[r.Username+"/"+r.Field] = r
	}
	return m
}

func int64ptr(v int64) *int64 { return &v }

// TestPlanRepairRestoresOriginalPlan (a): a plan_id orphan whose
// owner is not downgraded and whose saved original plan still
// exists is restored to the original plan, and audited.
func TestPlanRepairRestoresOriginalPlan(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	origID := createPlanForRepair(t, h, admin, "月卡")
	deadID := createPlanForRepair(t, h, admin, "季卡")
	aliceID := createRoutingUser(t, h, admin, "alice-pr")
	assignPlanForRepair(t, h, admin, aliceID, deadID)
	setUserPlanRefs(t, st, aliceID, int64ptr(deadID), int64ptr(origID), false)
	deletePlanRow(t, dsn, deadID)

	fixed, err := repairOrphanPlanBindings(context.Background(), st)
	if err != nil {
		t.Fatalf("repairOrphanPlanBindings: %v", err)
	}
	if len(fixed) != 1 {
		t.Fatalf("fixed = %+v, want exactly 1 record", fixed)
	}
	rec := fixed[0]
	if rec.Username != "alice-pr" || rec.Field != "plan_id" || rec.Action != "restored" {
		t.Fatalf("record = %+v, want alice-pr/plan_id/restored", rec)
	}
	if !strings.Contains(rec.Detail, fmt.Sprintf("恢复为原套餐 #%d", origID)) {
		t.Fatalf("record detail = %q, want it to name the restored original plan %d", rec.Detail, origID)
	}
	u := getUserForRepair(t, st, aliceID)
	if u.PlanID == nil || *u.PlanID != origID {
		t.Fatalf("alice plan_id = %v, want %d (restored)", u.PlanID, origID)
	}
	if u.OriginalPlanID == nil || *u.OriginalPlanID != origID {
		t.Fatalf("alice original_plan_id = %v, want %d (untouched)", u.OriginalPlanID, origID)
	}
	if !auditDetailHas(t, st, "plan.repair", "alice-pr", fmt.Sprintf("恢复为原套餐 #%d", origID)) {
		t.Fatalf("no plan.repair audit row for alice-pr naming the restore")
	}
}

// TestPlanRepairClearsWithoutValidOriginal (b): a plan_id orphan
// with no usable original plan is cleared — and a downgraded
// user's orphan is cleared too, never restored to the expired
// original plan.
func TestPlanRepairClearsWithoutValidOriginal(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	origID := createPlanForRepair(t, h, admin, "月卡")
	deadID := createPlanForRepair(t, h, admin, "季卡")
	deadOrigID := createPlanForRepair(t, h, admin, "年卡")

	// bob: orphan plan, no original at all.
	bobID := createRoutingUser(t, h, admin, "bob-pr")
	assignPlanForRepair(t, h, admin, bobID, deadID)
	// carol: orphan plan AND orphan original (both deleted).
	carolID := createRoutingUser(t, h, admin, "carol-pr")
	assignPlanForRepair(t, h, admin, carolID, deadID)
	setUserPlanRefs(t, st, carolID, int64ptr(deadID), int64ptr(deadOrigID), false)
	// dave: downgraded, orphan plan, original plan still exists —
	// the repair must clear, not re-grant the expired original.
	daveID := createRoutingUser(t, h, admin, "dave-pr")
	assignPlanForRepair(t, h, admin, daveID, deadID)
	setUserPlanRefs(t, st, daveID, int64ptr(deadID), int64ptr(origID), true)

	deletePlanRow(t, dsn, deadID)
	deletePlanRow(t, dsn, deadOrigID)

	fixed, err := repairOrphanPlanBindings(context.Background(), st)
	if err != nil {
		t.Fatalf("repairOrphanPlanBindings: %v", err)
	}
	byKey := repairByUserField(fixed)
	if len(fixed) != 4 {
		t.Fatalf("fixed = %+v, want 4 records (bob plan, carol plan+original, dave plan)", fixed)
	}
	for _, key := range []string{"bob-pr/plan_id", "carol-pr/plan_id", "carol-pr/original_plan_id", "dave-pr/plan_id"} {
		rec, ok := byKey[key]
		if !ok {
			t.Fatalf("no fix record for %s in %+v", key, fixed)
		}
		if rec.Action != "cleared" {
			t.Fatalf("record %s action = %q, want cleared", key, rec.Action)
		}
	}
	if !strings.Contains(byKey["dave-pr/plan_id"].Detail, "降级中") {
		t.Fatalf("dave detail = %q, want it to say the downgrade blocks the restore", byKey["dave-pr/plan_id"].Detail)
	}

	if u := getUserForRepair(t, st, bobID); u.PlanID != nil {
		t.Fatalf("bob plan_id = %v, want nil (cleared)", u.PlanID)
	}
	carol := getUserForRepair(t, st, carolID)
	if carol.PlanID != nil || carol.OriginalPlanID != nil {
		t.Fatalf("carol plan_id=%v original=%v, want both nil", carol.PlanID, carol.OriginalPlanID)
	}
	dave := getUserForRepair(t, st, daveID)
	if dave.PlanID != nil {
		t.Fatalf("dave plan_id = %v, want nil (cleared, not restored)", dave.PlanID)
	}
	if dave.OriginalPlanID == nil || *dave.OriginalPlanID != origID {
		t.Fatalf("dave original_plan_id = %v, want %d (kept)", dave.OriginalPlanID, origID)
	}
	if dave.DowngradedAt == nil || dave.GraceExpiresAt == nil {
		t.Fatalf("dave downgrade markers lost: downgraded_at=%v grace=%v", dave.DowngradedAt, dave.GraceExpiresAt)
	}
	// The untouched original plan still exists, and the other
	// fields of a repaired row survive the whole-row writeback.
	if u := getUserForRepair(t, st, bobID); u.Status != core.StatusActive {
		t.Fatalf("bob status = %q, want active (writeback must not clobber the row)", u.Status)
	}
	for _, target := range []string{"bob-pr", "carol-pr", "dave-pr"} {
		if !auditDetailHas(t, st, "plan.repair", target, "已清空") {
			t.Fatalf("no plan.repair audit row for %s saying the binding was cleared", target)
		}
	}
}

// TestPlanRepairClearsOriginalOnly (c): an original_plan_id orphan
// clears only the original reference; the live plan_id is
// untouched.
func TestPlanRepairClearsOriginalOnly(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	liveID := createPlanForRepair(t, h, admin, "月卡")
	deadID := createPlanForRepair(t, h, admin, "季卡")
	eveID := createRoutingUser(t, h, admin, "eve-pr")
	assignPlanForRepair(t, h, admin, eveID, liveID)
	setUserPlanRefs(t, st, eveID, int64ptr(liveID), int64ptr(deadID), false)
	deletePlanRow(t, dsn, deadID)

	fixed, err := repairOrphanPlanBindings(context.Background(), st)
	if err != nil {
		t.Fatalf("repairOrphanPlanBindings: %v", err)
	}
	if len(fixed) != 1 {
		t.Fatalf("fixed = %+v, want exactly 1 record", fixed)
	}
	rec := fixed[0]
	if rec.Username != "eve-pr" || rec.Field != "original_plan_id" || rec.Action != "cleared" {
		t.Fatalf("record = %+v, want eve-pr/original_plan_id/cleared", rec)
	}
	u := getUserForRepair(t, st, eveID)
	if u.PlanID == nil || *u.PlanID != liveID {
		t.Fatalf("eve plan_id = %v, want %d (untouched)", u.PlanID, liveID)
	}
	if u.OriginalPlanID != nil {
		t.Fatalf("eve original_plan_id = %v, want nil (cleared)", u.OriginalPlanID)
	}
	if !auditDetailHas(t, st, "plan.repair", "eve-pr", "当前套餐不动") {
		t.Fatalf("no plan.repair audit row for eve-pr saying the live plan is untouched")
	}

	// A clean database repairs to zero (idempotent second run).
	fixed, err = repairOrphanPlanBindings(context.Background(), st)
	if err != nil {
		t.Fatalf("second repair: %v", err)
	}
	if len(fixed) != 0 {
		t.Fatalf("second repair fixed = %+v, want none", fixed)
	}
}

// planRepairTestResponse mirrors the repair response, including
// the ADR-036 fixed_plans fields.
type planRepairTestResponse struct {
	DeletedClientIDs []int64        `json:"deleted_client_ids"`
	DeletedCount     int            `json:"deleted_count"`
	FixedPlans       []repairRecord `json:"fixed_plans"`
	FixedPlansCount  int            `json:"fixed_plans_count"`
	Message          string         `json:"message"`
}

// TestConsistencyOrphanPlanBindings (d): the pre-check gains a
// fifth kind, orphan_plan_bindings; repair kinds=["orphan_plans"]
// fixes them (alone or with orphan_clients), and an empty kinds
// leaves plan bindings alone.
func TestConsistencyOrphanPlanBindings(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	mux := consistencyMux(t, st)

	origID := createPlanForRepair(t, h, admin, "月卡")
	deadID := createPlanForRepair(t, h, admin, "季卡")
	aliceID := createRoutingUser(t, h, admin, "alice-prc")
	assignPlanForRepair(t, h, admin, aliceID, deadID)
	setUserPlanRefs(t, st, aliceID, int64ptr(deadID), int64ptr(origID), false)
	bobID := createRoutingUser(t, h, admin, "bob-prc")
	assignPlanForRepair(t, h, admin, bobID, origID)
	setUserPlanRefs(t, st, bobID, int64ptr(origID), int64ptr(deadID), false)
	deletePlanRow(t, dsn, deadID)

	// One orphan client as well, staged by direct SQL.
	inID := createRoutingInbound(t, h, admin, 24493)
	sqldb := openTestDB(t, dsn)
	if _, err := sqldb.Exec(`INSERT INTO clients (user_id,inbound_id,uuid,password,enabled) VALUES (?,?,?, ?,1)`,
		9999, inID, "33333333-3333-4333-8333-333333333333", "pw-orphan-plan"); err != nil {
		t.Fatalf("insert orphan client: %v", err)
	}

	c := mustGetConsistency(t, mux)
	if len(c.Issues) != 5 {
		t.Fatalf("issues = %d, want 5 fixed kinds", len(c.Issues))
	}
	if c.Issues[4].Kind != "orphan_plan_bindings" {
		t.Fatalf("issues[4].kind = %q, want orphan_plan_bindings (last)", c.Issues[4].Kind)
	}
	bindings := consistencyIssueByKind(t, c, "orphan_plan_bindings")
	if bindings.Severity != "error" || bindings.Count != 2 {
		t.Fatalf("orphan_plan_bindings: severity=%q count=%d, want error/2", bindings.Severity, bindings.Count)
	}
	byID := map[int64]string{}
	for _, it := range bindings.Items {
		byID[it.ID] = it.Detail
		if !strings.Contains(it.Label, "孤儿") || !strings.Contains(it.Label, fmt.Sprintf("套餐 #%d 不存在", deadID)) {
			t.Fatalf("orphan binding item label = %q, want username + field + orphan plan id", it.Label)
		}
	}
	if d, ok := byID[aliceID]; !ok || !strings.Contains(d, fmt.Sprintf("恢复为原套餐 #%d", origID)) {
		t.Fatalf("alice binding detail = %q, want it to say the repair would restore original %d", d, origID)
	}
	if d, ok := byID[bobID]; !ok || !strings.Contains(d, "清空原套餐引用") {
		t.Fatalf("bob binding detail = %q, want it to say the repair would clear the original reference", d)
	}
	if got := consistencyIssueByKind(t, c, "orphan_clients"); got.Count != 1 {
		t.Fatalf("orphan_clients = %d, want 1", got.Count)
	}

	// Default repair (empty kinds): deletes the orphan client
	// only — plan bindings are untouched.
	code, body, _ := doReq(t, mux, "POST", "/api/v1/admin/consistency/repair", "{}", "")
	expectCode(t, "repair default kinds", code, http.StatusOK, body)
	rep := mustDecode[planRepairTestResponse](t, body)
	if rep.DeletedCount != 1 || rep.FixedPlansCount != 0 || len(rep.FixedPlans) != 0 {
		t.Fatalf("default repair: deleted=%d fixed=%d, want 1/0", rep.DeletedCount, rep.FixedPlansCount)
	}
	if !strings.Contains(body, `"fixed_plans":[]`) {
		t.Fatalf("fixed_plans is not an empty array on the wire: %q", body)
	}
	if !strings.Contains(rep.Message, "只删除无主凭据") {
		t.Fatalf("default repair message = %q, want the clients-only wording", rep.Message)
	}
	c = mustGetConsistency(t, mux)
	if got := consistencyIssueByKind(t, c, "orphan_plan_bindings"); got.Count != 2 {
		t.Fatalf("orphan_plan_bindings after default repair = %d, want 2 (untouched)", got.Count)
	}

	// Explicit orphan_plans, combined with orphan_clients:
	// fixes both plan bindings (and finds no clients left).
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/consistency/repair",
		`{"kinds":["orphan_clients","orphan_plans"]}`, "")
	expectCode(t, "repair orphan_plans", code, http.StatusOK, body)
	rep = mustDecode[planRepairTestResponse](t, body)
	if rep.DeletedCount != 0 || rep.FixedPlansCount != 2 || len(rep.FixedPlans) != 2 {
		t.Fatalf("combined repair: deleted=%d fixed=%d, want 0/2", rep.DeletedCount, rep.FixedPlansCount)
	}
	byKey := repairByUserField(rep.FixedPlans)
	if byKey["alice-prc/plan_id"].Action != "restored" {
		t.Fatalf("alice fix = %+v, want plan_id/restored", byKey["alice-prc/plan_id"])
	}
	if byKey["bob-prc/original_plan_id"].Action != "cleared" {
		t.Fatalf("bob fix = %+v, want original_plan_id/cleared", byKey["bob-prc/original_plan_id"])
	}
	c = mustGetConsistency(t, mux)
	if got := consistencyIssueByKind(t, c, "orphan_plan_bindings"); got.Count != 0 {
		t.Fatalf("orphan_plan_bindings after repair = %d, want 0", got.Count)
	}
	if u := getUserForRepair(t, st, aliceID); u.PlanID == nil || *u.PlanID != origID {
		t.Fatalf("alice plan_id after repair = %v, want %d (restored)", u.PlanID, origID)
	}
	if u := getUserForRepair(t, st, bobID); u.OriginalPlanID != nil {
		t.Fatalf("bob original_plan_id after repair = %v, want nil", u.OriginalPlanID)
	}

	// Repair is idempotent: a second orphan_plans run fixes nothing.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/consistency/repair",
		`{"kinds":["orphan_plans"]}`, "")
	expectCode(t, "repair orphan_plans again", code, http.StatusOK, body)
	rep = mustDecode[planRepairTestResponse](t, body)
	if rep.FixedPlansCount != 0 || len(rep.FixedPlans) != 0 {
		t.Fatalf("second orphan_plans repair: fixed=%d, want 0", rep.FixedPlansCount)
	}
}
