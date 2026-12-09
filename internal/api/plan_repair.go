// Startup + manual repair of orphan plan bindings (v0.3, ADR-036):
// a user row whose plan_id or original_plan_id points at a plan
// row that no longer exists.
//
// The API can never create such a row: deleting a plan is refused
// with 409 while any user references it (plan_id, another plan's
// fallback, or a downgraded user's original — see handleDeletePlan
// in write.go), so an orphan can only arrive from a direct DB edit
// or a restore from an older backup. The boot scan fixes what the
// API could never create, instead of letting the dangling reference
// sit there until a renewal or a downgrade trips over it.
//
// There is no "default plan" to fall back to — Qiming has no such
// concept, and inventing one would silently grant a plan nobody
// chose. A plan_id orphan is therefore either restored to the
// user's saved original plan (only when the user is NOT downgraded
// and that original plan still exists) or cleared. A downgraded
// user is never restored to the original plan: that would re-grant
// the expired plan the downgrade just took away. An
// original_plan_id orphan is always cleared (the current plan is
// untouched), so a later renewal cannot restore a plan that no
// longer exists.
//
// Each fix writes one audit row (action "plan.repair", target the
// username) and one whole-row UpdateUser — UpdateUser writes the
// full user row back, so the repair always starts from the row
// ListUsers returned and never from a partial struct.
package api

import (
	"context"
	"fmt"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// repairRecord is one fixed binding, returned to the caller for
// logging (startup) or for the repair response (manual repair).
type repairRecord struct {
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
	Field    string `json:"field"`  // plan_id | original_plan_id
	Action   string `json:"action"` // restored | cleared
	Detail   string `json:"detail"`
}

// orphanPlanBinding is one stored reference to a plan row that no
// longer exists. RestoreTo is set only for a plan_id orphan whose
// owner is not downgraded and whose saved original plan still
// exists; nil means the repair clears the field.
type orphanPlanBinding struct {
	user         core.User
	field        string // plan_id | original_plan_id
	orphanPlanID int64
	restoreTo    *int64
}

// scanOrphanPlanBindings finds every orphan plan reference in the
// given users. A reference counts as orphaned only when the plan
// row is physically gone — a disabled plan is still a row, and a
// plan_id of nil is no reference at all.
func scanOrphanPlanBindings(users []core.User, planExists map[int64]bool) []orphanPlanBinding {
	var out []orphanPlanBinding
	for _, u := range users {
		if u.PlanID != nil && !planExists[*u.PlanID] {
			b := orphanPlanBinding{user: u, field: "plan_id", orphanPlanID: *u.PlanID}
			// Restore only when the user is NOT downgraded and
			// the saved original plan still exists. A downgraded
			// user keeps the downgrade: restoring the original
			// plan would re-grant the expired plan.
			if u.DowngradedAt == nil && u.OriginalPlanID != nil && planExists[*u.OriginalPlanID] {
				restore := *u.OriginalPlanID
				b.restoreTo = &restore
			}
			out = append(out, b)
		}
		if u.OriginalPlanID != nil && !planExists[*u.OriginalPlanID] {
			out = append(out, orphanPlanBinding{user: u, field: "original_plan_id", orphanPlanID: *u.OriginalPlanID})
		}
	}
	return out
}

// planBindingRepairDetail is the audit / response text for a fix
// that has been applied.
func planBindingRepairDetail(b orphanPlanBinding) string {
	switch b.field {
	case "plan_id":
		if b.restoreTo != nil {
			return fmt.Sprintf("套餐 #%d 不存在 → 恢复为原套餐 #%d", b.orphanPlanID, *b.restoreTo)
		}
		if b.user.DowngradedAt != nil {
			return fmt.Sprintf("套餐 #%d 不存在 → 已清空（用户降级中，不恢复原套餐）", b.orphanPlanID)
		}
		return fmt.Sprintf("套餐 #%d 不存在 → 已清空（无有效原套餐）", b.orphanPlanID)
	default: // original_plan_id
		return fmt.Sprintf("原套餐 #%d 不存在 → 已清空（当前套餐不动）", b.orphanPlanID)
	}
}

// planBindingPreviewDetail is the consistency-report text for an
// orphan that has NOT been fixed yet: what a repair would do.
func planBindingPreviewDetail(b orphanPlanBinding) string {
	switch b.field {
	case "plan_id":
		if b.restoreTo != nil {
			return fmt.Sprintf("套餐 #%d 不存在，修复时会恢复为原套餐 #%d（用户未降级，原套餐仍存在）", b.orphanPlanID, *b.restoreTo)
		}
		if b.user.DowngradedAt != nil {
			return fmt.Sprintf("套餐 #%d 不存在，修复时会清空套餐绑定（用户降级中，不恢复原套餐）", b.orphanPlanID)
		}
		return fmt.Sprintf("套餐 #%d 不存在，修复时会清空套餐绑定（无有效原套餐）", b.orphanPlanID)
	default: // original_plan_id
		return fmt.Sprintf("原套餐 #%d 不存在，修复时会清空原套餐引用，当前套餐不动", b.orphanPlanID)
	}
}

// repairOrphanPlanBindings scans all users and fixes every orphan
// plan reference, one whole-row UpdateUser per affected user (a
// user with both fields orphaned gets a single writeback) and one
// audit row per fixed field. It reads live state at call time, so
// the startup scan and the manual repair share this one function
// with no stale-scan window. An UpdateUser failure aborts the run
// and returns the fixes made so far plus the error; a failed audit
// row does not roll a fix back (same best-effort rule as
// Server.audit).
func repairOrphanPlanBindings(ctx context.Context, st store.Store) ([]repairRecord, error) {
	plans, err := st.ListPlans(ctx)
	if err != nil {
		return nil, err
	}
	planExists := make(map[int64]bool, len(plans))
	for _, p := range plans {
		planExists[p.ID] = true
	}
	users, err := st.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	orphans := scanOrphanPlanBindings(users, planExists)

	// Group by user (ListUsers order is stable enough, but group
	// explicitly so a both-fields-orphaned user is written once).
	byUser := map[int64][]orphanPlanBinding{}
	order := []int64{}
	for _, b := range orphans {
		if _, ok := byUser[b.user.ID]; !ok {
			order = append(order, b.user.ID)
		}
		byUser[b.user.ID] = append(byUser[b.user.ID], b)
	}

	fixed := []repairRecord{}
	for _, userID := range order {
		bindings := byUser[userID]
		u := bindings[0].user // full row from ListUsers
		for _, b := range bindings {
			switch b.field {
			case "plan_id":
				if b.restoreTo != nil {
					u.PlanID = b.restoreTo
				} else {
					u.PlanID = nil
				}
			case "original_plan_id":
				u.OriginalPlanID = nil
			}
		}
		if err := st.UpdateUser(ctx, &u); err != nil {
			return fixed, err
		}
		for _, b := range bindings {
			action := "cleared"
			if b.restoreTo != nil {
				action = "restored"
			}
			rec := repairRecord{
				UserID:   u.ID,
				Username: u.Username,
				Field:    b.field,
				Action:   action,
				Detail:   planBindingRepairDetail(b),
			}
			fixed = append(fixed, rec)
			_ = st.AppendAudit(ctx, &core.AuditLog{
				Action: "plan.repair", Target: u.Username, Detail: rec.Detail,
			})
		}
	}
	return fixed, nil
}
