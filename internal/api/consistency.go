// Consistency pre-check + orphan-credential repair (v0.3, ADR-030):
// a read-only scan that surfaces stored inconsistencies, and a
// repair that deletes only ownerless client rows — nothing else —
// plus, since ADR-036, an opt-in repair of orphan plan bindings
// (a user's plan_id / original_plan_id pointing at a plan row
// that no longer exists).
//
// Why a pre-check exists at all: the API never creates an orphan
// (deleting an inbound is a soft disable; deleting a user cascades
// its grants), so an orphan can only arrive from a direct DB edit
// or a restore from an older backup. The scan exposes those rows
// instead of letting them silently pile up; the repair removes
// only them, because every other inconsistency needs a human
// decision (which outbound a rule should point at, whether an
// empty inbound should gain a grant, whether a user without a
// grant should be disabled). Deleting a client row is irreversible,
// but a deleted row is ownerless by definition — no user and no
// inbound can ever serve it again.
//
// GET /api/v1/admin/consistency is read-only: no audit log (like
// the other GET list endpoints) and no apply trigger — an orphan
// client was never in the desired config, so removing one cannot
// change the live Xray config either. POST
// /api/v1/admin/consistency/repair is a write and is audited
// (action "consistency.repair"). Both are registered in router.go
// by the parent (see ADR-030 §5).
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// consistencyIssueItem is one offending row: what it is, and who
// it affects. Label / Detail are Chinese, written so an admin can
// act without opening the database.
type consistencyIssueItem struct {
	ID     int64  `json:"id"`
	Label  string `json:"label"`
	Detail string `json:"detail"`
}

// consistencyIssue is one kind of inconsistency. Kind is one of
// the five fixed kinds below; every kind is always present in the
// response, even with count 0 (items is then omitted).
type consistencyIssue struct {
	Kind     string                 `json:"kind"`
	Severity string                 `json:"severity"` // error | warning | info
	Count    int                    `json:"count"`
	Items    []consistencyIssueItem `json:"items,omitempty"`
}

type consistencyResponse struct {
	Issues    []consistencyIssue `json:"issues"`
	CheckedAt time.Time          `json:"checked_at"`
}

type consistencyRepairRequest struct {
	Kinds []string `json:"kinds"`
}

type consistencyRepairResponse struct {
	DeletedClientIDs []int64        `json:"deleted_client_ids"`
	DeletedCount     int            `json:"deleted_count"`
	FixedPlans       []repairRecord `json:"fixed_plans"`
	FixedPlansCount  int            `json:"fixed_plans_count"`
	Message          string         `json:"message"`
}

// consistencyKinds is the fixed kind order of the response.
var consistencyKinds = []string{
	"orphan_clients",
	"broken_routing_rules",
	"empty_inbounds",
	"users_without_credentials",
	"orphan_plan_bindings",
}

// findOrphanClients returns the client rows whose user row or
// inbound row no longer exists. A disabled inbound is NOT an
// orphan: inbound deletion is a soft disable (doc §6), so a grant
// on a disabled inbound still has an owner — only a row that is
// physically gone orphans its grants.
func findOrphanClients(ctx context.Context, st store.Store) ([]core.Client, error) {
	users, err := st.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	userExists := make(map[int64]bool, len(users))
	for _, u := range users {
		userExists[u.ID] = true
	}
	inboundExists, err := listAllInboundIDs(ctx, st)
	if err != nil {
		return nil, err
	}
	clients, err := st.ListAllClients(ctx)
	if err != nil {
		return nil, err
	}
	orphans := []core.Client{}
	for _, c := range clients {
		if !userExists[c.UserID] || !inboundExists[c.InboundID] {
			orphans = append(orphans, c)
		}
	}
	return orphans, nil
}

// listAllInboundIDs returns the id set of every inbound row on
// every server (enabled or not — disabled is still a row).
func listAllInboundIDs(ctx context.Context, st store.Store) (map[int64]bool, error) {
	servers, err := st.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	ids := map[int64]bool{}
	for _, srv := range servers {
		inbounds, err := st.ListInboundsByServer(ctx, srv.ID)
		if err != nil {
			return nil, err
		}
		for _, in := range inbounds {
			ids[in.ID] = true
		}
	}
	return ids, nil
}

// isUserEffectivelyActive reuses the scanner's "active"口径
// (internal/api/scanner.go, core.IsExpired /
// core.IsOverLimitBilled): status active, package not expired,
// and 30-day billed traffic under the limit. A user the scanner
// would cut is not "active" here either — the pre-check must not
// invent its own definition of active. The 30-day window is the
// same one the scanner reads (now.AddDate(0, 0, -30)).
func isUserEffectivelyActive(ctx context.Context, st store.Store, u core.User, now time.Time) (bool, error) {
	if u.Role == core.RoleAdmin || u.Status != core.StatusActive {
		return false, nil
	}
	if core.IsExpired(u, now) {
		return false, nil
	}
	billed, err := st.SumBilledTrafficByUser(ctx, u.ID, now.AddDate(0, 0, -30))
	if err != nil {
		return false, err
	}
	if core.IsOverLimitBilled(u, billed) {
		return false, nil
	}
	return true, nil
}

// buildConsistencyReport scans the whole database and returns the
// five issue groups in fixed kind order. It reads only — it never
// writes, audits or triggers an apply.
func buildConsistencyReport(ctx context.Context, st store.Store, now time.Time) (consistencyResponse, error) {
	users, err := st.ListUsers(ctx)
	if err != nil {
		return consistencyResponse{}, err
	}
	userByID := make(map[int64]core.User, len(users))
	for _, u := range users {
		userByID[u.ID] = u
	}
	// Plan rows (ADR-036 §5): a user reference counts as orphaned
	// only when the plan row is physically gone.
	plans, err := st.ListPlans(ctx)
	if err != nil {
		return consistencyResponse{}, err
	}
	planExists := make(map[int64]bool, len(plans))
	for _, p := range plans {
		planExists[p.ID] = true
	}
	servers, err := st.ListServers(ctx)
	if err != nil {
		return consistencyResponse{}, err
	}
	serverByID := make(map[int64]core.Server, len(servers))
	for _, srv := range servers {
		serverByID[srv.ID] = srv
	}
	clients, err := st.ListAllClients(ctx)
	if err != nil {
		return consistencyResponse{}, err
	}
	// Inbound rows (all servers) and enabled-grant counts per
	// inbound, from the same client list the orphan scan reads.
	inboundByID := map[int64]core.Inbound{}
	enabledClientsByInbound := map[int64]int{}
	enabledInbounds := []core.Inbound{}
	for _, srv := range servers {
		inbounds, err := st.ListInboundsByServer(ctx, srv.ID)
		if err != nil {
			return consistencyResponse{}, err
		}
		for _, in := range inbounds {
			inboundByID[in.ID] = in
			if in.Enabled {
				enabledInbounds = append(enabledInbounds, in)
			}
		}
	}
	enabledClientsByUser := map[int64]int{}
	for _, c := range clients {
		if c.Enabled {
			enabledClientsByInbound[c.InboundID]++
			enabledClientsByUser[c.UserID]++
		}
	}

	issues := map[string]*consistencyIssue{}
	for _, kind := range consistencyKinds {
		issues[kind] = &consistencyIssue{Kind: kind, Items: []consistencyIssueItem{}}
	}

	// 1. orphan_clients (error): a grant whose user or inbound
	// row is gone. Disabled inbounds still count as present
	// (see findOrphanClients).
	for _, c := range clients {
		_, userOK := userByID[c.UserID]
		_, inboundOK := inboundByID[c.InboundID]
		if userOK && inboundOK {
			continue
		}
		var reasons []string
		if !userOK {
			reasons = append(reasons, fmt.Sprintf("用户 #%d 已不存在", c.UserID))
		}
		if !inboundOK {
			reasons = append(reasons, fmt.Sprintf("入站 #%d 已不存在", c.InboundID))
		}
		issues["orphan_clients"].Items = append(issues["orphan_clients"].Items, consistencyIssueItem{
			ID:     c.ID,
			Label:  fmt.Sprintf("凭据 #%d（用户 #%d，入站 #%d）", c.ID, c.UserID, c.InboundID),
			Detail: "无主凭据：" + strings.Join(reasons, "；") + "，该凭据无法再为任何用户提供连接。",
		})
	}
	issues["orphan_clients"].Severity = "error"

	// 2. broken_routing_rules (error): a rule whose outbound
	// target row is gone (or missing entirely), or whose user
	// scope points at a deleted user. Disabled rules are included:
	// the stored reference is broken either way, and re-enabling
	// such a rule would fail the desired-config build.
	outboundServer := map[int64]int64{}
	for _, srv := range servers {
		outbounds, err := st.ListOutboundsByServer(ctx, srv.ID)
		if err != nil {
			return consistencyResponse{}, err
		}
		for _, o := range outbounds {
			outboundServer[o.ID] = srv.ID
		}
	}
	for _, srv := range servers {
		rules, err := st.ListRoutingRulesByServer(ctx, srv.ID)
		if err != nil {
			return consistencyResponse{}, err
		}
		for _, r := range rules {
			var reasons []string
			if r.TargetKind == "outbound" {
				if r.TargetOutboundID == nil {
					reasons = append(reasons, "目标出站缺失")
				} else if owner, ok := outboundServer[*r.TargetOutboundID]; !ok {
					reasons = append(reasons, fmt.Sprintf("目标出站 #%d 已不存在", *r.TargetOutboundID))
				} else if owner != srv.ID {
					reasons = append(reasons, fmt.Sprintf("目标出站 #%d 属于其他服务器", *r.TargetOutboundID))
				}
			}
			if r.UserID != nil {
				if _, ok := userByID[*r.UserID]; !ok {
					reasons = append(reasons, fmt.Sprintf("限定用户 #%d 已不存在", *r.UserID))
				}
			}
			if len(reasons) == 0 {
				continue
			}
			issues["broken_routing_rules"].Items = append(issues["broken_routing_rules"].Items, consistencyIssueItem{
				ID:     r.ID,
				Label:  fmt.Sprintf("路由规则 #%d（服务器 %s）", r.ID, srv.Name),
				Detail: "规则目标无效：" + strings.Join(reasons, "；") + "。",
			})
		}
	}
	issues["broken_routing_rules"].Severity = "error"

	// 3. empty_inbounds: an enabled inbound with no enabled
	// grant. One empty inbound is a warning (a node nobody can
	// use); every enabled inbound empty is the normal fresh
	// install state, so it is info, not an error.
	for _, in := range enabledInbounds {
		if enabledClientsByInbound[in.ID] > 0 {
			continue
		}
		serverName := ""
		if srv, ok := serverByID[in.ServerID]; ok {
			serverName = srv.Name
		}
		issues["empty_inbounds"].Items = append(issues["empty_inbounds"].Items, consistencyIssueItem{
			ID:     in.ID,
			Label:  fmt.Sprintf("入站 #%d（%s:%d，服务器 %s）", in.ID, in.Protocol, in.Port, serverName),
			Detail: "该入站已启用，但没有任何已启用的凭据，用户无法通过它连接。",
		})
	}
	if len(enabledInbounds) > 0 && len(issues["empty_inbounds"].Items) == len(enabledInbounds) {
		issues["empty_inbounds"].Severity = "info"
	} else {
		issues["empty_inbounds"].Severity = "warning"
	}

	// 4. users_without_credentials (warning): an effectively
	// active user (scanner口径) with no enabled grant.
	for _, u := range users {
		active, err := isUserEffectivelyActive(ctx, st, u, now)
		if err != nil {
			return consistencyResponse{}, err
		}
		if !active || enabledClientsByUser[u.ID] > 0 {
			continue
		}
		issues["users_without_credentials"].Items = append(issues["users_without_credentials"].Items, consistencyIssueItem{
			ID:     u.ID,
			Label:  fmt.Sprintf("用户 %s", u.Username),
			Detail: "该用户处于有效状态，但没有任何已启用的凭据，无法连接任何入站。",
		})
	}
	issues["users_without_credentials"].Severity = "warning"

	// 5. orphan_plan_bindings (error, ADR-036): a user's plan_id
	// or original_plan_id pointing at a plan row that no longer
	// exists. The API can never create one (plan deletion is
	// 409-guarded while referenced), so it arrived from a direct
	// DB edit or a stale restore. The detail says what a repair
	// would do — restore to the original plan, or clear — so the
	// admin can judge before asking for the fix.
	for _, b := range scanOrphanPlanBindings(users, planExists) {
		issues["orphan_plan_bindings"].Items = append(issues["orphan_plan_bindings"].Items, consistencyIssueItem{
			ID:     b.user.ID,
			Label:  fmt.Sprintf("用户 %s（%s 孤儿：套餐 #%d 不存在）", b.user.Username, b.field, b.orphanPlanID),
			Detail: planBindingPreviewDetail(b) + "。",
		})
	}
	issues["orphan_plan_bindings"].Severity = "error"

	ordered := make([]consistencyIssue, 0, len(consistencyKinds))
	for _, kind := range consistencyKinds {
		iss := issues[kind]
		iss.Count = len(iss.Items)
		if iss.Count == 0 {
			iss.Items = nil
		}
		ordered = append(ordered, *iss)
	}
	return consistencyResponse{Issues: ordered, CheckedAt: now}, nil
}

// GET /api/v1/admin/consistency — the consistency pre-check
// (ADR-030). Read-only: no audit log and no apply trigger.
//
//	admin.HandleFunc("GET /consistency", s.handleConsistencyCheck)
func (s *Server) handleConsistencyCheck(w http.ResponseWriter, r *http.Request) {
	rep, err := buildConsistencyReport(r.Context(), s.Store, time.Now())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// POST /api/v1/admin/consistency/repair — delete orphan clients
// only, unless kinds explicitly asks for orphan_plans too
// (ADR-030 + ADR-036). Body may be empty or {"kinds":
// ["orphan_clients"]}; kinds defaults to ["orphan_clients"].
// Any other kind is a 400: only orphan clients and (opt-in)
// orphan plan bindings are repairable — every other
// inconsistency needs a human decision, and the repair must never
// delete a user, inbound, rule or outbound. The plan repair is
// opt-in on purpose: the startup scan fixes plan bindings on
// every boot, but a manual repair changes which plan a user is
// on, so it takes an explicit kinds entry — an empty kinds must
// never touch a plan binding by accident.
// Each orphan is re-verified ownerless row by row just before
// deletion, so a grant whose user and inbound were both restored
// between the scan and the delete keeps its grant. The plan
// repair re-scans live state inside repairOrphanPlanBindings, so
// it has no stale-scan window either.
//
//	admin.HandleFunc("POST /consistency/repair", s.handleConsistencyRepair)
func (s *Server) handleConsistencyRepair(w http.ResponseWriter, r *http.Request) {
	var req consistencyRepairRequest
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			http.Error(w, "bad request: invalid JSON", http.StatusBadRequest)
			return
		}
	}
	kinds := req.Kinds
	if len(kinds) == 0 {
		kinds = []string{"orphan_clients"}
	}
	wantClients, wantPlans := false, false
	for _, k := range kinds {
		switch k {
		case "orphan_clients":
			wantClients = true
		case "orphan_plans":
			wantPlans = true
		default:
			http.Error(w, fmt.Sprintf("bad request: unsupported repair kind %q（仅支持 orphan_clients、orphan_plans）", k), http.StatusBadRequest)
			return
		}
	}

	ctx := r.Context()
	deleted := []int64{}
	if wantClients {
		orphans, err := findOrphanClients(ctx, s.Store)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		for _, c := range orphans {
			// Re-verify ownerlessness row by row, against live
			// reads: the row is still an orphan when its user is
			// gone OR its inbound is gone — it only keeps its
			// grant when both are back (e.g. a user or inbound
			// restored after the scan).
			userMissing, inboundMissing := false, false
			if _, err := s.Store.GetUserByID(ctx, c.UserID); err == nil {
				// Restored since the scan.
			} else if !isNotFound(err) {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			} else {
				userMissing = true
			}
			if _, err := s.Store.GetInboundByID(ctx, c.InboundID); err == nil {
				// Restored since the scan.
			} else if !isNotFound(err) {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			} else {
				inboundMissing = true
			}
			if !userMissing && !inboundMissing {
				continue
			}
			if err := s.Store.DeleteClient(ctx, c.ID); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			deleted = append(deleted, c.ID)
		}
	}

	// The plan repair shares the startup function
	// (repairOrphanPlanBindings): it re-scans live state, fixes
	// each orphan binding with one whole-row UpdateUser per user,
	// and writes one "plan.repair" audit row per fixed field.
	fixedPlans := []repairRecord{}
	if wantPlans {
		fixed, err := repairOrphanPlanBindings(ctx, s.Store)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		fixedPlans = fixed
	}

	// Keep the clients-only wording byte-identical when no plan
	// repair was asked for: the plan fix rewrites user rows, so
	// its message must not claim "不改动用户".
	var detail, message string
	if !wantPlans {
		if len(deleted) == 0 {
			detail = "没有无主凭据可删；未改动任何数据"
		} else {
			ids := make([]string, len(deleted))
			for i, id := range deleted {
				ids[i] = fmt.Sprintf("%d", id)
			}
			detail = fmt.Sprintf("删除无主凭据 %d 条（凭据 #%s）", len(deleted), strings.Join(ids, ", #"))
		}
		message = fmt.Sprintf("已删除 %d 条无主凭据；修复只删除无主凭据，不改动用户、入站、规则与出站。", len(deleted))
	} else {
		var parts []string
		if len(deleted) == 0 {
			parts = append(parts, "没有无主凭据可删")
		} else {
			ids := make([]string, len(deleted))
			for i, id := range deleted {
				ids[i] = fmt.Sprintf("%d", id)
			}
			parts = append(parts, fmt.Sprintf("删除无主凭据 %d 条（凭据 #%s）", len(deleted), strings.Join(ids, ", #")))
		}
		if len(fixedPlans) == 0 {
			parts = append(parts, "没有孤儿套餐绑定可修")
		} else {
			parts = append(parts, fmt.Sprintf("修复孤儿套餐绑定 %d 条", len(fixedPlans)))
		}
		if len(deleted) == 0 && len(fixedPlans) == 0 {
			parts = append(parts, "未改动任何数据")
		}
		detail = strings.Join(parts, "；")
		message = fmt.Sprintf("已删除 %d 条无主凭据，已修复 %d 条孤儿套餐绑定；修复只改动无主凭据与孤儿套餐绑定，不改动入站、规则与出站。", len(deleted), len(fixedPlans))
	}
	s.audit(r, "consistency.repair", strings.Join(kinds, ","), detail)
	writeJSON(w, http.StatusOK, consistencyRepairResponse{
		DeletedClientIDs: deleted,
		DeletedCount:     len(deleted),
		FixedPlans:       fixedPlans,
		FixedPlansCount:  len(fixedPlans),
		Message:          message,
	})
}
