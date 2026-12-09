// Routing reconciliation (v0.3, ADR-034): a read-only per-user,
// per-inbound first-match audit of one server's routing — which
// outbound each user's traffic on each inbound actually leaves
// through, so billing can attribute the inbound's multiplier to
// the right (original) outbound.
//
// The match is scope-level first-match, not a traffic simulation:
// for one (user, inbound) pair the first enabled rule (sort, id)
// whose inbound scope (nil = any inbound) and user scope (nil =
// any user) both cover the pair wins. The rule's kind / match_text
// (domain, ip, port, protocol) is NOT evaluated here — that is
// the route tester's job for one concrete flow; the reconciliation
// answers "which rule governs this user's traffic on this inbound
// in general", which is the level billing needs.
//
// The default is freedom, taken from the builder / tester code,
// not from convention: MatchRoute returns FreedomOutboundTag with
// Source "default" when no rule matches (xrayconf/routing.go),
// and RoutingSpec.Render emits freedom first as "the default
// outbound" — Xray sends unmatched traffic to the first outbound
// in the list. A forwarding chain is deliberately NOT folded in:
// a chain forwards a whole inbound before any rule, so it has no
// per-user first-match to report; the canvas shows chains, and
// folding them into this endpoint is a separate step (ADR-034 §4).
package api

import (
	"fmt"
	"net/http"
	"sort"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// routingReconciliationRow is one (user, inbound) pair: the rule
// that first matches the pair (nil = no rule matched, the traffic
// takes the default freedom outlet), the resolved target label
// (same wording as the canvas — a deleted target reads
// "出站 #<id>（已删除）"), and the inbound's billing multiplier.
// A user with no enabled credential on any enabled inbound of
// this server gets one row with no_credentials: true, an empty
// target_label and inbound_id 0 — the billing gap stays visible
// instead of the user silently dropping out of the report.
type routingReconciliationRow struct {
	UserID            int64   `json:"user_id"`
	Username          string  `json:"username"`
	InboundID         int64   `json:"inbound_id"`
	InboundName       string  `json:"inbound_name"`
	InboundProtocol   string  `json:"inbound_protocol"`
	InboundPort       int     `json:"inbound_port"`
	RuleID            *int64  `json:"rule_id"`
	TargetLabel       string  `json:"target_label"`
	TargetOutboundID  *int64  `json:"target_outbound_id,omitempty"`
	BillingMultiplier float64 `json:"billing_multiplier"`
	NoCredentials     bool    `json:"no_credentials"`
}

// routingReconciliationResponse is the GET
// /servers/{id}/routing/reconciliation body.
type routingReconciliationResponse struct {
	ServerID int64                      `json:"server_id"`
	Rows     []routingReconciliationRow `json:"rows"`
}

// buildRoutingReconciliation assembles the report from
// already-loaded rows. users must be all users of the system
// (admins are skipped here); inbounds and rules must be this
// server's rows; clientsByUser maps a user id to that user's
// clients (all servers — only rows on this server's enabled
// inbounds count). The (sort, id) orders are re-established here
// so the first-match order never depends on the caller's query
// order. A rule whose target outbound is gone still wins its
// pair — it is labelled "已删除", not skipped: the stored rule
// is what the live config would fail on, and billing must see
// the break instead of a silent default.
func buildRoutingReconciliation(serverID int64, users []core.User, inbounds []core.Inbound, clientsByUser map[int64][]core.Client, rules []core.RoutingRule, outboundByID map[int64]core.Outbound) routingReconciliationResponse {
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })
	sort.Slice(inbounds, func(i, j int) bool {
		if inbounds[i].Sort != inbounds[j].Sort {
			return inbounds[i].Sort < inbounds[j].Sort
		}
		return inbounds[i].ID < inbounds[j].ID
	})
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Sort != rules[j].Sort {
			return rules[i].Sort < rules[j].Sort
		}
		return rules[i].ID < rules[j].ID
	})

	enabledInbounds := make([]core.Inbound, 0, len(inbounds))
	onServer := make(map[int64]core.Inbound, len(inbounds))
	for _, in := range inbounds {
		if in.Enabled {
			enabledInbounds = append(enabledInbounds, in)
			onServer[in.ID] = in
		}
	}
	enabledRules := make([]core.RoutingRule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled {
			enabledRules = append(enabledRules, r)
		}
	}

	// The default outlet, from the builder / tester code (see the
	// package doc): freedom, labelled exactly like a freedom rule
	// is on the canvas.
	defaultLabel := canvasTargetLabel(core.RoutingRule{TargetKind: xrayconf.FreedomOutboundTag}, outboundByID)

	rows := make([]routingReconciliationRow, 0)
	for _, u := range users {
		if u.Role == core.RoleAdmin {
			continue
		}
		// The user's enabled credentials on this server's enabled
		// inbounds, in inbound (sort, id) order (deduplicated:
		// one row per (user, inbound), never per credential).
		seen := map[int64]bool{}
		for _, c := range clientsByUser[u.ID] {
			if !c.Enabled {
				continue
			}
			if _, ok := onServer[c.InboundID]; ok {
				seen[c.InboundID] = true
			}
		}
		var granted []core.Inbound
		for _, in := range enabledInbounds {
			if seen[in.ID] {
				granted = append(granted, in)
			}
		}
		if len(granted) == 0 {
			rows = append(rows, routingReconciliationRow{
				UserID: u.ID, Username: u.Username, NoCredentials: true,
			})
			continue
		}
		for _, in := range granted {
			row := routingReconciliationRow{
				UserID: u.ID, Username: u.Username,
				InboundID: in.ID, InboundName: canvasInboundName(in),
				InboundProtocol: in.Protocol, InboundPort: in.Port,
				BillingMultiplier: in.BillingMultiplier,
			}
			var hit *core.RoutingRule
			for i := range enabledRules {
				r := &enabledRules[i]
				if r.InboundID != nil && *r.InboundID != in.ID {
					continue
				}
				if r.UserID != nil && *r.UserID != u.ID {
					continue
				}
				hit = r
				break
			}
			if hit == nil {
				row.TargetLabel = defaultLabel
			} else {
				id := hit.ID
				row.RuleID = &id
				row.TargetLabel = canvasTargetLabel(*hit, outboundByID)
				row.TargetOutboundID = hit.TargetOutboundID
			}
			rows = append(rows, row)
		}
	}
	return routingReconciliationResponse{ServerID: serverID, Rows: rows}
}

// canvasInboundName is the inbound display name shared by the
// canvas and the reconciliation: the group label when set, else
// "入站 #<id>" (an inbound carries no display name of its own).
func canvasInboundName(in core.Inbound) string {
	if in.Group != "" {
		return in.Group
	}
	return fmt.Sprintf("入站 #%d", in.ID)
}

// GET /api/v1/admin/servers/{id}/routing/reconciliation — the
// per-user first-match reconciliation (ADR-034). Read-only: no
// audit log (like the other GET list endpoints) and no apply
// trigger. Registered in router.go by the parent (see ADR-034 §5):
//
//	admin.HandleFunc("GET /servers/{id}/routing/reconciliation", s.handleRoutingReconciliation)
func (s *Server) handleRoutingReconciliation(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	if _, err := s.Store.GetServerByID(ctx, serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	inbounds, err := s.Store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	rules, err := s.Store.ListRoutingRulesByServer(ctx, serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	outbounds, err := s.Store.ListOutboundsByServer(ctx, serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	outboundByID := make(map[int64]core.Outbound, len(outbounds))
	for _, o := range outbounds {
		outboundByID[o.ID] = o
	}
	clientsByUser := make(map[int64][]core.Client)
	for _, u := range users {
		if u.Role == core.RoleAdmin {
			continue
		}
		clients, err := s.Store.ListClientsByUser(ctx, u.ID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		clientsByUser[u.ID] = clients
	}
	writeJSON(w, http.StatusOK, buildRoutingReconciliation(serverID, users, inbounds, clientsByUser, rules, outboundByID))
}
