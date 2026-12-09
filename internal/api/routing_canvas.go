// Routing canvas (v0.2, ADR-029): a read-only "what actually takes
// effect" view of one server's routing, rendered by the RoutingPage
// SVG canvas (inbound -> rule -> outbound, in first-match order).
//
// The canvas is display-only: it never applies anything, never
// reorders rules and never changes the live config — it reads the
// same stored rows the rule table and the spec builder read, and
// annotates them with what first-match means for them.
//
// Shadowed (遮蔽) is exact-duplicate only: an enabled rule is
// shadowed when an earlier enabled rule has the same kind,
// match_text and inbound_id. Xray stops at the first match, so the
// later rule can never fire. This deliberately does NOT infer
// wildcard / subset overlap (domain:example.com vs example.com,
// port 443 vs 80,443, or two rules for different users with the
// same match): those need a matcher-level analysis, not a row
// comparison, and a wrong "shadowed" verdict would be worse than
// no verdict. A disabled rule neither shadows nor is shadowed —
// it is out of the live config entirely, like a rule that was
// never written.
package api

import (
	"fmt"
	"net/http"
	"sort"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// routingCanvasRule is one stored rule plus what the canvas needs
// to place it: the resolved target label, the user label, and
// whether an earlier identical rule already wins every match.
type routingCanvasRule struct {
	core.RoutingRule
	TargetLabel string `json:"target_label"`
	UserLabel   string `json:"user_label"`
	Shadowed    bool   `json:"shadowed"`
	ShadowedBy  *int64 `json:"shadowed_by"`
}

// routingCanvasOutbound is one outbound node: a custom outbound
// row, or one of the two virtual built-in nodes (freedom /
// blackhole, id nil — they are never rows). RuleCount counts only
// effective rules (enabled and not shadowed): a shadowed rule
// never sends traffic anywhere, so counting it would credit the
// outbound with traffic it never receives. Usernames are the
// distinct users of those effective rules; "全部用户" appears when
// any effective rule has no user scope (nil user_id matches every
// user), and UserCount is len(Usernames).
type routingCanvasOutbound struct {
	ID         *int64   `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	TargetKind string   `json:"target_kind"`
	RuleCount  int      `json:"rule_count"`
	UserCount  int      `json:"user_count"`
	Usernames  []string `json:"usernames"`
}

// routingCanvasInbound is one inbound node. Inbounds carry no
// display name of their own (the name lives on the node row), so
// Name is the group label when set, else "入站 #<id>".
type routingCanvasInbound struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Enabled  bool   `json:"enabled"`
}

// routingCanvasResponse is the GET /servers/{id}/routing/canvas
// body: the server's rules in match order, every outbound as a
// node (built-ins included), every inbound as a node, and the
// forwarding chains as stored.
type routingCanvasResponse struct {
	ServerID  int64                   `json:"server_id"`
	Rules     []routingCanvasRule     `json:"rules"`
	Outbounds []routingCanvasOutbound `json:"outbounds"`
	Inbounds  []routingCanvasInbound  `json:"inbounds"`
	Chains    []core.InboundChain     `json:"chains"`
}

// canvasRuleKey is the exact-duplicate key for shadow detection:
// kind + match_text + inbound_id, compared exactly as stored.
// user_id is deliberately NOT part of the key: the task's
// definition is the triple, and whether two per-user rules with
// the same match overlap is a matcher question, not a row
// question — so a later rule for another user is still flagged
// shadowed when the triple matches (see ADR-029 §2).
func canvasRuleKey(kind, matchText string, inboundID *int64) string {
	inb := "-"
	if inboundID != nil {
		inb = fmt.Sprintf("%d", *inboundID)
	}
	return kind + "\x00" + matchText + "\x00" + inb
}

// canvasTargetLabel resolves a rule's target the same way the
// rule table does (RoutingPage targetLabel): built-ins by name, a
// custom outbound by its row name. A target row that is gone is a
// stored inconsistency — the API refuses to delete a referenced
// outbound, so this only happens through a direct DB edit or a
// restore from an older backup — and is labelled, not fatal: one
// orphaned rule must not take the whole canvas down.
func canvasTargetLabel(r core.RoutingRule, outboundByID map[int64]core.Outbound) string {
	switch r.TargetKind {
	case "freedom":
		return "直连（freedom）"
	case "blackhole":
		return "拦截（blackhole）"
	default: // outbound
		if r.TargetOutboundID == nil {
			return "出站（目标缺失）"
		}
		if o, ok := outboundByID[*r.TargetOutboundID]; ok {
			return "出站 " + o.Name
		}
		return fmt.Sprintf("出站 #%d（已删除）", *r.TargetOutboundID)
	}
}

// canvasUserLabel mirrors the rule table's userLabel: nil user_id
// is every user; a user deleted after the rule was written falls
// back to its id instead of failing the canvas.
func canvasUserLabel(userID *int64, usernameByID map[int64]string) string {
	if userID == nil {
		return "全部用户"
	}
	if name, ok := usernameByID[*userID]; ok {
		return "仅 " + name
	}
	return fmt.Sprintf("仅用户 #%d", *userID)
}

// buildRoutingCanvas assembles the canvas view from already-loaded
// rows. rules must be in match order (sort, id) —
// ListRoutingRulesByServer returns them that way, and the canvas
// trusts that order: it is the order Xray matches in.
func buildRoutingCanvas(serverID int64, rules []core.RoutingRule, outbounds []core.Outbound, inbounds []core.Inbound, chains []core.InboundChain, usernameByID map[int64]string) routingCanvasResponse {
	outboundByID := make(map[int64]core.Outbound, len(outbounds))
	for _, o := range outbounds {
		outboundByID[o.ID] = o
	}

	// Shadow detection over enabled rules only, in match order:
	// the first enabled rule with a given triple wins; every later
	// enabled rule with the same triple is shadowed by it.
	seen := make(map[string]int64)
	canvasRules := make([]routingCanvasRule, 0, len(rules))
	for _, r := range rules {
		cr := routingCanvasRule{
			RoutingRule: r,
			TargetLabel: canvasTargetLabel(r, outboundByID),
			UserLabel:   canvasUserLabel(r.UserID, usernameByID),
		}
		if r.Enabled {
			key := canvasRuleKey(r.Kind, r.MatchText, r.InboundID)
			if first, ok := seen[key]; ok {
				cr.Shadowed = true
				id := first
				cr.ShadowedBy = &id
			} else {
				seen[key] = r.ID
			}
		}
		canvasRules = append(canvasRules, cr)
	}

	// Per-outbound aggregation over effective rules only (enabled
	// and not shadowed). A rule whose target outbound is gone has
	// no node to aggregate to and is skipped here — it is still
	// listed in rules with its "已删除" label.
	type agg struct {
		count int
		users map[string]bool
	}
	aggs := map[string]*agg{}
	aggFor := func(key string) *agg {
		a, ok := aggs[key]
		if !ok {
			a = &agg{users: map[string]bool{}}
			aggs[key] = a
		}
		return a
	}
	for _, cr := range canvasRules {
		if !cr.Enabled || cr.Shadowed {
			continue
		}
		var key string
		switch cr.TargetKind {
		case "freedom":
			key = "freedom"
		case "blackhole":
			key = "blackhole"
		default:
			if cr.TargetOutboundID == nil {
				continue
			}
			key = fmt.Sprintf("outbound:%d", *cr.TargetOutboundID)
		}
		a := aggFor(key)
		a.count++
		if cr.UserID == nil {
			a.users["全部用户"] = true
		} else if name, ok := usernameByID[*cr.UserID]; ok {
			a.users[name] = true
		} else {
			a.users[fmt.Sprintf("用户 #%d", *cr.UserID)] = true
		}
	}
	usernamesOf := func(key string) []string {
		names := []string{}
		a, ok := aggs[key]
		if !ok {
			return names
		}
		// "全部用户" first (it dominates the specific names),
		// the rest alphabetical for a stable order.
		if a.users["全部用户"] {
			names = append(names, "全部用户")
		}
		var rest []string
		for n := range a.users {
			if n != "全部用户" {
				rest = append(rest, n)
			}
		}
		sort.Strings(rest)
		return append(names, rest...)
	}
	countOf := func(key string) int {
		if a, ok := aggs[key]; ok {
			return a.count
		}
		return 0
	}

	// Outbound nodes: the two virtual built-ins first, then every
	// custom outbound in store order (sort, id) — including
	// unreferenced ones, so the canvas shows which outbounds
	// nothing points at.
	canvasOutbounds := make([]routingCanvasOutbound, 0, len(outbounds)+2)
	addOutbound := func(id *int64, name, kind, targetKind, key string) {
		names := usernamesOf(key)
		canvasOutbounds = append(canvasOutbounds, routingCanvasOutbound{
			ID: id, Name: name, Kind: kind, TargetKind: targetKind,
			RuleCount: countOf(key), UserCount: len(names), Usernames: names,
		})
	}
	addOutbound(nil, "直连（freedom）", "freedom", "freedom", "freedom")
	addOutbound(nil, "拦截（blackhole）", "blackhole", "blackhole", "blackhole")
	for _, o := range outbounds {
		id := o.ID
		addOutbound(&id, o.Name, o.Kind, "outbound", fmt.Sprintf("outbound:%d", o.ID))
	}

	canvasInbounds := make([]routingCanvasInbound, 0, len(inbounds))
	for _, in := range inbounds {
		name := in.Group
		if name == "" {
			name = fmt.Sprintf("入站 #%d", in.ID)
		}
		canvasInbounds = append(canvasInbounds, routingCanvasInbound{
			ID: in.ID, Name: name, Protocol: in.Protocol, Port: in.Port, Enabled: in.Enabled,
		})
	}

	if chains == nil {
		chains = []core.InboundChain{}
	}
	return routingCanvasResponse{
		ServerID: serverID, Rules: canvasRules,
		Outbounds: canvasOutbounds, Inbounds: canvasInbounds, Chains: chains,
	}
}

// GET /api/v1/admin/servers/{id}/routing/canvas — the routing
// canvas view (ADR-029). Read-only: no audit log (like the other
// GET list endpoints) and no apply trigger. Registered in
// router.go by the parent (see ADR-029 §5):
//
//	admin.HandleFunc("GET /servers/{id}/routing/canvas", s.handleRoutingCanvas)
func (s *Server) handleRoutingCanvas(w http.ResponseWriter, r *http.Request) {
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
	inbounds, err := s.Store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	chains, err := s.Store.ListInboundChainsByServer(ctx, serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Resolve the distinct rule users once, for labels and
	// aggregation. A user deleted after a rule was written (the
	// API refuses that while a client exists, but a direct DB
	// delete can still orphan one) falls back to "用户 #id" in
	// canvasUserLabel instead of failing the canvas.
	usernameByID := map[int64]string{}
	for _, ru := range rules {
		if ru.UserID == nil {
			continue
		}
		if _, ok := usernameByID[*ru.UserID]; ok {
			continue
		}
		if u, err := s.Store.GetUserByID(ctx, *ru.UserID); err == nil && u != nil {
			usernameByID[*ru.UserID] = u.Username
		}
	}
	writeJSON(w, http.StatusOK, buildRoutingCanvas(serverID, rules, outbounds, inbounds, chains, usernameByID))
}
