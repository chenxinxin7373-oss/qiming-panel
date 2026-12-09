package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	_ "github.com/mattn/go-sqlite3"
)

// Canvas response shape, mirroring routing_canvas.go. The rules
// embed core.RoutingRule, so the original rule fields decode
// alongside the canvas annotations.
type canvasResponse struct {
	ServerID  int64               `json:"server_id"`
	Rules     []canvasRule        `json:"rules"`
	Outbounds []canvasOutbound    `json:"outbounds"`
	Inbounds  []canvasInbound     `json:"inbounds"`
	Chains    []core.InboundChain `json:"chains"`
}

type canvasRule struct {
	core.RoutingRule
	TargetLabel string `json:"target_label"`
	UserLabel   string `json:"user_label"`
	Shadowed    bool   `json:"shadowed"`
	ShadowedBy  *int64 `json:"shadowed_by"`
}

type canvasOutbound struct {
	ID         *int64   `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	TargetKind string   `json:"target_kind"`
	RuleCount  int      `json:"rule_count"`
	UserCount  int      `json:"user_count"`
	Usernames  []string `json:"usernames"`
}

type canvasInbound struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Enabled  bool   `json:"enabled"`
}

// getTestCanvas calls handleRoutingCanvas through a mux carrying
// the exact route pattern router.go will register (the registration
// itself is the parent's step — see ADR-029 §5). Auth is the
// router middleware's job and is not exercised here; the other
// canvas tests use the full handler for their setup.
func getTestCanvas(t *testing.T, st *store.SQLiteStore, serverID int64) (int, string) {
	t.Helper()
	srv := NewServer(st, "test")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/admin/servers/{id}/routing/canvas", srv.handleRoutingCanvas)
	code, body, _ := doReq(t, mux, "GET", fmt.Sprintf("/api/v1/admin/servers/%d/routing/canvas", serverID), "", "")
	return code, body
}

func mustGetCanvas(t *testing.T, st *store.SQLiteStore, serverID int64) canvasResponse {
	t.Helper()
	code, body := getTestCanvas(t, st, serverID)
	expectCode(t, "get canvas", code, http.StatusOK, body)
	return mustDecode[canvasResponse](t, body)
}

func canvasOutboundByName(t *testing.T, c canvasResponse, name string) canvasOutbound {
	t.Helper()
	for _, o := range c.Outbounds {
		if o.Name == name {
			return o
		}
	}
	t.Fatalf("canvas has no outbound %q: %+v", name, c.Outbounds)
	return canvasOutbound{}
}

func TestRoutingCanvasShadowed(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	inID := createRoutingInbound(t, h, admin, 24470)
	outID := createTestOutbound(t, h, admin, "relay-1")

	// 1: domain example.com -> blackhole (the first match wins).
	r1 := createTestRule(t, h, admin,
		`{"name":"ads","kind":"domain","match_text":"example.com","target_kind":"blackhole"}`)
	// 2: exact duplicate of 1 -> shadowed by 1.
	r2 := createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"example.com","target_kind":"blackhole"}`)
	// 3: same kind, different match -> not shadowed.
	r3 := createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"example.org","target_kind":"blackhole"}`)
	// 4: same match, different kind -> not shadowed.
	r4 := createTestRule(t, h, admin,
		`{"kind":"ip","match_text":"203.0.113.10","target_kind":"blackhole"}`)
	// 5: same triple as 1, different target -> still shadowed:
	// the triple is the key, the target is not.
	r5 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"example.com","target_kind":"outbound","target_outbound_id":%d}`, outID))
	// 6-7: inbound-kind pair, same inbound -> 7 shadowed by 6.
	r6 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"inbound","inbound_id":%d,"target_kind":"freedom"}`, inID))
	r7 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"inbound","inbound_id":%d,"target_kind":"blackhole"}`, inID))

	c := mustGetCanvas(t, st, 1)
	if c.ServerID != 1 {
		t.Fatalf("server_id = %d, want 1", c.ServerID)
	}
	if len(c.Rules) != 7 {
		t.Fatalf("canvas rules = %d, want 7", len(c.Rules))
	}
	byID := map[int64]canvasRule{}
	for _, r := range c.Rules {
		byID[r.ID] = r
	}
	// Rules come back in match order (sort, id).
	for i, want := range []int64{r1, r2, r3, r4, r5, r6, r7} {
		if c.Rules[i].ID != want {
			t.Fatalf("rule order[%d] = %d, want %d", i, c.Rules[i].ID, want)
		}
	}
	shadowed := func(id int64) (bool, *int64) {
		return byID[id].Shadowed, byID[id].ShadowedBy
	}
	if s, _ := shadowed(r1); s {
		t.Fatalf("first rule %d is shadowed, want not shadowed", r1)
	}
	if s, by := shadowed(r2); !s || by == nil || *by != r1 {
		t.Fatalf("rule %d: shadowed=%v by=%v, want true by %d", r2, s, by, r1)
	}
	if s, _ := shadowed(r3); s {
		t.Fatalf("rule %d (different match) is shadowed, want not shadowed", r3)
	}
	if s, _ := shadowed(r4); s {
		t.Fatalf("rule %d (different kind) is shadowed, want not shadowed", r4)
	}
	if s, by := shadowed(r5); !s || by == nil || *by != r1 {
		t.Fatalf("rule %d (same triple, other target): shadowed=%v by=%v, want true by %d", r5, s, by, r1)
	}
	if s, by := shadowed(r7); !s || by == nil || *by != r6 {
		t.Fatalf("rule %d (inbound dup): shadowed=%v by=%v, want true by %d", r7, s, by, r6)
	}
	// Labels ride along with the original fields.
	if got := byID[r1]; got.TargetLabel != "拦截（blackhole）" || got.UserLabel != "全部用户" {
		t.Fatalf("rule %d labels: target=%q user=%q", r1, got.TargetLabel, got.UserLabel)
	}
	if got := byID[r6]; got.TargetLabel != "直连（freedom）" {
		t.Fatalf("rule %d target_label = %q, want 直连（freedom）", r6, got.TargetLabel)
	}

	// A disabled duplicate neither shadows nor is shadowed: the
	// live config never sees it.
	r8 := createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"example.com","target_kind":"blackhole"}`)
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/routing/rules/%d", r8),
		`{"enabled":false}`, admin)
	expectCode(t, "disable duplicate rule", code, http.StatusOK, body)
	// A later duplicate is still shadowed by rule 1, not by the
	// disabled rule 8.
	r9 := createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"example.com","target_kind":"blackhole"}`)
	c = mustGetCanvas(t, st, 1)
	byID = map[int64]canvasRule{}
	for _, r := range c.Rules {
		byID[r.ID] = r
	}
	if s, _ := shadowed(r8); s {
		t.Fatalf("disabled rule %d is shadowed, want not shadowed", r8)
	}
	if s, by := shadowed(r9); !s || by == nil || *by != r1 {
		t.Fatalf("rule %d: shadowed=%v by=%v, want true by %d (not the disabled %d)", r9, s, by, r1, r8)
	}
}

func TestRoutingCanvasOutboundAggregation(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	inID := createRoutingInbound(t, h, admin, 24471)
	aliceID := createRoutingUser(t, h, admin, "alice-cv")
	bobID := createRoutingUser(t, h, admin, "bob-cv")
	createRoutingClient(t, h, admin, aliceID, inID)
	createRoutingClient(t, h, admin, bobID, inID)
	outID := createTestOutbound(t, h, admin, "relay-1")

	// blackhole: one all-users rule + one alice-only rule.
	createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"a.example","target_kind":"blackhole"}`)
	createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"b.example","target_kind":"blackhole","user_id":%d}`, aliceID))
	// relay: one bob-only rule.
	bobRule := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"c.example","target_kind":"outbound","target_outbound_id":%d,"user_id":%d}`, outID, bobID))
	// freedom: one all-users rule.
	createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"d.example","target_kind":"freedom"}`)
	// Shadowed duplicate of the first rule: must not count toward
	// blackhole (it never sends traffic anywhere).
	createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"a.example","target_kind":"blackhole"}`)
	// Disabled rule to the relay: must not count either.
	disabledRule := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"e.example","target_kind":"outbound","target_outbound_id":%d}`, outID))
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/routing/rules/%d", disabledRule),
		`{"enabled":false}`, admin)
	expectCode(t, "disable relay rule", code, http.StatusOK, body)

	c := mustGetCanvas(t, st, 1)

	// Virtual nodes come first, then the custom outbound.
	if len(c.Outbounds) != 3 {
		t.Fatalf("outbounds = %+v, want freedom + blackhole + relay-1", c.Outbounds)
	}
	freedom := canvasOutboundByName(t, c, "直连（freedom）")
	if freedom.ID != nil || freedom.Kind != "freedom" || freedom.RuleCount != 1 || freedom.UserCount != 1 {
		t.Fatalf("freedom node: %+v", freedom)
	}
	if len(freedom.Usernames) != 1 || freedom.Usernames[0] != "全部用户" {
		t.Fatalf("freedom usernames = %v, want [全部用户]", freedom.Usernames)
	}
	blackhole := canvasOutboundByName(t, c, "拦截（blackhole）")
	if blackhole.ID != nil || blackhole.Kind != "blackhole" || blackhole.RuleCount != 2 || blackhole.UserCount != 2 {
		t.Fatalf("blackhole node: %+v (want rule_count 2, user_count 2)", blackhole)
	}
	if len(blackhole.Usernames) != 2 || blackhole.Usernames[0] != "全部用户" || blackhole.Usernames[1] != "alice-cv" {
		t.Fatalf("blackhole usernames = %v, want [全部用户 alice-cv]", blackhole.Usernames)
	}
	relay := canvasOutboundByName(t, c, "relay-1")
	if relay.ID == nil || *relay.ID != outID || relay.Kind != "trojan" || relay.TargetKind != "outbound" {
		t.Fatalf("relay node: %+v", relay)
	}
	if relay.RuleCount != 1 || relay.UserCount != 1 || len(relay.Usernames) != 1 || relay.Usernames[0] != "bob-cv" {
		t.Fatalf("relay node: %+v (want rule_count 1, usernames [bob-cv])", relay)
	}

	// The bob rule carries the resolved user label.
	for _, r := range c.Rules {
		if r.ID == bobRule && r.UserLabel != "仅 bob-cv" {
			t.Fatalf("bob rule user_label = %q, want 仅 bob-cv", r.UserLabel)
		}
	}
	// Inbounds and chains ride along; an empty chain list is []
	// on the wire, not null.
	if len(c.Inbounds) != 1 || c.Inbounds[0].ID != inID || c.Inbounds[0].Port != 24471 || c.Inbounds[0].Protocol != "vless" {
		t.Fatalf("inbounds = %+v", c.Inbounds)
	}
	if len(c.Chains) != 0 {
		t.Fatalf("chains = %+v, want empty", c.Chains)
	}
	code, body = getTestCanvas(t, st, 1)
	if !strings.Contains(body, `"chains":[]`) {
		t.Fatalf("chains is not an empty array on the wire: %q", body)
	}
	_ = code
}

func TestRoutingCanvasDeletedTarget(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	outID := createTestOutbound(t, h, admin, "relay-1")
	ruleID := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"example.com","target_kind":"outbound","target_outbound_id":%d}`, outID))

	// The API refuses to delete a referenced outbound, so the
	// orphaned state is reached by deleting the row with foreign
	// keys off (the same way a direct DB edit or a stale restore
	// would leave it): the canvas must label the rule, not fail.
	sqldb, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	sqldb.SetMaxOpenConns(1)
	if _, err := sqldb.Exec(`PRAGMA foreign_keys=OFF`); err != nil {
		t.Fatalf("PRAGMA foreign_keys=OFF: %v", err)
	}
	if _, err := sqldb.Exec(`DELETE FROM outbounds WHERE id=?`, outID); err != nil {
		t.Fatalf("delete orphaned outbound: %v", err)
	}
	c := mustGetCanvas(t, st, 1)
	if len(c.Rules) != 1 || c.Rules[0].ID != ruleID {
		t.Fatalf("rules = %+v, want the one rule", c.Rules)
	}
	r := c.Rules[0]
	if r.TargetLabel != fmt.Sprintf("出站 #%d（已删除）", outID) {
		t.Fatalf("target_label = %q, want 出站 #%d（已删除）", r.TargetLabel, outID)
	}
	if r.TargetOutboundID == nil || *r.TargetOutboundID != outID {
		t.Fatalf("target_outbound_id = %v, want %d", r.TargetOutboundID, outID)
	}
	if r.Shadowed {
		t.Fatalf("orphaned rule is shadowed, want not shadowed")
	}
	// The deleted outbound has no node; nothing aggregates the
	// orphaned rule's traffic.
	for _, o := range c.Outbounds {
		if o.Name == "relay-1" {
			t.Fatalf("deleted outbound still has a node: %+v", o)
		}
		if o.RuleCount != 0 {
			t.Fatalf("outbound %q rule_count = %d, want 0 (orphaned rule counts nowhere)", o.Name, o.RuleCount)
		}
	}

	// Unknown server -> 404; bad id -> 400.
	code, body := getTestCanvas(t, st, 999)
	expectCode(t, "canvas for unknown server", code, http.StatusNotFound, body)
	srv := NewServer(st, "test")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/admin/servers/{id}/routing/canvas", srv.handleRoutingCanvas)
	code, body, _ = doReq(t, mux, "GET", "/api/v1/admin/servers/abc/routing/canvas", "", "")
	expectCode(t, "canvas for bad id", code, http.StatusBadRequest, body)
}
