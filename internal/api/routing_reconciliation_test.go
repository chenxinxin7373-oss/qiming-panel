package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	_ "github.com/mattn/go-sqlite3"
)

// Reconciliation response shape, mirroring
// routing_reconciliation.go.
type reconResponse struct {
	ServerID int64      `json:"server_id"`
	Rows     []reconRow `json:"rows"`
}

type reconRow struct {
	UserID            int64   `json:"user_id"`
	Username          string  `json:"username"`
	InboundID         int64   `json:"inbound_id"`
	InboundName       string  `json:"inbound_name"`
	InboundProtocol   string  `json:"inbound_protocol"`
	InboundPort       int     `json:"inbound_port"`
	RuleID            *int64  `json:"rule_id"`
	TargetLabel       string  `json:"target_label"`
	TargetOutboundID  *int64  `json:"target_outbound_id"`
	BillingMultiplier float64 `json:"billing_multiplier"`
	NoCredentials     bool    `json:"no_credentials"`
}

// getTestRecon calls handleRoutingReconciliation through a mux
// carrying the exact route pattern router.go will register (the
// registration itself is the parent's step — see ADR-034 §5).
// Auth is the router middleware's job and is not exercised here,
// like the canvas tests.
func getTestRecon(t *testing.T, st *store.SQLiteStore, serverID int64) (int, string) {
	t.Helper()
	srv := NewServer(st, "test")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/admin/servers/{id}/routing/reconciliation", srv.handleRoutingReconciliation)
	code, body, _ := doReq(t, mux, "GET", fmt.Sprintf("/api/v1/admin/servers/%d/routing/reconciliation", serverID), "", "")
	return code, body
}

func mustGetRecon(t *testing.T, st *store.SQLiteStore, serverID int64) reconResponse {
	t.Helper()
	code, body := getTestRecon(t, st, serverID)
	expectCode(t, "get reconciliation", code, http.StatusOK, body)
	return mustDecode[reconResponse](t, body)
}

func reconRowBy(t *testing.T, r reconResponse, username string, inboundID int64) reconRow {
	t.Helper()
	for _, row := range r.Rows {
		if row.Username == username && row.InboundID == inboundID {
			return row
		}
	}
	t.Fatalf("reconciliation has no row for user %q on inbound %d: %+v", username, inboundID, r.Rows)
	return reconRow{}
}

func setInboundMultiplier(t *testing.T, h http.Handler, admin string, inboundID int64, mult float64) {
	t.Helper()
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", inboundID),
		fmt.Sprintf(`{"billing_multiplier":%v}`, mult), admin)
	expectCode(t, "set billing multiplier", code, http.StatusOK, body)
}

func setInboundEnabled(t *testing.T, h http.Handler, admin string, inboundID int64, enabled bool) {
	t.Helper()
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", inboundID),
		fmt.Sprintf(`{"enabled":%v}`, enabled), admin)
	expectCode(t, "set inbound enabled", code, http.StatusOK, body)
}

// deleteRowFKOff deletes one row with foreign keys off — the same
// way a direct DB edit or a stale restore would orphan a
// reference the API refuses to create (see
// TestRoutingCanvasDeletedTarget).
func deleteRowFKOff(t *testing.T, dsn, table string, id int64) {
	t.Helper()
	sqldb, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	sqldb.SetMaxOpenConns(1)
	if _, err := sqldb.Exec(`PRAGMA foreign_keys=OFF`); err != nil {
		t.Fatalf("PRAGMA foreign_keys=OFF: %v", err)
	}
	if _, err := sqldb.Exec(fmt.Sprintf(`DELETE FROM %s WHERE id=?`, table), id); err != nil {
		t.Fatalf("delete orphaned %s %d: %v", table, id, err)
	}
}

func TestRoutingReconciliationFirstMatch(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	in1 := createRoutingInbound(t, h, admin, 24500)
	in2 := createRoutingInbound(t, h, admin, 24501)
	setInboundMultiplier(t, h, admin, in1, 2)
	setInboundMultiplier(t, h, admin, in2, 0.5)
	aliceID := createRoutingUser(t, h, admin, "alice-rc")
	bobID := createRoutingUser(t, h, admin, "bob-rc")
	eveID := createRoutingUser(t, h, admin, "eve-rc")
	graceID := createRoutingUser(t, h, admin, "grace-rc")
	createRoutingClient(t, h, admin, aliceID, in1)
	createRoutingClient(t, h, admin, aliceID, in2)
	createRoutingClient(t, h, admin, bobID, in1)
	createRoutingClient(t, h, admin, eveID, in2)
	createRoutingClient(t, h, admin, graceID, in1)
	outID := createTestOutbound(t, h, admin, "relay-rc")
	out2ID := createTestOutbound(t, h, admin, "relay-rc-2")

	// Rules in match order (creation order = sort order):
	// 1: alice-only -> relay-rc (user scope wins over later rules).
	r1 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"a.example","target_kind":"outbound","target_outbound_id":%d,"user_id":%d}`, outID, aliceID))
	// 2: bob-only -> relay-rc-2 (target deleted below: still the
	// first match for bob, labelled 已删除).
	r2 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"b.example","target_kind":"outbound","target_outbound_id":%d,"user_id":%d}`, out2ID, bobID))
	// 3: inbound-scoped to in1 -> blackhole (only fires on in1).
	r3 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"inbound","inbound_id":%d,"target_kind":"blackhole"}`, in1))
	deleteRowFKOff(t, dsn, "outbounds", out2ID)

	r := mustGetRecon(t, st, 1)
	if r.ServerID != 1 {
		t.Fatalf("server_id = %d, want 1", r.ServerID)
	}
	// The admin user is never a row; 4 users x their grants = 5 rows.
	if len(r.Rows) != 5 {
		t.Fatalf("rows = %d, want 5: %+v", len(r.Rows), r.Rows)
	}

	// (alice, in1): rule 1 wins — user-scoped before the generic
	// inbound rule — and the row carries in1's multiplier 2.
	row := reconRowBy(t, r, "alice-rc", in1)
	if row.RuleID == nil || *row.RuleID != r1 {
		t.Fatalf("(alice,in1) rule_id = %v, want %d", row.RuleID, r1)
	}
	if row.TargetLabel != "出站 relay-rc" || row.TargetOutboundID == nil || *row.TargetOutboundID != outID {
		t.Fatalf("(alice,in1) target = %q id=%v, want 出站 relay-rc id=%d", row.TargetLabel, row.TargetOutboundID, outID)
	}
	if row.BillingMultiplier != 2 || row.InboundPort != 24500 || row.InboundProtocol != "vless" {
		t.Fatalf("(alice,in1) row = %+v", row)
	}
	if row.NoCredentials {
		t.Fatalf("(alice,in1) no_credentials, want false")
	}
	// (alice, in2): rule 1 again (no inbound scope), multiplier 0.5.
	row = reconRowBy(t, r, "alice-rc", in2)
	if row.RuleID == nil || *row.RuleID != r1 || row.BillingMultiplier != 0.5 || row.InboundPort != 24501 {
		t.Fatalf("(alice,in2) row = %+v, want rule %d multiplier 0.5 port 24501", row, r1)
	}
	// (bob, in1): rule 2 wins — the deleted target is still the
	// first match, labelled 已删除, with the id kept.
	row = reconRowBy(t, r, "bob-rc", in1)
	if row.RuleID == nil || *row.RuleID != r2 {
		t.Fatalf("(bob,in1) rule_id = %v, want %d", row.RuleID, r2)
	}
	if row.TargetLabel != fmt.Sprintf("出站 #%d（已删除）", out2ID) {
		t.Fatalf("(bob,in1) target_label = %q, want 出站 #%d（已删除）", row.TargetLabel, out2ID)
	}
	if row.TargetOutboundID == nil || *row.TargetOutboundID != out2ID {
		t.Fatalf("(bob,in1) target_outbound_id = %v, want %d", row.TargetOutboundID, out2ID)
	}
	// (grace, in1): rules 1-2 skip her (other users); rule 3
	// matches — the inbound-scoped rule fires on its own inbound.
	row = reconRowBy(t, r, "grace-rc", in1)
	if row.RuleID == nil || *row.RuleID != r3 || row.TargetLabel != "拦截（blackhole）" || row.TargetOutboundID != nil {
		t.Fatalf("(grace,in1) row = %+v, want rule %d blackhole", row, r3)
	}
	// (eve, in2): no rule matches — rule 3 is scoped to in1, so
	// it does not hijack in2 — and the row takes the default
	// outlet: freedom, with no rule id.
	row = reconRowBy(t, r, "eve-rc", in2)
	if row.RuleID != nil {
		t.Fatalf("(eve,in2) rule_id = %v, want nil (default)", row.RuleID)
	}
	if row.TargetLabel != "直连（freedom）" || row.TargetOutboundID != nil {
		t.Fatalf("(eve,in2) target = %q id=%v, want 直连（freedom） id nil", row.TargetLabel, row.TargetOutboundID)
	}
	if row.BillingMultiplier != 0.5 {
		t.Fatalf("(eve,in2) billing_multiplier = %v, want 0.5", row.BillingMultiplier)
	}

	// Unknown server -> 404; bad id -> 400.
	code, body := getTestRecon(t, st, 999)
	expectCode(t, "reconciliation for unknown server", code, http.StatusNotFound, body)
	srv := NewServer(st, "test")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/admin/servers/{id}/routing/reconciliation", srv.handleRoutingReconciliation)
	code, body, _ = doReq(t, mux, "GET", "/api/v1/admin/servers/abc/routing/reconciliation", "", "")
	expectCode(t, "reconciliation for bad id", code, http.StatusBadRequest, body)
}

func TestRoutingReconciliationNoCredentials(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	in1 := createRoutingInbound(t, h, admin, 24502)
	in2 := createRoutingInbound(t, h, admin, 24503)
	carolID := createRoutingUser(t, h, admin, "carol-rc")
	// Carol holds no credential anywhere.
	daveID := createRoutingUser(t, h, admin, "dave-rc")
	// Dave's only credential sits on an inbound that is then
	// disabled: no enabled (user, inbound) pair remains.
	createRoutingClient(t, h, admin, daveID, in2)
	setInboundEnabled(t, h, admin, in2, false)
	// Eve holds a live credential, so the report is not empty.
	eveID := createRoutingUser(t, h, admin, "eve-rc")
	createRoutingClient(t, h, admin, eveID, in1)
	_ = carolID

	r := mustGetRecon(t, st, 1)
	if len(r.Rows) != 3 {
		t.Fatalf("rows = %d, want 3 (eve live + carol + dave no-credentials): %+v", len(r.Rows), r.Rows)
	}
	// Eve's row is the only live one.
	row := reconRowBy(t, r, "eve-rc", in1)
	if row.NoCredentials || row.RuleID != nil || row.TargetLabel != "直连（freedom）" {
		t.Fatalf("(eve,in1) row = %+v, want live default-freedom row", row)
	}
	// Carol: no inbound, no target, flagged — the billing gap.
	row = reconRowBy(t, r, "carol-rc", 0)
	if !row.NoCredentials || row.TargetLabel != "" || row.RuleID != nil || row.TargetOutboundID != nil {
		t.Fatalf("carol row = %+v, want no_credentials with empty target", row)
	}
	if row.InboundPort != 0 || row.BillingMultiplier != 0 {
		t.Fatalf("carol row = %+v, want zero inbound fields", row)
	}
	// Dave: same flag — a credential on a disabled inbound is no
	// usable credential on this server.
	row = reconRowBy(t, r, "dave-rc", 0)
	if !row.NoCredentials || row.TargetLabel != "" {
		t.Fatalf("dave row = %+v, want no_credentials with empty target", row)
	}
}

func TestRoutingCanvasStale(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	in1 := createRoutingInbound(t, h, admin, 24504)
	in2 := createRoutingInbound(t, h, admin, 24505)
	in3 := createRoutingInbound(t, h, admin, 24506)
	outID := createTestOutbound(t, h, admin, "relay-stale")
	u1ID := createRoutingUser(t, h, admin, "u1-stale")
	createRoutingClient(t, h, admin, u1ID, in1)

	// 1: plain generic rule -> blackhole. Never stale.
	r1 := createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"a.example","target_kind":"blackhole"}`)
	// 2: inbound-scoped to in2 -> freedom. in2 is disabled below.
	r2 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"inbound","inbound_id":%d,"target_kind":"freedom"}`, in2))
	// 3: generic rule -> relay-stale. The outbound is deleted below.
	r3 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"c.example","target_kind":"outbound","target_outbound_id":%d}`, outID))
	// 4: scoped to u1 -> blackhole. The user is deleted below.
	r4 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"d.example","target_kind":"blackhole","user_id":%d}`, u1ID))
	// 5: disabled rule -> the (soon deleted) relay. A disabled
	// rule is never stale, whatever it points at.
	r5 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"e.example","target_kind":"outbound","target_outbound_id":%d}`, outID))
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/routing/rules/%d", r5),
		`{"enabled":false}`, admin)
	expectCode(t, "disable stale-candidate rule", code, http.StatusOK, body)
	// Chains: in1 -> relay-stale (deleted below), in2 -> blackhole
	// (in2 disabled below), in3 -> blackhole but disabled (never stale).
	setChain := func(inboundID int64, payload string) {
		t.Helper()
		code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/chain", inboundID), payload, admin)
		expectCode(t, fmt.Sprintf("set chain on inbound %d", inboundID), code, http.StatusOK, body)
	}
	setChain(in1, fmt.Sprintf(`{"target_kind":"outbound","target_outbound_id":%d}`, outID))
	setChain(in2, `{"target_kind":"blackhole"}`)
	setChain(in3, `{"target_kind":"blackhole","enabled":false}`)

	setInboundEnabled(t, h, admin, in2, false)
	deleteRowFKOff(t, dsn, "outbounds", outID)
	deleteRowFKOff(t, dsn, "users", u1ID)

	c := mustGetStaleCanvas(t, st, 1)
	byRule := map[int64]staleCanvasRule{}
	for _, r := range c.Rules {
		byRule[r.ID] = r
	}
	assertStale := func(id int64, want bool, wantReason string) {
		t.Helper()
		r, ok := byRule[id]
		if !ok {
			t.Fatalf("canvas has no rule %d", id)
		}
		if r.Stale != want || r.StaleReason != wantReason {
			t.Fatalf("rule %d: stale=%v reason=%q, want stale=%v reason=%q", id, r.Stale, r.StaleReason, want, wantReason)
		}
	}
	assertStale(r1, false, "")
	assertStale(r2, true, "入站已停用")
	assertStale(r3, true, "目标出站已删除")
	assertStale(r4, true, "限定用户已删除")
	assertStale(r5, false, "")

	byChain := map[int64]staleCanvasChain{}
	for _, ch := range c.Chains {
		byChain[ch.InboundID] = ch
	}
	if len(c.Chains) != 3 {
		t.Fatalf("chains = %d, want 3: %+v", len(c.Chains), c.Chains)
	}
	ch := byChain[in1]
	if !ch.Stale || ch.StaleReason != "目标出站已删除" {
		t.Fatalf("chain in1: stale=%v reason=%q, want true 目标出站已删除", ch.Stale, ch.StaleReason)
	}
	ch = byChain[in2]
	if !ch.Stale || ch.StaleReason != "入站已停用" {
		t.Fatalf("chain in2: stale=%v reason=%q, want true 入站已停用", ch.Stale, ch.StaleReason)
	}
	ch = byChain[in3]
	if ch.Stale || ch.StaleReason != "" {
		t.Fatalf("chain in3 (disabled): stale=%v reason=%q, want false", ch.Stale, ch.StaleReason)
	}
}

// Stale-canvas response shape: the same canvas body, decoded with
// the ADR-034 stale fields the shared canvasRule test type does
// not carry (existing tests are untouched).
type staleCanvasResponse struct {
	ServerID int64              `json:"server_id"`
	Rules    []staleCanvasRule  `json:"rules"`
	Chains   []staleCanvasChain `json:"chains"`
}

type staleCanvasRule struct {
	core.RoutingRule
	Stale       bool   `json:"stale"`
	StaleReason string `json:"stale_reason"`
}

type staleCanvasChain struct {
	core.InboundChain
	Stale       bool   `json:"stale"`
	StaleReason string `json:"stale_reason"`
}

func mustGetStaleCanvas(t *testing.T, st *store.SQLiteStore, serverID int64) staleCanvasResponse {
	t.Helper()
	code, body := getTestCanvas(t, st, serverID)
	expectCode(t, "get canvas", code, http.StatusOK, body)
	return mustDecode[staleCanvasResponse](t, body)
}
