package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	_ "github.com/mattn/go-sqlite3"
)

// Consistency response shape, mirroring consistency.go.
type consistencyTestIssue struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
	Items    []struct {
		ID     int64  `json:"id"`
		Label  string `json:"label"`
		Detail string `json:"detail"`
	} `json:"items"`
}

type consistencyTestResponse struct {
	Issues    []consistencyTestIssue `json:"issues"`
	CheckedAt string                 `json:"checked_at"`
}

type consistencyRepairTestResponse struct {
	DeletedClientIDs []int64 `json:"deleted_client_ids"`
	DeletedCount     int     `json:"deleted_count"`
	Message          string  `json:"message"`
}

// consistencyMux registers the two handlers on a temp mux carrying
// the exact route patterns router.go will register (the
// registration itself is the parent's step — see ADR-030 §5).
// Auth is the router middleware's job and is not exercised here.
func consistencyMux(t *testing.T, st *store.SQLiteStore) http.Handler {
	t.Helper()
	srv := NewServer(st, "test")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/admin/consistency", srv.handleConsistencyCheck)
	mux.HandleFunc("POST /api/v1/admin/consistency/repair", srv.handleConsistencyRepair)
	return mux
}

func mustGetConsistency(t *testing.T, mux http.Handler) consistencyTestResponse {
	t.Helper()
	code, body, _ := doReq(t, mux, "GET", "/api/v1/admin/consistency", "", "")
	expectCode(t, "get consistency", code, http.StatusOK, body)
	return mustDecode[consistencyTestResponse](t, body)
}

func consistencyIssueByKind(t *testing.T, c consistencyTestResponse, kind string) consistencyTestIssue {
	t.Helper()
	for _, iss := range c.Issues {
		if iss.Kind == kind {
			return iss
		}
	}
	t.Fatalf("consistency has no issue kind %q: %+v", kind, c.Issues)
	return consistencyTestIssue{}
}

// openTestDB opens a second connection to the test database with
// foreign keys off, so rows the API would refuse to create (an
// orphaned grant, a deleted outbound still referenced by a rule)
// can be staged the way a direct DB edit or a stale restore
// would leave them.
func openTestDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	sqldb, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	sqldb.SetMaxOpenConns(1)
	if _, err := sqldb.Exec(`PRAGMA foreign_keys=OFF`); err != nil {
		t.Fatalf("PRAGMA foreign_keys=OFF: %v", err)
	}
	return sqldb
}

func TestConsistencyOrphanClientsRepair(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	inID := createRoutingInbound(t, h, admin, 24490)
	aliceID := createRoutingUser(t, h, admin, "alice-ct")
	createRoutingClient(t, h, admin, aliceID, inID)

	// Two orphans, staged by direct SQL (the API can never create
	// one): one points at a user that does not exist, the other at
	// an inbound that does not exist.
	sqldb := openTestDB(t, dsn)
	res, err := sqldb.Exec(`INSERT INTO clients (user_id,inbound_id,uuid,password,enabled) VALUES (?,?,?, ?,1)`,
		9999, inID, "11111111-1111-4111-8111-111111111111", "pw-orphan-user")
	if err != nil {
		t.Fatalf("insert orphan-user client: %v", err)
	}
	orphanUserID, _ := res.LastInsertId()
	res, err = sqldb.Exec(`INSERT INTO clients (user_id,inbound_id,uuid,password,enabled) VALUES (?,?,?, ?,1)`,
		aliceID, 9999, "22222222-2222-4222-8222-222222222222", "pw-orphan-inbound")
	if err != nil {
		t.Fatalf("insert orphan-inbound client: %v", err)
	}
	orphanInboundID, _ := res.LastInsertId()

	mux := consistencyMux(t, st)
	c := mustGetConsistency(t, mux)
	if len(c.Issues) != 5 {
		t.Fatalf("issues = %d, want 5 fixed kinds", len(c.Issues))
	}
	for i, want := range []string{"orphan_clients", "broken_routing_rules", "empty_inbounds", "users_without_credentials", "orphan_plan_bindings"} {
		if c.Issues[i].Kind != want {
			t.Fatalf("issues[%d].kind = %q, want %q", i, c.Issues[i].Kind, want)
		}
	}
	orphans := consistencyIssueByKind(t, c, "orphan_clients")
	if orphans.Severity != "error" || orphans.Count != 2 {
		t.Fatalf("orphan_clients: severity=%q count=%d, want error/2", orphans.Severity, orphans.Count)
	}
	seen := map[int64]bool{}
	for _, it := range orphans.Items {
		seen[it.ID] = true
		if !strings.Contains(it.Detail, "已不存在") {
			t.Fatalf("orphan item %d detail = %q, want it to name the missing owner", it.ID, it.Detail)
		}
	}
	if !seen[orphanUserID] || !seen[orphanInboundID] {
		t.Fatalf("orphan items = %v, want ids %d and %d", seen, orphanUserID, orphanInboundID)
	}
	// The healthy grant keeps the inbound non-empty and alice
	// credentialed: no false positives elsewhere.
	if got := consistencyIssueByKind(t, c, "empty_inbounds"); got.Count != 0 {
		t.Fatalf("empty_inbounds = %d, want 0", got.Count)
	}
	if got := consistencyIssueByKind(t, c, "users_without_credentials"); got.Count != 0 {
		t.Fatalf("users_without_credentials = %d, want 0", got.Count)
	}

	// Repair deletes only the two orphans.
	code, body, _ := doReq(t, mux, "POST", "/api/v1/admin/consistency/repair", "{}", "")
	expectCode(t, "repair orphans", code, http.StatusOK, body)
	rep := mustDecode[consistencyRepairTestResponse](t, body)
	if rep.DeletedCount != 2 || len(rep.DeletedClientIDs) != 2 {
		t.Fatalf("repair: deleted_count=%d ids=%v, want 2 ids", rep.DeletedCount, rep.DeletedClientIDs)
	}
	if rep.DeletedClientIDs[0] != orphanUserID || rep.DeletedClientIDs[1] != orphanInboundID {
		t.Fatalf("repair deleted ids = %v, want [%d %d]", rep.DeletedClientIDs, orphanUserID, orphanInboundID)
	}
	if !strings.Contains(rep.Message, "只删除无主凭据") {
		t.Fatalf("repair message = %q, want it to say only orphan clients were deleted", rep.Message)
	}
	// The healthy grant survives, and a second scan finds nothing.
	aliceClients, err := st.ListClientsByUser(context.Background(), aliceID)
	if err != nil {
		t.Fatalf("ListClientsByUser: %v", err)
	}
	if len(aliceClients) != 1 || aliceClients[0].InboundID != inID {
		t.Fatalf("alice clients after repair = %+v, want the one healthy grant", aliceClients)
	}
	c = mustGetConsistency(t, mux)
	if got := consistencyIssueByKind(t, c, "orphan_clients"); got.Count != 0 {
		t.Fatalf("orphan_clients after repair = %d, want 0", got.Count)
	}

	// Repair is idempotent: a second run deletes nothing.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/consistency/repair", "", "")
	expectCode(t, "repair again", code, http.StatusOK, body)
	rep = mustDecode[consistencyRepairTestResponse](t, body)
	if rep.DeletedCount != 0 || len(rep.DeletedClientIDs) != 0 {
		t.Fatalf("second repair: deleted_count=%d ids=%v, want 0/[]", rep.DeletedCount, rep.DeletedClientIDs)
	}
	if !strings.Contains(body, `"deleted_client_ids":[]`) {
		t.Fatalf("deleted_client_ids is not an empty array on the wire: %q", body)
	}
}

func TestConsistencyBrokenRulesEmptyInboundNoCredential(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	mux := consistencyMux(t, st)

	// Fresh install state: one enabled inbound, no grants at all —
	// every enabled inbound is empty, so severity is info, not a
	// warning.
	emptyID := createRoutingInbound(t, h, admin, 24491)
	c := mustGetConsistency(t, mux)
	empty := consistencyIssueByKind(t, c, "empty_inbounds")
	if empty.Count != 1 || empty.Severity != "info" {
		t.Fatalf("empty_inbounds fresh: count=%d severity=%q, want 1/info", empty.Count, empty.Severity)
	}
	if got := consistencyIssueByKind(t, c, "users_without_credentials"); got.Count != 0 {
		t.Fatalf("users_without_credentials fresh = %d, want 0 (only the admin exists)", got.Count)
	}

	// Add a second inbound with a grant, plus an active user with
	// no grant: now the empty inbound is a warning, and the user
	// is flagged.
	inID := createRoutingInbound(t, h, admin, 24492)
	aliceID := createRoutingUser(t, h, admin, "alice-ct2")
	createRoutingClient(t, h, admin, aliceID, inID)
	bobID := createRoutingUser(t, h, admin, "bob-ct2")
	c = mustGetConsistency(t, mux)
	empty = consistencyIssueByKind(t, c, "empty_inbounds")
	if empty.Count != 1 || empty.Severity != "warning" {
		t.Fatalf("empty_inbounds mixed: count=%d severity=%q, want 1/warning", empty.Count, empty.Severity)
	}
	if empty.Items[0].ID != emptyID {
		t.Fatalf("empty inbound item id = %d, want %d", empty.Items[0].ID, emptyID)
	}
	noCred := consistencyIssueByKind(t, c, "users_without_credentials")
	if noCred.Count != 1 || noCred.Severity != "warning" {
		t.Fatalf("users_without_credentials: count=%d severity=%q, want 1/warning", noCred.Count, noCred.Severity)
	}
	if noCred.Items[0].ID != bobID || !strings.Contains(noCred.Items[0].Label, "bob-ct2") {
		t.Fatalf("no-credential item = %+v, want bob-ct2", noCred.Items[0])
	}

	// A rule pointing at a deleted outbound, and a rule scoped to
	// a deleted user — both staged by direct SQL. The outbound
	// case deletes the row the API refuses to delete while
	// referenced; the user case inserts the rule row directly,
	// because rule creation itself refuses a user with no client
	// on the server — the broken reference can only arrive from
	// a direct DB edit or a stale restore, which is exactly what
	// the pre-check is for.
	outID := createTestOutbound(t, h, admin, "relay-ct")
	ruleOut := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"example.com","target_kind":"outbound","target_outbound_id":%d}`, outID))
	sqldb := openTestDB(t, dsn)
	if _, err := sqldb.Exec(`DELETE FROM outbounds WHERE id=?`, outID); err != nil {
		t.Fatalf("delete orphaned outbound: %v", err)
	}
	res, err := sqldb.Exec(`INSERT INTO routing_rules (server_id,kind,match_text,target_kind,user_id,enabled,sort) VALUES (1,'domain','example.org','blackhole',9999,1,99)`)
	if err != nil {
		t.Fatalf("insert orphaned-user rule: %v", err)
	}
	ruleUser, _ := res.LastInsertId()
	c = mustGetConsistency(t, mux)
	broken := consistencyIssueByKind(t, c, "broken_routing_rules")
	if broken.Count != 2 || broken.Severity != "error" {
		t.Fatalf("broken_routing_rules: count=%d severity=%q, want 2/error", broken.Count, broken.Severity)
	}
	brokenByID := map[int64]string{}
	for _, it := range broken.Items {
		brokenByID[it.ID] = it.Detail
	}
	if d, ok := brokenByID[ruleOut]; !ok || !strings.Contains(d, fmt.Sprintf("出站 #%d 已不存在", outID)) {
		t.Fatalf("outbound rule detail = %q, want it to name outbound %d", d, outID)
	}
	if d, ok := brokenByID[ruleUser]; !ok || !strings.Contains(d, "用户 #9999 已不存在") {
		t.Fatalf("user rule detail = %q, want it to name user 9999", d)
	}
	// Repair must not touch rules: both broken rules survive it.
	code, body, _ := doReq(t, mux, "POST", "/api/v1/admin/consistency/repair", "{}", "")
	expectCode(t, "repair with broken rules", code, http.StatusOK, body)
	rep := mustDecode[consistencyRepairTestResponse](t, body)
	if rep.DeletedCount != 0 {
		t.Fatalf("repair deleted_count = %d, want 0 (no orphans)", rep.DeletedCount)
	}
	c = mustGetConsistency(t, mux)
	if got := consistencyIssueByKind(t, c, "broken_routing_rules"); got.Count != 2 {
		t.Fatalf("broken_routing_rules after repair = %d, want 2", got.Count)
	}
}

func TestConsistencyRepairBadKindAndEmpty(t *testing.T) {
	st, _, _ := newWriteTestServer(t)
	mux := consistencyMux(t, st)

	// An unknown kind is a 400.
	code, body, _ := doReq(t, mux, "POST", "/api/v1/admin/consistency/repair",
		`{"kinds":["orphan_clients","no_such_kind"]}`, "")
	expectCode(t, "repair unknown kind", code, http.StatusBadRequest, body)
	// A known issue kind that is not repairable is a 400 too:
	// repair deletes orphan clients only.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/consistency/repair",
		`{"kinds":["empty_inbounds"]}`, "")
	expectCode(t, "repair non-repairable kind", code, http.StatusBadRequest, body)
	// Malformed JSON is a 400.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/consistency/repair", `{bad`, "")
	expectCode(t, "repair malformed JSON", code, http.StatusBadRequest, body)

	// An empty database (no orphans at all) repairs to zero.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/consistency/repair", "{}", "")
	expectCode(t, "repair empty db", code, http.StatusOK, body)
	rep := mustDecode[consistencyRepairTestResponse](t, body)
	if rep.DeletedCount != 0 || len(rep.DeletedClientIDs) != 0 {
		t.Fatalf("repair empty db: deleted_count=%d ids=%v, want 0/[]", rep.DeletedCount, rep.DeletedClientIDs)
	}
	c := mustGetConsistency(t, mux)
	if len(c.Issues) != 5 {
		t.Fatalf("issues = %d, want 5 fixed kinds even when empty", len(c.Issues))
	}
	for _, iss := range c.Issues {
		if iss.Count != 0 || len(iss.Items) != 0 {
			t.Fatalf("issue %q: count=%d items=%d, want 0/0 on an empty db", iss.Kind, iss.Count, len(iss.Items))
		}
	}
	// A count-0 issue carries no items array on the wire.
	code, body, _ = doReq(t, mux, "GET", "/api/v1/admin/consistency", "", "")
	expectCode(t, "get consistency empty db", code, http.StatusOK, body)
	if strings.Contains(body, `"items"`) {
		t.Fatalf("count-0 issues still carry items on the wire: %q", body)
	}
	_ = code
}
