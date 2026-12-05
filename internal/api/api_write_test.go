package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	_ "github.com/mattn/go-sqlite3"
)

// newWriteTestServer builds a fresh temp-DB server: one local server row
// (dialable name "example.com") and one admin (admin / AdminPass123).
func newWriteTestServer(t *testing.T) (*store.SQLiteStore, http.Handler, string) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "qiming.db")
	st, err := store.OpenSQLite(dsn)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.CreateServer(ctx, &core.Server{Name: "example.com", Status: "online"}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	hash, err := HashPassword("AdminPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateUser(ctx, &core.User{
		Username: "admin", PasswordHash: hash, Role: core.RoleAdmin,
		Status: core.StatusActive, TrafficResetDay: 1,
	}); err != nil {
		t.Fatalf("CreateUser admin: %v", err)
	}
	return st, NewServer(st, "test").Handler(), dsn
}

func doReq(t *testing.T, h http.Handler, method, path, body, cookie string) (int, string, http.Header) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String(), rec.Header()
}

func login(t *testing.T, h http.Handler, username, password string) string {
	t.Helper()
	code, _, hdr := doReq(t, h, "POST", "/api/v1/login",
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, password), "")
	if code != http.StatusOK {
		t.Fatalf("login %s: got %d, want 200", username, code)
	}
	for _, c := range hdr["Set-Cookie"] {
		if strings.HasPrefix(c, "qiming_session=") {
			return strings.SplitN(c, ";", 2)[0]
		}
	}
	t.Fatal("login: no session cookie")
	return ""
}

func mustDecode[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decode %T: %v (body %q)", v, err, body)
	}
	return v
}

func expectCode(t *testing.T, what string, got, want int, body string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %d, want %d (body %q)", what, got, want, body)
	}
}

const realitySettings = `{"network":"tcp","security":"reality","realitySettings":{"dest":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","publicKey":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd","shortId":"a1b2c3d4","fingerprint":"chrome"}}`

func TestAdminWriteFlow(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	ctx := context.Background()

	// 1. No session -> 401.
	code, _, _ := doReq(t, h, "POST", "/api/v1/admin/plans", `{"name":"x"}`, "")
	expectCode(t, "create plan without login", code, http.StatusUnauthorized, "")

	admin := login(t, h, "admin", "AdminPass123")

	// 2. Create a plan.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}`, admin)
	expectCode(t, "create plan", code, http.StatusCreated, body)
	plan := mustDecode[core.Plan](t, body)

	// 3. Create a user; the response must never carry the password hash.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		fmt.Sprintf(`{"username":"alice","password":"AlicePass123","role":"user","plan_id":%d,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400,"traffic_reset_day":1}`, plan.ID), admin)
	expectCode(t, "create user", code, http.StatusCreated, body)
	if strings.Contains(body, "password_hash") {
		t.Fatalf("create user response leaks password_hash: %q", body)
	}
	user := mustDecode[core.User](t, body)

	// 4. Duplicate username -> 409.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		fmt.Sprintf(`{"username":"alice","password":"AlicePass123","plan_id":%d}`, plan.ID), admin)
	expectCode(t, "duplicate username", code, http.StatusConflict, body)

	// 5. Create a VLESS+REALITY inbound; a node must be auto-synced.
	inboundPayload := fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":443,"name":"启明-香港-01","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds", inboundPayload, admin)
	expectCode(t, "create inbound", code, http.StatusCreated, body)
	var created struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("decode inbound response: %v", err)
	}
	if created.Inbound.ConfigVersion != 1 || created.Inbound.SyncStatus != "pending" || !created.Inbound.Enabled {
		t.Fatalf("inbound initial state: version=%d sync=%q enabled=%v",
			created.Inbound.ConfigVersion, created.Inbound.SyncStatus, created.Inbound.Enabled)
	}
	if created.Node.Name != "启明-香港-01" || created.Node.InboundID != created.Inbound.ID || !created.Node.Enabled {
		t.Fatalf("auto-synced node wrong: %+v", created.Node)
	}
	if n, err := st.GetNodeByInboundID(ctx, created.Inbound.ID); err != nil || n.Name != "启明-香港-01" {
		t.Fatalf("node not persisted for inbound: %v %+v", err, n)
	}

	// 6. Port conflict -> 409; vmess -> 400; bad REALITY -> 400 and nothing stored.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":443,"settings":{"clients":[]},"stream_settings":%s}`, realitySettings), admin)
	expectCode(t, "duplicate port", code, http.StatusConflict, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vmess","port":8443,"settings":{},"stream_settings":%s}`, realitySettings), admin)
	expectCode(t, "vmess protocol", code, http.StatusBadRequest, body)
	// Trojan is supported since v0.2 (ADR-009): the same REALITY
	// stream with an empty settings template creates fine.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"trojan","port":8443,"settings":{},"stream_settings":%s}`, realitySettings), admin)
	expectCode(t, "trojan protocol", code, http.StatusCreated, body)
	badReality := `{"network":"tcp","security":"reality","realitySettings":{"dest":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"a1b2c3d4","fingerprint":"chrome"}}`
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":8444,"settings":{},"stream_settings":%s}`, badReality), admin)
	expectCode(t, "missing publicKey", code, http.StatusBadRequest, body)
	if _, err := st.GetInboundByID(ctx, 9999); !isNotFound(err) {
		t.Fatalf("expected not-found for missing inbound")
	}
	inbounds, err := st.ListInboundsByServer(ctx, 1)
	if err != nil {
		t.Fatalf("ListInboundsByServer: %v", err)
	}
	for _, in := range inbounds {
		if in.Port == 8444 {
			t.Fatalf("invalid inbound (port 8444) was persisted")
		}
	}

	// 7. Grant the user on the inbound.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", user.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, created.Inbound.ID), admin)
	expectCode(t, "create client", code, http.StatusCreated, body)
	client := mustDecode[core.Client](t, body)
	if !isValidUUID(client.UUID) {
		t.Fatalf("client uuid invalid: %q", client.UUID)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", user.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, created.Inbound.ID), admin)
	expectCode(t, "duplicate client", code, http.StatusConflict, body)

	// 8. Issue a subscription token; the plaintext must appear exactly
	// once (in this response) and never be stored.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", user.ID), ``, admin)
	expectCode(t, "issue subscription", code, http.StatusCreated, body)
	var issued struct {
		ID    int64  `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &issued); err != nil {
		t.Fatalf("decode subscription response: %v", err)
	}
	if issued.Token == "" {
		t.Fatal("subscription response has no token")
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("open db for hash check: %v", err)
	}
	defer db.Close()
	var storedHash string
	if err := db.QueryRow(`SELECT token_hash FROM subscriptions WHERE id=?`, issued.ID).Scan(&storedHash); err != nil {
		t.Fatalf("read stored token_hash: %v", err)
	}
	if storedHash == issued.Token {
		t.Fatal("plaintext token stored in DB")
	}
	if storedHash != HashToken(issued.Token) {
		t.Fatalf("stored hash is not the SHA-256 of the token")
	}

	// 9. The token pulls a Clash subscription showing the node.
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=clash", "", "")
	expectCode(t, "pull clash subscription", code, http.StatusOK, body)
	for _, want := range []string{"启明-香港-01", client.UUID, "public-key: AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"} {
		if !strings.Contains(body, want) {
			t.Fatalf("clash subscription missing %q:\n%s", want, body)
		}
	}
	code, body, _ = doReq(t, h, "GET", "/sub/badtoken?client=clash", "", "")
	expectCode(t, "bad token subscription", code, http.StatusNotFound, body)

	// 10. Node toggle off removes the node from the subscription; on restores it.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/nodes/%d/toggle", created.Node.ID), `{}`, admin)
	expectCode(t, "toggle node off", code, http.StatusOK, body)
	if n := mustDecode[core.Node](t, body); n.Enabled {
		t.Fatalf("toggle off left node enabled")
	}
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=clash", "", "")
	expectCode(t, "subscription after node off", code, http.StatusOK, body)
	if strings.Contains(body, "启明-香港-01") {
		t.Fatalf("disabled node still in subscription:\n%s", body)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/nodes/%d/toggle", created.Node.ID), `{"enabled":true}`, admin)
	expectCode(t, "toggle node on", code, http.StatusOK, body)
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=clash", "", "")
	if !strings.Contains(body, "启明-香港-01") {
		t.Fatalf("re-enabled node missing from subscription:\n%s", body)
	}

	// 11. PATCH inbound re-validates, bumps the version, back to pending.
	// Version is 3, not 2: creating the client in step 7 already bumped
	// it from 1 to 2 (a new grant changes the merged desired config).
	patchedStream := strings.Replace(realitySettings, `"shortId":"a1b2c3d4"`, `"shortId":"deadbeef"`, 1)
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", created.Inbound.ID),
		fmt.Sprintf(`{"stream_settings":%s}`, patchedStream), admin)
	expectCode(t, "patch inbound", code, http.StatusOK, body)
	patched := mustDecode[core.Inbound](t, body)
	if patched.ConfigVersion != 3 || patched.SyncStatus != "pending" {
		t.Fatalf("patched inbound: version=%d sync=%q", patched.ConfigVersion, patched.SyncStatus)
	}
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", created.Inbound.ID),
		`{"settings":{"clients":[{"id":"not-a-uuid"}]}}`, admin)
	expectCode(t, "patch inbound bad settings", code, http.StatusBadRequest, body)

	// 12. PATCH user + password change.
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/users/%d", user.ID),
		`{"traffic_limit_bytes":100}`, admin)
	expectCode(t, "patch user", code, http.StatusOK, body)
	if u := mustDecode[core.User](t, body); u.TrafficLimitBytes != 100 {
		t.Fatalf("patch user did not apply: %+v", u)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/password", user.ID),
		`{"password":"AliceNewPass123"}`, admin)
	expectCode(t, "change password", code, http.StatusOK, body)
	login(t, h, "alice", "AliceNewPass123")
	code, _, _ = doReq(t, h, "POST", "/api/v1/login", `{"username":"alice","password":"AlicePass123"}`, "")
	expectCode(t, "old password rejected", code, http.StatusUnauthorized, "")

	// 13. Revoke the token -> subscription 404s afterwards.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/subscriptions/%d/revoke", issued.ID), ``, admin)
	expectCode(t, "revoke subscription", code, http.StatusOK, body)
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=clash", "", "")
	expectCode(t, "subscription after revoke", code, http.StatusNotFound, body)

	// 14. Disable the user -> its new token dies with it (doc §6 cascade).
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", user.ID), ``, admin)
	expectCode(t, "issue second token", code, http.StatusCreated, body)
	var issued2 struct {
		ID    int64  `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &issued2); err != nil {
		t.Fatalf("decode second token: %v", err)
	}
	code, body, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/users/%d", user.ID), ``, admin)
	expectCode(t, "disable user", code, http.StatusOK, body)
	if u := mustDecode[core.User](t, body); u.Status != core.StatusDisabled {
		t.Fatalf("delete user did not disable: %+v", u)
	}
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued2.Token+"?client=clash", "", "")
	expectCode(t, "subscription after user disabled", code, http.StatusNotFound, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", user.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, created.Inbound.ID), admin)
	expectCode(t, "client for disabled user", code, http.StatusBadRequest, body)

	// 15. Audit logs recorded every write; ordinary users cannot see them.
	logs, err := st.ListAudit(ctx, 100)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	seen := map[string]bool{}
	for _, l := range logs {
		seen[l.Action] = true
	}
	for _, want := range []string{"user.create", "plan.create", "inbound.create", "client.create", "subscription.issue", "subscription.revoke", "user.disable"} {
		if !seen[want] {
			t.Fatalf("audit log missing action %q (have %v)", want, seen)
		}
	}
}

func TestNonAdminForbiddenAndOwnership(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	ctx := context.Background()
	admin := login(t, h, "admin", "AdminPass123")

	// Admin creates a plain user.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"bob","password":"BobPass123","role":"user"}`, admin)
	expectCode(t, "create bob", code, http.StatusCreated, body)
	bob := mustDecode[core.User](t, body)

	// Non-admin gets 403 on admin writes.
	bobCookie := login(t, h, "bob", "BobPass123")
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/plans", `{"name":"x"}`, bobCookie)
	expectCode(t, "non-admin create plan", code, http.StatusForbidden, body)

	// Ownership: bob reads himself, but another user's id is a 404.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/users/%d", bob.ID), "", bobCookie)
	expectCode(t, "bob reads self", code, http.StatusOK, body)
	adminUser, err := st.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatalf("GetUserByUsername admin: %v", err)
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/users/%d", adminUser.ID), "", bobCookie)
	expectCode(t, "bob reads admin", code, http.StatusNotFound, body)
}

func TestCreateClientRequiresActiveUser(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	ctx := context.Background()
	admin := login(t, h, "admin", "AdminPass123")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"carol","password":"CarolPass123","role":"user"}`, admin)
	expectCode(t, "create carol", code, http.StatusCreated, body)
	carol := mustDecode[core.User](t, body)

	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":8443,"settings":{"clients":[]},"stream_settings":%s}`, realitySettings), admin)
	expectCode(t, "create inbound", code, http.StatusCreated, body)
	var created struct {
		Inbound core.Inbound `json:"inbound"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("decode inbound: %v", err)
	}
	_ = st
	_ = ctx

	// Disable carol, then granting her must fail.
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/users/%d", carol.ID),
		`{"status":"disabled"}`, admin)
	expectCode(t, "disable carol", code, http.StatusOK, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", carol.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, created.Inbound.ID), admin)
	expectCode(t, "client for disabled user", code, http.StatusBadRequest, body)
}

// TestAdminUIReadEndpoints covers the three read-only endpoints added for
// the admin UI plus logout: per-user clients/subscriptions, per-inbound
// nodes, and a real server-side session invalidation.
func TestAdminUIReadEndpoints(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"dave","password":"DavePass123","role":"user"}`, admin)
	expectCode(t, "create dave", code, http.StatusCreated, body)
	dave := mustDecode[core.User](t, body)

	// No clients / subscriptions yet: empty arrays, not errors.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/clients", dave.ID), "", admin)
	expectCode(t, "list clients (empty)", code, http.StatusOK, body)
	if got := mustDecode[[]core.Client](t, body); len(got) != 0 {
		t.Fatalf("clients: got %d, want 0", len(got))
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", dave.ID), "", admin)
	expectCode(t, "list subscriptions (empty)", code, http.StatusOK, body)
	if got := mustDecode[[]core.Subscription](t, body); len(got) != 0 {
		t.Fatalf("subscriptions: got %d, want 0", len(got))
	}

	// Create an inbound, then its auto-synced node is listable.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":8443,"name":"UI-01","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), admin)
	expectCode(t, "create inbound", code, http.StatusCreated, body)
	var created struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("decode inbound: %v", err)
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/nodes", created.Inbound.ID), "", admin)
	expectCode(t, "list inbound nodes", code, http.StatusOK, body)
	nodes := mustDecode[[]core.Node](t, body)
	if len(nodes) != 1 || nodes[0].ID != created.Node.ID || nodes[0].Name != "UI-01" {
		t.Fatalf("nodes: got %+v, want the auto-synced node %d", nodes, created.Node.ID)
	}

	// Grant + issue, then both lists show one row — and the subscription
	// list never leaks the token (no "token" field in the JSON).
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", dave.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, created.Inbound.ID), admin)
	expectCode(t, "grant client", code, http.StatusCreated, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", dave.ID), "{}", admin)
	expectCode(t, "issue subscription", code, http.StatusCreated, body)
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", dave.ID), "", admin)
	expectCode(t, "list subscriptions (1)", code, http.StatusOK, body)
	subs := mustDecode[[]core.Subscription](t, body)
	if len(subs) != 1 {
		t.Fatalf("subscriptions: got %d, want 1", len(subs))
	}
	if strings.Contains(body, "token") {
		t.Fatalf("subscription list leaks a token field: %q", body)
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/clients", dave.ID), "", admin)
	expectCode(t, "list clients (1)", code, http.StatusOK, body)
	if got := mustDecode[[]core.Client](t, body); len(got) != 1 {
		t.Fatalf("clients: got %d, want 1", len(got))
	}

	// Unknown user / inbound: 404. Unauthenticated: 401.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users/9999/clients", "", admin)
	expectCode(t, "clients of missing user", code, http.StatusNotFound, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users/9999/subscriptions", "", admin)
	expectCode(t, "subscriptions of missing user", code, http.StatusNotFound, body)
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/clients", dave.ID), "", "")
	expectCode(t, "clients unauthenticated", code, http.StatusUnauthorized, body)

	// Logout really invalidates the session: the same cookie is 401 after.
	code, body, _ = doReq(t, h, "POST", "/api/v1/logout", "{}", admin)
	expectCode(t, "logout", code, http.StatusOK, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", admin)
	expectCode(t, "admin list after logout", code, http.StatusUnauthorized, body)
}
