package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// getDesired decodes the desired-config endpoint response.
func getDesired(t *testing.T, h http.Handler, cookie string, inboundID int64) (int, map[string]any) {
	t.Helper()
	code, body, _ := doReq(t, h, "GET",
		fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", inboundID), "", cookie)
	var v map[string]any
	if code == http.StatusOK {
		v = mustDecode[map[string]any](t, body)
	}
	return code, v
}

func clientsInConfig(t *testing.T, v map[string]any) []string {
	t.Helper()
	cfg, ok := v["config"].(map[string]any)
	if !ok {
		t.Fatalf("desired config missing config object: %v", v)
	}
	inbounds, _ := cfg["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("inbounds = %d, want 1", len(inbounds))
	}
	settings, _ := inbounds[0].(map[string]any)["settings"].(map[string]any)
	clients, _ := settings["clients"].([]any)
	out := []string{}
	for _, c := range clients {
		m, _ := c.(map[string]any)
		out = append(out, m["id"].(string))
	}
	return out
}

// setupInboundWithClients builds: 1 plan, users alice (id 2) and bob
// (id 3), one VLESS+REALITY inbound, one client grant each. It returns
// the store, handler, admin cookie, inbound id and the two UUIDs.
func setupInboundWithClients(t *testing.T) (*store.SQLiteStore, http.Handler, string, int64, []string) {
	t.Helper()
	st, h, _ := newWriteTestServer(t)
	cookie := login(t, h, "admin", "AdminPass123")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}`, cookie)
	expectCode(t, "create plan", code, http.StatusCreated, body)
	uuids := []string{}
	var inboundID int64
	for i, name := range []string{"alice", "bob"} {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
			fmt.Sprintf(`{"username":%q,"password":"Pass12345","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}`, name), cookie)
		expectCode(t, "create user "+name, code, http.StatusCreated, body)
		u := mustDecode[core.User](t, body)
		if i == 0 {
			code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
				fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24443,"name":"启明-测试-01","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), cookie)
			expectCode(t, "create inbound", code, http.StatusCreated, body)
			created := mustDecode[struct {
				Inbound core.Inbound `json:"inbound"`
				Node    core.Node    `json:"node"`
			}](t, body)
			inboundID = created.Inbound.ID
		}
		code, body, _ = doReq(t, h, "POST",
			fmt.Sprintf("/api/v1/admin/users/%d/clients", u.ID),
			fmt.Sprintf(`{"inbound_id":%d}`, inboundID), cookie)
		expectCode(t, "create client "+name, code, http.StatusCreated, body)
		c := mustDecode[core.Client](t, body)
		uuids = append(uuids, c.UUID)
	}
	return st, h, cookie, inboundID, uuids
}

func TestDesiredConfigMergesClients(t *testing.T) {
	_, h, cookie, inboundID, uuids := setupInboundWithClients(t)
	code, v := getDesired(t, h, cookie, inboundID)
	expectCode(t, "desired-config", code, http.StatusOK, "")
	got := clientsInConfig(t, v)
	if len(got) != 2 || got[0] != uuids[0] || got[1] != uuids[1] {
		t.Fatalf("merged clients = %v, want %v", got, uuids)
	}

	// Disable bob (user id 3: admin=1, alice=2, bob=3) — the merged
	// config must lose exactly his UUID.
	code, _, _ = doReq(t, h, "PATCH", "/api/v1/admin/users/3",
		`{"status":"disabled"}`, cookie)
	expectCode(t, "disable bob", code, http.StatusOK, "")
	code, v = getDesired(t, h, cookie, inboundID)
	expectCode(t, "desired-config after disable", code, http.StatusOK, "")
	got = clientsInConfig(t, v)
	if len(got) != 1 || got[0] != uuids[0] {
		t.Fatalf("merged clients after disable = %v, want [%s]", got, uuids[0])
	}

	// Expire alice: her UUID must drop out too, leaving no active
	// clients — and then the endpoint returns 200 with the empty
	// config (ADR-003), not a 409: zero clients is an applicable
	// desired state (the inbound stops serving), not a failure.
	code, _, _ = doReq(t, h, "PATCH", "/api/v1/admin/users/2",
		`{"expires_at":"2020-01-01T00:00:00Z"}`, cookie)
	expectCode(t, "expire alice", code, http.StatusOK, "")
	code, v = getDesired(t, h, cookie, inboundID)
	expectCode(t, "desired-config with no active clients", code, http.StatusOK, "")
	if empty, _ := v["empty"].(bool); !empty {
		t.Fatalf("desired-config empty=%v, want true: %v", v["empty"], v)
	}
	cfg, _ := v["config"].(map[string]any)
	if ins, _ := cfg["inbounds"].([]any); len(ins) != 0 {
		t.Fatalf("empty desired config inbounds=%v, want []", cfg["inbounds"])
	}
}

// TestDesiredConfigZeroClientsReturnsEmpty: a fresh inbound with no
// grants at all returns 200 with the empty config (ADR-003).
func TestDesiredConfigZeroClientsReturnsEmpty(t *testing.T) {
	_, h, cookie, _, _ := setupInboundWithClients(t)
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24444,"name":"启明-测试-02","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), cookie)
	expectCode(t, "create second inbound", code, http.StatusCreated, body)
	second := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	code, v := getDesired(t, h, cookie, second.Inbound.ID)
	expectCode(t, "desired-config with zero clients", code, http.StatusOK, "")
	if empty, _ := v["empty"].(bool); !empty {
		t.Fatalf("desired-config empty=%v, want true: %v", v["empty"], v)
	}

	// A disabled inbound reports the empty config too, never a 409.
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/inbounds/%d", second.Inbound.ID), "", cookie)
	expectCode(t, "disable second inbound", code, http.StatusOK, "")
	code, v = getDesired(t, h, cookie, second.Inbound.ID)
	expectCode(t, "desired-config of disabled inbound", code, http.StatusOK, "")
	if empty, _ := v["empty"].(bool); !empty {
		t.Fatalf("disabled desired-config empty=%v, want true: %v", v["empty"], v)
	}
}

func TestDesiredConfigExcludesOverLimitUser(t *testing.T) {
	st, h, cookie, inboundID, uuids := setupInboundWithClients(t)
	ctx := context.Background()
	// Alice (id 2) gets a 1-byte quota and 10 bytes of recorded usage.
	u, err := st.GetUserByID(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	u.TrafficLimitBytes = 1
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	node, err := st.GetNodeByInboundID(ctx, inboundID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTraffic(ctx, &core.TrafficStat{
		UserID: 2, NodeID: node.ID, Date: time.Now().Format("2006-01-02"),
		UpBytes: 10, DownBytes: 0, BilledBytes: 10, // default rates: billed = up+down
	}); err != nil {
		t.Fatal(err)
	}
	code, v := getDesired(t, h, cookie, inboundID)
	expectCode(t, "desired-config", code, http.StatusOK, "")
	got := clientsInConfig(t, v)
	if len(got) != 1 || got[0] != uuids[1] {
		t.Fatalf("merged clients = %v, want only bob's [%s]", got, uuids[1])
	}
}

func TestSyncStatusEndpoint(t *testing.T) {
	_, h, cookie, inboundID, _ := setupInboundWithClients(t)
	code, body, _ := doReq(t, h, "POST",
		fmt.Sprintf("/api/v1/admin/inbounds/%d/sync-status", inboundID),
		`{"sync_status":"synced","detail":"agent applied config_version 2"}`, cookie)
	expectCode(t, "sync-status synced", code, http.StatusOK, body)
	in := mustDecode[core.Inbound](t, body)
	if in.SyncStatus != "synced" {
		t.Fatalf("sync_status = %q, want synced", in.SyncStatus)
	}
	code, _, _ = doReq(t, h, "POST",
		fmt.Sprintf("/api/v1/admin/inbounds/%d/sync-status", inboundID),
		`{"sync_status":"bogus"}`, cookie)
	expectCode(t, "sync-status bogus", code, http.StatusBadRequest, "")
	code, _, _ = doReq(t, h, "POST",
		fmt.Sprintf("/api/v1/admin/inbounds/%d/sync-status", inboundID),
		`{"sync_status":"failed"}`, "")
	expectCode(t, "sync-status unauthenticated", code, http.StatusUnauthorized, "")
}

func TestSubscriptionUsesServerAddress(t *testing.T) {
	st, h, cookie, _, _ := setupInboundWithClients(t)
	// The test server row was created with Name "example.com" and no
	// Address. Point Address at a different dialable name: the
	// subscription must carry the Address, never the Name.
	ctx := context.Background()
	sv, err := st.GetServerByID(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	sv.Address = "panel.example.com"
	if err := st.UpdateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	// Issue a token for alice and pull the Clash subscription.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users/2/subscriptions", `{}`, cookie)
	expectCode(t, "issue subscription", code, http.StatusCreated, body)
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &issued); err != nil {
		t.Fatal(err)
	}
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=clash", "", "")
	expectCode(t, "clash subscription", code, http.StatusOK, body)
	if !strings.Contains(body, "panel.example.com") {
		t.Fatalf("subscription does not contain server address panel.example.com:\n%s", body)
	}
	if strings.Contains(body, "server: example.com") {
		t.Fatalf("subscription still uses server name as address:\n%s", body)
	}
}
