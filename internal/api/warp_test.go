package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// mockWarpAPI is a fake Cloudflare client API: POST /v0aNNN/reg
// returns a fixed account. The keys are base64 of fixed test
// bytes — fixtures only, never a real account.
func mockWarpAPI(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/reg") {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func warpRegFixture() string {
	return warpRegFixtureWithEndpoint(map[string]any{
		"host": "engage.cloudflareclient.com",
		"v4":   "162.159.192.1:2408",
		"v6":   "[2606:4700:d0::a29f:c007]:2408",
	})
}

// warpRegFixtureWithEndpoint renders the registration fixture
// with the given endpoint value — an object (old shape) or a plain
// string (the shape the real Cloudflare API returns).
func warpRegFixtureWithEndpoint(endpoint any) string {
	b64 := func(b ...byte) string { return base64.StdEncoding.EncodeToString(b) }
	peerKey := b64([]byte("peer-public-key-32-bytes-long!!!")...)
	fixture := map[string]any{
		"id":   "warp-device-id",
		"type": "free",
		"account": map[string]any{
			"id":      "warp-account-id",
			"license": "",
			"type":    "free",
		},
		"config": map[string]any{
			"peers": []any{map[string]any{
				"public_key": peerKey,
				"endpoint":   endpoint,
			}},
			"interface": map[string]any{
				"addresses": map[string]any{
					"v4": "172.16.0.2",
					"v6": "2606:4700:110:8949:fed8:2642:a640:c8e1",
				},
			},
		},
		"client_id": b64(35, 74, 190, 1, 2, 3),
	}
	raw, _ := json.Marshal(fixture)
	return string(raw)
}

func TestWarpRegisterStringEndpoint(t *testing.T) {
	// Regression test for the 2026-12-06 real-server 502: the
	// live Cloudflare response carries endpoint as a plain
	// "162.159.192.1:2408" string, not the {"host","v4","v6"}
	// object. Registration must accept it end to end.
	mock := mockWarpAPI(t, http.StatusOK, warpRegFixtureWithEndpoint("162.159.192.1:2408"))
	defer mock.Close()
	t.Setenv("QIMING_WARP_API_BASE", mock.URL)
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/warp/register", "{}", admin)
	expectCode(t, "warp register with string endpoint", code, http.StatusCreated, body)
	var status warpStatusResponse
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("warp status decode: %v", err)
	}
	if status.Account == nil || status.Account.Endpoint != "162.159.192.1:2408" {
		t.Fatalf("endpoint = %+v", status.Account)
	}
	if status.OutboundID == nil {
		t.Fatalf("warp register must render an outbound row")
	}
}

func TestWarpRegisterStatusDelete(t *testing.T) {
	mock := mockWarpAPI(t, http.StatusOK, warpRegFixture())
	defer mock.Close()
	t.Setenv("QIMING_WARP_API_BASE", mock.URL)
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	// No account yet.
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/servers/1/warp", "", admin)
	expectCode(t, "warp status before register", code, http.StatusNotFound, body)

	// Register.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/warp/register", "{}", admin)
	expectCode(t, "warp register", code, http.StatusCreated, body)
	if strings.Contains(body, "private_key") || strings.Contains(body, "client_id") {
		t.Fatalf("warp status must never expose the private key or client_id: %s", body)
	}
	var status warpStatusResponse
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("warp status decode: %v", err)
	}
	if status.Account == nil || status.Account.AccountID != "warp-account-id" {
		t.Fatalf("warp account = %+v", status.Account)
	}
	if status.Account.Endpoint != "engage.cloudflareclient.com:2408" {
		t.Fatalf("endpoint = %q", status.Account.Endpoint)
	}
	if status.OutboundID == nil {
		t.Fatalf("warp register must render an outbound row")
	}
	// The outbound row is kind warp with wireguard settings.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/servers/1/outbounds", "", admin)
	expectCode(t, "list outbounds", code, http.StatusOK, body)
	var outbounds []core.Outbound
	if err := json.Unmarshal([]byte(body), &outbounds); err != nil {
		t.Fatalf("outbounds decode: %v", err)
	}
	if len(outbounds) != 1 || outbounds[0].Kind != "warp" || outbounds[0].Name != "WARP" {
		t.Fatalf("outbounds = %+v", outbounds)
	}
	var settings map[string]any
	if err := json.Unmarshal([]byte(outbounds[0].Settings), &settings); err != nil {
		t.Fatalf("warp settings decode: %v", err)
	}
	if settings["endpoint"] != "engage.cloudflareclient.com:2408" || settings["mtu"] != float64(1280) {
		t.Fatalf("warp settings = %v", settings)
	}

	// Second register conflicts.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/warp/register", "{}", admin)
	expectCode(t, "second warp register", code, http.StatusConflict, body)

	// Manual kind=warp creation is refused; the row's settings and
	// kind are managed, and the row cannot be deleted directly.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/outbounds",
		`{"name":"manual-warp","kind":"warp","settings":{}}`, admin)
	expectCode(t, "manual warp create", code, http.StatusBadRequest, body)
	warpID := *status.OutboundID
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/outbounds/%d", warpID),
		`{"settings":{"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`, admin)
	expectCode(t, "patch warp settings", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/outbounds/%d", warpID),
		`{"kind":"vless"}`, admin)
	expectCode(t, "patch warp kind", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/outbounds/%d", warpID), "", admin)
	expectCode(t, "delete warp row directly", code, http.StatusConflict, body)

	// A rule can target the WARP outbound, and the desired config
	// of an inbound on the server carries the wireguard outbound.
	inboundID := createRoutingInbound(t, h, admin, 24501)
	userID := createRoutingUser(t, h, admin, "warpuser")
	createRoutingClient(t, h, admin, userID, inboundID)
	ruleID := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"example.org","target_kind":"outbound","target_outbound_id":%d}`, warpID))
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/test",
		`{"domain":"example.org"}`, admin)
	expectCode(t, "route test to warp", code, http.StatusOK, body)
	var res struct {
		OutboundTag string `json:"outbound_tag"`
		Source      string `json:"source"`
	}
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("route test decode: %v", err)
	}
	if res.OutboundTag != fmt.Sprintf("qm-out-%d", warpID) || res.Source != "rule" {
		t.Fatalf("route test = %+v", res)
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", inboundID), "", admin)
	expectCode(t, "desired config", code, http.StatusOK, body)
	if !strings.Contains(body, `"wireguard"`) || !strings.Contains(body, "engage.cloudflareclient.com:2408") {
		t.Fatalf("desired config lacks the wireguard outbound: %s", body)
	}

	// Deleting WARP while referenced is refused; after the rule
	// goes, the account + row delete together.
	code, body, _ = doReq(t, h, "DELETE", "/api/v1/admin/servers/1/warp", "", admin)
	expectCode(t, "delete referenced warp", code, http.StatusConflict, body)
	code, body, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/routing/rules/%d", ruleID), "", admin)
	expectCode(t, "delete rule", code, http.StatusNoContent, body)
	code, body, _ = doReq(t, h, "DELETE", "/api/v1/admin/servers/1/warp", "", admin)
	expectCode(t, "delete warp", code, http.StatusNoContent, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/servers/1/warp", "", admin)
	expectCode(t, "warp status after delete", code, http.StatusNotFound, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/servers/1/outbounds", "", admin)
	expectCode(t, "list outbounds after delete", code, http.StatusOK, body)
	if body != "[]" && body != "[]\n" {
		t.Fatalf("outbounds after warp delete = %s, want empty", body)
	}
}

func TestWarpRegisterUpstreamFailure(t *testing.T) {
	mock := mockWarpAPI(t, http.StatusInternalServerError, `{"errors":[{"code":1000,"message":"boom"}]}`)
	defer mock.Close()
	t.Setenv("QIMING_WARP_API_BASE", mock.URL)
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/warp/register", "{}", admin)
	expectCode(t, "warp register upstream failure", code, http.StatusBadGateway, body)
	// No partial state: no account row was stored.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/servers/1/warp", "", admin)
	expectCode(t, "warp status after failed register", code, http.StatusNotFound, body)
}
