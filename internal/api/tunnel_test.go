// Tunnel inbound API tests (v0.2, ADR-024): create / validate /
// desired-config / no-node / no-clients / delete isolation. The
// destination addresses here are TEST-NET values — fixtures only.
package api

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

func createTunnel(t *testing.T, h http.Handler, admin string, port int, settings string) int64 {
	t.Helper()
	body := fmt.Sprintf(`{"server_id":1,"protocol":"tunnel","port":%d,"name":"tun-%d","settings":%s,"stream_settings":{}}`,
		port, port, settings)
	code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds", body, admin)
	expectCode(t, "create tunnel", code, http.StatusCreated, respBody)
	created := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    *core.Node   `json:"node"`
	}](t, respBody)
	if created.Inbound.Protocol != "tunnel" || created.Inbound.Port != port {
		t.Fatalf("tunnel = %+v", created.Inbound)
	}
	if created.Node != nil {
		t.Fatalf("tunnel must not auto-create a node, got %+v", created.Node)
	}
	return created.Inbound.ID
}

func desiredConfigMap(t *testing.T, h http.Handler, admin string, inboundID int64) map[string]any {
	t.Helper()
	code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", inboundID), "", admin)
	expectCode(t, "desired config", code, http.StatusOK, body)
	return mustDecode[struct {
		Config map[string]any `json:"config"`
		Empty  bool           `json:"empty"`
	}](t, body).Config
}

func TestTunnelCreateAndDesiredConfig(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	// Invalid destinations are refused at write time.
	bad := []string{
		`{"address":"","port":8080}`,
		`{"address":"203.0.113.10","port":0}`,
		`{"address":"203.0.113.10","port":70000}`,
		`{"address":"http://203.0.113.10","port":8080}`,
		`{"address":"203.0.113.10"}`,
		`{"address":"127.0.0.1","port":24470}`,
	}
	for i, s := range bad {
		body := fmt.Sprintf(`{"server_id":1,"protocol":"tunnel","port":24470,"settings":%s,"stream_settings":{}}`, s)
		code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds", body, admin)
		expectCode(t, fmt.Sprintf("bad tunnel %d", i), code, http.StatusBadRequest, respBody)
	}
	// A non-empty stream document is a mistake on a raw forwarder.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"tunnel","port":24470,"settings":{"address":"203.0.113.10","port":8080},"stream_settings":{"network":"tcp"}}`, admin)
	expectCode(t, "tunnel with stream settings", code, http.StatusBadRequest, body)

	tunID := createTunnel(t, h, admin, 24470, `{"address":"203.0.113.10","port":8080}`)

	// No node, no clients: the node list is empty and a grant is refused.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/nodes", tunID), "", admin)
	expectCode(t, "tunnel nodes", code, http.StatusOK, body)
	if nodes := mustDecode[[]core.Node](t, body); len(nodes) != 0 {
		t.Fatalf("tunnel nodes = %+v, want none", nodes)
	}
	userID := createRoutingUser(t, h, admin, "tunuser")
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", userID),
		fmt.Sprintf(`{"inbound_id":%d}`, tunID), admin)
	expectCode(t, "grant on tunnel", code, http.StatusBadRequest, body)

	// The desired config is the dokodemo-door forwarder — and it is
	// NOT the empty config: an enabled tunnel always listens, even
	// with zero clients (there are never any).
	cfg := desiredConfigMap(t, h, admin, tunID)
	inbounds, _ := cfg["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("tunnel desired inbounds = %v", cfg["inbounds"])
	}
	in, _ := inbounds[0].(map[string]any)
	if in["protocol"] != "dokodemo-door" || in["port"] != float64(24470) {
		t.Fatalf("tunnel desired inbound = %v", in)
	}
	settings, _ := in["settings"].(map[string]any)
	if settings["address"] != "203.0.113.10" || settings["port"] != float64(8080) || settings["network"] != "tcp" {
		t.Fatalf("tunnel desired settings = %v", settings)
	}

	// PATCH the destination: the desired config follows.
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", tunID),
		`{"settings":{"address":"203.0.113.11","port":9090,"udp":true}}`, admin)
	expectCode(t, "patch tunnel", code, http.StatusOK, body)
	cfg = desiredConfigMap(t, h, admin, tunID)
	inbounds, _ = cfg["inbounds"].([]any)
	in, _ = inbounds[0].(map[string]any)
	settings, _ = in["settings"].(map[string]any)
	if settings["address"] != "203.0.113.11" || settings["port"] != float64(9090) || settings["network"] != "tcp,udp" {
		t.Fatalf("patched tunnel settings = %v", settings)
	}
}

func TestTunnelDeleteDoesNotAffectOtherInbounds(t *testing.T) {
	// The ADR-008 accident regression, with a tunnel as the deleted
	// inbound: deleting it must not change the serving inbound's
	// desired config.
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	inID := createRoutingInbound(t, h, admin, 24471)
	userID := createRoutingUser(t, h, admin, "tunuser2")
	createRoutingClient(t, h, admin, userID, inID)
	tunID := createTunnel(t, h, admin, 24472, `{"address":"203.0.113.10","port":8080}`)

	before := desiredConfigMap(t, h, admin, inID)
	inbounds, _ := before["inbounds"].([]any)
	if len(inbounds) != 1 || inbounds[0].(map[string]any)["protocol"] != "vless" {
		t.Fatalf("vless desired before tunnel delete = %v", before["inbounds"])
	}

	code, _, _ := doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/inbounds/%d", tunID), "", admin)
	expectCode(t, "delete tunnel", code, http.StatusOK, "")

	// The tunnel is disabled (soft-delete, like any inbound) and
	// its desired config is the empty config; the VLESS inbound's
	// desired config is byte-identical to before.
	after := desiredConfigMap(t, h, admin, inID)
	if fmt.Sprint(after["inbounds"]) != fmt.Sprint(before["inbounds"]) {
		t.Fatalf("vless desired changed after tunnel delete:\nbefore %v\nafter %v", before["inbounds"], after["inbounds"])
	}
	tunCfg := desiredConfigMap(t, h, admin, tunID)
	if tunInbounds, _ := tunCfg["inbounds"].([]any); len(tunInbounds) != 0 {
		t.Fatalf("disabled tunnel desired inbounds = %v, want none", tunInbounds)
	}
}
