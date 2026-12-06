package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Transport-extension API tests (ADR-019): simple-mode and expert
// creation of the new combinations, illegal-combination rejection,
// desired-config shapes (streamSettings fields, stripped Vision
// flow, SOCKS5 accounts), and link rendering per combo.

func proto3Stream(t *testing.T, h http.Handler, admin string, inboundID int64) map[string]any {
	t.Helper()
	cfg := desiredConfig(t, h, admin, inboundID)
	var dc struct {
		Inbounds []struct {
			Protocol       string         `json:"protocol"`
			Settings       map[string]any `json:"settings"`
			StreamSettings map[string]any `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &dc); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if len(dc.Inbounds) != 1 {
		t.Fatalf("inbounds = %d, want 1", len(dc.Inbounds))
	}
	return dc.Inbounds[0].StreamSettings
}

func TestSimpleCreateVLESSWSTLS(t *testing.T) {
	_, _, h, admin, _ := tlsTestServer(t)
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"vless","port":24461,"transport":"ws","security":"tls","ws_path":"/vless","ws_host":"cdn.example.com"}`, admin)
	expectCode(t, "simple vless ws+tls", code, http.StatusCreated, body)
	in := mustDecode[simpleCreated](t, body).Inbound

	userID := protoTestUser(t, h, admin)
	c := protoGrant(t, h, admin, userID, in.ID)
	stream := proto3Stream(t, h, admin, in.ID)
	if stream["network"] != "ws" || stream["security"] != "tls" {
		t.Fatalf("stream = %v/%v, want ws/tls", stream["network"], stream["security"])
	}
	ws := stream["wsSettings"].(map[string]any)
	if ws["path"] != "/vless" || ws["host"] != "cdn.example.com" {
		t.Fatalf("wsSettings = %v", ws)
	}
	tlsSettings := stream["tlsSettings"].(map[string]any)
	if tlsSettings["serverName"] != "panel.example.com" {
		t.Fatalf("tlsSettings = %v", tlsSettings)
	}
	if _, ok := stream["realitySettings"]; ok {
		t.Fatalf("ws+tls must not carry realitySettings")
	}
	// No Vision flow on a WS node — the desired config's client
	// must not carry one.
	cfg := desiredConfig(t, h, admin, in.ID)
	var dc struct {
		Inbounds []struct {
			Settings struct {
				Clients []struct {
					Flow string `json:"flow"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &dc); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if len(dc.Inbounds[0].Settings.Clients) != 1 || dc.Inbounds[0].Settings.Clients[0].Flow != "" {
		t.Fatalf("clients = %+v, want one client with no flow", dc.Inbounds[0].Settings.Clients)
	}
	_ = c

	link := inboundLink(t, h, admin, in.ID)
	if !strings.HasPrefix(link, "vless://") || !strings.Contains(link, "type=ws") ||
		!strings.Contains(link, "security=tls") || !strings.Contains(link, "path=%2Fvless") ||
		strings.Contains(link, "flow=") {
		t.Fatalf("link = %q", link)
	}
}

func TestSimpleCreateVLESSGRPCReality(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"vless","port":24462,"transport":"grpc","dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple vless grpc+reality", code, http.StatusCreated, body)
	in := mustDecode[simpleCreated](t, body).Inbound

	userID := protoTestUser(t, h, admin)
	protoGrant(t, h, admin, userID, in.ID)
	stream := proto3Stream(t, h, admin, in.ID)
	if stream["network"] != "grpc" || stream["security"] != "reality" {
		t.Fatalf("stream = %v/%v, want grpc/reality", stream["network"], stream["security"])
	}
	grpc := stream["grpcSettings"].(map[string]any)
	if grpc["serviceName"] != "grpc" {
		t.Fatalf("grpcSettings = %v", grpc)
	}
	link := inboundLink(t, h, admin, in.ID)
	if !strings.Contains(link, "type=grpc") || !strings.Contains(link, "serviceName=grpc") {
		t.Fatalf("link = %q", link)
	}
}

func TestSimpleCreateVLESSXHTTP(t *testing.T) {
	// REALITY variant on the fake (no-ACME) server.
	_, _, h, admin := newSimpleTestServer(t, "fake")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"vless","port":24463,"transport":"xhttp","dest":"www.microsoft.com","xhttp_mode":"stream-one"}`, admin)
	expectCode(t, "simple vless xhttp+reality", code, http.StatusCreated, body)
	in := mustDecode[simpleCreated](t, body).Inbound

	userID := protoTestUser(t, h, admin)
	protoGrant(t, h, admin, userID, in.ID)
	stream := proto3Stream(t, h, admin, in.ID)
	if stream["network"] != "xhttp" || stream["security"] != "reality" {
		t.Fatalf("stream = %v/%v, want xhttp/reality", stream["network"], stream["security"])
	}
	xh := stream["xhttpSettings"].(map[string]any)
	if xh["path"] != "/xhttp" || xh["mode"] != "stream-one" {
		t.Fatalf("xhttpSettings = %v", xh)
	}
	link := inboundLink(t, h, admin, in.ID)
	if !strings.Contains(link, "type=xhttp") || !strings.Contains(link, "mode=stream-one") {
		t.Fatalf("link = %q", link)
	}

	// TLS variant needs ACME (panel certificate).
	_, _, h2, admin2, _ := tlsTestServer(t)
	code, body, _ = doReq(t, h2, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"vless","port":24464,"transport":"xhttp","security":"tls"}`, admin2)
	expectCode(t, "simple vless xhttp+tls", code, http.StatusCreated, body)
	in2 := mustDecode[simpleCreated](t, body).Inbound
	userID2 := protoTestUser(t, h2, admin2)
	protoGrant(t, h2, admin2, userID2, in2.ID)
	stream2 := proto3Stream(t, h2, admin2, in2.ID)
	if stream2["network"] != "xhttp" || stream2["security"] != "tls" {
		t.Fatalf("stream = %v/%v, want xhttp/tls", stream2["network"], stream2["security"])
	}
	xh2 := stream2["xhttpSettings"].(map[string]any)
	if xh2["path"] != "/xhttp" || xh2["mode"] != "auto" {
		t.Fatalf("xhttpSettings = %v", xh2)
	}
	if _, ok := stream2["realitySettings"]; ok {
		t.Fatalf("xhttp+tls must not carry realitySettings")
	}
}

func TestSimpleCreateVMessTLS(t *testing.T) {
	_, _, h, admin, _ := tlsTestServer(t)
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"vmess","port":24465,"security":"tls"}`, admin)
	expectCode(t, "simple vmess tls", code, http.StatusCreated, body)
	in := mustDecode[simpleCreated](t, body).Inbound

	userID := protoTestUser(t, h, admin)
	c := protoGrant(t, h, admin, userID, in.ID)
	stream := proto3Stream(t, h, admin, in.ID)
	if stream["network"] != "tcp" || stream["security"] != "tls" {
		t.Fatalf("stream = %v/%v, want tcp/tls", stream["network"], stream["security"])
	}
	tlsSettings := stream["tlsSettings"].(map[string]any)
	if tlsSettings["serverName"] != "panel.example.com" {
		t.Fatalf("tlsSettings = %v", tlsSettings)
	}
	link := inboundLink(t, h, admin, in.ID)
	if !strings.HasPrefix(link, "vmess://") {
		t.Fatalf("link = %q", link)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
	if err != nil {
		t.Fatalf("vmess link is not base64: %v", err)
	}
	var vm map[string]any
	if err := json.Unmarshal(raw, &vm); err != nil {
		t.Fatalf("vmess link payload is not JSON: %v", err)
	}
	if vm["id"] != c.UUID || vm["tls"] != "tls" || vm["sni"] != "panel.example.com" {
		t.Fatalf("vmess tls link payload = %v", vm)
	}
}

func TestSimpleCreateTrojanGRPCReality(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"trojan","port":24466,"transport":"grpc","dest":"www.microsoft.com","grpc_service_name":"trojan-grpc"}`, admin)
	expectCode(t, "simple trojan grpc+reality", code, http.StatusCreated, body)
	in := mustDecode[simpleCreated](t, body).Inbound

	userID := protoTestUser(t, h, admin)
	c := protoGrant(t, h, admin, userID, in.ID)
	cfg := desiredConfig(t, h, admin, in.ID)
	var dc struct {
		Inbounds []struct {
			Settings struct {
				Clients []struct {
					Password string `json:"password"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &dc); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if len(dc.Inbounds[0].Settings.Clients) != 1 || dc.Inbounds[0].Settings.Clients[0].Password != c.Password {
		t.Fatalf("clients = %+v, want the granted password", dc.Inbounds[0].Settings.Clients)
	}
	stream := proto3Stream(t, h, admin, in.ID)
	if stream["network"] != "grpc" || stream["security"] != "reality" {
		t.Fatalf("stream = %v/%v, want grpc/reality", stream["network"], stream["security"])
	}
	grpc := stream["grpcSettings"].(map[string]any)
	if grpc["serviceName"] != "trojan-grpc" {
		t.Fatalf("grpcSettings = %v", grpc)
	}
	link := inboundLink(t, h, admin, in.ID)
	if !strings.Contains(link, "type=grpc") || !strings.Contains(link, "serviceName=trojan-grpc") {
		t.Fatalf("link = %q", link)
	}
}

func TestSimpleCreateSocks5(t *testing.T) {
	st, _, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"socks5","port":24467}`, admin)
	expectCode(t, "simple socks5", code, http.StatusCreated, body)
	in := mustDecode[simpleCreated](t, body).Inbound
	if in.Protocol != "socks5" || in.Port != 24467 {
		t.Fatalf("inbound: %+v", in)
	}
	stored, err := st.GetInboundByID(ctx, in.ID)
	if err != nil {
		t.Fatalf("GetInboundByID: %v", err)
	}
	if err := validateInbound("socks5", stored.Port, []byte(stored.Settings), []byte(stored.StreamSettings), ""); err != nil {
		t.Fatalf("stored socks5 inbound fails validation: %v", err)
	}

	// No clients yet: the desired config is empty (a SOCKS5
	// inbound with no accounts has nothing to serve).
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", in.ID), "", admin)
	expectCode(t, "desired-config empty", code, http.StatusOK, body)
	var dcEmpty struct {
		Empty bool `json:"empty"`
	}
	if err := json.Unmarshal([]byte(body), &dcEmpty); err != nil {
		t.Fatalf("decode desired-config: %v", err)
	}
	if !dcEmpty.Empty {
		t.Fatalf("desired-config must be empty with no clients")
	}

	userID := protoTestUser(t, h, admin)
	c := protoGrant(t, h, admin, userID, in.ID)
	cfg := desiredConfig(t, h, admin, in.ID)
	var dc struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Auth     string `json:"auth"`
				UDP      bool   `json:"udp"`
				Accounts []struct {
					User string `json:"user"`
					Pass string `json:"pass"`
				} `json:"accounts"`
			} `json:"settings"`
			StreamSettings map[string]any `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &dc); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	got := dc.Inbounds[0]
	if got.Protocol != "socks" || got.Settings.Auth != "password" || !got.Settings.UDP {
		t.Fatalf("inbound = %+v", got)
	}
	if len(got.Settings.Accounts) != 1 || got.Settings.Accounts[0].User != "protouser" ||
		got.Settings.Accounts[0].Pass != c.Password {
		t.Fatalf("accounts = %+v, want protouser + the granted password", got.Settings.Accounts)
	}
	if got.StreamSettings != nil {
		t.Fatalf("socks must have no streamSettings, got %v", got.StreamSettings)
	}
	link := inboundLink(t, h, admin, in.ID)
	if !strings.HasPrefix(link, "socks://") {
		t.Fatalf("link = %q", link)
	}
	enc := strings.TrimPrefix(link, "socks://")
	enc = enc[:strings.Index(enc, "#")]
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("socks link is not base64url: %v", err)
	}
	if string(raw) != "protouser:"+c.Password+"@example.com:24467" {
		t.Fatalf("socks link payload = %q", raw)
	}
}

// TestSimpleCreateProto3Illegal pins the 400s: every combination
// that is legal Xray but not offered must fail at the simple-mode
// boundary, never strand an inbound.
func TestSimpleCreateProto3Illegal(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	cases := []struct{ name, body string }{
		{"vless ws+reality", `{"protocol":"vless","port":24461,"transport":"ws","security":"reality","dest":"www.microsoft.com"}`},
		{"vless grpc+tls", `{"protocol":"vless","port":24462,"transport":"grpc","security":"tls"}`},
		{"vless tcp+tls", `{"protocol":"vless","port":24461,"security":"tls"}`},
		{"vless xhttp bad mode", `{"protocol":"vless","port":24463,"transport":"xhttp","dest":"www.microsoft.com","xhttp_mode":"chunked"}`},
		{"vless xhttp bad path", `{"protocol":"vless","port":24463,"transport":"xhttp","dest":"www.microsoft.com","xhttp_path":"no-slash"}`},
		{"trojan ws", `{"protocol":"trojan","port":24466,"transport":"ws","security":"tls"}`},
		{"trojan grpc+tls", `{"protocol":"trojan","port":24466,"transport":"grpc","security":"tls"}`},
		{"trojan xhttp", `{"protocol":"trojan","port":24466,"transport":"xhttp","dest":"www.microsoft.com"}`},
		{"vmess ws+tls", `{"protocol":"vmess","port":24465,"network":"ws","security":"tls"}`},
		{"vmess reality", `{"protocol":"vmess","port":24465,"security":"reality"}`},
		{"unknown transport", `{"protocol":"vless","port":24461,"transport":"h2","security":"tls"}`},
	}
	for _, tc := range cases {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple", tc.body, admin)
		if code != http.StatusBadRequest {
			t.Errorf("%s: got %d (%s), want 400", tc.name, code, body)
		}
	}
}

// TestExpertCreateProto3 pins the expert form for the new
// combinations: the same JSON the simple form stores must be
// accepted directly, and an illegal expert combination must 400.
func TestExpertCreateProto3(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	reality := `{"network":"grpc","security":"reality","realitySettings":{"dest":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","publicKey":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg","shortId":"a1b2c3d4","fingerprint":"chrome"},"grpcSettings":{"serviceName":"grpc"}}`
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24462,"settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, reality), admin)
	expectCode(t, "expert vless grpc+reality", code, http.StatusCreated, body)

	// SOCKS5 expert: settings template + plain TCP stream.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"socks5","port":24467,"settings":{"auth":"password","accounts":[]},"stream_settings":{"network":"tcp"}}`, admin)
	expectCode(t, "expert socks5", code, http.StatusCreated, body)

	// Illegal expert combinations 400.
	wsReality := `{"network":"ws","security":"reality","realitySettings":{"dest":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","publicKey":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg","shortId":"a1b2c3d4","fingerprint":"chrome"},"wsSettings":{"path":"/vless"}}`
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24461,"settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, wsReality), admin)
	if code != http.StatusBadRequest {
		t.Errorf("expert vless ws+reality: got %d (%s), want 400", code, body)
	}
	vmessTLS := `{"network":"ws","security":"tls","tlsSettings":{"serverName":"panel.example.com"}}`
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vmess","port":24465,"settings":{"clients":[]},"stream_settings":%s}`, vmessTLS), admin)
	if code != http.StatusBadRequest {
		t.Errorf("expert vmess ws+tls: got %d (%s), want 400", code, body)
	}
	// A stored Vision flow on a gRPC template is a 400: the flow
	// only runs over TCP+REALITY (ADR-019 §3).
	grpcFlow := `{"network":"grpc","security":"reality","realitySettings":{"dest":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","publicKey":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg","shortId":"a1b2c3d4","fingerprint":"chrome"},"grpcSettings":{"serviceName":"grpc"}}`
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24468,"settings":{"clients":[{"id":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision"}],"decryption":"none"},"stream_settings":%s}`, grpcFlow), admin)
	if code != http.StatusBadRequest {
		t.Errorf("expert vless grpc with flow: got %d (%s), want 400", code, body)
	}
	// TLS with a custom domain 400s (panel domain only, ADR-014 §4).
	_, _, h2, admin2, _ := tlsTestServer(t)
	vmessTLSCustom := `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"other.example.com"}}`
	code, body, _ = doReq(t, h2, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vmess","port":24465,"settings":{"clients":[]},"stream_settings":%s}`, vmessTLSCustom), admin2)
	if code != http.StatusBadRequest {
		t.Errorf("expert vmess tls custom domain: got %d (%s), want 400", code, body)
	}
}

// TestSimpleCreateTLSRequiresACME already covers Hysteria2 /
// Trojan+TLS without ACME; the new TLS combinations fail the same
// way on a server without ACME (ADR-014 §4).
func TestSimpleCreateProto3TLSRequiresACME(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	cases := []struct{ name, body string }{
		{"vless ws+tls without acme", `{"protocol":"vless","port":24461,"transport":"ws","security":"tls"}`},
		{"vless xhttp+tls without acme", `{"protocol":"vless","port":24464,"transport":"xhttp","security":"tls"}`},
		{"vmess tls without acme", `{"protocol":"vmess","port":24465,"security":"tls"}`},
	}
	for _, tc := range cases {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple", tc.body, admin)
		if code != http.StatusBadRequest {
			t.Errorf("%s: got %d (%s), want 400", tc.name, code, body)
		}
	}
}
