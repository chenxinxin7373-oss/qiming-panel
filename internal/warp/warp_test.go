package warp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fixtureKeypair returns a fixed test keypair: 32 zero bytes are a
// valid X25519 scalar after clamping, so the keys are deterministic
// and carry no real secret — they are test fixtures only.
func fixtureKeypair(t *testing.T) Keypair {
	t.Helper()
	priv := base64.StdEncoding.EncodeToString(make([]byte, 32))
	pubBytes := make([]byte, 32)
	for i := range pubBytes {
		pubBytes[i] = byte(i + 1)
	}
	return Keypair{PrivateKey: priv, PublicKey: base64.StdEncoding.EncodeToString(pubBytes)}
}

// registrationFixture is a minimal Cloudflare /reg response: one
// peer, one v4 + one v6 interface address, a client_id that decodes
// to [35, 74, 190, ...] (the reserved bytes are the first three).
func registrationFixture() map[string]any {
	return map[string]any{
		"id":   "test-device-id",
		"type": "free",
		"account": map[string]any{
			"id":      "test-account-id",
			"license": "test-license",
			"type":    "free",
		},
		"config": map[string]any{
			"peers": []any{map[string]any{
				"public_key": base64.StdEncoding.EncodeToString([]byte("peer-public-key-32-bytes-long!!!")),
				"endpoint": map[string]any{
					"host": "engage.cloudflareclient.com",
					"v4":   "162.159.192.1:2408",
					"v6":   "[2606:4700:d0::a29f:c007]:2408",
				},
			}},
			"interface": map[string]any{
				"addresses": map[string]any{
					"v4": "172.16.0.2",
					"v6": "2606:4700:110:8949:fed8:2642:a640:c8e1",
				},
			},
		},
		"client_id": base64.StdEncoding.EncodeToString([]byte{35, 74, 190, 1, 2, 3}),
	}
}

func TestGenerateKeypair(t *testing.T) {
	a, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	b, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if a.PrivateKey == b.PrivateKey || a.PublicKey == b.PublicKey {
		t.Fatalf("two keypairs must differ")
	}
	for _, k := range []string{a.PrivateKey, a.PublicKey} {
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(raw) != 32 {
			t.Fatalf("key %q must be base64 of 32 bytes: %v", k, err)
		}
	}
}

func TestReservedBytes(t *testing.T) {
	got, err := ReservedBytes(base64.StdEncoding.EncodeToString([]byte{35, 74, 190, 9}))
	if err != nil {
		t.Fatalf("ReservedBytes: %v", err)
	}
	if len(got) != 3 || got[0] != 35 || got[1] != 74 || got[2] != 190 {
		t.Fatalf("ReservedBytes = %v, want [35 74 190]", got)
	}
	if _, err := ReservedBytes("!!!not-base64!!!"); err == nil {
		t.Fatalf("ReservedBytes must fail on non-base64")
	}
	if _, err := ReservedBytes(base64.StdEncoding.EncodeToString([]byte{1, 2})); err == nil {
		t.Fatalf("ReservedBytes must fail on <3 decoded bytes")
	}
}

func TestRegisterAgainstMock(t *testing.T) {
	var gotPath, gotKey, gotInstallID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("mock: bad request body: %v", err)
		}
		gotKey, _ = body["key"].(string)
		gotInstallID, _ = body["install_id"].(string)
		if body["model"] != "PC" || body["locale"] != "en-US" {
			t.Errorf("mock: unexpected body fields: %v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(registrationFixture())
	}))
	defer srv.Close()

	kp := fixtureKeypair(t)
	acct, err := NewClient(srv.URL).Register(context.Background(), kp)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !strings.HasPrefix(gotPath, "/v0a") || !strings.HasSuffix(gotPath, "/reg") {
		t.Fatalf("request path = %q, want /v0aNNN/reg", gotPath)
	}
	if gotKey != kp.PublicKey {
		t.Fatalf("request key = %q, want the generated public key", gotKey)
	}
	if gotInstallID == "" || gotInstallID != acct.DeviceID {
		t.Fatalf("install_id %q must equal the stored device id %q", gotInstallID, acct.DeviceID)
	}
	if acct.ID != "test-device-id" || acct.AccountID != "test-account-id" {
		t.Fatalf("account ids = %q/%q", acct.ID, acct.AccountID)
	}
	if acct.IPv4 != "172.16.0.2" || acct.IPv6 != "2606:4700:110:8949:fed8:2642:a640:c8e1" {
		t.Fatalf("addresses = %q/%q", acct.IPv4, acct.IPv6)
	}
	if acct.Endpoint != "engage.cloudflareclient.com:2408" {
		t.Fatalf("endpoint = %q, want the DNS host with :2408", acct.Endpoint)
	}
	if acct.PrivateKey != kp.PrivateKey {
		t.Fatalf("private key must be the locally generated one")
	}
}

func TestRegisterResultEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"result": registrationFixture(), "success": true})
	}))
	defer srv.Close()
	acct, err := NewClient(srv.URL).Register(context.Background(), fixtureKeypair(t))
	if err != nil {
		t.Fatalf("Register with result envelope: %v", err)
	}
	if acct.ID != "test-device-id" {
		t.Fatalf("account id = %q", acct.ID)
	}
}

func TestRegisterFailures(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"http error", 400, `{"errors":[{"code":1000,"message":"bad"}]}`},
		{"no peers", 200, `{"id":"x","config":{"peers":[],"interface":{"addresses":{"v4":"172.16.0.2"}}},"client_id":"I0q+AQID"}`},
		{"no addresses", 200, `{"id":"x","config":{"peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","endpoint":{"host":"engage.cloudflareclient.com"}}],"interface":{"addresses":{}}},"client_id":"I0q+AQID"}`},
		{"bad client_id", 200, `{"id":"x","config":{"peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","endpoint":{"host":"engage.cloudflareclient.com"}}],"interface":{"addresses":{"v4":"172.16.0.2"}}},"client_id":"!!!"}`},
		{"not json", 200, `not json at all`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			if _, err := NewClient(srv.URL).Register(context.Background(), fixtureKeypair(t)); err == nil {
				t.Fatalf("Register must fail for %s", tc.name)
			}
		})
	}
}

func TestRegisterStringEndpoint(t *testing.T) {
	// The shape the real Cloudflare API returned on 2026-12-06:
	// config.peers[0].endpoint is a plain "host:port" string, not
	// the {"host","v4","v6"} object the original parser assumed.
	// That mismatch made Register fail and the panel answer 502.
	cases := []struct {
		name     string
		endpoint any
		want     string
	}{
		{"string ipv4 with port", "162.159.192.1:2408", "162.159.192.1:2408"},
		{"string ipv4 without port", "162.159.192.1", "162.159.192.1:2408"},
		{"string ipv4 port zero", "162.159.192.1:0", "162.159.192.1:2408"},
		{"string dns host", "engage.cloudflareclient.com:2408", "engage.cloudflareclient.com:2408"},
		{"string dns host without port", "engage.cloudflareclient.com", "engage.cloudflareclient.com:2408"},
		{"string dns host port zero", "engage.cloudflareclient.com:0", "engage.cloudflareclient.com:2408"},
		{"string ipv6 bracketed", "[2606:4700:d0::a29f:c007]:2408", "[2606:4700:d0::a29f:c007]:2408"},
		{"string ipv6 bracketed without port", "[2606:4700:d0::a29f:c007]", "[2606:4700:d0::a29f:c007]:2408"},
		{"string ipv6 bare", "2606:4700:d0::a29f:c007", "[2606:4700:d0::a29f:c007]:2408"},
		// No "unbracketed IPv6 with port" case: "…::…:2408" parses
		// as a valid bare IPv6 address, so it is indistinguishable
		// from one — it is treated as an address, port 2408 added.
		{"object host preferred", map[string]any{
			"host": "engage.cloudflareclient.com",
			"v4":   "162.159.192.1:2408",
			"v6":   "[2606:4700:d0::a29f:c007]:2408",
		}, "engage.cloudflareclient.com:2408"},
		{"object v4 fallback", map[string]any{
			"v4": "162.159.192.1:2408",
			"v6": "[2606:4700:d0::a29f:c007]:2408",
		}, "162.159.192.1:2408"},
		{"object host without port", map[string]any{
			"host": "engage.cloudflareclient.com",
		}, "engage.cloudflareclient.com:2408"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fix := registrationFixture()
			peers := fix["config"].(map[string]any)["peers"].([]any)
			peers[0].(map[string]any)["endpoint"] = tc.endpoint
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(fix)
			}))
			defer srv.Close()
			acct, err := NewClient(srv.URL).Register(context.Background(), fixtureKeypair(t))
			if err != nil {
				t.Fatalf("Register: %v", err)
			}
			if acct.Endpoint != tc.want {
				t.Fatalf("endpoint = %q, want %q", acct.Endpoint, tc.want)
			}
		})
	}
}

func TestRegisterRealResponseShape(t *testing.T) {
	// The exact shape the real Cloudflare API returned on
	// 2026-12-06 (probed from the server): client_id lives under
	// config, not top-level; the endpoint is a string with port 0;
	// type is "a" and the free account still carries a license
	// string. Before the fix this failed twice: first on the
	// string endpoint (502), then on the empty top-level
	// client_id ("decodes to 0 bytes").
	fix := registrationFixture()
	delete(fix, "client_id")
	fix["type"] = "a"
	cfg := fix["config"].(map[string]any)
	cfg["client_id"] = base64.StdEncoding.EncodeToString([]byte{39, 118, 105, 9})
	cfg["services"] = map[string]any{"http_proxy": "172.16.0.1:2480"}
	peers := cfg["peers"].([]any)
	peers[0].(map[string]any)["endpoint"] = "engage.cloudflareclient.com:0"
	fix["account"].(map[string]any)["license"] = "8i36sS5R-0194RUeT-k0q2o4V9"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fix)
	}))
	defer srv.Close()
	acct, err := NewClient(srv.URL).Register(context.Background(), fixtureKeypair(t))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if acct.Endpoint != "engage.cloudflareclient.com:2408" {
		t.Fatalf("endpoint = %q, want engage.cloudflareclient.com:2408", acct.Endpoint)
	}
	if acct.ClientID != base64.StdEncoding.EncodeToString([]byte{39, 118, 105, 9}) {
		t.Fatalf("client_id = %q, want the config-nested value", acct.ClientID)
	}
	if _, err := acct.OutboundSettings(); err != nil {
		t.Fatalf("OutboundSettings: %v", err)
	}
}

func TestRegisterEndpointWrongType(t *testing.T) {
	fix := registrationFixture()
	peers := fix["config"].(map[string]any)["peers"].([]any)
	peers[0].(map[string]any)["endpoint"] = 12345
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fix)
	}))
	defer srv.Close()
	if _, err := NewClient(srv.URL).Register(context.Background(), fixtureKeypair(t)); err == nil {
		t.Fatalf("Register must fail on a numeric endpoint")
	}
}

func TestRegisterCIDRAddresses(t *testing.T) {
	// Interface addresses carrying a CIDR suffix must be stored
	// bare — OutboundSettings re-adds /32 and /128 itself.
	fix := registrationFixture()
	addrs := fix["config"].(map[string]any)["interface"].(map[string]any)["addresses"].(map[string]any)
	addrs["v4"] = "172.16.0.2/32"
	addrs["v6"] = "2606:4700:110:8949:fed8:2642:a640:c8e1/128"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fix)
	}))
	defer srv.Close()
	acct, err := NewClient(srv.URL).Register(context.Background(), fixtureKeypair(t))
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if acct.IPv4 != "172.16.0.2" || acct.IPv6 != "2606:4700:110:8949:fed8:2642:a640:c8e1" {
		t.Fatalf("addresses = %q/%q, want bare IPs", acct.IPv4, acct.IPv6)
	}
	raw, err := acct.OutboundSettings()
	if err != nil {
		t.Fatalf("OutboundSettings: %v", err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("OutboundSettings is not JSON: %v", err)
	}
	addrsOut, _ := s["address"].([]any)
	if len(addrsOut) != 2 || addrsOut[0] != "172.16.0.2/32" || addrsOut[1] != "2606:4700:110:8949:fed8:2642:a640:c8e1/128" {
		t.Fatalf("address = %v, want single CIDR suffixes", addrsOut)
	}
}

func TestRegisterEmptyKeypair(t *testing.T) {
	if _, err := NewClient("http://127.0.0.1:1").Register(context.Background(), Keypair{}); err == nil {
		t.Fatalf("Register with an empty keypair must fail before any request")
	}
}

func TestOutboundSettings(t *testing.T) {
	acct := Account{
		PrivateKey:    base64.StdEncoding.EncodeToString(make([]byte, 32)),
		IPv4:          "172.16.0.2",
		IPv6:          "2606:4700:110:8949:fed8:2642:a640:c8e1",
		PeerPublicKey: base64.StdEncoding.EncodeToString([]byte("peer-public-key-32-bytes-long!!!")),
		Endpoint:      "engage.cloudflareclient.com:2408",
		ClientID:      base64.StdEncoding.EncodeToString([]byte{35, 74, 190, 1}),
	}
	raw, err := acct.OutboundSettings()
	if err != nil {
		t.Fatalf("OutboundSettings: %v", err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("OutboundSettings is not JSON: %v", err)
	}
	if s["secretKey"] != acct.PrivateKey || s["endpoint"] != acct.Endpoint {
		t.Fatalf("settings = %v", s)
	}
	addrs, _ := s["address"].([]any)
	if len(addrs) != 2 || addrs[0] != "172.16.0.2/32" || addrs[1] != "2606:4700:110:8949:fed8:2642:a640:c8e1/128" {
		t.Fatalf("address = %v", addrs)
	}
	reserved, _ := s["reserved"].([]any)
	if len(reserved) != 3 || reserved[0] != float64(35) || reserved[1] != float64(74) || reserved[2] != float64(190) {
		t.Fatalf("reserved = %v, want [35 74 190]", reserved)
	}
	if s["mtu"] != float64(1280) {
		t.Fatalf("mtu = %v, want 1280", s["mtu"])
	}
}
