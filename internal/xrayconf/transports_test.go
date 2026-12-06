package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"
)

// Transport-extension tests (ADR-019): the legal-combination table,
// per-transport field validation, and the generators for the new
// combinations — VLESS + WS + TLS, VLESS + gRPC + REALITY, VLESS +
// XHTTP + REALITY / TLS, VMess + TCP + TLS, Trojan + gRPC + REALITY,
// and SOCKS5. Every generated config is also run through the real
// `xray -test` when the binary is available.

func TestLegalStreamCombo(t *testing.T) {
	legal := [][3]string{
		{"vless", "tcp", "reality"},
		{"vless", "ws", "tls"},
		{"vless", "grpc", "reality"},
		{"vless", "xhttp", "reality"},
		{"vless", "xhttp", "tls"},
		{"trojan", "tcp", "reality"},
		{"trojan", "tcp", "tls"},
		{"trojan", "grpc", "reality"},
		{"vmess", "tcp", ""},
		{"vmess", "ws", ""},
		{"vmess", "tcp", "tls"},
		{"shadowsocks", "tcp", ""},
		{"hysteria2", "hysteria", "tls"},
		{"socks5", "tcp", ""},
	}
	for _, c := range legal {
		if !LegalStreamCombo(c[0], c[1], c[2]) {
			t.Errorf("LegalStreamCombo(%q, %q, %q) = false, want true", c[0], c[1], c[2])
		}
	}
	illegal := [][3]string{
		{"vless", "ws", "reality"},
		{"vless", "grpc", "tls"},
		{"vless", "tcp", "tls"},
		{"vless", "xhttp", ""},
		{"vless", "h2", "tls"},
		{"trojan", "ws", "tls"},
		{"trojan", "ws", "reality"},
		{"trojan", "grpc", "tls"},
		{"trojan", "xhttp", "reality"},
		{"vmess", "ws", "tls"},
		{"vmess", "grpc", "reality"},
		{"vmess", "tcp", "reality"},
		{"shadowsocks", "ws", ""},
		{"hysteria2", "tcp", "tls"},
		{"socks5", "ws", ""},
		{"socks5", "tcp", "tls"},
		{"vless", "tcp", ""},
	}
	for _, c := range illegal {
		if LegalStreamCombo(c[0], c[1], c[2]) {
			t.Errorf("LegalStreamCombo(%q, %q, %q) = true, want false", c[0], c[1], c[2])
		}
	}
	// "none" is accepted as a spelling of plain.
	if !LegalStreamCombo("vmess", "tcp", "none") {
		t.Errorf("LegalStreamCombo(vmess, tcp, none) = false, want true")
	}
}

func TestValidateTransportParams(t *testing.T) {
	good := []struct {
		network string
		tp      TransportParams
	}{
		{"ws", TransportParams{WSPath: "/vless", WSHost: "cdn.example.com"}},
		{"ws", TransportParams{}},
		{"grpc", TransportParams{GRPCServiceName: "grpc"}},
		{"xhttp", TransportParams{XHTTPPath: "/xhttp", XHTTPMode: "stream-one"}},
		{"xhttp", TransportParams{}},
		{"tcp", TransportParams{}},
	}
	for _, g := range good {
		if err := ValidateTransportParams(g.network, g.tp); err != nil {
			t.Errorf("ValidateTransportParams(%q, %+v) = %v, want nil", g.network, g.tp, err)
		}
	}
	bad := []struct {
		network string
		tp      TransportParams
	}{
		{"ws", TransportParams{WSPath: "no-slash"}},
		{"ws", TransportParams{WSPath: "/a b"}},
		{"ws", TransportParams{GRPCServiceName: "grpc"}},
		{"grpc", TransportParams{}},
		{"grpc", TransportParams{GRPCServiceName: "has space"}},
		{"grpc", TransportParams{GRPCServiceName: "a/b"}},
		{"grpc", TransportParams{GRPCServiceName: strings.Repeat("x", 129)}},
		{"grpc", TransportParams{WSPath: "/ws"}},
		{"xhttp", TransportParams{XHTTPPath: "no-slash"}},
		{"xhttp", TransportParams{XHTTPMode: "chunked"}},
		{"xhttp", TransportParams{GRPCServiceName: "grpc"}},
		{"tcp", TransportParams{WSPath: "/ws"}},
		{"tcp", TransportParams{XHTTPMode: "auto"}},
	}
	for _, b := range bad {
		if err := ValidateTransportParams(b.network, b.tp); err == nil {
			t.Errorf("ValidateTransportParams(%q, %+v) = nil, want error", b.network, b.tp)
		}
	}
	if err := ValidateXHTTPMode("stream-up"); err != nil {
		t.Errorf("ValidateXHTTPMode(stream-up) = %v", err)
	}
	if err := ValidateGRPCServiceName("/custom/method"); err != nil {
		t.Errorf("ValidateGRPCServiceName(/custom/method) = %v", err)
	}
}

func testStreamReality(t *testing.T) RealityParams {
	t.Helper()
	priv, pub := testRealityKeys(t)
	return RealityParams{
		Dest: "www.example.com:443", ServerNames: []string{"www.example.com"},
		PrivateKey: priv, PublicKey: pub, ShortID: "a1b2c3d4", Fingerprint: "chrome",
	}
}

// streamOf parses a generated config and returns its inbound's
// streamSettings as a generic map.
func streamOf(t *testing.T, cfg []byte) map[string]any {
	t.Helper()
	var parsed struct {
		Inbounds []struct {
			StreamSettings map[string]any `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(parsed.Inbounds) != 1 {
		t.Fatalf("inbounds = %d, want 1", len(parsed.Inbounds))
	}
	return parsed.Inbounds[0].StreamSettings
}

func TestGenerateVLESSStreamCombos(t *testing.T) {
	uid := "11111111-2222-3333-4444-555555555555"
	certFile, keyFile := testSelfSignedCert(t)
	tls := TLSSpec{ServerName: "panel.example.com", CertFile: certFile, KeyFile: keyFile}

	cases := []struct {
		name     string
		network  string
		security string
		tp       TransportParams
		check    func(t *testing.T, stream map[string]any)
	}{
		{"ws+tls", "ws", "tls", TransportParams{WSPath: "/vless", WSHost: "cdn.example.com"}, func(t *testing.T, s map[string]any) {
			ws := s["wsSettings"].(map[string]any)
			if ws["path"] != "/vless" || ws["host"] != "cdn.example.com" {
				t.Fatalf("wsSettings = %v", ws)
			}
			if _, ok := s["tlsSettings"]; !ok {
				t.Fatalf("no tlsSettings")
			}
		}},
		{"grpc+reality", "grpc", "reality", TransportParams{GRPCServiceName: "grpc"}, func(t *testing.T, s map[string]any) {
			grpc := s["grpcSettings"].(map[string]any)
			if grpc["serviceName"] != "grpc" {
				t.Fatalf("grpcSettings = %v", grpc)
			}
			if _, ok := s["realitySettings"]; !ok {
				t.Fatalf("no realitySettings")
			}
		}},
		{"xhttp+reality", "xhttp", "reality", TransportParams{XHTTPPath: "/xhttp", XHTTPMode: "stream-one"}, func(t *testing.T, s map[string]any) {
			xh := s["xhttpSettings"].(map[string]any)
			if xh["path"] != "/xhttp" || xh["mode"] != "stream-one" {
				t.Fatalf("xhttpSettings = %v", xh)
			}
		}},
		{"xhttp+tls", "xhttp", "tls", TransportParams{XHTTPPath: "/xhttp", XHTTPMode: "auto"}, func(t *testing.T, s map[string]any) {
			xh := s["xhttpSettings"].(map[string]any)
			if xh["path"] != "/xhttp" || xh["mode"] != "auto" {
				t.Fatalf("xhttpSettings = %v", xh)
			}
			if _, ok := s["tlsSettings"]; !ok {
				t.Fatalf("no tlsSettings")
			}
		}},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := GenerateVLESSStream(VLESSStreamSpec{
				Port: 24460 + i, Clients: []ClientEntry{{ID: uid}},
				Network: tc.network, Security: tc.security,
				Reality: testStreamReality(t), TLS: tls, Transport: tc.tp,
			})
			if err != nil {
				t.Fatalf("GenerateVLESSStream: %v", err)
			}
			stream := streamOf(t, cfg)
			if stream["network"] != tc.network || stream["security"] != tc.security {
				t.Fatalf("stream = %v/%v, want %s/%s", stream["network"], stream["security"], tc.network, tc.security)
			}
			tc.check(t, stream)
			if err := TestConfig(xrayBin(t), cfg); err != nil {
				t.Fatalf("xray -test: %v", err)
			}
		})
	}

	// A Vision flow on a non-TCP+REALITY combo is rejected in the
	// generator — `xray -test` alone accepts it, so the check must
	// live here (ADR-019 §3).
	if _, err := GenerateVLESSStream(VLESSStreamSpec{
		Port: 24470, Clients: []ClientEntry{{ID: uid, Flow: "xtls-rprx-vision"}},
		Network: "grpc", Security: "reality", Reality: testStreamReality(t),
		Transport: TransportParams{GRPCServiceName: "grpc"},
	}); err == nil {
		t.Fatalf("flow on grpc+reality: want error, got nil")
	}
	// Illegal combos are rejected before any config is built.
	for _, illegal := range [][2]string{{"ws", "reality"}, {"grpc", "tls"}, {"tcp", "tls"}} {
		if _, err := GenerateVLESSStream(VLESSStreamSpec{
			Port: 24471, Clients: []ClientEntry{{ID: uid}},
			Network: illegal[0], Security: illegal[1], Reality: testStreamReality(t), TLS: tls,
			Transport: TransportParams{WSPath: "/vless", GRPCServiceName: "grpc"},
		}); err == nil {
			t.Fatalf("vless %s+%s: want error, got nil", illegal[0], illegal[1])
		}
	}
}

func TestGenerateTrojanStreamGRPC(t *testing.T) {
	cfg, err := GenerateTrojanStream(TrojanStreamSpec{
		Port: 24472, Clients: []TrojanClientEntry{{Password: "TestTrojanPassword22"}},
		Network: "grpc", Security: "reality", Reality: testStreamReality(t),
		Transport: TransportParams{GRPCServiceName: "trojan-grpc"},
	})
	if err != nil {
		t.Fatalf("GenerateTrojanStream: %v", err)
	}
	stream := streamOf(t, cfg)
	grpc := stream["grpcSettings"].(map[string]any)
	if grpc["serviceName"] != "trojan-grpc" {
		t.Fatalf("grpcSettings = %v", grpc)
	}
	if err := TestConfig(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
	// Trojan over WS is legal Xray but not offered (ADR-019 §2).
	if _, err := GenerateTrojanStream(TrojanStreamSpec{
		Port: 24472, Clients: []TrojanClientEntry{{Password: "TestTrojanPassword22"}},
		Network: "ws", Security: "tls", Transport: TransportParams{WSPath: "/trojan"},
	}); err == nil {
		t.Fatalf("trojan ws+tls: want error, got nil")
	}
}

func TestGenerateVMessTLS(t *testing.T) {
	certFile, keyFile := testSelfSignedCert(t)
	cfg, err := GenerateVMess(VMessSpec{
		Port: 24473, Clients: []VMessClientEntry{{ID: "11111111-2222-3333-4444-555555555555"}},
		Network: "tcp", Security: "tls",
		TLS: TLSSpec{ServerName: "panel.example.com", CertFile: certFile, KeyFile: keyFile},
	})
	if err != nil {
		t.Fatalf("GenerateVMess tls: %v", err)
	}
	stream := streamOf(t, cfg)
	if stream["network"] != "tcp" || stream["security"] != "tls" {
		t.Fatalf("stream = %v/%v, want tcp/tls", stream["network"], stream["security"])
	}
	if _, ok := stream["tlsSettings"]; !ok {
		t.Fatalf("no tlsSettings")
	}
	if err := TestConfig(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
	// VMess + WS + TLS is legal Xray but not offered (ADR-019 §2).
	if _, err := GenerateVMess(VMessSpec{
		Port: 24473, Clients: []VMessClientEntry{{ID: "11111111-2222-3333-4444-555555555555"}},
		Network: "ws", Security: "tls",
		TLS: TLSSpec{ServerName: "panel.example.com", CertFile: certFile, KeyFile: keyFile},
	}); err == nil {
		t.Fatalf("vmess ws+tls: want error, got nil")
	}
	// TLS without certificate paths is rejected at validation.
	if _, err := GenerateVMess(VMessSpec{
		Port: 24473, Clients: []VMessClientEntry{{ID: "11111111-2222-3333-4444-555555555555"}},
		Network: "tcp", Security: "tls", TLS: TLSSpec{ServerName: "panel.example.com"},
	}); err == nil {
		t.Fatalf("vmess tls without certs: want error, got nil")
	}
}

func TestGenerateSocks(t *testing.T) {
	cfg, err := GenerateSocks(SocksSpec{
		Port: 24474, Accounts: []SocksAccount{{User: "alice", Password: "TestSocksPassword22"}},
	})
	if err != nil {
		t.Fatalf("GenerateSocks: %v", err)
	}
	var parsed struct {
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
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	in := parsed.Inbounds[0]
	if in.Protocol != "socks" || in.Settings.Auth != "password" || !in.Settings.UDP {
		t.Fatalf("socks inbound = %+v", in)
	}
	if len(in.Settings.Accounts) != 1 || in.Settings.Accounts[0].User != "alice" {
		t.Fatalf("accounts = %+v", in.Settings.Accounts)
	}
	if in.StreamSettings != nil {
		t.Fatalf("socks must have no streamSettings, got %v", in.StreamSettings)
	}
	if err := ValidateStructural(cfg); err != nil {
		t.Fatalf("ValidateStructural: %v", err)
	}
	if err := TestConfig(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
	// Duplicate usernames and empty passwords are rejected.
	for _, bad := range []SocksSpec{
		{Port: 24474, Accounts: []SocksAccount{{User: "alice", Password: "x"}, {User: "alice", Password: "y"}}},
		{Port: 24474, Accounts: []SocksAccount{{User: "alice", Password: ""}}},
		{Port: 24474, Accounts: []SocksAccount{{User: "", Password: "x"}}},
		{Port: 24474, Accounts: nil},
	} {
		if _, err := GenerateSocks(bad); err == nil {
			t.Fatalf("GenerateSocks(%+v): want error, got nil", bad)
		}
	}
}

func TestBuildSimpleTransports(t *testing.T) {
	priv, pub := testRealityKeys(t)
	keys := RealityKeypair{PrivateKey: priv, PublicKey: pub}

	// VLESS + WS + TLS: no dest, no keypair — TLS carries the panel
	// domain's certificate, distributed by the desired builder.
	settings, stream, err := BuildSimpleVLESSWS("/vless", "cdn.example.com")
	if err != nil {
		t.Fatalf("BuildSimpleVLESSWS: %v", err)
	}
	var s struct {
		Network  string `json:"network"`
		Security string `json:"security"`
		WS       struct {
			Path string `json:"path"`
			Host string `json:"host"`
		} `json:"wsSettings"`
	}
	if err := json.Unmarshal(stream, &s); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if s.Network != "ws" || s.Security != "tls" || s.WS.Path != "/vless" || s.WS.Host != "cdn.example.com" {
		t.Fatalf("ws stream = %+v", s)
	}
	_ = settings

	// VLESS + gRPC + REALITY: default service name when blank.
	_, stream, err = BuildSimpleVLESSGRPC("www.example.com", "chrome", keys, "a1b2c3d4", "", "")
	if err != nil {
		t.Fatalf("BuildSimpleVLESSGRPC: %v", err)
	}
	var g struct {
		Network  string `json:"network"`
		Security string `json:"security"`
		GRPC     struct {
			ServiceName string `json:"serviceName"`
		} `json:"grpcSettings"`
	}
	if err := json.Unmarshal(stream, &g); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if g.Network != "grpc" || g.Security != "reality" || g.GRPC.ServiceName != "grpc" {
		t.Fatalf("grpc stream = %+v", g)
	}

	// VLESS + XHTTP + REALITY and + TLS: defaults apply.
	for _, security := range []string{"reality", "tls"} {
		_, stream, err = BuildSimpleVLESSXHTTP(security, "www.example.com", "chrome", keys, "a1b2c3d4", "", "", "", "")
		if err != nil {
			t.Fatalf("BuildSimpleVLESSXHTTP(%s): %v", security, err)
		}
		var x struct {
			Network  string `json:"network"`
			Security string `json:"security"`
			XHTTP    struct {
				Path string `json:"path"`
				Mode string `json:"mode"`
			} `json:"xhttpSettings"`
		}
		if err := json.Unmarshal(stream, &x); err != nil {
			t.Fatalf("unmarshal stream: %v", err)
		}
		if x.Network != "xhttp" || x.Security != security || x.XHTTP.Path != "/xhttp" || x.XHTTP.Mode != "auto" {
			t.Fatalf("xhttp stream (%s) = %+v", security, x)
		}
	}

	// Trojan + gRPC + REALITY.
	_, stream, err = BuildSimpleTrojanGRPC("www.example.com", "chrome", keys, "a1b2c3d4", "trojan-grpc", "")
	if err != nil {
		t.Fatalf("BuildSimpleTrojanGRPC: %v", err)
	}
	if err := json.Unmarshal(stream, &g); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if g.Network != "grpc" || g.Security != "reality" || g.GRPC.ServiceName != "trojan-grpc" {
		t.Fatalf("trojan grpc stream = %+v", g)
	}

	// VMess + TCP + TLS: stream carries security tls and the panel
	// domain as serverName, no certificate paths (the desired
	// builder injects them — ADR-014 §4).
	_, stream, err = BuildSimpleVMessTLS()
	if err != nil {
		t.Fatalf("BuildSimpleVMessTLS: %v", err)
	}
	var v struct {
		Network  string `json:"network"`
		Security string `json:"security"`
		TLS      struct {
			ServerName string `json:"serverName"`
		} `json:"tlsSettings"`
	}
	if err := json.Unmarshal(stream, &v); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if v.Network != "tcp" || v.Security != "tls" || v.TLS.ServerName != "" {
		t.Fatalf("vmess tls stream = %+v (serverName must be empty = panel domain)", v)
	}

	// SOCKS5: no security, no stream transport — just the account
	// template.
	_, stream, err = BuildSimpleSocks()
	if err != nil {
		t.Fatalf("BuildSimpleSocks: %v", err)
	}
	var so struct {
		Network  string `json:"network"`
		Security string `json:"security"`
	}
	if err := json.Unmarshal(stream, &so); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if so.Network != "tcp" || so.Security != "" {
		t.Fatalf("socks stream = %+v", so)
	}
}
