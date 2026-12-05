package xrayconf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Protocol-extension tests (v0.2, ADR-009): Trojan + REALITY and
// Shadowsocks generators, SS method/key rules, and the structural
// validation for the new protocols. Every generated config is also
// run through the real `xray -test` when the binary is available
// (skipped otherwise, like testRealityKeys).

func xrayBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("QIMING_TEST_XRAY_BIN")
	if bin == "" {
		bin = filepath.Join("..", "..", ".tools", "xray", "xray")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("xray binary not available at %s", bin)
	}
	return bin
}

func testTrojanSpec(t *testing.T, port int) TrojanSpec {
	t.Helper()
	priv, pub := testRealityKeys(t)
	return TrojanSpec{
		Port:    port,
		Clients: []TrojanClientEntry{{Password: "TestTrojanPassword22"}},
		Reality: RealityParams{
			Dest: "www.example.com:443", ServerNames: []string{"www.example.com"},
			PrivateKey: priv, PublicKey: pub, ShortID: "a1b2c3d4", Fingerprint: "chrome",
		},
	}
}

func TestGenerateTrojanReality(t *testing.T) {
	cfg, err := GenerateTrojanReality(testTrojanSpec(t, 8443))
	if err != nil {
		t.Fatalf("GenerateTrojanReality: %v", err)
	}
	if err := ValidateStructural(cfg); err != nil {
		t.Fatalf("ValidateStructural: %v", err)
	}
	var parsed struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Port     int    `json:"port"`
			Settings struct {
				Clients []struct {
					Password string `json:"password"`
				} `json:"clients"`
			} `json:"settings"`
			StreamSettings struct {
				Security string `json:"security"`
				Reality  struct {
					ShortIDs []string `json:"shortIds"`
				} `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	in := parsed.Inbounds[0]
	if in.Protocol != "trojan" || in.Port != 8443 {
		t.Fatalf("inbound = %s:%d, want trojan:8443", in.Protocol, in.Port)
	}
	if len(in.Settings.Clients) != 1 || in.Settings.Clients[0].Password != "TestTrojanPassword22" {
		t.Fatalf("clients = %+v", in.Settings.Clients)
	}
	if in.StreamSettings.Security != "reality" || len(in.StreamSettings.Reality.ShortIDs) != 1 {
		t.Fatalf("stream = %+v", in.StreamSettings)
	}
	if err := TestConfig(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
}

func TestGenerateTrojanRealityRejects(t *testing.T) {
	good := testTrojanSpec(t, 8443)
	for _, tc := range []struct {
		name string
		mut  func(*TrojanSpec)
	}{
		{"no clients", func(s *TrojanSpec) { s.Clients = nil }},
		{"empty password", func(s *TrojanSpec) { s.Clients[0].Password = "" }},
		{"duplicate password", func(s *TrojanSpec) {
			s.Clients = append(s.Clients, s.Clients[0])
		}},
		{"no shortId", func(s *TrojanSpec) { s.Reality.ShortID = "" }},
		{"no keypair", func(s *TrojanSpec) { s.Reality.PrivateKey, s.Reality.PublicKey = "", "" }},
	} {
		spec := good
		spec.Clients = append([]TrojanClientEntry(nil), good.Clients...)
		tc.mut(&spec)
		if _, err := GenerateTrojanReality(spec); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

func TestGenerateShadowsocksSS2022(t *testing.T) {
	key, err := GenerateSS2022Key("2022-blake3-aes-256-gcm")
	if err != nil {
		t.Fatalf("GenerateSS2022Key: %v", err)
	}
	cfg, err := GenerateShadowsocks(ShadowsocksSpec{
		Port: 8388, Method: "2022-blake3-aes-256-gcm", Password: key,
		Clients: []SSClientEntry{{Password: key}},
	})
	if err != nil {
		t.Fatalf("GenerateShadowsocks: %v", err)
	}
	if err := ValidateStructural(cfg); err != nil {
		t.Fatalf("ValidateStructural: %v", err)
	}
	var parsed struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Method   string `json:"method"`
				Password string `json:"password"`
				Clients  []struct {
					Password string `json:"password"`
					Method   string `json:"method"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	in := parsed.Inbounds[0]
	if in.Protocol != "shadowsocks" || in.Settings.Method != "2022-blake3-aes-256-gcm" {
		t.Fatalf("inbound = %+v", in)
	}
	if in.Settings.Password == "" {
		t.Fatal("ss2022 top-level password missing")
	}
	if in.Settings.Clients[0].Method != "" {
		t.Fatalf("ss2022 client method must be empty, got %q", in.Settings.Clients[0].Method)
	}
	if err := TestConfig(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
}

func TestGenerateShadowsocksLegacy(t *testing.T) {
	for _, method := range []string{"aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "xchacha20-poly1305"} {
		cfg, err := GenerateShadowsocks(ShadowsocksSpec{
			Port: 8389, Method: method,
			Clients: []SSClientEntry{{Password: "TestLegacyPassword22", Method: method}},
		})
		if err != nil {
			t.Fatalf("%s: GenerateShadowsocks: %v", method, err)
		}
		if err := ValidateStructural(cfg); err != nil {
			t.Fatalf("%s: ValidateStructural: %v", method, err)
		}
		var parsed struct {
			Inbounds []struct {
				Settings struct {
					Password string `json:"password"`
					Clients  []struct {
						Method string `json:"method"`
					} `json:"clients"`
				} `json:"settings"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(cfg, &parsed); err != nil {
			t.Fatalf("%s: unmarshal: %v", method, err)
		}
		if parsed.Inbounds[0].Settings.Password != "" {
			t.Fatalf("%s: legacy must not emit a top-level password", method)
		}
		if parsed.Inbounds[0].Settings.Clients[0].Method != method {
			t.Fatalf("%s: client method = %q", method, parsed.Inbounds[0].Settings.Clients[0].Method)
		}
		if err := TestConfig(xrayBin(t), cfg); err != nil {
			t.Fatalf("%s: xray -test: %v", method, err)
		}
	}
}

func TestGenerateShadowsocksRejects(t *testing.T) {
	key256, _ := GenerateSS2022Key("2022-blake3-aes-256-gcm")
	key128, _ := GenerateSS2022Key("2022-blake3-aes-128-gcm")
	for _, tc := range []struct {
		name string
		spec ShadowsocksSpec
	}{
		{"unknown method", ShadowsocksSpec{Port: 8388, Method: "rc4-md5", Clients: []SSClientEntry{{Password: "x"}}}},
		{"chacha2022 multi-user", ShadowsocksSpec{Port: 8388, Method: "2022-blake3-chacha20-poly1305", Password: key256, Clients: []SSClientEntry{{Password: key256}}}},
		{"ss2022 no top password", ShadowsocksSpec{Port: 8388, Method: "2022-blake3-aes-256-gcm", Clients: []SSClientEntry{{Password: key256}}}},
		{"ss2022 wrong key length", ShadowsocksSpec{Port: 8388, Method: "2022-blake3-aes-256-gcm", Password: key128, Clients: []SSClientEntry{{Password: key128}}}},
		{"ss2022 client with method", ShadowsocksSpec{Port: 8388, Method: "2022-blake3-aes-256-gcm", Password: key256, Clients: []SSClientEntry{{Password: key256, Method: "2022-blake3-aes-256-gcm"}}}},
		{"legacy client without method", ShadowsocksSpec{Port: 8388, Method: "aes-256-gcm", Clients: []SSClientEntry{{Password: "TestLegacyPassword22"}}}},
		{"no clients", ShadowsocksSpec{Port: 8388, Method: "aes-256-gcm"}},
	} {
		if _, err := GenerateShadowsocks(tc.spec); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

func TestValidateSSMethodAndKeys(t *testing.T) {
	for _, m := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"} {
		if err := ValidateSSMethod(m); err != nil {
			t.Fatalf("%s: %v", m, err)
		}
	}
	if err := ValidateSSMethod("2022-blake3-chacha20-poly1305"); err == nil {
		t.Fatal("2022-blake3-chacha20-poly1305 must be rejected")
	}
	if err := ValidateSSMethod("rc4-md5"); err == nil {
		t.Fatal("rc4-md5 must be rejected")
	}
	k128, err := GenerateSS2022Key("2022-blake3-aes-128-gcm")
	if err != nil {
		t.Fatalf("key128: %v", err)
	}
	if err := SS2022KeyLen("2022-blake3-aes-128-gcm", k128); err != nil {
		t.Fatalf("key128 length: %v", err)
	}
	if err := SS2022KeyLen("2022-blake3-aes-256-gcm", k128); err == nil {
		t.Fatal("128-bit key must fail the 256-bit length check")
	}
	if p, err := GeneratePassword(22); err != nil || len(p) != 22 {
		t.Fatalf("GeneratePassword: %q %v", p, err)
	}
}

func TestValidateStructuralNewProtocols(t *testing.T) {
	trojan, err := GenerateTrojanReality(testTrojanSpec(t, 8443))
	if err != nil {
		t.Fatalf("trojan gen: %v", err)
	}
	if err := ValidateStructural(trojan); err != nil {
		t.Fatalf("trojan structural: %v", err)
	}
	key, _ := GenerateSS2022Key("2022-blake3-aes-256-gcm")
	ss, err := GenerateShadowsocks(ShadowsocksSpec{
		Port: 8388, Method: "2022-blake3-aes-256-gcm", Password: key,
		Clients: []SSClientEntry{{Password: key}},
	})
	if err != nil {
		t.Fatalf("ss gen: %v", err)
	}
	if err := ValidateStructural(ss); err != nil {
		t.Fatalf("ss structural: %v", err)
	}
	// A trojan inbound without a client password is a half-built
	// config and must be rejected, like a zero-client VLESS inbound.
	bad := `{"inbounds":[{"port":8443,"protocol":"trojan","settings":{"clients":[{"password":""}]}}]}`
	if err := ValidateStructural([]byte(bad)); err == nil {
		t.Fatal("trojan client without password must be rejected")
	}
	// An SS2022 inbound with a per-client method must be rejected.
	badSS := `{"inbounds":[{"port":8388,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-256-gcm","password":"` + key + `","clients":[{"password":"` + key + `","method":"2022-blake3-aes-256-gcm"}]}}]}`
	if err := ValidateStructural([]byte(badSS)); err == nil {
		t.Fatal("ss2022 client with method must be rejected")
	}
	// Anything else is still rejected.
	other := `{"inbounds":[{"port":443,"protocol":"vmess","settings":{"clients":[{"id":"11111111-2222-3333-4444-555555555555"}]}}]}`
	if err := ValidateStructural([]byte(other)); err == nil {
		t.Fatal("vmess must be rejected")
	}
}

func TestBuildSimpleShadowsocks(t *testing.T) {
	settings, stream, err := BuildSimpleShadowsocks("")
	if err != nil {
		t.Fatalf("default method: %v", err)
	}
	var s struct {
		Method   string `json:"method"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(settings, &s); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if s.Method != DefaultSSMethod || s.Password == "" {
		t.Fatalf("settings = %+v", s)
	}
	if err := SS2022KeyLen(s.Method, s.Password); err != nil {
		t.Fatalf("server key length: %v", err)
	}
	var st struct {
		Network  string `json:"network"`
		Security string `json:"security"`
	}
	if err := json.Unmarshal(stream, &st); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if st.Network != "tcp" || st.Security != "" {
		t.Fatalf("stream = %+v", st)
	}
	if _, _, err := BuildSimpleShadowsocks("2022-blake3-chacha20-poly1305"); err == nil {
		t.Fatal("chacha2022 must be rejected in simple mode")
	}
	legacy, _, err := BuildSimpleShadowsocks("aes-256-gcm")
	if err != nil {
		t.Fatalf("legacy: %v", err)
	}
	var ls struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(legacy, &ls); err != nil {
		t.Fatalf("unmarshal legacy: %v", err)
	}
	if ls.Password != "" {
		t.Fatal("legacy must not carry a top-level password")
	}
}
