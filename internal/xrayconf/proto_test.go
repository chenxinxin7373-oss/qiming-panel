package xrayconf

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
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

// testSelfSignedCert writes a self-signed certificate + key for
// "panel.example.com" into t.TempDir and returns their paths, so
// `xray -test` can actually load the TLS inbounds (ADR-014 §4).
// The key is generated fresh per test and never leaves the temp dir.
func testSelfSignedCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "panel.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"panel.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	dir := t.TempDir()
	certFile = filepath.Join(dir, "test.crt")
	keyFile = filepath.Join(dir, "test.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile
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

// TestGenerateVMess pins the VMess generator for both transports
// (ADR-014 §2): TCP and WS (path + Host header), alterId 0,
// aes-128-gcm by default, and the real `xray -test` for both.
func TestGenerateVMess(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		path    string
		host    string
	}{
		{"tcp", "tcp", "", ""},
		{"ws", "ws", "/vmess", "cdn.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := GenerateVMess(VMessSpec{
				Port: 8444, Clients: []VMessClientEntry{{ID: "11111111-2222-3333-4444-555555555555"}},
				Network: tc.network, WSPath: tc.path, WSHost: tc.host,
			})
			if err != nil {
				t.Fatalf("GenerateVMess: %v", err)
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
							ID       string `json:"id"`
							AlterID  int    `json:"alterId"`
							Security string `json:"security"`
						} `json:"clients"`
					} `json:"settings"`
					StreamSettings struct {
						Network string `json:"network"`
						WS      struct {
							Path    string `json:"path"`
							Headers struct {
								Host string `json:"Host"`
							} `json:"headers"`
						} `json:"wsSettings"`
					} `json:"streamSettings"`
				} `json:"inbounds"`
			}
			if err := json.Unmarshal(cfg, &parsed); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			in := parsed.Inbounds[0]
			if in.Protocol != "vmess" || in.Port != 8444 {
				t.Fatalf("inbound = %s:%d, want vmess:8444", in.Protocol, in.Port)
			}
			if len(in.Settings.Clients) != 1 || in.Settings.Clients[0].AlterID != 0 ||
				in.Settings.Clients[0].Security != "aes-128-gcm" {
				t.Fatalf("clients = %+v", in.Settings.Clients)
			}
			if in.StreamSettings.Network != tc.network {
				t.Fatalf("network = %q, want %q", in.StreamSettings.Network, tc.network)
			}
			if tc.network == "ws" && (in.StreamSettings.WS.Path != "/vmess" || in.StreamSettings.WS.Headers.Host != "cdn.example.com") {
				t.Fatalf("ws = %+v", in.StreamSettings.WS)
			}
			if err := TestConfig(xrayBin(t), cfg); err != nil {
				t.Fatalf("xray -test: %v", err)
			}
		})
	}
	// A WS inbound with no path gets the generator default "/" —
	// the same default the simple-mode form applies (ADR-014 §2).
	cfg, err := GenerateVMess(VMessSpec{
		Port: 8444, Clients: []VMessClientEntry{{ID: "11111111-2222-3333-4444-555555555555"}},
		Network: "ws",
	})
	if err != nil {
		t.Fatalf("GenerateVMess ws default path: %v", err)
	}
	var parsed struct {
		Inbounds []struct {
			StreamSettings struct {
				WS struct {
					Path string `json:"path"`
				} `json:"wsSettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if parsed.Inbounds[0].StreamSettings.WS.Path != "/" {
		t.Fatalf("ws default path = %q, want /", parsed.Inbounds[0].StreamSettings.WS.Path)
	}
}

func TestGenerateVMessRejects(t *testing.T) {
	good := VMessSpec{
		Port: 8444, Clients: []VMessClientEntry{{ID: "11111111-2222-3333-4444-555555555555"}},
		Network: "tcp",
	}
	for _, tc := range []struct {
		name string
		mut  func(*VMessSpec)
	}{
		{"no clients", func(s *VMessSpec) { s.Clients = nil }},
		{"bad uuid", func(s *VMessSpec) { s.Clients[0].ID = "not-a-uuid" }},
		{"bad cipher", func(s *VMessSpec) { s.Cipher = "rc4" }},
		{"bad network", func(s *VMessSpec) { s.Network = "grpc" }},
	} {
		spec := good
		spec.Clients = append([]VMessClientEntry(nil), good.Clients...)
		tc.mut(&spec)
		if _, err := GenerateVMess(spec); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

// TestGenerateHysteria2 pins the Hysteria2 generator (ADR-014 §3):
// the Xray protocol is "hysteria" with version 2, the stream network
// is "hysteria" over TLS with alpn h3, clients authenticate by
// password (the "auth" field), and the real `xray -test` passes.
func TestGenerateHysteria2(t *testing.T) {
	certFile, keyFile := testSelfSignedCert(t)
	cfg, err := GenerateHysteria2(Hysteria2Spec{
		Port: 8446, Clients: []Hysteria2ClientEntry{{Password: "TestHysteria2Password22"}},
		TLS: TLSSpec{ServerName: "panel.example.com", CertFile: certFile, KeyFile: keyFile},
	})
	if err != nil {
		t.Fatalf("GenerateHysteria2: %v", err)
	}
	if err := ValidateStructural(cfg); err != nil {
		t.Fatalf("ValidateStructural: %v", err)
	}
	var parsed struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Port     int    `json:"port"`
			Settings struct {
				Version int `json:"version"`
				Clients []struct {
					Auth string `json:"auth"`
				} `json:"clients"`
			} `json:"settings"`
			StreamSettings struct {
				Network  string `json:"network"`
				Security string `json:"security"`
				TLS      struct {
					ServerName string   `json:"serverName"`
					ALPN       []string `json:"alpn"`
					Cert       []struct {
						CertFile string `json:"certificateFile"`
						KeyFile  string `json:"keyFile"`
					} `json:"certificates"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	in := parsed.Inbounds[0]
	if in.Protocol != "hysteria" || in.Port != 8446 {
		t.Fatalf("inbound = %s:%d, want hysteria:8446", in.Protocol, in.Port)
	}
	if in.Settings.Version != 2 || len(in.Settings.Clients) != 1 ||
		in.Settings.Clients[0].Auth != "TestHysteria2Password22" {
		t.Fatalf("settings = %+v", in.Settings)
	}
	if in.StreamSettings.Network != "hysteria" || in.StreamSettings.Security != "tls" ||
		in.StreamSettings.TLS.ServerName != "panel.example.com" ||
		len(in.StreamSettings.TLS.ALPN) != 1 || in.StreamSettings.TLS.ALPN[0] != "h3" {
		t.Fatalf("stream = %+v", in.StreamSettings)
	}
	if len(in.StreamSettings.TLS.Cert) != 1 || in.StreamSettings.TLS.Cert[0].CertFile != certFile {
		t.Fatalf("certificates = %+v", in.StreamSettings.TLS.Cert)
	}
	if err := TestConfig(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
	// A relative certificate path is emitted unchanged into the
	// desired config — that is the remote-Agent form (ADR-014 §4):
	// the Agent resolves it against its own config dir before
	// `xray -test`, so the generator must not reject it. No
	// `xray -test` here: the file genuinely does not exist locally.
	rel, err := GenerateHysteria2(Hysteria2Spec{
		Port: 8446, Clients: []Hysteria2ClientEntry{{Password: "TestHysteria2Password22"}},
		TLS: TLSSpec{ServerName: "panel.example.com", CertFile: "certs/panel.example.com.crt", KeyFile: "certs/panel.example.com.key"},
	})
	if err != nil {
		t.Fatalf("GenerateHysteria2 relative paths: %v", err)
	}
	var relParsed struct {
		Inbounds []struct {
			StreamSettings struct {
				TLS struct {
					Cert []struct {
						CertFile string `json:"certificateFile"`
						KeyFile  string `json:"keyFile"`
					} `json:"certificates"`
				} `json:"tlsSettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(rel, &relParsed); err != nil {
		t.Fatalf("unmarshal relative config: %v", err)
	}
	got := relParsed.Inbounds[0].StreamSettings.TLS.Cert
	if len(got) != 1 || got[0].CertFile != "certs/panel.example.com.crt" || got[0].KeyFile != "certs/panel.example.com.key" {
		t.Fatalf("relative cert paths not emitted: %+v", got)
	}
}

func TestGenerateHysteria2Rejects(t *testing.T) {
	good := Hysteria2Spec{
		Port: 8446, Clients: []Hysteria2ClientEntry{{Password: "TestHysteria2Password22"}},
		TLS: TLSSpec{ServerName: "panel.example.com", CertFile: "/tmp/test.crt", KeyFile: "/tmp/test.key"},
	}
	for _, tc := range []struct {
		name string
		mut  func(*Hysteria2Spec)
	}{
		{"no clients", func(s *Hysteria2Spec) { s.Clients = nil }},
		{"empty password", func(s *Hysteria2Spec) { s.Clients[0].Password = "" }},
		{"no cert file", func(s *Hysteria2Spec) { s.TLS.CertFile = "" }},
		{"no server name", func(s *Hysteria2Spec) { s.TLS.ServerName = "" }},
	} {
		spec := good
		spec.Clients = append([]Hysteria2ClientEntry(nil), good.Clients...)
		tc.mut(&spec)
		if _, err := GenerateHysteria2(spec); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

// TestGenerateTrojanTLS pins the Trojan + TLS generator (ADR-014
// §4): plain TLS on the panel domain's certificate, no REALITY
// fields anywhere, and the real `xray -test` passes.
func TestGenerateTrojanTLS(t *testing.T) {
	certFile, keyFile := testSelfSignedCert(t)
	cfg, err := GenerateTrojanTLS(TrojanTLSSpec{
		Port: 8447, Clients: []TrojanClientEntry{{Password: "TestTrojanTLSPassword22"}},
		TLS: TLSSpec{ServerName: "panel.example.com", CertFile: certFile, KeyFile: keyFile},
	})
	if err != nil {
		t.Fatalf("GenerateTrojanTLS: %v", err)
	}
	if err := ValidateStructural(cfg); err != nil {
		t.Fatalf("ValidateStructural: %v", err)
	}
	var parsed struct {
		Inbounds []struct {
			Protocol       string `json:"protocol"`
			StreamSettings struct {
				Network  string `json:"network"`
				Security string `json:"security"`
				TLS      struct {
					ServerName string `json:"serverName"`
					Cert       []struct {
						CertFile string `json:"certificateFile"`
					} `json:"certificates"`
				} `json:"tlsSettings"`
				Reality json.RawMessage `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	in := parsed.Inbounds[0]
	if in.Protocol != "trojan" || in.StreamSettings.Security != "tls" ||
		in.StreamSettings.Network != "tcp" || in.StreamSettings.Reality != nil {
		t.Fatalf("stream = %+v", in.StreamSettings)
	}
	if in.StreamSettings.TLS.ServerName != "panel.example.com" ||
		len(in.StreamSettings.TLS.Cert) != 1 {
		t.Fatalf("tls = %+v", in.StreamSettings.TLS)
	}
	if err := TestConfig(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
}

// TestValidateStructuralTUICRejected pins the TUIC blocker (ADR-014
// §5): Xray-core 26.11.9 has no TUIC inbound, so a TUIC config must
// fail structural validation — the day a sidecar exists this test
// changes, not the generator.
func TestValidateStructuralTUICRejected(t *testing.T) {
	tuic := `{"inbounds":[{"port":8448,"protocol":"tuic","settings":{"clients":[{"id":"11111111-2222-3333-4444-555555555555","password":"TestTuicPassword22"}]},"streamSettings":{"network":"udp","security":"tls","tlsSettings":{"serverName":"panel.example.com","alpn":["h3"]}}}]}`
	if err := ValidateStructural([]byte(tuic)); err == nil {
		t.Fatal("tuic must be rejected: Xray-core has no tuic inbound")
	}
}

// TestBuildSimpleVMessAndHysteria2 pins the simple-mode builders
// (ADR-014): VMess defaults to tcp + /vmess + no Host, Hysteria2 to
// TLS with the panel domain filled in later (empty serverName in
// the stored JSON).
func TestBuildSimpleVMessAndHysteria2(t *testing.T) {
	settings, stream, err := BuildSimpleVMess("", "", "")
	if err != nil {
		t.Fatalf("BuildSimpleVMess defaults: %v", err)
	}
	// The simple template carries no clients (membership merges at
	// apply time) and no cipher — the desired builder defaults an
	// empty cipher to aes-128-gcm (ADR-014 §2).
	if string(settings) != `{"clients":[]}` {
		t.Fatalf("settings = %s", settings)
	}
	var st struct {
		Network string `json:"network"`
		WS      struct {
			Path string `json:"path"`
		} `json:"wsSettings"`
	}
	if err := json.Unmarshal(stream, &st); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if st.Network != "tcp" {
		t.Fatalf("default network = %q, want tcp", st.Network)
	}
	settings, stream, err = BuildSimpleVMess("ws", "/custom", "cdn.example.com")
	if err != nil {
		t.Fatalf("BuildSimpleVMess ws: %v", err)
	}
	if err := json.Unmarshal(stream, &st); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if st.Network != "ws" || st.WS.Path != "/custom" {
		t.Fatalf("ws stream = %+v", st)
	}
	if _, _, err := BuildSimpleVMess("grpc", "", ""); err == nil {
		t.Fatal("grpc must be rejected")
	}
	settings, stream, err = BuildSimpleHysteria2()
	if err != nil {
		t.Fatalf("BuildSimpleHysteria2: %v", err)
	}
	var hy struct {
		Network  string `json:"network"`
		Security string `json:"security"`
		TLS      struct {
			ServerName string   `json:"serverName"`
			ALPN       []string `json:"alpn"`
		} `json:"tlsSettings"`
	}
	if err := json.Unmarshal(stream, &hy); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if hy.Network != "hysteria" || hy.Security != "tls" || hy.TLS.ServerName != "" ||
		len(hy.TLS.ALPN) != 1 || hy.TLS.ALPN[0] != "h3" {
		t.Fatalf("hysteria2 stream = %+v", hy)
	}
	if string(settings) != `{"clients":[]}` {
		t.Fatalf("hysteria2 settings = %s", settings)
	}
	settings, stream, err = BuildSimpleTrojanTLS()
	if err != nil {
		t.Fatalf("BuildSimpleTrojanTLS: %v", err)
	}
	if string(settings) != `{"clients":[]}` {
		t.Fatalf("trojan-tls settings = %s", settings)
	}
	var tt struct {
		Network  string `json:"network"`
		Security string `json:"security"`
		TLS      struct {
			ServerName string `json:"serverName"`
		} `json:"tlsSettings"`
	}
	if err := json.Unmarshal(stream, &tt); err != nil {
		t.Fatalf("unmarshal stream: %v", err)
	}
	if tt.Network != "tcp" || tt.Security != "tls" || tt.TLS.ServerName != "" {
		t.Fatalf("trojan-tls stream = %+v", tt)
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
	other := `{"inbounds":[{"port":443,"protocol":"http","settings":{}}]}`
	if err := ValidateStructural([]byte(other)); err == nil {
		t.Fatal("http must be rejected")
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
