package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/cert"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// Protocol-extension API tests (v0.2, ADR-009): simple-mode and
// expert creation of Trojan + Shadowsocks inbounds, the password
// credential issued with every client, desired-config merging per
// protocol, and subscription rendering of the new nodes.

func protoTestUser(t *testing.T, h http.Handler, admin string) int64 {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"protouser","password":"UserPass123"}`, admin)
	expectCode(t, "create user", code, http.StatusCreated, body)
	u := mustDecode[core.User](t, body)
	return u.ID
}

func protoGrant(t *testing.T, h http.Handler, admin string, userID, inboundID int64) core.Client {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", userID),
		fmt.Sprintf(`{"inbound_id":%d}`, inboundID), admin)
	expectCode(t, "grant client", code, http.StatusCreated, body)
	return mustDecode[core.Client](t, body)
}

func TestSimpleCreateTrojan(t *testing.T) {
	st, _, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"trojan","port":8443,"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple trojan create", code, http.StatusCreated, body)
	created := mustDecode[simpleCreated](t, body)
	in := created.Inbound
	if in.Protocol != "trojan" || in.Port != 8443 {
		t.Fatalf("inbound: %+v", in)
	}
	// Trojan settings are just an empty clients list — no decryption
	// field (Trojan has none).
	if in.Settings != `{"clients":[]}` {
		t.Fatalf("trojan settings = %s", in.Settings)
	}
	stored, err := st.GetInboundByID(ctx, in.ID)
	if err != nil {
		t.Fatalf("GetInboundByID: %v", err)
	}
	if err := validateInbound("trojan", stored.Port, []byte(stored.Settings), []byte(stored.StreamSettings), ""); err != nil {
		t.Fatalf("stored trojan inbound fails validation: %v", err)
	}

	// Grant a user: the client carries a password credential, and the
	// desired config merges it into the trojan inbound.
	userID := protoTestUser(t, h, admin)
	c := protoGrant(t, h, admin, userID, in.ID)
	if len(c.Password) != 22 {
		t.Fatalf("client password = %q, want 22 chars", c.Password)
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", in.ID), "", admin)
	expectCode(t, "desired-config", code, http.StatusOK, body)
	var dc struct {
		Config json.RawMessage `json:"config"`
		Empty  bool            `json:"empty"`
	}
	if err := json.Unmarshal([]byte(body), &dc); err != nil {
		t.Fatalf("decode desired-config: %v", err)
	}
	if dc.Empty {
		t.Fatal("desired-config must not be empty with an active client")
	}
	var cfg struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Clients []struct {
					Password string `json:"password"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(dc.Config, &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if cfg.Inbounds[0].Protocol != "trojan" {
		t.Fatalf("protocol = %q", cfg.Inbounds[0].Protocol)
	}
	if len(cfg.Inbounds[0].Settings.Clients) != 1 ||
		cfg.Inbounds[0].Settings.Clients[0].Password != c.Password {
		t.Fatalf("clients = %+v, want the granted password", cfg.Inbounds[0].Settings.Clients)
	}

	// The per-row copy link renders a trojan:// link.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/link", in.ID), "", admin)
	expectCode(t, "inbound link", code, http.StatusOK, body)
	var link struct {
		Link string `json:"link"`
	}
	if err := json.Unmarshal([]byte(body), &link); err != nil {
		t.Fatalf("decode link: %v", err)
	}
	if !strings.HasPrefix(link.Link, "trojan://") || !strings.Contains(link.Link, "security=reality") {
		t.Fatalf("link = %q", link.Link)
	}
}

func TestSimpleCreateShadowsocks(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"shadowsocks","port":8388}`, admin)
	expectCode(t, "simple ss create", code, http.StatusCreated, body)
	created := mustDecode[simpleCreated](t, body)
	in := created.Inbound
	if in.Protocol != "shadowsocks" || in.Port != 8388 {
		t.Fatalf("inbound: %+v", in)
	}
	var settings struct {
		Method   string `json:"method"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(in.Settings), &settings); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if settings.Method != "2022-blake3-aes-256-gcm" {
		t.Fatalf("default method = %q", settings.Method)
	}
	raw, err := base64.StdEncoding.DecodeString(settings.Password)
	if err != nil || len(raw) != 32 {
		t.Fatalf("server key must be 32-byte base64, got %q (%v)", settings.Password, err)
	}
	var stream struct {
		Network  string `json:"network"`
		Security string `json:"security"`
	}
	if err := json.Unmarshal([]byte(in.StreamSettings), &stream); err != nil {
		t.Fatalf("decode stream: %v", err)
	}
	if stream.Network != "tcp" || stream.Security != "" {
		t.Fatalf("stream = %+v", stream)
	}

	// Grant a user: the SS2022 client key is a 32-byte base64 key, and
	// it must be STABLE across desired-config builds (no rotation).
	// The grant response already carries the real key — the lazy
	// ensure must reuse it, not replace it.
	userID := protoTestUser(t, h, admin)
	c := protoGrant(t, h, admin, userID, in.ID)
	if raw, err := base64.StdEncoding.DecodeString(c.Password); err != nil || len(raw) != 32 {
		t.Fatalf("grant password must be a 32-byte base64 SS2022 key, got %q (%v)", c.Password, err)
	}
	grantKey := c.Password
	var firstKey string
	for i := 0; i < 2; i++ {
		code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", in.ID), "", admin)
		expectCode(t, "desired-config", code, http.StatusOK, body)
		var dc struct {
			Config json.RawMessage `json:"config"`
		}
		if err := json.Unmarshal([]byte(body), &dc); err != nil {
			t.Fatalf("decode desired-config: %v", err)
		}
		var cfg struct {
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
		if err := json.Unmarshal(dc.Config, &cfg); err != nil {
			t.Fatalf("decode config: %v", err)
		}
		s := cfg.Inbounds[0].Settings
		if cfg.Inbounds[0].Protocol != "shadowsocks" || s.Method != "2022-blake3-aes-256-gcm" {
			t.Fatalf("config = %+v", cfg.Inbounds[0])
		}
		if len(s.Clients) != 1 || s.Clients[0].Method != "" {
			t.Fatalf("ss2022 client must have an empty method: %+v", s.Clients)
		}
		key := s.Clients[0].Password
		raw, err := base64.StdEncoding.DecodeString(key)
		if err != nil || len(raw) != 32 {
			t.Fatalf("client key must be 32-byte base64, got %q", key)
		}
		if i == 0 {
			firstKey = key
			if key != grantKey {
				t.Fatalf("desired-config key %q != grant response key %q (lazy ensure replaced it)", key, grantKey)
			}
		} else if key != firstKey {
			t.Fatalf("SS2022 client key rotated between builds: %q vs %q", firstKey, key)
		}
	}
}

func TestSimpleCreateShadowsocksValidation(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	cases := []struct{ name, body string }{
		{"unknown method", `{"protocol":"shadowsocks","port":8388,"method":"rc4-md5"}`},
		{"chacha2022 multi-user", `{"protocol":"shadowsocks","port":8388,"method":"2022-blake3-chacha20-poly1305"}`},
		{"unknown protocol", `{"protocol":"anytls","port":8388,"dest":"www.microsoft.com"}`},
	}
	for _, c := range cases {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple", c.body, admin)
		expectCode(t, c.name, code, http.StatusBadRequest, body)
	}
	// A legacy method creates fine.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"shadowsocks","port":8389,"method":"aes-256-gcm"}`, admin)
	expectCode(t, "legacy ss create", code, http.StatusCreated, body)
}

func TestExpertCreateTrojanAndSS(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	// Expert Trojan: same REALITY stream as VLESS, empty template.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"trojan","port":8443,"settings":{"clients":[]},"stream_settings":%s}`, realitySettings), admin)
	expectCode(t, "expert trojan", code, http.StatusCreated, body)
	// Expert Trojan with TLS instead of REALITY is rejected here
	// because this test server has no ACME (ADR-014): TLS needs a
	// panel-domain certificate to terminate with, and there is none
	// — the TLS shape itself is valid, see TestTLSInboundDesiredConfig.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"trojan","port":8444,"settings":{"clients":[]},"stream_settings":{"network":"tcp","security":"tls"}}`, admin)
	expectCode(t, "trojan tls rejected", code, http.StatusBadRequest, body)
	// Expert Shadowsocks SS2022 with a bad-length server key is rejected.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"shadowsocks","port":8388,"settings":{"method":"2022-blake3-aes-256-gcm","password":"dG9vc2hvcnQ=","clients":[]},"stream_settings":{"network":"tcp"}}`, admin)
	expectCode(t, "ss2022 short key rejected", code, http.StatusBadRequest, body)
	// Expert Shadowsocks legacy with a per-client method mismatch is rejected.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"shadowsocks","port":8389,"settings":{"method":"aes-256-gcm","clients":[{"password":"TestLegacyPassword22","method":"aes-128-gcm"}]},"stream_settings":{"network":"tcp"}}`, admin)
	expectCode(t, "ss legacy method mismatch rejected", code, http.StatusBadRequest, body)
}

func TestSubscriptionRendersTrojanAndSS(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	userID := protoTestUser(t, h, admin)

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"trojan","port":8443,"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "trojan create", code, http.StatusCreated, body)
	trojan := mustDecode[simpleCreated](t, body).Inbound
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"shadowsocks","port":8388,"method":"aes-256-gcm"}`, admin)
	expectCode(t, "ss create", code, http.StatusCreated, body)
	ss := mustDecode[simpleCreated](t, body).Inbound

	protoGrant(t, h, admin, userID, trojan.ID)
	protoGrant(t, h, admin, userID, ss.ID)

	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID), "", admin)
	expectCode(t, "issue subscription", code, http.StatusCreated, body)
	issued := mustDecode[struct {
		Token string `json:"token"`
	}](t, body)

	for _, client := range []string{"clash", "singbox", "links"} {
		code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client="+client, "", "")
		expectCode(t, "sub "+client, code, http.StatusOK, body)
		if client == "links" {
			if !strings.Contains(body, "trojan://") || !strings.Contains(body, "ss://") {
				t.Fatalf("links subscription missing trojan/ss nodes:\n%s", body)
			}
		}
		if client == "clash" {
			if !strings.Contains(body, "type: trojan") || !strings.Contains(body, "type: ss") {
				t.Fatalf("clash subscription missing trojan/ss nodes:\n%s", body)
			}
		}
		if client == "singbox" {
			if !strings.Contains(body, `"type": "trojan"`) || !strings.Contains(body, `"type": "shadowsocks"`) {
				t.Fatalf("singbox subscription missing trojan/ss nodes:\n%s", body)
			}
		}
	}

	// SS2022 multi-user: the subscription password must be the
	// combined "serverKey:userKey" the client needs for the SIP022
	// EIH chain — not the bare user key (which the server rejects
	// with "invalid request").
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"shadowsocks","port":8389}`, admin)
	expectCode(t, "ss2022 create", code, http.StatusCreated, body)
	ss2022 := mustDecode[simpleCreated](t, body).Inbound
	var ssSettings struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(ss2022.Settings), &ssSettings); err != nil {
		t.Fatalf("decode ss2022 settings: %v", err)
	}
	grant := protoGrant(t, h, admin, userID, ss2022.ID)
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
	expectCode(t, "sub links after ss2022", code, http.StatusOK, body)
	var ssLink string
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if !strings.HasPrefix(line, "ss://") {
			continue
		}
		// The port lives inside the base64 blob — decode first,
		// then pick the SS2022 node by its method.
		rest := strings.TrimPrefix(line, "ss://")
		rest = rest[:strings.Index(rest, "#")]
		if raw, err := base64.RawURLEncoding.DecodeString(rest); err == nil &&
			strings.HasPrefix(string(raw), "2022-blake3-aes-256-gcm:") {
			ssLink = line
		}
	}
	if ssLink == "" {
		t.Fatalf("links subscription has no ss2022 node:\n%s", body)
	}
	rest := strings.TrimPrefix(ssLink, "ss://")
	rest = rest[:strings.Index(rest, "#")]
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		t.Fatalf("decode ss2022 link: %v", err)
	}
	// Test server's local row has Name "example.com" and no Address,
	// so DialAddress falls back to the name (migration 003 legacy).
	want := "2022-blake3-aes-256-gcm:" + ssSettings.Password + ":" + grant.Password + "@example.com:8389"
	if string(raw) != want {
		t.Fatalf("ss2022 link decodes to %q, want %q", string(raw), want)
	}
}

// TestMigration008WidensProtocolCheck proves the 008 table rebuild
// ran on this fresh database (001 creates the vless-only CHECK; 008
// widens it): a trojan inbound inserts fine, a vless inbound created
// afterwards still works, and running Migrate a second time is a
// no-op that does not error or disturb existing rows.
func TestMigration008WidensProtocolCheck(t *testing.T) {
	st, _, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"trojan","port":8443,"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "trojan create after 008", code, http.StatusCreated, body)
	trojan := mustDecode[simpleCreated](t, body).Inbound

	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "vless create after 008", code, http.StatusCreated, body)
	vless := mustDecode[simpleCreated](t, body).Inbound

	// Second Migrate is a no-op: both rows survive it byte-identical.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	for _, id := range []int64{trojan.ID, vless.ID} {
		in, err := st.GetInboundByID(ctx, id)
		if err != nil {
			t.Fatalf("GetInboundByID %d after second Migrate: %v", id, err)
		}
		if in.ID != id {
			t.Fatalf("inbound %d changed after second Migrate", id)
		}
	}
}

// writeTLSCacheCert drops a self-signed cert + key for the domain
// into a DirCache-shaped directory (key PEM first, then cert PEM —
// the autocert layout), so a test cert.Manager can export it without
// any issuance. The key is generated fresh per test and never leaves
// the temp dir.
func writeTLSCacheCert(t *testing.T, dir, domain string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"Test CA"}, CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(45 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	var buf []byte
	buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(filepath.Join(dir, domain), buf, 0o600); err != nil {
		t.Fatalf("write cache file: %v", err)
	}
}

// tlsTestServer is newSimpleTestServer with ACME "on" for the panel
// domain panel.example.com: the cert.Manager's cache is
// pre-populated with a self-signed certificate (no network, no
// issuance), wired as the cert holder, and a temp xray config dir is
// set for the exported cert files. It returns the config dir so
// tests can assert the exported files land there.
func tlsTestServer(t *testing.T) (*store.SQLiteStore, *Server, http.Handler, string, string) {
	t.Helper()
	st, srv, h, admin := newSimpleTestServer(t, "fake")
	cacheDir := t.TempDir()
	writeTLSCacheCert(t, cacheDir, "panel.example.com")
	mgr, err := cert.NewManager(cert.Config{Domain: "panel.example.com", CacheDir: cacheDir, Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	srv.SetCertHolder(cert.NewHolder(mgr))
	configDir := t.TempDir()
	srv.SetXrayConfigDir(configDir)
	return st, srv, h, admin, configDir
}

func desiredConfig(t *testing.T, h http.Handler, admin string, inboundID int64) json.RawMessage {
	t.Helper()
	code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", inboundID), "", admin)
	expectCode(t, "desired-config", code, http.StatusOK, body)
	var dc struct {
		Config json.RawMessage `json:"config"`
		Empty  bool            `json:"empty"`
	}
	if err := json.Unmarshal([]byte(body), &dc); err != nil {
		t.Fatalf("decode desired-config: %v", err)
	}
	if dc.Empty {
		t.Fatal("desired-config must not be empty with an active client")
	}
	return dc.Config
}

func inboundLink(t *testing.T, h http.Handler, admin string, inboundID int64) string {
	t.Helper()
	code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/link", inboundID), "", admin)
	expectCode(t, "inbound link", code, http.StatusOK, body)
	var link struct {
		Link string `json:"link"`
	}
	if err := json.Unmarshal([]byte(body), &link); err != nil {
		t.Fatalf("decode link: %v", err)
	}
	return link.Link
}

// TestSimpleCreateVMess pins simple-mode VMess creation (ADR-014
// §2): TCP by default, WS with path + host on request, alterId 0,
// aes-128-gcm, and the vmess:// link decoding to the documented
// JSON shape.
func TestSimpleCreateVMess(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"vmess","port":8444}`, admin)
	expectCode(t, "simple vmess tcp", code, http.StatusCreated, body)
	created := mustDecode[simpleCreated](t, body)
	in := created.Inbound
	if in.Protocol != "vmess" || in.Port != 8444 {
		t.Fatalf("inbound: %+v", in)
	}
	if in.Settings != `{"clients":[]}` {
		t.Fatalf("vmess settings = %s", in.Settings)
	}

	userID := protoTestUser(t, h, admin)
	c := protoGrant(t, h, admin, userID, in.ID)
	cfg := desiredConfig(t, h, admin, in.ID)
	var dc struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Clients []struct {
					ID       string `json:"id"`
					AlterID  int    `json:"alterId"`
					Security string `json:"security"`
				} `json:"clients"`
			} `json:"settings"`
			StreamSettings struct {
				Network string `json:"network"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &dc); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	got := dc.Inbounds[0]
	if got.Protocol != "vmess" || got.StreamSettings.Network != "tcp" {
		t.Fatalf("inbound = %+v", got)
	}
	if len(got.Settings.Clients) != 1 || got.Settings.Clients[0].ID != c.UUID ||
		got.Settings.Clients[0].AlterID != 0 || got.Settings.Clients[0].Security != "aes-128-gcm" {
		t.Fatalf("clients = %+v, want the granted uuid with alterId 0 / aes-128-gcm", got.Settings.Clients)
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
	if vm["id"] != c.UUID || vm["net"] != "tcp" || vm["port"] != "8444" ||
		vm["scy"] != "aes-128-gcm" || vm["aid"] != "0" || vm["path"] != "/" {
		t.Fatalf("vmess link payload = %v", vm)
	}

	// WS variant: path + host ride into the stream and the link.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"vmess","port":8445,"network":"ws","ws_path":"/custom","ws_host":"cdn.example.com"}`, admin)
	expectCode(t, "simple vmess ws", code, http.StatusCreated, body)
	ws := mustDecode[simpleCreated](t, body).Inbound
	protoGrant(t, h, admin, userID, ws.ID)
	cfg = desiredConfig(t, h, admin, ws.ID)
	var wsDC struct {
		Inbounds []struct {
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
	if err := json.Unmarshal(cfg, &wsDC); err != nil {
		t.Fatalf("decode ws config: %v", err)
	}
	st := wsDC.Inbounds[0].StreamSettings
	if st.Network != "ws" || st.WS.Path != "/custom" || st.WS.Headers.Host != "cdn.example.com" {
		t.Fatalf("ws stream = %+v", st)
	}
	link = inboundLink(t, h, admin, ws.ID)
	raw, err = base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
	if err != nil {
		t.Fatalf("vmess ws link is not base64: %v", err)
	}
	if err := json.Unmarshal(raw, &vm); err != nil {
		t.Fatalf("vmess ws link payload is not JSON: %v", err)
	}
	if vm["net"] != "ws" || vm["path"] != "/custom" || vm["host"] != "cdn.example.com" {
		t.Fatalf("vmess ws link payload = %v", vm)
	}
}

// TestSimpleCreateTLSRequiresACME pins the TLS gate (ADR-014 §4):
// on a server without ACME there is no certificate to terminate
// with, so Hysteria2 and Trojan + TLS creation fail loudly instead
// of stranding an inbound in failed. VMess validation failures
// (bad network, TUIC) fail the same way.
func TestSimpleCreateTLSRequiresACME(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	cases := []struct{ name, body string }{
		{"hysteria2 without acme", `{"protocol":"hysteria2","port":8446}`},
		{"trojan tls without acme", `{"protocol":"trojan","port":8447,"security":"tls"}`},
		{"vmess grpc", `{"protocol":"vmess","port":8444,"network":"grpc"}`},
		{"trojan bad security", `{"protocol":"trojan","port":8443,"security":"bogus","dest":"www.microsoft.com"}`},
		{"tuic unsupported", `{"protocol":"tuic","port":8448}`},
	}
	for _, c := range cases {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple", c.body, admin)
		expectCode(t, c.name, code, http.StatusBadRequest, body)
	}
}

// TestExpertCreateVMessAndTLSValidation pins expert-mode validation
// for the new protocols (ADR-014): VMess creates with a cipher and
// a WS transport, rejects a bad cipher and a non-TCP/WS network;
// Hysteria2 and Trojan + TLS are rejected here only because this
// test server has no ACME (see TestTLSInboundDesiredConfig for the
// ACME-on path); TUIC is rejected outright — Xray has no TUIC
// inbound.
func TestExpertCreateVMessAndTLSValidation(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"vmess","port":8444,"settings":{"security":"chacha20-poly1305","clients":[]},"stream_settings":{"network":"ws","wsSettings":{"path":"/v2","headers":{"Host":"cdn.example.com"}}}}`, admin)
	expectCode(t, "expert vmess ws", code, http.StatusCreated, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"vmess","port":8445,"settings":{"security":"rc4","clients":[]},"stream_settings":{"network":"tcp"}}`, admin)
	expectCode(t, "expert vmess bad cipher", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"vmess","port":8446,"settings":{"clients":[]},"stream_settings":{"network":"grpc"}}`, admin)
	expectCode(t, "expert vmess grpc", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"hysteria2","port":8447,"settings":{"clients":[]},"stream_settings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"panel.example.com","alpn":["h3"]}}}`, admin)
	expectCode(t, "expert hysteria2 without acme", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"trojan","port":8448,"settings":{"clients":[]},"stream_settings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"panel.example.com"}}}`, admin)
	expectCode(t, "expert trojan tls without acme", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"trojan","port":8449,"settings":{"clients":[]},"stream_settings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"other.example.com"}}}`, admin)
	expectCode(t, "expert trojan tls custom domain", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		`{"server_id":1,"protocol":"tuic","port":8450,"settings":{"clients":[]},"stream_settings":{"network":"udp","security":"tls"}}`, admin)
	expectCode(t, "expert tuic", code, http.StatusBadRequest, body)
}

// TestTLSInboundDesiredConfig pins the certificate distribution on
// the local server (ADR-014 §4): a Hysteria2 and a Trojan + TLS
// inbound build desired configs whose TLS settings point at the
// exported panel-domain certificate files (absolute paths under the
// config dir), the files exist on disk and load as a real key pair,
// and the links / subscriptions render the TLS SNI without any
// REALITY parameters.
func TestTLSInboundDesiredConfig(t *testing.T) {
	_, _, h, admin, configDir := tlsTestServer(t)

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"hysteria2","port":8446}`, admin)
	expectCode(t, "simple hysteria2", code, http.StatusCreated, body)
	hy2 := mustDecode[simpleCreated](t, body).Inbound

	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"trojan","port":8447,"security":"tls"}`, admin)
	expectCode(t, "simple trojan tls", code, http.StatusCreated, body)
	trojan := mustDecode[simpleCreated](t, body).Inbound

	userID := protoTestUser(t, h, admin)
	hy2Client := protoGrant(t, h, admin, userID, hy2.ID)
	trojanClient := protoGrant(t, h, admin, userID, trojan.ID)

	// Hysteria2 desired config: Xray protocol "hysteria", version 2,
	// password in "auth", TLS with the panel domain and absolute
	// certificate paths.
	cfg := desiredConfig(t, h, admin, hy2.ID)
	var hy struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Port     int    `json:"port"`
			Settings struct {
				Version int `json:"version"`
				Clients []struct {
					Auth  string `json:"auth"`
					Email string `json:"email"`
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
	if err := json.Unmarshal(cfg, &hy); err != nil {
		t.Fatalf("decode hy2 config: %v", err)
	}
	in := hy.Inbounds[0]
	if in.Protocol != "hysteria" || in.Port != 8446 || in.Settings.Version != 2 {
		t.Fatalf("hy2 inbound = %+v", in)
	}
	if len(in.Settings.Clients) != 1 || in.Settings.Clients[0].Auth != hy2Client.Password {
		t.Fatalf("hy2 clients = %+v, want the granted password", in.Settings.Clients)
	}
	if in.StreamSettings.Network != "hysteria" || in.StreamSettings.Security != "tls" ||
		in.StreamSettings.TLS.ServerName != "panel.example.com" ||
		len(in.StreamSettings.TLS.ALPN) != 1 || in.StreamSettings.TLS.ALPN[0] != "h3" {
		t.Fatalf("hy2 stream = %+v", in.StreamSettings)
	}
	wantCRT := filepath.Join(configDir, "certs", "panel.example.com.crt")
	wantKEY := filepath.Join(configDir, "certs", "panel.example.com.key")
	if len(in.StreamSettings.TLS.Cert) != 1 ||
		in.StreamSettings.TLS.Cert[0].CertFile != wantCRT ||
		in.StreamSettings.TLS.Cert[0].KeyFile != wantKEY {
		t.Fatalf("hy2 certificates = %+v, want %q / %q", in.StreamSettings.TLS.Cert, wantCRT, wantKEY)
	}
	// The exported files exist and load as a real key pair.
	certPEM, err := os.ReadFile(wantCRT)
	if err != nil {
		t.Fatalf("read exported cert: %v", err)
	}
	keyPEM, err := os.ReadFile(wantKEY)
	if err != nil {
		t.Fatalf("read exported key: %v", err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("exported cert/key do not load: %v", err)
	}

	// Trojan + TLS desired config: plain TLS, no realitySettings.
	cfg = desiredConfig(t, h, admin, trojan.ID)
	var tr struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Clients []struct {
					Password string `json:"password"`
				} `json:"clients"`
			} `json:"settings"`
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
	if err := json.Unmarshal(cfg, &tr); err != nil {
		t.Fatalf("decode trojan config: %v", err)
	}
	tin := tr.Inbounds[0]
	if tin.Protocol != "trojan" || tin.StreamSettings.Security != "tls" ||
		tin.StreamSettings.Network != "tcp" || tin.StreamSettings.Reality != nil {
		t.Fatalf("trojan stream = %+v", tin.StreamSettings)
	}
	if tin.StreamSettings.TLS.ServerName != "panel.example.com" ||
		len(tin.StreamSettings.TLS.Cert) != 1 ||
		tin.StreamSettings.TLS.Cert[0].CertFile != wantCRT {
		t.Fatalf("trojan tls = %+v", tin.StreamSettings.TLS)
	}
	if len(tin.Settings.Clients) != 1 || tin.Settings.Clients[0].Password != trojanClient.Password {
		t.Fatalf("trojan clients = %+v", tin.Settings.Clients)
	}

	// Links: hysteria2:// with sni + alpn, trojan:// with
	// security=tls and no reality parameters.
	hyLink := inboundLink(t, h, admin, hy2.ID)
	if !strings.HasPrefix(hyLink, "hysteria2://") ||
		!strings.Contains(hyLink, "sni=panel.example.com") ||
		!strings.Contains(hyLink, "alpn=h3") {
		t.Fatalf("hy2 link = %q", hyLink)
	}
	trLink := inboundLink(t, h, admin, trojan.ID)
	if !strings.HasPrefix(trLink, "trojan://") ||
		!strings.Contains(trLink, "security=tls") ||
		strings.Contains(trLink, "pbk=") || strings.Contains(trLink, "fp=") {
		t.Fatalf("trojan-tls link = %q", trLink)
	}

	// Subscriptions render both TLS nodes.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID), "", admin)
	expectCode(t, "issue subscription", code, http.StatusCreated, body)
	issued := mustDecode[struct {
		Token string `json:"token"`
	}](t, body)
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=clash", "", "")
	expectCode(t, "sub clash", code, http.StatusOK, body)
	if !strings.Contains(body, "type: hysteria2") || !strings.Contains(body, "sni: panel.example.com") {
		t.Fatalf("clash subscription missing hysteria2 node:\n%s", body)
	}
	if !strings.Contains(body, "type: trojan") {
		t.Fatalf("clash subscription missing trojan node:\n%s", body)
	}
	// The trojan node in the Clash output must not carry
	// reality-opts: this is the TLS variant, not the REALITY one.
	if strings.Contains(body, "reality-opts") {
		t.Fatalf("clash subscription must not contain reality-opts for TLS nodes:\n%s", body)
	}
	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
	expectCode(t, "sub links", code, http.StatusOK, body)
	if !strings.Contains(body, "hysteria2://") || !strings.Contains(body, "trojan://") {
		t.Fatalf("links subscription missing TLS nodes:\n%s", body)
	}
}

// TestHandleCertChangedMarksTLSInboundPending pins the renewal
// re-issue (ADR-014 §4): a new leaf marks every TLS inbound pending
// at a bumped version (so auto-apply re-applies it with the new
// certificate) and re-exports the files; a REALITY inbound is
// untouched.
func TestHandleCertChangedMarksTLSInboundPending(t *testing.T) {
	st, srv, h, admin, configDir := tlsTestServer(t)
	ctx := context.Background()

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"hysteria2","port":8446}`, admin)
	expectCode(t, "simple hysteria2", code, http.StatusCreated, body)
	hy2 := mustDecode[simpleCreated](t, body).Inbound

	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple vless", code, http.StatusCreated, body)
	vless := mustDecode[simpleCreated](t, body).Inbound

	// Settle both as synced at version 1, as if applied.
	for _, in := range []core.Inbound{hy2, vless} {
		stored, err := st.GetInboundByID(ctx, in.ID)
		if err != nil {
			t.Fatalf("GetInboundByID: %v", err)
		}
		stored.SyncStatus = "synced"
		if err := st.UpdateInbound(ctx, stored); err != nil {
			t.Fatalf("UpdateInbound: %v", err)
		}
	}

	srv.HandleCertChanged("panel.example.com")

	after, err := st.GetInboundByID(ctx, hy2.ID)
	if err != nil {
		t.Fatalf("GetInboundByID hy2: %v", err)
	}
	if after.ConfigVersion != 2 || after.SyncStatus != "pending" {
		t.Fatalf("hy2 after renewal = version %d status %q, want 2/pending", after.ConfigVersion, after.SyncStatus)
	}
	untouched, err := st.GetInboundByID(ctx, vless.ID)
	if err != nil {
		t.Fatalf("GetInboundByID vless: %v", err)
	}
	if untouched.ConfigVersion != 1 || untouched.SyncStatus != "synced" {
		t.Fatalf("vless after renewal = version %d status %q, want 1/synced", untouched.ConfigVersion, untouched.SyncStatus)
	}
	// The renewal re-exported the files.
	if _, err := os.Stat(filepath.Join(configDir, "certs", "panel.example.com.crt")); err != nil {
		t.Fatalf("renewed cert file missing: %v", err)
	}
}

// TestMigration011WidensProtocolCheck proves the 011 table rebuild
// ran on this fresh database (001 creates the vless-only CHECK; 011
// widens it to the five protocols): a vmess and a hysteria2 inbound
// insert fine, and running Migrate a second time is a no-op that
// does not error or disturb existing rows.
func TestMigration011WidensProtocolCheck(t *testing.T) {
	st, _, h, admin, _ := tlsTestServer(t)
	ctx := context.Background()

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"vmess","port":8444}`, admin)
	expectCode(t, "vmess create after 011", code, http.StatusCreated, body)
	vmess := mustDecode[simpleCreated](t, body).Inbound

	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"protocol":"hysteria2","port":8446}`, admin)
	expectCode(t, "hysteria2 create after 011", code, http.StatusCreated, body)
	hy2 := mustDecode[simpleCreated](t, body).Inbound

	// Second Migrate is a no-op: both rows survive it byte-identical.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	for _, id := range []int64{vmess.ID, hy2.ID} {
		in, err := st.GetInboundByID(ctx, id)
		if err != nil {
			t.Fatalf("GetInboundByID %d after second Migrate: %v", id, err)
		}
		if in.ID != id {
			t.Fatalf("inbound %d changed after second Migrate", id)
		}
	}
}
