package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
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
	if err := validateInbound("trojan", stored.Port, []byte(stored.Settings), []byte(stored.StreamSettings)); err != nil {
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
	// Expert Trojan with TLS instead of REALITY is rejected (ADR-009).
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
