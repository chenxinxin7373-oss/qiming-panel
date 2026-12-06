package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// fakeXrayScript pretends to be the xray binary: `xray x25519` prints a
// fixed keypair (the same obviously-fake values used in api_write_test),
// anything else exits 1. It tests the wiring (exec + parse + store)
// without depending on the real binary; the real binary is covered by
// xrayconf.TestGenerateRealityKeypairRealBinary.
const fakeXrayScript = `#!/bin/sh
if [ "$1" = "x25519" ]; then
  printf 'PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nPassword (PublicKey): AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg\nHash32: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n'
  exit 0
fi
exit 1
`

// newSimpleTestServer mirrors newWriteTestServer but keeps the *Server so
// tests can point SetXrayBin at the fake binary ("fake") or at a missing
// path ("missing").
func newSimpleTestServer(t *testing.T, xrayMode string) (*store.SQLiteStore, *Server, http.Handler, string) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "qiming.db")
	st, err := store.OpenSQLite(dsn)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	// IsLocal mirrors production (ensureLocalServer marks the local row):
	// the ping handler dials 127.0.0.1 for a local server.
	if err := st.CreateServer(ctx, &core.Server{Name: "example.com", Status: "online", IsLocal: true}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	hash, err := HashPassword("AdminPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateUser(ctx, &core.User{
		Username: "admin", PasswordHash: hash, Role: core.RoleAdmin,
		Status: core.StatusActive, TrafficResetDay: 1,
	}); err != nil {
		t.Fatalf("CreateUser admin: %v", err)
	}
	srv := NewServer(st, "test")
	switch xrayMode {
	case "fake":
		script := filepath.Join(t.TempDir(), "xray")
		if err := os.WriteFile(script, []byte(fakeXrayScript), 0o755); err != nil {
			t.Fatalf("write fake xray: %v", err)
		}
		srv.SetXrayBin(script)
	case "missing":
		srv.SetXrayBin("/nonexistent/qiming-test-xray")
	default:
		t.Fatalf("unknown xrayMode %q", xrayMode)
	}
	h := srv.Handler()
	return st, srv, h, login(t, h, "admin", "AdminPass123")
}

var shortIDRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

type simpleCreated struct {
	Inbound core.Inbound `json:"inbound"`
	Node    core.Node    `json:"node"`
}

func TestSimpleCreateAutoKeys(t *testing.T) {
	st, _, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()

	// Minimal input: only the dest. Port defaults to 443, keys and
	// shortId are auto-generated, fingerprint defaults to chrome.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple create", code, http.StatusCreated, body)
	created := mustDecode[simpleCreated](t, body)
	in := created.Inbound
	if in.Port != 443 || in.Protocol != "vless" || in.ConfigVersion != 1 || in.SyncStatus != "pending" {
		t.Fatalf("inbound initial state: %+v", in)
	}
	if created.Node.Name != "启明-443" {
		t.Fatalf("node name: %q", created.Node.Name)
	}
	if in.Settings != `{"clients":[],"decryption":"none"}` {
		t.Fatalf("settings = %s", in.Settings)
	}
	var stream struct {
		Network  string `json:"network"`
		Security string `json:"security"`
		Reality  struct {
			Dest        string   `json:"dest"`
			ServerNames []string `json:"serverNames"`
			PrivateKey  string   `json:"privateKey"`
			PublicKey   string   `json:"publicKey"`
			ShortID     string   `json:"shortId"`
			Fingerprint string   `json:"fingerprint"`
		} `json:"realitySettings"`
	}
	if err := json.Unmarshal([]byte(in.StreamSettings), &stream); err != nil {
		t.Fatalf("decode stream: %v", err)
	}
	if stream.Network != "tcp" || stream.Security != "reality" {
		t.Fatalf("stream = %+v", stream)
	}
	r := stream.Reality
	if r.Dest != "www.microsoft.com:443" || len(r.ServerNames) != 1 || r.ServerNames[0] != "www.microsoft.com" {
		t.Fatalf("reality dest/sni: %+v", r)
	}
	if r.PrivateKey != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || r.PublicKey != "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg" {
		t.Fatalf("keys not the generated pair: %+v", r)
	}
	if !shortIDRe.MatchString(r.ShortID) {
		t.Fatalf("shortId not auto-generated 8-hex: %q", r.ShortID)
	}
	if r.Fingerprint != "chrome" {
		t.Fatalf("fingerprint: %q", r.Fingerprint)
	}

	// The stored row passes the same validation as the expert form.
	stored, err := st.GetInboundByID(ctx, in.ID)
	if err != nil {
		t.Fatalf("GetInboundByID: %v", err)
	}
	if err := validateVLESSInbound(stored.Port, []byte(stored.Settings), []byte(stored.StreamSettings), ""); err != nil {
		t.Fatalf("stored simple inbound fails validation: %v", err)
	}

	// The list carries the enabled-client count (0 here).
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds?server_id=1", "", admin)
	expectCode(t, "list inbounds", code, http.StatusOK, body)
	var listed []struct {
		core.Inbound
		ClientCount int `json:"client_count"`
	}
	if err := json.Unmarshal([]byte(body), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listed) != 1 || listed[0].ClientCount != 0 {
		t.Fatalf("list: %+v", listed)
	}
}

func TestSimpleCreateExplicitKeys(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"port":8443,"name":"手动密钥","dest":"dl.google.com:8443","fingerprint":"firefox","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","public_key":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd","short_id":"deadbeef"}`, admin)
	expectCode(t, "simple create explicit", code, http.StatusCreated, body)
	created := mustDecode[simpleCreated](t, body)
	if created.Inbound.Port != 8443 || created.Node.Name != "手动密钥" {
		t.Fatalf("created: %+v", created)
	}
	if !strings.Contains(created.Inbound.StreamSettings, `"dest":"dl.google.com:8443"`) ||
		!strings.Contains(created.Inbound.StreamSettings, `"fingerprint":"firefox"`) ||
		!strings.Contains(created.Inbound.StreamSettings, `"shortId":"deadbeef"`) ||
		!strings.Contains(created.Inbound.StreamSettings, `"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`) {
		t.Fatalf("explicit fields not stored: %s", created.Inbound.StreamSettings)
	}
}

func TestSimpleCreateValidation(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	cases := []struct{ name, body string }{
		{"empty dest", `{}`},
		{"one key only", `{"dest":"www.microsoft.com","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`},
		{"bad fingerprint", `{"dest":"www.microsoft.com","fingerprint":"not-a-fingerprint"}`},
		{"bad shortId", `{"dest":"www.microsoft.com","short_id":"zz"}`},
		{"url dest", `{"dest":"https://www.microsoft.com"}`},
		{"bad port", `{"dest":"www.microsoft.com","port":70000}`},
	}
	for _, c := range cases {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple", c.body, admin)
		expectCode(t, c.name, code, http.StatusBadRequest, body)
	}
}

func TestSimpleCreatePortConflictAndCheck(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "first create", code, http.StatusCreated, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "second create same port", code, http.StatusConflict, body)

	// Port-check: 443 is taken and suggests something else; 8443 is free.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds/port-check?server_id=1&port=443", "", admin)
	expectCode(t, "port-check 443", code, http.StatusOK, body)
	var check struct {
		Port          int  `json:"port"`
		InUse         bool `json:"in_use"`
		SuggestedPort int  `json:"suggested_port"`
	}
	if err := json.Unmarshal([]byte(body), &check); err != nil {
		t.Fatalf("decode port-check: %v", err)
	}
	if !check.InUse || check.SuggestedPort == 443 || check.SuggestedPort <= 0 {
		t.Fatalf("port-check 443: %+v", check)
	}
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds/port-check?server_id=1&port=8443", "", admin)
	expectCode(t, "port-check 8443", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &check); err != nil {
		t.Fatalf("decode port-check: %v", err)
	}
	if check.InUse || check.SuggestedPort != 8443 {
		t.Fatalf("port-check 8443: %+v", check)
	}
	// Bad input: no port / out of range / unknown server.
	for _, path := range []string{
		"/api/v1/admin/inbounds/port-check?server_id=1",
		"/api/v1/admin/inbounds/port-check?server_id=1&port=0",
		"/api/v1/admin/inbounds/port-check?server_id=9999&port=443",
	} {
		code, body, _ = doReq(t, h, "GET", path, "", admin)
		expectCode(t, "port-check bad "+path, code, http.StatusBadRequest, body)
	}
}

func TestGenerateKeypairEndpoint(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/reality/keypair", "{}", admin)
	expectCode(t, "keypair", code, http.StatusOK, body)
	var kp struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
		ShortID    string `json:"short_id"`
	}
	if err := json.Unmarshal([]byte(body), &kp); err != nil {
		t.Fatalf("decode keypair: %v", err)
	}
	if kp.PrivateKey != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ||
		kp.PublicKey != "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg" {
		t.Fatalf("keypair: %+v", kp)
	}
	if !shortIDRe.MatchString(kp.ShortID) {
		t.Fatalf("short_id: %q", kp.ShortID)
	}

	// Missing xray binary: 500 with a reason, never a fake keypair.
	_, _, h2, admin2 := newSimpleTestServer(t, "missing")
	code, body, _ = doReq(t, h2, "POST", "/api/v1/admin/reality/keypair", "{}", admin2)
	expectCode(t, "keypair missing binary", code, http.StatusInternalServerError, body)
	if strings.Contains(body, "AAAAAAAAAAA") {
		t.Fatalf("error response leaks a key: %q", body)
	}
	code, body, _ = doReq(t, h2, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin2)
	expectCode(t, "simple create missing binary", code, http.StatusInternalServerError, body)
}

func TestRealityProbe(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")

	// A live local listener answers ok with a latency.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/reality/probe",
		fmt.Sprintf(`{"hosts":[%q]}`, addr), admin)
	expectCode(t, "probe live", code, http.StatusOK, body)
	var res struct {
		Results []struct {
			Host      string `json:"host"`
			OK        bool   `json:"ok"`
			LatencyMs int64  `json:"latency_ms"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("decode probe: %v", err)
	}
	if len(res.Results) != 1 || !res.Results[0].OK || res.Results[0].LatencyMs < 0 {
		t.Fatalf("probe live: %+v", res)
	}

	// A closed port answers ok:false, not a 500.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	closed := ln2.Addr().String()
	ln2.Close()
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/reality/probe",
		fmt.Sprintf(`{"hosts":[%q]}`, closed), admin)
	expectCode(t, "probe closed", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("decode probe closed: %v", err)
	}
	if len(res.Results) != 1 || res.Results[0].OK {
		t.Fatalf("probe closed: %+v", res)
	}

	// Bad input: empty, too many, invalid host.
	for _, payload := range []string{
		`{"hosts":[]}`,
		`{"hosts":["a","b","c","d","e","f","g","h","i"]}`,
		`{"hosts":["https://www.microsoft.com"]}`,
	} {
		code, body, _ = doReq(t, h, "POST", "/api/v1/admin/reality/probe", payload, admin)
		expectCode(t, "probe bad "+payload, code, http.StatusBadRequest, body)
	}
}

func TestInboundLinkAndPing(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")

	// Simple inbound on an unprivileged port.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"port":18099,"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple create 18099", code, http.StatusCreated, body)
	created := mustDecode[simpleCreated](t, body)

	// No clients yet: link is 404, ping reports not-listening (200).
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/link", created.Inbound.ID), "", admin)
	expectCode(t, "link without clients", code, http.StatusNotFound, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/ping", created.Inbound.ID), "{}", admin)
	expectCode(t, "ping stopped", code, http.StatusOK, body)
	var ping struct {
		OK        bool   `json:"ok"`
		LatencyMs int64  `json:"latency_ms"`
		Target    string `json:"target"`
	}
	if err := json.Unmarshal([]byte(body), &ping); err != nil {
		t.Fatalf("decode ping: %v", err)
	}
	if ping.OK || ping.Target != "127.0.0.1:18099" {
		t.Fatalf("ping stopped: %+v", ping)
	}

	// Grant a user, then the link renders a vless:// URI and the list
	// shows client_count 1.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"alice","password":"AlicePass123","role":"user"}`, admin)
	expectCode(t, "create alice", code, http.StatusCreated, body)
	alice := mustDecode[core.User](t, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", alice.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, created.Inbound.ID), admin)
	expectCode(t, "grant client", code, http.StatusCreated, body)
	client := mustDecode[core.Client](t, body)

	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/link", created.Inbound.ID), "", admin)
	expectCode(t, "link with client", code, http.StatusOK, body)
	var link struct {
		Link        string `json:"link"`
		ClientCount int    `json:"client_count"`
	}
	if err := json.Unmarshal([]byte(body), &link); err != nil {
		t.Fatalf("decode link: %v", err)
	}
	if link.ClientCount != 1 || !strings.HasPrefix(link.Link, "vless://"+client.UUID+"@example.com:18099") {
		t.Fatalf("link: %+v", link)
	}
	if !strings.Contains(link.Link, "sni=www.microsoft.com") {
		t.Fatalf("link missing sni: %s", link.Link)
	}

	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds?server_id=1", "", admin)
	expectCode(t, "list after grant", code, http.StatusOK, body)
	var listed []struct {
		core.Inbound
		ClientCount int `json:"client_count"`
	}
	if err := json.Unmarshal([]byte(body), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listed) != 1 || listed[0].ClientCount != 1 {
		t.Fatalf("list client_count: %+v", listed)
	}

	// With something actually listening on the port, ping answers ok.
	ln, err := net.Listen("tcp", "127.0.0.1:18099")
	if err != nil {
		t.Fatalf("listen 18099: %v", err)
	}
	defer ln.Close()
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/ping", created.Inbound.ID), "{}", admin)
	expectCode(t, "ping listening", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &ping); err != nil {
		t.Fatalf("decode ping listening: %v", err)
	}
	if !ping.OK || ping.LatencyMs < 0 {
		t.Fatalf("ping listening: %+v", ping)
	}
}

func TestReservedPorts(t *testing.T) {
	st, srv, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()
	// The Master's own listen ports, as main.go passes them in from
	// the configured addresses (ADR-011).
	srv.SetReservedPorts(map[int]string{
		8443:  "面板 HTTPS 端口",
		12889: "面板 HTTP 端口",
		80:    "ACME HTTP-01 端口",
	})
	reserved := map[int]bool{8443: true, 12889: true, 80: true}
	type check struct {
		Port          int    `json:"port"`
		InUse         bool   `json:"in_use"`
		SuggestedPort int    `json:"suggested_port"`
		Reason        string `json:"reason"`
	}

	// Port-check: a reserved port is reported taken, the reason names
	// the panel itself, and the suggestion skips all three reserved
	// ports — the 2026-12-06 clone bug (suggestion 8443) must not
	// recur.
	for _, p := range []int{8443, 12889, 80} {
		code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/port-check?server_id=1&port=%d", p), "", admin)
		expectCode(t, "port-check reserved", code, http.StatusOK, body)
		var c check
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			t.Fatalf("decode port-check: %v", err)
		}
		if !c.InUse || !strings.Contains(c.Reason, "面板自身") || reserved[c.SuggestedPort] || c.SuggestedPort <= 0 {
			t.Fatalf("port-check reserved %d: %+v", p, c)
		}
	}
	// A free port is unaffected: no reason, suggestion is itself.
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/inbounds/port-check?server_id=1&port=443", "", admin)
	expectCode(t, "port-check free", code, http.StatusOK, body)
	var c check
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatalf("decode port-check: %v", err)
	}
	if c.InUse || c.Reason != "" || c.SuggestedPort != 443 {
		t.Fatalf("port-check free 443: %+v", c)
	}

	// Simple create on a reserved port: 409 naming the panel.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"port":8443,"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple create reserved", code, http.StatusConflict, body)
	if !strings.Contains(body, "面板自身") {
		t.Fatalf("simple create reserved body: %q", body)
	}

	// Create one real inbound on 443, then PATCH it onto a reserved
	// port (409) and clone it (the clone must not get a reserved port).
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple create 443", code, http.StatusCreated, body)
	created := mustDecode[simpleCreated](t, body)
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", created.Inbound.ID),
		`{"port":12889}`, admin)
	expectCode(t, "patch to reserved", code, http.StatusConflict, body)
	if !strings.Contains(body, "面板自身") {
		t.Fatalf("patch to reserved body: %q", body)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", created.Inbound.ID), "", admin)
	expectCode(t, "clone", code, http.StatusCreated, body)
	cloned := mustDecode[simpleCreated](t, body)
	if reserved[cloned.Inbound.Port] {
		t.Fatalf("clone got reserved port %d", cloned.Inbound.Port)
	}

	// Remote servers are unaffected: the Master's ports live on
	// another host there, so 8443 is free on a remote server.
	remote := &core.Server{Name: "remote", Address: "203.0.113.1", Status: "online", AgentTokenHash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	if err := st.CreateServer(ctx, remote); err != nil {
		t.Fatalf("CreateServer remote: %v", err)
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/port-check?server_id=%d&port=8443", remote.ID), "", admin)
	expectCode(t, "port-check remote", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatalf("decode port-check: %v", err)
	}
	if c.InUse || c.Reason != "" || c.SuggestedPort != 8443 {
		t.Fatalf("port-check remote 8443: %+v", c)
	}
}
