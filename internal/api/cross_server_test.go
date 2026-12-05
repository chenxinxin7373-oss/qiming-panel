package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// newCrossTestServer mirrors newWriteTestServer but keeps the *Server
// so tests can point SetXrayBin at the real xray binary — cross-server
// clone / move regenerate the REALITY keypair on the target, and the
// test asserts the fresh keys differ from the source's, which needs
// real `xray x25519` output (a fixed fake keypair would be identical
// to the source's by construction).
func newCrossTestServer(t *testing.T) (*store.SQLiteStore, *Server, http.Handler, string) {
	t.Helper()
	xrayBin, err := filepath.Abs("../../.tools/xray/xray")
	if err != nil {
		t.Fatalf("xray path: %v", err)
	}
	if _, err := os.Stat(xrayBin); err != nil {
		t.Skipf("no xray binary at %s: %v", xrayBin, err)
	}
	dsn := filepath.Join(t.TempDir(), "qiming.db")
	st, err := store.OpenSQLite(dsn)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.CreateServer(ctx, &core.Server{Name: "example.com", Status: "online"}); err != nil {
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
	srv.SetXrayBin(xrayBin)
	h := srv.Handler()
	return st, srv, h, login(t, h, "admin", "AdminPass123")
}

func streamReality(t *testing.T, stream string) (priv, pub, shortID, dest, fingerprint string) {
	t.Helper()
	var doc struct {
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
	if err := json.Unmarshal([]byte(stream), &doc); err != nil {
		t.Fatalf("decode stream: %v", err)
	}
	return doc.Reality.PrivateKey, doc.Reality.PublicKey, doc.Reality.ShortID, doc.Reality.Dest, doc.Reality.Fingerprint
}

func TestRekeyRealityStream(t *testing.T) {
	// REALITY stream: keys + shortId replaced, everything else kept.
	out, err := rekeyRealityStream(json.RawMessage(realitySettings),
		xrayconf.RealityKeypair{PrivateKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", PublicKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"},
		"01234567")
	if err != nil {
		t.Fatalf("rekey: %v", err)
	}
	priv, pub, shortID, dest, fp := streamReality(t, string(out))
	if priv != "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" || pub != "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC" || shortID != "01234567" {
		t.Fatalf("rekeyed stream keys = %q %q %q", priv, pub, shortID)
	}
	if dest != "www.example.com:443" || fp != "chrome" {
		t.Fatalf("rekeyed stream lost dest/fingerprint: %q %q", dest, fp)
	}

	// Non-REALITY stream: untouched.
	tls := json.RawMessage(`{"network":"tcp","security":"tls","tlsSettings":{"serverName":"panel.example.com","alpn":["h2"]}}`)
	out, err = rekeyRealityStream(tls,
		xrayconf.RealityKeypair{PrivateKey: "x", PublicKey: "y"}, "01234567")
	if err != nil {
		t.Fatalf("rekey tls: %v", err)
	}
	if string(out) != string(tls) {
		t.Fatalf("non-REALITY stream was rewritten: %s", out)
	}

	// Invalid JSON: error, never a half-rewritten stream.
	if _, err := rekeyRealityStream(json.RawMessage(`{bad`), xrayconf.RealityKeypair{}, "01234567"); err == nil {
		t.Fatal("invalid stream rekeyed without error")
	}
}

func TestRekeySS2022Settings(t *testing.T) {
	// SS2022: the server key is regenerated, the method is kept.
	key, err := xrayconf.GenerateSS2022Key("2022-blake3-aes-256-gcm")
	if err != nil {
		t.Fatalf("GenerateSS2022Key: %v", err)
	}
	settings := fmt.Sprintf(`{"method":"2022-blake3-aes-256-gcm","password":%q,"clients":[]}`, key)
	out, err := rekeySS2022Settings(json.RawMessage(settings))
	if err != nil {
		t.Fatalf("rekey: %v", err)
	}
	var doc struct {
		Method   string `json:"method"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("decode rekeyed: %v", err)
	}
	if doc.Method != "2022-blake3-aes-256-gcm" {
		t.Fatalf("method = %q", doc.Method)
	}
	if doc.Password == key || doc.Password == "" {
		t.Fatalf("server key was not regenerated")
	}
	if err := xrayconf.SS2022KeyLen(doc.Method, doc.Password); err != nil {
		t.Fatalf("regenerated key invalid: %v", err)
	}

	// Legacy method: no server key, untouched.
	legacy := `{"method":"aes-256-gcm","clients":[]}`
	out, err = rekeySS2022Settings(json.RawMessage(legacy))
	if err != nil {
		t.Fatalf("rekey legacy: %v", err)
	}
	if string(out) != legacy {
		t.Fatalf("legacy settings were rewritten: %s", out)
	}
}

func TestCrossServerClone(t *testing.T) {
	st, _, h, admin := newCrossTestServer(t)
	ctx := context.Background()
	_, token := registerRemoteServer(t, h, admin)
	_ = token // the token is for the Agent; the API path needs none.
	// Remote server is id 2 (local is 1). Give it a distinct address
	// so the subscription check below can tell the servers apart.
	sv, err := st.GetServerByID(ctx, 2)
	if err != nil {
		t.Fatalf("GetServerByID 2: %v", err)
	}
	if sv.Address != "203.0.113.10" {
		t.Fatalf("remote address = %q", sv.Address)
	}

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24443,"name":"源节点","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), admin)
	expectCode(t, "create source inbound", code, http.StatusCreated, body)
	created := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	srcID := created.Inbound.ID
	srcPriv, srcPub, srcShort, _, _ := streamReality(t, created.Inbound.StreamSettings)

	// Grant a client to the source: the clone must NOT inherit it.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"carol","password":"Pass12345","role":"user"}`, admin)
	expectCode(t, "create user", code, http.StatusCreated, body)
	carol := mustDecode[core.User](t, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", carol.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, srcID), admin)
	expectCode(t, "create client", code, http.StatusCreated, body)

	// Cross-server clone: target server 2, no port given.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", srcID),
		`{"target_server_id":2}`, admin)
	expectCode(t, "cross-server clone", code, http.StatusCreated, body)
	clone := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	if clone.Inbound.ServerID != 2 {
		t.Fatalf("clone server_id=%d, want 2", clone.Inbound.ServerID)
	}
	if clone.Inbound.Port != 24443 {
		// The source port is free on the target, so the suggestion
		// prefers it — the clone keeps the port across servers.
		t.Fatalf("clone port=%d, want 24443 (source port, free on target)", clone.Inbound.Port)
	}
	if clone.Inbound.Protocol != "vless" || clone.Inbound.ConfigVersion != 1 || clone.Inbound.SyncStatus != "pending" {
		t.Fatalf("clone initial state: %+v", clone.Inbound)
	}
	if clone.Node.Name != "源节点-副本" {
		t.Fatalf("clone node name=%q, want 源节点-副本", clone.Node.Name)
	}
	// The REALITY keypair + shortId are fresh on the target — never
	// the source's private key.
	priv, pub, shortID, dest, fp := streamReality(t, clone.Inbound.StreamSettings)
	if priv == srcPriv || pub == srcPub || shortID == srcShort {
		t.Fatal("cross-server clone reused the source REALITY keypair/shortId")
	}
	if dest != "www.example.com:443" || fp != "chrome" {
		t.Fatalf("clone lost dest/fingerprint: %q %q", dest, fp)
	}
	// No clients followed the clone.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/clients", carol.ID), "", admin)
	expectCode(t, "list carol clients", code, http.StatusOK, body)
	clients := mustDecode[[]core.Client](t, body)
	for _, c := range clients {
		if c.InboundID == clone.Inbound.ID {
			t.Fatalf("clone inherited carol's grant")
		}
	}

	// Cross-server clone with an explicit port.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", srcID),
		`{"target_server_id":2,"port":24555}`, admin)
	expectCode(t, "clone with explicit port", code, http.StatusCreated, body)
	clone2 := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, body)
	if clone2.Inbound.Port != 24555 || clone2.Inbound.ServerID != 2 {
		t.Fatalf("explicit-port clone: %+v", clone2.Inbound)
	}

	// Port taken on the target: 409, not a silent re-suggestion.
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", srcID),
		`{"target_server_id":2,"port":24443}`, admin)
	if code != http.StatusConflict {
		t.Fatalf("clone onto a taken target port: got %d, want 409", code)
	}

	// Missing target server: 400.
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", srcID),
		`{"target_server_id":9999}`, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("clone to missing server: got %d, want 400", code)
	}

	// Same-server clone with an explicit port: 400 (the port is
	// suggested, never accepted, on the same-server path).
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", srcID),
		`{"port":24556}`, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("same-server clone with port: got %d, want 400", code)
	}
}

func TestCrossServerCloneSS2022(t *testing.T) {
	_, _, h, admin := newCrossTestServer(t)
	registerRemoteServer(t, h, admin)
	key, err := xrayconf.GenerateSS2022Key("2022-blake3-aes-256-gcm")
	if err != nil {
		t.Fatalf("GenerateSS2022Key: %v", err)
	}
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"shadowsocks","port":24443,"name":"ss源","settings":{"method":"2022-blake3-aes-256-gcm","password":%q,"clients":[]},"stream_settings":{"network":"tcp"}}`, key), admin)
	expectCode(t, "create SS2022 inbound", code, http.StatusCreated, body)
	created := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, body)

	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", created.Inbound.ID),
		`{"target_server_id":2}`, admin)
	expectCode(t, "cross-server SS2022 clone", code, http.StatusCreated, body)
	clone := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, body)
	var srcDoc, cloneDoc struct {
		Method   string `json:"method"`
		Password string `json:"password"`
	}
	_ = json.Unmarshal([]byte(created.Inbound.Settings), &srcDoc)
	_ = json.Unmarshal([]byte(clone.Inbound.Settings), &cloneDoc)
	if cloneDoc.Method != "2022-blake3-aes-256-gcm" {
		t.Fatalf("clone method = %q", cloneDoc.Method)
	}
	if cloneDoc.Password == srcDoc.Password || cloneDoc.Password == "" {
		t.Fatal("cross-server SS2022 clone reused the source server key")
	}
	if err := xrayconf.SS2022KeyLen(cloneDoc.Method, cloneDoc.Password); err != nil {
		t.Fatalf("regenerated server key invalid: %v", err)
	}
}

func TestCrossServerMove(t *testing.T) {
	st, _, h, admin := newCrossTestServer(t)
	ctx := context.Background()
	registerRemoteServer(t, h, admin)

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24443,"name":"搬家源","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), admin)
	expectCode(t, "create source inbound", code, http.StatusCreated, body)
	created := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
		Node    core.Node    `json:"node"`
	}](t, body)
	srcID := created.Inbound.ID

	// Two users on the source: both must follow the move.
	var uuids []string
	for _, name := range []string{"alice", "bob"} {
		code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
			fmt.Sprintf(`{"username":%q,"password":"Pass12345","role":"user"}`, name), admin)
		expectCode(t, "create user "+name, code, http.StatusCreated, body)
		u := mustDecode[core.User](t, body)
		code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", u.ID),
			fmt.Sprintf(`{"inbound_id":%d}`, srcID), admin)
		expectCode(t, "create client "+name, code, http.StatusCreated, body)
		c := mustDecode[core.Client](t, body)
		uuids = append(uuids, c.UUID)
	}

	// Move to server 2.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/move", srcID),
		`{"target_server_id":2}`, admin)
	expectCode(t, "move inbound", code, http.StatusCreated, body)
	moved := mustDecode[struct {
		Inbound        core.Inbound `json:"inbound"`
		Node           core.Node    `json:"node"`
		SourceInbound  core.Inbound `json:"source_inbound"`
		ClientsMoved   int64        `json:"clients_moved"`
	}](t, body)
	if moved.Inbound.ServerID != 2 || moved.Inbound.Port != 24443 {
		t.Fatalf("moved inbound: server=%d port=%d, want 2/24443", moved.Inbound.ServerID, moved.Inbound.Port)
	}
	if moved.Node.Name != "搬家源" {
		t.Fatalf("moved node name=%q, want 搬家源 (a move keeps the name)", moved.Node.Name)
	}
	if moved.ClientsMoved != 2 {
		t.Fatalf("clients_moved=%d, want 2", moved.ClientsMoved)
	}
	if moved.SourceInbound.Enabled {
		t.Fatal("source inbound is still enabled after the move")
	}
	// The moved inbound was bumped to v2 + pending: the grants
	// changed its desired config after the clone was created, so
	// the Agent must re-apply it with the followed clients (without
	// the bump it would stay synced on the empty config).
	movedIn, err := st.GetInboundByID(ctx, moved.Inbound.ID)
	if err != nil {
		t.Fatalf("GetInboundByID moved: %v", err)
	}
	if movedIn.ConfigVersion != 2 || movedIn.SyncStatus != "pending" {
		t.Fatalf("moved inbound after move: version=%d sync=%q, want 2/pending", movedIn.ConfigVersion, movedIn.SyncStatus)
	}
	// The source row in the store is disabled with a bumped version.
	src, err := st.GetInboundByID(ctx, srcID)
	if err != nil {
		t.Fatalf("GetInboundByID source: %v", err)
	}
	if src.Enabled || src.SyncStatus != "pending" {
		t.Fatalf("source after move: enabled=%v sync=%q", src.Enabled, src.SyncStatus)
	}
	// Both clients now point at the new inbound, same UUIDs.
	for i, name := range []string{"alice", "bob"} {
		u, err := st.GetUserByUsername(ctx, name)
		if err != nil {
			t.Fatalf("GetUserByUsername %s: %v", name, err)
		}
		clients, err := st.ListClientsByUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("ListClientsByUser %s: %v", name, err)
		}
		if len(clients) != 1 || clients[0].InboundID != moved.Inbound.ID || clients[0].UUID != uuids[i] {
			t.Fatalf("%s clients after move: %+v, want one grant on inbound %d with the same uuid", name, clients, moved.Inbound.ID)
		}
	}
	// The moved inbound's REALITY keys are fresh (never the source's).
	_, srcPub, _, _, _ := streamReality(t, created.Inbound.StreamSettings)
	_, newPub, _, _, _ := streamReality(t, moved.Inbound.StreamSettings)
	if newPub == srcPub {
		t.Fatal("moved inbound reused the source public key")
	}
	// Subscriptions render the new node: alice's link list now
	// points at the remote server's address, not the local one.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users/2/subscriptions", "{}", admin)
	expectCode(t, "issue subscription", code, http.StatusCreated, body)
	sub := mustDecode[struct {
		Token string `json:"token"`
	}](t, body)
	code, body, _ = doReq(t, h, "GET", "/sub/"+sub.Token+"?client=links", "", "")
	expectCode(t, "subscription links", code, http.StatusOK, body)
	if !strings.Contains(body, "203.0.113.10:24443") {
		t.Fatalf("subscription does not point at the moved node: %q", body)
	}
	if strings.Contains(body, "example.com:24443") {
		t.Fatalf("subscription still points at the disabled source node: %q", body)
	}

	// Audit: inbound.move with the client count.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/audit-logs?action=inbound.move&limit=10", "", admin)
	expectCode(t, "audit inbound.move", code, http.StatusOK, body)
	page := mustDecode[struct {
		Logs []struct {
			Action string `json:"action"`
			Target string `json:"target"`
			Detail string `json:"detail"`
		} `json:"logs"`
		Total int `json:"total"`
	}](t, body)
	if page.Total < 1 || !strings.Contains(page.Logs[0].Detail, "clients_moved=2") {
		t.Fatalf("inbound.move audit: total=%d logs=%+v", page.Total, page.Logs)
	}

	// Move validations: same server, missing target, disabled source.
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/move", moved.Inbound.ID),
		`{"target_server_id":2}`, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("move to the same server: got %d, want 400", code)
	}
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/move", moved.Inbound.ID),
		`{"target_server_id":9999}`, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("move to missing server: got %d, want 400", code)
	}
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/move", srcID),
		`{"target_server_id":2}`, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("move of a disabled inbound: got %d, want 400", code)
	}
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/move", moved.Inbound.ID),
		`{}`, admin)
	if code != http.StatusBadRequest {
		t.Fatalf("move without target_server_id: got %d, want 400", code)
	}
}
