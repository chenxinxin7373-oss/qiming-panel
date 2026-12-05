package api

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
	_ "github.com/mattn/go-sqlite3"
)

// createProbeInbound creates a VLESS+REALITY inbound on the local
// test server through the expert API and returns its id.
func createProbeInbound(t *testing.T, h http.Handler, admin string, port int, group string) int64 {
	t.Helper()
	body := fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":%d,"name":"probe-%d","group":%q,"settings":{"clients":[]},"stream_settings":%s}`,
		port, port, group, realitySettings)
	code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds", body, admin)
	expectCode(t, "create probe inbound", code, http.StatusCreated, respBody)
	return mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, respBody).Inbound.ID
}

func TestProbeTCPInboundAndHistory(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	ctx := context.Background()

	// A live TCP listener stands in for the managed Xray: the probe
	// dials the inbound port, nothing more.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	inID := createProbeInbound(t, h, admin, port, "hk")

	// Manual run: the listening port probes ok, with a latency.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/probe/run", "{}", admin)
	expectCode(t, "probe run", code, http.StatusOK, body)
	sum := mustDecode[map[string]any](t, body)
	if sum["inbounds"] != float64(1) || sum["failed"] != float64(0) {
		t.Fatalf("probe run summary: %v", sum)
	}
	rows, err := st.ListProbeHistory(ctx, "inbound", inID, 10)
	if err != nil {
		t.Fatalf("ListProbeHistory: %v", err)
	}
	if len(rows) != 1 || !rows[0].OK || rows[0].LatencyMs < 0 {
		t.Fatalf("probe history after ok run: %+v", rows)
	}

	// GET /probe shows the latest sample on the row.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/probe", "", admin)
	expectCode(t, "probe summary", code, http.StatusOK, body)
	summary := mustDecode[struct {
		Servers  []probeServerItem  `json:"servers"`
		Inbounds []probeInboundItem `json:"inbounds"`
		Prober   map[string]any     `json:"prober"`
	}](t, body)
	if len(summary.Inbounds) != 1 || summary.Inbounds[0].Latest == nil || !summary.Inbounds[0].Latest.OK {
		t.Fatalf("probe summary inbounds: %+v", summary.Inbounds)
	}
	if summary.Inbounds[0].Group != "hk" {
		t.Fatalf("probe summary group: %q", summary.Inbounds[0].Group)
	}
	if len(summary.Servers) != 1 || summary.Servers[0].Latest == nil || !summary.Servers[0].Latest.OK {
		t.Fatalf("probe summary servers: %+v", summary.Servers)
	}
	if summary.Prober["interval"] != "5m0s" || summary.Prober["retention_hours"] != float64(24) {
		t.Fatalf("probe summary prober config: %v", summary.Prober)
	}

	// Probing never touches sync state: the inbound is still
	// pending (no auto-applier in this test server) after two runs.
	in, err := st.GetInboundByID(ctx, inID)
	if err != nil {
		t.Fatalf("GetInboundByID: %v", err)
	}
	if in.SyncStatus != "pending" || in.ConfigVersion != 1 {
		t.Fatalf("probe changed sync state: status=%q version=%d", in.SyncStatus, in.ConfigVersion)
	}

	// Stop listening: the next run records a failure, and the
	// history keeps both samples, newest first.
	_ = ln.Close()
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/probe/run", "{}", admin)
	expectCode(t, "probe run after close", code, http.StatusOK, body)
	sum = mustDecode[map[string]any](t, body)
	if sum["failed"] != float64(1) {
		t.Fatalf("probe run summary after close: %v", sum)
	}
	rows, err = st.ListProbeHistory(ctx, "inbound", inID, 10)
	if err != nil {
		t.Fatalf("ListProbeHistory: %v", err)
	}
	if len(rows) != 2 || rows[0].OK || rows[1].OK != true {
		t.Fatalf("probe history after failed run: %+v", rows)
	}
	if rows[0].LatencyMs != -1 || rows[0].Error == "" {
		t.Fatalf("failed sample must carry latency -1 and an error: %+v", rows[0])
	}

	// History endpoint: newest first, limit respected, bad target 400.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/probe/history?target=inbound:%d&limit=1", inID), "", admin)
	expectCode(t, "probe history", code, http.StatusOK, body)
	hist := mustDecode[struct {
		Rows []core.ProbeRecord `json:"rows"`
	}](t, body)
	if len(hist.Rows) != 1 || hist.Rows[0].OK {
		t.Fatalf("probe history endpoint: %+v", hist.Rows)
	}
	code, _, _ = doReq(t, h, "GET", "/api/v1/admin/probe/history?target=bogus:1", "", admin)
	expectCode(t, "probe history bad target", code, http.StatusBadRequest, "")
}

func TestProbeServerSnapshot(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	ctx := context.Background()

	// A remote server that never connected: the snapshot is a
	// failure with "never connected", not a dial error.
	serverID, _ := registerRemoteServer(t, h, admin)
	sum := NewServer(st, "test")
	// ProbeOnce on a fresh Server value (no prober configured):
	// defaults apply, no panic on the zero config.
	got := sum.ProbeOnce(ctx)
	if got.Servers != 2 {
		t.Fatalf("ProbeOnce servers: %d, want 2 (local + remote)", got.Servers)
	}
	rows, err := st.ListProbeHistory(ctx, "server", serverID, 10)
	if err != nil {
		t.Fatalf("ListProbeHistory: %v", err)
	}
	if len(rows) != 1 || rows[0].OK || rows[0].LatencyMs != -1 || rows[0].Error != "agent never connected" {
		t.Fatalf("remote server snapshot: %+v", rows)
	}
	// The local server (created "online" by the fixture) snapshots ok.
	rows, err = st.ListProbeHistory(ctx, "server", 1, 10)
	if err != nil {
		t.Fatalf("ListProbeHistory: %v", err)
	}
	if len(rows) != 1 || !rows[0].OK {
		t.Fatalf("local server snapshot: %+v", rows)
	}
}

func TestProbeRetention(t *testing.T) {
	st, _, dsn := newWriteTestServer(t)
	ctx := context.Background()
	const targetID = 7

	// 105 fresh samples: the per-target cap keeps the newest 100.
	for i := 0; i < 105; i++ {
		if err := st.RecordProbe(ctx, &core.ProbeRecord{TargetType: "inbound", TargetID: targetID, OK: true, LatencyMs: 1}); err != nil {
			t.Fatalf("RecordProbe: %v", err)
		}
	}
	// 3 samples aged 25h, written with raw SQL (RecordProbe always
	// stamps created_at=now).
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO probe_history (target_type,target_id,ok,latency_ms,error,created_at) VALUES ('inbound',?,1,1,'',datetime('now','-25 hours'))`, targetID); err != nil {
		t.Fatalf("insert aged rows: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO probe_history (target_type,target_id,ok,latency_ms,error,created_at) VALUES ('inbound',?,1,1,'',datetime('now','-25 hours'))`, targetID); err != nil {
		t.Fatalf("insert aged rows: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO probe_history (target_type,target_id,ok,latency_ms,error,created_at) VALUES ('inbound',?,1,1,'',datetime('now','-25 hours'))`, targetID); err != nil {
		t.Fatalf("insert aged rows: %v", err)
	}
	n, err := st.PruneProbeHistory(ctx, time.Now().Add(-24*time.Hour), 100)
	if err != nil {
		t.Fatalf("PruneProbeHistory: %v", err)
	}
	// 3 aged rows + 5 over the cap = 8 deleted, 100 remain.
	if n != 8 {
		t.Fatalf("pruned %d rows, want 8", n)
	}
	rows, err := st.ListProbeHistory(ctx, "inbound", targetID, 200)
	if err != nil {
		t.Fatalf("ListProbeHistory: %v", err)
	}
	if len(rows) != 100 {
		t.Fatalf("rows after prune: %d, want 100", len(rows))
	}
	// A second prune is a no-op.
	n, err = st.PruneProbeHistory(ctx, time.Now().Add(-24*time.Hour), 100)
	if err != nil || n != 0 {
		t.Fatalf("second prune: n=%d err=%v", n, err)
	}
}

func TestProbeUDPInboundLocal(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	ctx := context.Background()

	// Bind a UDP socket: the local Hysteria2 probe checks the bind
	// table, not a dial. The row is written straight to the store:
	// expert creation of a Hysteria2 inbound needs an ACME domain,
	// which this test server does not have.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if !xrayconf.UDPPortBound(port) {
		t.Fatalf("UDPPortBound(%d) = false on a bound socket", port)
	}
	in := &core.Inbound{
		ServerID: 1, Protocol: "hysteria2", Port: port,
		Settings: `{"clients":[]}`,
		StreamSettings: `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"","alpn":["h3"]}}`,
		ConfigVersion: 1, SyncStatus: "pending", Enabled: true,
	}
	if err := st.CreateInbound(ctx, in); err != nil {
		t.Fatalf("CreateInbound hysteria2: %v", err)
	}
	srv := NewServer(st, "test")
	sum := srv.ProbeOnce(ctx)
	if sum.Inbounds != 1 || sum.Failed != 0 {
		t.Fatalf("ProbeOnce udp bound: %+v", sum)
	}
	_ = pc.Close()
	if xrayconf.UDPPortBound(port) {
		t.Fatalf("UDPPortBound(%d) = true after close", port)
	}
	sum = srv.ProbeOnce(ctx)
	if sum.Failed != 1 {
		t.Fatalf("ProbeOnce udp unbound: %+v", sum)
	}
	// The manual ping endpoint agrees with the prober.
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/ping", in.ID), "{}", admin)
	expectCode(t, "ping udp unbound", code, http.StatusOK, body)
	ping := mustDecode[struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}](t, body)
	if ping.OK || ping.Error == "" {
		t.Fatalf("ping udp unbound: %+v", ping)
	}
}

func TestInboundGroupCRUD(t *testing.T) {
	// The simple create shells out to `xray x25519` for the keypair,
	// so this test uses the fake-xray fixture server.
	st, _, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	inID := createProbeInbound(t, h, admin, port, "hk")

	// ?group= filters server-side; an unknown group is an empty list.
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/inbounds?group=hk", "", admin)
	expectCode(t, "list group=hk", code, http.StatusOK, body)
	list := mustDecode[[]core.Inbound](t, body)
	if len(list) != 1 || list[0].Group != "hk" {
		t.Fatalf("list group=hk: %+v", list)
	}
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds?group=us", "", admin)
	expectCode(t, "list group=us", code, http.StatusOK, body)
	if list := mustDecode[[]core.Inbound](t, body); len(list) != 0 {
		t.Fatalf("list group=us: %+v", list)
	}

	// PATCH group: no version bump, no re-apply trigger — the row
	// stays pending at version 1, exactly as before.
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", inID), `{"group":"us"}`, admin)
	expectCode(t, "patch group", code, http.StatusOK, body)
	patched := mustDecode[core.Inbound](t, body)
	if patched.Group != "us" || patched.ConfigVersion != 1 || patched.SyncStatus != "pending" {
		t.Fatalf("patched inbound: %+v", patched)
	}
	in, err := st.GetInboundByID(ctx, inID)
	if err != nil {
		t.Fatalf("GetInboundByID: %v", err)
	}
	if in.Group != "us" {
		t.Fatalf("stored group: %q", in.Group)
	}

	// Over-long group is rejected; unknown PATCH fields still are.
	code, _, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", inID),
		`{"group":"`+string(make([]byte, 65))+`"}`, admin)
	expectCode(t, "patch group too long", code, http.StatusBadRequest, "")
	code, _, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/inbounds/%d", inID), `{"group":123}`, admin)
	expectCode(t, "patch group non-string", code, http.StatusBadRequest, "")

	// Clone inherits the group.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/clone", inID), "{}", admin)
	expectCode(t, "clone", code, http.StatusCreated, body)
	clone := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, body)
	if clone.Inbound.Group != "us" {
		t.Fatalf("clone group: %q", clone.Inbound.Group)
	}
	if clone.Inbound.Port == port {
		t.Fatalf("clone reused the source port")
	}

	// The simple create accepts a group too.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"port":24601,"dest":"www.microsoft.com","group":"hk"}`, admin)
	expectCode(t, "simple create with group", code, http.StatusCreated, body)
	simple := mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, body)
	if simple.Inbound.Group != "hk" {
		t.Fatalf("simple create group: %q", simple.Inbound.Group)
	}
}
