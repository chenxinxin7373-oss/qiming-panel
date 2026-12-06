package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xraystats"
)

// TestRecordTrafficSamplesAttribution: a sample keyed by a known
// client UUID lands on that user's traffic row (with the inbound's
// node); a sample keyed by an unknown UUID lands in
// unattributed_traffic — kept, never dropped, never charged to a
// user.
func TestRecordTrafficSamplesAttribution(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)
	waitStatus(t, st, inboundID, "synced")

	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername alice: %v", err)
	}
	aliceUUID := userUUID(t, st, alice.ID, inboundID)
	unknownUUID := "99999999-8888-7777-6666-555555555555"

	srv.recordTrafficSamples(ctx, 1, []agentproto.TrafficSample{
		{UUID: aliceUUID, UpBytes: 1000, DownBytes: 2000},
		{UUID: unknownUUID, UpBytes: 5, DownBytes: 6},
		{UUID: aliceUUID, UpBytes: 500, DownBytes: 0}, // second sample aggregates
	})
	up, down, err := st.SumTrafficByUser(ctx, alice.ID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("SumTrafficByUser: %v", err)
	}
	if up != 1500 || down != 2000 {
		t.Fatalf("alice traffic = (%d, %d), want (1500, 2000)", up, down)
	}
	rows, err := st.ListUnattributedTraffic(ctx, 1, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("ListUnattributedTraffic: %v", err)
	}
	if len(rows) != 1 || rows[0].Counter != unknownUUID || rows[0].UpBytes != 5 || rows[0].DownBytes != 6 {
		t.Fatalf("unattributed rows = %+v, want one row for %s (5, 6)", rows, unknownUUID)
	}
	if rows[0].InboundID != nil {
		t.Fatalf("unattributed row inbound_id = %v, want nil (a bare user counter names no inbound)", rows[0].InboundID)
	}
	// The unknown UUID charged nobody: bob still has no traffic.
	bob, _ := st.GetUserByUsername(ctx, "bob")
	up, down, _ = st.SumTrafficByUser(ctx, bob.ID, time.Now().AddDate(0, 0, -30))
	if up != 0 || down != 0 {
		t.Fatalf("bob traffic = (%d, %d), want (0, 0)", up, down)
	}
}

// TestRecordInboundSamplesServerCheck: an inbound sample is recorded
// only when the inbound exists and belongs to the reporting server.
// A sample for a missing inbound, or for an inbound on another
// server, is dropped — one server's Agent must never write another
// server's traffic.
func TestRecordInboundSamplesServerCheck(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)

	// A second (remote) server with its own inbound.
	if err := st.CreateServer(ctx, &core.Server{
		Name: "edge-1", Address: "203.0.113.10",
		AgentTokenHash: "hash", Status: "offline",
	}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	remoteInbound := &core.Inbound{
		ServerID: 2, Protocol: "vless", Port: 24444, Enabled: true,
		Settings: `{"clients":[]}`, StreamSettings: realitySettings,
		ConfigVersion: 1, SyncStatus: "pending",
	}
	if err := st.CreateInbound(ctx, remoteInbound); err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	srv.recordInboundSamples(ctx, 1, []agentproto.InboundTrafficSample{
		{InboundID: inboundID, UpBytes: 7000, DownBytes: 8000},
		{InboundID: 9999, UpBytes: 1, DownBytes: 1},             // missing inbound
		{InboundID: remoteInbound.ID, UpBytes: 2, DownBytes: 2}, // another server's inbound
	})
	up, down, err := st.SumInboundTraffic(ctx, inboundID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("SumInboundTraffic: %v", err)
	}
	if up != 7000 || down != 8000 {
		t.Fatalf("local inbound traffic = (%d, %d), want (7000, 8000)", up, down)
	}
	up, down, _ = st.SumInboundTraffic(ctx, remoteInbound.ID, time.Now().AddDate(0, 0, -30))
	if up != 0 || down != 0 {
		t.Fatalf("remote inbound traffic = (%d, %d), want (0, 0) — dropped, not recorded", up, down)
	}
}

// TestCollectorFeedsScannerOverLimit: the full P1 loop at unit level
// — a stubbed stats poller reports deltas, the collector records
// them, and the scanner's over-limit branch (which ADR-010 left
// with no producer) fires on the next scan: audit user.over_limit
// and the re-apply drops the user's UUID from the config.
func TestCollectorFeedsScannerOverLimit(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)
	waitStatus(t, st, inboundID, "synced")

	bob, err := st.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatalf("GetUserByUsername bob: %v", err)
	}
	bobUUID := userUUID(t, st, bob.ID, inboundID)
	// Shrink bob's quota to 1000 bytes so one poll interval trips it.
	bob.TrafficLimitBytes = 1000
	if err := st.UpdateUser(ctx, bob); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}

	// Stubbed stats source: round 1 seeds baselines, round 2 moves
	// bob's counter by 1400 bytes and the inbound's by 4000 — plus
	// the api inbound's own counter and a foreign tag, which must
	// both be skipped (the api tag never becomes an inbound row).
	rounds := [][]xraystats.Stat{
		{
			{Name: "user>>>" + bobUUID + ">>>traffic>>>uplink", Value: 100},
			{Name: "inbound>>>qiming-" + fmt.Sprint(inboundID) + ">>>traffic>>>uplink", Value: 1000},
			{Name: "inbound>>>api>>>traffic>>>uplink", Value: 10},
		},
		{
			{Name: "user>>>" + bobUUID + ">>>traffic>>>uplink", Value: 1500},
			{Name: "inbound>>>qiming-" + fmt.Sprint(inboundID) + ">>>traffic>>>uplink", Value: 5000},
			{Name: "inbound>>>api>>>traffic>>>uplink", Value: 99},
			{Name: "inbound>>>other>>>traffic>>>uplink", Value: 77},
		},
	}
	calls := 0
	srv.ConfigureTrafficCollector(TrafficCollectorConfig{
		Enabled: true, APIAddr: "127.0.0.1:10085",
		Interval: time.Minute, RetentionDays: 90,
	})
	srv.trafficPoller = xraystats.NewPoller("xray", "127.0.0.1:10085", xraystats.WithQuery(
		func(context.Context, string, string) ([]xraystats.Stat, error) {
			defer func() { calls++ }()
			return rounds[calls], nil
		}))

	if err := srv.CollectTrafficOnce(ctx); err != nil {
		t.Fatalf("collect 1: %v", err)
	}
	if err := srv.CollectTrafficOnce(ctx); err != nil {
		t.Fatalf("collect 2: %v", err)
	}
	up, down, err := st.SumTrafficByUser(ctx, bob.ID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("SumTrafficByUser: %v", err)
	}
	if up != 1400 || down != 0 {
		t.Fatalf("bob traffic = (%d, %d), want (1400, 0)", up, down)
	}
	up, down, err = st.SumInboundTraffic(ctx, inboundID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("SumInboundTraffic: %v", err)
	}
	if up != 4000 || down != 0 {
		t.Fatalf("inbound traffic = (%d, %d), want (4000, 0)", up, down)
	}
	// No inbound row for the api tag or the foreign tag: exactly one
	// inbound daily row exists.
	daily, err := st.ListInboundTrafficDaily(ctx, inboundID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("ListInboundTrafficDaily: %v", err)
	}
	if len(daily) != 1 {
		t.Fatalf("inbound daily rows = %d, want 1", len(daily))
	}

	res, err := srv.ScanUserStatuses(ctx)
	if err != nil {
		t.Fatalf("ScanUserStatuses: %v", err)
	}
	if res.OverLimit != 1 {
		t.Fatalf("scan result %+v, want OverLimit=1", res)
	}
	if !auditHas(t, st, "user.over_limit", "bob") {
		t.Fatalf("no user.over_limit audit for bob")
	}
	waitCalls(t, stub, 2)
	waitStatus(t, st, inboundID, "synced")
	if strings.Contains(string(stub.lastCfg()), bobUUID) {
		t.Fatalf("config after collector-fed over-limit still contains bob uuid")
	}
}

// TestTrafficEndpoints: the user/inbound traffic read endpoints and
// the traffic columns on the list endpoints.
func TestTrafficEndpoints(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	inboundID := setupSyncInbound(t, h, cookie)
	waitCalls(t, stub, 1)

	alice, _ := st.GetUserByUsername(ctx, "alice")
	nodes, _ := st.ListNodesByInbound(ctx, inboundID)
	today := time.Now().Format("2006-01-02")
	old := time.Now().AddDate(0, 0, -40).Format("2006-01-02")
	if err := st.RecordTraffic(ctx, &core.TrafficStat{
		UserID: alice.ID, NodeID: nodes[0].ID, Date: today, UpBytes: 3000, DownBytes: 4000, BilledBytes: 7000,
	}); err != nil {
		t.Fatalf("RecordTraffic today: %v", err)
	}
	if err := st.RecordTraffic(ctx, &core.TrafficStat{
		UserID: alice.ID, NodeID: nodes[0].ID, Date: old, UpBytes: 100000, DownBytes: 100000, BilledBytes: 200000,
	}); err != nil {
		t.Fatalf("RecordTraffic old: %v", err)
	}
	if err := st.RecordInboundTraffic(ctx, &core.InboundTrafficStat{
		InboundID: inboundID, Date: today, UpBytes: 7000, DownBytes: 8000,
	}); err != nil {
		t.Fatalf("RecordInboundTraffic: %v", err)
	}
	if err := st.RecordInboundTraffic(ctx, &core.InboundTrafficStat{
		InboundID: inboundID, Date: old, UpBytes: 100, DownBytes: 100,
	}); err != nil {
		t.Fatalf("RecordInboundTraffic old: %v", err)
	}

	// User traffic: today + the 30-day window (the 40-day-old row is
	// outside it) + the quota verdict.
	code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/traffic", alice.ID), "", cookie)
	expectCode(t, "user traffic", code, http.StatusOK, body)
	ut := mustDecode[userTrafficResponse](t, body)
	if ut.TodayUpBytes != 3000 || ut.TodayDownBytes != 4000 {
		t.Fatalf("user today = (%d, %d), want (3000, 4000)", ut.TodayUpBytes, ut.TodayDownBytes)
	}
	if ut.WindowUpBytes != 3000 || ut.WindowDownBytes != 4000 || ut.WindowDays != 30 {
		t.Fatalf("user window = (%d, %d, %d days), want (3000, 4000, 30)", ut.WindowUpBytes, ut.WindowDownBytes, ut.WindowDays)
	}
	if ut.OverLimit {
		t.Fatal("user over_limit with 7KB against a 100GiB limit")
	}
	if len(ut.Daily) != 1 || ut.Daily[0].Date != today {
		t.Fatalf("user daily = %+v, want one point for today", ut.Daily)
	}

	// Over-limit verdict: shrink the quota below today's usage.
	alice.TrafficLimitBytes = 100
	if err := st.UpdateUser(ctx, alice); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/traffic", alice.ID), "", cookie)
	expectCode(t, "user traffic over limit", code, http.StatusOK, body)
	ut = mustDecode[userTrafficResponse](t, body)
	if !ut.OverLimit {
		t.Fatal("user over_limit=false with 7KB against a 100B limit")
	}

	// Inbound traffic: today + the retention-window total (the
	// 40-day-old row is inside the 90-day window).
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/traffic", inboundID), "", cookie)
	expectCode(t, "inbound traffic", code, http.StatusOK, body)
	it := mustDecode[inboundTrafficResponse](t, body)
	if it.TodayUpBytes != 7000 || it.TodayDownBytes != 8000 {
		t.Fatalf("inbound today = (%d, %d), want (7000, 8000)", it.TodayUpBytes, it.TodayDownBytes)
	}
	if it.TotalUpBytes != 7100 || it.TotalDownBytes != 8100 || it.TotalDays != 90 {
		t.Fatalf("inbound total = (%d, %d, %d days), want (7100, 8100, 90)", it.TotalUpBytes, it.TotalDownBytes, it.TotalDays)
	}
	if len(it.Daily) != 2 {
		t.Fatalf("inbound daily = %+v, want 2 points", it.Daily)
	}

	// List endpoints carry the traffic columns.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds", "", cookie)
	expectCode(t, "list inbounds", code, http.StatusOK, body)
	items := mustDecode[[]inboundListItem](t, body)
	if len(items) != 1 || items[0].TrafficTodayBytes != 15000 || items[0].TrafficTotalBytes != 15200 {
		t.Fatalf("inbound list item traffic = %+v, want today 15000 total 15200", items)
	}
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", cookie)
	expectCode(t, "list users", code, http.StatusOK, body)
	users := mustDecode[[]userListItem](t, body)
	for _, u := range users {
		if u.Username == "alice" && u.Traffic30dBytes != 7000 {
			t.Fatalf("alice list traffic_30d = %d, want 7000", u.Traffic30dBytes)
		}
	}

	// Unknown ids 404.
	code, _, _ = doReq(t, h, "GET", "/api/v1/admin/users/9999/traffic", "", cookie)
	expectCode(t, "unknown user traffic", code, http.StatusNotFound, "")
	code, _, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds/9999/traffic", "", cookie)
	expectCode(t, "unknown inbound traffic", code, http.StatusNotFound, "")
}

// TestAgentHeartbeatRecordsTraffic: an Agent's heartbeat carries its
// local Xray's deltas (HTTP heartbeat path); the Master records
// them — the remote half of the P1 loop.
func TestAgentHeartbeatRecordsTraffic(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	serverID, token := registerRemoteServer(t, h, admin)
	inboundID := createRemoteInbound(t, h, admin, serverID, 24443)

	// Grant a user on the remote inbound so the UUID resolves.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"carol","password":"Pass12345","role":"user","expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}`, admin)
	expectCode(t, "create user", code, http.StatusCreated, body)
	carol := mustDecode[core.User](t, body)
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", carol.ID),
		fmt.Sprintf(`{"inbound_id":%d}`, inboundID), admin)
	expectCode(t, "grant client", code, http.StatusCreated, body)
	client := mustDecode[core.Client](t, body)

	ctx := context.Background()
	hbBody := fmt.Sprintf(`{"agent_version":"test","xray_running":true,"applied":[],"reported_at":"%s",`+
		`"traffic":[{"uuid":%q,"up_bytes":111,"down_bytes":222},{"uuid":"99999999-8888-7777-6666-555555555555","up_bytes":33,"down_bytes":44}],`+
		`"inbound_traffic":[{"inbound_id":%d,"up_bytes":999,"down_bytes":888}]}`,
		time.Now().UTC().Format(time.RFC3339), client.UUID, inboundID)
	req := httptest.NewRequest("POST", "/api/v1/agent/heartbeat", strings.NewReader(hbBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	expectCode(t, "agent heartbeat", rec.Code, http.StatusOK, rec.Body.String())

	up, down, err := st.SumTrafficByUser(ctx, carol.ID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("SumTrafficByUser: %v", err)
	}
	if up != 111 || down != 222 {
		t.Fatalf("carol traffic = (%d, %d), want (111, 222)", up, down)
	}
	up, down, err = st.SumInboundTraffic(ctx, inboundID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("SumInboundTraffic: %v", err)
	}
	if up != 999 || down != 888 {
		t.Fatalf("inbound traffic = (%d, %d), want (999, 888)", up, down)
	}
	rows, err := st.ListUnattributedTraffic(ctx, serverID, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("ListUnattributedTraffic: %v", err)
	}
	if len(rows) != 1 || rows[0].UpBytes != 33 || rows[0].DownBytes != 44 {
		t.Fatalf("unattributed rows = %+v, want the unknown UUID (33, 44)", rows)
	}
}
