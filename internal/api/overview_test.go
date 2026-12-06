package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// TestOverview builds a small world — two servers (one online, one
// offline), two inbounds (one failed), an expiring user, an
// over-limit user, traffic rows for today and the 7-day chart, and
// audit rows — and checks the summary reads it back with the right
// shape and numbers. ACME is off in the test server, so the cert
// block reports enabled=false.
func TestOverview(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	ctx := context.Background()
	cookie := login(t, h, "admin", "AdminPass123")

	// Second server, offline; the local one (id 1) is online.
	if err := st.CreateServer(ctx, &core.Server{Name: "remote", Address: "203.0.113.1", Status: "offline"}); err != nil {
		t.Fatalf("CreateServer remote: %v", err)
	}

	// Inbounds on the local server: one synced, one failed.
	failedInbound := &core.Inbound{
		ServerID: 1, Protocol: "trojan", Port: 24443, Settings: "{}", StreamSettings: "{}",
		SyncStatus: "failed", Enabled: true,
	}
	if err := st.CreateInbound(ctx, &core.Inbound{
		ServerID: 1, Protocol: "vless", Port: 443, Settings: "{}", StreamSettings: "{}",
		SyncStatus: "synced", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateInbound ok: %v", err)
	}
	if err := st.CreateInbound(ctx, failedInbound); err != nil {
		t.Fatalf("CreateInbound failed: %v", err)
	}
	// sync_detail is written by the applier, not CreateInbound:
	// record the failure the same way (version-guarded write).
	if ok, err := st.UpdateInboundSyncStatus(ctx, failedInbound.ID, failedInbound.ConfigVersion, "failed", "xray -test failed"); err != nil || !ok {
		t.Fatalf("UpdateInboundSyncStatus: ok=%v err=%v", ok, err)
	}

	// Users: one expiring in 3 days, one over its folded quota,
	// one plain active user.
	expiry := time.Now().AddDate(0, 0, 3)
	if err := st.CreateUser(ctx, &core.User{
		Username: "expiring", Role: core.RoleUser, Status: core.StatusActive,
		ExpiresAt: &expiry, TrafficLimitBytes: 10 * 1024 * 1024 * 1024, TrafficResetDay: 1,
	}); err != nil {
		t.Fatalf("CreateUser expiring: %v", err)
	}
	if err := st.CreateUser(ctx, &core.User{
		Username: "overlimit", Role: core.RoleUser, Status: core.StatusActive,
		TrafficLimitBytes: 100, TrafficResetDay: 1,
	}); err != nil {
		t.Fatalf("CreateUser overlimit: %v", err)
	}
	users, err := st.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	var overlimitID int64
	for _, u := range users {
		if u.Username == "overlimit" {
			overlimitID = u.ID
		}
	}
	today := time.Now().Format("2006-01-02")
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	// traffic_stats.node_id references nodes(id): one node row on
	// inbound 1 for the attributed traffic below.
	node := &core.Node{InboundID: 1, Name: "node-1", Enabled: true}
	if err := st.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	// Attributed traffic: 1000 up + 2000 down today (counts toward
	// the today total), and a billed 30-day total of 500 bytes on
	// the over-limit user (limit 100 -> over limit).
	if err := st.RecordTraffic(ctx, &core.TrafficStat{
		UserID: overlimitID, NodeID: node.ID, Date: today, UpBytes: 1000, DownBytes: 2000, BilledBytes: 500,
	}); err != nil {
		t.Fatalf("RecordTraffic today: %v", err)
	}
	// Inbound traffic rows feed the 7-day chart (inbound id 1 and
	// 2 are the two inbounds above, created in order).
	if err := st.RecordInboundTraffic(ctx, &core.InboundTrafficStat{
		InboundID: 1, Date: today, UpBytes: 100, DownBytes: 200,
	}); err != nil {
		t.Fatalf("RecordInboundTraffic today: %v", err)
	}
	if err := st.RecordInboundTraffic(ctx, &core.InboundTrafficStat{
		InboundID: 1, Date: yesterday, UpBytes: 50, DownBytes: 70,
	}); err != nil {
		t.Fatalf("RecordInboundTraffic yesterday: %v", err)
	}
	if err := st.AppendAudit(ctx, &core.AuditLog{Action: "user.create", Target: "expiring"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/overview", "", cookie)
	if code != http.StatusOK {
		t.Fatalf("GET overview: got %d, want 200 (body %q)", code, body)
	}
	resp := mustDecode[overviewResponse](t, body)

	if resp.ServersTotal != 2 || resp.ServersOnline != 1 {
		t.Errorf("servers: got %d total / %d online, want 2 / 1", resp.ServersTotal, resp.ServersOnline)
	}
	if resp.InboundsTotal != 2 {
		t.Errorf("inbounds_total: got %d, want 2", resp.InboundsTotal)
	}
	// Users: admin + expiring + overlimit.
	if resp.UsersTotal != 3 || resp.UsersActive != 3 {
		t.Errorf("users: got %d total / %d active, want 3 / 3", resp.UsersTotal, resp.UsersActive)
	}
	if resp.TrafficTodayBytes != 3000 {
		t.Errorf("traffic_today_bytes: got %d, want 3000", resp.TrafficTodayBytes)
	}
	if resp.TrafficMonthBytes != 3000 {
		t.Errorf("traffic_month_bytes: got %d, want 3000", resp.TrafficMonthBytes)
	}
	if len(resp.Daily) != 7 {
		t.Fatalf("daily: got %d points, want 7", len(resp.Daily))
	}
	if got := resp.Daily[6]; got.Date != today || got.UpBytes != 100 || got.DownBytes != 200 {
		t.Errorf("daily today: got %+v, want %s 100/200", got, today)
	}
	if got := resp.Daily[5]; got.Date != yesterday || got.UpBytes != 50 || got.DownBytes != 70 {
		t.Errorf("daily yesterday: got %+v, want %s 50/70", got, yesterday)
	}
	if len(resp.ExpiringUsers) != 1 || resp.ExpiringUsers[0].Username != "expiring" {
		t.Errorf("expiring_users: got %+v, want 1 user 'expiring'", resp.ExpiringUsers)
	} else if resp.ExpiringUsers[0].DaysLeft != 3 {
		t.Errorf("expiring days_left: got %d, want 3", resp.ExpiringUsers[0].DaysLeft)
	}
	if len(resp.OverLimitUsers) != 1 || resp.OverLimitUsers[0].Username != "overlimit" {
		t.Errorf("over_limit_users: got %+v, want 1 user 'overlimit'", resp.OverLimitUsers)
	} else if resp.OverLimitUsers[0].Billed30dBytes != 500 {
		t.Errorf("over-limit billed_30d_bytes: got %d, want 500", resp.OverLimitUsers[0].Billed30dBytes)
	}
	if len(resp.FailedInbounds) != 1 || resp.FailedInbounds[0].Port != 24443 {
		t.Errorf("failed_inbounds: got %+v, want 1 inbound on 24443", resp.FailedInbounds)
	} else if resp.FailedInbounds[0].SyncDetail != "xray -test failed" {
		t.Errorf("failed inbound sync_detail: got %q", resp.FailedInbounds[0].SyncDetail)
	}
	if resp.Cert.Enabled {
		t.Errorf("cert.enabled: got true, want false (ACME off in tests)")
	}
	if len(resp.RecentAudit) == 0 {
		t.Errorf("recent_audit: got empty, want at least the login/audit rows")
	}
}

// TestOverviewRequiresAdmin: no session -> 401; a non-admin user ->
// 403. The overview is admin-only like every other /admin/ route.
func TestOverviewRequiresAdmin(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	ctx := context.Background()

	code, _, _ := doReq(t, h, "GET", "/api/v1/admin/overview", "", "")
	if code != http.StatusUnauthorized {
		t.Errorf("no session: got %d, want 401", code)
	}

	hash, err := HashPassword("UserPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateUser(ctx, &core.User{
		Username: "plain", PasswordHash: hash, Role: core.RoleUser,
		Status: core.StatusActive, TrafficResetDay: 1,
	}); err != nil {
		t.Fatalf("CreateUser plain: %v", err)
	}
	cookie := login(t, h, "plain", "UserPass123")
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/overview", "", cookie)
	if code != http.StatusForbidden {
		t.Errorf("non-admin: got %d, want 403 (body %q)", code, body)
	}
}
