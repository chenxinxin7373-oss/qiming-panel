// Overview summary endpoint (v0.2, ADR-026): the single read the
// overview page needs. Read-only, admin-only. It composes only
// existing store aggregates — no new queries, no N+1 over users:
//
//   - counts from ListServers / ListInboundsByServer / ListUsers
//     (servers are few, so per-server inbound lists are fine);
//   - today / month traffic from SumTrafficAllUsers (attributed
//     user traffic, the same source as the users list);
//   - over-limit users from SumBilledTrafficAllUsers (folded
//     traffic, the quota number, ADR-025);
//   - the 7-day chart from ListInboundTrafficDaily per inbound
//     (inbound_traffic_stats is the inbound's whole traffic —
//     attributed users plus unattributed bytes — so the chart can
//     differ slightly from the attributed today/month totals);
//   - certificate state from the same snapshot the cert status
//     endpoint returns; recent audit rows from ListAudit.
//
// All slices are initialised empty, never null, so the frontend can
// render without nil checks.
package api

import (
	"context"
	"math"
	"net/http"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// overviewDailyPoint is one day of whole-inbound traffic for the
// overview chart (oldest first, zero-filled for days with no rows).
type overviewDailyPoint struct {
	Date      string `json:"date"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
}

// overviewExpiringUser is a user whose package expires within 7 days.
type overviewExpiringUser struct {
	UserID    int64     `json:"user_id"`
	Username  string    `json:"username"`
	ExpiresAt time.Time `json:"expires_at"`
	DaysLeft  int       `json:"days_left"`
}

// overviewOverLimitUser is a user at or over their 30-day folded
// (billable) quota — the same verdict the scanner applies.
type overviewOverLimitUser struct {
	UserID            int64  `json:"user_id"`
	Username          string `json:"username"`
	TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
	Billed30dBytes    int64  `json:"billed_30d_bytes"`
}

// overviewFailedInbound is an inbound whose last apply failed.
type overviewFailedInbound struct {
	InboundID  int64  `json:"inbound_id"`
	ServerID   int64  `json:"server_id"`
	ServerName string `json:"server_name"`
	Protocol   string `json:"protocol"`
	Port       int    `json:"port"`
	SyncDetail string `json:"sync_detail"`
}

// overviewResponse is GET /api/v1/admin/overview.
type overviewResponse struct {
	ServersTotal      int                     `json:"servers_total"`
	ServersOnline     int                     `json:"servers_online"`
	InboundsTotal     int                     `json:"inbounds_total"`
	UsersTotal        int                     `json:"users_total"`
	UsersActive       int                     `json:"users_active"`
	TrafficTodayBytes int64                   `json:"traffic_today_bytes"`
	TrafficMonthBytes int64                   `json:"traffic_month_bytes"`
	Daily             []overviewDailyPoint    `json:"daily"`
	ExpiringUsers     []overviewExpiringUser  `json:"expiring_users"`
	OverLimitUsers    []overviewOverLimitUser `json:"over_limit_users"`
	FailedInbounds    []overviewFailedInbound `json:"failed_inbounds"`
	Cert              certStatusResponse      `json:"cert"`
	RecentAudit       []core.AuditLog         `json:"recent_audit"`
}

// GET /api/v1/admin/overview — the overview page's summary.
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now()
	resp := overviewResponse{
		Daily:          []overviewDailyPoint{},
		ExpiringUsers:  []overviewExpiringUser{},
		OverLimitUsers: []overviewOverLimitUser{},
		FailedInbounds: []overviewFailedInbound{},
		RecentAudit:    []core.AuditLog{},
	}

	// Servers + inbounds (per-server lists; server count is small).
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	resp.ServersTotal = len(servers)
	weekAgo := now.AddDate(0, 0, -6)
	byDate := map[string]*overviewDailyPoint{}
	for _, sv := range servers {
		if sv.Status == "online" {
			resp.ServersOnline++
		}
		inbounds, err := s.Store.ListInboundsByServer(ctx, sv.ID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		resp.InboundsTotal += len(inbounds)
		for _, in := range inbounds {
			if in.SyncStatus == "failed" {
				resp.FailedInbounds = append(resp.FailedInbounds, overviewFailedInbound{
					InboundID: in.ID, ServerID: sv.ID, ServerName: sv.Name,
					Protocol: in.Protocol, Port: in.Port, SyncDetail: in.SyncDetail,
				})
			}
			// Best-effort chart data: a missing daily table must
			// not fail the whole summary (same pattern as the
			// inbound list, which ignores per-inbound traffic
			// errors).
			rows, err := s.Store.ListInboundTrafficDaily(ctx, in.ID, weekAgo)
			if err != nil {
				continue
			}
			for _, row := range rows {
				p, ok := byDate[row.Date]
				if !ok {
					p = &overviewDailyPoint{Date: row.Date}
					byDate[row.Date] = p
				}
				p.UpBytes += row.UpBytes
				p.DownBytes += row.DownBytes
			}
		}
	}
	// Seven days, oldest first, zero-filled: the chart always has
	// seven bars even on a fresh install.
	for d := 6; d >= 0; d-- {
		date := now.AddDate(0, 0, -d).Format("2006-01-02")
		if p, ok := byDate[date]; ok {
			resp.Daily = append(resp.Daily, *p)
		} else {
			resp.Daily = append(resp.Daily, overviewDailyPoint{Date: date})
		}
	}

	// Users: counts, expiring within 7 days, over the folded quota.
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	resp.UsersTotal = len(users)
	billed30d, err := s.Store.SumBilledTrafficAllUsers(ctx, now.AddDate(0, 0, -30))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	expiryDeadline := now.AddDate(0, 0, 7)
	for _, u := range users {
		if u.Status == core.StatusActive {
			resp.UsersActive++
		}
		if u.ExpiresAt != nil && now.Before(*u.ExpiresAt) && !u.ExpiresAt.After(expiryDeadline) {
			daysLeft := int(math.Ceil(time.Until(*u.ExpiresAt).Hours() / 24))
			if daysLeft < 0 {
				daysLeft = 0
			}
			resp.ExpiringUsers = append(resp.ExpiringUsers, overviewExpiringUser{
				UserID: u.ID, Username: u.Username, ExpiresAt: *u.ExpiresAt, DaysLeft: daysLeft,
			})
		}
		if core.IsOverLimitBilled(u, billed30d[u.ID]) {
			resp.OverLimitUsers = append(resp.OverLimitUsers, overviewOverLimitUser{
				UserID: u.ID, Username: u.Username,
				TrafficLimitBytes: u.TrafficLimitBytes, Billed30dBytes: billed30d[u.ID],
			})
		}
	}

	// Today / month traffic: attributed user traffic, summed from
	// the per-user aggregates (same source as the users list).
	sumTotals := func(since time.Time) (int64, error) {
		perUser, err := s.Store.SumTrafficAllUsers(ctx, since)
		if err != nil {
			return 0, err
		}
		var total int64
		for _, v := range perUser {
			total += v
		}
		return total, nil
	}
	if resp.TrafficTodayBytes, err = sumTotals(todayStart()); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	if resp.TrafficMonthBytes, err = sumTotals(monthStart); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Certificate state: the same snapshot GET /cert/status
	// returns, read here instead of issuing a second request.
	resp.Cert = s.certStatusSnapshot(ctx)

	// Recent audit activity (newest first).
	if logs, err := s.Store.ListAudit(ctx, 8); err == nil {
		resp.RecentAudit = logs
	}

	writeJSON(w, http.StatusOK, resp)
}

// certStatusSnapshot builds the cert status body without writing a
// response — the overview shares it with handleCertStatus (cert.go),
// which keeps its own write path. The two must stay in sync: both
// read the configured domain setting and the live Holder.
func (s *Server) certStatusSnapshot(ctx context.Context) certStatusResponse {
	resp := certStatusResponse{}
	if v, ok, _ := s.Store.GetSetting(ctx, "acme.domain"); ok {
		resp.ConfiguredDomain = v
	}
	h := s.certHolder
	if h == nil || !h.Enabled() {
		resp.Enabled = false
		return resp
	}
	resp.Status = h.Get().Status(ctx)
	return resp
}
