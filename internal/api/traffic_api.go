// Traffic read endpoints (v0.2 P1, ADR-012): the numbers the
// inbound list and the user detail page show. Read-only; they change
// no write logic. All sums read the daily tables the collector (or
// an Agent heartbeat) wrote — never a live Xray counter — so the
// numbers are stable across a Master restart and agree with the
// scanner's quota decisions, which read the same rows.
package api

import (
	"net/http"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// trafficWindowDays is how far back the "total" figures reach: the
// retention window (default 90 days, ADR-012). The collector prunes
// older rows, so summing further back would change nothing — the
// window is the data, not just a display choice.
func (s *Server) trafficWindowDays() int {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	if s.trafficCfg.RetentionDays > 0 {
		return s.trafficCfg.RetentionDays
	}
	return 90
}

// todayStart is local midnight today: the "today" figures are stamped
// by date, so the window is the calendar day, not the last 24h.
func todayStart() time.Time {
	now := time.Now()
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
}

// trafficDailyPoint is one day of traffic in a detail response.
// BilledBytes is the day's folded (billable) traffic (ADR-025);
// Up/DownBytes stay raw.
type trafficDailyPoint struct {
	Date        string `json:"date"`
	UpBytes     int64  `json:"up_bytes"`
	DownBytes   int64  `json:"down_bytes"`
	BilledBytes int64  `json:"billed_bytes"`
}

// userTrafficResponse is GET /api/v1/admin/users/{id}/traffic: today
// + the 30-day quota window (the same window the scanner and the
// subscription gate use) + the daily history + the quota verdict.
// The window/today billed totals are the quota numbers (ADR-025);
// the raw up/down totals are kept alongside for reconciliation.
type userTrafficResponse struct {
	UserID            int64               `json:"user_id"`
	TodayUpBytes      int64               `json:"today_up_bytes"`
	TodayDownBytes    int64               `json:"today_down_bytes"`
	TodayBilledBytes  int64               `json:"today_billed_bytes"`
	WindowUpBytes     int64               `json:"window_up_bytes"`
	WindowDownBytes   int64               `json:"window_down_bytes"`
	WindowBilledBytes int64               `json:"window_billed_bytes"`
	WindowDays        int                 `json:"window_days"`
	LimitBytes        int64               `json:"limit_bytes"`
	OverLimit         bool                `json:"over_limit"`
	Daily             []trafficDailyPoint `json:"daily"`
}

// GET /api/v1/admin/users/{id}/traffic — one user's traffic: today,
// the 30-day quota window, and the daily history (oldest first).
// Daily rows are per (user, node), so the history aggregates across
// the user's nodes: one point per day.
func (s *Server) handleUserTraffic(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil || u == nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	ctx := r.Context()
	since := time.Now().AddDate(0, 0, -30)
	rows, err := s.Store.ListTrafficDailyByUser(ctx, userID, since)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	resp := userTrafficResponse{
		UserID: userID, WindowDays: 30, LimitBytes: u.TrafficLimitBytes,
		Daily: []trafficDailyPoint{},
	}
	byDate := map[string]*trafficDailyPoint{}
	var order []string
	for _, row := range rows {
		p, ok := byDate[row.Date]
		if !ok {
			p = &trafficDailyPoint{Date: row.Date}
			byDate[row.Date] = p
			order = append(order, row.Date)
		}
		p.UpBytes += row.UpBytes
		p.DownBytes += row.DownBytes
		p.BilledBytes += row.BilledBytes
		resp.WindowUpBytes += row.UpBytes
		resp.WindowDownBytes += row.DownBytes
		resp.WindowBilledBytes += row.BilledBytes
	}
	for _, date := range order {
		resp.Daily = append(resp.Daily, *byDate[date])
	}
	today := time.Now().Format("2006-01-02")
	if p, ok := byDate[today]; ok {
		resp.TodayUpBytes = p.UpBytes
		resp.TodayDownBytes = p.DownBytes
		resp.TodayBilledBytes = p.BilledBytes
	}
	// Quota verdict on folded traffic (ADR-025), not raw bytes.
	resp.OverLimit = core.IsOverLimitBilled(*u, resp.WindowBilledBytes)
	writeJSON(w, http.StatusOK, resp)
}

// inboundTrafficResponse is GET /api/v1/admin/inbounds/{id}/traffic:
// today + the retention-window total + the daily history.
type inboundTrafficResponse struct {
	InboundID      int64               `json:"inbound_id"`
	TodayUpBytes   int64               `json:"today_up_bytes"`
	TodayDownBytes int64               `json:"today_down_bytes"`
	TotalUpBytes   int64               `json:"total_up_bytes"`
	TotalDownBytes int64               `json:"total_down_bytes"`
	TotalDays      int                 `json:"total_days"`
	Daily          []trafficDailyPoint `json:"daily"`
}

// GET /api/v1/admin/inbounds/{id}/traffic — one inbound's traffic:
// today, the retention-window total, and the daily history (oldest
// first). The total is the inbound's whole traffic — attributed users
// plus unattributed bytes — from inbound_traffic_stats.
func (s *Server) handleInboundTraffic(w http.ResponseWriter, r *http.Request) {
	inboundID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetInboundByID(r.Context(), inboundID); err != nil {
		http.Error(w, "inbound not found", http.StatusNotFound)
		return
	}
	ctx := r.Context()
	days := s.trafficWindowDays()
	since := time.Now().AddDate(0, 0, -days)
	rows, err := s.Store.ListInboundTrafficDaily(ctx, inboundID, since)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	resp := inboundTrafficResponse{
		InboundID: inboundID, TotalDays: days,
		Daily: []trafficDailyPoint{},
	}
	today := time.Now().Format("2006-01-02")
	for _, row := range rows {
		resp.Daily = append(resp.Daily, trafficDailyPoint{Date: row.Date, UpBytes: row.UpBytes, DownBytes: row.DownBytes})
		resp.TotalUpBytes += row.UpBytes
		resp.TotalDownBytes += row.DownBytes
		if row.Date == today {
			resp.TodayUpBytes = row.UpBytes
			resp.TodayDownBytes = row.DownBytes
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
