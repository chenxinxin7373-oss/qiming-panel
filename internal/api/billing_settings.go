package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// Billing settings (ADR-031): two keys in the settings table, no
// migration needed —
//   - billing.traffic_unit_base: "1000" or "1024" (default "1024").
//     The base every traffic figure is formatted with, frontend and
//     API alike, so a GB means the same thing on every page.
//   - billing.renewal_natural_day: "true" or "false" (default
//     "true"). When on, a renewal's new expiry snaps to the end of
//     the natural day (local 23:59:59) instead of base + N×24h.
const (
	settingTrafficUnitBase   = "billing.traffic_unit_base"
	settingRenewalNaturalDay = "billing.renewal_natural_day"
)

type billingSettings struct {
	TrafficUnitBase   int  `json:"traffic_unit_base"`
	RenewalNaturalDay bool `json:"renewal_natural_day"`
}

func (s *Server) getBillingSettings(ctx context.Context) billingSettings {
	bs := billingSettings{TrafficUnitBase: 1024, RenewalNaturalDay: true}
	if v, ok, _ := s.Store.GetSetting(ctx, settingTrafficUnitBase); ok {
		if v == "1000" {
			bs.TrafficUnitBase = 1000
		}
		// Any other stored value falls back to the 1024 default:
		// a bad row must not change what a GB means.
	}
	if v, ok, _ := s.Store.GetSetting(ctx, settingRenewalNaturalDay); ok {
		bs.RenewalNaturalDay = v != "false"
	}
	return bs
}

// GET /api/v1/admin/billing/settings — the two billing settings with
// their defaults applied (nothing is written until an admin POSTs).
func (s *Server) handleGetBillingSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.getBillingSettings(r.Context()))
}

// POST /api/v1/admin/billing/settings — partial update; unknown
// fields are rejected, bad values are rejected, and a successful
// write is audit-logged.
func (s *Server) handleUpdateBillingSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficUnitBase   *int  `json:"traffic_unit_base"`
		RenewalNaturalDay *bool `json:"renewal_natural_day"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.TrafficUnitBase == nil && req.RenewalNaturalDay == nil {
		http.Error(w, "nothing to update", http.StatusBadRequest)
		return
	}
	if req.TrafficUnitBase != nil && *req.TrafficUnitBase != 1000 && *req.TrafficUnitBase != 1024 {
		http.Error(w, "traffic_unit_base must be 1000 or 1024", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	if req.TrafficUnitBase != nil {
		v := "1024"
		if *req.TrafficUnitBase == 1000 {
			v = "1000"
		}
		if err := s.Store.SetSetting(ctx, settingTrafficUnitBase, v); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	if req.RenewalNaturalDay != nil {
		v := "true"
		if !*req.RenewalNaturalDay {
			v = "false"
		}
		if err := s.Store.SetSetting(ctx, settingRenewalNaturalDay, v); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	s.audit(r, "billing.settings", "", "")
	writeJSON(w, http.StatusOK, s.getBillingSettings(ctx))
}

// endOfNaturalDay returns the end of the Nth calendar day after t's
// local date (23:59:59 local time). A renewal anchored to the natural
// day never shortens service: renewing +30d on Dec 9 expires at the
// end of Jan 8, not Jan 8 15:00. Date arithmetic (not +N×24h) keeps
// the result stable across DST transitions.
func endOfNaturalDay(t time.Time, days int) time.Time {
	y, m, d := t.In(time.Local).Date()
	return time.Date(y, m, d+days, 23, 59, 59, 0, time.Local)
}

// POST /api/v1/admin/users/{id}/renew — server-side renewal
// (ADR-031). Body {"days": N} (1–3650). The base is the current
// expiry when it is still in the future, otherwise now — renewing
// early never throws away remaining days. With renewal_natural_day
// on (the default), the new expiry snaps to the end of the natural
// day; with it off, it is base + N×24h. The renewal-restore and
// re-activation side effects are shared with PATCH /users/{id} via
// finalizeUserPatch, so renewing a downgraded user inside its grace
// period restores the original plan and renewing an expired user
// re-activates it immediately.
func (s *Server) handleRenewUser(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	var req struct {
		Days int `json:"days"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Days < 1 || req.Days > 3650 {
		http.Error(w, "days must be between 1 and 3650", http.StatusBadRequest)
		return
	}
	bs := s.getBillingSettings(r.Context())
	now := time.Now()
	base := now
	if u.ExpiresAt != nil && u.ExpiresAt.After(now) {
		base = *u.ExpiresAt
	}
	var newExpiry time.Time
	if bs.RenewalNaturalDay {
		newExpiry = endOfNaturalDay(base, req.Days)
	} else {
		newExpiry = base.AddDate(0, 0, req.Days)
	}
	u.ExpiresAt = &newExpiry
	wasDisabled := u.Status == core.StatusDisabled
	changed, err := s.finalizeUserPatch(r.Context(), u, userID, wasDisabled, false, false, true, []string{"expires_at"})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "user.renew", u.Username, "changed: "+strings.Join(changed, ","))
	writeJSON(w, http.StatusOK, u)
}
