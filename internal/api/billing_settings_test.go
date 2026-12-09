package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// postJSON is the POST twin of patchJSON (billing_test.go): POST a
// path and require 200, returning the decoded body.
func postJSON(t *testing.T, h http.Handler, cookie, path, body string) string {
	t.Helper()
	code, resp, _ := doReq(t, h, "POST", path, body, cookie)
	if code != http.StatusOK {
		t.Fatalf("POST %s (%s): code %d, body %s", path, body, code, resp)
	}
	return resp
}

func getBillingSettings(t *testing.T, h http.Handler, cookie string) billingSettings {
	t.Helper()
	code, resp, _ := doReq(t, h, "GET", "/api/v1/admin/billing/settings", "", cookie)
	if code != http.StatusOK {
		t.Fatalf("GET billing/settings: code %d, body %s", code, resp)
	}
	var bs billingSettings
	if err := json.Unmarshal([]byte(resp), &bs); err != nil {
		t.Fatalf("decode billing settings: %v", err)
	}
	return bs
}

func setUserExpiry(t *testing.T, h http.Handler, cookie string, id int64, expires string, status string) {
	t.Helper()
	body := fmt.Sprintf(`{"expires_at":%q,"status":%q}`, expires, status)
	patchJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d", id), body)
}

// TestBillingSettingsDefaultsAndValidation pins ADR-031: the
// defaults are 1024 + natural-day on, only 1000/1024 are accepted,
// and a POST round-trips through GET.
func TestBillingSettingsDefaultsAndValidation(t *testing.T) {
	stub := &stubApply{}
	_, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()

	bs := getBillingSettings(t, h, cookie)
	if bs.TrafficUnitBase != 1024 || !bs.RenewalNaturalDay {
		t.Fatalf("defaults = %+v, want {1024 true}", bs)
	}
	postJSON(t, h, cookie, "/api/v1/admin/billing/settings", `{"traffic_unit_base":1000}`)
	if bs := getBillingSettings(t, h, cookie); bs.TrafficUnitBase != 1000 {
		t.Fatalf("after POST base = %d, want 1000", bs.TrafficUnitBase)
	}
	code, resp, _ := doReq(t, h, "POST", "/api/v1/admin/billing/settings", `{"traffic_unit_base":1001}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("base 1001: code %d, want 400 (%s)", code, resp)
	}
	code, resp, _ = doReq(t, h, "POST", "/api/v1/admin/billing/settings", `{"traffic_unit_base":1024,"renewal_natural_day":false}`, cookie)
	if code != http.StatusOK {
		t.Fatalf("valid POST: code %d, body %s", code, resp)
	}
	if bs := getBillingSettings(t, h, cookie); bs.TrafficUnitBase != 1024 || bs.RenewalNaturalDay {
		t.Fatalf("after second POST = %+v, want {1024 false}", bs)
	}
	code, _, _ = doReq(t, h, "POST", "/api/v1/admin/billing/settings", `{"unknown_field":1}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("unknown field: code %d, want 400", code)
	}
}

// TestRenewUserNaturalDay pins the ADR-031 expiry math: with
// natural-day on, a renewal lands at 23:59:59 local on (base date +
// days); with it off, it is exactly base + N×24h.
func TestRenewUserNaturalDay(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	setupSyncInbound(t, h, cookie)

	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername alice: %v", err)
	}
	// Fixed future base so the date math is deterministic: 2030-06-15
	// 10:30 local. Renewing +30d must land on 2030-07-15 23:59:59.
	base := time.Date(2030, 6, 15, 10, 30, 0, 0, time.Local)
	setUserExpiry(t, h, cookie, alice.ID, base.Format(time.RFC3339), "active")
	postJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d/renew", alice.ID), `{"days":30}`)
	u, err := st.GetUserByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if u.ExpiresAt == nil {
		t.Fatal("renewed user has no expiry")
	}
	y, m, d := u.ExpiresAt.In(time.Local).Date()
	hh, mm, ss := u.ExpiresAt.In(time.Local).Clock()
	if y != 2030 || m != time.July || d != 15 || hh != 23 || mm != 59 || ss != 59 {
		t.Fatalf("natural-day expiry = %v, want 2030-07-15 23:59:59 local", u.ExpiresAt)
	}

	// Natural-day off: exactly base + 30×24h.
	postJSON(t, h, cookie, "/api/v1/admin/billing/settings", `{"renewal_natural_day":false}`)
	// Reset the base first (the renewed expiry is now the base).
	setUserExpiry(t, h, cookie, alice.ID, base.Format(time.RFC3339), "active")
	postJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d/renew", alice.ID), `{"days":30}`)
	u, err = st.GetUserByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if want := base.AddDate(0, 0, 30); !u.ExpiresAt.Equal(want) {
		t.Fatalf("rolling expiry = %v, want %v", u.ExpiresAt, want)
	}
}

// TestRenewUserFromNowAndReactivates: an expired user renews from
// now (not from its stale expiry), lands in the future, and flips
// back to active immediately — the same restore path as PATCH.
func TestRenewUserFromNowAndReactivates(t *testing.T) {
	stub := &stubApply{}
	st, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()
	ctx := context.Background()
	setupSyncInbound(t, h, cookie)

	alice, err := st.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername alice: %v", err)
	}
	past := time.Now().Add(-48 * time.Hour).Format(time.RFC3339)
	setUserExpiry(t, h, cookie, alice.ID, past, "expired")
	postJSON(t, h, cookie, fmt.Sprintf("/api/v1/admin/users/%d/renew", alice.ID), `{"days":30}`)
	u, err := st.GetUserByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if u.Status != core.StatusActive {
		t.Fatalf("renewed expired user status = %q, want active", u.Status)
	}
	if u.ExpiresAt == nil || !u.ExpiresAt.After(time.Now()) {
		t.Fatalf("renewed expiry = %v, want a future time", u.ExpiresAt)
	}
	// Renewed from now, not from the stale expiry: the new expiry is
	// within ~31 days, not ~28 (stale base + 30d would be ~28d out).
	if u.ExpiresAt.After(time.Now().Add(31 * 24 * time.Hour)) {
		t.Fatalf("renewed expiry = %v, too far out — renewed from the stale base?", u.ExpiresAt)
	}
}

// TestRenewUserValidation: days bounds and unknown users.
func TestRenewUserValidation(t *testing.T) {
	stub := &stubApply{}
	_, srv, h, cookie := newSyncTestServer(t, stub, syncCfg(t, stub, 0))
	defer srv.StopAutoApply()

	for _, body := range []string{`{"days":0}`, `{"days":3651}`, `{}`} {
		code, resp, _ := doReq(t, h, "POST", "/api/v1/admin/users/1/renew", body, cookie)
		if code != http.StatusBadRequest {
			t.Fatalf("renew %s: code %d, want 400 (%s)", body, code, resp)
		}
	}
	code, _, _ := doReq(t, h, "POST", "/api/v1/admin/users/99999/renew", `{"days":30}`, cookie)
	if code != http.StatusNotFound {
		t.Fatalf("renew unknown user: code %d, want 404", code)
	}
}
