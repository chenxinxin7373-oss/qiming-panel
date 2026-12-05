package api

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// TestPlanCRUD: GET one / PATCH fields / DELETE, including the 409
// when a user still references the plan.
func TestPlanCRUD(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	cookie := login(t, h, "admin", "AdminPass123")

	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30,"price_note":"原价"}`, cookie)
	expectCode(t, "create plan", code, http.StatusCreated, body)
	plan := mustDecode[core.Plan](t, body)

	// GET one.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID), "", cookie)
	expectCode(t, "get plan", code, http.StatusOK, body)
	got := mustDecode[core.Plan](t, body)
	if got.Name != "月卡" || got.DurationDays != 30 {
		t.Fatalf("get plan: %+v", got)
	}
	// GET missing is a 404.
	code, _, _ = doReq(t, h, "GET", "/api/v1/admin/plans/9999", "", cookie)
	if code != http.StatusNotFound {
		t.Fatalf("get missing plan: got %d, want 404", code)
	}

	// PATCH: rename, quota, duration, price note; node_group_id null clears.
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		`{"name":"季卡","traffic_limit_bytes":214748364800,"duration_days":90,"price_note":"新价","node_group_id":null}`, cookie)
	expectCode(t, "patch plan", code, http.StatusOK, body)
	patched := mustDecode[core.Plan](t, body)
	if patched.Name != "季卡" || patched.TrafficLimitBytes != 214748364800 || patched.DurationDays != 90 || patched.PriceNote != "新价" {
		t.Fatalf("patched plan: %+v", patched)
	}
	// PATCH with an unknown field is a 400; bad values are 400s.
	code, _, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		`{"bogus":1}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("patch unknown field: got %d, want 400", code)
	}
	code, _, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		`{"traffic_limit_bytes":-1}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("patch negative quota: got %d, want 400", code)
	}
	code, _, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		`{"name":"  "}`, cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("patch blank name: got %d, want 400", code)
	}

	// DELETE is refused (409) while a user references the plan.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		fmt.Sprintf(`{"username":"carol","password":"Pass12345","role":"user","plan_id":%d}`, plan.ID), cookie)
	expectCode(t, "create user on plan", code, http.StatusCreated, body)
	code, body, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID), "", cookie)
	if code != http.StatusConflict {
		t.Fatalf("delete referenced plan: got %d, want 409 (body %q)", code, body)
	}
	// Unbind the user, then the delete succeeds.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", cookie)
	expectCode(t, "list users", code, http.StatusOK, body)
	users := mustDecode[[]core.User](t, body)
	var carolID int64
	for _, u := range users {
		if u.Username == "carol" {
			carolID = u.ID
		}
	}
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/users/%d", carolID),
		`{"plan_id":null}`, cookie)
	expectCode(t, "unbind plan", code, http.StatusOK, body)
	code, body, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID), "", cookie)
	expectCode(t, "delete unreferenced plan", code, http.StatusOK, body)
	code, _, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID), "", cookie)
	if code != http.StatusNotFound {
		t.Fatalf("get deleted plan: got %d, want 404", code)
	}
	// DELETE missing is a 404.
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID), "", cookie)
	if code != http.StatusNotFound {
		t.Fatalf("delete missing plan: got %d, want 404", code)
	}
}
