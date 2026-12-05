package api

import (
	"fmt"
	"net/http"
	"testing"
)

// TestAuditLogsEndpoint: the read side of audit_logs — list, filter
// by action / resource_type / actor, and paginate with limit/offset.
func TestAuditLogsEndpoint(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	cookie := login(t, h, "admin", "AdminPass123")

	// Generate a few audited writes: a plan, a user, an inbound.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"月卡","traffic_limit_bytes":100,"duration_days":30}`, cookie)
	expectCode(t, "create plan", code, http.StatusCreated, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"carol","password":"Pass12345","role":"user"}`, cookie)
	expectCode(t, "create user", code, http.StatusCreated, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":24443,"name":"n1","settings":{"clients":[],"decryption":"none"},"stream_settings":%s}`, realitySettings), cookie)
	expectCode(t, "create inbound", code, http.StatusCreated, body)

	type auditPage struct {
		Logs []struct {
			Action string `json:"action"`
			Target string `json:"target"`
		} `json:"logs"`
		Total  int `json:"total"`
		Limit  int `json:"limit"`
		Offset int `json:"offset"`
	}
	get := func(path string) auditPage {
		code, body, _ := doReq(t, h, "GET", path, "", cookie)
		expectCode(t, "GET "+path, code, http.StatusOK, body)
		return mustDecode[auditPage](t, body)
	}

	all := get("/api/v1/admin/audit-logs")
	if all.Total < 3 {
		t.Fatalf("total=%d, want at least 3 (plan+user+inbound creates)", all.Total)
	}
	// The login itself is audited too; the newest row is the inbound create.
	if len(all.Logs) == 0 || all.Logs[0].Action != "inbound.create" {
		t.Fatalf("newest log action=%q, want inbound.create", all.Logs[0].Action)
	}

	byAction := get("/api/v1/admin/audit-logs?action=plan.create")
	if byAction.Total != 1 || byAction.Logs[0].Target != "月卡" {
		t.Fatalf("action filter: %+v", byAction)
	}
	byResource := get("/api/v1/admin/audit-logs?resource_type=user")
	if byResource.Total < 1 {
		t.Fatalf("resource_type=user total=%d, want >= 1", byResource.Total)
	}
	for _, l := range byResource.Logs {
		// "login" has no "user." prefix, so it must not match.
		if l.Action != "user.create" {
			t.Fatalf("resource_type=user returned action %q", l.Action)
		}
	}
	byActor := get("/api/v1/admin/audit-logs?actor=1")
	if byActor.Total < 3 {
		t.Fatalf("actor=1 total=%d, want >= 3", byActor.Total)
	}
	// actor=2 (carol) has no audit rows: she never performed a write.
	byNobody := get("/api/v1/admin/audit-logs?actor=999")
	if byNobody.Total != 0 || len(byNobody.Logs) != 0 {
		t.Fatalf("actor=999: %+v, want empty", byNobody)
	}
	// Pagination: limit=2 walks the list without overlap.
	p1 := get("/api/v1/admin/audit-logs?limit=2&offset=0")
	p2 := get("/api/v1/admin/audit-logs?limit=2&offset=2")
	if len(p1.Logs) != 2 || len(p2.Logs) == 0 {
		t.Fatalf("pagination p1=%d p2=%d", len(p1.Logs), len(p2.Logs))
	}
	if p1.Logs[0].Action == p2.Logs[0].Action && p1.Logs[0].Target == p2.Logs[0].Target {
		t.Fatalf("pages overlap: %+v vs %+v", p1.Logs[0], p2.Logs[0])
	}
	if p1.Total != all.Total {
		t.Fatalf("paged total=%d, want %d", p1.Total, all.Total)
	}

	// Non-admin cannot read the audit log (RequireAdmin).
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"dave","password":"Pass12345","role":"user"}`, cookie)
	expectCode(t, "create dave", code, http.StatusCreated, body)
	daveCookie := login(t, h, "dave", "Pass12345")
	code, _, _ = doReq(t, h, "GET", "/api/v1/admin/audit-logs", "", daveCookie)
	if code != http.StatusForbidden {
		t.Fatalf("non-admin audit read: got %d, want 403", code)
	}
	// Bad actor param is a 400, not a silent ignore.
	code, _, _ = doReq(t, h, "GET", "/api/v1/admin/audit-logs?actor=abc", "", cookie)
	if code != http.StatusBadRequest {
		t.Fatalf("actor=abc: got %d, want 400", code)
	}
}
