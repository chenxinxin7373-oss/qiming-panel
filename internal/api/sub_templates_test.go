package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// V3 subscription templates (v0.3, ADR-033): template CRUD + the
// default switch + the plan binding + the Clash subscription
// picking the template up.
//
// The handlers are exercised through a mux carrying the exact route
// patterns router.go will register (the registration itself is the
// parent's step — see ADR-033 §5). Auth is the router middleware's
// job and is not exercised here; setup (users, plans, inbounds)
// goes through the full handler, like the other API tests.

const testTemplateContent = `proxies: null
proxy-groups:
  - name: 手动选择
    type: select
    include-all: true
    proxies:
      - __PROXY_PROVIDERS__
      - __PROXY_NODES__
  - name: 自动选择
    type: url-test
    include-all: true
    proxies:
      - __PROXY_PROVIDERS__
      - __PROXY_NODES__
    url: https://cp.cloudflare.com/generate_204
    interval: 300
rules:
  - MATCH,手动选择
`

// subTemplateMux registers the sub-template handlers the way
// router.go will (same patterns, same methods).
func subTemplateMux(srv *Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/admin/sub-templates", srv.handleListSubTemplates)
	mux.HandleFunc("POST /api/v1/admin/sub-templates", srv.handleCreateSubTemplate)
	mux.HandleFunc("GET /api/v1/admin/sub-templates/{id}", srv.handleGetSubTemplate)
	mux.HandleFunc("PATCH /api/v1/admin/sub-templates/{id}", srv.handlePatchSubTemplate)
	mux.HandleFunc("DELETE /api/v1/admin/sub-templates/{id}", srv.handleDeleteSubTemplate)
	mux.HandleFunc("POST /api/v1/admin/sub-templates/{id}/set-default", srv.handleSetDefaultSubTemplate)
	return mux
}

func createTemplate(t *testing.T, h http.Handler, name, content string) core.SubTemplate {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/sub-templates",
		fmt.Sprintf(`{"name":%q,"content":%q}`, name, content), "")
	expectCode(t, "create template "+name, code, http.StatusCreated, body)
	return mustDecode[core.SubTemplate](t, body)
}

func listTemplates(t *testing.T, h http.Handler) []core.SubTemplate {
	t.Helper()
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/sub-templates", "", "")
	expectCode(t, "list templates", code, http.StatusOK, body)
	return mustDecode[[]core.SubTemplate](t, body)
}

func createPlanForTemplate(t *testing.T, h http.Handler, admin, name string) core.Plan {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		fmt.Sprintf(`{"name":%q,"traffic_limit_bytes":100,"duration_days":30}`, name), admin)
	expectCode(t, "create plan "+name, code, http.StatusCreated, body)
	return mustDecode[core.Plan](t, body)
}

func TestSubTemplateCRUDAndDefault(t *testing.T) {
	_, srv, _, _ := newSimpleTestServer(t, "fake")
	h := subTemplateMux(srv)

	// Bad creates are rejected before anything is stored.
	code, _, _ := doReq(t, h, "POST", "/api/v1/admin/sub-templates",
		`{"name":"","content":"proxies: null"}`, "")
	expectCode(t, "blank name", code, http.StatusBadRequest, "")
	code, _, _ = doReq(t, h, "POST", "/api/v1/admin/sub-templates",
		`{"name":"bad","content":"rules:\n  - MATCH,DIRECT\n"}`, "")
	expectCode(t, "no-anchor content", code, http.StatusBadRequest, "")
	code, _, _ = doReq(t, h, "POST", "/api/v1/admin/sub-templates",
		`{"name":"bad","format":"singbox","content":"proxies: null"}`, "")
	expectCode(t, "non-clash format", code, http.StatusBadRequest, "")

	a := createTemplate(t, h, "模板A", testTemplateContent)
	b := createTemplate(t, h, "模板B", testTemplateContent)
	if a.Format != "clash" || a.IsDefault || b.IsDefault {
		t.Fatalf("new templates must be clash and not default: %+v %+v", a, b)
	}
	if a.Content != testTemplateContent {
		t.Fatalf("stored content differs: %q", a.Content)
	}

	// Unknown id: 404 on every single-template route.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/admin/sub-templates/9999"},
		{"PATCH", "/api/v1/admin/sub-templates/9999"},
		{"DELETE", "/api/v1/admin/sub-templates/9999"},
		{"POST", "/api/v1/admin/sub-templates/9999/set-default"},
	} {
		code, _, _ := doReq(t, h, tc.method, tc.path, `{}`, "")
		expectCode(t, tc.method+" unknown template", code, http.StatusNotFound, "")
	}

	// Set-default is unique: promoting B demotes A, and the list
	// shows the default first.
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/sub-templates/%d/set-default", a.ID), "", "")
	expectCode(t, "set-default A", code, http.StatusOK, body)
	if got := mustDecode[core.SubTemplate](t, body); !got.IsDefault {
		t.Fatalf("set-default A did not mark default: %+v", got)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/sub-templates/%d/set-default", b.ID), "", "")
	expectCode(t, "set-default B", code, http.StatusOK, body)
	listed := listTemplates(t, h)
	if len(listed) != 2 || listed[0].ID != b.ID || !listed[0].IsDefault || listed[1].ID != a.ID || listed[1].IsDefault {
		t.Fatalf("list after set-default B: %+v", listed)
	}

	// PATCH is_default=true promotes through the same path, and
	// PATCH validates content the same way as create.
	code, _, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/sub-templates/%d", a.ID),
		`{"content":"rules:\n  - MATCH,DIRECT\n"}`, "")
	expectCode(t, "patch invalid content", code, http.StatusBadRequest, "")
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/sub-templates/%d", a.ID),
		`{"name":"模板A改名","is_default":true}`, "")
	expectCode(t, "patch A", code, http.StatusOK, body)
	patched := mustDecode[core.SubTemplate](t, body)
	if patched.Name != "模板A改名" || !patched.IsDefault {
		t.Fatalf("patched A: %+v", patched)
	}
	listed = listTemplates(t, h)
	if listed[0].ID != a.ID || !listed[0].IsDefault || listed[1].IsDefault {
		t.Fatalf("list after patch-promote A: %+v", listed)
	}

	// GET one + delete: the deleted row is gone afterwards.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/sub-templates/%d", b.ID), "", "")
	expectCode(t, "get B", code, http.StatusOK, body)
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/sub-templates/%d", b.ID), "", "")
	expectCode(t, "delete B", code, http.StatusNoContent, "")
	code, _, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/sub-templates/%d", b.ID), "", "")
	expectCode(t, "get deleted B", code, http.StatusNotFound, "")
	if listed := listTemplates(t, h); len(listed) != 1 || listed[0].ID != a.ID {
		t.Fatalf("list after delete B: %+v", listed)
	}
}

func TestSubTemplateDeleteReferenced409(t *testing.T) {
	_, srv, h, admin := newSimpleTestServer(t, "fake")
	tmux := subTemplateMux(srv)

	tpl := createTemplate(t, tmux, "绑定模板", testTemplateContent)
	plan := createPlanForTemplate(t, h, admin, "月卡")

	// Binding to a non-existent template is a 400.
	code, _, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		`{"template_id":9999}`, admin)
	expectCode(t, "bind unknown template", code, http.StatusBadRequest, "")

	// Bind, then delete is refused with 409.
	code, body, _ := doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		fmt.Sprintf(`{"template_id":%d}`, tpl.ID), admin)
	expectCode(t, "bind template", code, http.StatusOK, body)
	if got := mustDecode[core.Plan](t, body); got.TemplateID == nil || *got.TemplateID != tpl.ID {
		t.Fatalf("bound plan: %+v", got)
	}
	code, body, _ = doReq(t, tmux, "DELETE", fmt.Sprintf("/api/v1/admin/sub-templates/%d", tpl.ID), "", "")
	expectCode(t, "delete referenced template", code, http.StatusConflict, body)
	if !strings.Contains(body, "套餐") {
		t.Fatalf("409 body should explain in Chinese: %q", body)
	}

	// Clear the binding (null) and the delete goes through.
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		`{"template_id":null}`, admin)
	expectCode(t, "clear template binding", code, http.StatusOK, body)
	if got := mustDecode[core.Plan](t, body); got.TemplateID != nil {
		t.Fatalf("cleared plan still has template: %+v", got)
	}
	code, _, _ = doReq(t, tmux, "DELETE", fmt.Sprintf("/api/v1/admin/sub-templates/%d", tpl.ID), "", "")
	expectCode(t, "delete unreferenced template", code, http.StatusNoContent, "")
}

// templateSubSetup builds a user on a plan with one VLESS inbound
// granted, and returns the full handler, the admin cookie, the user
// id and the inbound's node name (read from the built-in Clash
// render, so the test never hard-codes a generated name).
func templateSubSetup(t *testing.T) (http.Handler, *Server, string, int64, string) {
	t.Helper()
	_, srv, h, admin := newSimpleTestServer(t, "fake")
	userID := protoTestUser(t, h, admin)
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple vless create", code, http.StatusCreated, body)
	in := mustDecode[simpleCreated](t, body).Inbound
	protoGrant(t, h, admin, userID, in.ID)
	issued := issueTemp(t, h, admin, userID, `{}`)
	// Built-in render first: capture the node name for later
	// assertions (the name is generated from the inbound).
	subMux := http.NewServeMux()
	subMux.HandleFunc("GET /sub/{token}", srv.handleSubscription)
	code, plain, _ := doReq(t, subMux, "GET", "/sub/"+issued.Token+"?client=clash", "", "")
	expectCode(t, "built-in clash pull", code, http.StatusOK, plain)
	if strings.Contains(plain, "proxy-groups:") {
		t.Fatalf("built-in render must not carry proxy-groups:\n%s", plain)
	}
	var nodeName string
	for _, line := range strings.Split(plain, "\n") {
		if strings.HasPrefix(line, "  - name: ") {
			nodeName = strings.TrimPrefix(line, "  - name: ")
			break
		}
	}
	if nodeName == "" {
		t.Fatalf("built-in render has no node name:\n%s", plain)
	}
	return h, srv, admin, userID, nodeName
}

func pullClash(t *testing.T, srv *Server, token string) (int, string) {
	t.Helper()
	subMux := http.NewServeMux()
	subMux.HandleFunc("GET /sub/{token}", srv.handleSubscription)
	code, body, _ := doReq(t, subMux, "GET", "/sub/"+token+"?client=clash", "", "")
	return code, body
}

func TestSubscriptionUsesPlanTemplate(t *testing.T) {
	h, srv, admin, _, nodeName := templateSubSetup(t)
	tmux := subTemplateMux(srv)

	tpl := createTemplate(t, tmux, "订阅模板", testTemplateContent)
	plan := createPlanForTemplate(t, h, admin, "月卡")
	// A second user on the plan (protoTestUser's user has no plan):
	// the subscription must follow the plan's template.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
		fmt.Sprintf(`{"username":"tpluser","password":"UserPass123","plan_id":%d}`, plan.ID), admin)
	expectCode(t, "create plan user", code, http.StatusCreated, body)
	planUserID := mustDecode[core.User](t, body).ID
	// Grant the plan user the same inbound: reuse the inbound from
	// the setup user by granting via the same inbound id — the
	// setup's inbound is the only one, so list it back.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/inbounds", "", admin)
	expectCode(t, "list inbounds", code, http.StatusOK, body)
	inbounds := mustDecode[[]core.Inbound](t, body)
	if len(inbounds) == 0 {
		t.Fatal("no inbounds")
	}
	protoGrant(t, h, admin, planUserID, inbounds[0].ID)
	issued := issueTemp(t, h, admin, planUserID, `{}`)

	// 1: no template anywhere — built-in render.
	code, out := pullClash(t, srv, issued.Token)
	expectCode(t, "clash without template", code, http.StatusOK, out)
	if strings.Contains(out, "proxy-groups:") || !strings.Contains(out, "  - name: "+nodeName) {
		t.Fatalf("expected built-in render, got:\n%s", out)
	}

	// 2: bind the template to the plan — the subscription carries
	// the template's proxy-groups and the node name in the flow list.
	code, _, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		fmt.Sprintf(`{"template_id":%d}`, tpl.ID), admin)
	expectCode(t, "bind template to plan", code, http.StatusOK, "")
	code, out = pullClash(t, srv, issued.Token)
	expectCode(t, "clash with plan template", code, http.StatusOK, out)
	for _, want := range []string{"proxy-groups:", "- name: 手动选择", "- name: 自动选择",
		"- [" + nodeName + "]", "proxies:\n  - name: " + nodeName} {
		if !strings.Contains(out, want) {
			t.Fatalf("templated render missing %q:\n%s", want, out)
		}
	}

	// 3: unbind the plan, set the template as the default — the
	// subscription still renders through the template.
	code, _, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/plans/%d", plan.ID),
		`{"template_id":null}`, admin)
	expectCode(t, "unbind plan template", code, http.StatusOK, "")
	code, _, _ = doReq(t, tmux, "POST", fmt.Sprintf("/api/v1/admin/sub-templates/%d/set-default", tpl.ID), "", "")
	expectCode(t, "set default template", code, http.StatusOK, "")
	code, out = pullClash(t, srv, issued.Token)
	expectCode(t, "clash with default template", code, http.StatusOK, out)
	if !strings.Contains(out, "proxy-groups:") || !strings.Contains(out, "- ["+nodeName+"]") {
		t.Fatalf("expected default-template render, got:\n%s", out)
	}
}
