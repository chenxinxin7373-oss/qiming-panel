package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// Small-UX tests (ADR-023): random-port default, inbound
// drag-to-reorder, spiderX. All ports / keys below are obviously
// fake test values, never real credentials.

// createSimpleInbound creates one simple-mode VLESS+REALITY inbound
// on port via the fake xray keypair generator.
func createSimpleInbound(t *testing.T, h http.Handler, admin string, port int, extra string) core.Inbound {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":%d,"dest":"www.microsoft.com"%s}`, port, extra), admin)
	expectCode(t, fmt.Sprintf("create simple inbound :%d", port), code, http.StatusCreated, body)
	return mustDecode[simpleCreated](t, body).Inbound
}

func listInboundPorts(t *testing.T, h http.Handler, admin string) []core.Inbound {
	t.Helper()
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/inbounds?server_id=1", "", admin)
	expectCode(t, "list inbounds", code, http.StatusOK, body)
	return mustDecode[[]core.Inbound](t, body)
}

// TestSuggestPortRandomFree: the suggest-port endpoint returns a
// random free port in 10000-60000 — never 443, never a port an
// enabled inbound already uses, and not the same value every time.
func TestSuggestPortRandomFree(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	createSimpleInbound(t, h, admin, 443, "")
	createSimpleInbound(t, h, admin, 10000, "")
	createSimpleInbound(t, h, admin, 10001, "")
	taken := map[int]bool{443: true, 10000: true, 10001: true}
	seen := map[int]bool{}
	for i := 0; i < 10; i++ {
		code, body, _ := doReq(t, h, "GET", "/api/v1/admin/inbounds/suggest-port?server_id=1", "", admin)
		expectCode(t, "suggest-port", code, http.StatusOK, body)
		got := mustDecode[struct {
			Port int `json:"port"`
		}](t, body)
		if got.Port < 10000 || got.Port >= 60000 {
			t.Fatalf("suggest-port returned %d, want 10000-59999", got.Port)
		}
		if taken[got.Port] {
			t.Fatalf("suggest-port returned taken port %d", got.Port)
		}
		seen[got.Port] = true
	}
	if len(seen) < 2 {
		t.Fatalf("suggest-port returned the same port 10 times (%v): not random", seen)
	}
	code, _, _ := doReq(t, h, "GET", "/api/v1/admin/inbounds/suggest-port?server_id=999", "", admin)
	expectCode(t, "suggest-port unknown server", code, http.StatusBadRequest, "")
}

// TestReorderInbounds: drag-to-reorder persists dense sorts, the
// list follows the new order, and partial / duplicate / foreign ids
// are rejected without changing anything. A reorder never bumps
// config_version (display metadata, like a group change).
func TestReorderInbounds(t *testing.T) {
	st, _, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()
	a := createSimpleInbound(t, h, admin, 24443, "")
	b := createSimpleInbound(t, h, admin, 24444, "")
	c := createSimpleInbound(t, h, admin, 24445, "")
	listed := listInboundPorts(t, h, admin)
	if len(listed) != 3 || listed[0].Port != 24443 || listed[1].Port != 24444 || listed[2].Port != 24445 {
		t.Fatalf("initial list order wrong: %+v", listed)
	}
	// New inbounds append at max(sort)+1: 0, 1, 2.
	for i, want := range []int{0, 1, 2} {
		if listed[i].Sort != want {
			t.Fatalf("inbound :%d sort=%d, want %d", listed[i].Port, listed[i].Sort, want)
		}
	}
	versions := map[int64]int64{a.ID: a.ConfigVersion, b.ID: b.ConfigVersion, c.ID: c.ConfigVersion}

	reorder := func(ids []int64) (int, string) {
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = fmt.Sprintf("%d", id)
		}
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/reorder",
			fmt.Sprintf(`{"server_id":1,"ids":[%s]}`, strings.Join(parts, ",")), admin)
		return code, body
	}
	code, body := reorder([]int64{c.ID, a.ID, b.ID})
	expectCode(t, "reorder", code, http.StatusOK, body)
	listed = listInboundPorts(t, h, admin)
	if listed[0].Port != 24445 || listed[1].Port != 24443 || listed[2].Port != 24444 {
		t.Fatalf("reordered list wrong: %+v", listed)
	}
	for i, want := range []int{0, 1, 2} {
		if listed[i].Sort != want {
			t.Fatalf("after reorder :%d sort=%d, want dense %d", listed[i].Port, listed[i].Sort, want)
		}
		if listed[i].ConfigVersion != versions[listed[i].ID] {
			t.Fatalf("reorder bumped :%d version %d -> %d", listed[i].Port, versions[listed[i].ID], listed[i].ConfigVersion)
		}
	}
	// A fourth inbound still appends at the end (max+1 = 3).
	d := createSimpleInbound(t, h, admin, 24446, "")
	if got, err := st.GetInboundByID(ctx, d.ID); err != nil || got.Sort != 3 {
		t.Fatalf("appended inbound sort=%v err=%v, want 3", got, err)
	}
	// Rejections leave the order untouched.
	for name, ids := range map[string][]int64{
		"partial":  {c.ID, a.ID},
		"duplicate": {c.ID, c.ID, a.ID},
		"foreign":  {c.ID, a.ID, 9999},
	} {
		_ = name
		code, _ = reorder(ids)
		expectCode(t, "reorder "+name, code, http.StatusBadRequest, "")
	}
	listed = listInboundPorts(t, h, admin)
	if listed[0].Port != 24445 || listed[1].Port != 24443 || listed[2].Port != 24444 || listed[3].Port != 24446 {
		t.Fatalf("failed reorder changed the order: %+v", listed)
	}
}

// TestSimpleCreateSpiderX: a simple-mode REALITY inbound stores the
// spiderX in stream_settings, and the link / Clash subscriptions
// carry it while SingBox omits it. A spiderX without a leading /
// is a 400.
func TestSimpleCreateSpiderX(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	createSimpleInbound(t, h, admin, 24443, `,"spider_x":"/probe"`)
	listed := listInboundPorts(t, h, admin)
	if len(listed) != 1 || !strings.Contains(listed[0].StreamSettings, `"spiderX":"/probe"`) {
		t.Fatalf("stored stream_settings missing spiderX: %+v", listed)
	}
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"server_id":1,"protocol":"vless","port":24444,"dest":"www.microsoft.com","spider_x":"noslash"}`, admin)
	expectCode(t, "spider_x without leading /", code, http.StatusBadRequest, body)
}

// TestSubscriptionOrderFollowsInboundSort: subscriptions list nodes
// in inbound sort order, not grant order — and a reorder flips them.
func TestSubscriptionOrderFollowsInboundSort(t *testing.T) {
	st, _, h, admin := newSimpleTestServer(t, "fake")
	ctx := context.Background()
	a := createSimpleInbound(t, h, admin, 24443, "")
	b := createSimpleInbound(t, h, admin, 24444, "")
	// A user with a plan, granted on B first, then A: without the
	// sort, the subscription would list B (lower client id) first.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/plans",
		`{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}`, admin)
	expectCode(t, "create plan", code, http.StatusCreated, body)
	plan := mustDecode[core.Plan](t, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/users",
		fmt.Sprintf(`{"username":"alice","password":"AlicePass123","role":"user","plan_id":%d,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400,"traffic_reset_day":1}`, plan.ID), admin)
	expectCode(t, "create user", code, http.StatusCreated, body)
	user := mustDecode[core.User](t, body)
	for _, in := range []core.Inbound{b, a} {
		code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", user.ID),
			fmt.Sprintf(`{"inbound_id":%d}`, in.ID), admin)
		expectCode(t, "grant client", code, http.StatusCreated, body)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", user.ID), ``, admin)
	expectCode(t, "issue subscription", code, http.StatusCreated, body)
	issued := mustDecode[struct {
		Token string `json:"token"`
	}](t, body)
	subLinks := func() string {
		code, body, _ := doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
		expectCode(t, "pull links subscription", code, http.StatusOK, body)
		return body
	}
	links := subLinks()
	ia, ib := strings.Index(links, ":24443"), strings.Index(links, ":24444")
	if ia < 0 || ib < 0 {
		t.Fatalf("subscription missing a node:\n%s", links)
	}
	if ia > ib {
		t.Fatalf("subscription lists :24444 before :24443 (grant order, not sort):\n%s", links)
	}
	// Reorder to [B, A]: the subscription must flip too.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/inbounds/reorder",
		fmt.Sprintf(`{"server_id":1,"ids":[%d,%d]}`, b.ID, a.ID), admin)
	expectCode(t, "reorder for subscription", code, http.StatusOK, body)
	links = subLinks()
	ia, ib = strings.Index(links, ":24443"), strings.Index(links, ":24444")
	if ib > ia {
		t.Fatalf("subscription did not follow the reorder:\n%s", links)
	}
	// The store itself lists in sort order as well (desired-config
	// merge input).
	inbounds, err := st.ListInboundsByServer(ctx, 1)
	if err != nil {
		t.Fatalf("ListInboundsByServer: %v", err)
	}
	if len(inbounds) != 2 || inbounds[0].Port != 24444 || inbounds[1].Port != 24443 {
		t.Fatalf("store order after reorder: %+v", inbounds)
	}
}
