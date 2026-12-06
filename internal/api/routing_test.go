package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// createRoutingInbound creates a VLESS+REALITY inbound on the local
// test server. It has no client yet, so its desired config is the
// empty config until createRoutingClient grants one.
func createRoutingInbound(t *testing.T, h http.Handler, admin string, port int) int64 {
	t.Helper()
	body := fmt.Sprintf(`{"server_id":1,"protocol":"vless","port":%d,"name":"rt-%d","settings":{"clients":[]},"stream_settings":%s}`,
		port, port, realitySettings)
	code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds", body, admin)
	expectCode(t, "create routing inbound", code, http.StatusCreated, respBody)
	return mustDecode[struct {
		Inbound core.Inbound `json:"inbound"`
	}](t, respBody).Inbound.ID
}

// createRoutingUser creates one user for the routing tests; the
// same user can hold grants on several inbounds.
func createRoutingUser(t *testing.T, h http.Handler, admin, username string) int64 {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
		fmt.Sprintf(`{"username":%q,"password":"RtPass123","role":"user","expires_at":"2030-01-01T00:00:00Z"}`, username), admin)
	expectCode(t, "create routing user", code, http.StatusCreated, body)
	return mustDecode[core.User](t, body).ID
}

// createRoutingClient grants userID on inboundID: the desired
// config needs an active client, or the inbound builds the empty
// config.
func createRoutingClient(t *testing.T, h http.Handler, admin string, userID, inboundID int64) {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/clients", userID),
		fmt.Sprintf(`{"inbound_id":%d}`, inboundID), admin)
	expectCode(t, "create routing client", code, http.StatusCreated, body)
}

func createTestOutbound(t *testing.T, h http.Handler, admin string, name string) int64 {
	t.Helper()
	body := fmt.Sprintf(`{"name":%q,"kind":"trojan","settings":{"address":"203.0.113.10","port":443,"password":"test-only-password","security":"tls","serverName":"example.com"}}`, name)
	code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/outbounds", body, admin)
	expectCode(t, "create outbound", code, http.StatusCreated, respBody)
	return mustDecode[core.Outbound](t, respBody).ID
}

func createTestRule(t *testing.T, h http.Handler, admin string, body string) int64 {
	t.Helper()
	code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/rules", body, admin)
	expectCode(t, "create rule", code, http.StatusCreated, respBody)
	return mustDecode[core.RoutingRule](t, respBody).ID
}

func TestOutboundCRUD(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	// Invalid settings are refused at write time, not at apply time.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/outbounds",
		`{"name":"bad","kind":"trojan","settings":{"address":"203.0.113.10","port":443,"security":"tls"}}`, admin)
	expectCode(t, "trojan without password", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/outbounds",
		`{"name":"bad","kind":"wireguard","settings":{}}`, admin)
	expectCode(t, "unknown kind", code, http.StatusBadRequest, body)

	outID := createTestOutbound(t, h, admin, "relay-1")

	// Duplicate name on the same server conflicts.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/outbounds",
		`{"name":"relay-1","kind":"vless","settings":{"address":"203.0.113.11","port":443,"uuid":"11111111-2222-3333-4444-555555555555","security":"tls"}}`, admin)
	expectCode(t, "duplicate outbound name", code, http.StatusConflict, body)

	// List shows it; PATCH settings re-validates.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/servers/1/outbounds", "", admin)
	expectCode(t, "list outbounds", code, http.StatusOK, body)
	list := mustDecode[[]core.Outbound](t, body)
	if len(list) != 1 || list[0].Kind != "trojan" {
		t.Fatalf("outbound list: %+v", list)
	}
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/outbounds/%d", outID),
		`{"settings":{"address":"203.0.113.10","port":443,"password":"test-only-password","security":"tls","serverName":"example.com"},"kind":"trojan"}`, admin)
	expectCode(t, "patch outbound", code, http.StatusOK, body)
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/outbounds/%d", outID),
		`{"settings":{"address":"203.0.113.10","port":443,"security":"tls"}}`, admin)
	expectCode(t, "patch outbound bad settings", code, http.StatusBadRequest, body)

	// Delete works while unreferenced.
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/outbounds/%d", outID), "", admin)
	expectCode(t, "delete outbound", code, http.StatusNoContent, "")
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/servers/1/outbounds", "", admin)
	if list := mustDecode[[]core.Outbound](t, body); len(list) != 0 {
		t.Fatalf("outbound list after delete: %+v", list)
	}
}

func TestRoutingRuleCRUDAndValidation(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	ctx := context.Background()
	inID := createRoutingInbound(t, h, admin, 24460)
	createRoutingClient(t, h, admin, createRoutingUser(t, h, admin, "rtuser"), inID)
	outID := createTestOutbound(t, h, admin, "relay-1")

	// Validation: bad IP, geoip, bad port, unknown protocol, bad target.
	bad := []string{
		`{"kind":"ip","match_text":"999.0.0.1","target_kind":"freedom"}`,
		`{"kind":"domain","match_text":"geosite:cn","target_kind":"freedom"}`,
		`{"kind":"port","match_text":"70000","target_kind":"freedom"}`,
		`{"kind":"protocol","match_text":"ssh","target_kind":"freedom"}`,
		`{"kind":"domain","match_text":"example.com","target_kind":"outbound"}`,
		`{"kind":"domain","match_text":"example.com","target_kind":"outbound","target_outbound_id":999}`,
		`{"kind":"inbound","target_kind":"freedom"}`,
		fmt.Sprintf(`{"kind":"inbound","inbound_id":%d,"match_text":"x","target_kind":"freedom"}`, inID),
	}
	for i, b := range bad {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/rules", b, admin)
		expectCode(t, fmt.Sprintf("bad rule %d", i), code, http.StatusBadRequest, body)
	}

	ruleID := createTestRule(t, h, admin,
		`{"name":"block ads","kind":"domain","match_text":"domain:ads.example.com","target_kind":"blackhole"}`)
	rule2 := createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"example.com","target_kind":"outbound","target_outbound_id":%d}`, outID))

	// List is in match (sort) order.
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/servers/1/routing/rules", "", admin)
	expectCode(t, "list rules", code, http.StatusOK, body)
	rules := mustDecode[[]core.RoutingRule](t, body)
	if len(rules) != 2 || rules[0].ID != ruleID || rules[1].ID != rule2 {
		t.Fatalf("rule list order: %+v", rules)
	}

	// Creating a rule marks the inbound pending (the shared spec changed).
	in, err := st.GetInboundByID(ctx, inID)
	if err != nil || in.SyncStatus != "pending" {
		t.Fatalf("inbound after rule create: %+v err=%v", in, err)
	}

	// Reorder swaps the match order; a partial list is refused.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/rules/reorder",
		fmt.Sprintf(`{"rule_ids":[%d,%d]}`, rule2, ruleID), admin)
	expectCode(t, "reorder rules", code, http.StatusOK, body)
	rules = mustDecode[[]core.RoutingRule](t, body)
	if rules[0].ID != rule2 || rules[1].ID != ruleID || rules[0].Sort != 1 || rules[1].Sort != 2 {
		t.Fatalf("reordered rules: %+v", rules)
	}
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/rules/reorder",
		fmt.Sprintf(`{"rule_ids":[%d]}`, rule2), admin)
	expectCode(t, "partial reorder", code, http.StatusBadRequest, body)

	// A referenced outbound cannot be deleted or disabled.
	code, body, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/outbounds/%d", outID), "", admin)
	expectCode(t, "delete referenced outbound", code, http.StatusConflict, body)
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/outbounds/%d", outID),
		`{"enabled":false}`, admin)
	expectCode(t, "disable referenced outbound", code, http.StatusConflict, body)

	// Disabling a rule removes it from the spec (tester proves it below).
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/routing/rules/%d", rule2),
		`{"enabled":false}`, admin)
	expectCode(t, "disable rule", code, http.StatusOK, body)

	// Delete the rules, then the outbound frees up.
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/routing/rules/%d", ruleID), "", admin)
	expectCode(t, "delete rule", code, http.StatusNoContent, "")
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/routing/rules/%d", rule2), "", admin)
	expectCode(t, "delete rule 2", code, http.StatusNoContent, "")
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/outbounds/%d", outID), "", admin)
	expectCode(t, "delete freed outbound", code, http.StatusNoContent, "")
}

func TestRouteTestEndpoint(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	outID := createTestOutbound(t, h, admin, "relay-1")
	createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"domain:example.com","target_kind":"blackhole"}`)
	createTestRule(t, h, admin,
		fmt.Sprintf(`{"kind":"domain","match_text":"example.org","target_kind":"outbound","target_outbound_id":%d}`, outID))
	createTestRule(t, h, admin,
		`{"kind":"port","match_text":"443","target_kind":"blackhole"}`)

	test := func(body string, wantTag, wantSource string, wantRule int64) {
		t.Helper()
		code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/test", body, admin)
		expectCode(t, "route test "+body, code, http.StatusOK, respBody)
		res := mustDecode[xrayconf.MatchResult](t, respBody)
		if res.OutboundTag != wantTag || res.Source != wantSource || res.RuleID != wantRule {
			t.Fatalf("test %s: got %+v, want tag=%s source=%s rule=%d", body, res, wantTag, wantSource, wantRule)
		}
	}
	// First match wins: example.com hits the blackhole rule (rule 1).
	test(`{"domain":"mail.example.com"}`, "blackhole", "rule", 1)
	// Exact domain goes to the outbound (rule 2).
	test(`{"domain":"example.org"}`, "qm-out-1", "rule", 2)
	// Port rule (rule 3).
	test(`{"port":443}`, "blackhole", "rule", 3)
	// Nothing matches: default freedom.
	test(`{"domain":"other.example"}`, "freedom", "default", 0)
	// No input at all is refused.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/test", `{}`, admin)
	expectCode(t, "empty test", code, http.StatusBadRequest, body)
}

func TestInboundChainAndDesiredConfig(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	ctx := context.Background()
	inID := createRoutingInbound(t, h, admin, 24461)
	createRoutingClient(t, h, admin, createRoutingUser(t, h, admin, "rtuser"), inID)
	outID := createTestOutbound(t, h, admin, "relay-1")

	// Chain the inbound to the outbound.
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/chain", inID),
		fmt.Sprintf(`{"target_kind":"outbound","target_outbound_id":%d}`, outID), admin)
	expectCode(t, "set chain", code, http.StatusOK, body)
	chain := mustDecode[core.InboundChain](t, body)
	if chain.InboundID != inID || chain.TargetKind != "outbound" {
		t.Fatalf("chain: %+v", chain)
	}
	// A chain to freedom is not a thing — DELETE removes it.
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/inbounds/%d/chain", inID),
		`{"target_kind":"freedom"}`, admin)
	expectCode(t, "chain to freedom", code, http.StatusBadRequest, body)

	// The desired config carries the chain rule first, then the
	// outbound — and the tester reports the chain win.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", inID), "", admin)
	expectCode(t, "desired config", code, http.StatusOK, body)
	desired := mustDecode[struct {
		Config map[string]any `json:"config"`
		Empty  bool           `json:"empty"`
	}](t, body)
	if desired.Empty {
		t.Fatal("desired config is empty (want a serving config)")
	}
	routing, ok := desired.Config["routing"].(map[string]any)
	if !ok {
		t.Fatalf("desired config has no routing section: %v", desired.Config)
	}
	rules, ok := routing["rules"].([]any)
	if !ok || len(rules) != 1 {
		t.Fatalf("desired routing rules: %v", routing)
	}
	rule := rules[0].(map[string]any)
	if rule["outboundTag"] != "qm-out-1" {
		t.Fatalf("chain rule outboundTag = %v", rule["outboundTag"])
	}
	inboundTag, _ := rule["inboundTag"].([]any)
	if len(inboundTag) != 1 || inboundTag[0] != xrayconf.InboundTag(inID) {
		t.Fatalf("chain rule inboundTag = %v", inboundTag)
	}
	outbounds, _ := desired.Config["outbounds"].([]any)
	if len(outbounds) != 2 { // freedom + the trojan outbound
		t.Fatalf("desired outbounds: %v", outbounds)
	}

	// Tester: any traffic from this inbound chains to the outbound.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/test",
		fmt.Sprintf(`{"inbound_id":%d,"domain":"anything.example"}`, inID), admin)
	expectCode(t, "chain test", code, http.StatusOK, body)
	res := mustDecode[xrayconf.MatchResult](t, body)
	if res.Source != "chain" || res.OutboundTag != "qm-out-1" || res.InboundID != inID {
		t.Fatalf("chain test result: %+v", res)
	}

	// The chain marks the inbound pending.
	in, err := st.GetInboundByID(ctx, inID)
	if err != nil || in.SyncStatus != "pending" {
		t.Fatalf("inbound after chain set: %+v err=%v", in, err)
	}

	// DELETE the chain: desired config loses routing entirely
	// (no rules, no custom outbounds left), tester goes default.
	code, _, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/inbounds/%d/chain", inID), "", admin)
	expectCode(t, "delete chain", code, http.StatusNoContent, "")
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", inID), "", admin)
	expectCode(t, "desired config after chain delete", code, http.StatusOK, body)
	desired = mustDecode[struct {
		Config map[string]any `json:"config"`
		Empty  bool           `json:"empty"`
	}](t, body)
	if _, ok := desired.Config["routing"]; ok {
		t.Fatalf("desired config still has routing after chain delete: %v", desired.Config)
	}
}

func TestDesiredConfigWithRulesMerges(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	// Two serving inbounds on one server, one rule: both desired
	// configs must carry the identical spec, or the merge fails.
	in1 := createRoutingInbound(t, h, admin, 24462)
	in2 := createRoutingInbound(t, h, admin, 24463)
	userID := createRoutingUser(t, h, admin, "rtuser")
	createRoutingClient(t, h, admin, userID, in1)
	createRoutingClient(t, h, admin, userID, in2)
	createTestRule(t, h, admin,
		`{"kind":"domain","match_text":"domain:example.com","target_kind":"blackhole"}`)
	for _, inID := range []int64{in1, in2} {
		code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", inID), "", admin)
		expectCode(t, "desired config", code, http.StatusOK, body)
		desired := mustDecode[struct {
			Config map[string]any `json:"config"`
		}](t, body)
		routing, ok := desired.Config["routing"].(map[string]any)
		if !ok {
			t.Fatalf("inbound %d: no routing section", inID)
		}
		rules, _ := routing["rules"].([]any)
		if len(rules) != 1 {
			t.Fatalf("inbound %d: rules = %v", inID, rules)
		}
	}
}

// Per-user routing rules (v0.2, ADR-024): a rule with user_id only
// matches that user's traffic — the same inbound carries two users
// to two different outbounds, and the tester演算s per user.
func TestRoutingRulePerUser(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	inID := createRoutingInbound(t, h, admin, 24464)
	aliceID := createRoutingUser(t, h, admin, "alice-rt")
	bobID := createRoutingUser(t, h, admin, "bob-rt")
	createRoutingClient(t, h, admin, aliceID, inID)
	createRoutingClient(t, h, admin, bobID, inID)
	outID := createTestOutbound(t, h, admin, "relay-1")

	// The users' client UUIDs are the emails the rule renders.
	userUUID := func(userID int64) string {
		t.Helper()
		code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/clients", userID), "", admin)
		expectCode(t, "list clients", code, http.StatusOK, body)
		clients := mustDecode[[]core.Client](t, body)
		if len(clients) != 1 || clients[0].UUID == "" {
			t.Fatalf("user %d clients = %+v", userID, clients)
		}
		return clients[0].UUID
	}
	aliceUUID, bobUUID := userUUID(aliceID), userUUID(bobID)

	// A rule for a user with no client on this server is refused
	// at write time (like a rule pointing at a missing outbound).
	lonelyID := createRoutingUser(t, h, admin, "lonely-rt")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/rules",
		fmt.Sprintf(`{"kind":"inbound","inbound_id":%d,"target_kind":"blackhole","user_id":%d}`, inID, lonelyID), admin)
	expectCode(t, "rule for user without a client", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/rules",
		fmt.Sprintf(`{"kind":"inbound","inbound_id":%d,"target_kind":"blackhole","user_id":99999}`, inID), admin)
	expectCode(t, "rule for unknown user", code, http.StatusBadRequest, body)

	// Alice -> blackhole, bob -> the relay outbound, both scoped to
	// the same inbound. Sort order: alice's rule first.
	ruleAlice := createTestRule(t, h, admin,
		fmt.Sprintf(`{"name":"alice drop","kind":"inbound","inbound_id":%d,"target_kind":"blackhole","user_id":%d}`, inID, aliceID))
	ruleBob := createTestRule(t, h, admin,
		fmt.Sprintf(`{"name":"bob relay","kind":"inbound","inbound_id":%d,"target_kind":"outbound","target_outbound_id":%d,"user_id":%d}`, inID, outID, bobID))

	// The desired config renders the user field with the right
	// client UUIDs, in rule order.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/inbounds/%d/desired-config", inID), "", admin)
	expectCode(t, "desired config", code, http.StatusOK, body)
	desired := mustDecode[struct {
		Config map[string]any `json:"config"`
	}](t, body)
	routing, ok := desired.Config["routing"].(map[string]any)
	if !ok {
		t.Fatalf("desired config has no routing section: %v", desired.Config)
	}
	rules, _ := routing["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("desired routing rules = %v", rules)
	}
	rule := rules[0].(map[string]any)
	users, _ := rule["user"].([]any)
	if len(users) != 1 || users[0] != aliceUUID || rule["outboundTag"] != "blackhole" {
		t.Fatalf("alice rule = %v (want user=[%s] blackhole)", rule, aliceUUID)
	}
	rule = rules[1].(map[string]any)
	users, _ = rule["user"].([]any)
	if len(users) != 1 || users[0] != bobUUID || rule["outboundTag"] != "qm-out-1" {
		t.Fatalf("bob rule = %v (want user=[%s] qm-out-1)", rule, bobUUID)
	}

	// The tester演算s per user: alice drops, bob relays, nobody
	// named falls through to default.
	test := func(body, wantTag, wantSource string, wantRule int64) {
		t.Helper()
		code, respBody, _ := doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/test", body, admin)
		expectCode(t, "route test "+body, code, http.StatusOK, respBody)
		res := mustDecode[xrayconf.MatchResult](t, respBody)
		if res.OutboundTag != wantTag || res.Source != wantSource || res.RuleID != wantRule {
			t.Fatalf("test %s: got %+v, want tag=%s source=%s rule=%d", body, res, wantTag, wantSource, wantRule)
		}
	}
	test(fmt.Sprintf(`{"inbound_id":%d,"user_id":%d}`, inID, aliceID), "blackhole", "rule", ruleAlice)
	test(fmt.Sprintf(`{"inbound_id":%d,"user_id":%d}`, inID, bobID), "qm-out-1", "rule", ruleBob)
	test(fmt.Sprintf(`{"inbound_id":%d}`, inID), "freedom", "default", 0)
	// A user_id alone is a valid test input — but it cannot match
	// an inbound-scoped rule without the inbound: the rule needs
	// both fields, so this falls through to default.
	test(fmt.Sprintf(`{"user_id":%d}`, aliceID), "freedom", "default", 0)
	// A user with no client on this server cannot be tested.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/servers/1/routing/test",
		fmt.Sprintf(`{"user_id":%d}`, lonelyID), admin)
	expectCode(t, "test unknown-user traffic", code, http.StatusBadRequest, body)

	// PATCH clears the user scope (null = all users): alice's rule
	// then matches bob too — first match wins, so bob's test now
	// reports alice's rule.
	code, body, _ = doReq(t, h, "PATCH", fmt.Sprintf("/api/v1/admin/routing/rules/%d", ruleAlice),
		`{"user_id":null}`, admin)
	expectCode(t, "clear user scope", code, http.StatusOK, body)
	if got := mustDecode[core.RoutingRule](t, body); got.UserID != nil {
		t.Fatalf("patched rule user_id = %v, want nil", got.UserID)
	}
	test(fmt.Sprintf(`{"inbound_id":%d,"user_id":%d}`, inID, bobID), "blackhole", "rule", ruleAlice)
}
