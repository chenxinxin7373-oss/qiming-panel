package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"
)

// testOutboundSettings builds a minimal valid settings blob for a
// custom outbound kind. The values are generated here (a fresh
// UUID / keypair per test) — no real credential ever lands in a
// fixture.
func testOutboundSettings(t *testing.T, kind string) json.RawMessage {
	t.Helper()
	switch kind {
	case "vless":
		return json.RawMessage(`{"address":"203.0.113.10","port":443,"uuid":"11111111-2222-3333-4444-555555555555","security":"tls","serverName":"example.com"}`)
	case "trojan":
		return json.RawMessage(`{"address":"203.0.113.10","port":443,"password":"test-only-password","security":"tls","serverName":"example.com"}`)
	case "shadowsocks":
		return json.RawMessage(`{"address":"203.0.113.10","port":8388,"method":"aes-256-gcm","password":"test-only-password"}`)
	case "vmess":
		return json.RawMessage(`{"address":"203.0.113.10","port":443,"uuid":"11111111-2222-3333-4444-555555555555","network":"ws","wsPath":"/vmess","security":"tls","serverName":"example.com"}`)
	default:
		t.Fatalf("unknown kind %q", kind)
		return nil
	}
}

func TestBuildOutboundKinds(t *testing.T) {
	for _, kind := range []string{"vless", "trojan", "shadowsocks", "vmess"} {
		out, err := BuildOutbound(OutboundTag(7), kind, testOutboundSettings(t, kind))
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if out.Tag != "qm-out-7" || out.Protocol != kind {
			t.Fatalf("%s: tag/protocol = %q/%q", kind, out.Tag, out.Protocol)
		}
		var settings map[string]any
		if err := json.Unmarshal(out.Settings, &settings); err != nil {
			t.Fatalf("%s: settings: %v", kind, err)
		}
		// The remote endpoint must survive the round-trip.
		raw, _ := json.Marshal(settings)
		if !strings.Contains(string(raw), "203.0.113.10") {
			t.Fatalf("%s: settings lost the address: %s", kind, raw)
		}
	}
}

func TestBuildOutboundInvalid(t *testing.T) {
	cases := []struct {
		kind     string
		settings string
	}{
		{"vless", `{"address":"203.0.113.10","port":443,"uuid":"short","security":"tls"}`},
		{"vless", `{"address":"203.0.113.10","port":443,"uuid":"11111111-2222-3333-4444-555555555555","security":"reality"}`}, // no publicKey
		{"vless", `{"address":"203.0.113.10","port":443,"uuid":"11111111-2222-3333-4444-555555555555","security":"socks"}`},
		{"trojan", `{"address":"203.0.113.10","port":443,"security":"tls"}`},                                            // no password
		{"shadowsocks", `{"address":"203.0.113.10","port":8388,"method":"2022-blake3-aes-256-gcm","password":"short"}`}, // bad SS2022 key length
		{"shadowsocks", `{"address":"203.0.113.10","port":8388,"method":"rc4","password":"x"}`},
		{"vmess", `{"address":"203.0.113.10","port":443,"uuid":"11111111-2222-3333-4444-555555555555","cipher":"aes-256-cfb"}`},
		{"vmess", `{"address":"","port":443,"uuid":"11111111-2222-3333-4444-555555555555"}`},
		{"hysteria2", `{"address":"203.0.113.10","port":443}`},
		{"vless", `{"address":"203.0.113.10","port":70000,"uuid":"11111111-2222-3333-4444-555555555555"}`},
	}
	for i, c := range cases {
		if _, err := BuildOutbound("qm-out-1", c.kind, json.RawMessage(c.settings)); err == nil {
			t.Fatalf("case %d (%s): expected error, got none", i, c.kind)
		}
	}
}

func TestBuildOutboundVLESSReality(t *testing.T) {
	keys, err := GenerateRealityKeypair("xray")
	if err != nil {
		t.Skipf("no xray binary for keypair generation: %v", err)
	}
	settings := json.RawMessage(`{"address":"203.0.113.10","port":443,"uuid":"11111111-2222-3333-4444-555555555555","security":"reality","serverName":"www.microsoft.com","publicKey":"` + keys.PublicKey + `","shortId":"a1b2c3d4","fingerprint":"chrome"}`)
	out, err := BuildOutbound("qm-out-3", "vless", settings)
	if err != nil {
		t.Fatalf("reality vless outbound: %v", err)
	}
	var stream map[string]any
	if err := json.Unmarshal(out.StreamSettings, &stream); err != nil {
		t.Fatalf("stream: %v", err)
	}
	if stream["security"] != "reality" {
		t.Fatalf("security = %v", stream["security"])
	}
	reality, _ := stream["realitySettings"].(map[string]any)
	if reality["publicKey"] != keys.PublicKey || reality["shortId"] != "a1b2c3d4" {
		t.Fatalf("reality settings: %v", reality)
	}
	var s map[string]any
	if err := json.Unmarshal(out.Settings, &s); err != nil {
		t.Fatalf("settings: %v", err)
	}
	vnext := s["vnext"].([]any)[0].(map[string]any)
	user := vnext["users"].([]any)[0].(map[string]any)
	if user["flow"] != "xtls-rprx-vision" {
		t.Fatalf("reality vless flow = %v (want xtls-rprx-vision default)", user["flow"])
	}
}

func TestRoutingSpecRender(t *testing.T) {
	out, err := BuildOutbound(OutboundTag(2), "trojan", testOutboundSettings(t, "trojan"))
	if err != nil {
		t.Fatal(err)
	}
	spec := RoutingSpec{
		Outbounds: []OutboundConfig{out},
		Rules: []RoutingRule{
			{Source: "chain", InboundID: 1, InboundTags: []string{InboundTag(1)}, OutboundTag: OutboundTag(2)},
			{ID: 5, Source: "rule", Domains: []string{"domain:example.com"}, OutboundTag: BlackholeOutboundTag},
			{ID: 6, Source: "rule", Port: "443", OutboundTag: FreedomOutboundTag},
		},
	}
	rules, outbounds, err := spec.Render()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 || len(outbounds) != 3 {
		t.Fatalf("rules=%d outbounds=%d (want 3/3: freedom + trojan + blackhole)", len(rules), len(outbounds))
	}
	first := outbounds[0].(map[string]any)
	if first["protocol"] != "freedom" || first["tag"] != "freedom" {
		t.Fatalf("first outbound = %v (want tagged freedom)", first)
	}
	// Chain rule first, then user rules in order.
	chain := rules[0].(map[string]any)
	if chain["inboundTag"] == nil || chain["outboundTag"] != "qm-out-2" {
		t.Fatalf("chain rule = %v", chain)
	}
	// Unknown outbound tag fails the render, never the apply.
	bad := spec
	bad.Rules = append(append([]RoutingRule{}, spec.Rules...), RoutingRule{ID: 9, Source: "rule", Domains: []string{"example.org"}, OutboundTag: "qm-out-99"})
	if _, _, err := bad.Render(); err == nil {
		t.Fatal("render with unknown outbound tag should fail")
	}
	// Empty spec renders to freedom only, no rules.
	empty := RoutingSpec{}
	rules, outbounds, err = empty.Render()
	if err != nil || len(rules) != 0 || len(outbounds) != 1 {
		t.Fatalf("empty spec: rules=%d outbounds=%d err=%v", len(rules), len(outbounds), err)
	}
}

func TestInjectRoutingAndMerge(t *testing.T) {
	cfg, err := GenerateVLESSReality(InboundSpec{
		Port: 24443, Tag: InboundTag(1),
		Clients: []ClientEntry{{ID: "11111111-2222-3333-4444-555555555555", Flow: "xtls-rprx-vision", Email: "11111111-2222-3333-4444-555555555555"}},
		Reality: RealityParams{Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"}, PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "a1b2c3d4", Fingerprint: "chrome"},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := BuildOutbound(OutboundTag(2), "trojan", testOutboundSettings(t, "trojan"))
	if err != nil {
		t.Fatal(err)
	}
	spec := RoutingSpec{
		Outbounds: []OutboundConfig{out},
		Rules: []RoutingRule{
			{Source: "chain", InboundID: 1, InboundTags: []string{InboundTag(1)}, OutboundTag: OutboundTag(2)},
			{ID: 5, Source: "rule", Domains: []string{"domain:example.com"}, OutboundTag: BlackholeOutboundTag},
		},
	}
	injected, err := InjectRouting(cfg, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateStructural(injected); err != nil {
		t.Fatalf("injected config fails structural validation: %v", err)
	}
	// An empty spec leaves the config untouched.
	untouched, err := InjectRouting(cfg, RoutingSpec{})
	if err != nil || !strings.Contains(string(untouched), `"protocol": "freedom"`) {
		t.Fatalf("empty inject: err=%v", err)
	}
	var before map[string]any
	if err := json.Unmarshal(cfg, &before); err != nil {
		t.Fatal(err)
	}
	if _, ok := before["routing"]; ok {
		t.Fatal("plain config must not carry routing before injection")
	}

	// Two configs with the same spec merge; the merged config keeps
	// both inbounds, the chain rule, the blackhole rule and the
	// trojan outbound — plus the stats API sections when asked.
	cfg2, err := GenerateVLESSReality(InboundSpec{
		Port: 24444, Tag: InboundTag(2),
		Clients: []ClientEntry{{ID: "22222222-3333-4444-5555-666666666666", Flow: "xtls-rprx-vision", Email: "22222222-3333-4444-5555-666666666666"}},
		Reality: RealityParams{Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"}, PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "b2c3d4e5", Fingerprint: "chrome"},
	})
	if err != nil {
		t.Fatal(err)
	}
	injected2, err := InjectRouting(cfg2, spec)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeConfigs([][]byte{injected, injected2}, DefaultStatsAPIPort)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	var m struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
		Routing struct {
			Rules []struct {
				OutboundTag string `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(merged, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Inbounds) != 3 { // two serving + the api inbound
		t.Fatalf("inbounds = %d (want 3 incl. api)", len(m.Inbounds))
	}
	tags := map[string]bool{}
	for _, o := range m.Outbounds {
		tags[o.Tag] = true
	}
	for _, want := range []string{"freedom", "qm-out-2", "blackhole", "api"} {
		if !tags[want] {
			t.Fatalf("merged outbounds missing tag %q: %v", want, m.Outbounds)
		}
	}
	if len(m.Routing.Rules) != 3 { // chain + blackhole + stats(api)
		t.Fatalf("routing rules = %d (want 3)", len(m.Routing.Rules))
	}
	if m.Routing.Rules[0].OutboundTag != "qm-out-2" {
		t.Fatalf("first rule must be the chain rule, got %v", m.Routing.Rules[0])
	}
	if m.Routing.Rules[2].OutboundTag != "api" {
		t.Fatalf("last rule must be the stats rule, got %v", m.Routing.Rules[2])
	}
	// Mismatched specs fail the whole merge (stale routing state).
	stale := spec
	stale.Rules = stale.Rules[:1]
	staleCfg, err := InjectRouting(cfg2, stale)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MergeConfigs([][]byte{injected, staleCfg}, 0); err == nil {
		t.Fatal("merge of configs with different routing specs should fail")
	}
	// A config without routing merges with a routed one only when
	// the routed one is the only spec — no: an unrouted config
	// counts as the empty spec, which disagrees with a non-empty
	// one, so the merge fails loud (the Agent rewrite in
	// cmd/agent/remote.go is what keeps this from happening live).
	if _, err := MergeConfigs([][]byte{injected, cfg2}, 0); err == nil {
		t.Fatal("merge of routed + unrouted configs should fail")
	}
	// Two plain configs still merge exactly as before (no routing).
	if _, err := MergeConfigs([][]byte{cfg, cfg2}, 0); err != nil {
		t.Fatalf("plain merge: %v", err)
	}
}

func TestExtractAndWithRoutingSections(t *testing.T) {
	cfg, err := GenerateVLESSReality(InboundSpec{
		Port: 24443, Tag: InboundTag(1),
		Clients: []ClientEntry{{ID: "11111111-2222-3333-4444-555555555555", Flow: "xtls-rprx-vision", Email: "11111111-2222-3333-4444-555555555555"}},
		Reality: RealityParams{Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"}, PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "a1b2c3d4", Fingerprint: "chrome"},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := RoutingSpec{Rules: []RoutingRule{{ID: 5, Source: "rule", Domains: []string{"example.com"}, OutboundTag: FreedomOutboundTag}}}
	injected, err := InjectRouting(cfg, spec)
	if err != nil {
		t.Fatal(err)
	}
	routing, outbounds, err := ExtractRoutingSections(injected)
	if err != nil || routing == nil || outbounds == nil {
		t.Fatalf("extract: routing=%v outbounds=%v err=%v", routing != nil, outbounds != nil, err)
	}
	restamped, err := WithRoutingSections(cfg, routing, outbounds)
	if err != nil {
		t.Fatal(err)
	}
	r2, o2, err := ExtractRoutingSections(restamped)
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := canonicalJSON(routing)
	c2, _ := canonicalJSON(r2)
	if string(c1) != string(c2) {
		t.Fatal("routing section did not survive extract/restamp")
	}
	oc1, _ := canonicalJSON(outbounds)
	oc2, _ := canonicalJSON(o2)
	if string(oc1) != string(oc2) {
		t.Fatal("outbounds section did not survive extract/restamp")
	}
	// Stripping the sections restores the plain shape.
	stripped, err := WithRoutingSections(injected, nil, json.RawMessage(`[{"protocol":"freedom"}]`))
	if err != nil {
		t.Fatal(err)
	}
	r3, _, err := ExtractRoutingSections(stripped)
	if err != nil || r3 != nil {
		t.Fatalf("strip: routing=%v err=%v", r3, err)
	}
}

func TestValidateRuleMatch(t *testing.T) {
	valid := [][2]string{
		{"domain", "example.com"},
		{"domain", "domain:example.com,keyword:google,regexp:^.*\\.example\\.net$"},
		{"ip", "203.0.113.10,10.0.0.0/8,2001:db8::/32"},
		{"port", "443"},
		{"port", "80,443,1000-2000"},
		{"protocol", "http,tls"},
		{"inbound", ""},
	}
	for _, c := range valid {
		if err := ValidateRuleMatch(c[0], c[1]); err != nil {
			t.Fatalf("%s %q: %v", c[0], c[1], err)
		}
	}
	invalid := [][2]string{
		{"domain", ""},
		{"domain", "geosite:cn"},
		{"domain", "geoip:cn"},
		{"domain", "regexp:([invalid"},
		{"domain", "exa mple.com"},
		{"ip", "999.0.0.1"},
		{"ip", "10.0.0.0/33"},
		{"ip", "geoip:private"},
		{"port", "0"},
		{"port", "70000"},
		{"port", "2000-1000"},
		{"port", "abc"},
		{"protocol", "ssh"},
		{"protocol", ""},
		{"socks", "x"},
	}
	for _, c := range invalid {
		if err := ValidateRuleMatch(c[0], c[1]); err == nil {
			t.Fatalf("%s %q: expected error", c[0], c[1])
		}
	}
	if err := ValidateRuleNetworks("tcp,udp"); err != nil {
		t.Fatalf("networks tcp,udp: %v", err)
	}
	if err := ValidateRuleNetworks("tcp,tcp"); err == nil {
		t.Fatal("duplicate network should fail")
	}
	if err := ValidateRuleNetworks("sctp"); err == nil {
		t.Fatal("sctp should fail")
	}
}

func TestMatchRoute(t *testing.T) {
	spec := RoutingSpec{
		Rules: []RoutingRule{
			{Source: "chain", InboundID: 1, InboundTags: []string{InboundTag(1)}, OutboundTag: "qm-out-9"},
			{ID: 1, Source: "rule", Domains: []string{"domain:example.com"}, OutboundTag: BlackholeOutboundTag},
			{ID: 2, Source: "rule", Domains: []string{"exact.example.org"}, OutboundTag: "qm-out-2"},
			{ID: 3, Source: "rule", Domains: []string{"keyword:google"}, OutboundTag: "qm-out-3"},
			{ID: 4, Source: "rule", Domains: []string{`regexp:^.*\.example\.net$`}, OutboundTag: "qm-out-4"},
			{ID: 5, Source: "rule", IPs: []string{"10.0.0.0/8", "203.0.113.10"}, OutboundTag: "qm-out-5"},
			{ID: 6, Source: "rule", Port: "80,443,1000-2000", OutboundTag: "qm-out-6"},
			{ID: 7, Source: "rule", Protocols: []string{"tls"}, Networks: []string{"tcp"}, OutboundTag: "qm-out-7"},
			{ID: 8, Source: "rule", InboundTags: []string{InboundTag(2)}, OutboundTag: "qm-out-8"},
		},
	}
	cases := []struct {
		req  MatchRequest
		want MatchResult
	}{
		// Chain wins over everything, even a domain rule that would match.
		{MatchRequest{Domain: "www.example.com", InboundID: 1}, MatchResult{OutboundTag: "qm-out-9", Matched: true, Source: "chain", InboundID: 1}},
		// domain: suffix matches the domain itself and subdomains, not others.
		{MatchRequest{Domain: "example.com"}, MatchResult{OutboundTag: "blackhole", Matched: true, Source: "rule", RuleID: 1}},
		{MatchRequest{Domain: "mail.example.com"}, MatchResult{OutboundTag: "blackhole", Matched: true, Source: "rule", RuleID: 1}},
		{MatchRequest{Domain: "notexample.com"}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// Plain domain is exact only.
		{MatchRequest{Domain: "exact.example.org"}, MatchResult{OutboundTag: "qm-out-2", Matched: true, Source: "rule", RuleID: 2}},
		{MatchRequest{Domain: "sub.exact.example.org"}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// keyword / regexp.
		{MatchRequest{Domain: "www.google.com"}, MatchResult{OutboundTag: "qm-out-3", Matched: true, Source: "rule", RuleID: 3}},
		{MatchRequest{Domain: "a.example.net"}, MatchResult{OutboundTag: "qm-out-4", Matched: true, Source: "rule", RuleID: 4}},
		// IP: CIDR and exact.
		{MatchRequest{IP: "10.1.2.3"}, MatchResult{OutboundTag: "qm-out-5", Matched: true, Source: "rule", RuleID: 5}},
		{MatchRequest{IP: "203.0.113.10"}, MatchResult{OutboundTag: "qm-out-5", Matched: true, Source: "rule", RuleID: 5}},
		{MatchRequest{IP: "8.8.8.8"}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// Port: single, list, range.
		{MatchRequest{Port: 443}, MatchResult{OutboundTag: "qm-out-6", Matched: true, Source: "rule", RuleID: 6}},
		{MatchRequest{Port: 1500}, MatchResult{OutboundTag: "qm-out-6", Matched: true, Source: "rule", RuleID: 6}},
		{MatchRequest{Port: 22}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// Protocol + network filter.
		{MatchRequest{Protocol: "tls", Network: "tcp"}, MatchResult{OutboundTag: "qm-out-7", Matched: true, Source: "rule", RuleID: 7}},
		{MatchRequest{Protocol: "tls", Network: "udp"}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		{MatchRequest{Protocol: "http", Network: "tcp"}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// Inbound-tag rule.
		{MatchRequest{InboundID: 2}, MatchResult{OutboundTag: "qm-out-8", Matched: true, Source: "rule", RuleID: 8}},
		{MatchRequest{InboundID: 3}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// First match wins: a domain that matches rule 1 must not fall through to rule 3.
		{MatchRequest{Domain: "google.example.com"}, MatchResult{OutboundTag: "blackhole", Matched: true, Source: "rule", RuleID: 1}},
		// Nothing given matches nothing.
		{MatchRequest{}, MatchResult{OutboundTag: "freedom", Source: "default"}},
	}
	for i, c := range cases {
		got := MatchRoute(spec, c.req)
		if got != c.want {
			t.Fatalf("case %d (%+v): got %+v, want %+v", i, c.req, got, c.want)
		}
	}
}

func TestMatchRouteCaseInsensitiveDomain(t *testing.T) {
	spec := RoutingSpec{Rules: []RoutingRule{
		{ID: 1, Source: "rule", Domains: []string{"domain:Example.COM"}, OutboundTag: "qm-out-1"},
	}}
	got := MatchRoute(spec, MatchRequest{Domain: "WWW.example.com"})
	if !got.Matched || got.OutboundTag != "qm-out-1" {
		t.Fatalf("case-insensitive domain match failed: %+v", got)
	}
}

// warpSettings is a valid kind="warp" settings blob. The keys are
// base64 of fixed test bytes — fixtures only, never a real account.
func warpSettings() json.RawMessage {
	return json.RawMessage(`{"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","address":["172.16.0.2/32","2606:4700:110:8949:fed8:2642:a640:c8e1/128"],"peerPublicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","endpoint":"engage.cloudflareclient.com:2408","reserved":[35,74,190],"mtu":1280}`)
}

func TestBuildOutboundWarp(t *testing.T) {
	out, err := BuildOutbound(OutboundTag(9), "warp", warpSettings())
	if err != nil {
		t.Fatalf("warp: %v", err)
	}
	if out.Tag != "qm-out-9" || out.Protocol != "wireguard" {
		t.Fatalf("warp: tag/protocol = %q/%q", out.Tag, out.Protocol)
	}
	if len(out.StreamSettings) != 0 {
		t.Fatalf("warp: wireguard has no stream settings, got %s", out.StreamSettings)
	}
	var s map[string]any
	if err := json.Unmarshal(out.Settings, &s); err != nil {
		t.Fatalf("warp settings: %v", err)
	}
	if s["secretKey"] != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
		t.Fatalf("secretKey lost: %v", s)
	}
	if s["mtu"] != float64(1280) || s["domainStrategy"] != "ForceIP" {
		t.Fatalf("mtu/domainStrategy = %v/%v", s["mtu"], s["domainStrategy"])
	}
	if _, ok := s["workers"]; ok {
		t.Fatalf("workers must not be emitted (removed in xray 26.6.22)")
	}
	peers, _ := s["peers"].([]any)
	if len(peers) != 1 {
		t.Fatalf("peers = %v", s["peers"])
	}
	peer, _ := peers[0].(map[string]any)
	if peer["endpoint"] != "engage.cloudflareclient.com:2408" || peer["keepAlive"] != float64(25) {
		t.Fatalf("peer = %v", peer)
	}
	allowed, _ := peer["allowedIPs"].([]any)
	if len(allowed) != 2 || allowed[0] != "0.0.0.0/0" || allowed[1] != "::/0" {
		t.Fatalf("allowedIPs = %v, want full-tunnel 0.0.0.0/0 + ::/0", allowed)
	}
	// The rendered outbound must survive the structural check and
	// the spec render: a rule may target it like any outbound.
	spec := RoutingSpec{
		Rules:     []RoutingRule{{Source: "rule", ID: 1, Domains: []string{"example.org"}, OutboundTag: OutboundTag(9)}},
		Outbounds: []OutboundConfig{out},
	}
	if _, _, err := spec.Render(); err != nil {
		t.Fatalf("spec render with warp: %v", err)
	}
	cfg := `{"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"protocol":"freedom"}]}`
	withRouting, err := InjectRouting([]byte(cfg), spec)
	if err != nil {
		t.Fatalf("inject warp spec: %v", err)
	}
	if err := ValidateStructural(withRouting); err != nil {
		t.Fatalf("structural check with wireguard outbound: %v", err)
	}
}

func TestBuildOutboundWarpInvalid(t *testing.T) {
	base := `{"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","address":["172.16.0.2/32"],"peerPublicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","endpoint":"engage.cloudflareclient.com:2408","reserved":[35,74,190]}`
	cases := []struct {
		name     string
		settings string
	}{
		{"short secret key", strings.Replace(base, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "AAAA", 1)},
		{"short peer key", strings.Replace(base, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "AAAA", 1)},
		{"no address", `{"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","address":[],"peerPublicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","endpoint":"engage.cloudflareclient.com:2408"}`},
		{"bad address", strings.Replace(base, "172.16.0.2/32", "not-an-ip", 1)},
		{"no endpoint", strings.Replace(base, `"endpoint":"engage.cloudflareclient.com:2408",`, "", 1)},
		{"endpoint without port", strings.Replace(base, "engage.cloudflareclient.com:2408", "engage.cloudflareclient.com", 1)},
		{"reserved wrong length", strings.Replace(base, "[35,74,190]", "[35,74]", 1)},
		{"reserved out of range", strings.Replace(base, "[35,74,190]", "[35,74,300]", 1)},
		{"mtu out of range", strings.Replace(base, `"reserved":[35,74,190]`, `"reserved":[35,74,190],"mtu":100`, 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildOutbound(OutboundTag(9), "warp", json.RawMessage(tc.settings)); err == nil {
				t.Fatalf("warp %s must fail", tc.name)
			}
		})
	}
	// MTU defaults to 1280 when omitted.
	out, err := BuildOutbound(OutboundTag(9), "warp", json.RawMessage(base))
	if err != nil {
		t.Fatalf("warp without mtu: %v", err)
	}
	var s map[string]any
	_ = json.Unmarshal(out.Settings, &s)
	if s["mtu"] != float64(1280) {
		t.Fatalf("default mtu = %v, want 1280", s["mtu"])
	}
}

// Per-user routing (v0.2, ADR-024): a rule's User list renders to
// the Xray routing rule "user" field, and only traffic carrying
// one of those emails matches it. The emails are client UUIDs —
// fixtures only, never real credentials.
func TestRoutingSpecRenderUserRule(t *testing.T) {
	alice := "11111111-2222-3333-4444-555555555555"
	bob := "22222222-3333-4444-5555-666666666666"
	spec := RoutingSpec{
		Rules: []RoutingRule{
			{ID: 1, Source: "rule", InboundTags: []string{InboundTag(1)}, User: []string{alice}, OutboundTag: BlackholeOutboundTag},
			{ID: 2, Source: "rule", InboundTags: []string{InboundTag(1)}, User: []string{bob}, OutboundTag: FreedomOutboundTag},
			{ID: 3, Source: "rule", Domains: []string{"example.org"}, OutboundTag: BlackholeOutboundTag},
		},
	}
	rules, _, err := spec.Render()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 {
		t.Fatalf("rules = %d, want 3", len(rules))
	}
	first := rules[0].(map[string]any)
	users, ok := first["user"].([]string)
	if !ok || len(users) != 1 || users[0] != alice {
		t.Fatalf("user rule renders user = %v (want [%s])", first["user"], alice)
	}
	if first["inboundTag"] == nil || first["outboundTag"] != "blackhole" {
		t.Fatalf("user rule = %v", first)
	}
	// A rule without a user carries no user field at all.
	third := rules[2].(map[string]any)
	if _, ok := third["user"]; ok {
		t.Fatalf("rule without a user must not render a user field: %v", third)
	}
}

func TestMatchRoutePerUser(t *testing.T) {
	alice := "11111111-2222-3333-4444-555555555555"
	bob := "22222222-3333-4444-5555-666666666666"
	// Two users on the same inbound, different outbounds — the
	// MMW X per-user routing shape: several rules on one inbound
	// coexist, and sort order breaks ties.
	spec := RoutingSpec{
		Rules: []RoutingRule{
			{Source: "chain", InboundID: 9, InboundTags: []string{InboundTag(9)}, OutboundTag: "qm-out-9"},
			{ID: 1, Source: "rule", InboundTags: []string{InboundTag(1)}, User: []string{alice}, OutboundTag: BlackholeOutboundTag},
			{ID: 2, Source: "rule", InboundTags: []string{InboundTag(1)}, User: []string{bob}, OutboundTag: FreedomOutboundTag},
			{ID: 3, Source: "rule", InboundTags: []string{InboundTag(1)}, User: []string{alice, bob}, Domains: []string{"example.org"}, OutboundTag: "qm-out-3"},
		},
	}
	cases := []struct {
		req  MatchRequest
		want MatchResult
	}{
		// Alice's traffic on inbound 1 hits her rule; bob's hits his.
		{MatchRequest{InboundID: 1, UserEmails: []string{alice}}, MatchResult{OutboundTag: "blackhole", Matched: true, Source: "rule", RuleID: 1}},
		{MatchRequest{InboundID: 1, UserEmails: []string{bob}}, MatchResult{OutboundTag: "freedom", Matched: true, Source: "rule", RuleID: 2}},
		// A user with several emails matches on any of them (one
		// user, several grants — the rule lists them all).
		{MatchRequest{InboundID: 1, UserEmails: []string{"33333333-4444-5555-6666-777777777777", alice}}, MatchResult{OutboundTag: "blackhole", Matched: true, Source: "rule", RuleID: 1}},
		// An unknown user matches neither per-user rule.
		{MatchRequest{InboundID: 1, UserEmails: []string{"99999999-8888-7777-6666-555555555555"}}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// No user given: a per-user rule never silently widens to
		// all users, so the traffic falls through to default.
		{MatchRequest{InboundID: 1}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// The user field ANDs with the other fields: alice on
		// example.org hits rule 1 first (sort order), not rule 3.
		{MatchRequest{Domain: "example.org", InboundID: 1, UserEmails: []string{alice}}, MatchResult{OutboundTag: "blackhole", Matched: true, Source: "rule", RuleID: 1}},
		// But a user rule on another inbound does not match here.
		{MatchRequest{Domain: "example.org", InboundID: 2, UserEmails: []string{alice}}, MatchResult{OutboundTag: "freedom", Source: "default"}},
		// Chain priority is unchanged: a chained inbound's traffic
		// never reaches a user rule, even for the rule's user.
		{MatchRequest{InboundID: 9, UserEmails: []string{alice}}, MatchResult{OutboundTag: "qm-out-9", Matched: true, Source: "chain", InboundID: 9}},
	}
	for i, c := range cases {
		got := MatchRoute(spec, c.req)
		if got != c.want {
			t.Fatalf("case %d (%+v): got %+v, want %+v", i, c.req, got, c.want)
		}
	}
}

// A VLESS REALITY outbound behind a per-user rule must pass the
// Xray binary's own check (ADR-024): the client-side
// realitySettings takes only the singular "serverName" / "shortId"
// — the list forms ("serverNames" / "shortIds") belong to the
// INBOUND side, and Xray 26.11.9 rejects them here with "please
// use serverName / shortId instead". Before the fix, any rule
// pointing at a REALITY outbound failed the whole server apply.
func TestRoutingSpecWithRealityOutboundPassesXrayTest(t *testing.T) {
	keys, err := GenerateRealityKeypair(xrayBin(t))
	if err != nil {
		t.Skipf("no xray binary for keypair generation: %v", err)
	}
	out, err := BuildOutbound("qm-out-1", "vless", json.RawMessage(`{"address":"127.0.0.1","port":24556,"uuid":"11111111-2222-3333-4444-555555555555","security":"reality","serverName":"www.microsoft.com","publicKey":"`+keys.PublicKey+`","shortId":"a1b2c3d4","fingerprint":"chrome"}`))
	if err != nil {
		t.Fatal(err)
	}
	var streamDoc map[string]any
	if err := json.Unmarshal(out.StreamSettings, &streamDoc); err != nil {
		t.Fatal(err)
	}
	reality, _ := streamDoc["realitySettings"].(map[string]any)
	if _, ok := reality["serverNames"]; ok {
		t.Fatalf("client realitySettings must not carry serverNames: %v", reality)
	}
	if _, ok := reality["shortIds"]; ok {
		t.Fatalf("client realitySettings must not carry shortIds: %v", reality)
	}
	cfg, err := GenerateVLESSReality(InboundSpec{
		Port: 24456, Tag: InboundTag(1),
		Clients: []ClientEntry{{ID: "11111111-2222-3333-4444-555555555555", Flow: "xtls-rprx-vision", Email: "11111111-2222-3333-4444-555555555555"}},
		Reality: RealityParams{Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"}, PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "a1b2c3d4", Fingerprint: "chrome"},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := RoutingSpec{
		Outbounds: []OutboundConfig{out},
		Rules: []RoutingRule{
			{ID: 1, Source: "rule", InboundTags: []string{InboundTag(1)}, User: []string{"22222222-3333-4444-5555-666666666666"}, OutboundTag: "qm-out-1"},
		},
	}
	injected, err := InjectRouting(cfg, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateWithXray(xrayBin(t), injected); err != nil {
		t.Fatalf("xray -test on the injected config: %v", err)
	}
}
