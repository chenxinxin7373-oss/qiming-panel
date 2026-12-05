package sub

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// sampleNode is the single fixed input for all golden-file tests.
// Renderer changes must update the golden files deliberately, never by
// editing the test to match (architecture doc §7).
func sampleNode() Node {
	return Node{
		Name:        "启明-香港-01",
		Address:     "example.com",
		Port:        443,
		UUID:        "11111111-2222-3333-4444-555555555555",
		Protocol:    "vless",
		Network:     "tcp",
		Flow:        "xtls-rprx-vision",
		Security:    "reality",
		SNI:         "www.example.com",
		PublicKey:   "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
		ShortID:     "a1b2c3d4",
		Fingerprint: "chrome",
	}
}

// sampleTrojanNode is the fixed Trojan + REALITY input for the
// golden-file tests (ADR-009). The password is an obviously fake
// test value, never a real credential.
func sampleTrojanNode() Node {
	return Node{
		Name:        "启明-香港-02",
		Address:     "example.com",
		Port:        8443,
		Password:    "TestTrojanPassword22",
		Protocol:    "trojan",
		Network:     "tcp",
		Security:    "reality",
		SNI:         "www.example.com",
		PublicKey:   "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
		ShortID:     "a1b2c3d4",
		Fingerprint: "chrome",
	}
}

// sampleSSNode is the fixed Shadowsocks input for the golden-file
// tests (ADR-009). The password is the combined SS2022 multi-user
// form "serverKey:userKey" (SIP022 EIH chain): 32 zero bytes as the
// server key, 32 0x01 bytes as the user key — both obviously fake,
// never real keys.
func sampleSSNode() Node {
	return Node{
		Name:     "启明-香港-03",
		Address:  "example.com",
		Port:     8388,
		Password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
		Method:   "2022-blake3-aes-256-gcm",
		Protocol: "shadowsocks",
		Network:  "tcp",
	}
}

func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return string(b)
}

func TestRenderClashGolden(t *testing.T) {
	got, err := RenderClash([]Node{sampleNode()})
	if err != nil {
		t.Fatalf("RenderClash: %v", err)
	}
	if got != golden(t, "clash.golden.yaml") {
		t.Fatalf("clash output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", got, golden(t, "clash.golden.yaml"))
	}
}

func TestRenderSingBoxGolden(t *testing.T) {
	got, err := RenderSingBox([]Node{sampleNode()})
	if err != nil {
		t.Fatalf("RenderSingBox: %v", err)
	}
	// Compare semantically (key order / whitespace must not matter),
	// but the golden file still pins every field value.
	var gotJSON, wantJSON any
	if err := json.Unmarshal(got, &gotJSON); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if err := json.Unmarshal([]byte(golden(t, "singbox.golden.json")), &wantJSON); err != nil {
		t.Fatalf("unmarshal golden: %v", err)
	}
	if !reflect.DeepEqual(gotJSON, wantJSON) {
		t.Fatalf("singbox output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", got, golden(t, "singbox.golden.json"))
	}
}

func TestRenderLinksGolden(t *testing.T) {
	got, err := RenderLinks([]Node{sampleNode()})
	if err != nil {
		t.Fatalf("RenderLinks: %v", err)
	}
	if got != golden(t, "links.golden.txt") {
		t.Fatalf("links output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", got, golden(t, "links.golden.txt"))
	}
}

// TestRenderTrojanGolden pins the Trojan rendering in all three
// formats (ADR-009): the same node must render as a trojan Clash
// entry, a trojan SingBox outbound and a trojan:// link.
func TestRenderTrojanGolden(t *testing.T) {
	n := sampleTrojanNode()
	got, err := RenderClash([]Node{n})
	if err != nil {
		t.Fatalf("RenderClash trojan: %v", err)
	}
	if got != golden(t, "clash-trojan.golden.yaml") {
		t.Fatalf("clash trojan output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", got, golden(t, "clash-trojan.golden.yaml"))
	}
	sb, err := RenderSingBox([]Node{n})
	if err != nil {
		t.Fatalf("RenderSingBox trojan: %v", err)
	}
	var gotJSON, wantJSON any
	if err := json.Unmarshal(sb, &gotJSON); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if err := json.Unmarshal([]byte(golden(t, "singbox-trojan.golden.json")), &wantJSON); err != nil {
		t.Fatalf("unmarshal golden: %v", err)
	}
	if !reflect.DeepEqual(gotJSON, wantJSON) {
		t.Fatalf("singbox trojan output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", sb, golden(t, "singbox-trojan.golden.json"))
	}
	gotLinks, err := RenderLinks([]Node{n})
	if err != nil {
		t.Fatalf("RenderLinks trojan: %v", err)
	}
	if gotLinks != golden(t, "links-trojan.golden.txt") {
		t.Fatalf("links trojan output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", gotLinks, golden(t, "links-trojan.golden.txt"))
	}
}

// TestRenderShadowsocksGolden pins the Shadowsocks rendering in all
// three formats (ADR-009).
func TestRenderShadowsocksGolden(t *testing.T) {
	n := sampleSSNode()
	got, err := RenderClash([]Node{n})
	if err != nil {
		t.Fatalf("RenderClash ss: %v", err)
	}
	if got != golden(t, "clash-ss.golden.yaml") {
		t.Fatalf("clash ss output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", got, golden(t, "clash-ss.golden.yaml"))
	}
	sb, err := RenderSingBox([]Node{n})
	if err != nil {
		t.Fatalf("RenderSingBox ss: %v", err)
	}
	var gotJSON, wantJSON any
	if err := json.Unmarshal(sb, &gotJSON); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if err := json.Unmarshal([]byte(golden(t, "singbox-ss.golden.json")), &wantJSON); err != nil {
		t.Fatalf("unmarshal golden: %v", err)
	}
	if !reflect.DeepEqual(gotJSON, wantJSON) {
		t.Fatalf("singbox ss output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", sb, golden(t, "singbox-ss.golden.json"))
	}
	gotLinks, err := RenderLinks([]Node{n})
	if err != nil {
		t.Fatalf("RenderLinks ss: %v", err)
	}
	if gotLinks != golden(t, "links-ss.golden.txt") {
		t.Fatalf("links ss output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", gotLinks, golden(t, "links-ss.golden.txt"))
	}
	// The ss:// link must round-trip: decoding the blob recovers
	// method:password@server:port exactly — and the password is the
	// combined "serverKey:userKey" form the client needs for the
	// SIP022 EIH chain (two 32-byte base64 keys, colon-joined).
	link := gotLinks[:len(gotLinks)-1] // strip trailing newline
	rest := link[len("ss://"):]
	hash := 0
	for i, c := range rest {
		if c == '#' {
			hash = i
			break
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest[:hash])
	if err != nil {
		t.Fatalf("decode ss link: %v", err)
	}
	if string(raw) != "2022-blake3-aes-256-gcm:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=@example.com:8388" {
		t.Fatalf("ss link blob decodes to %q", string(raw))
	}
	parts := strings.Split(n.Password, ":")
	if len(parts) != 2 {
		t.Fatalf("ss node password must be serverKey:userKey, got %q", n.Password)
	}
	for _, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) != 32 {
			t.Fatalf("ss key part must be 32-byte base64, got %q", p)
		}
	}
}

// TestRenderSurgeGolden pins the Surge rendering of all three
// protocols in one file (ADR-013): VLESS + REALITY renders fully,
// Shadowsocks renders with the combined SS2022 password, and Trojan
// is OMITTED with a comment — Surge cannot express Trojan + REALITY
// (the manual rejects "REALITY outside VLESS"), so the node must
// not appear as a proxy line, and the select group must not list it.
func TestRenderSurgeGolden(t *testing.T) {
	nodes := []Node{sampleNode(), sampleTrojanNode(), sampleSSNode()}
	got, err := RenderSurge(nodes)
	if err != nil {
		t.Fatalf("RenderSurge: %v", err)
	}
	if got != golden(t, "surge.golden.conf") {
		t.Fatalf("surge output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", got, golden(t, "surge.golden.conf"))
	}
	if strings.Contains(got, "trojan,") {
		t.Fatalf("surge output must not contain a trojan proxy line:\n%s", got)
	}
	if !strings.Contains(got, "Qiming = select, 启明-香港-01, 启明-香港-03") {
		t.Fatalf("surge group must list the rendered nodes only:\n%s", got)
	}
}

// TestRenderSurgeEmptyGroup keeps the profile valid when nothing
// renders (Trojan-only user, or no nodes): the group falls back to
// DIRECT instead of listing nothing.
func TestRenderSurgeEmptyGroup(t *testing.T) {
	got, err := RenderSurge([]Node{sampleTrojanNode()})
	if err != nil {
		t.Fatalf("RenderSurge trojan-only: %v", err)
	}
	if !strings.Contains(got, "Qiming = select, DIRECT") {
		t.Fatalf("trojan-only surge output must fall back to DIRECT:\n%s", got)
	}
	got, err = RenderSurge(nil)
	if err != nil {
		t.Fatalf("RenderSurge empty: %v", err)
	}
	if !strings.Contains(got, "[Proxy]\n") || !strings.Contains(got, "Qiming = select, DIRECT") {
		t.Fatalf("empty surge output must still have both sections:\n%s", got)
	}
}

// TestSurgeFingerprintMapping pins the client-fingerprint mapping
// (ADR-013): Surge only accepts auto / apple-26 / chromium-155 /
// none, so the panel value must be translated, never copied raw.
func TestSurgeFingerprintMapping(t *testing.T) {
	for in, want := range map[string]string{
		"chrome": "chromium-155", "safari": "apple-26", "ios": "apple-26",
		"firefox": "", "random": "", "": "",
	} {
		if got := surgeFingerprint(in); got != want {
			t.Fatalf("surgeFingerprint(%q) = %q, want %q", in, got, want)
		}
	}
	n := sampleNode()
	n.Fingerprint = "firefox"
	got, err := RenderSurge([]Node{n})
	if err != nil {
		t.Fatalf("RenderSurge: %v", err)
	}
	if strings.Contains(got, "client-fingerprint") {
		t.Fatalf("unknown fingerprint must be omitted, not emitted:\n%s", got)
	}
}

// TestRenderLoonGolden pins the Loon rendering of all three protocols
// in one file (ADR-013). Unlike Surge, Loon supports Trojan +
// REALITY, so all three nodes render.
func TestRenderLoonGolden(t *testing.T) {
	nodes := []Node{sampleNode(), sampleTrojanNode(), sampleSSNode()}
	got, err := RenderLoon(nodes)
	if err != nil {
		t.Fatalf("RenderLoon: %v", err)
	}
	if got != golden(t, "loon.golden.conf") {
		t.Fatalf("loon output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", got, golden(t, "loon.golden.conf"))
	}
	if !strings.Contains(got, "Qiming = select, 启明-香港-01, 启明-香港-02, 启明-香港-03") {
		t.Fatalf("loon group must list all three nodes:\n%s", got)
	}
}

func TestValidateRejectsUnsupportedProtocol(t *testing.T) {
	n := sampleNode()
	n.Protocol = "vmess" // not offered in v0.2 — must be rejected.
	if err := n.Validate(); err == nil {
		t.Fatal("expected validation error for vmess")
	}
}

func TestValidateTrojanAndShadowsocks(t *testing.T) {
	trojan := sampleTrojanNode()
	if err := trojan.Validate(); err != nil {
		t.Fatalf("trojan node should validate: %v", err)
	}
	trojan.Password = ""
	if err := trojan.Validate(); err == nil {
		t.Fatal("expected validation error for trojan without password")
	}
	ss := sampleSSNode()
	if err := ss.Validate(); err != nil {
		t.Fatalf("shadowsocks node should validate: %v", err)
	}
	ss.Method = "2022-blake3-chacha20-poly1305" // Xray rejects it multi-user.
	if err := ss.Validate(); err == nil {
		t.Fatal("expected validation error for 2022-blake3-chacha20-poly1305")
	}
}

// TestDetectClient pins the User-Agent -> format mapping (ADR-013):
// distinctive clients get their own format, everything unrecognised
// gets the generic link list.
func TestDetectClient(t *testing.T) {
	cases := []struct{ ua, want string }{
		{"Surge iOS/6.0.0", "surge"},
		{"Surge Mac/6.12.0", "surge"},
		{"Loon/3.5.2", "loon"},
		{"ClashX/1.0", "clash"},
		{"ClashMeta/1.0", "clash"},
		{"Mihomo/1.0", "clash"},
		{"Stash/1.0", "clash"},
		{"sing-box/1.11.0", "singbox"},
		{"SFA/1.0", "singbox"},
		{"SFI/1.0", "singbox"},
		{"Shadowrocket/1.0", "links"},
		{"Quantumult X/1.0", "links"},
		{"curl/8.0", "links"},
		{"", "links"},
		{"Mozilla/5.0", "links"},
	}
	for _, c := range cases {
		if got := DetectClient(c.ua); got != c.want {
			t.Fatalf("DetectClient(%q) = %q, want %q", c.ua, got, c.want)
		}
	}
}

// TestResolveClient pins the precedence: an explicit ?client= wins,
// an unknown value keeps the historical Clash default, and with no
// parameter the User-Agent decides.
func TestResolveClient(t *testing.T) {
	if got := ResolveClient("surge", "ClashX/1.0"); got != "surge" {
		t.Fatalf("explicit param must win over UA, got %q", got)
	}
	if got := ResolveClient("bogus", ""); got != "clash" {
		t.Fatalf("unknown param must default to clash, got %q", got)
	}
	if got := ResolveClient("", "Loon/3.5.2"); got != "loon" {
		t.Fatalf("empty param must use UA detection, got %q", got)
	}
	if got := ResolveClient("", "curl/8.0"); got != "links" {
		t.Fatalf("undetected UA must fall back to links, got %q", got)
	}
}
