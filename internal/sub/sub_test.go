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
