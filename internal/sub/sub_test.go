package sub

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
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

func TestValidateRejectsNonVLESS(t *testing.T) {
	n := sampleNode()
	n.Protocol = "trojan" // v0.2 only — must be rejected in v0.1.
	if err := n.Validate(); err == nil {
		t.Fatal("expected validation error for trojan in v0.1")
	}
}
