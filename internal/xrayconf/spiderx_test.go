package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"
)

// spiderX tests (ADR-023): the optional REALITY spider path.
// Keys below are the same obviously-fake test values used across
// the package, never real credentials.
var spiderXKeys = RealityKeypair{
	PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	PublicKey:  "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg",
}

func TestValidateSpiderX(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{"", true},       // unset
		{"/", true},      // bare root path
		{"/some/path", true},
		{"/a-b_c.d?e=f", true},
		{"path", false},       // must start with /
		{"//", true},          // degenerate but a path
		{"/with space", false},
		{"/with\ttab", false},
		{"/" + strings.Repeat("x", 256), false}, // over the 256 cap
	}
	for _, c := range cases {
		err := ValidateSpiderX(c.in)
		if c.ok && err != nil {
			t.Errorf("ValidateSpiderX(%q): unexpected error %v", c.in, err)
		}
		if !c.ok && err == nil {
			t.Errorf("ValidateSpiderX(%q): expected error, got nil", c.in)
		}
	}
}

func TestBuildSimpleInboundSpiderX(t *testing.T) {
	_, stream, err := BuildSimpleInbound(443, "www.microsoft.com", "", spiderXKeys, "a1b2c3d4", "/probe")
	if err != nil {
		t.Fatalf("build with spiderX: %v", err)
	}
	if !strings.Contains(string(stream), `"spiderX":"/probe"`) {
		t.Fatalf("stream missing spiderX: %s", stream)
	}
	// Unset spiderX must not appear at all: the stored stream stays
	// byte-identical in kind to before.
	_, stream2, err := BuildSimpleInbound(443, "www.microsoft.com", "", spiderXKeys, "a1b2c3d4", "")
	if err != nil {
		t.Fatalf("build without spiderX: %v", err)
	}
	if strings.Contains(string(stream2), "spiderX") {
		t.Fatalf("stream without spiderX must not mention it: %s", stream2)
	}
	if _, _, err := BuildSimpleInbound(443, "www.microsoft.com", "", spiderXKeys, "a1b2c3d4", "noslash"); err == nil {
		t.Fatal("build with a spiderX not starting with / must fail")
	}
}

func TestStreamSettingsForSpiderX(t *testing.T) {
	// The desired-config path (GenerateVLESSStream) must carry the
	// spiderX into the live realitySettings — and omit it when unset.
	spec := VLESSStreamSpec{
		Port: 443, Network: "tcp", Security: "reality",
		Clients: []ClientEntry{{ID: "11111111-2222-3333-4444-555555555555", Flow: "xtls-rprx-vision"}},
		Reality: RealityParams{
			Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"},
			PrivateKey: spiderXKeys.PrivateKey, PublicKey: spiderXKeys.PublicKey,
			ShortID: "a1b2c3d4", Fingerprint: "chrome", SpiderX: "/probe",
		},
	}
	cfg, err := GenerateVLESSStream(spec)
	if err != nil {
		t.Fatalf("GenerateVLESSStream: %v", err)
	}
	var doc struct {
		Inbounds []struct {
			StreamSettings struct {
				Reality map[string]any `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &doc); err != nil {
		t.Fatalf("unmarshal generated config: %v", err)
	}
	if len(doc.Inbounds) != 1 {
		t.Fatalf("generated %d inbounds, want 1", len(doc.Inbounds))
	}
	if got := doc.Inbounds[0].StreamSettings.Reality["spiderX"]; got != "/probe" {
		t.Fatalf("live realitySettings.spiderX = %v, want /probe", got)
	}
	spec.Reality.SpiderX = ""
	cfg, err = GenerateVLESSStream(spec)
	if err != nil {
		t.Fatalf("GenerateVLESSStream without spiderX: %v", err)
	}
	if strings.Contains(string(cfg), "spiderX") {
		t.Fatalf("generated config without spiderX must not mention it: %s", cfg)
	}
}
