// Tunnel (dokodemo-door) generator tests (v0.2, ADR-024). The
// destination addresses / ports here are TEST-NET / documentation
// values — fixtures only, never a real target.
package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGenerateTunnel(t *testing.T) {
	cfg, err := GenerateTunnel(TunnelSpec{
		Port: 24470, Tag: InboundTag(7),
		Address: "203.0.113.10", DestPort: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Inbounds []struct {
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Tag      string `json:"tag"`
			Settings struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
				Network string `json:"network"`
			} `json:"settings"`
		} `json:"inbounds"`
		Outbounds []struct {
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(cfg, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Inbounds) != 1 {
		t.Fatalf("inbounds = %d, want 1", len(out.Inbounds))
	}
	in := out.Inbounds[0]
	if in.Protocol != "dokodemo-door" || in.Port != 24470 || in.Tag != "qiming-7" {
		t.Fatalf("tunnel inbound = %+v", in)
	}
	if in.Settings.Address != "203.0.113.10" || in.Settings.Port != 8080 || in.Settings.Network != "tcp" {
		t.Fatalf("tunnel settings = %+v", in.Settings)
	}
	if len(out.Outbounds) != 1 || out.Outbounds[0].Protocol != "freedom" {
		t.Fatalf("outbounds = %+v", out.Outbounds)
	}
	// The generated config passes the structural check and the
	// Xray binary's own check (the binary is required: a missing
	// binary is an error, never a pass).
	if err := ValidateStructural(cfg); err != nil {
		t.Fatalf("ValidateStructural: %v", err)
	}
	if err := ValidateWithXray(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
}

func TestGenerateTunnelUDP(t *testing.T) {
	cfg, err := GenerateTunnel(TunnelSpec{
		Port: 24471, Address: "example.com", DestPort: 53, UDP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Inbounds []struct {
			Settings struct {
				Network string `json:"network"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(cfg, &out); err != nil {
		t.Fatal(err)
	}
	if out.Inbounds[0].Settings.Network != "tcp,udp" {
		t.Fatalf("udp tunnel network = %q, want tcp,udp", out.Inbounds[0].Settings.Network)
	}
	if err := ValidateStructural(cfg); err != nil {
		t.Fatalf("ValidateStructural: %v", err)
	}
	if err := ValidateWithXray(xrayBin(t), cfg); err != nil {
		t.Fatalf("xray -test: %v", err)
	}
}

func TestGenerateTunnelInvalid(t *testing.T) {
	bad := []TunnelSpec{
		{Port: 0, Address: "203.0.113.10", DestPort: 8080},
		{Port: 70000, Address: "203.0.113.10", DestPort: 8080},
		{Port: 24470, Address: "", DestPort: 8080},
		{Port: 24470, Address: "http://203.0.113.10", DestPort: 8080},
		{Port: 24470, Address: "203.0.113.10:8080", DestPort: 8080},
		{Port: 24470, Address: "203.0.113.10", DestPort: 0},
		{Port: 24470, Address: "203.0.113.10", DestPort: 70000},
		// Self-forwarding loop: destination is the tunnel's own
		// listen port on loopback.
		{Port: 24470, Address: "127.0.0.1", DestPort: 24470},
		{Port: 24470, Address: "localhost", DestPort: 24470},
	}
	for i, s := range bad {
		if _, err := GenerateTunnel(s); err == nil {
			t.Fatalf("case %d (%+v): expected an error", i, s)
		}
	}
	// Same port on a non-loopback address is not a loop.
	if _, err := GenerateTunnel(TunnelSpec{Port: 24470, Address: "203.0.113.10", DestPort: 24470}); err != nil {
		t.Fatalf("same port on a remote address should be fine: %v", err)
	}
}

func TestParseTunnelSettings(t *testing.T) {
	s, err := ParseTunnelSettings(json.RawMessage(`{"address":"203.0.113.10","port":8080,"udp":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Address != "203.0.113.10" || s.Port != 8080 || !s.UDP {
		t.Fatalf("parsed = %+v", s)
	}
	bad := []string{
		`{"address":"","port":8080}`,
		`{"address":"203.0.113.10","port":0}`,
		`{"address":"203.0.113.10"}`,
		`{"address":"203.0.113.10","port":8080,"bogus":1}`,
		`not json`,
	}
	for i, raw := range bad {
		if _, err := ParseTunnelSettings(json.RawMessage(raw)); err == nil {
			t.Fatalf("case %d (%s): expected an error", i, raw)
		}
	}
}

func TestTunnelMergesWithOtherInbounds(t *testing.T) {
	// A tunnel merges with a serving VLESS inbound into one live
	// config (ADR-008 merge semantics): both listeners survive,
	// and the tunnel contributes no clients and no routing.
	vless, err := GenerateVLESSReality(InboundSpec{
		Port: 24443, Tag: InboundTag(1),
		Clients: []ClientEntry{{ID: "11111111-2222-3333-4444-555555555555", Flow: "xtls-rprx-vision", Email: "11111111-2222-3333-4444-555555555555"}},
		Reality: RealityParams{Dest: "www.microsoft.com:443", ServerNames: []string{"www.microsoft.com"}, PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "a1b2c3d4", Fingerprint: "chrome"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tun, err := GenerateTunnel(TunnelSpec{Port: 24470, Tag: InboundTag(2), Address: "203.0.113.10", DestPort: 8080})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeConfigs([][]byte{vless, tun}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Inbounds []struct {
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(merged, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Inbounds) != 2 {
		t.Fatalf("merged inbounds = %+v", out.Inbounds)
	}
	// Deleting the tunnel leaves the VLESS inbound alone (the
	// ADR-008 accident regression: delete B, A still serving).
	merged, err = MergeConfigs([][]byte{vless}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(merged, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Inbounds) != 1 || out.Inbounds[0].Protocol != "vless" {
		t.Fatalf("after tunnel delete: %+v", out.Inbounds)
	}
	// Two tunnels on the same listen port fail the merge, like any
	// other port clash.
	tun2, err := GenerateTunnel(TunnelSpec{Port: 24470, Tag: InboundTag(3), Address: "203.0.113.11", DestPort: 9090})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MergeConfigs([][]byte{tun, tun2}, 0); err == nil {
		t.Fatal("merge with a duplicate tunnel port should fail")
	}
	// A tunnel with a missing destination fails structural validation.
	raw := `{"log":{"loglevel":"warning"},"inbounds":[{"port":24470,"protocol":"dokodemo-door","settings":{"address":"","port":0},"tag":"qiming-2"}],"outbounds":[{"protocol":"freedom"}]}`
	if err := ValidateStructural([]byte(raw)); err == nil {
		t.Fatal("dokodemo-door without a destination should fail ValidateStructural")
	}
	if !strings.Contains(ValidateStructural([]byte(raw)).Error(), "destination") {
		t.Fatalf("unexpected error: %v", ValidateStructural([]byte(raw)))
	}
}
