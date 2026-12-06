package sub

import (
	"encoding/json"
	"strings"
	"testing"
)

// Transport-extension samples (ADR-019). All values are obviously
// fake, never real credentials — same convention as sampleNode.

func sampleVLESSWSTLSNode() Node {
	return Node{
		Name:     "启明-香港-11",
		Address:  "example.com",
		Port:     24461,
		UUID:     "11111111-2222-3333-4444-555555555555",
		Protocol: "vless",
		Network:  "ws",
		Security: "tls",
		SNI:      "panel.example.com",
		WSPath:   "/vless",
		WSHost:   "cdn.example.com",
	}
}

func sampleVLESSGRPCNode() Node {
	return Node{
		Name:            "启明-香港-12",
		Address:         "example.com",
		Port:            24462,
		UUID:            "11111111-2222-3333-4444-555555555555",
		Protocol:        "vless",
		Network:         "grpc",
		Security:        "reality",
		SNI:             "www.example.com",
		PublicKey:       "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
		ShortID:         "a1b2c3d4",
		Fingerprint:     "chrome",
		GRPCServiceName: "grpc",
	}
}

func sampleVLESSXHTTPRealityNode() Node {
	return Node{
		Name:        "启明-香港-13",
		Address:     "example.com",
		Port:        24463,
		UUID:        "11111111-2222-3333-4444-555555555555",
		Protocol:    "vless",
		Network:     "xhttp",
		Security:    "reality",
		SNI:         "www.example.com",
		PublicKey:   "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
		ShortID:     "a1b2c3d4",
		Fingerprint: "chrome",
		XHTTPPath:   "/xhttp",
		XHTTPMode:   "stream-one",
	}
}

func sampleVLESSXHTTPTLSNode() Node {
	return Node{
		Name:      "启明-香港-14",
		Address:   "example.com",
		Port:      24464,
		UUID:      "11111111-2222-3333-4444-555555555555",
		Protocol:  "vless",
		Network:   "xhttp",
		Security:  "tls",
		SNI:       "panel.example.com",
		XHTTPPath: "/xhttp",
		XHTTPMode: "auto",
	}
}

func sampleVMessTLSNode() Node {
	return Node{
		Name:     "启明-香港-15",
		Address:  "example.com",
		Port:     24465,
		UUID:     "22222222-3333-4444-5555-666666666666",
		Cipher:   "aes-128-gcm",
		Protocol: "vmess",
		Network:  "tcp",
		Security: "tls",
		SNI:      "panel.example.com",
	}
}

func sampleTrojanGRPCNode() Node {
	return Node{
		Name:            "启明-香港-16",
		Address:         "example.com",
		Port:            24466,
		Password:        "TestTrojanPassword22",
		Protocol:        "trojan",
		Network:         "grpc",
		Security:        "reality",
		SNI:             "www.example.com",
		PublicKey:       "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
		ShortID:         "a1b2c3d4",
		Fingerprint:     "chrome",
		GRPCServiceName: "trojan-grpc",
	}
}

func sampleSocks5Node() Node {
	return Node{
		Name:     "启明-香港-17",
		Address:  "example.com",
		Port:     24467,
		Username: "alice",
		Password: "TestSocksPassword22",
		Protocol: "socks5",
		Network:  "tcp",
	}
}

// proto3Samples returns the seven new-combination nodes in the same
// order the e2e script creates them.
func proto3Samples() []Node {
	return []Node{
		sampleVLESSWSTLSNode(),
		sampleVLESSGRPCNode(),
		sampleVLESSXHTTPRealityNode(),
		sampleVLESSXHTTPTLSNode(),
		sampleVMessTLSNode(),
		sampleTrojanGRPCNode(),
		sampleSocks5Node(),
	}
}

// TestRenderProto3Golden pins the five renderers for the seven new
// combinations (ADR-019 §4). The golden files were written from
// the renderer output after a line-by-line check against the
// client specs — Clash/Mihomo transport docs, the Surge manual,
// the Loon single-node docs, and the sing-box outbound schema.
// SingBox has no XHTTP transport upstream, so both XHTTP nodes
// render as an empty outbounds list there (pinned, not a bug);
// Surge omits the Trojan + gRPC + REALITY node with a comment.
func TestRenderProto3Golden(t *testing.T) {
	cases := []struct {
		node   Node
		prefix string
	}{
		{sampleVLESSWSTLSNode(), "vless-ws-tls"},
		{sampleVLESSGRPCNode(), "vless-grpc"},
		{sampleVLESSXHTTPRealityNode(), "vless-xhttp-reality"},
		{sampleVLESSXHTTPTLSNode(), "vless-xhttp-tls"},
		{sampleVMessTLSNode(), "vmess-tls"},
		{sampleTrojanGRPCNode(), "trojan-grpc"},
		{sampleSocks5Node(), "socks5"},
	}
	for _, tc := range cases {
		t.Run(tc.prefix, func(t *testing.T) {
			clash, err := RenderClash([]Node{tc.node})
			if err != nil {
				t.Fatalf("clash: %v", err)
			}
			if clash != golden(t, "clash-"+tc.prefix+".golden.yaml") {
				t.Fatalf("clash output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", clash, golden(t, "clash-"+tc.prefix+".golden.yaml"))
			}
			sb, err := RenderSingBox([]Node{tc.node})
			if err != nil {
				t.Fatalf("singbox: %v", err)
			}
			if string(sb)+"\n" != golden(t, "singbox-"+tc.prefix+".golden.json") {
				t.Fatalf("singbox output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", sb, golden(t, "singbox-"+tc.prefix+".golden.json"))
			}
			link, err := RenderLink(tc.node)
			if err != nil {
				t.Fatalf("link: %v", err)
			}
			if link+"\n" != golden(t, "links-"+tc.prefix+".golden.txt") {
				t.Fatalf("link output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", link, golden(t, "links-"+tc.prefix+".golden.txt"))
			}
		})
	}
}

func TestRenderProto3SurgeLoonGolden(t *testing.T) {
	surge, err := RenderSurge(proto3Samples())
	if err != nil {
		t.Fatalf("surge: %v", err)
	}
	if surge != golden(t, "surge-proto3.golden.conf") {
		t.Fatalf("surge output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", surge, golden(t, "surge-proto3.golden.conf"))
	}
	loon, err := RenderLoon(proto3Samples())
	if err != nil {
		t.Fatalf("loon: %v", err)
	}
	if loon != golden(t, "loon-proto3.golden.conf") {
		t.Fatalf("loon output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", loon, golden(t, "loon-proto3.golden.conf"))
	}
}

// TestRenderProto3Omissions pins the two deliberate omissions:
// SingBox has no XHTTP transport, so XHTTP nodes must not appear
// in its output at all; Surge has no Trojan + REALITY form, so
// the Trojan gRPC node is omitted with a comment (and stays out
// of the proxy group).
func TestRenderProto3Omissions(t *testing.T) {
	sb, err := RenderSingBox([]Node{sampleVLESSXHTTPRealityNode(), sampleVLESSXHTTPTLSNode(), sampleVLESSWSTLSNode()})
	if err != nil {
		t.Fatalf("singbox: %v", err)
	}
	var parsed struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(sb, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(parsed.Outbounds) != 1 || parsed.Outbounds[0].Tag != "启明-香港-11" {
		t.Fatalf("singbox outbounds = %+v, want only the ws+tls node", parsed.Outbounds)
	}
	surge, err := RenderSurge([]Node{sampleTrojanGRPCNode()})
	if err != nil {
		t.Fatalf("surge: %v", err)
	}
	if !strings.Contains(surge, "omitted — Surge does not support Trojan + REALITY") {
		t.Fatalf("surge trojan-grpc must carry the omission comment, got:\n%s", surge)
	}
	if strings.Contains(surge, "Qiming = select, 启明-香港-16") {
		t.Fatalf("surge must not list the omitted node in the proxy group, got:\n%s", surge)
	}
}

// TestNodeValidateProto3 rejects the illegal combinations at the
// subscription model layer, so a bad stored node can never reach
// a renderer.
func TestNodeValidateProto3(t *testing.T) {
	for _, n := range proto3Samples() {
		if err := n.Validate(); err != nil {
			t.Errorf("sample %s (%s %s+%s) fails validation: %v", n.Name, n.Protocol, n.Network, n.Security, err)
		}
	}
	illegal := []Node{
		{Protocol: "vless", Network: "ws", Security: "reality", UUID: "11111111-2222-3333-4444-555555555555", Address: "example.com", Port: 443, SNI: "www.example.com", PublicKey: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"},
		{Protocol: "vless", Network: "grpc", Security: "tls", UUID: "11111111-2222-3333-4444-555555555555", Address: "example.com", Port: 443, SNI: "panel.example.com", GRPCServiceName: "grpc"},
		{Protocol: "vless", Network: "grpc", Security: "reality", UUID: "11111111-2222-3333-4444-555555555555", Address: "example.com", Port: 443, SNI: "www.example.com", PublicKey: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"},
		{Protocol: "vless", Network: "xhttp", Security: "reality", UUID: "11111111-2222-3333-4444-555555555555", Address: "example.com", Port: 443, SNI: "www.example.com", PublicKey: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd", XHTTPPath: "no-slash"},
		{Protocol: "vmess", Network: "ws", Security: "tls", UUID: "22222222-3333-4444-5555-666666666666", Address: "example.com", Port: 8444, SNI: "panel.example.com"},
		{Protocol: "vmess", Network: "tcp", Security: "tls", UUID: "22222222-3333-4444-5555-666666666666", Address: "example.com", Port: 8444},
		{Protocol: "trojan", Network: "ws", Security: "tls", Password: "TestTrojanPassword22", Address: "example.com", Port: 8443, SNI: "panel.example.com"},
		{Protocol: "socks5", Network: "tcp", Address: "example.com", Port: 24467, Password: "TestSocksPassword22"},
		{Protocol: "socks5", Network: "tcp", Address: "example.com", Port: 24467, Username: "alice"},
	}
	for _, n := range illegal {
		if err := n.Validate(); err == nil {
			t.Errorf("Validate(%s %s+%s) = nil, want error", n.Protocol, n.Network, n.Security)
		}
	}
}
