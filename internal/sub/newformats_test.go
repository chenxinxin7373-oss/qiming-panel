package sub

import (
	"encoding/base64"
	"strings"
	"testing"
)

// New-format golden tests (ADR-020): Shadowrocket, Stash, QX,
// Surfboard and Egern, each pinned on the same three node sets the
// older formats use — base (VLESS+REALITY / Trojan+REALITY / SS),
// proto2 (VMess TCP+WS / Hysteria2 / TUIC / Trojan+TLS) and proto3
// (the seven ADR-019 transport combinations). Every field value is
// pinned by the golden file; the omission tests below pin which
// nodes must NOT appear and why.

func TestRenderNewFormatsBaseGolden(t *testing.T) {
	nodes := []Node{sampleNode(), sampleTrojanNode(), sampleSSNode()}
	for _, tc := range []struct {
		name   string
		render func([]Node) (string, error)
		golden string
	}{
		{"shadowrocket", RenderShadowrocket, "shadowrocket-base.golden.b64"},
		{"stash", RenderStash, "stash-base.golden.yaml"},
		{"qx", RenderQX, "qx-base.golden.conf"},
		{"surfboard", RenderSurfboard, "surfboard-base.golden.conf"},
		{"egern", RenderEgern, "egern-base.golden.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.render(nodes)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			if got != golden(t, tc.golden) {
				t.Fatalf("%s output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", tc.name, got, golden(t, tc.golden))
			}
		})
	}
}

func TestRenderNewFormatsProto2Golden(t *testing.T) {
	nodes := []Node{
		sampleVMessNode(), sampleVMessWSNode(), sampleHysteria2Node(),
		sampleTUICNode(), sampleTrojanTLSNode(),
	}
	for _, tc := range []struct {
		name   string
		render func([]Node) (string, error)
		golden string
	}{
		{"shadowrocket", RenderShadowrocket, "shadowrocket-proto2.golden.b64"},
		{"stash", RenderStash, "stash-proto2.golden.yaml"},
		{"qx", RenderQX, "qx-proto2.golden.conf"},
		{"surfboard", RenderSurfboard, "surfboard-proto2.golden.conf"},
		{"egern", RenderEgern, "egern-proto2.golden.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.render(nodes)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			if got != golden(t, tc.golden) {
				t.Fatalf("%s output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", tc.name, got, golden(t, tc.golden))
			}
		})
	}
}

func TestRenderNewFormatsProto3Golden(t *testing.T) {
	nodes := proto3Samples()
	for _, tc := range []struct {
		name   string
		render func([]Node) (string, error)
		golden string
	}{
		{"shadowrocket", RenderShadowrocket, "shadowrocket-proto3.golden.b64"},
		{"stash", RenderStash, "stash-proto3.golden.yaml"},
		{"qx", RenderQX, "qx-proto3.golden.conf"},
		{"surfboard", RenderSurfboard, "surfboard-proto3.golden.conf"},
		{"egern", RenderEgern, "egern-proto3.golden.yaml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.render(nodes)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			if got != golden(t, tc.golden) {
				t.Fatalf("%s output differs from golden file:\n--- got ---\n%s\n--- want ---\n%s", tc.name, got, golden(t, tc.golden))
			}
		})
	}
}

// TestRenderShadowrocketRoundTrip pins the format definition
// itself: a Shadowrocket subscription is the base64 of the generic
// link list, so decoding it must recover RenderLinks byte for
// byte — for every node set, not just the golden one.
func TestRenderShadowrocketRoundTrip(t *testing.T) {
	sets := [][]Node{
		{sampleNode(), sampleTrojanNode(), sampleSSNode()},
		{sampleVMessNode(), sampleVMessWSNode(), sampleHysteria2Node(), sampleTUICNode(), sampleTrojanTLSNode()},
		proto3Samples(),
	}
	for i, nodes := range sets {
		enc, err := RenderShadowrocket(nodes)
		if err != nil {
			t.Fatalf("set %d: %v", i, err)
		}
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			t.Fatalf("set %d: shadowrocket output is not valid base64: %v", i, err)
		}
		plain, err := RenderLinks(nodes)
		if err != nil {
			t.Fatalf("set %d: %v", i, err)
		}
		if string(raw) != plain {
			t.Fatalf("set %d: decoded shadowrocket output differs from the link list:\n--- decoded ---\n%s\n--- links ---\n%s", i, raw, plain)
		}
	}
}

// TestStashMatchesClashProxies pins the ADR-020 sharing rule: the
// Stash `proxies:` section is byte-identical to RenderClash — the
// two formats share appendClashProxy and must never drift. Only
// the header comment and the proxy-groups section differ.
func TestStashMatchesClashProxies(t *testing.T) {
	nodes := append(append([]Node{}, proto3Samples()...), sampleTUICNode())
	clash, err := RenderClash(nodes)
	if err != nil {
		t.Fatalf("RenderClash: %v", err)
	}
	stash, err := RenderStash(nodes)
	if err != nil {
		t.Fatalf("RenderStash: %v", err)
	}
	// Strip the Stash header comment, then the output must start
	// with the Clash output verbatim.
	stash = strings.TrimPrefix(stash, "# Qiming subscription — Stash format (see docs/adr/ADR-020.md)\n")
	if !strings.HasPrefix(stash, clash) {
		t.Fatalf("stash proxies section differs from clash output:\n--- stash ---\n%s\n--- clash ---\n%s", stash, clash)
	}
	rest := strings.TrimPrefix(stash, clash)
	if !strings.Contains(rest, "proxy-groups:\n  - name: Qiming\n    type: select\n") {
		t.Fatalf("stash must append a Qiming select group after the proxies, got:\n%s", rest)
	}
	// Every node renders in Stash (no omissions): the group must
	// list all eight names.
	for _, n := range nodes {
		if !strings.Contains(rest, "- "+n.Name+"\n") {
			t.Fatalf("stash group must list %q, got:\n%s", n.Name, rest)
		}
	}
}

// TestRenderNewFormatsOmissions pins every deliberate omission in
// the new formats (ADR-020 §3): the node must not appear as a
// proxy line, must not be listed in the group, and must leave a
// comment saying why. Shadowrocket and Stash omit nothing.
func TestRenderNewFormatsOmissions(t *testing.T) {
	// QX: REALITY (VLESS + Trojan), gRPC, XHTTP, Hysteria2, TUIC.
	qx, err := RenderQX(append(append([]Node{}, proto3Samples()...), sampleHysteria2Node(), sampleTUICNode()))
	if err != nil {
		t.Fatalf("RenderQX: %v", err)
	}
	for _, want := range []string{
		"omitted — Quantumult X does not support REALITY",
		"omitted — Quantumult X does not support XHTTP transport",
		"omitted — Quantumult X does not support Hysteria2",
		"omitted — Quantumult X does not support TUIC",
	} {
		if !strings.Contains(qx, want) {
			t.Fatalf("qx output must contain %q:\n%s", want, qx)
		}
	}
	if strings.Contains(qx, "hysteria2=") || strings.Contains(qx, "tuic=") {
		t.Fatalf("qx output must not contain a hysteria2/tuic line:\n%s", qx)
	}
	if !strings.Contains(qx, "static=Qiming, 启明-香港-11, 启明-香港-15, 启明-香港-17") {
		t.Fatalf("qx group must list only the rendered nodes:\n%s", qx)
	}

	// Surfboard: Trojan + REALITY (both the plain and the gRPC
	// node — Trojan + gRPC is only offered with REALITY, so the
	// REALITY reason covers both).
	sb, err := RenderSurfboard([]Node{sampleTrojanNode(), sampleTrojanGRPCNode()})
	if err != nil {
		t.Fatalf("RenderSurfboard: %v", err)
	}
	if !strings.Contains(sb, "omitted — Surfboard does not support Trojan + REALITY") {
		t.Fatalf("surfboard must carry the trojan-reality omission:\n%s", sb)
	}
	if strings.Contains(sb, "trojan,") {
		t.Fatalf("surfboard output must not contain a trojan proxy line:\n%s", sb)
	}
	if !strings.Contains(sb, "Qiming = select, DIRECT") {
		t.Fatalf("surfboard with only omitted nodes must fall back to DIRECT:\n%s", sb)
	}

	// Egern: VLESS + XHTTP (both securities) and Trojan + gRPC.
	eg, err := RenderEgern([]Node{sampleVLESSXHTTPRealityNode(), sampleVLESSXHTTPTLSNode(), sampleTrojanGRPCNode()})
	if err != nil {
		t.Fatalf("RenderEgern: %v", err)
	}
	if !strings.Contains(eg, "omitted — Egern has no XHTTP transport") {
		t.Fatalf("egern must carry the xhttp omission:\n%s", eg)
	}
	if !strings.Contains(eg, "omitted — Egern Trojan has no gRPC transport") {
		t.Fatalf("egern must carry the trojan-grpc omission:\n%s", eg)
	}
	if strings.Contains(eg, "- vless:") || strings.Contains(eg, "- trojan:") {
		t.Fatalf("egern output must not contain an omitted node entry:\n%s", eg)
	}
}

// TestRenderNewFormatsEmptyGroup keeps every new profile valid
// when nothing renders: the INI groups fall back to DIRECT, the
// QX policy falls back to direct, and the YAML formats still emit
// their sections.
func TestRenderNewFormatsEmptyGroup(t *testing.T) {
	sb, err := RenderSurfboard(nil)
	if err != nil {
		t.Fatalf("RenderSurfboard empty: %v", err)
	}
	if !strings.Contains(sb, "[Proxy]\n") || !strings.Contains(sb, "Qiming = select, DIRECT") {
		t.Fatalf("empty surfboard output must still have both sections:\n%s", sb)
	}
	qx, err := RenderQX([]Node{sampleTrojanNode()})
	if err != nil {
		t.Fatalf("RenderQX trojan-only: %v", err)
	}
	if !strings.Contains(qx, "static=Qiming, direct") {
		t.Fatalf("trojan-only qx output must fall back to direct:\n%s", qx)
	}
	st, err := RenderStash(nil)
	if err != nil {
		t.Fatalf("RenderStash empty: %v", err)
	}
	if !strings.Contains(st, "proxies:\n") || !strings.Contains(st, "- DIRECT") {
		t.Fatalf("empty stash output must still have proxies + group:\n%s", st)
	}
	eg, err := RenderEgern(nil)
	if err != nil {
		t.Fatalf("RenderEgern empty: %v", err)
	}
	if eg != "# Qiming subscription — Egern format (see docs/adr/ADR-020.md)\nproxies:\n" {
		t.Fatalf("empty egern output must be just the header + proxies:, got:\n%s", eg)
	}
	sr, err := RenderShadowrocket(nil)
	if err != nil {
		t.Fatalf("RenderShadowrocket empty: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(sr)
	if err != nil || string(raw) != "\n" {
		t.Fatalf("empty shadowrocket output must decode to the empty link list, got %q (err %v)", raw, err)
	}
}

// TestQXVMessMethodMapping pins the VMess cipher mapping for
// Quantumult X (qx.go): the sample configuration only shows
// none / aes-128-gcm / chacha20-poly1305, and auto takes the
// chacha20 form.
func TestQXVMessMethodMapping(t *testing.T) {
	for in, want := range map[string]string{
		"aes-128-gcm": "aes-128-gcm", "chacha20-poly1305": "chacha20-poly1305",
		"auto": "chacha20-poly1305", "none": "none", "zero": "none",
	} {
		n := sampleVMessNode()
		n.Cipher = in
		if got := qxVMessMethod(n); got != want {
			t.Fatalf("qxVMessMethod(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSurfboardVMessCipherMapping pins the VMess cipher mapping
// for Surfboard (surfboard.go): encrypt-method only accepts
// aes-128-gcm / chacha20-ietf-poly1305, so the Xray spelling
// chacha20-poly1305 must gain the "-ietf-" infix, and auto /
// none / zero omit the parameter entirely.
func TestSurfboardVMessCipherMapping(t *testing.T) {
	for in, want := range map[string]string{
		"aes-128-gcm": "aes-128-gcm", "chacha20-poly1305": "chacha20-ietf-poly1305",
		"auto": "", "none": "", "zero": "",
	} {
		n := sampleVMessNode()
		n.Cipher = in
		if got := surfboardVMessCipher(n); got != want {
			t.Fatalf("surfboardVMessCipher(%q) = %q, want %q", in, got, want)
		}
	}
	n := sampleVMessNode()
	n.Cipher = "auto"
	got, err := RenderSurfboard([]Node{n})
	if err != nil {
		t.Fatalf("RenderSurfboard: %v", err)
	}
	if strings.Contains(got, "encrypt-method") {
		t.Fatalf("auto cipher must omit encrypt-method, not emit it:\n%s", got)
	}
}
