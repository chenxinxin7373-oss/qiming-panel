package sub

import (
	"strings"
	"testing"
)

// V3 subscription templates (ADR-033): placeholder expansion and
// proxies: injection. The reference-style template below is written
// for this test (short, two groups) — it is not a copy of the
// MiaomiaoWu X reference file.

// templateNodes is the fixed two-node input: two VLESS + REALITY
// nodes, one with a name that needs YAML quoting.
func templateNodes() []Node {
	a := sampleNode()
	a.Name = "node-a"
	b := sampleNode()
	b.Name = "node: b"
	return []Node{a, b}
}

const refStyleTemplate = `mode: rule
proxies: null
proxy-groups:
  - name: 手动选择
    type: select
    include-all: true
    proxies:
      - __PROXY_PROVIDERS__
      - __PROXY_NODES__
  - name: 自动选择
    type: url-test
    include-all: true
    proxies:
      - __PROXY_PROVIDERS__
      - __PROXY_NODES__
    url: https://cp.cloudflare.com/generate_204
    interval: 300
rules:
  - MATCH,手动选择
`

func TestRenderClashTemplatedRefStyle(t *testing.T) {
	out, err := RenderClashTemplated(templateNodes(), refStyleTemplate)
	if err != nil {
		t.Fatalf("RenderClashTemplated: %v", err)
	}
	// __PROXY_NODES__ expands to the flow list of node names
	// (quoted where the name needs it); __PROXY_PROVIDERS__
	// expands empty — twice each, once per group.
	if got := strings.Count(out, "- [node-a, \"node: b\"]"); got != 2 {
		t.Fatalf("flow list occurrences = %d, want 2:\n%s", got, out)
	}
	if got := strings.Count(out, "- []"); got != 2 {
		t.Fatalf("empty providers occurrences = %d, want 2:\n%s", got, out)
	}
	if strings.Contains(out, "__PROXY_NODES__") || strings.Contains(out, "__PROXY_PROVIDERS__") {
		t.Fatalf("placeholders left unexpanded:\n%s", out)
	}
	// proxies: null is replaced by the node definitions (the same
	// renderer RenderClash uses — node name, type, uuid).
	if strings.Contains(out, "proxies: null") {
		t.Fatalf("proxies: null not replaced:\n%s", out)
	}
	for _, want := range []string{"proxies:\n  - name: node-a\n    type: vless",
		"  - name: \"node: b\"\n    type: vless",
		"uuid: 11111111-2222-3333-4444-555555555555"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	// The rest of the template survives untouched.
	if !strings.Contains(out, "  - MATCH,手动选择") || !strings.Contains(out, "mode: rule") {
		t.Fatalf("template body lost:\n%s", out)
	}
}

func TestRenderClashTemplatedNoProxiesKey(t *testing.T) {
	// No proxies: key at all: the definition section is prepended.
	const tpl = `proxy-groups:
  - name: 手动选择
    type: select
    proxies:
      - __PROXY_NODES__
`
	out, err := RenderClashTemplated(templateNodes(), tpl)
	if err != nil {
		t.Fatalf("RenderClashTemplated: %v", err)
	}
	if !strings.HasPrefix(out, "proxies:\n  - name: node-a\n    type: vless") {
		t.Fatalf("proxies section not prepended:\n%s", out)
	}
	if !strings.Contains(out, "- [node-a, \"node: b\"]") {
		t.Fatalf("flow list missing:\n%s", out)
	}
}

func TestRenderClashTemplatedInlineProxiesUntouched(t *testing.T) {
	// Inline proxy entries under proxies: are left alone — only
	// the placeholders expand.
	const tpl = `proxies:
  - name: fixed-node
    type: vless
    server: example.com
    port: 443
proxy-groups:
  - name: 手动选择
    type: select
    proxies:
      - __PROXY_NODES__
      - __PROXY_PROVIDERS__
`
	out, err := RenderClashTemplated(templateNodes(), tpl)
	if err != nil {
		t.Fatalf("RenderClashTemplated: %v", err)
	}
	if !strings.Contains(out, "- name: fixed-node") {
		t.Fatalf("inline proxies entry lost:\n%s", out)
	}
	if strings.Contains(out, "name: node-a") {
		t.Fatalf("node definitions injected over inline entries:\n%s", out)
	}
	if !strings.Contains(out, "- [node-a, \"node: b\"]") || !strings.Contains(out, "- []") {
		t.Fatalf("placeholders not expanded:\n%s", out)
	}
}

func TestRenderClashTemplatedEmptyNodes(t *testing.T) {
	out, err := RenderClashTemplated(nil, refStyleTemplate)
	if err != nil {
		t.Fatalf("RenderClashTemplated: %v", err)
	}
	if !strings.Contains(out, "- []") {
		t.Fatalf("zero nodes must expand to []:\n%s", out)
	}
	// No node entries: the proxies: header stays bare (the same
	// shape RenderClash produces for an empty list).
	if !strings.Contains(out, "proxies:\nproxy-groups:") {
		t.Fatalf("bare proxies header missing:\n%s", out)
	}
}

func TestRenderClashTemplatedInvalidNode(t *testing.T) {
	bad := sampleNode()
	bad.UUID = ""
	if _, err := RenderClashTemplated([]Node{bad}, refStyleTemplate); err == nil {
		t.Fatal("illegal node: got nil error, want an error")
	}
	if _, err := RenderClashTemplated(templateNodes(), "   \n"); err == nil {
		t.Fatal("blank template: got nil error, want an error")
	}
}

func TestValidateTemplateContent(t *testing.T) {
	if err := ValidateTemplateContent(""); err == nil {
		t.Fatal("blank: got nil error")
	}
	if err := ValidateTemplateContent("   \n"); err == nil {
		t.Fatal("whitespace-only: got nil error")
	}
	if err := ValidateTemplateContent(strings.Repeat("x", MaxTemplateSize+1)); err == nil {
		t.Fatal("oversize: got nil error")
	}
	// No anchor at all: rules-only content renders a subscription
	// with no nodes — rejected.
	if err := ValidateTemplateContent("rules:\n  - MATCH,DIRECT\n"); err == nil {
		t.Fatal("no anchor: got nil error")
	}
	for _, ok := range []string{
		"proxies: null\n",
		"proxy-groups:\n  - name: g\n    type: select\n",
		"rules:\n  - MATCH,__PROXY_NODES__\n",
	} {
		if err := ValidateTemplateContent(ok); err != nil {
			t.Fatalf("valid template %q rejected: %v", ok, err)
		}
	}
}
