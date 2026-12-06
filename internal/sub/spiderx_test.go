package sub

import (
	"encoding/json"
	"strings"
	"testing"
)

// spiderX rendering tests (ADR-023): where the REALITY spider path
// goes in each subscription format — and where it is deliberately
// omitted (SingBox has no spider field; see Node.SpiderX).
func TestRenderLinksSpiderX(t *testing.T) {
	n := sampleNode()
	n.SpiderX = "/probe"
	link, err := RenderLink(n)
	if err != nil {
		t.Fatalf("RenderLink vless: %v", err)
	}
	if !strings.Contains(link, "spx=%2Fprobe") {
		t.Fatalf("vless link missing spx: %s", link)
	}
	tn := sampleTrojanNode()
	tn.SpiderX = "/probe"
	tlink, err := RenderLink(tn)
	if err != nil {
		t.Fatalf("RenderLink trojan: %v", err)
	}
	if !strings.Contains(tlink, "spx=%2Fprobe") {
		t.Fatalf("trojan link missing spx: %s", tlink)
	}
	// Unset: no spx parameter at all.
	plain, err := RenderLink(sampleNode())
	if err != nil {
		t.Fatalf("RenderLink without spiderX: %v", err)
	}
	if strings.Contains(plain, "spx") {
		t.Fatalf("link without spiderX must not mention spx: %s", plain)
	}
}

func TestRenderClashSpiderX(t *testing.T) {
	n := sampleNode()
	n.SpiderX = "/probe"
	out, err := RenderClash([]Node{n})
	if err != nil {
		t.Fatalf("RenderClash vless: %v", err)
	}
	if !strings.Contains(out, "spider-x: /probe") {
		t.Fatalf("clash vless missing spider-x:\n%s", out)
	}
	tn := sampleTrojanNode()
	tn.SpiderX = "/probe"
	tout, err := RenderClash([]Node{tn})
	if err != nil {
		t.Fatalf("RenderClash trojan: %v", err)
	}
	if !strings.Contains(tout, "spider-x: /probe") {
		t.Fatalf("clash trojan missing spider-x:\n%s", tout)
	}
	plain, err := RenderClash([]Node{sampleNode()})
	if err != nil {
		t.Fatalf("RenderClash without spiderX: %v", err)
	}
	if strings.Contains(plain, "spider") {
		t.Fatalf("clash without spiderX must not mention it:\n%s", plain)
	}
}

func TestRenderSingBoxOmitsSpiderX(t *testing.T) {
	// SingBox's reality block has only public_key / short_id
	// (official TLS docs) — the node is still emitted, the spider
	// path is just not carried.
	n := sampleNode()
	n.SpiderX = "/probe"
	out, err := RenderSingBox([]Node{n})
	if err != nil {
		t.Fatalf("RenderSingBox: %v", err)
	}
	if strings.Contains(string(out), "spider") {
		t.Fatalf("singbox must omit spiderX:\n%s", out)
	}
	var doc struct {
		Outbounds []struct {
			TLS *struct {
				Reality *struct {
					PublicKey string `json:"public_key"`
					ShortID   string `json:"short_id"`
				} `json:"reality"`
			} `json:"tls"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal singbox: %v", err)
	}
	if len(doc.Outbounds) != 1 || doc.Outbounds[0].TLS == nil || doc.Outbounds[0].TLS.Reality == nil {
		t.Fatalf("singbox node lost its reality block: %s", out)
	}
}
