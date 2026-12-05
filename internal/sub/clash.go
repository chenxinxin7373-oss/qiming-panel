package sub

import (
	"fmt"
	"strings"
)

// RenderClash renders nodes as Clash / Clash.Meta YAML.
// v0.1 only: VLESS + REALITY + Vision over TCP.
func RenderClash(nodes []Node) (string, error) {
	var b strings.Builder
	b.WriteString("proxies:\n")
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(n.Name))
		b.WriteString("    type: vless\n")
		fmt.Fprintf(&b, "    server: %s\n", yamlQuote(n.Address))
		fmt.Fprintf(&b, "    port: %d\n", n.Port)
		fmt.Fprintf(&b, "    uuid: %s\n", yamlQuote(n.UUID))
		b.WriteString("    udp: true\n")
		b.WriteString("    tls: true\n")
		fmt.Fprintf(&b, "    servername: %s\n", yamlQuote(n.SNI))
		b.WriteString("    reality-opts:\n")
		fmt.Fprintf(&b, "      public-key: %s\n", yamlQuote(n.PublicKey))
		fmt.Fprintf(&b, "      short-id: %s\n", yamlQuote(n.ShortID))
		// Xray-core >= 26.9.8 rejects a REALITY ClientHello without an
		// X25519MLKEM768 key share, silently falling back to the decoy
		// site; Mihomo honours this flag and sends the hybrid share.
		// Qiming bundles Xray 26.11.9, so this is always true in v0.1.
		b.WriteString("      support-x25519mlkem768: true\n")
		fmt.Fprintf(&b, "    client-fingerprint: %s\n", yamlQuote(n.Fingerprint))
		fmt.Fprintf(&b, "    flow: %s\n", yamlQuote(n.Flow))
		fmt.Fprintf(&b, "    network: %s\n", yamlQuote(n.Network))
	}
	return b.String(), nil
}
