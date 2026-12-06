package sub

import (
	"fmt"
	"strings"
)

// RenderStash renders nodes as a Stash profile: the full Mihomo
// YAML standard — a `proxies:` list plus a default `proxy-groups:`
// select group (v0.2, ADR-020).
//
// Field choices follow Stash's own public documentation
// (stash.ws / stash.wiki):
//
//   - Stash is its own engine, written from scratch, that "reads
//     the [Clash] configuration standard in full" — "your existing
//     config works unchanged — the same rules, proxy groups,
//     providers and subscription URLs". So the proxy entries are
//     byte-identical to RenderClash (shared appendClashProxy);
//     the Stash format differs only in that it is a complete
//     profile: it also carries a proxy-groups section, where the
//     Clash renderer emits a proxies-only fragment.
//   - The group is `Qiming`, type select, listing every rendered
//     node; when nothing renders it falls back to DIRECT, so the
//     profile stays valid (same rule as the Surge / Loon groups).
//   - Coverage is the full Clash coverage: VLESS on every
//     transport (the Stash wiki documents XHTTP with xhttp-opts
//     and says "VLESS can use Reality in place of the ordinary
//     TLS handshake, on every transport"), Trojan + REALITY / TLS
//     / gRPC, VMess TCP / WS / TLS, Shadowsocks, Hysteria2, TUIC
//     and SOCKS5. NOTHING is omitted.
//   - `client-fingerprint` is emitted unchanged: the Stash wiki
//     lists it as a supported field (it appears in the
//     xhttp-opts download-settings override list), and the wiki's
//     REALITY section shows the same reality-opts shape as
//     Mihomo, including support-x25519mlkem768.
func RenderStash(nodes []Node) (string, error) {
	var b strings.Builder
	b.WriteString("# Qiming subscription — Stash format (see docs/adr/ADR-020.md)\n")
	b.WriteString("proxies:\n")
	var names []string
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			return "", err
		}
		appendClashProxy(&b, n)
		names = append(names, n.Name)
	}
	b.WriteString("proxy-groups:\n")
	b.WriteString("  - name: Qiming\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	if len(names) == 0 {
		// A select group with no members is useless; DIRECT keeps
		// the profile valid when the user has no nodes at all.
		b.WriteString("      - DIRECT\n")
	} else {
		for _, name := range names {
			fmt.Fprintf(&b, "      - %s\n", yamlQuote(name))
		}
	}
	return b.String(), nil
}
