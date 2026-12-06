package sub

import (
	"fmt"
	"strings"
)

// RenderEgern renders nodes as an Egern subscription file: a YAML
// `proxies:` list where each entry is a single-key map
// `- <protocol>: {fields…}` (v0.2, ADR-020).
//
// Field choices follow Egern's official documentation
// (egernapp.com, "Proxies" and "Policy Groups" — the latter's
// "Subscription File Format" section shows exactly this shape):
//
//   - VLESS: `user_id`, `flow: xtls-rprx-vision` (TCP + REALITY
//     only), `udp_relay: true`, and `transport:` — `tls: {sni,
//     reality: {public_key, short_id}}` for REALITY,
//     `tls: {sni}` for plain TLS, `wss: {path, headers: {Host},
//     sni}` for WS + TLS, `grpc: {service_name, sni, reality:
//     {public_key, short_id}}` for gRPC + REALITY. The transport
//     docs list http1 / http2 / tls / wss / ws / grpc — NO
//     XHTTP — so VLESS + XHTTP (REALITY or TLS) is OMITTED with
//     a comment.
//   - Trojan: `sni`, `password`, `udp_relay: true`, and
//     `reality: {public_key, short_id}` for REALITY (Egern's
//     Trojan doc has a reality block, and its release notes say
//     REALITY was added to Trojan with X25519MLKEM768, so no
//     ML-KEM parameter is needed). Trojan + gRPC is OMITTED:
//     the Trojan doc lists only a `websocket` transport, no
//     gRPC. Trojan + TLS renders with `sni` and no reality
//     block.
//   - VMess: `user_id`, `security: <cipher>` (the doc accepts
//     auto / aes-128-gcm / chacha20-poly1305 / none / zero —
//     exactly the panel's cipher set, so the value is copied
//     unchanged), `udp_relay: true`, and `transport:` — `ws:
//     {path, headers: {Host}}` for WS, `tls: {sni}` for TCP +
//     TLS.
//   - Hysteria2: `auth: <password>`, `sni` (the doc's field is
//     `auth`, not `password`). No obfuscation or port hopping —
//     Qiming does not use them (ADR-014 §3).
//   - TUIC: `uuid`, `password`, `udp_relay_mode: native`,
//     `alpn: [h3]`, `sni`.
//   - SOCKS5: `username`, `password`, `udp_relay: true`.
//   - Shadowsocks: `method`, `password`, `udp_relay: true`.
//     The SS2022 combined `serverKey:userKey` password (ADR-009
//     §3) is emitted unchanged, as for Loon / Surfboard; the
//     Egern doc says only "Shadowsocks 2022 uses a
//     Base64-encoded key" and does not document the multi-user
//     form, so a real Egern client check is still open
//     (ADR-020 §5).
//   - There is no uTLS fingerprint field anywhere in Egern's
//     proxy or transport documentation, so the panel fingerprint
//     is dropped, not mapped. The subscription file carries only
//     `proxies:` — policy groups live in the main configuration
//     and mount subscriptions via `urls`, so no group section is
//     emitted (same minimalism as the Clash renderer).
func RenderEgern(nodes []Node) (string, error) {
	var b strings.Builder
	b.WriteString("# Qiming subscription — Egern format (see docs/adr/ADR-020.md)\n")
	b.WriteString("proxies:\n")
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			return "", err
		}
		switch n.Protocol {
		case "vless":
			// Egern's transport docs list http1 / http2 / tls /
			// wss / ws / grpc — no XHTTP: omit, say why.
			if n.Network == "xhttp" {
				fmt.Fprintf(&b, "# %s (vless): omitted — Egern has no XHTTP transport (its transport docs list http1/http2/tls/wss/ws/grpc only).\n", n.Name)
				break
			}
			b.WriteString("  - vless:\n")
			egernScalar(&b, 6, "name", n.Name)
			egernScalar(&b, 6, "server", n.Address)
			fmt.Fprintf(&b, "      port: %d\n", n.Port)
			egernScalar(&b, 6, "user_id", n.UUID)
			if n.Flow != "" {
				egernScalar(&b, 6, "flow", n.Flow)
			}
			b.WriteString("      udp_relay: true\n")
			b.WriteString("      transport:\n")
			switch n.Network {
			case "ws":
				b.WriteString("        wss:\n")
				egernScalar(&b, 10, "path", vlessWSPath(n))
				if n.WSHost != "" {
					b.WriteString("          headers:\n")
					egernScalar(&b, 12, "Host", n.WSHost)
				}
				egernScalar(&b, 10, "sni", n.SNI)
			case "grpc":
				b.WriteString("        grpc:\n")
				egernScalar(&b, 10, "service_name", n.GRPCServiceName)
				egernScalar(&b, 10, "sni", n.SNI)
				egernReality(&b, 10, n)
			default: // tcp
				b.WriteString("        tls:\n")
				egernScalar(&b, 10, "sni", n.SNI)
				if n.Security == "reality" {
					egernReality(&b, 10, n)
				}
			}
		case "vmess":
			b.WriteString("  - vmess:\n")
			egernScalar(&b, 6, "name", n.Name)
			egernScalar(&b, 6, "server", n.Address)
			fmt.Fprintf(&b, "      port: %d\n", n.Port)
			egernScalar(&b, 6, "user_id", n.UUID)
			egernScalar(&b, 6, "security", vmessCipher(n))
			b.WriteString("      udp_relay: true\n")
			if vmessNetwork(n) == "ws" || n.Security == "tls" {
				b.WriteString("      transport:\n")
				if vmessNetwork(n) == "ws" {
					b.WriteString("        ws:\n")
					egernScalar(&b, 10, "path", vmessWSPath(n))
					if n.WSHost != "" {
						b.WriteString("          headers:\n")
						egernScalar(&b, 12, "Host", n.WSHost)
					}
				} else {
					b.WriteString("        tls:\n")
					egernScalar(&b, 10, "sni", n.SNI)
				}
			}
		case "hysteria2":
			b.WriteString("  - hysteria2:\n")
			egernScalar(&b, 6, "name", n.Name)
			egernScalar(&b, 6, "server", n.Address)
			fmt.Fprintf(&b, "      port: %d\n", n.Port)
			egernScalar(&b, 6, "auth", n.Password)
			egernScalar(&b, 6, "sni", n.SNI)
		case "tuic":
			b.WriteString("  - tuic:\n")
			egernScalar(&b, 6, "name", n.Name)
			egernScalar(&b, 6, "server", n.Address)
			fmt.Fprintf(&b, "      port: %d\n", n.Port)
			egernScalar(&b, 6, "uuid", n.UUID)
			egernScalar(&b, 6, "password", n.Password)
			egernScalar(&b, 6, "udp_relay_mode", "native")
			b.WriteString("      alpn:\n")
			b.WriteString("        - h3\n")
			egernScalar(&b, 6, "sni", n.SNI)
		case "trojan":
			// Egern's Trojan doc lists only a websocket
			// transport — no gRPC: omit, say why.
			if n.Network == "grpc" {
				fmt.Fprintf(&b, "# %s (trojan): omitted — Egern Trojan has no gRPC transport (only WebSocket).\n", n.Name)
				break
			}
			b.WriteString("  - trojan:\n")
			egernScalar(&b, 6, "name", n.Name)
			egernScalar(&b, 6, "server", n.Address)
			fmt.Fprintf(&b, "      port: %d\n", n.Port)
			egernScalar(&b, 6, "sni", n.SNI)
			egernScalar(&b, 6, "password", n.Password)
			b.WriteString("      udp_relay: true\n")
			if n.Security == "reality" {
				egernReality(&b, 6, n)
			}
		case "socks5":
			b.WriteString("  - socks5:\n")
			egernScalar(&b, 6, "name", n.Name)
			egernScalar(&b, 6, "server", n.Address)
			fmt.Fprintf(&b, "      port: %d\n", n.Port)
			egernScalar(&b, 6, "username", n.Username)
			egernScalar(&b, 6, "password", n.Password)
			b.WriteString("      udp_relay: true\n")
		case "shadowsocks":
			b.WriteString("  - shadowsocks:\n")
			egernScalar(&b, 6, "name", n.Name)
			egernScalar(&b, 6, "server", n.Address)
			fmt.Fprintf(&b, "      port: %d\n", n.Port)
			egernScalar(&b, 6, "method", n.Method)
			egernScalar(&b, 6, "password", n.Password)
			b.WriteString("      udp_relay: true\n")
		}
	}
	return b.String(), nil
}

// egernScalar writes one `key: value` line at the given indent,
// quoting the value with the shared YAML quoter.
func egernScalar(b *strings.Builder, indent int, key, value string) {
	fmt.Fprintf(b, "%s%s: %s\n", strings.Repeat(" ", indent), key, yamlQuote(value))
}

// egernReality writes a `reality:` block (public_key + short_id when
// set) at the given indent, for VLESS transports and Trojan.
func egernReality(b *strings.Builder, indent int, n Node) {
	pad := strings.Repeat(" ", indent)
	fmt.Fprintf(b, "%sreality:\n", pad)
	egernScalar(b, indent+2, "public_key", n.PublicKey)
	if n.ShortID != "" {
		egernScalar(b, indent+2, "short_id", n.ShortID)
	}
}
