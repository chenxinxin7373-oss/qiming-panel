package sub

import (
	"fmt"
	"strings"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// RenderClash renders nodes as Clash / Clash.Meta YAML.
// v0.2: VLESS + REALITY + Vision over TCP, Trojan + REALITY over TCP,
// Trojan + TLS over TCP, VMess over TCP/WS, Hysteria2 and TUIC over
// UDP, and Shadowsocks over TCP (ADR-009, ADR-014). ADR-019 adds
// VLESS + WS + TLS, VLESS + gRPC + REALITY, VLESS + XHTTP + REALITY /
// TLS, VMess + TCP + TLS, Trojan + gRPC + REALITY, and SOCKS5.
func RenderClash(nodes []Node) (string, error) {
	var b strings.Builder
	b.WriteString("proxies:\n")
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			return "", err
		}
		appendClashProxy(&b, n)
	}
	return b.String(), nil
}

// appendClashProxy writes one node as a Mihomo YAML proxy entry.
// Shared by RenderClash and RenderStash (ADR-020): Stash reads the
// same Clash YAML standard in full (stash.ws), so the two formats
// must never drift apart — the only difference is that Stash also
// gets a proxy-groups section (RenderStash appends it).
func appendClashProxy(b *strings.Builder, n Node) {
	fmt.Fprintf(b, "  - name: %s\n", yamlQuote(n.Name))
	switch n.Protocol {
	case "vless":
		b.WriteString("    type: vless\n")
		fmt.Fprintf(b, "    server: %s\n", yamlQuote(n.Address))
		fmt.Fprintf(b, "    port: %d\n", n.Port)
		fmt.Fprintf(b, "    uuid: %s\n", yamlQuote(n.UUID))
		b.WriteString("    udp: true\n")
		// Both REALITY and TLS terminate with a TLS handshake
		// (ADR-019): Mihomo wants tls: true for both.
		b.WriteString("    tls: true\n")
		fmt.Fprintf(b, "    servername: %s\n", yamlQuote(n.SNI))
		if n.Security == "reality" {
			b.WriteString("    reality-opts:\n")
			fmt.Fprintf(b, "      public-key: %s\n", yamlQuote(n.PublicKey))
			fmt.Fprintf(b, "      short-id: %s\n", yamlQuote(n.ShortID))
			// spiderX (ADR-023): recent Mihomo takes spider-x in
			// reality-opts; only when set — older cores may
			// reject the unknown field.
			if n.SpiderX != "" {
				fmt.Fprintf(b, "      spider-x: %s\n", yamlQuote(n.SpiderX))
			}
			// Xray-core >= 26.9.8 rejects a REALITY ClientHello without an
			// X25519MLKEM768 key share, silently falling back to the decoy
			// site; Mihomo honours this flag and sends the hybrid share.
			// Qiming bundles Xray 26.11.9, so this is always true.
			b.WriteString("      support-x25519mlkem768: true\n")
			fmt.Fprintf(b, "    client-fingerprint: %s\n", yamlQuote(n.Fingerprint))
		}
		// The Vision flow only runs over TCP+REALITY (ADR-019):
		// emit it only when the node carries one, so a WS /
		// gRPC / XHTTP node never gets a flow Mihomo would
		// reject.
		if n.Flow != "" {
			fmt.Fprintf(b, "    flow: %s\n", yamlQuote(n.Flow))
		}
		fmt.Fprintf(b, "    network: %s\n", yamlQuote(n.Network))
		switch n.Network {
		case "ws":
			b.WriteString("    ws-opts:\n")
			fmt.Fprintf(b, "      path: %s\n", yamlQuote(vlessWSPath(n)))
			if n.WSHost != "" {
				b.WriteString("      headers:\n")
				fmt.Fprintf(b, "        Host: %s\n", yamlQuote(n.WSHost))
			}
		case "grpc":
			b.WriteString("    grpc-opts:\n")
			fmt.Fprintf(b, "      grpc-service-name: %s\n", yamlQuote(n.GRPCServiceName))
		case "xhttp":
			b.WriteString("    xhttp-opts:\n")
			fmt.Fprintf(b, "      path: %s\n", yamlQuote(xhttpPath(n)))
			if n.XHTTPHost != "" {
				fmt.Fprintf(b, "      host: %s\n", yamlQuote(n.XHTTPHost))
			}
			if n.XHTTPMode != "" && n.XHTTPMode != "auto" {
				fmt.Fprintf(b, "      mode: %s\n", yamlQuote(n.XHTTPMode))
			}
		}
	case "vmess":
		b.WriteString("    type: vmess\n")
		fmt.Fprintf(b, "    server: %s\n", yamlQuote(n.Address))
		fmt.Fprintf(b, "    port: %d\n", n.Port)
		fmt.Fprintf(b, "    uuid: %s\n", yamlQuote(n.UUID))
		b.WriteString("    udp: true\n")
		fmt.Fprintf(b, "    cipher: %s\n", yamlQuote(vmessCipher(n)))
		fmt.Fprintf(b, "    alterId: %d\n", 0)
		fmt.Fprintf(b, "    network: %s\n", yamlQuote(vmessNetwork(n)))
		if vmessNetwork(n) == "ws" {
			b.WriteString("    ws-opts:\n")
			fmt.Fprintf(b, "      path: %s\n", yamlQuote(vmessWSPath(n)))
			if n.WSHost != "" {
				b.WriteString("      headers:\n")
				fmt.Fprintf(b, "        Host: %s\n", yamlQuote(n.WSHost))
			}
		}
		// VMess + TCP + TLS (ADR-019): plain TLS on the panel
		// domain's certificate, trusted by the system roots.
		if n.Security == "tls" {
			b.WriteString("    tls: true\n")
			fmt.Fprintf(b, "    servername: %s\n", yamlQuote(n.SNI))
		}
	case "hysteria2":
		b.WriteString("    type: hysteria2\n")
		fmt.Fprintf(b, "    server: %s\n", yamlQuote(n.Address))
		fmt.Fprintf(b, "    port: %d\n", n.Port)
		fmt.Fprintf(b, "    password: %s\n", yamlQuote(n.Password))
		b.WriteString("    udp: true\n")
		// Plain TLS on the panel domain's certificate — no
		// obfuscation, no port hopping (ADR-014 §3).
		fmt.Fprintf(b, "    sni: %s\n", yamlQuote(n.SNI))
		b.WriteString("    alpn:\n")
		b.WriteString("      - h3\n")
	case "tuic":
		b.WriteString("    type: tuic\n")
		fmt.Fprintf(b, "    server: %s\n", yamlQuote(n.Address))
		fmt.Fprintf(b, "    port: %d\n", n.Port)
		fmt.Fprintf(b, "    uuid: %s\n", yamlQuote(n.UUID))
		fmt.Fprintf(b, "    password: %s\n", yamlQuote(n.Password))
		b.WriteString("    udp: true\n")
		fmt.Fprintf(b, "    sni: %s\n", yamlQuote(n.SNI))
		b.WriteString("    alpn:\n")
		b.WriteString("      - h3\n")
		// QUIC congestion control; bbr is the TUIC default
		// (ADR-014 §5).
		b.WriteString("    congestion-controller: bbr\n")
	case "trojan":
		// Trojan is always TLS; Mihomo takes the SNI and the
		// reality-opts at the top level, no "tls:" field.
		b.WriteString("    type: trojan\n")
		fmt.Fprintf(b, "    server: %s\n", yamlQuote(n.Address))
		fmt.Fprintf(b, "    port: %d\n", n.Port)
		fmt.Fprintf(b, "    password: %s\n", yamlQuote(n.Password))
		b.WriteString("    udp: true\n")
		fmt.Fprintf(b, "    sni: %s\n", yamlQuote(n.SNI))
		if n.Security == "reality" {
			b.WriteString("    reality-opts:\n")
			fmt.Fprintf(b, "      public-key: %s\n", yamlQuote(n.PublicKey))
			fmt.Fprintf(b, "      short-id: %s\n", yamlQuote(n.ShortID))
			// spiderX (ADR-023): same as the VLESS block above.
			if n.SpiderX != "" {
				fmt.Fprintf(b, "      spider-x: %s\n", yamlQuote(n.SpiderX))
			}
			b.WriteString("      support-x25519mlkem768: true\n")
			fmt.Fprintf(b, "    client-fingerprint: %s\n", yamlQuote(n.Fingerprint))
		}
		// TLS (security == "tls") needs nothing more: the
		// certificate is the panel domain's, trusted by the
		// system roots — no public key, no fingerprint.
		fmt.Fprintf(b, "    network: %s\n", yamlQuote(n.Network))
		if n.Network == "grpc" {
			b.WriteString("    grpc-opts:\n")
			fmt.Fprintf(b, "      grpc-service-name: %s\n", yamlQuote(n.GRPCServiceName))
		}
	case "socks5":
		b.WriteString("    type: socks5\n")
		fmt.Fprintf(b, "    server: %s\n", yamlQuote(n.Address))
		fmt.Fprintf(b, "    port: %d\n", n.Port)
		fmt.Fprintf(b, "    username: %s\n", yamlQuote(n.Username))
		fmt.Fprintf(b, "    password: %s\n", yamlQuote(n.Password))
		b.WriteString("    udp: true\n")
	case "shadowsocks":
		b.WriteString("    type: ss\n")
		fmt.Fprintf(b, "    server: %s\n", yamlQuote(n.Address))
		fmt.Fprintf(b, "    port: %d\n", n.Port)
		fmt.Fprintf(b, "    cipher: %s\n", yamlQuote(n.Method))
		fmt.Fprintf(b, "    password: %s\n", yamlQuote(n.Password))
		b.WriteString("    udp: true\n")
	}
}

// vmessCipher is the cipher a VMess node renders: the stored one, or
// the default when the stored settings predate the cipher field.
func vmessCipher(n Node) string {
	if n.Cipher == "" {
		return xrayconf.DefaultVMessCipher
	}
	return n.Cipher
}

// vmessNetwork is the transport a VMess node renders ("tcp" when the
// stored stream had no network field).
func vmessNetwork(n Node) string {
	if n.Network == "" {
		return "tcp"
	}
	return n.Network
}

// vmessWSPath is the WebSocket path a VMess node renders ("/" when
// the stored stream had no path — the generator's default).
func vmessWSPath(n Node) string {
	if n.WSPath == "" {
		return "/"
	}
	return n.WSPath
}

// vlessWSPath is the WebSocket path a VLESS node renders ("/vless"
// when the stored stream had no path — the generator's default).
func vlessWSPath(n Node) string {
	if n.WSPath == "" {
		return "/vless"
	}
	return n.WSPath
}

// xhttpPath is the XHTTP path a node renders ("/xhttp" when the
// stored stream had no path — the generator's default).
func xhttpPath(n Node) string {
	if n.XHTTPPath == "" {
		return "/xhttp"
	}
	return n.XHTTPPath
}
