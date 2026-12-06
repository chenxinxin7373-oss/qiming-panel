package sub

import (
	"fmt"
	"strings"
)

// RenderQX renders nodes as a Quantumult X profile fragment: a
// [server_local] section plus a [policy] section with a default
// static group (v0.2, ADR-020).
//
// Field choices follow the official Quantumult X sample
// configuration (crossutility/Quantumult-X sample.conf), not
// converter folklore:
//
//   - VLESS: `vless=host:port, method=none, password=<uuid>,
//     obfs=wss, obfs-uri=/path, obfs-host=<host>, fast-open=false,
//     udp-relay=false, tag=<name>` — the sample's vless-ws-tls
//     line. `method=none` is the sample's VLESS method ("The
//     method field for vless should be none"). Only WS + TLS
//     renders: Quantumult X has no REALITY support (two
//     independent sources: "Surge and Quantumult X are not
//     supported because they lack Reality protocol support", and
//     the protocol matrix "VLESS and Hysteria protocol families
//     are not available on this platform"), no gRPC transport and
//     no XHTTP transport in the sample, so VLESS + REALITY (any
//     transport), VLESS + gRPC and VLESS + XHTTP are OMITTED
//     with a comment each.
//   - Trojan: `trojan=host:port, password=..., over-tls=true,
//     tls-host=<sni>, tls-verification=true, fast-open=false,
//     udp-relay=false, tag=<name>` (the sample's trojan-tls
//     lines; tls-host carries the SNI when it differs from the
//     server, as in trojan-tls-03). Trojan + REALITY is OMITTED
//     (no REALITY in Quantumult X) and Trojan + gRPC is OMITTED
//     (the sample's Trojan lines only know over-tls).
//   - VMess: `vmess=host:port, method=<cipher>, password=<uuid>,
//     fast-open=false, udp-relay=false, tag=<name>`; TCP + TLS
//     adds `obfs=over-tls[, obfs-host=<sni>]`, WS adds `obfs=ws,
//     obfs-uri=/path[, obfs-host=<host>]`, WS + TLS would add
//     `obfs=wss` (Qiming offers no VMess WS + TLS, so that shape
//     is untested). The cipher maps per qxVMessMethod: the sample
//     shows `none`, `aes-128-gcm` and `chacha20-poly1305`.
//     UDP relay is off for VMess: the sample states "The UDP
//     relay for VMess and Trojan is not currently supported".
//   - Shadowsocks: `shadowsocks=host:port, method=<method>,
//     password=<pwd>, fast-open=false, udp-relay=true,
//     tag=<name>` (the sample's ss lines; udp-relay=true is the
//     documented SS behaviour — the sample's fallback_udp_policy
//     note says SS nodes take udp-relay=true). The SS2022
//     combined `serverKey:userKey` password (ADR-009 §3) is
//     emitted unchanged, as for Loon / Surfboard; whether
//     Quantumult X parses the multi-user form is unverified.
//   - SOCKS5: `socks5=host:port, username=<user>,
//     password=<pwd>, fast-open=false, udp-relay=true,
//     tag=<name>` (the sample's socks5 lines).
//   - Hysteria2 / TUIC: OMITTED with a comment — Quantumult X
//     supports neither protocol (the protocol matrix lists SS /
//     SSR / VMess / Trojan / HTTP / SOCKS5 only).
//   - There is no fingerprint parameter in any Quantumult X
//     server line, so the panel fingerprint is dropped, not
//     mapped; and no ML-KEM switch exists either.
//   - The [policy] group is `static=Qiming, <tags…>` (the
//     sample's `static=policy-name, Sample-A, Sample-B` shape);
//     with no rendered node it falls back to the built-in
//     `direct` policy, so the fragment stays valid.
//
// A full Quantumult X configuration has 12 modules and cannot be
// imported in one tap (the panel's QX template docs note the
// import dialog offers nodes-only vs full-config); this fragment
// is the nodes half, in the same shape the other Qiming
// renderers serve (Surge / Loon serve [Proxy] + [Proxy Group]
// fragments, not full configs either).
func RenderQX(nodes []Node) (string, error) {
	var b strings.Builder
	b.WriteString("# Qiming subscription — Quantumult X format (see docs/adr/ADR-020.md)\n")
	b.WriteString("[server_local]\n")
	var tags []string
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			return "", err
		}
		tag := qxTag(n.Name)
		switch n.Protocol {
		case "vless":
			// Only WS + TLS has a Quantumult X form (see the
			// doc comment above): REALITY, gRPC and XHTTP do
			// not exist in Quantumult X at all.
			if n.Network != "ws" || n.Security != "tls" {
				var why string
				switch {
				case n.Security == "reality":
					why = "Quantumult X does not support REALITY"
				case n.Network == "grpc":
					why = "Quantumult X does not support gRPC transport"
				case n.Network == "xhttp":
					why = "Quantumult X does not support XHTTP transport"
				default:
					why = "Quantumult X has no form for this VLESS combination"
				}
				fmt.Fprintf(&b, "# %s (vless): omitted — %s.\n", tag, why)
				break
			}
			var params []string
			params = append(params, "method=none")
			params = append(params, "password="+n.UUID)
			params = append(params, "obfs=wss")
			params = append(params, "obfs-uri="+vlessWSPath(n))
			if host := qxObfsHost(n); host != "" {
				params = append(params, "obfs-host="+host)
			}
			params = append(params, "fast-open=false", "udp-relay=false")
			fmt.Fprintf(&b, "vless=%s:%d, %s, tag=%s\n", n.Address, n.Port, strings.Join(params, ", "), tag)
			tags = append(tags, tag)
		case "vmess":
			var params []string
			params = append(params, "method="+qxVMessMethod(n))
			params = append(params, "password="+n.UUID)
			switch {
			case vmessNetwork(n) == "ws":
				params = append(params, "obfs=ws")
				params = append(params, "obfs-uri="+vmessWSPath(n))
				if n.WSHost != "" {
					params = append(params, "obfs-host="+n.WSHost)
				}
			case n.Security == "tls":
				params = append(params, "obfs=over-tls")
				if n.SNI != "" && n.SNI != n.Address {
					params = append(params, "obfs-host="+n.SNI)
				}
			}
			params = append(params, "fast-open=false", "udp-relay=false")
			fmt.Fprintf(&b, "vmess=%s:%d, %s, tag=%s\n", n.Address, n.Port, strings.Join(params, ", "), tag)
			tags = append(tags, tag)
		case "trojan":
			if n.Security != "tls" || n.Network == "grpc" {
				// Trojan + gRPC is only offered with REALITY
				// (ADR-019 §1), so REALITY is the reachable
				// blocker for every omitted Trojan node.
				fmt.Fprintf(&b, "# %s (trojan): omitted — Quantumult X does not support REALITY.\n", tag)
				break
			}
			fmt.Fprintf(&b, "trojan=%s:%d, password=%s, over-tls=true, tls-host=%s, tls-verification=true, fast-open=false, udp-relay=false, tag=%s\n",
				n.Address, n.Port, n.Password, n.SNI, tag)
			tags = append(tags, tag)
		case "shadowsocks":
			fmt.Fprintf(&b, "shadowsocks=%s:%d, method=%s, password=%s, fast-open=false, udp-relay=true, tag=%s\n",
				n.Address, n.Port, n.Method, n.Password, tag)
			tags = append(tags, tag)
		case "socks5":
			fmt.Fprintf(&b, "socks5=%s:%d, username=%s, password=%s, fast-open=false, udp-relay=true, tag=%s\n",
				n.Address, n.Port, n.Username, n.Password, tag)
			tags = append(tags, tag)
		case "hysteria2":
			// Quantumult X supports neither Hysteria2 nor TUIC
			// (see the doc comment above): omit, say why.
			fmt.Fprintf(&b, "# %s (hysteria2): omitted — Quantumult X does not support Hysteria2.\n", tag)
		case "tuic":
			fmt.Fprintf(&b, "# %s (tuic): omitted — Quantumult X does not support TUIC.\n", tag)
		}
	}
	b.WriteString("\n[policy]\n")
	if len(tags) == 0 {
		b.WriteString("static=Qiming, direct\n")
	} else {
		fmt.Fprintf(&b, "static=Qiming, %s\n", strings.Join(tags, ", "))
	}
	return b.String(), nil
}

// qxTag sanitises a node name for the trailing `tag=<name>` of a
// Quantumult X server line: the line is comma-separated, so a `,`
// or `=` inside the name (or a line break) would corrupt it.
// Names are admin-controlled inbound/node names, so this is purely
// defensive; ordinary names pass through unchanged.
func qxTag(name string) string {
	r := strings.NewReplacer(",", "-", "=", "-", "\r", "", "\n", "")
	return r.Replace(name)
}

// qxObfsHost is the obfs-host a WS + TLS (wss) line carries: the WS
// Host header when one is set, else the TLS SNI when it differs
// from the server address (the sample's vless-ws-tls-02 line puts
// the SNI here when the server is an IP), else nothing — the
// server address is the default.
func qxObfsHost(n Node) string {
	if n.WSHost != "" {
		return n.WSHost
	}
	if n.SNI != "" && n.SNI != n.Address {
		return n.SNI
	}
	return ""
}

// qxVMessMethod maps the panel's VMess cipher to the values the
// sample configuration shows for a vmess line (`none`,
// `aes-128-gcm`, `chacha20-poly1305`). `auto` has no QX spelling,
// so it takes the chacha20 form (the same mapping the Surgio
// converter uses for Quantumult X); `none` / `zero` mean "no
// method", i.e. `method=none`.
func qxVMessMethod(n Node) string {
	switch vmessCipher(n) {
	case "aes-128-gcm":
		return "aes-128-gcm"
	case "chacha20-poly1305":
		return "chacha20-poly1305"
	case "auto":
		return "chacha20-poly1305"
	default: // none, zero
		return "none"
	}
}
