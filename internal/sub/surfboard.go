package sub

import (
	"fmt"
	"strings"
)

// RenderSurfboard renders nodes as a Surfboard profile: a [Proxy]
// section plus a default [Proxy Group] select group (v0.2, ADR-020).
//
// Field choices follow the Surfboard Manual's Profile Syntax
// Reference (getsurfboard.com, "distilled from the parser source
// code … if a construct is not listed here, it is not supported"),
// not converter folklore:
//
//   - VLESS: `Name = vless, host, port, username=<uuid>,
//     flow=xtls-rprx-vision, sni=<sni>,
//     reality-public-key=<pbk>, reality-short-id=<sid>`.
//     Transports: WS adds `ws=true, ws-path=<path>,
//     ws-headers=Host:<host>` (pipe-separated Key:Value headers);
//     gRPC adds `grpc=true, grpc-service-name=<name>`; XHTTP
//     adds `xhttp=true, xhttp-path=<path>, xhttp-host=<host>,
//     xhttp-mode=<mode>` (mode only when not auto). TLS nodes
//     carry `tls=true` + sni instead of the REALITY parameters;
//     REALITY "does not need this flag". The manual says old
//     REALITY servers retry the ClientHello without ML-KEM
//     themselves — "do not generate an extra fallback parameter
//     or disable authentication" — so no ML-KEM parameter is
//     emitted, and there is no client-fingerprint parameter in
//     the VLESS table at all, so the panel fingerprint is
//     dropped, not mapped. Vision on non-RAW transports needs
//     an Encryption string Qiming does not use; flow is only
//     ever set on TCP + REALITY nodes, so it never collides.
//   - Trojan: `Name = trojan, host, port, password=..., sni=...`
//     ("Trojan is always TLS"). The manual's Trojan table lists
//     only password / ws / ws-path / ws-headers plus the shared
//     TLS parameters — no REALITY parameters and no gRPC — so
//     Trojan + REALITY and Trojan + gRPC are OMITTED with a
//     comment, exactly like Trojan + REALITY in Surge (ADR-013
//     §3): emitting them as plain TLS would handshake against
//     the REALITY decoy site and fail silently.
//   - VMess: `Name = vmess, host, port, username=<uuid>,
//     vmess-aead=true, encrypt-method=aes-128-gcm`; WS adds
//     `ws=true, ws-path=<path>, ws-headers=Host:<host>`; TLS
//     adds `tls=true, sni=<panel domain>`. encrypt-method only
//     accepts `aes-128-gcm` / `chacha20-ietf-poly1305` per the
//     manual, so the panel cipher maps per surfboardVMessCipher
//     (chacha20-poly1305 → chacha20-ietf-poly1305; auto / none /
//     zero omit the parameter and take the manual's default).
//   - Hysteria2: `Name = hysteria2, host, port, password=...,
//     sni=..., udp-relay=true` (udp-relay defaults to true; it
//     is written explicitly, as in Surge). No obfuscation or
//     port-hopping parameters — Qiming does not use them
//     (ADR-014 §3).
//   - TUIC: `Name = tuic-v5, host, port, uuid=<uuid>,
//     password=..., alpn=h3, sni=...`.
//   - SOCKS5: `Name = socks5, host, port, username, password,
//     udp-relay=true` — username / password are positional
//     (args 4 and 5), not key=value, per the manual.
//   - Shadowsocks: `Name = ss, host, port,
//     encrypt-method=<method>, password=<password>,
//     udp-relay=true`. The SS2022 combined `serverKey:userKey`
//     password (ADR-009 §3) is emitted unchanged, as for Loon;
//     the manual describes the SS2022 password as a single
//     base64 16/32-byte key and does not document the multi-user
//     form, so a real Surfboard client check is still open
//     (ADR-020 §5).
func RenderSurfboard(nodes []Node) (string, error) {
	var b strings.Builder
	b.WriteString("# Qiming subscription — Surfboard format (see docs/adr/ADR-020.md)\n")
	b.WriteString("[Proxy]\n")
	var names []string
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			return "", err
		}
		name := iniName(n.Name)
		switch n.Protocol {
		case "vless":
			var params []string
			params = append(params, "username="+iniValue(n.UUID))
			if n.Flow != "" {
				params = append(params, "flow="+iniValue(n.Flow))
			}
			if n.SNI != "" {
				params = append(params, "sni="+iniValue(n.SNI))
			}
			if n.Security == "reality" {
				params = append(params, "reality-public-key="+iniValue(n.PublicKey))
				if n.ShortID != "" {
					params = append(params, "reality-short-id="+iniValue(n.ShortID))
				}
			}
			switch n.Network {
			case "ws":
				params = append(params, "ws=true")
				params = append(params, "ws-path="+iniValue(vlessWSPath(n)))
				if n.WSHost != "" {
					params = append(params, "ws-headers="+iniValue("Host:"+n.WSHost))
				}
			case "grpc":
				params = append(params, "grpc=true")
				params = append(params, "grpc-service-name="+iniValue(n.GRPCServiceName))
			case "xhttp":
				params = append(params, "xhttp=true")
				params = append(params, "xhttp-path="+iniValue(xhttpPath(n)))
				if n.XHTTPHost != "" {
					params = append(params, "xhttp-host="+iniValue(n.XHTTPHost))
				}
				if n.XHTTPMode != "" && n.XHTTPMode != "auto" {
					params = append(params, "xhttp-mode="+iniValue(n.XHTTPMode))
				}
			}
			if n.Security == "tls" {
				params = append(params, "tls=true")
			}
			fmt.Fprintf(&b, "%s = vless, %s, %d, %s\n", name, n.Address, n.Port, strings.Join(params, ", "))
			names = append(names, name)
		case "vmess":
			var params []string
			params = append(params, "username="+iniValue(n.UUID))
			if vmessNetwork(n) == "ws" {
				params = append(params, "ws=true")
				params = append(params, "ws-path="+iniValue(vmessWSPath(n)))
				if n.WSHost != "" {
					params = append(params, "ws-headers="+iniValue("Host:"+n.WSHost))
				}
			}
			// VMess + TCP + TLS (ADR-019): plain TLS on the panel
			// domain's certificate.
			if n.Security == "tls" {
				params = append(params, "tls=true")
				params = append(params, "sni="+iniValue(n.SNI))
			}
			params = append(params, "vmess-aead=true")
			if m := surfboardVMessCipher(n); m != "" {
				params = append(params, "encrypt-method="+iniValue(m))
			}
			fmt.Fprintf(&b, "%s = vmess, %s, %d, %s\n", name, n.Address, n.Port, strings.Join(params, ", "))
			names = append(names, name)
		case "hysteria2":
			fmt.Fprintf(&b, "%s = hysteria2, %s, %d, password=%s, sni=%s, udp-relay=true\n",
				name, n.Address, n.Port, iniValue(n.Password), iniValue(n.SNI))
			names = append(names, name)
		case "tuic":
			fmt.Fprintf(&b, "%s = tuic-v5, %s, %d, uuid=%s, password=%s, alpn=h3, sni=%s\n",
				name, n.Address, n.Port, iniValue(n.UUID), iniValue(n.Password), iniValue(n.SNI))
			names = append(names, name)
		case "trojan":
			if n.Security == "tls" && n.Network != "grpc" {
				fmt.Fprintf(&b, "%s = trojan, %s, %d, password=%s, sni=%s\n",
					name, n.Address, n.Port, iniValue(n.Password), iniValue(n.SNI))
				names = append(names, name)
				break
			}
			// No valid Surfboard form (see the doc comment
			// above): the Trojan table lists no REALITY and no
			// gRPC parameters. Trojan + gRPC is only offered
			// with REALITY (ADR-019 §1), so REALITY is the
			// reachable blocker; omit the node, say why, keep
			// the group consistent.
			fmt.Fprintf(&b, "# %s (trojan): omitted — Surfboard does not support Trojan + REALITY (the Trojan table has no REALITY parameters).\n", name)
		case "socks5":
			fmt.Fprintf(&b, "%s = socks5, %s, %d, %s, %s, udp-relay=true\n",
				name, n.Address, n.Port, iniValue(n.Username), iniValue(n.Password))
			names = append(names, name)
		case "shadowsocks":
			fmt.Fprintf(&b, "%s = ss, %s, %d, encrypt-method=%s, password=%s, udp-relay=true\n",
				name, n.Address, n.Port, iniValue(n.Method), iniValue(n.Password))
			names = append(names, name)
		}
	}
	b.WriteString("\n[Proxy Group]\n")
	if len(names) == 0 {
		// A select group with no members is useless; DIRECT keeps
		// the profile valid when every node was omitted (e.g. a
		// Trojan-only user) or the user has no nodes at all.
		b.WriteString("Qiming = select, DIRECT\n")
	} else {
		fmt.Fprintf(&b, "Qiming = select, %s\n", strings.Join(names, ", "))
	}
	return b.String(), nil
}

// surfboardVMessCipher maps the panel's VMess cipher to the values
// Surfboard's encrypt-method accepts (aes-128-gcm /
// chacha20-ietf-poly1305). Xray calls the chacha20 AEAD cipher
// "chacha20-poly1305"; Surfboard spells it with "-ietf-".
// auto / none / zero have no Surfboard spelling, so the parameter
// is omitted and Surfboard takes its default (aes-128-gcm).
func surfboardVMessCipher(n Node) string {
	switch vmessCipher(n) {
	case "aes-128-gcm":
		return "aes-128-gcm"
	case "chacha20-poly1305":
		return "chacha20-ietf-poly1305"
	default:
		return ""
	}
}
