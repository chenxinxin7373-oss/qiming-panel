package sub

import (
	"fmt"
	"strings"
)

// RenderSurge renders nodes as a Surge profile: a [Proxy] section plus
// a default [Proxy Group] select group (v0.2 P1, ADR-013).
//
// Field choices follow the Surge Manual (manual.nssurge.com), not
// converter folklore:
//
//   - VLESS (VLESS page): `Name = vless, host, port,
//     username=<uuid>, flow=xtls-rprx-vision, sni=<sni>,
//     reality-public-key=<pbk>, reality-short-id=<sid>`.
//     Transports (ADR-019): WS adds `ws=true, ws-path=<path>,
//     ws-headers=Host:<host>` plus `tls=true` when TLS; gRPC
//     adds `grpc=true, grpc-service-name=<name>`; XHTTP adds
//     `xhttp=true, xhttp-path=<path>, xhttp-mode=<mode>,
//     xhttp-host=<host>` plus `tls=true` when TLS. REALITY
//     parameters only ride when security is reality; TLS nodes
//     carry `tls=true` + sni instead.
//     `client-fingerprint` only accepts auto / apple-26 /
//     chromium-155 / none, so the panel fingerprint is mapped
//     (chrome -> chromium-155, safari/ios -> apple-26, anything
//     else omitted = auto). There is NO support-x25519mlkem768
//     parameter in Surge: the manual says Surge retries the
//     ClientHello without ML-KEM against old REALITY servers and
//     always sends the hybrid share to Xray >= 26.9.9, so nothing
//     needs to be configured.
//   - Trojan: the Trojan page lists only password / ws / ws-path /
//     ws-headers plus the shared TLS parameters (sni,
//     skip-cert-verify, client-cert) — no REALITY parameters at
//     all. The manual's Policies Overview states share links are
//     rejected for "REALITY outside VLESS". Qiming's Trojan +
//     REALITY (ADR-009 §1) therefore has no valid Surge form: it
//     is OMITTED from the output with a comment saying so, rather
//     than emitted as plain-TLS Trojan (which would handshake
//     against the REALITY decoy site and fail). Trojan + TLS
//     (ADR-014 §4) is plain TLS and renders normally:
//     `Name = trojan, host, port, password=..., sni=...`.
//   - VMess (VMess page): `Name = vmess, host, port,
//     username=<uuid>, vmess-aead=true,
//     encrypt-method=aes-128-gcm`; WS adds `ws=true,
//     ws-path=<path>, ws-headers=Host:<host>`. `vmess-aead=true`
//     is the AEAD switch (alterId=0 in Xray terms); the cipher
//     rides in encrypt-method. TLS (ADR-019) adds `tls=true,
//     sni=<panel domain>`.
//   - SOCKS5: `Name = socks5, host, port, username=<user>,
//     password=<password>`. This shape follows Surge's
//     key=value proxy parameters by analogy — the manual page
//     for SOCKS5 was not directly verified (ADR-019 §5), so a
//     real Surge client check is still open.
//   - Hysteria2 (Hysteria2 page): `Name = hysteria2, host, port,
//     password=..., sni=..., udp-relay=true`. No obfuscation or
//     port-hopping parameters — Qiming does not use them (ADR-014
//     §3).
//   - TUIC (TUIC page, v5): `Name = tuic-v5, host, port,
//     uuid=<uuid>, password=..., alpn=h3, sni=...`.
//   - Shadowsocks (Shadowsocks page): `Name = ss, host, port,
//     encrypt-method=<method>, password=<password>, udp-relay=true`.
//     For SS2022 the manual explicitly blesses the multi-user form
//     `serverKey:userKey` ("identity-based multi-user
//     authentication"), so the combined password from ADR-009 §3 is
//     emitted unchanged. udp-relay=true is required: Surge only
//     forwards UDP for Shadowsocks when it is set.
func RenderSurge(nodes []Node) (string, error) {
	var b strings.Builder
	b.WriteString("# Qiming subscription — Surge format (see docs/adr/ADR-013.md)\n")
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
				if fp := surgeFingerprint(n.Fingerprint); fp != "" {
					params = append(params, "client-fingerprint="+fp)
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
				if n.XHTTPMode != "" && n.XHTTPMode != "auto" {
					params = append(params, "xhttp-mode="+iniValue(n.XHTTPMode))
				}
				if n.XHTTPHost != "" {
					params = append(params, "xhttp-host="+iniValue(n.XHTTPHost))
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
			params = append(params, "encrypt-method="+iniValue(vmessCipher(n)))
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
			if n.Security == "tls" {
				fmt.Fprintf(&b, "%s = trojan, %s, %d, password=%s, sni=%s\n",
					name, n.Address, n.Port, iniValue(n.Password), iniValue(n.SNI))
				names = append(names, name)
				break
			}
			// No valid Surge form (see the doc comment above): omit
			// the node, say why, keep the group consistent.
			fmt.Fprintf(&b, "# %s (trojan): omitted — Surge does not support Trojan + REALITY (REALITY works with VLESS only).\n", name)
		case "socks5":
			fmt.Fprintf(&b, "%s = socks5, %s, %d, username=%s, password=%s\n",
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

// surgeFingerprint maps the panel's uTLS fingerprint name to the
// values Surge's client-fingerprint accepts (TLS page + Policies
// Overview share-link mapping): chrome -> chromium-155, safari/ios
// -> apple-26, firefox/golang/random/unknown -> "" (omit, Surge
// uses auto). Emitting the raw panel value would be a parse error:
// Surge does not accept `chrome` here.
func surgeFingerprint(fp string) string {
	switch strings.ToLower(fp) {
	case "chrome", "chromium", "edge", "android", "360", "qq":
		return "chromium-155"
	case "safari", "ios":
		return "apple-26"
	default:
		return ""
	}
}

// iniName sanitises a node name for the left-hand side of a
// Surge/Loon profile line (`Name = ...`): the name is terminated by
// ` = `, so a `=` or a line break inside it would corrupt the line.
// Names are admin-controlled inbound/node names, so this is purely
// defensive; ordinary names pass through unchanged.
func iniName(name string) string {
	r := strings.NewReplacer("=", "-", "\r", "", "\n", "")
	return r.Replace(name)
}

// iniValue quotes a profile value when the Surge/Loon line grammar
// requires it: a value containing `,`, `;` or a space must be
// double-quoted (Surge Profile Format / Surfboard reference; Loon
// quotes UUIDs, passwords and public keys by convention anyway).
// Base64 (`=` padding, `:` in the SS2022 combined password) needs
// no quoting.
func iniValue(v string) string {
	if strings.ContainsAny(v, ",; \t\r\n") {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`) + `"`
	}
	return v
}
