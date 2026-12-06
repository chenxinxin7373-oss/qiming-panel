package sub

import (
	"fmt"
	"strings"
)

// RenderLoon renders nodes as a Loon profile: a [Proxy] section plus
// a default [Proxy Group] select group (v0.2 P1, ADR-013).
//
// Field choices follow the Loon documentation (nsloon.app, "Single-Node
// Configuration"):
//
//   - VLESS: `Name = VLESS,server,port,"UUID",transport=tcp,
//     flow=xtls-rprx-vision,public-key="...",short-id=...,
//     over-tls=true,sni=...,tls-profile=chrome,udp=true` (the
//     XTLS Vision + Reality example). Transports (ADR-019):
//     WS adds `path=...,host=...`; gRPC adds
//     `grpc-service-name="..."`; XHTTP adds `path=...,
//     host=...,xhttp-mode=...` (mode only when not auto). TLS
//     nodes carry `over-tls=true,sni=<panel domain>` with no
//     REALITY parameters. The UUID and the REALITY
//     public key are double-quoted, the short ID is an unquoted hex
//     value; both follow the doc's Double Quotes table.
//     `tls-profile` accepts global / default / safari-ios18 /
//     safari-ios-26 / chrome / chrome147 — the panel fingerprint
//     maps directly for chrome, anything else is omitted (Loon's
//     default). There is no support-x25519mlkem768 parameter in
//     Loon either; like Surge it negotiates the hybrid key share
//     itself.
//   - Trojan: `Name = Trojan,server,port,"password",transport=tcp,
//     public-key="...",short-id=...,sni=...,tls-profile=chrome,
//     udp=true` (the Trojan Reality example). Note `over-tls` is
//     NOT emitted: the doc says Trojan defaults to TLS and "uses
//     REALITY when a REALITY public key is set", and the example
//     omits it. Unlike Surge, Loon supports Trojan + REALITY, so
//     Trojan + REALITY nodes are rendered, not omitted. Trojan +
//     TLS renders the same line without public-key / short-id /
//     tls-profile — plain TLS on the panel domain's certificate.
//   - VMess: `Name =
//     VMess,server,port,aes-128-gcm,"UUID",transport=tcp,alterId=0,udp=true`
//     (the VMess example); WS uses `transport=ws` and adds
//     `path=...,host=...`. alterId=0 is the AEAD form (Xray
//     alterId 0, ADR-014 §2).
//   - Hysteria2: `Name =
//     Hysteria2,server,port,"password",sni=...,alpn="h3",udp=true`.
//   - TUIC: Loon's single-node documentation lists no TUIC
//     protocol (SS/SSR/VMess/VLESS/Trojan/HTTP/HTTPS/WireGuard/
//     Hysteria2 only), so a TUIC node is OMITTED with a comment,
//     like Trojan + REALITY in Surge — emitting a line Loon
//     cannot parse would break the whole profile.
//   - SOCKS5: `Name = socks5,server,port,username,"password",udp=true`
//     (the Loon single-node SOCKS5 example).
//   - Shadowsocks: `Name =
//     Shadowsocks,server,port,method,"password",udp=true`. The
//     SS2022 combined `serverKey:userKey` password (ADR-009 §3) is
//     emitted unchanged, as for the other renderers; the Loon docs
//     do not document multi-user SS2022 explicitly, so a real Loon
//     client check is still open (ADR-013 §5).
func RenderLoon(nodes []Node) (string, error) {
	var b strings.Builder
	b.WriteString("# Qiming subscription — Loon format (see docs/adr/ADR-013.md)\n")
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
			params = append(params, "transport="+vlessNetwork(n))
			if n.Flow != "" {
				params = append(params, "flow="+n.Flow)
			}
			if n.Security == "reality" {
				params = append(params, `public-key="`+iniQuoted(n.PublicKey)+`"`)
				if n.ShortID != "" {
					params = append(params, "short-id="+n.ShortID)
				}
			}
			params = append(params, "over-tls=true")
			if n.SNI != "" {
				params = append(params, "sni="+n.SNI)
			}
			if n.Security == "reality" {
				if fp := loonFingerprint(n.Fingerprint); fp != "" {
					params = append(params, "tls-profile="+fp)
				}
			}
			switch n.Network {
			case "ws":
				params = append(params, "path="+vlessWSPath(n))
				if n.WSHost != "" {
					params = append(params, "host="+n.WSHost)
				}
			case "grpc":
				params = append(params, `grpc-service-name="`+iniQuoted(n.GRPCServiceName)+`"`)
			case "xhttp":
				params = append(params, "path="+xhttpPath(n))
				if n.XHTTPHost != "" {
					params = append(params, "host="+n.XHTTPHost)
				}
				if n.XHTTPMode != "" && n.XHTTPMode != "auto" {
					params = append(params, "xhttp-mode="+n.XHTTPMode)
				}
			}
			params = append(params, "udp=true")
			fmt.Fprintf(&b, "%s = VLESS,%s,%d,\"%s\",%s\n",
				name, n.Address, n.Port, iniQuoted(n.UUID), strings.Join(params, ","))
			names = append(names, name)
		case "vmess":
			var params []string
			if vmessNetwork(n) == "ws" {
				params = append(params, "transport=ws")
			} else {
				params = append(params, "transport=tcp")
			}
			params = append(params, "alterId=0")
			if vmessNetwork(n) == "ws" {
				params = append(params, "path="+vmessWSPath(n))
				if n.WSHost != "" {
					params = append(params, "host="+n.WSHost)
				}
			}
			// VMess + TCP + TLS (ADR-019): plain TLS on the panel
			// domain's certificate.
			if n.Security == "tls" {
				params = append(params, "over-tls=true")
				params = append(params, "sni="+n.SNI)
			}
			params = append(params, "udp=true")
			fmt.Fprintf(&b, "%s = VMess,%s,%d,%s,\"%s\",%s\n",
				name, n.Address, n.Port, vmessCipher(n), iniQuoted(n.UUID), strings.Join(params, ","))
			names = append(names, name)
		case "hysteria2":
			fmt.Fprintf(&b, "%s = Hysteria2,%s,%d,\"%s\",sni=%s,alpn=\"h3\",udp=true\n",
				name, n.Address, n.Port, iniQuoted(n.Password), n.SNI)
			names = append(names, name)
		case "tuic":
			// No TUIC in Loon (see the doc comment above): omit the
			// node, say why, keep the group consistent.
			fmt.Fprintf(&b, "# %s (tuic): omitted — Loon does not support TUIC.\n", name)
		case "trojan":
			var params []string
			params = append(params, "transport="+vlessNetwork(n))
			if n.Network == "grpc" {
				params = append(params, `grpc-service-name="`+iniQuoted(n.GRPCServiceName)+`"`)
			}
			if n.Security == "reality" {
				params = append(params, `public-key="`+iniQuoted(n.PublicKey)+`"`)
				if n.ShortID != "" {
					params = append(params, "short-id="+n.ShortID)
				}
			}
			if n.SNI != "" {
				params = append(params, "sni="+n.SNI)
			}
			if n.Security == "reality" {
				if fp := loonFingerprint(n.Fingerprint); fp != "" {
					params = append(params, "tls-profile="+fp)
				}
			}
			params = append(params, "udp=true")
			fmt.Fprintf(&b, "%s = Trojan,%s,%d,\"%s\",%s\n",
				name, n.Address, n.Port, iniQuoted(n.Password), strings.Join(params, ","))
			names = append(names, name)
		case "socks5":
			fmt.Fprintf(&b, "%s = socks5,%s,%d,%s,\"%s\",udp=true\n",
				name, n.Address, n.Port, n.Username, iniQuoted(n.Password))
			names = append(names, name)
		case "shadowsocks":
			fmt.Fprintf(&b, "%s = Shadowsocks,%s,%d,%s,\"%s\",udp=true\n",
				name, n.Address, n.Port, n.Method, iniQuoted(n.Password))
			names = append(names, name)
		}
	}
	b.WriteString("\n[Proxy Group]\n")
	if len(names) == 0 {
		b.WriteString("Qiming = select, DIRECT\n")
	} else {
		fmt.Fprintf(&b, "Qiming = select, %s\n", strings.Join(names, ", "))
	}
	return b.String(), nil
}

// loonFingerprint maps the panel's uTLS fingerprint name to Loon's
// tls-profile values (global / default / safari-ios18 /
// safari-ios-26 / chrome / chrome147). Only chrome maps exactly;
// anything else is omitted so Loon uses its default instead of
// receiving a value it does not know.
func loonFingerprint(fp string) string {
	if strings.ToLower(fp) == "chrome" {
		return "chrome"
	}
	return ""
}

// iniQuoted escapes a value that is always double-quoted in a Loon
// line (UUID, password, REALITY public key).
func iniQuoted(v string) string {
	return strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`)
}

// vlessNetwork is the transport a VLESS / Trojan node renders
// ("tcp" when the stored stream had no network field).
func vlessNetwork(n Node) string {
	if n.Network == "" {
		return "tcp"
	}
	return n.Network
}
