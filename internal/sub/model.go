// Package sub is the subscription module (ADR-001 §7).
// Node data is first normalised into the client-independent intermediate
// model (Node), and every client format is only a renderer over it.
// Renderers never do permission or filtering decisions.
package sub

import (
	"fmt"
	"strings"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// Node is the subscription intermediate model: protocol, address, port,
// transport and security parameters, and the display name. It is the only
// thing renderers may read.
type Node struct {
	Name      string // display name, e.g. "启明-香港-01"
	Address   string // server address / domain
	Port      int
	UUID      string // client credential (vless / vmess uuid, tuic uuid)
	Password  string // client credential (trojan / shadowsocks / hysteria2 password, tuic password)
	Method    string // shadowsocks cipher, e.g. "2022-blake3-aes-256-gcm"
	Cipher    string // vmess cipher, e.g. "aes-128-gcm" (empty = default)
	Protocol  string // v0.2: "vless", "trojan", "shadowsocks", "vmess", "hysteria2", "tuic"
	Network   string // v0.2: "tcp"; vmess: "tcp"/"ws"; hysteria2/tuic: "udp"
	Flow      string // vless: "xtls-rprx-vision"
	Security  string // vless/trojan: "reality"; trojan/hysteria2/tuic: "tls"; vmess: ""
	SNI       string // reality server name, or the TLS SNI (panel domain) for tls inbounds
	PublicKey string // reality public key (pbk)
	ShortID   string // reality short id (sid)
	// SpiderX is the optional REALITY spider path (ADR-023), e.g.
	// "/". Empty means unset. Rendering matrix, verified against
	// the clients' own specs:
	//   - vless:// / trojan:// links: spx=<path> (Xray share-link
	//     standard, discussion #716; v2rayN / v2rayNG read it).
	//   - Clash / Mihomo reality-opts: spider-x (recent Mihomo,
	//     MetaCubeX/mihomo#2983); older cores may reject the
	//     unknown field, so it is only emitted when set.
	//   - SingBox: OMITTED — sing-box's reality block has no
	//     spider field (official TLS docs list only public_key /
	//     short_id); converters reject spx as unrepresentable.
	//   - Surge / Loon / Stash / QX / Surfboard / Egern /
	//     Shadowrocket: OMITTED — no documented spider field.
	// A node with spiderX still handshakes fine on a client that
	// ignores it: the server accepts any spiderX the client sends,
	// including none — the path only matters for camouflage.
	SpiderX     string
	Fingerprint string // e.g. "chrome"
	WSPath      string // vmess ws path (empty = "/"); vless ws path (empty = "/vless" in simple mode)
	WSHost      string // vmess / vless ws Host header (empty = none)
	// GRPCServiceName is the gRPC service name (vless / trojan +
	// REALITY over grpc, ADR-019).
	GRPCServiceName string
	// XHTTPPath / XHTTPMode / XHTTPHost are the XHTTP path, mode
	// (auto, packet-up, stream-up, stream-one) and Host header
	// (vless + xhttp, ADR-019).
	XHTTPPath string
	XHTTPMode string
	XHTTPHost string
	// Username is the SOCKS5 account user (the panel username,
	// ADR-019). Empty for every other protocol.
	Username string
}

// Validate checks the fields a renderer needs, per protocol (v0.2,
// ADR-009, ADR-014, ADR-019): VLESS needs uuid + reality or TLS on
// one of the offered combinations, Trojan needs password + reality
// or TLS, Shadowsocks needs password + a supported method, VMess
// needs uuid (+ cipher if set, + TLS SNI when TLS), Hysteria2 needs
// password + TLS, TUIC needs uuid + password + TLS, SOCKS5 needs
// username + password.
func (n Node) Validate() error {
	switch n.Protocol {
	case "vless":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.UUID == "" {
			return fmt.Errorf("sub: missing uuid")
		}
		network := n.Network
		if network == "" {
			network = "tcp"
		}
		if !xrayconf.LegalStreamCombo("vless", network, n.Security) {
			return fmt.Errorf("sub: unsupported vless combination %s+%s (only tcp+reality, ws+tls, grpc+reality, xhttp+reality, xhttp+tls)", network, n.Security)
		}
		if n.Flow != "" && !(network == "tcp" && n.Security == "reality") {
			return fmt.Errorf("sub: vless flow %q does not apply to %s+%s (vision only runs over tcp+reality)", n.Flow, network, n.Security)
		}
		if network == "grpc" && n.GRPCServiceName == "" {
			return fmt.Errorf("sub: missing grpc serviceName")
		}
		if network == "xhttp" {
			if err := xrayconf.ValidateXHTTPPath(n.XHTTPPath); err != nil {
				return fmt.Errorf("sub: %w", err)
			}
			if n.XHTTPMode != "" {
				if err := xrayconf.ValidateXHTTPMode(n.XHTTPMode); err != nil {
					return fmt.Errorf("sub: %w", err)
				}
			}
		}
		switch n.Security {
		case "reality":
			if n.PublicKey == "" {
				return fmt.Errorf("sub: missing reality public-key")
			}
		case "tls":
			if n.SNI == "" {
				return fmt.Errorf("sub: missing tls sni (panel domain)")
			}
		}
		return nil
	case "trojan":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.Password == "" {
			return fmt.Errorf("sub: missing trojan password")
		}
		network := n.Network
		if network == "" {
			network = "tcp"
		}
		if !xrayconf.LegalStreamCombo("trojan", network, n.Security) {
			return fmt.Errorf("sub: unsupported trojan combination %s+%s (only tcp+reality, tcp+tls, grpc+reality)", network, n.Security)
		}
		if network == "grpc" && n.GRPCServiceName == "" {
			return fmt.Errorf("sub: missing grpc serviceName")
		}
		switch n.Security {
		case "reality":
			if n.PublicKey == "" {
				return fmt.Errorf("sub: missing reality public-key")
			}
		case "tls":
			if n.SNI == "" {
				return fmt.Errorf("sub: missing tls sni (panel domain)")
			}
		}
		return nil
	case "shadowsocks":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.Password == "" {
			return fmt.Errorf("sub: missing shadowsocks password")
		}
		if err := xrayconf.ValidateSSMethod(n.Method); err != nil {
			return fmt.Errorf("sub: %w", err)
		}
		return nil
	case "vmess":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.UUID == "" {
			return fmt.Errorf("sub: missing uuid")
		}
		if n.Network != "" && n.Network != "tcp" && n.Network != "ws" {
			return fmt.Errorf("sub: unsupported vmess network %q (only tcp and ws are supported)", n.Network)
		}
		security := n.Security
		if security == "none" {
			security = ""
		}
		if security != "" && security != "tls" {
			return fmt.Errorf("sub: unsupported vmess security %q (only tls is supported)", n.Security)
		}
		if security == "tls" {
			if n.Network != "" && n.Network != "tcp" {
				return fmt.Errorf("sub: vmess+tls is only offered over tcp, not %s", n.Network)
			}
			if n.SNI == "" {
				return fmt.Errorf("sub: missing tls sni (panel domain)")
			}
		}
		if n.Cipher != "" {
			if err := xrayconf.ValidateVMessCipher(n.Cipher); err != nil {
				return fmt.Errorf("sub: %w", err)
			}
		}
		return nil
	case "socks5":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.Username == "" {
			return fmt.Errorf("sub: missing socks5 username")
		}
		if n.Password == "" {
			return fmt.Errorf("sub: missing socks5 password")
		}
		return nil
	case "hysteria2":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.Password == "" {
			return fmt.Errorf("sub: missing hysteria2 password")
		}
		if n.Security != "tls" {
			return fmt.Errorf("sub: unsupported security %q (hysteria2 only supports tls)", n.Security)
		}
		if n.SNI == "" {
			return fmt.Errorf("sub: missing tls sni (panel domain)")
		}
		return nil
	case "tuic":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.UUID == "" {
			return fmt.Errorf("sub: missing uuid")
		}
		if n.Password == "" {
			return fmt.Errorf("sub: missing tuic password")
		}
		if n.Security != "tls" {
			return fmt.Errorf("sub: unsupported security %q (tuic only supports tls)", n.Security)
		}
		if n.SNI == "" {
			return fmt.Errorf("sub: missing tls sni (panel domain)")
		}
		return nil
	default:
		return fmt.Errorf("sub: unsupported protocol %q (only vless, trojan, shadowsocks, vmess, hysteria2, tuic and socks5 are supported)", n.Protocol)
	}
}

// yamlQuote quotes a scalar for the hand-rolled Clash YAML renderer.
// Clash YAML is generated without a YAML library on purpose: the output
// is small, fully deterministic, and golden-file tested.
func yamlQuote(s string) string {
	if s == "" {
		return `""`
	}
	needs := strings.ContainsAny(s, ":#{}[]&*!|>'\"%@`,") || strings.HasPrefix(s, " ") ||
		strings.HasSuffix(s, " ") || s != strings.TrimSpace(s)
	for _, r := range s {
		if r < 0x20 {
			needs = true
		}
	}
	if !needs {
		// Plain scalars that look like bool/number/null must still be quoted.
		switch strings.ToLower(s) {
		case "true", "false", "null", "yes", "no", "on", "off":
			return `"` + s + `"`
		}
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}
