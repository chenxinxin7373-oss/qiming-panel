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
	Name        string // display name, e.g. "启明-香港-01"
	Address     string // server address / domain
	Port        int
	UUID        string // client credential (vless uuid)
	Password    string // client credential (trojan / shadowsocks password)
	Method      string // shadowsocks cipher, e.g. "2022-blake3-aes-256-gcm"
	Protocol    string // v0.2: "vless", "trojan" or "shadowsocks"
	Network     string // v0.2: "tcp"
	Flow        string // vless: "xtls-rprx-vision"
	Security    string // vless/trojan: "reality"; shadowsocks: "" / "none"
	SNI         string // reality server name
	PublicKey   string // reality public key (pbk)
	ShortID     string // reality short id (sid)
	Fingerprint string // e.g. "chrome"
}

// Validate checks the fields a renderer needs, per protocol (v0.2,
// ADR-009): VLESS needs uuid + reality, Trojan needs password +
// reality, Shadowsocks needs password + a supported method.
func (n Node) Validate() error {
	switch n.Protocol {
	case "vless":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.UUID == "" {
			return fmt.Errorf("sub: missing uuid")
		}
		if n.Security != "reality" {
			return fmt.Errorf("sub: unsupported security %q (vless only supports reality)", n.Security)
		}
		if n.PublicKey == "" {
			return fmt.Errorf("sub: missing reality public-key")
		}
		return nil
	case "trojan":
		if n.Address == "" || n.Port <= 0 || n.Port > 65535 {
			return fmt.Errorf("sub: invalid address/port %q:%d", n.Address, n.Port)
		}
		if n.Password == "" {
			return fmt.Errorf("sub: missing trojan password")
		}
		if n.Security != "reality" {
			return fmt.Errorf("sub: unsupported security %q (trojan only supports reality)", n.Security)
		}
		if n.PublicKey == "" {
			return fmt.Errorf("sub: missing reality public-key")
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
	default:
		return fmt.Errorf("sub: unsupported protocol %q (only vless, trojan and shadowsocks are supported)", n.Protocol)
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
