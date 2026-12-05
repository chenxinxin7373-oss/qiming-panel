package sub

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

// RenderLink renders one node as a generic URI: vless:// for VLESS,
// trojan:// for Trojan, ss:// for Shadowsocks (v0.2, ADR-009).
func RenderLink(n Node) (string, error) {
	if err := n.Validate(); err != nil {
		return "", err
	}
	switch n.Protocol {
	case "vless":
		q := url.Values{}
		q.Set("encryption", "none")
		q.Set("flow", n.Flow)
		q.Set("security", n.Security)
		q.Set("sni", n.SNI)
		q.Set("fp", n.Fingerprint)
		q.Set("pbk", n.PublicKey)
		q.Set("sid", n.ShortID)
		// Same ML-KEM hint as the Clash reality-opts flag: Xray >= 26.9.8
		// requires the hybrid key share; current Mihomo applies this URI
		// parameter on import.
		q.Set("support-x25519mlkem768", "true")
		q.Set("type", n.Network)
		u := &url.URL{
			Scheme:   "vless",
			User:     url.User(n.UUID),
			Host:     fmt.Sprintf("%s:%d", n.Address, n.Port),
			RawQuery: q.Encode(),
			Fragment: n.Name,
		}
		return u.String(), nil
	case "trojan":
		q := url.Values{}
		q.Set("security", n.Security)
		q.Set("sni", n.SNI)
		q.Set("fp", n.Fingerprint)
		q.Set("pbk", n.PublicKey)
		q.Set("sid", n.ShortID)
		q.Set("support-x25519mlkem768", "true")
		q.Set("type", n.Network)
		u := &url.URL{
			Scheme:   "trojan",
			User:     url.User(n.Password),
			Host:     fmt.Sprintf("%s:%d", n.Address, n.Port),
			RawQuery: q.Encode(),
			Fragment: n.Name,
		}
		return u.String(), nil
	case "shadowsocks":
		// ss://BASE64URL(method:password@server:port)#name — the
		// full-info form current clients accept. The password is
		// base64url-encoded as part of the userinfo, so a base64
		// SS2022 key (which itself contains +/=) survives intact.
		// The encoded blob rides in the host position: it is pure
		// base64url, so the rendered URI is exactly ss://<blob>#name.
		info := fmt.Sprintf("%s:%s@%s:%d", n.Method, n.Password, n.Address, n.Port)
		enc := base64.RawURLEncoding.EncodeToString([]byte(info))
		u := &url.URL{
			Scheme:   "ss",
			Host:     enc,
			Fragment: n.Name,
		}
		return u.String(), nil
	default:
		return "", fmt.Errorf("sub: unsupported protocol %q", n.Protocol)
	}
}

// RenderLinks renders nodes as one URI per line.
func RenderLinks(nodes []Node) (string, error) {
	var lines []string
	for _, n := range nodes {
		l, err := RenderLink(n)
		if err != nil {
			return "", err
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// RenderLinksBase64 renders the link list as base64 (the form most
// generic clients accept as a subscription body).
func RenderLinksBase64(nodes []Node) (string, error) {
	plain, err := RenderLinks(nodes)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString([]byte(plain)), nil
}
