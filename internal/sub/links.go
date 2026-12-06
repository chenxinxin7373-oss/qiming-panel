package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// RenderLink renders one node as a generic URI: vless:// for VLESS,
// vmess:// for VMess (base64 JSON), trojan:// for Trojan,
// hysteria2:// for Hysteria2, tuic:// for TUIC, ss:// for Shadowsocks,
// socks:// for SOCKS5 (v0.2, ADR-009, ADR-014, ADR-019).
func RenderLink(n Node) (string, error) {
	if err := n.Validate(); err != nil {
		return "", err
	}
	switch n.Protocol {
	case "vless":
		q := url.Values{}
		q.Set("encryption", "none")
		if n.Flow != "" {
			q.Set("flow", n.Flow)
		}
		q.Set("security", n.Security)
		q.Set("sni", n.SNI)
		if n.Security == "reality" {
			q.Set("fp", n.Fingerprint)
			q.Set("pbk", n.PublicKey)
			q.Set("sid", n.ShortID)
			// spiderX (ADR-023): spx is the share-link standard
			// for the REALITY spider path; only when set.
			if n.SpiderX != "" {
				q.Set("spx", n.SpiderX)
			}
			// Same ML-KEM hint as the Clash reality-opts flag: Xray >= 26.9.8
			// requires the hybrid key share; current Mihomo applies this URI
			// parameter on import.
			q.Set("support-x25519mlkem768", "true")
		}
		// TLS (security == "tls") carries no reality parameters:
		// the certificate is the panel domain's, trusted by the
		// system roots.
		q.Set("type", n.Network)
		switch n.Network {
		case "ws":
			q.Set("path", vlessWSPath(n))
			if n.WSHost != "" {
				q.Set("host", n.WSHost)
			}
		case "grpc":
			q.Set("serviceName", n.GRPCServiceName)
		case "xhttp":
			q.Set("path", xhttpPath(n))
			if n.XHTTPMode != "" && n.XHTTPMode != "auto" {
				q.Set("mode", n.XHTTPMode)
			}
			if n.XHTTPHost != "" {
				q.Set("host", n.XHTTPHost)
			}
		}
		u := &url.URL{
			Scheme:   "vless",
			User:     url.User(n.UUID),
			Host:     fmt.Sprintf("%s:%d", n.Address, n.Port),
			RawQuery: q.Encode(),
			Fragment: n.Name,
		}
		return u.String(), nil
	case "vmess":
		// vmess://BASE64JSON — the de-facto V2Ray format. aid is a
		// string ("0"), port is a string, tls is "" (plain VMess has
		// no TLS); the WS path/host ride in path/host.
		vm := map[string]any{
			"v": "2", "ps": n.Name, "add": n.Address, "port": fmt.Sprintf("%d", n.Port),
			"id": n.UUID, "aid": "0", "scy": vmessCipher(n),
			"net": vmessNetwork(n), "type": "none",
			"host": n.WSHost, "path": vmessWSPath(n), "tls": "",
		}
		// VMess + TCP + TLS (ADR-019): plain TLS on the panel
		// domain's certificate.
		if n.Security == "tls" {
			vm["tls"] = "tls"
			vm["sni"] = n.SNI
		}
		raw, err := json.Marshal(vm)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(raw), nil
	case "hysteria2":
		q := url.Values{}
		q.Set("sni", n.SNI)
		q.Set("alpn", "h3")
		u := &url.URL{
			Scheme:   "hysteria2",
			User:     url.User(n.Password),
			Host:     fmt.Sprintf("%s:%d", n.Address, n.Port),
			RawQuery: q.Encode(),
			Fragment: n.Name,
		}
		return u.String(), nil
	case "tuic":
		q := url.Values{}
		q.Set("congestion_control", "bbr")
		q.Set("alpn", "h3")
		q.Set("sni", n.SNI)
		u := &url.URL{
			Scheme: "tuic",
			User:   url.UserPassword(n.UUID, n.Password),
			Host:   fmt.Sprintf("%s:%d", n.Address, n.Port),
			RawQuery: q.Encode(),
			Fragment: n.Name,
		}
		return u.String(), nil
	case "trojan":
		q := url.Values{}
		q.Set("security", n.Security)
		q.Set("sni", n.SNI)
		if n.Security == "reality" {
			q.Set("fp", n.Fingerprint)
			q.Set("pbk", n.PublicKey)
			q.Set("sid", n.ShortID)
			// spiderX (ADR-023): spx is the share-link standard
			// for the REALITY spider path; only when set.
			if n.SpiderX != "" {
				q.Set("spx", n.SpiderX)
			}
			q.Set("support-x25519mlkem768", "true")
		}
		// TLS (security == "tls") carries no reality parameters:
		// the certificate is the panel domain's, trusted by the
		// system roots.
		q.Set("type", n.Network)
		if n.Network == "grpc" {
			q.Set("serviceName", n.GRPCServiceName)
		}
		u := &url.URL{
			Scheme:   "trojan",
			User:     url.User(n.Password),
			Host:     fmt.Sprintf("%s:%d", n.Address, n.Port),
			RawQuery: q.Encode(),
			Fragment: n.Name,
		}
		return u.String(), nil
	case "socks5":
		// socks://base64url(user:pass@host:port)#name — the
		// userinfo form current clients accept. base64url keeps
		// the password's special characters out of the URI.
		info := fmt.Sprintf("%s:%s@%s:%d", n.Username, n.Password, n.Address, n.Port)
		enc := base64.RawURLEncoding.EncodeToString([]byte(info))
		u := &url.URL{
			Scheme:   "socks",
			Host:     enc,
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
