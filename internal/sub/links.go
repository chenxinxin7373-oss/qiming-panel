package sub

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

// RenderLink renders one node as a generic vless:// URI.
func RenderLink(n Node) (string, error) {
	if err := n.Validate(); err != nil {
		return "", err
	}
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
}

// RenderLinks renders nodes as one vless:// URI per line.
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
