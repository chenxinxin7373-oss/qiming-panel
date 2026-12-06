package sub

import "encoding/json"

// RenderSingBox renders nodes as a SingBox JSON config (outbounds only).
// v0.2: VLESS + REALITY + Vision over TCP, Trojan + REALITY over TCP,
// Trojan + TLS over TCP, VMess over TCP/WS, Hysteria2 and TUIC over
// UDP, and Shadowsocks over TCP (ADR-009, ADR-014). ADR-019 adds
// VLESS + WS + TLS, VLESS + gRPC + REALITY, VMess + TCP + TLS,
// Trojan + gRPC + REALITY, and SOCKS5. XHTTP nodes are OMITTED:
// upstream sing-box has no XHTTP transport at all (ADR-019 §4), so
// there is no outbound shape to emit — the omission is pinned by
// test, not a silent drop.
func RenderSingBox(nodes []Node) ([]byte, error) {
	type utls struct {
		Enabled     bool   `json:"enabled"`
		Fingerprint string `json:"fingerprint,omitempty"`
	}
	type reality struct {
		Enabled   bool   `json:"enabled"`
		PublicKey string `json:"public_key"`
		ShortID   string `json:"short_id,omitempty"`
		// No spider field (ADR-023): sing-box's reality block
		// has only public_key / short_id (official TLS docs), so
		// a node's SpiderX is deliberately omitted here — the
		// node still connects, it just sends no spider path.
	}
	type tls struct {
		Enabled    bool     `json:"enabled"`
		ServerName string   `json:"server_name,omitempty"`
		ALPN       []string `json:"alpn,omitempty"`
		UTLS       *utls    `json:"utls,omitempty"`
		Reality    *reality `json:"reality,omitempty"`
	}
	type transport struct {
		Type        string            `json:"type"`
		Path        string            `json:"path,omitempty"`
		Headers     map[string]string `json:"headers,omitempty"`
		ServiceName string            `json:"service_name,omitempty"`
		Mode        string            `json:"mode,omitempty"`
	}
	type outbound struct {
		Type               string     `json:"type"`
		Tag                string     `json:"tag"`
		Server             string     `json:"server"`
		ServerPort         int        `json:"server_port"`
		UUID               string     `json:"uuid,omitempty"`
		Password           string     `json:"password,omitempty"`
		Username           string     `json:"username,omitempty"`
		Version            string     `json:"version,omitempty"`
		Method             string     `json:"method,omitempty"`
		Security           string     `json:"security,omitempty"`
		Flow               string     `json:"flow,omitempty"`
		Network            string     `json:"network,omitempty"`
		TLS                *tls       `json:"tls,omitempty"`
		Transport          *transport `json:"transport,omitempty"`
		CongestionControl  string     `json:"congestion_control,omitempty"`
	}
	type config struct {
		Version   int        `json:"version"`
		Outbounds []outbound `json:"outbounds"`
	}

	out := config{Version: 3, Outbounds: []outbound{}}
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			return nil, err
		}
		switch n.Protocol {
		case "vless":
			// Upstream sing-box has no XHTTP transport (ADR-019
			// §4): an XHTTP node cannot be expressed as a
			// sing-box outbound, so it is omitted from this
			// format — the other formats still carry it.
			if n.Network == "xhttp" {
				continue
			}
			ob := outbound{
				Type:       "vless",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				UUID:       n.UUID,
				Flow:       n.Flow,
				Network:    n.Network,
			}
			switch n.Security {
			case "reality":
				ob.TLS = &tls{
					Enabled:    true,
					ServerName: n.SNI,
					UTLS:       &utls{Enabled: true, Fingerprint: n.Fingerprint},
					Reality:    &reality{Enabled: true, PublicKey: n.PublicKey, ShortID: n.ShortID},
				}
			case "tls":
				// Plain TLS on the panel domain's certificate
				// (ADR-019): no reality, and uTLS only when the
				// stored stream carries a fingerprint at all.
				ob.TLS = &tls{Enabled: true, ServerName: n.SNI}
				if n.Fingerprint != "" {
					ob.TLS.UTLS = &utls{Enabled: true, Fingerprint: n.Fingerprint}
				}
			}
			switch n.Network {
			case "ws":
				ob.Transport = &transport{Type: "ws", Path: vlessWSPath(n)}
				if n.WSHost != "" {
					ob.Transport.Headers = map[string]string{"Host": n.WSHost}
				}
			case "grpc":
				ob.Transport = &transport{Type: "grpc", ServiceName: n.GRPCServiceName}
			}
			out.Outbounds = append(out.Outbounds, ob)
		case "vmess":
			ob := outbound{
				Type:       "vmess",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				UUID:       n.UUID,
				Security:   vmessCipher(n),
			}
			if vmessNetwork(n) == "ws" {
				ob.Transport = &transport{Type: "ws", Path: vmessWSPath(n)}
				if n.WSHost != "" {
					ob.Transport.Headers = map[string]string{"Host": n.WSHost}
				}
			}
			// VMess + TCP + TLS (ADR-019): plain TLS on the panel
			// domain's certificate, trusted by the system roots.
			if n.Security == "tls" {
				ob.TLS = &tls{Enabled: true, ServerName: n.SNI}
			}
			out.Outbounds = append(out.Outbounds, ob)
		case "hysteria2":
			out.Outbounds = append(out.Outbounds, outbound{
				Type:       "hysteria2",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				Password:   n.Password,
				// Plain TLS on the panel domain's certificate — no
				// obfuscation, no port hopping (ADR-014 §3).
				TLS: &tls{Enabled: true, ServerName: n.SNI, ALPN: []string{"h3"}},
			})
		case "tuic":
			out.Outbounds = append(out.Outbounds, outbound{
				Type:       "tuic",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				UUID:       n.UUID,
				Password:   n.Password,
				// bbr is the TUIC default (ADR-014 §5).
				CongestionControl: "bbr",
				TLS:               &tls{Enabled: true, ServerName: n.SNI, ALPN: []string{"h3"}},
			})
		case "trojan":
			t := &tls{
				Enabled:    true,
				ServerName: n.SNI,
			}
			if n.Security == "reality" {
				t.UTLS = &utls{Enabled: true, Fingerprint: n.Fingerprint}
				t.Reality = &reality{Enabled: true, PublicKey: n.PublicKey, ShortID: n.ShortID}
			}
			// TLS (security == "tls") needs nothing more: the
			// certificate is the panel domain's, trusted by the
			// system roots.
			ob := outbound{
				Type:       "trojan",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				Password:   n.Password,
				Network:    n.Network,
				TLS:        t,
			}
			if n.Network == "grpc" {
				ob.Transport = &transport{Type: "grpc", ServiceName: n.GRPCServiceName}
			}
			out.Outbounds = append(out.Outbounds, ob)
		case "socks5":
			out.Outbounds = append(out.Outbounds, outbound{
				Type:       "socks",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				Username:   n.Username,
				Password:   n.Password,
				Version:    "5",
			})
		case "shadowsocks":
			out.Outbounds = append(out.Outbounds, outbound{
				Type:       "shadowsocks",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				Password:   n.Password,
				Method:     n.Method,
				Network:    n.Network,
			})
		}
	}
	return json.MarshalIndent(out, "", "  ")
}
