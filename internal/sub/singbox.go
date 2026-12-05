package sub

import "encoding/json"

// RenderSingBox renders nodes as a SingBox JSON config (outbounds only).
// v0.2: VLESS + REALITY + Vision over TCP, Trojan + REALITY over TCP,
// and Shadowsocks over TCP (ADR-009).
func RenderSingBox(nodes []Node) ([]byte, error) {
	type utls struct {
		Enabled     bool   `json:"enabled"`
		Fingerprint string `json:"fingerprint,omitempty"`
	}
	type reality struct {
		Enabled   bool   `json:"enabled"`
		PublicKey string `json:"public_key"`
		ShortID   string `json:"short_id,omitempty"`
	}
	type tls struct {
		Enabled    bool     `json:"enabled"`
		ServerName string   `json:"server_name,omitempty"`
		UTLS       *utls    `json:"utls,omitempty"`
		Reality    *reality `json:"reality,omitempty"`
	}
	type outbound struct {
		Type       string `json:"type"`
		Tag        string `json:"tag"`
		Server     string `json:"server"`
		ServerPort int    `json:"server_port"`
		UUID       string `json:"uuid,omitempty"`
		Password   string `json:"password,omitempty"`
		Method     string `json:"method,omitempty"`
		Flow       string `json:"flow,omitempty"`
		Network    string `json:"network,omitempty"`
		TLS        *tls   `json:"tls,omitempty"`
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
			out.Outbounds = append(out.Outbounds, outbound{
				Type:       "vless",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				UUID:       n.UUID,
				Flow:       n.Flow,
				Network:    n.Network,
				TLS: &tls{
					Enabled:    true,
					ServerName: n.SNI,
					UTLS:       &utls{Enabled: true, Fingerprint: n.Fingerprint},
					Reality:    &reality{Enabled: true, PublicKey: n.PublicKey, ShortID: n.ShortID},
				},
			})
		case "trojan":
			out.Outbounds = append(out.Outbounds, outbound{
				Type:       "trojan",
				Tag:        n.Name,
				Server:     n.Address,
				ServerPort: n.Port,
				Password:   n.Password,
				Network:    n.Network,
				TLS: &tls{
					Enabled:    true,
					ServerName: n.SNI,
					UTLS:       &utls{Enabled: true, Fingerprint: n.Fingerprint},
					Reality:    &reality{Enabled: true, PublicKey: n.PublicKey, ShortID: n.ShortID},
				},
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
