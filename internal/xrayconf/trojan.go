// Trojan + REALITY generator (v0.2, ADR-009). Trojan+REALITY reuses
// the VLESS+REALITY model exactly — same REALITY keypair, dest, SNI,
// fingerprint and shortId — so a Trojan inbound is built from the same
// fields. The only difference is the credential: a password per
// client, from the clients table (see internal/api/desired.go), not a
// UUID. Trojan+TLS is deliberately NOT offered: it would need the
// ACME certificate exported to files plus a renewal reload, which is
// a separate subsystem (ADR-009 §1).
package xrayconf

import (
	"encoding/json"
	"fmt"
)

// TrojanClientEntry is one entry of settings.clients for a Trojan
// inbound: the password of a granted client. Entries come from the
// clients table (merged by the caller), never from the inbound's
// stored settings JSON.
//
// Email is the client's UUID (v0.2, ADR-012): Xray's stats API keys
// user counters by the client's email field, so it is the attribution
// key that maps a counter back to the clients row.
type TrojanClientEntry struct {
	Password string `json:"password"`
	Email    string `json:"email,omitempty"`
}

// TrojanSpec is the input to GenerateTrojanReality. Clients is the
// full merged list of active grants for this inbound; it must not be
// empty (a zero-client inbound is served by EmptyConfig, ADR-003).
// Tag is the inbound's Xray tag (xrayconf.InboundTag); the stats API
// keys inbound counters by it. Empty means "no tag" — only tests that
// build a config without a server context leave it empty.
type TrojanSpec struct {
	Port    int                 `json:"port"`
	Tag     string              `json:"tag,omitempty"`
	Clients []TrojanClientEntry `json:"clients"`
	Reality RealityParams       `json:"reality"`
}

// BuildSimpleTrojanTLS builds the settings / stream_settings pair
// for a simple-mode Trojan + TLS inbound (v0.2 P1, ADR-014 §4). The
// settings carry only the empty clients template — membership is
// merged from the clients table at apply time. The stream is plain
// TLS; the serverName is left empty in the stored JSON and filled
// with the panel domain at desired-config build time (the builder
// owns the domain, not the form).
func BuildSimpleTrojanTLS() (settings, stream json.RawMessage, err error) {
	settings, err = json.Marshal(map[string]any{"clients": []any{}})
	if err != nil {
		return nil, nil, err
	}
	stream, err = json.Marshal(map[string]any{
		"network":  "tcp",
		"security": "tls",
		"tlsSettings": map[string]any{
			"serverName": "",
		},
	})
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// BuildSimpleTrojan builds the settings / stream_settings pair for a
// simple-mode Trojan + REALITY inbound. The stream is identical to the
// VLESS + REALITY template (same REALITY keypair, dest, fingerprint),
// only the settings differ: Trojan has no "decryption" field, just an
// empty clients list — membership is merged from the clients table at
// apply time, exactly like VLESS.
func BuildSimpleTrojan(port int, dest, fingerprint string, keys RealityKeypair, shortID string) (settings, stream json.RawMessage, err error) {
	_, stream, err = BuildSimpleInbound(port, dest, fingerprint, keys, shortID)
	if err != nil {
		return nil, nil, err
	}
	return json.RawMessage(`{"clients":[]}`), stream, nil
}
// TrojanTLSSpec is the input to GenerateTrojanTLS: the same
// password clients as Trojan + REALITY, but the stream terminates
// real TLS with the panel domain's ACME certificate (v0.2 P1,
// ADR-014) instead of REALITY. TLS carries the panel domain
// (serverName) and the certificate paths (see TLSSpec — absolute on
// the local server, relative "certs/<domain>.crt" on a remote one).
type TrojanTLSSpec struct {
	Port    int                 `json:"port"`
	Tag     string              `json:"tag,omitempty"`
	Clients []TrojanClientEntry `json:"clients"`
	TLS     TLSSpec             `json:"tls"`
}

// GenerateTrojanTLS builds the full Xray config JSON for one Trojan
// + TLS inbound (plus a freedom outbound). It does NOT write anything
// to disk — writing goes through Manager.Apply.
func GenerateTrojanTLS(spec TrojanTLSSpec) ([]byte, error) {
	if spec.Port <= 0 || spec.Port > 65535 {
		return nil, fmt.Errorf("xrayconf: invalid port %d", spec.Port)
	}
	if len(spec.Clients) == 0 {
		return nil, fmt.Errorf("xrayconf: inbound on port %d has no clients", spec.Port)
	}
	if err := ValidateTLSSpec(spec.TLS); err != nil {
		return nil, err
	}
	clients := make([]any, 0, len(spec.Clients))
	seen := map[string]bool{}
	for _, c := range spec.Clients {
		if c.Password == "" {
			return nil, fmt.Errorf("xrayconf: trojan client password is required")
		}
		if seen[c.Password] {
			return nil, fmt.Errorf("xrayconf: duplicate trojan client password")
		}
		seen[c.Password] = true
		entry := map[string]any{"password": c.Password}
		if c.Email != "" {
			entry["email"] = c.Email
		}
		clients = append(clients, entry)
	}
	inbound := map[string]any{
		"port":           spec.Port,
		"protocol":       "trojan",
		"settings":       map[string]any{"clients": clients},
		"streamSettings": TLSStreamSettings("tcp", spec.TLS, nil),
	}
	// Same tag rule as VLESS (ADR-012): a missing tag is only built
	// by tests that predate tags; production always sets it.
	if spec.Tag != "" {
		inbound["tag"] = spec.Tag
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{inbound},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// Trojan + REALITY inbound (plus a freedom outbound). It does NOT
// write anything to disk — writing goes through Manager.Apply.
func GenerateTrojanReality(spec TrojanSpec) ([]byte, error) {
	if spec.Port <= 0 || spec.Port > 65535 {
		return nil, fmt.Errorf("xrayconf: invalid port %d", spec.Port)
	}
	if len(spec.Clients) == 0 {
		return nil, fmt.Errorf("xrayconf: inbound on port %d has no clients", spec.Port)
	}
	clients := make([]any, 0, len(spec.Clients))
	seen := map[string]bool{}
	for _, c := range spec.Clients {
		if c.Password == "" {
			return nil, fmt.Errorf("xrayconf: trojan client password is required")
		}
		if seen[c.Password] {
			return nil, fmt.Errorf("xrayconf: duplicate trojan client password")
		}
		seen[c.Password] = true
		entry := map[string]any{"password": c.Password}
		if c.Email != "" {
			entry["email"] = c.Email
		}
		clients = append(clients, entry)
	}
	if spec.Reality.PublicKey == "" || spec.Reality.PrivateKey == "" {
		return nil, fmt.Errorf("xrayconf: reality key pair is required")
	}
	// Same shortIds rule as VLESS (v26.11.9 requires the array).
	if spec.Reality.ShortID == "" {
		return nil, fmt.Errorf("xrayconf: reality shortId is required")
	}
	inbound := map[string]any{
		"port":     spec.Port,
		"protocol": "trojan",
		"settings": map[string]any{
			"clients": clients,
		},
		"streamSettings": map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"dest":        spec.Reality.Dest,
				"serverNames": spec.Reality.ServerNames,
				"privateKey":  spec.Reality.PrivateKey,
				"publicKey":   spec.Reality.PublicKey,
				"shortId":     spec.Reality.ShortID,
				"shortIds":    []string{spec.Reality.ShortID},
				"fingerprint": spec.Reality.Fingerprint,
			},
		},
	}
	// Same tag rule as VLESS (ADR-012): a missing tag is only built
	// by tests that predate tags; production always sets it.
	if spec.Tag != "" {
		inbound["tag"] = spec.Tag
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{inbound},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	}
	return json.MarshalIndent(cfg, "", "  ")
}
