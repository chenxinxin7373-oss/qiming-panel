// SOCKS5 generator (v0.2, ADR-019). A plain SOCKS5 inbound: no
// encryption, no TLS — the credential is a username + password per
// client, from the clients table (username = the panel username,
// password = the client's password credential, same column Trojan
// uses). Xray's protocol name is "socks"; Qiming's API / database
// name stays "socks5", like "hysteria2" maps to Xray's "hysteria".
//
// Xray shape (verified against xray-core 26.11.9 with `xray -test`
// and a live handshake): settings {"auth": "password", "accounts":
// [{"user", "pass"}], "udp": true}, no streamSettings at all —
// a SOCKS inbound is a plain TCP (+UDP relay) listener.
//
// Per-user traffic: SOCKS accounts carry no email field, so Xray
// cannot attribute per-user counters the way VLESS / VMess do
// (ADR-012); inbound-level counters by tag still work, and the
// scanner's over-limit branch therefore cannot see SOCKS users
// individually — the same caveat Hysteria2 carries for its
// per-user counters (ADR-014 §3).
package xrayconf

import (
	"encoding/json"
	"fmt"
)

// SocksAccount is one entry of settings.accounts for a SOCKS5
// inbound: the panel username and the client's password.
type SocksAccount struct {
	User     string `json:"user"`
	Password string `json:"pass"`
}

// SocksSpec is the input to GenerateSocks. Accounts is the full
// merged list of active grants for this inbound; it must not be
// empty (a zero-client inbound is served by EmptyConfig, ADR-003).
// Tag is the inbound's Xray tag (xrayconf.InboundTag). Empty means
// "no tag" — only tests that build a config without a server
// context leave it empty.
type SocksSpec struct {
	Port     int            `json:"port"`
	Tag      string         `json:"tag,omitempty"`
	Accounts []SocksAccount `json:"accounts"`
}

// BuildSimpleSocks builds the settings / stream_settings pair for a
// simple-mode SOCKS5 inbound. The settings carry only the empty
// accounts template — membership is merged from the clients table
// at apply time. The stream is plain TCP.
func BuildSimpleSocks() (settings, stream json.RawMessage, err error) {
	settings, err = json.Marshal(map[string]any{"auth": "password", "accounts": []any{}})
	if err != nil {
		return nil, nil, err
	}
	stream, err = json.Marshal(map[string]any{"network": "tcp"})
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// GenerateSocks builds the full Xray config JSON for one SOCKS5
// inbound (plus a freedom outbound). It does NOT write anything to
// disk — writing goes through Manager.Apply.
func GenerateSocks(spec SocksSpec) ([]byte, error) {
	if spec.Port <= 0 || spec.Port > 65535 {
		return nil, fmt.Errorf("xrayconf: invalid port %d", spec.Port)
	}
	if len(spec.Accounts) == 0 {
		return nil, fmt.Errorf("xrayconf: inbound on port %d has no accounts", spec.Port)
	}
	accounts := make([]any, 0, len(spec.Accounts))
	seen := map[string]bool{}
	for _, a := range spec.Accounts {
		if a.User == "" {
			return nil, fmt.Errorf("xrayconf: socks account user is required")
		}
		if a.Password == "" {
			return nil, fmt.Errorf("xrayconf: socks account password is required")
		}
		if seen[a.User] {
			return nil, fmt.Errorf("xrayconf: duplicate socks account user %s", a.User)
		}
		seen[a.User] = true
		accounts = append(accounts, map[string]any{"user": a.User, "pass": a.Password})
	}
	inbound := map[string]any{
		"port":     spec.Port,
		"protocol": "socks",
		"settings": map[string]any{
			"auth":     "password",
			"accounts": accounts,
			"udp":      true,
		},
	}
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
