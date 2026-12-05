// Shadowsocks generator (v0.2, ADR-009). Two shapes, enforced by
// Xray 26.11.9 (`xray -test` verified, see ADR-009 §3):
//
//   - SS2022 multi-user (2022-blake3-aes-128/256-gcm): the method and
//     a server key live at settings top level, and every client entry
//     carries ONLY a password (a per-client method is rejected).
//     The top-level password and every client password must base64-
//     decode to the exact byte length the method requires.
//   - Legacy methods (aes-*-gcm, chacha20-poly1305, xchacha20-
//     poly1305): every client entry carries method + password; no
//     top-level password is emitted.
//
// Entries come from the clients table (merged by the caller), never
// from the inbound's stored settings JSON.
package xrayconf

import (
	"encoding/json"
	"fmt"
)

// SSClientEntry is one entry of settings.clients for a Shadowsocks
// inbound. Method is set for legacy methods only; it must be empty
// for SS2022 (Xray rejects a per-client method there).
//
// Email is the client's UUID (v0.2, ADR-012): Xray's stats API keys
// user counters by the client's email field, so it is the attribution
// key that maps a counter back to the clients row.
type SSClientEntry struct {
	Password string `json:"password"`
	Method   string `json:"method,omitempty"`
	Email    string `json:"email,omitempty"`
}

// ShadowsocksSpec is the input to GenerateShadowsocks. Password is
// the server key: required for SS2022, ignored (and not emitted) for
// legacy methods. Clients must not be empty (a zero-client inbound is
// served by EmptyConfig, ADR-003).
// Tag is the inbound's Xray tag (xrayconf.InboundTag); the stats API
// keys inbound counters by it. Empty means "no tag" — only tests that
// build a config without a server context leave it empty.
type ShadowsocksSpec struct {
	Port     int             `json:"port"`
	Tag      string          `json:"tag,omitempty"`
	Method   string          `json:"method"`
	Password string          `json:"password"`
	Clients  []SSClientEntry `json:"clients"`
}

// BuildSimpleShadowsocks builds the settings / stream_settings pair
// for a simple-mode Shadowsocks inbound. The server key (top-level
// password) is auto-generated for SS2022 methods — it is required
// there and must be a fixed-length base64 key; legacy methods get no
// top-level password. The stream is plain TCP with no security.
func BuildSimpleShadowsocks(method string) (settings, stream json.RawMessage, err error) {
	if method == "" {
		method = DefaultSSMethod
	}
	if err := ValidateSSMethod(method); err != nil {
		return nil, nil, err
	}
	settingsObj := map[string]any{
		"method":  method,
		"clients": []any{},
	}
	if IsSS2022Method(method) {
		key, err := GenerateSS2022Key(method)
		if err != nil {
			return nil, nil, err
		}
		settingsObj["password"] = key
	}
	settings, err = json.Marshal(settingsObj)
	if err != nil {
		return nil, nil, err
	}
	stream, err = json.Marshal(map[string]any{"network": "tcp"})
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// GenerateShadowsocks builds the full Xray config JSON for one
// Shadowsocks inbound (plus a freedom outbound). It does NOT write
// anything to disk — writing goes through Manager.Apply.
func GenerateShadowsocks(spec ShadowsocksSpec) ([]byte, error) {
	if spec.Port <= 0 || spec.Port > 65535 {
		return nil, fmt.Errorf("xrayconf: invalid port %d", spec.Port)
	}
	if err := ValidateSSMethod(spec.Method); err != nil {
		return nil, err
	}
	if len(spec.Clients) == 0 {
		return nil, fmt.Errorf("xrayconf: inbound on port %d has no clients", spec.Port)
	}
	is2022 := IsSS2022Method(spec.Method)
	if is2022 {
		if spec.Password == "" {
			return nil, fmt.Errorf("xrayconf: ss2022 inbound requires a top-level password (server key)")
		}
		if err := SS2022KeyLen(spec.Method, spec.Password); err != nil {
			return nil, err
		}
	}
	clients := make([]any, 0, len(spec.Clients))
	seen := map[string]bool{}
	for _, c := range spec.Clients {
		if c.Password == "" {
			return nil, fmt.Errorf("xrayconf: shadowsocks client password is required")
		}
		if seen[c.Password] {
			return nil, fmt.Errorf("xrayconf: duplicate shadowsocks client password")
		}
		seen[c.Password] = true
		entry := map[string]any{"password": c.Password}
		if c.Email != "" {
			entry["email"] = c.Email
		}
		if is2022 {
			if c.Method != "" {
				return nil, fmt.Errorf("xrayconf: ss2022 clients must have an empty method")
			}
			if err := SS2022KeyLen(spec.Method, c.Password); err != nil {
				return nil, fmt.Errorf("xrayconf: ss2022 client key: %w", err)
			}
			clients = append(clients, entry)
		} else {
			if c.Method == "" {
				return nil, fmt.Errorf("xrayconf: legacy shadowsocks client method is required")
			}
			if c.Method != spec.Method {
				return nil, fmt.Errorf("xrayconf: legacy shadowsocks client method %q does not match inbound method %q", c.Method, spec.Method)
			}
			entry["method"] = c.Method
			clients = append(clients, entry)
		}
	}
	settings := map[string]any{
		"method":  spec.Method,
		"clients": clients,
	}
	if is2022 {
		settings["password"] = spec.Password
	}
	inbound := map[string]any{
		"port":     spec.Port,
		"protocol": "shadowsocks",
		"settings": settings,
		"streamSettings": map[string]any{
			"network": "tcp",
		},
	}
	// Same tag rule as VLESS / Trojan (ADR-012): a missing tag is
	// only built by tests that predate tags; production always sets it.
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
