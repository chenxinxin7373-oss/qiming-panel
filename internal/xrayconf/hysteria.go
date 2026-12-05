// Hysteria2 generator (v0.2 P1, ADR-014). Hysteria2 is QUIC over
// UDP with real TLS — it needs the panel domain's ACME certificate
// (see internal/certdist), exactly like Trojan + TLS.
//
// The Xray-side naming is a trap, recorded here so nobody "fixes"
// it: Xray-core's inbound protocol is "hysteria" with
// settings.version 2 (not "hysteria2" — `xray -test` rejects that
// with "unknown config id: hysteria2"), the stream network is
// "hysteria" (not "udp" — "unknown transport protocol: udp"), and
// the per-client credential field is "auth" (not "password"). The
// user-facing protocol name in Qiming's API and database stays
// "hysteria2"; only the generated Xray JSON uses the "hysteria"
// spelling. Verified against xray-core 26.11.9 (`xray -test`).
//
// No obfuscation (salamander/gecko), no port hopping, no bandwidth
// limits in v0.2 P1: the server emits a plain Hysteria2 listener
// (TLS + alpn h3 + password auth). Clients that need obfuscation can
// add it client-side only if the server also has it — so there is
// nothing to configure yet; those options are a later item, not a
// half-wired field.
package xrayconf

import (
	"encoding/json"
	"fmt"
)

// Hysteria2ClientEntry is one entry of settings.clients for a
// Hysteria2 inbound: the password of a granted client (the "auth"
// field in Xray's hysteria settings). Entries come from the clients
// table (merged by the caller), never from the inbound's stored
// settings JSON.
//
// Email is the client's UUID (v0.2, ADR-012): Xray's stats API keys
// user counters by the client's email field, so it is the attribution
// key that maps a counter back to the clients row. It is emitted
// like the other protocols; whether Xray's hysteria handler actually
// reports per-user counters is unverified (ADR-014 §3) — inbound
// counters (by tag) work regardless.
type Hysteria2ClientEntry struct {
	Password string `json:"password"`
	Email    string `json:"email,omitempty"`
}

// Hysteria2Spec is the input to GenerateHysteria2. Clients is the
// full merged list of active grants for this inbound; it must not be
// empty (a zero-client inbound is served by EmptyConfig, ADR-003).
// TLS carries the panel domain (serverName) and the certificate
// paths (see TLSSpec — absolute on the local server, relative
// "certs/<domain>.crt" on a remote one). Tag is the inbound's Xray
// tag (xrayconf.InboundTag); the stats API keys inbound counters by
// it. Empty means "no tag" — only tests that build a config without
// a server context leave it empty.
type Hysteria2Spec struct {
	Port    int                  `json:"port"`
	Tag     string               `json:"tag,omitempty"`
	Clients []Hysteria2ClientEntry `json:"clients"`
	TLS     TLSSpec              `json:"tls"`
}

// BuildSimpleHysteria2 builds the settings / stream_settings pair
// for a simple-mode Hysteria2 inbound. The settings carry only the
// empty clients template — membership is merged from the clients
// table at apply time. The stream is TLS with alpn h3; the
// serverName is left empty in the stored JSON and filled with the
// panel domain at desired-config build time (the builder owns the
// domain, not the form).
func BuildSimpleHysteria2() (settings, stream json.RawMessage, err error) {
	settings, err = json.Marshal(map[string]any{"clients": []any{}})
	if err != nil {
		return nil, nil, err
	}
	stream, err = json.Marshal(map[string]any{
		"network":  "hysteria",
		"security": "tls",
		"tlsSettings": map[string]any{
			"serverName": "",
			"alpn":       []string{"h3"},
		},
	})
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// GenerateHysteria2 builds the full Xray config JSON for one
// Hysteria2 inbound (plus a freedom outbound). It does NOT write
// anything to disk — writing goes through Manager.Apply.
func GenerateHysteria2(spec Hysteria2Spec) ([]byte, error) {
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
			return nil, fmt.Errorf("xrayconf: hysteria2 client password is required")
		}
		if seen[c.Password] {
			return nil, fmt.Errorf("xrayconf: duplicate hysteria2 client password")
		}
		seen[c.Password] = true
		entry := map[string]any{"auth": c.Password}
		if c.Email != "" {
			entry["email"] = c.Email
		}
		clients = append(clients, entry)
	}
	inbound := map[string]any{
		"port":     spec.Port,
		"protocol": "hysteria",
		"settings": map[string]any{
			"version": 2,
			"clients": clients,
		},
		"streamSettings": TLSStreamSettings("hysteria", spec.TLS, []string{"h3"}),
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
