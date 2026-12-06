// VMess generator (v0.2 P1, ADR-014). VMess is the legacy V2Ray
// protocol: UUID credentials, alterId 0 (modern AEAD mode — a
// non-zero alterId would enable the legacy non-AEAD handshake), and
// a per-client cipher, default aes-128-gcm. Transports: plain TCP
// and WebSocket (path + Host header); no TLS and no REALITY — VMess
// encrypts its own payload, and a TLS front would need the same
// certificate distribution as Trojan + TLS without adding anything
// REALITY does not already cover better. The settings template the
// API stores carries an optional top-level "security" (the cipher
// for every client); clients in the stored settings are only a
// template — membership is merged from the clients table at apply
// time, exactly like VLESS.
package xrayconf

import (
	"encoding/json"
	"fmt"
)

// DefaultVMessCipher is the cipher simple mode uses, and the
// fallback when a stored inbound names no cipher.
const DefaultVMessCipher = "aes-128-gcm"

// VMessCiphers is the cipher set Xray accepts for a VMess client.
var vmessCiphers = map[string]bool{
	"auto": true, "none": true, "zero": true,
	"aes-128-gcm": true, "chacha20-poly1305": true,
}

// ValidateVMessCipher accepts the five ciphers Xray knows for VMess.
func ValidateVMessCipher(cipher string) error {
	if vmessCiphers[cipher] {
		return nil
	}
	return fmt.Errorf("xrayconf: unsupported vmess cipher %q (only auto, none, zero, aes-128-gcm, chacha20-poly1305)", cipher)
}

// VMessClientEntry is one entry of settings.clients for a VMess
// inbound: the UUID of a granted client plus its cipher. Entries
// come from the clients table (merged by the caller), never from the
// inbound's stored settings JSON.
//
// Email is the client's UUID (v0.2, ADR-012): Xray's stats API keys
// user counters by the client's email field, so it is the attribution
// key that maps a counter back to the clients row.
type VMessClientEntry struct {
	ID       string `json:"id"`
	Security string `json:"security,omitempty"`
	Email    string `json:"email,omitempty"`
}

// VMessSpec is the input to GenerateVMess. Clients is the full merged
// list of active grants for this inbound; it must not be empty (a
// zero-client inbound is served by EmptyConfig, ADR-003). Network is
// "tcp" or "ws"; WSPath / WSHost are the WebSocket path and Host
// header (ignored for TCP — an empty path defaults to "/" in the
// generated config, matching Xray's own default). Cipher is the
// per-client cipher; empty means DefaultVMessCipher. Tag is the
// inbound's Xray tag (xrayconf.InboundTag); the stats API keys
// inbound counters by it. Empty means "no tag" — only tests that
// build a config without a server context leave it empty.
// Security is "" (plain) or "tls" (VMess + TCP + TLS, ADR-019):
// TLS is only offered over TCP, with the panel domain's ACME
// certificate (TLS field, same TLSSpec as Trojan + TLS). WS + TLS is
// not offered.
type VMessSpec struct {
	Port     int              `json:"port"`
	Tag      string           `json:"tag,omitempty"`
	Clients  []VMessClientEntry `json:"clients"`
	Network  string           `json:"network"`
	WSPath   string           `json:"wsPath,omitempty"`
	WSHost   string           `json:"wsHost,omitempty"`
	Cipher   string           `json:"cipher,omitempty"`
	Security string           `json:"security,omitempty"`
	TLS      TLSSpec          `json:"tls,omitempty"`
}

// BuildSimpleVMess builds the settings / stream_settings pair for a
// simple-mode VMess inbound. Network is "tcp" or "ws" (empty means
// tcp); a WS path defaults to "/vmess" and the Host header is
// omitted when empty. The settings carry only the empty clients
// template — membership is merged from the clients table at apply
// time, exactly like VLESS.
func BuildSimpleVMess(network, wsPath, wsHost string) (settings, stream json.RawMessage, err error) {
	if network == "" {
		network = "tcp"
	}
	if network != "tcp" && network != "ws" {
		return nil, nil, fmt.Errorf("unsupported vmess network %q (only tcp and ws are supported)", network)
	}
	streamObj := map[string]any{"network": network}
	if network == "ws" {
		if wsPath == "" {
			wsPath = "/vmess"
		}
		wsSettings := map[string]any{"path": wsPath}
		if wsHost != "" {
			wsSettings["headers"] = map[string]any{"Host": wsHost}
		}
		streamObj["wsSettings"] = wsSettings
	}
	settings, err = json.Marshal(map[string]any{"clients": []any{}})
	if err != nil {
		return nil, nil, err
	}
	stream, err = json.Marshal(streamObj)
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// GenerateVMess builds the full Xray config JSON for one VMess
// inbound (plus a freedom outbound). It does NOT write anything to
// disk — writing goes through Manager.Apply.
func GenerateVMess(spec VMessSpec) ([]byte, error) {
	if spec.Port <= 0 || spec.Port > 65535 {
		return nil, fmt.Errorf("xrayconf: invalid port %d", spec.Port)
	}
	if len(spec.Clients) == 0 {
		return nil, fmt.Errorf("xrayconf: inbound on port %d has no clients", spec.Port)
	}
	network := spec.Network
	if network == "" {
		network = "tcp"
	}
	if network != "tcp" && network != "ws" {
		return nil, fmt.Errorf("xrayconf: unsupported vmess network %q (only tcp and ws are supported)", network)
	}
	security := spec.Security
	if security == "none" {
		security = ""
	}
	if security != "" && security != "tls" {
		return nil, fmt.Errorf("xrayconf: unsupported vmess security %q (only tls is supported)", security)
	}
	if security == "tls" {
		if network != "tcp" {
			return nil, fmt.Errorf("xrayconf: vmess+tls is only offered over tcp, not %s", network)
		}
		if err := ValidateTLSSpec(spec.TLS); err != nil {
			return nil, err
		}
	}
	cipher := spec.Cipher
	if cipher == "" {
		cipher = DefaultVMessCipher
	}
	if err := ValidateVMessCipher(cipher); err != nil {
		return nil, err
	}
	clients := make([]any, 0, len(spec.Clients))
	seen := map[string]bool{}
	for _, c := range spec.Clients {
		if len(c.ID) != 36 {
			return nil, fmt.Errorf("xrayconf: uuid must be 36 chars, got %d", len(c.ID))
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("xrayconf: duplicate client uuid %s", c.ID)
		}
		seen[c.ID] = true
		entry := map[string]any{"id": c.ID, "alterId": 0, "security": cipher}
		if c.Email != "" {
			entry["email"] = c.Email
		}
		clients = append(clients, entry)
	}
	streamSettings := map[string]any{"network": network}
	if network == "ws" {
		path := spec.WSPath
		if path == "" {
			path = "/"
		}
		wsSettings := map[string]any{"path": path}
		if spec.WSHost != "" {
			wsSettings["headers"] = map[string]any{"Host": spec.WSHost}
		}
		streamSettings["wsSettings"] = wsSettings
	}
	if security == "tls" {
		tlsStream := TLSStreamSettings("tcp", spec.TLS, nil)
		streamSettings["security"] = "tls"
		streamSettings["tlsSettings"] = tlsStream["tlsSettings"]
	}
	inbound := map[string]any{
		"port":     spec.Port,
		"protocol": "vmess",
		"settings": map[string]any{
			"clients": clients,
		},
		"streamSettings": streamSettings,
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
