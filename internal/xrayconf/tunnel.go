// Tunnel inbound (v0.2, ADR-024): a plain TCP (+ optional UDP)
// forwarder — Xray's dokodemo-door. One listening port forwards
// every byte to a fixed destination address + port, with no
// authentication, no clients and no subscription node: it is
// infrastructure, not a user-facing node (the MiaomiaoWu X Tunnel
// model — the Tunnel never appears in the node list, it is managed
// in its own section).
//
// Xray shape (verified against xray-core 26.11.9 with `xray -test`
// and a live forward): settings {"address", "port", "network"} —
// network is "tcp", or "tcp,udp" when UDP forwarding is on.
// dokodemo-door dials the destination directly from the inbound:
// the traffic never passes the routing table or the freedom
// outbound, so the freedom outbound's private-target final rules
// (Xray >= 26.5) do not apply to it — a tunnel to a loopback
// destination works where a proxied fetch would be blackholed.
//
// The generator is the only new protocol code in this change: the
// subscription renderers, the other inbound generators and the
// merge are untouched — a tunnel row flows through the same
// per-inbound desired config → MergeConfigs → apply pipeline as
// any other inbound, and deleting one only removes its own
// listener (the merge regression ADR-008 covers).
package xrayconf

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// TunnelSettings is the stored settings JSON of a tunnel inbound:
// the fixed destination. UDP is false by default — TCP only — and
// true means "forward UDP as well as TCP" (dokodemo-door network
// "tcp,udp"). The listen port lives on the inbound row, like every
// other protocol, not in the settings.
type TunnelSettings struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	UDP     bool   `json:"udp,omitempty"`
}

// TunnelSpec is the input to GenerateTunnel. Tag is the inbound's
// Xray tag (xrayconf.InboundTag). Empty means "no tag" — only tests
// that build a config without a server context leave it empty.
type TunnelSpec struct {
	Port    int    `json:"port"`
	Tag     string `json:"tag,omitempty"`
	Address string `json:"address"`
	DestPort int   `json:"dest_port"`
	UDP     bool   `json:"udp,omitempty"`
}

// ValidateTunnelSettings checks a tunnel destination: the address
// is a bare hostname or IP (core.ValidAddress — no scheme, port,
// path or whitespace; DNS resolution happens at dial time, and
// Xray reports an unresolvable address loudly), the port is
// 1-65535. The destination must not be the tunnel's own listen
// port on loopback — that would be a self-forwarding loop.
func ValidateTunnelSettings(address string, destPort, listenPort int) error {
	if !core.ValidAddress(address) {
		return fmt.Errorf("xrayconf: invalid tunnel destination address %q (want a hostname or IP, no scheme or port)", address)
	}
	if destPort < 1 || destPort > 65535 {
		return fmt.Errorf("xrayconf: invalid tunnel destination port %d", destPort)
	}
	if listenPort == destPort && (address == "127.0.0.1" || address == "localhost" || address == "::1") {
		return fmt.Errorf("xrayconf: tunnel destination %s:%d is its own listen port", address, destPort)
	}
	return nil
}

// ParseTunnelSettings parses and validates a tunnel inbound's
// stored settings JSON. Unknown fields are rejected: the settings
// are the whole destination, and a stray key is a typo that would
// otherwise silently do nothing.
func ParseTunnelSettings(raw json.RawMessage) (TunnelSettings, error) {
	var s TunnelSettings
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, fmt.Errorf("xrayconf: tunnel settings: %w", err)
	}
	if err := ValidateTunnelSettings(s.Address, s.Port, 0); err != nil {
		return s, err
	}
	return s, nil
}

// GenerateTunnel builds the full Xray config JSON for one Tunnel
// inbound (plus a freedom outbound). It does NOT write anything to
// disk — writing goes through Manager.Apply. A tunnel has no
// clients by design, so there is no zero-client empty-config case:
// an enabled tunnel always listens; a disabled one builds the
// empty config like any other inbound (desired.go).
func GenerateTunnel(spec TunnelSpec) ([]byte, error) {
	if spec.Port <= 0 || spec.Port > 65535 {
		return nil, fmt.Errorf("xrayconf: invalid tunnel listen port %d", spec.Port)
	}
	if err := ValidateTunnelSettings(spec.Address, spec.DestPort, spec.Port); err != nil {
		return nil, err
	}
	network := "tcp"
	if spec.UDP {
		network = "tcp,udp"
	}
	inbound := map[string]any{
		"port":     spec.Port,
		"protocol": "dokodemo-door",
		"settings": map[string]any{
			"address": spec.Address,
			"port":    spec.DestPort,
			"network": network,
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
