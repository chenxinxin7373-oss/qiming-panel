// TLS helpers shared by the TLS-based inbounds (v0.2 P1, ADR-014):
// Trojan + TLS and Hysteria2 both terminate real TLS with the panel
// domain's ACME certificate (see internal/certdist for how the
// certificate reaches the node). The certificate files are named by
// relative distribution paths ("certs/<domain>.crt") in the generated
// config; the applier resolves them to absolute paths on the node
// before `xray -test` (certdist.ResolveCertPaths) — Xray resolves
// relative cert paths against the binary's directory, not the config
// file, so a relative path must never reach it unrewritten.
package xrayconf

import (
	"fmt"
	"strings"
)

// TLSSpec is the TLS input to the TLS-based generators. ServerName is
// the panel domain (the only supported domain — ADR-014 §4); CertFile
// / KeyFile are the certificate paths as emitted into the desired
// config: absolute on the local server (the Master knows its config
// dir), relative "certs/<domain>.crt" on a remote server (the Agent
// resolves them against its own config dir at apply time).
type TLSSpec struct {
	ServerName string `json:"serverName"`
	CertFile   string `json:"certificateFile"`
	KeyFile    string `json:"keyFile"`
}

// ValidateTLSSpec checks a TLS spec before generation: a server name
// is required, and both certificate paths must be present. It does
// not check the files exist — the applier's `xray -test` does that,
// loudly, at apply time.
func ValidateTLSSpec(spec TLSSpec) error {
	if strings.TrimSpace(spec.ServerName) == "" {
		return fmt.Errorf("xrayconf: tls serverName is required")
	}
	if spec.CertFile == "" || spec.KeyFile == "" {
		return fmt.Errorf("xrayconf: tls certificateFile and keyFile are required")
	}
	return nil
}

// TLSStreamSettings builds the streamSettings map for a TLS inbound
// (Trojan + TLS, Hysteria2). ALPN is empty for Trojan (Xray's TLS
// defaults apply); Hysteria2 passes ["h3"] — its QUIC handshake
// negotiates HTTP/3.
func TLSStreamSettings(network string, spec TLSSpec, alpn []string) map[string]any {
	tlsSettings := map[string]any{
		"serverName": spec.ServerName,
		"certificates": []any{
			map[string]any{
				"certificateFile": spec.CertFile,
				"keyFile":         spec.KeyFile,
			},
		},
	}
	if len(alpn) > 0 {
		tlsSettings["alpn"] = alpn
	}
	return map[string]any{
		"network":     network,
		"security":    "tls",
		"tlsSettings": tlsSettings,
	}
}
