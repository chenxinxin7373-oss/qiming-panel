// Transport expansion (v0.2, ADR-019): the multi-transport
// combinations for VLESS / VMess / Trojan. Xray-core natively
// supports these transports; Qiming only wires the combinations in
// LegalStreamCombo — anything else is rejected at the API boundary
// (400), never stranded in failed.
//
//   - VLESS + WS + TLS, VLESS + gRPC + REALITY,
//     VLESS + XHTTP + REALITY, VLESS + XHTTP + TLS
//   - VMess + TCP + TLS (see vmess.go — the VMess generator grows a
//     TLS branch instead of living here)
//   - Trojan + gRPC + REALITY
//
// The Vision flow (xtls-rprx-vision) only means anything over raw
// TCP: a client entry carrying it for WS / gRPC / XHTTP is rejected
// by the generators (the desired builder strips it first — a stored
// template that was written for TCP must not leak a flow into a
// non-TCP config).
//
// WS Host: Xray 26.11.9 deprecates wsSettings.headers.Host ("will be
// removed soon, migrated to independent host") — new WS configs emit
// the top-level wsSettings.host field, verified by `xray -test` and
// by a live handshake. The older VMess WS generator still emits
// headers.Host (ADR-014); it is left alone so its golden files do
// not churn.
package xrayconf

import (
	"encoding/json"
	"fmt"
	"strings"
)

// TransportParams carries the per-transport fields of one inbound's
// stream_settings. Only the fields for the inbound's network are
// read; a stray field for another network is a validation error, so
// an expert submission cannot silently carry a grpcSettings into a
// TCP inbound.
type TransportParams struct {
	WSPath          string `json:"wsPath,omitempty"`
	WSHost          string `json:"wsHost,omitempty"`
	GRPCServiceName string `json:"grpcServiceName,omitempty"`
	XHTTPPath       string `json:"xhttpPath,omitempty"`
	XHTTPMode       string `json:"xhttpMode,omitempty"`
	XHTTPHost       string `json:"xhttpHost,omitempty"`
}

// DefaultGRPCServiceName is the service name simple mode uses when
// the operator leaves the field blank.
const DefaultGRPCServiceName = "grpc"

// DefaultXHTTPPath / DefaultXHTTPMode are the XHTTP defaults simple
// mode uses when the operator leaves the fields blank. The server
// accepts every mode when its own mode is auto (Xray semantics), so
// auto is both the server default and the client default.
const DefaultXHTTPPath = "/xhttp"
const DefaultXHTTPMode = "auto"

var validXHTTPModes = map[string]bool{
	"auto": true, "packet-up": true, "stream-up": true, "stream-one": true,
}

// ValidateXHTTPMode accepts the four XHTTP modes Xray knows.
func ValidateXHTTPMode(mode string) error {
	if validXHTTPModes[mode] {
		return nil
	}
	return fmt.Errorf("xrayconf: unsupported xhttp mode %q (only auto, packet-up, stream-up, stream-one)", mode)
}

// ValidateWSPath checks a WebSocket path: empty means "use the
// default", otherwise it must start with "/" and contain no
// whitespace or control characters (it rides in the HTTP
// request-target, where a space is a parse error, not a path).
func ValidateWSPath(path string) error {
	if path == "" {
		return nil
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("xrayconf: ws path %q must start with /", path)
	}
	for _, r := range path {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("xrayconf: ws path %q must not contain whitespace or control characters", path)
		}
	}
	return nil
}

// ValidateXHTTPPath checks an XHTTP path the same way: empty means
// "use the default", otherwise it must start with "/" and contain
// no whitespace or control characters.
func ValidateXHTTPPath(path string) error {
	if path == "" {
		return nil
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("xrayconf: xhttp path %q must start with /", path)
	}
	for _, r := range path {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("xrayconf: xhttp path %q must not contain whitespace or control characters", path)
		}
	}
	return nil
}

// ValidateGRPCServiceName checks a gRPC service name: it must be
// non-empty (Xray sends a plain name as the path /<name>/Tun, or a
// name starting with "/" as a custom method path), contain no
// whitespace, and stay short — it rides in the HTTP/2 :path.
func ValidateGRPCServiceName(name string) error {
	if name == "" {
		return fmt.Errorf("xrayconf: grpc serviceName is required")
	}
	if len(name) > 128 {
		return fmt.Errorf("xrayconf: grpc serviceName must be at most 128 characters")
	}
	for _, r := range name {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("xrayconf: grpc serviceName %q must not contain whitespace or control characters", name)
		}
	}
	// A plain name is sent as /<name>/Tun; only a leading "/" makes
	// a custom method path (which may itself contain further "/",
	// e.g. "/pkg.Service/Method"). A "/" in a plain name would
	// silently build a path nobody asked for.
	if !strings.HasPrefix(name, "/") && strings.Contains(name, "/") {
		return fmt.Errorf("xrayconf: grpc serviceName %q must not contain / (a custom method path must start with /)", name)
	}
	return nil
}

// ValidateTransportParams checks the transport fields for one
// network: the fields that belong to it must be valid, and fields
// that belong to another network must be absent.
func ValidateTransportParams(network string, tp TransportParams) error {
	switch network {
	case "ws":
		if err := ValidateWSPath(tp.WSPath); err != nil {
			return err
		}
		if tp.GRPCServiceName != "" {
			return fmt.Errorf("xrayconf: grpcServiceName does not apply to a ws inbound")
		}
		if tp.XHTTPPath != "" || tp.XHTTPMode != "" || tp.XHTTPHost != "" {
			return fmt.Errorf("xrayconf: xhttp settings do not apply to a ws inbound")
		}
	case "grpc":
		if err := ValidateGRPCServiceName(tp.GRPCServiceName); err != nil {
			return err
		}
		if tp.WSPath != "" || tp.WSHost != "" {
			return fmt.Errorf("xrayconf: ws settings do not apply to a grpc inbound")
		}
		if tp.XHTTPPath != "" || tp.XHTTPMode != "" || tp.XHTTPHost != "" {
			return fmt.Errorf("xrayconf: xhttp settings do not apply to a grpc inbound")
		}
	case "xhttp":
		if err := ValidateXHTTPPath(tp.XHTTPPath); err != nil {
			return err
		}
		if tp.XHTTPMode != "" {
			if err := ValidateXHTTPMode(tp.XHTTPMode); err != nil {
				return err
			}
		}
		if tp.WSPath != "" || tp.WSHost != "" {
			return fmt.Errorf("xrayconf: ws settings do not apply to an xhttp inbound")
		}
		if tp.GRPCServiceName != "" {
			return fmt.Errorf("xrayconf: grpcServiceName does not apply to an xhttp inbound")
		}
	case "tcp", "hysteria":
		if tp.WSPath != "" || tp.WSHost != "" || tp.GRPCServiceName != "" ||
			tp.XHTTPPath != "" || tp.XHTTPMode != "" || tp.XHTTPHost != "" {
			return fmt.Errorf("xrayconf: transport settings do not apply to a %s inbound", network)
		}
	default:
		return fmt.Errorf("xrayconf: unsupported network %q", network)
	}
	return nil
}

// LegalStreamCombo reports whether a (protocol, network, security)
// combination is one Qiming offers. The table is the whole offer:
// VLESS TCP+REALITY (v0.1) plus the four ADR-019 combinations,
// Trojan TCP+REALITY / TCP+TLS (ADR-009 / ADR-014) plus gRPC+
// REALITY, VMess TCP/WS plain (ADR-014) plus TCP+TLS, Shadowsocks
// plain TCP, Hysteria2 TLS. Everything else — VLESS WS+REALITY,
// VLESS gRPC+TLS, VMess WS+TLS, Trojan WS, and so on — is legal
// Xray but not offered: the simple form cannot select it and the
// expert form is rejected, so no inbound can strand itself on a
// combination the subscriptions cannot render.
func LegalStreamCombo(protocol, network, security string) bool {
	if security == "none" {
		security = ""
	}
	switch protocol {
	case "vless":
		switch network + "/" + security {
		case "tcp/reality", "ws/tls", "grpc/reality", "xhttp/reality", "xhttp/tls":
			return true
		}
	case "trojan":
		switch network + "/" + security {
		case "tcp/reality", "tcp/tls", "grpc/reality":
			return true
		}
	case "vmess":
		switch network + "/" + security {
		case "tcp/", "ws/", "tcp/tls":
			return true
		}
	case "shadowsocks":
		return network == "tcp" && security == ""
	case "hysteria2":
		return network == "hysteria" && security == "tls"
	case "socks5":
		return network == "tcp" && security == ""
	}
	return false
}

// StreamSettingsFor builds the streamSettings map for one inbound
// from its network / security / transport fields. Reality and TLS
// are the two security layers; exactly one of them must be present
// for a secured stream (security "reality" needs Reality,
// "tls" needs TLS), and neither for a plain stream. The reality
// block carries both shortId and shortIds (v26.11.9 requires the
// array — see xrayconf.go); the TLS block is the shared TLS shape
// (serverName + certificates, no ALPN unless the caller passes one:
// WS+TLS and XHTTP+TLS take Xray's TLS defaults, which negotiate
// h2 for XHTTP).
func StreamSettingsFor(network, security string, reality RealityParams, tls TLSSpec, tp TransportParams) (map[string]any, error) {
	if err := ValidateTransportParams(network, tp); err != nil {
		return nil, err
	}
	stream := map[string]any{"network": network}
	if security != "" {
		stream["security"] = security
	}
	switch network {
	case "ws":
		path := tp.WSPath
		if path == "" {
			path = "/"
		}
		wsSettings := map[string]any{"path": path}
		if tp.WSHost != "" {
			wsSettings["host"] = tp.WSHost
		}
		stream["wsSettings"] = wsSettings
	case "grpc":
		stream["grpcSettings"] = map[string]any{"serviceName": tp.GRPCServiceName}
	case "xhttp":
		path := tp.XHTTPPath
		if path == "" {
			path = DefaultXHTTPPath
		}
		mode := tp.XHTTPMode
		if mode == "" {
			mode = DefaultXHTTPMode
		}
		xhttpSettings := map[string]any{"path": path, "mode": mode}
		if tp.XHTTPHost != "" {
			xhttpSettings["host"] = tp.XHTTPHost
		}
		stream["xhttpSettings"] = xhttpSettings
	}
	switch security {
	case "reality":
		if reality.PublicKey == "" || reality.PrivateKey == "" {
			return nil, fmt.Errorf("xrayconf: reality key pair is required")
		}
		if reality.ShortID == "" {
			return nil, fmt.Errorf("xrayconf: reality shortId is required")
		}
		stream["realitySettings"] = func() map[string]any {
			m := map[string]any{
				"dest":        reality.Dest,
				"serverNames": reality.ServerNames,
				"privateKey":  reality.PrivateKey,
				"publicKey":   reality.PublicKey,
				"shortId":     reality.ShortID,
				"shortIds":    []string{reality.ShortID},
				"fingerprint": reality.Fingerprint,
			}
			// spiderX (ADR-023): only when set — an empty value
			// must not appear, so an unset spiderX keeps the
			// config byte-identical to before.
			if reality.SpiderX != "" {
				m["spiderX"] = reality.SpiderX
			}
			return m
		}()
	case "tls":
		if err := ValidateTLSSpec(tls); err != nil {
			return nil, err
		}
		stream["tlsSettings"] = map[string]any{
			"serverName": tls.ServerName,
			"certificates": []any{
				map[string]any{
					"certificateFile": tls.CertFile,
					"keyFile":         tls.KeyFile,
				},
			},
		}
	case "":
		// Plain stream (VMess TCP/WS, Shadowsocks): nothing more.
	default:
		return nil, fmt.Errorf("xrayconf: unsupported security %q", security)
	}
	return stream, nil
}

// VLESSStreamSpec is the input to GenerateVLESSStream: the generic
// VLESS generator for every offered combination. Network / Security
// select the combination (see LegalStreamCombo); Reality carries the
// REALITY parameters for the reality combinations, TLS the panel
// certificate for the TLS combinations. Clients carry the Vision
// flow only for TCP+REALITY — any other combination with a flow is
// rejected, not silently stripped: the caller (desired.go) owns
// stripping, and a generator that silently dropped a flow would
// hide a mismatch between the stored template and the live config.
type VLESSStreamSpec struct {
	Port      int           `json:"port"`
	Tag       string        `json:"tag,omitempty"`
	Clients   []ClientEntry `json:"clients"`
	Network   string        `json:"network"`
	Security  string        `json:"security"`
	Reality   RealityParams `json:"reality"`
	TLS       TLSSpec       `json:"tls"`
	Transport TransportParams `json:"transport"`
}

// GenerateVLESSStream builds the full Xray config JSON for one
// VLESS inbound on any offered combination (plus a freedom
// outbound). It does NOT write anything to disk — writing goes
// through Manager.Apply.
func GenerateVLESSStream(spec VLESSStreamSpec) ([]byte, error) {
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
	if !LegalStreamCombo("vless", network, spec.Security) {
		return nil, fmt.Errorf("xrayconf: unsupported vless combination %s+%s (only tcp+reality, ws+tls, grpc+reality, xhttp+reality, xhttp+tls)", network, spec.Security)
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
		flow := c.Flow
		if network == "tcp" && spec.Security == "reality" {
			if flow == "" {
				flow = "xtls-rprx-vision"
			}
			if flow != "xtls-rprx-vision" {
				return nil, fmt.Errorf("xrayconf: unsupported flow %q (vless tcp+reality only supports xtls-rprx-vision)", flow)
			}
		} else if flow != "" {
			return nil, fmt.Errorf("xrayconf: flow %q does not apply to vless %s+%s (vision only runs over tcp+reality)", flow, network, spec.Security)
		}
		entry := map[string]any{"id": c.ID}
		if flow != "" {
			entry["flow"] = flow
		}
		if c.Email != "" {
			entry["email"] = c.Email
		}
		clients = append(clients, entry)
	}
	fingerprint := spec.Reality.Fingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	reality := spec.Reality
	reality.Fingerprint = fingerprint
	stream, err := StreamSettingsFor(network, spec.Security, reality, spec.TLS, spec.Transport)
	if err != nil {
		return nil, err
	}
	inbound := map[string]any{
		"port":     spec.Port,
		"protocol": "vless",
		"settings": map[string]any{
			"clients":    clients,
			"decryption": "none",
		},
		"streamSettings": stream,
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

// TrojanStreamSpec is the Trojan counterpart of VLESSStreamSpec:
// the same stream table, the password credential instead of a UUID.
// Flow does not exist for Trojan — any client entry is just a
// password (+ email).
type TrojanStreamSpec struct {
	Port      int                 `json:"port"`
	Tag       string              `json:"tag,omitempty"`
	Clients   []TrojanClientEntry `json:"clients"`
	Network   string              `json:"network"`
	Security  string              `json:"security"`
	Reality   RealityParams       `json:"reality"`
	TLS       TLSSpec             `json:"tls"`
	Transport TransportParams     `json:"transport"`
}

// GenerateTrojanStream builds the full Xray config JSON for one
// Trojan inbound on any offered combination (plus a freedom
// outbound). It does NOT write anything to disk.
func GenerateTrojanStream(spec TrojanStreamSpec) ([]byte, error) {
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
	if !LegalStreamCombo("trojan", network, spec.Security) {
		return nil, fmt.Errorf("xrayconf: unsupported trojan combination %s+%s (only tcp+reality, tcp+tls, grpc+reality)", network, spec.Security)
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
	fingerprint := spec.Reality.Fingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	reality := spec.Reality
	reality.Fingerprint = fingerprint
	stream, err := StreamSettingsFor(network, spec.Security, reality, spec.TLS, spec.Transport)
	if err != nil {
		return nil, err
	}
	inbound := map[string]any{
		"port":           spec.Port,
		"protocol":       "trojan",
		"settings":       map[string]any{"clients": clients},
		"streamSettings": stream,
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

// --- simple-mode builders (ADR-019) ---
//
// Each builder returns the settings / stream_settings pair the
// simple form stores. Settings carry only the empty clients
// template — membership is merged from the clients table at apply
// time. The stream carries the transport fields; REALITY keypair /
// shortId must already be supplied (generated by
// GenerateRealityKeypair / GenerateShortID when the caller leaves
// them blank); the TLS builders leave serverName empty and let the
// desired-config builder fill in the panel domain.

// BuildSimpleVLESSWS builds VLESS + WS + TLS: the WS path defaults
// to "/vless", the Host header is omitted when empty.
func BuildSimpleVLESSWS(wsPath, wsHost string) (settings, stream json.RawMessage, err error) {
	if wsPath == "" {
		wsPath = "/vless"
	}
	if err := ValidateWSPath(wsPath); err != nil {
		return nil, nil, err
	}
	settings, err = json.Marshal(map[string]any{"clients": []any{}, "decryption": "none"})
	if err != nil {
		return nil, nil, err
	}
	// The stored stream carries no certificate paths (ADR-014 §4):
	// the desired builder injects them from the distribution, so
	// the stream is built by hand here instead of through
	// StreamSettingsFor (which requires real paths).
	wsSettings := map[string]any{"path": wsPath}
	if wsHost != "" {
		wsSettings["host"] = wsHost
	}
	streamObj := map[string]any{
		"network":  "ws",
		"security": "tls",
		"wsSettings": wsSettings,
		"tlsSettings": map[string]any{
			"serverName": "",
		},
	}
	stream, err = json.Marshal(streamObj)
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// BuildSimpleVLESSGRPC builds VLESS + gRPC + REALITY: the service
// name defaults to DefaultGRPCServiceName. spiderX is the optional
// REALITY spider path (ADR-023, "" = unset).
func BuildSimpleVLESSGRPC(dest, fingerprint string, keys RealityKeypair, shortID, serviceName, spiderX string) (settings, stream json.RawMessage, err error) {
	if serviceName == "" {
		serviceName = DefaultGRPCServiceName
	}
	if err := ValidateGRPCServiceName(serviceName); err != nil {
		return nil, nil, err
	}
	settings, stream, err = BuildSimpleInboundGRPC(dest, fingerprint, keys, shortID, serviceName, spiderX)
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// BuildSimpleInboundGRPC is the shared REALITY + gRPC stream
// builder for VLESS (settings carry decryption none). Trojan +
// gRPC + REALITY reuses it through BuildSimpleTrojanGRPC, which
// swaps only the settings.
func BuildSimpleInboundGRPC(dest, fingerprint string, keys RealityKeypair, shortID, serviceName, spiderX string) (settings, stream json.RawMessage, err error) {
	normalized, host, err := NormalizeDest(dest)
	if err != nil {
		return nil, nil, err
	}
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	if err := ValidateSpiderX(spiderX); err != nil {
		return nil, nil, err
	}
	streamObj, err := StreamSettingsFor("grpc", "reality", RealityParams{
		Dest: normalized, ServerNames: []string{host},
		PrivateKey: keys.PrivateKey, PublicKey: keys.PublicKey,
		ShortID: shortID, Fingerprint: fingerprint, SpiderX: spiderX,
	}, TLSSpec{}, TransportParams{GRPCServiceName: serviceName})
	if err != nil {
		return nil, nil, err
	}
	settings = SimpleInboundSettings()
	stream, err = json.Marshal(streamObj)
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// BuildSimpleTrojanGRPC builds Trojan + gRPC + REALITY: the same
// stream as VLESS + gRPC + REALITY, only the settings differ
// (Trojan has no "decryption" field). spiderX is the optional
// REALITY spider path (ADR-023, "" = unset).
func BuildSimpleTrojanGRPC(dest, fingerprint string, keys RealityKeypair, shortID, serviceName, spiderX string) (settings, stream json.RawMessage, err error) {
	if serviceName == "" {
		serviceName = DefaultGRPCServiceName
	}
	if err := ValidateGRPCServiceName(serviceName); err != nil {
		return nil, nil, err
	}
	_, stream, err = BuildSimpleInboundGRPC(dest, fingerprint, keys, shortID, serviceName, spiderX)
	if err != nil {
		return nil, nil, err
	}
	return json.RawMessage(`{"clients":[]}`), stream, nil
}

// BuildSimpleVLESSXHTTP builds VLESS + XHTTP + REALITY or + TLS:
// security selects the layer ("reality" needs dest + keypair,
// "tls" needs nothing — the panel-domain certificate). Path
// defaults to DefaultXHTTPPath, mode to DefaultXHTTPMode.
// spiderX is the optional REALITY spider path (ADR-023, "" =
// unset; only the reality branch uses it).
func BuildSimpleVLESSXHTTP(security, dest, fingerprint string, keys RealityKeypair, shortID, xhttpPath, xhttpMode, xhttpHost, spiderX string) (settings, stream json.RawMessage, err error) {
	if xhttpPath == "" {
		xhttpPath = DefaultXHTTPPath
	}
	if xhttpMode == "" {
		xhttpMode = DefaultXHTTPMode
	}
	if err := ValidateXHTTPPath(xhttpPath); err != nil {
		return nil, nil, err
	}
	if err := ValidateXHTTPMode(xhttpMode); err != nil {
		return nil, nil, err
	}
	settings, err = json.Marshal(map[string]any{"clients": []any{}, "decryption": "none"})
	if err != nil {
		return nil, nil, err
	}
	tp := TransportParams{XHTTPPath: xhttpPath, XHTTPMode: xhttpMode, XHTTPHost: xhttpHost}
	var streamObj map[string]any
	switch security {
	case "reality":
		normalized, host, err := NormalizeDest(dest)
		if err != nil {
			return nil, nil, err
		}
		if fingerprint == "" {
			fingerprint = "chrome"
		}
		if err := ValidateSpiderX(spiderX); err != nil {
			return nil, nil, err
		}
		streamObj, err = StreamSettingsFor("xhttp", "reality", RealityParams{
			Dest: normalized, ServerNames: []string{host},
			PrivateKey: keys.PrivateKey, PublicKey: keys.PublicKey,
			ShortID: shortID, Fingerprint: fingerprint, SpiderX: spiderX,
		}, TLSSpec{}, tp)
		if err != nil {
			return nil, nil, err
		}
	case "tls":
		// The stored stream carries no certificate paths
		// (ADR-014 §4): the desired builder injects them.
		xhttpSettings := map[string]any{"path": xhttpPath, "mode": xhttpMode}
		if xhttpHost != "" {
			xhttpSettings["host"] = xhttpHost
		}
		streamObj = map[string]any{
			"network":  "xhttp",
			"security": "tls",
			"xhttpSettings": xhttpSettings,
			"tlsSettings": map[string]any{
				"serverName": "",
			},
		}
	default:
		return nil, nil, fmt.Errorf("unsupported vless xhttp security %q (only reality and tls)", security)
	}
	stream, err = json.Marshal(streamObj)
	if err != nil {
		return nil, nil, err
	}
	return settings, stream, nil
}

// BuildSimpleVMessTLS builds VMess + TCP + TLS: the settings carry
// only the empty clients template (the cipher stays the server
// default aes-128-gcm); the stream is plain TLS with an empty
// serverName (= panel domain, filled in by the desired builder).
func BuildSimpleVMessTLS() (settings, stream json.RawMessage, err error) {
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
