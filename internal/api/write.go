// Write handlers for the admin API (v0.1): every route here is
// admin-only (RequireAdmin) and every successful write lands an audit
// log (architecture doc §8). Nothing here applies anything to the live
// Xray config — creating or changing an inbound only records the desired
// state with sync_status=pending; the Agent applies it (next step).
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// --- helpers ---

func isNotFound(err error) bool { return errors.Is(err, sql.ErrNoRows) }

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint")
}

func parsePathID(r *http.Request, param string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(param), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid id")
	}
	return id, nil
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		http.Error(w, "bad request: invalid JSON", http.StatusBadRequest)
		return false
	}
	return true
}

// decodeOptionalNotifyFlag reads an optional {"notify_telegram": bool}
// body (v0.3, ADR-035). The reset-traffic / revoke handlers never read
// a body before, so an empty body must stay valid — old clients and
// bare curl calls keep working; only a non-empty, invalid body is a 400.
func decodeOptionalNotifyFlag(w http.ResponseWriter, r *http.Request) (bool, bool) {
	if r.Body == nil {
		return false, true
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false, false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return false, true
	}
	var req struct {
		NotifyTelegram bool `json:"notify_telegram"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		http.Error(w, "bad request: invalid JSON", http.StatusBadRequest)
		return false, false
	}
	return req.NotifyTelegram, true
}

// decodePatchFields decodes a PATCH body into per-field raw JSON so the
// handler can tell "absent" from "explicitly null".
func decodePatchFields(w http.ResponseWriter, r *http.Request) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&fields); err != nil || fields == nil {
		http.Error(w, "bad request: invalid JSON", http.StatusBadRequest)
		return nil, false
	}
	return fields, true
}

// audit records a write operation. The actor is the session user; the
// error is deliberately ignored here (as in handleLogin) so a logging
// failure cannot silently roll back a write that already landed.
func (s *Server) audit(r *http.Request, action, target, detail string) {
	var actorID *int64
	if u := UserFromContext(r.Context()); u != nil {
		actorID = &u.ID
	}
	_ = s.Store.AppendAudit(r.Context(), &core.AuditLog{
		ActorUserID: actorID, Action: action, Target: target, Detail: detail,
	})
}

// newUUIDv4 generates a random RFC 4122 version-4 UUID (no external
// dependency — the skeleton only depends on go-sqlite3 and x/crypto).
func newUUIDv4() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func isValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// --- inbound settings validation (doc §7) ---

type inboundSettingsJSON struct {
	Method   string `json:"method"`
	Password string `json:"password"`
	// Auth is the SOCKS5 settings auth mode ("password").
	Auth string `json:"auth"`
	// Accounts is the SOCKS5 settings accounts template (ADR-019):
	// membership is merged from the clients table, so stored
	// entries are only a shape template.
	Accounts []struct {
		User     string `json:"user"`
		Password string `json:"pass"`
	} `json:"accounts"`
	// Security is the VMess cipher for every client (top-level in the
	// stored template — the per-client cipher in the generated config
	// comes from here, default aes-128-gcm, ADR-014 §2).
	Security string `json:"security"`
	// Version is the Hysteria settings version (2 = Hysteria2).
	Version int `json:"version"`
	Clients []struct {
		ID       string `json:"id"`
		Password string `json:"password"`
		// Auth is the Hysteria2 client credential (Xray's "auth"
		// field, ADR-014 §3). Stored templates leave it empty —
		// membership is merged from the clients table.
		Auth   string `json:"auth"`
		Method string `json:"method"`
		Flow   string `json:"flow"`
	} `json:"clients"`
}

type inboundStreamJSON struct {
	Network  string `json:"network"`
	Security string `json:"security"`
	Reality  struct {
		Dest        string   `json:"dest"`
		ServerNames []string `json:"serverNames"`
		PrivateKey  string   `json:"privateKey"`
		PublicKey   string   `json:"publicKey"`
		ShortID     string   `json:"shortId"`
		Fingerprint string   `json:"fingerprint"`
		// SpiderX is the optional REALITY spider path
		// (realitySettings.spiderX, ADR-023); "" = unset.
		SpiderX string `json:"spiderX"`
	} `json:"realitySettings"`
	// WS is the WebSocket transport block (VMess + WS, ADR-014 §2;
	// VLESS + WS + TLS, ADR-019). Host is the top-level wsSettings
	// host Xray 26.11.9 wants (headers.Host is deprecated there);
	// Headers.Host is still accepted on input, for expert JSON
	// written the old way.
	WS struct {
		Path    string `json:"path"`
		Host    string `json:"host"`
		Headers struct {
			Host string `json:"Host"`
		} `json:"headers"`
	} `json:"wsSettings"`
	// GRPC is the gRPC transport block (VLESS / Trojan + gRPC +
	// REALITY, ADR-019). MultiMode is accepted on input but never
	// emitted by Qiming: the server always runs gun mode.
	GRPC struct {
		ServiceName string `json:"serviceName"`
		MultiMode   bool   `json:"multiMode"`
	} `json:"grpcSettings"`
	// XHTTP is the XHTTP transport block (VLESS + XHTTP + REALITY /
	// TLS, ADR-019). Host is the top-level xhttpSettings host;
	// Headers.Host is still accepted on input.
	XHTTP struct {
		Path    string `json:"path"`
		Mode    string `json:"mode"`
		Host    string `json:"host"`
		Headers struct {
			Host string `json:"Host"`
		} `json:"headers"`
	} `json:"xhttpSettings"`
	// TLS is the TLS block for the TLS-based inbounds (Trojan + TLS,
	// Hysteria2, ADR-014 §4). The stored JSON carries only the
	// serverName (empty means the panel domain) and the ALPN; the
	// certificateFile / keyFile are injected by the desired-config
	// builder from the certificate distribution, never stored.
	TLS struct {
		ServerName string   `json:"serverName"`
		ALPN       []string `json:"alpn"`
	} `json:"tlsSettings"`
}

// validateInbound dispatches to the per-protocol validator (v0.2,
// ADR-009, ADR-014): vless and trojan share the REALITY stream shape
// (trojan also offers + TLS, ADR-014 §4), only the credential differs
// (uuid vs password); shadowsocks has its own settings shape (method
// + server key) and plain TCP; vmess is UUID + TCP/WS; hysteria2 is
// password + TLS over UDP. tlsDomain is the panel domain ("" when
// ACME is off): a TLS inbound requires it — without a certificate
// there is nothing to terminate TLS with, so creation is a 400, not
// a stuck failed inbound. Every other protocol is still rejected
// with a 400. TUIC is rejected here on purpose: Xray-core has no
// TUIC inbound (ADR-014 §5) — admitting it would strand the inbound
// in failed forever.
func validateInbound(protocol string, port int, settingsRaw, streamRaw json.RawMessage, tlsDomain string) error {
	switch protocol {
	case "vless":
		return validateVLESSInbound(port, settingsRaw, streamRaw, tlsDomain)
	case "trojan":
		return validateTrojanInbound(port, settingsRaw, streamRaw, tlsDomain)
	case "shadowsocks":
		return validateSSInbound(port, settingsRaw, streamRaw)
	case "vmess":
		return validateVMessInbound(port, settingsRaw, streamRaw, tlsDomain)
	case "hysteria2":
		return validateHysteria2Inbound(port, settingsRaw, streamRaw, tlsDomain)
	case "socks5":
		return validateSocks5Inbound(port, settingsRaw, streamRaw)
	case "tunnel":
		return validateTunnelInbound(port, settingsRaw, streamRaw)
	default:
		return fmt.Errorf("unsupported protocol %q (only vless, trojan, shadowsocks, vmess, hysteria2, socks5 and tunnel are supported)", protocol)
	}
}

// validateTunnelInbound checks a Tunnel inbound (v0.2, ADR-024):
// the destination lives in settings {address, port, udp?} and the
// stream_settings must be empty — there is no transport, no TLS and
// no REALITY on a raw forwarder, so a non-empty stream document is
// a mistake, not a setting. The self-loop check (destination is
// the tunnel's own listen port on loopback) needs the listen port,
// so it runs here, not in ParseTunnelSettings.
func validateTunnelInbound(port int, settingsRaw, streamRaw json.RawMessage) error {
	var stream map[string]any
	if err := json.Unmarshal(streamRaw, &stream); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	if len(stream) != 0 {
		return fmt.Errorf("stream_settings: a tunnel inbound takes no stream settings (the destination lives in settings)")
	}
	s, err := xrayconf.ParseTunnelSettings(settingsRaw)
	if err != nil {
		return err
	}
	return xrayconf.ValidateTunnelSettings(s.Address, s.Port, port)
}

// validateTLSStream checks the TLS stream block shared by Trojan +
// TLS and Hysteria2 (ADR-014 §4): security must be "tls", the
// serverName — when present — must be the panel domain (custom
// domains are not supported yet: the certificate distribution only
// knows the panel domain), and the ALPN, when present, must be
// ["h3"] for Hysteria2 (Trojan takes the Xray defaults). The
// certificate paths are NOT stored: the desired-config builder
// injects them from the distribution, so a hand-written
// certificateFile in the stream is rejected — it would point at a
// file the distribution does not manage.
func validateTLSStream(stream inboundStreamJSON, tlsDomain, wantNetwork string, wantALPN []string) error {
	if stream.Network != "" && stream.Network != wantNetwork {
		return fmt.Errorf("stream_settings.network: unsupported network %q (only %s is supported)", stream.Network, wantNetwork)
	}
	if stream.Security != "tls" {
		return fmt.Errorf("stream_settings.security: unsupported security %q (only tls is supported here)", stream.Security)
	}
	if tlsDomain == "" {
		return fmt.Errorf("TLS inbound requires ACME: no panel-domain certificate is available (enable ACME first)")
	}
	if stream.TLS.ServerName != "" && stream.TLS.ServerName != tlsDomain {
		return fmt.Errorf("stream_settings.tlsSettings.serverName: only the panel domain %q is supported (custom domains are not supported yet)", tlsDomain)
	}
	if len(wantALPN) > 0 {
		if len(stream.TLS.ALPN) == 0 {
			return fmt.Errorf("stream_settings.tlsSettings.alpn must be %v", wantALPN)
		}
		for i, a := range stream.TLS.ALPN {
			if i >= len(wantALPN) || a != wantALPN[i] {
				return fmt.Errorf("stream_settings.tlsSettings.alpn must be %v", wantALPN)
			}
		}
	}
	return nil
}

// transportParams reads the transport fields out of a parsed
// stream_settings document. WS / XHTTP hosts accept both the
// top-level field (what Qiming's generators emit) and the legacy
// headers.Host form (what an expert may hand-write).
func transportParams(stream inboundStreamJSON) xrayconf.TransportParams {
	wsHost := stream.WS.Host
	if wsHost == "" {
		wsHost = stream.WS.Headers.Host
	}
	xhttpHost := stream.XHTTP.Host
	if xhttpHost == "" {
		xhttpHost = stream.XHTTP.Headers.Host
	}
	return xrayconf.TransportParams{
		WSPath:          stream.WS.Path,
		WSHost:          wsHost,
		GRPCServiceName: stream.GRPC.ServiceName,
		XHTTPPath:       stream.XHTTP.Path,
		XHTTPMode:       stream.XHTTP.Mode,
		XHTTPHost:       xhttpHost,
	}
}

// validateVMessInbound checks a VMess inbound: the settings clients
// are only a template (membership is merged from the clients table),
// so a stored entry just needs a valid uuid when present; the
// top-level security, when present, must be a supported cipher. The
// stream is TCP or WS plain (WS carries path + Host header), or TCP
// + TLS (ADR-019: panel-domain certificate, same gate as Trojan +
// TLS); WS + TLS is not offered.
func validateVMessInbound(port int, settingsRaw, streamRaw json.RawMessage, tlsDomain string) error {
	if len(bytes.TrimSpace(settingsRaw)) == 0 || bytes.TrimSpace(settingsRaw)[0] != '{' {
		return fmt.Errorf("settings must be a JSON object")
	}
	var settings inboundSettingsJSON
	if err := json.Unmarshal(settingsRaw, &settings); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	if settings.Security != "" {
		if err := xrayconf.ValidateVMessCipher(settings.Security); err != nil {
			return fmt.Errorf("settings.security: %w", err)
		}
	}
	for _, c := range settings.Clients {
		if c.ID != "" && !isValidUUID(c.ID) {
			return fmt.Errorf("settings.clients: invalid uuid %q", c.ID)
		}
	}
	if len(bytes.TrimSpace(streamRaw)) == 0 || bytes.TrimSpace(streamRaw)[0] != '{' {
		return fmt.Errorf("stream_settings must be a JSON object")
	}
	var stream inboundStreamJSON
	if err := json.Unmarshal(streamRaw, &stream); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	network := stream.Network
	if network == "" {
		network = "tcp"
	}
	if network != "tcp" && network != "ws" {
		return fmt.Errorf("stream_settings.network: unsupported network %q (only tcp and ws are supported)", stream.Network)
	}
	security := stream.Security
	if security == "none" {
		security = ""
	}
	if security != "" && security != "tls" {
		return fmt.Errorf("stream_settings.security: unsupported security %q (vmess only supports tcp/ws plain or tcp+tls)", stream.Security)
	}
	if security == "tls" {
		if network != "tcp" {
			return fmt.Errorf("stream_settings.security: vmess+tls is only offered over tcp, not %s", network)
		}
		if err := validateTLSStream(stream, tlsDomain, "tcp", nil); err != nil {
			return err
		}
	}
	sampleUUID, err := newUUIDv4()
	if err != nil {
		return err
	}
	spec := xrayconf.VMessSpec{
		Port:    port,
		Clients: []xrayconf.VMessClientEntry{{ID: sampleUUID}},
		Network: network, WSPath: stream.WS.Path, WSHost: transportParams(stream).WSHost,
		Cipher: settings.Security, Security: security,
	}
	if security == "tls" {
		domain := stream.TLS.ServerName
		if domain == "" {
			domain = tlsDomain
		}
		spec.TLS = xrayconf.TLSSpec{
			ServerName: domain,
			CertFile:   "certs/" + domain + ".crt",
			KeyFile:    "certs/" + domain + ".key",
		}
	}
	cfg, err := xrayconf.GenerateVMess(spec)
	if err != nil {
		return err
	}
	return xrayconf.ValidateStructural(cfg)
}

// validateSocks5Inbound checks a SOCKS5 inbound (ADR-019): the
// settings carry auth "password" and an accounts template (stored
// entries just need a non-empty user/pass when present — membership
// is merged from the clients table); the stream is plain TCP.
func validateSocks5Inbound(port int, settingsRaw, streamRaw json.RawMessage) error {
	if len(bytes.TrimSpace(settingsRaw)) == 0 || bytes.TrimSpace(settingsRaw)[0] != '{' {
		return fmt.Errorf("settings must be a JSON object")
	}
	var settings inboundSettingsJSON
	if err := json.Unmarshal(settingsRaw, &settings); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	if settings.Auth != "" && settings.Auth != "password" {
		return fmt.Errorf("settings.auth: unsupported auth %q (only password is supported)", settings.Auth)
	}
	for _, a := range settings.Accounts {
		if a.User == "" || a.Password == "" {
			return fmt.Errorf("settings.accounts: socks account user and pass are required")
		}
	}
	if len(bytes.TrimSpace(streamRaw)) == 0 || bytes.TrimSpace(streamRaw)[0] != '{' {
		return fmt.Errorf("stream_settings must be a JSON object")
	}
	var stream inboundStreamJSON
	if err := json.Unmarshal(streamRaw, &stream); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	if stream.Network != "" && stream.Network != "tcp" {
		return fmt.Errorf("stream_settings.network: unsupported network %q (only tcp is supported)", stream.Network)
	}
	if stream.Security != "" && stream.Security != "none" {
		return fmt.Errorf("stream_settings.security: unsupported security %q (socks5 uses plain tcp)", stream.Security)
	}
	cfg, err := xrayconf.GenerateSocks(xrayconf.SocksSpec{
		Port:     port,
		Accounts: []xrayconf.SocksAccount{{User: "test-user", Password: "TestSocksPassword22"}},
	})
	if err != nil {
		return err
	}
	return xrayconf.ValidateStructural(cfg)
}

// validateHysteria2Inbound checks a Hysteria2 inbound: the settings
// carry only the empty clients template (the password credential is
// merged from the clients table) and must not claim a version other
// than 2; the stream is TLS over the "hysteria" network with alpn
// h3 (ADR-014 §3). The certificate comes from the distribution —
// see validateTLSStream.
func validateHysteria2Inbound(port int, settingsRaw, streamRaw json.RawMessage, tlsDomain string) error {
	if len(bytes.TrimSpace(settingsRaw)) == 0 || bytes.TrimSpace(settingsRaw)[0] != '{' {
		return fmt.Errorf("settings must be a JSON object")
	}
	var settings inboundSettingsJSON
	if err := json.Unmarshal(settingsRaw, &settings); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	if settings.Version != 0 && settings.Version != 2 {
		return fmt.Errorf("settings.version: unsupported hysteria version %d (only 2, Hysteria2, is supported)", settings.Version)
	}
	if len(bytes.TrimSpace(streamRaw)) == 0 || bytes.TrimSpace(streamRaw)[0] != '{' {
		return fmt.Errorf("stream_settings must be a JSON object")
	}
	var stream inboundStreamJSON
	if err := json.Unmarshal(streamRaw, &stream); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	if err := validateTLSStream(stream, tlsDomain, "hysteria", []string{"h3"}); err != nil {
		return err
	}
	samplePassword, err := xrayconf.GeneratePassword(22)
	if err != nil {
		return err
	}
	domain := stream.TLS.ServerName
	if domain == "" {
		domain = tlsDomain
	}
	cfg, err := xrayconf.GenerateHysteria2(xrayconf.Hysteria2Spec{
		Port:    port,
		Clients: []xrayconf.Hysteria2ClientEntry{{Password: samplePassword}},
		TLS: xrayconf.TLSSpec{
			ServerName: domain,
			CertFile:   "certs/" + domain + ".crt",
			KeyFile:    "certs/" + domain + ".key",
		},
	})
	if err != nil {
		return err
	}
	return xrayconf.ValidateStructural(cfg)
}

// validateTrojanInbound checks a Trojan inbound: REALITY (the
// v0.2 default, ADR-009) or TLS (v0.2 P1, ADR-014 §4). The stream is
// validated exactly like VLESS for reality (dest, serverNames,
// keypair, shortId, fingerprint); for TLS the stream is validated
// by validateTLSStream (panel domain, no stored cert paths). The
// settings clients are only a template (membership is merged from
// the clients table), so a stored entry just needs a non-empty
// password when present.
// validateTrojanInbound checks a Trojan inbound (ADR-009, ADR-014,
// ADR-019): TCP+REALITY (the v0.2 default), TCP+TLS (panel-domain
// certificate), or gRPC+REALITY. The stream is validated exactly
// like VLESS for reality (dest, serverNames, keypair, shortId,
// fingerprint, plus the gRPC serviceName); for TLS the stream is
// validated by validateTLSStream (panel domain, no stored cert
// paths). The settings clients are only a template (membership is
// merged from the clients table), so a stored entry just needs a
// non-empty password when present.
func validateTrojanInbound(port int, settingsRaw, streamRaw json.RawMessage, tlsDomain string) error {
	if len(bytes.TrimSpace(settingsRaw)) == 0 || bytes.TrimSpace(settingsRaw)[0] != '{' {
		return fmt.Errorf("settings must be a JSON object")
	}
	var settings inboundSettingsJSON
	if err := json.Unmarshal(settingsRaw, &settings); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	for _, c := range settings.Clients {
		if c.Password == "" {
			return fmt.Errorf("settings.clients: trojan client password is required")
		}
	}
	if len(bytes.TrimSpace(streamRaw)) == 0 || bytes.TrimSpace(streamRaw)[0] != '{' {
		return fmt.Errorf("stream_settings must be a JSON object")
	}
	var stream inboundStreamJSON
	if err := json.Unmarshal(streamRaw, &stream); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	network := stream.Network
	if network == "" {
		network = "tcp"
	}
	if !xrayconf.LegalStreamCombo("trojan", network, stream.Security) {
		return fmt.Errorf("stream_settings: unsupported trojan combination %s+%s (only tcp+reality, tcp+tls, grpc+reality)", network, stream.Security)
	}
	tp := transportParams(stream)
	if err := xrayconf.ValidateTransportParams(network, tp); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	samplePassword, err := xrayconf.GeneratePassword(22)
	if err != nil {
		return err
	}
	if stream.Security == "tls" {
		if err := validateTLSStream(stream, tlsDomain, "tcp", nil); err != nil {
			return err
		}
		domain := stream.TLS.ServerName
		if domain == "" {
			domain = tlsDomain
		}
		cfg, err := xrayconf.GenerateTrojanTLS(xrayconf.TrojanTLSSpec{
			Port:    port,
			Clients: []xrayconf.TrojanClientEntry{{Password: samplePassword}},
			TLS: xrayconf.TLSSpec{
				ServerName: domain,
				CertFile:   "certs/" + domain + ".crt",
				KeyFile:    "certs/" + domain + ".key",
			},
		})
		if err != nil {
			return err
		}
		return xrayconf.ValidateStructural(cfg)
	}
	r := stream.Reality
	if r.Dest == "" {
		return fmt.Errorf("stream_settings.realitySettings.dest is required")
	}
	if len(r.ServerNames) == 0 || r.ServerNames[0] == "" {
		return fmt.Errorf("stream_settings.realitySettings.serverNames must not be empty")
	}
	if r.PrivateKey == "" || r.PublicKey == "" {
		return fmt.Errorf("stream_settings.realitySettings requires a REALITY key pair (generate with `xray x25519`)")
	}
	if r.ShortID == "" {
		return fmt.Errorf("stream_settings.realitySettings.shortId is required (xray requires a non-empty shortIds list)")
	}
	if err := xrayconf.ValidateSpiderX(r.SpiderX); err != nil {
		return fmt.Errorf("stream_settings.realitySettings.spiderX: %w", err)
	}
	fingerprint := r.Fingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	cfg, err := xrayconf.GenerateTrojanStream(xrayconf.TrojanStreamSpec{
		Port:    port,
		Clients: []xrayconf.TrojanClientEntry{{Password: samplePassword}},
		Network: network, Security: "reality", Transport: tp,
		Reality: xrayconf.RealityParams{
			Dest: r.Dest, ServerNames: r.ServerNames, PrivateKey: r.PrivateKey,
			PublicKey: r.PublicKey, ShortID: r.ShortID, Fingerprint: fingerprint,
			SpiderX: r.SpiderX,
		},
	})
	if err != nil {
		return err
	}
	return xrayconf.ValidateStructural(cfg)
}

// validateSSInbound checks a Shadowsocks inbound: settings.method
// must be one of the six supported methods (ADR-009 §3); SS2022
// needs a top-level password of the exact key length and per-client
// methods must be empty; legacy methods need no top-level password
// and stored clients must carry the inbound's method. The stream is
// plain TCP — any security setting is rejected.
func validateSSInbound(port int, settingsRaw, streamRaw json.RawMessage) error {
	if len(bytes.TrimSpace(settingsRaw)) == 0 || bytes.TrimSpace(settingsRaw)[0] != '{' {
		return fmt.Errorf("settings must be a JSON object")
	}
	var settings inboundSettingsJSON
	if err := json.Unmarshal(settingsRaw, &settings); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	if err := xrayconf.ValidateSSMethod(settings.Method); err != nil {
		return fmt.Errorf("settings.method: %w", err)
	}
	is2022 := xrayconf.IsSS2022Method(settings.Method)
	if is2022 {
		if settings.Password == "" {
			return fmt.Errorf("settings.password is required for ss2022 (the server key)")
		}
		if err := xrayconf.SS2022KeyLen(settings.Method, settings.Password); err != nil {
			return fmt.Errorf("settings.password: %w", err)
		}
	}
	for _, c := range settings.Clients {
		if c.Password == "" {
			return fmt.Errorf("settings.clients: shadowsocks client password is required")
		}
		if is2022 {
			if c.Method != "" {
				return fmt.Errorf("settings.clients: ss2022 clients must have an empty method")
			}
			if err := xrayconf.SS2022KeyLen(settings.Method, c.Password); err != nil {
				return fmt.Errorf("settings.clients: %w", err)
			}
		} else if c.Method != "" && c.Method != settings.Method {
			return fmt.Errorf("settings.clients: client method %q does not match inbound method %q", c.Method, settings.Method)
		}
	}
	if len(bytes.TrimSpace(streamRaw)) == 0 || bytes.TrimSpace(streamRaw)[0] != '{' {
		return fmt.Errorf("stream_settings must be a JSON object")
	}
	var stream inboundStreamJSON
	if err := json.Unmarshal(streamRaw, &stream); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	if stream.Network != "" && stream.Network != "tcp" {
		return fmt.Errorf("stream_settings.network: unsupported network %q (only tcp is supported)", stream.Network)
	}
	if stream.Security != "" && stream.Security != "none" {
		return fmt.Errorf("stream_settings.security: unsupported security %q (shadowsocks uses plain tcp)", stream.Security)
	}
	samplePassword, err := xrayconf.GeneratePassword(22)
	if err != nil {
		return err
	}
	sample := xrayconf.ShadowsocksSpec{
		Port: port, Method: settings.Method, Password: settings.Password,
	}
	if is2022 {
		key, err := xrayconf.GenerateSS2022Key(settings.Method)
		if err != nil {
			return err
		}
		sample.Clients = []xrayconf.SSClientEntry{{Password: key}}
	} else {
		sample.Clients = []xrayconf.SSClientEntry{{Password: samplePassword, Method: settings.Method}}
	}
	cfg, err := xrayconf.GenerateShadowsocks(sample)
	if err != nil {
		return err
	}
	return xrayconf.ValidateStructural(cfg)
}

// validateVLESSInbound checks the settings / stream_settings JSON of a
// v0.1 inbound and builds the desired Xray config for structural
// validation. It never writes anything: on error the caller must not
// persist the inbound. The UUID used to build the sample config is
// generated fresh and discarded — the stored settings are untouched.
// v0.1 only accepts VLESS + REALITY over TCP with Vision flow.
// validateVLESSInbound checks the settings / stream_settings JSON of a
// VLESS inbound and builds the desired Xray config for structural
// validation. It never writes anything: on error the caller must not
// persist the inbound. The UUID used to build the sample config is
// generated fresh and discarded — the stored settings are untouched.
// Offered combinations (ADR-019): TCP+REALITY with Vision flow,
// WS+TLS, gRPC+REALITY, XHTTP+REALITY, XHTTP+TLS. A stored Vision
// flow is only valid for TCP+REALITY — any other combination carrying
// one is rejected (the desired builder strips it when the template
// was written for TCP).
func validateVLESSInbound(port int, settingsRaw, streamRaw json.RawMessage, tlsDomain string) error {
	if len(bytes.TrimSpace(settingsRaw)) == 0 || bytes.TrimSpace(settingsRaw)[0] != '{' {
		return fmt.Errorf("settings must be a JSON object")
	}
	var settings inboundSettingsJSON
	if err := json.Unmarshal(settingsRaw, &settings); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	for _, c := range settings.Clients {
		if !isValidUUID(c.ID) {
			return fmt.Errorf("settings.clients: invalid uuid %q", c.ID)
		}
		if c.Flow != "" && c.Flow != "xtls-rprx-vision" {
			return fmt.Errorf("settings.clients: unsupported flow %q (only xtls-rprx-vision is supported)", c.Flow)
		}
	}
	if len(bytes.TrimSpace(streamRaw)) == 0 || bytes.TrimSpace(streamRaw)[0] != '{' {
		return fmt.Errorf("stream_settings must be a JSON object")
	}
	var stream inboundStreamJSON
	if err := json.Unmarshal(streamRaw, &stream); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	network := stream.Network
	if network == "" {
		network = "tcp"
	}
	if !xrayconf.LegalStreamCombo("vless", network, stream.Security) {
		return fmt.Errorf("stream_settings: unsupported vless combination %s+%s (only tcp+reality, ws+tls, grpc+reality, xhttp+reality, xhttp+tls)", network, stream.Security)
	}
	tp := transportParams(stream)
	if err := xrayconf.ValidateTransportParams(network, tp); err != nil {
		return fmt.Errorf("stream_settings: %w", err)
	}
	isTCPReality := network == "tcp" && stream.Security == "reality"
	for _, c := range settings.Clients {
		if c.Flow != "" && !isTCPReality {
			return fmt.Errorf("settings.clients: flow %q does not apply to vless %s+%s (vision only runs over tcp+reality)", c.Flow, network, stream.Security)
		}
	}
	sampleUUID, err := newUUIDv4()
	if err != nil {
		return err
	}
	flow := ""
	if isTCPReality {
		flow = "xtls-rprx-vision"
	}
	spec := xrayconf.VLESSStreamSpec{
		Port:    port,
		Clients: []xrayconf.ClientEntry{{ID: sampleUUID, Flow: flow}},
		Network: network, Security: stream.Security, Transport: tp,
	}
	if stream.Security == "tls" {
		if err := validateTLSStream(stream, tlsDomain, network, nil); err != nil {
			return err
		}
		domain := stream.TLS.ServerName
		if domain == "" {
			domain = tlsDomain
		}
		spec.TLS = xrayconf.TLSSpec{
			ServerName: domain,
			CertFile:   "certs/" + domain + ".crt",
			KeyFile:    "certs/" + domain + ".key",
		}
	} else {
		r := stream.Reality
		if r.Dest == "" {
			return fmt.Errorf("stream_settings.realitySettings.dest is required")
		}
		if len(r.ServerNames) == 0 || r.ServerNames[0] == "" {
			return fmt.Errorf("stream_settings.realitySettings.serverNames must not be empty")
		}
		if r.PrivateKey == "" || r.PublicKey == "" {
			return fmt.Errorf("stream_settings.realitySettings requires a REALITY key pair (generate with `xray x25519`)")
		}
		if r.ShortID == "" {
			return fmt.Errorf("stream_settings.realitySettings.shortId is required (xray requires a non-empty shortIds list)")
		}
		if err := xrayconf.ValidateSpiderX(r.SpiderX); err != nil {
			return fmt.Errorf("stream_settings.realitySettings.spiderX: %w", err)
		}
		fingerprint := r.Fingerprint
		if fingerprint == "" {
			fingerprint = "chrome"
		}
		spec.Reality = xrayconf.RealityParams{
			Dest: r.Dest, ServerNames: r.ServerNames, PrivateKey: r.PrivateKey,
			PublicKey: r.PublicKey, ShortID: r.ShortID, Fingerprint: fingerprint,
			SpiderX: r.SpiderX,
		}
	}
	cfg, err := xrayconf.GenerateVLESSStream(spec)
	if err != nil {
		return err
	}
	return xrayconf.ValidateStructural(cfg)
}

// --- users ---

type createUserRequest struct {
	Username          string     `json:"username"`
	Password          string     `json:"password"`
	Role              string     `json:"role"`
	Status            string     `json:"status"`
	PlanID            *int64     `json:"plan_id"`
	ExpiresAt         *time.Time `json:"expires_at"`
	TrafficLimitBytes int64      `json:"traffic_limit_bytes"`
	TrafficResetDay   int        `json:"traffic_reset_day"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Username) > 64 {
		http.Error(w, "username is required (max 64 chars)", http.StatusBadRequest)
		return
	}
	if len(req.Password) < 8 {
		http.Error(w, "password must be at least 8 characters", http.StatusBadRequest)
		return
	}
	role := core.Role(req.Role)
	if role == "" {
		role = core.RoleUser
	}
	if role != core.RoleAdmin && role != core.RoleUser {
		http.Error(w, "role must be admin or user", http.StatusBadRequest)
		return
	}
	status := core.Status(req.Status)
	if status == "" {
		status = core.StatusActive
	}
	if status != core.StatusActive && status != core.StatusDisabled && status != core.StatusExpired {
		http.Error(w, "status must be active, disabled or expired", http.StatusBadRequest)
		return
	}
	if req.TrafficLimitBytes < 0 {
		http.Error(w, "traffic_limit_bytes must be >= 0", http.StatusBadRequest)
		return
	}
	resetDay := req.TrafficResetDay
	if resetDay == 0 {
		resetDay = 1
	}
	if resetDay < 1 || resetDay > 31 {
		http.Error(w, "traffic_reset_day must be 1-31", http.StatusBadRequest)
		return
	}
	var planID *int64
	if req.PlanID != nil && *req.PlanID != 0 {
		if _, err := s.Store.GetPlanByID(r.Context(), *req.PlanID); err != nil {
			http.Error(w, "plan not found", http.StatusBadRequest)
			return
		}
		planID = req.PlanID
	}
	if _, err := s.Store.GetUserByUsername(r.Context(), req.Username); err == nil {
		http.Error(w, "username already exists", http.StatusConflict)
		return
	} else if !isNotFound(err) {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u := &core.User{
		Username: req.Username, PasswordHash: hash, Role: role, Status: status,
		PlanID: planID, ExpiresAt: req.ExpiresAt,
		TrafficLimitBytes: req.TrafficLimitBytes, TrafficResetDay: resetDay,
	}
	if err := s.Store.CreateUser(r.Context(), u); err != nil {
		if isUniqueViolation(err) {
			http.Error(w, "username already exists", http.StatusConflict)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "user.create", u.Username, fmt.Sprintf("role=%s status=%s", u.Role, u.Status))
	writeJSON(w, http.StatusCreated, u)
}

// --- plans ---

type createPlanRequest struct {
	Name              string `json:"name"`
	TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
	DurationDays      int    `json:"duration_days"`
	NodeGroupID       *int64 `json:"node_group_id"`
	PriceNote         string `json:"price_note"`
	// Billing (ADR-025): direction rate (1 or 2, default 1),
	// fallback plan for expiry downgrade, grace days (default 0).
	DirectionMultiplier *float64 `json:"direction_multiplier"`
	FallbackPlanID      *int64   `json:"fallback_plan_id"`
	GraceDays           int      `json:"grace_days"`
}

func (s *Server) handleCreatePlan(w http.ResponseWriter, r *http.Request) {
	var req createPlanRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	if req.TrafficLimitBytes < 0 {
		http.Error(w, "traffic_limit_bytes must be >= 0", http.StatusBadRequest)
		return
	}
	if req.DurationDays == 0 {
		req.DurationDays = 30
	}
	if req.DurationDays < 0 {
		http.Error(w, "duration_days must be >= 0", http.StatusBadRequest)
		return
	}
	direction := 1.0
	if req.DirectionMultiplier != nil {
		direction = *req.DirectionMultiplier
	}
	if !core.ValidateDirectionMultiplier(direction) {
		http.Error(w, "direction_multiplier must be 1 or 2", http.StatusBadRequest)
		return
	}
	if req.GraceDays < 0 {
		http.Error(w, "grace_days must be >= 0", http.StatusBadRequest)
		return
	}
	var fallbackID *int64
	if req.FallbackPlanID != nil && *req.FallbackPlanID != 0 {
		if _, err := s.Store.GetPlanByID(r.Context(), *req.FallbackPlanID); err != nil {
			http.Error(w, "fallback plan not found", http.StatusBadRequest)
			return
		}
		fallbackID = req.FallbackPlanID
	}
	p := &core.Plan{
		Name: req.Name, TrafficLimitBytes: req.TrafficLimitBytes,
		DurationDays: req.DurationDays, NodeGroupID: req.NodeGroupID, PriceNote: req.PriceNote,
		DirectionMultiplier: direction, FallbackPlanID: fallbackID, GraceDays: req.GraceDays,
	}
	if err := s.Store.CreatePlan(r.Context(), p); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "plan.create", p.Name, fmt.Sprintf("duration_days=%d", p.DurationDays))
	writeJSON(w, http.StatusCreated, p)
}

// validateFallbackChain rejects a fallback that would cycle back to
// the plan itself (directly or through other plans' fallbacks): a
// cycle would let an expired user downgrade in circles instead of
// ever expiring. planID is 0 when the plan does not exist yet
// (create: a cycle is impossible, only existence is checked by the
// caller).
func (s *Server) validateFallbackChain(ctx context.Context, planID, fallbackID int64) error {
	seen := map[int64]bool{}
	for cur := fallbackID; cur != 0; {
		if cur == planID {
			return fmt.Errorf("fallback_plan_id would create a downgrade cycle")
		}
		if seen[cur] {
			return fmt.Errorf("fallback_plan_id would create a downgrade cycle")
		}
		seen[cur] = true
		p, err := s.Store.GetPlanByID(ctx, cur)
		if err != nil || p == nil || p.FallbackPlanID == nil {
			return nil
		}
		cur = *p.FallbackPlanID
	}
	return nil
}

// GET /api/v1/admin/plans/{id} — one plan.
func (s *Server) handleGetPlan(w http.ResponseWriter, r *http.Request) {
	planID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	p, err := s.Store.GetPlanByID(r.Context(), planID)
	if err != nil {
		http.Error(w, "plan not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// PATCH /api/v1/admin/plans/{id} — name / traffic_limit_bytes /
// duration_days / node_group_id (null clears) / price_note /
// direction_multiplier / fallback_plan_id (null clears) / grace_days /
// template_id (null clears; v0.3, ADR-033).
// Changing a plan does not touch the users on it: their quota and
// expiry were copied onto the user row at creation, so a plan edit
// only affects users bound afterwards. The one exception is the
// downgrade chain: a user already downgraded keeps its saved
// original plan id, and a renewal restores that plan (see
// handlePatchUser) — deleting or re-pointing the original plan does
// not rewrite the saved id, it only affects future downgrades.
func (s *Server) handlePatchPlan(w http.ResponseWriter, r *http.Request) {
	planID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	p, err := s.Store.GetPlanByID(r.Context(), planID)
	if err != nil {
		http.Error(w, "plan not found", http.StatusNotFound)
		return
	}
	fields, ok := decodePatchFields(w, r)
	if !ok {
		return
	}
	var changed []string
	for k, raw := range fields {
		switch k {
		case "name":
			var v string
			if err := json.Unmarshal(raw, &v); err != nil || strings.TrimSpace(v) == "" {
				http.Error(w, "name must be a non-empty string", http.StatusBadRequest)
				return
			}
			p.Name = strings.TrimSpace(v)
			changed = append(changed, "name")
		case "traffic_limit_bytes":
			var v int64
			if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
				http.Error(w, "traffic_limit_bytes must be >= 0", http.StatusBadRequest)
				return
			}
			p.TrafficLimitBytes = v
			changed = append(changed, "traffic_limit_bytes")
		case "duration_days":
			var v int
			if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
				http.Error(w, "duration_days must be >= 0", http.StatusBadRequest)
				return
			}
			p.DurationDays = v
			changed = append(changed, "duration_days")
		case "node_group_id":
			if string(raw) == "null" {
				p.NodeGroupID = nil
			} else {
				var v int64
				if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
					http.Error(w, "node_group_id must be a non-negative integer or null", http.StatusBadRequest)
					return
				}
				if v == 0 {
					p.NodeGroupID = nil
				} else {
					p.NodeGroupID = &v
				}
			}
			changed = append(changed, "node_group_id")
		case "price_note":
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "price_note must be a string", http.StatusBadRequest)
				return
			}
			p.PriceNote = v
			changed = append(changed, "price_note")
		case "direction_multiplier":
			var v float64
			if err := json.Unmarshal(raw, &v); err != nil || !core.ValidateDirectionMultiplier(v) {
				http.Error(w, "direction_multiplier must be 1 or 2", http.StatusBadRequest)
				return
			}
			p.DirectionMultiplier = v
			changed = append(changed, "direction_multiplier")
		case "fallback_plan_id":
			if string(raw) == "null" {
				p.FallbackPlanID = nil
			} else {
				var v int64
				if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
					http.Error(w, "fallback_plan_id must be a non-negative integer or null", http.StatusBadRequest)
					return
				}
				if v == 0 {
					p.FallbackPlanID = nil
				} else {
					if v == planID {
						http.Error(w, "fallback_plan_id cannot be the plan itself", http.StatusBadRequest)
						return
					}
					if _, err := s.Store.GetPlanByID(r.Context(), v); err != nil {
						http.Error(w, "fallback plan not found", http.StatusBadRequest)
						return
					}
					if err := s.validateFallbackChain(r.Context(), planID, v); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					p.FallbackPlanID = &v
				}
			}
			changed = append(changed, "fallback_plan_id")
		case "template_id":
			// V3 subscription template (v0.3, ADR-033): null clears
			// the binding; a non-existent template is a 400.
			if string(raw) == "null" {
				p.TemplateID = nil
			} else {
				var v int64
				if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
					http.Error(w, "template_id must be a non-negative integer or null", http.StatusBadRequest)
					return
				}
				if v == 0 {
					p.TemplateID = nil
				} else {
					if _, err := s.Store.GetSubTemplateByID(r.Context(), v); err != nil {
						http.Error(w, "订阅模板不存在", http.StatusBadRequest)
						return
					}
					p.TemplateID = &v
				}
			}
			changed = append(changed, "template_id")
		case "grace_days":
			var v int
			if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
				http.Error(w, "grace_days must be >= 0", http.StatusBadRequest)
				return
			}
			p.GraceDays = v
			changed = append(changed, "grace_days")
		default:
			http.Error(w, "unknown field "+k, http.StatusBadRequest)
			return
		}
	}
	if len(changed) == 0 {
		writeJSON(w, http.StatusOK, p)
		return
	}
	if err := s.Store.UpdatePlan(r.Context(), p); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "plan.update", p.Name, "changed: "+strings.Join(changed, ","))
	writeJSON(w, http.StatusOK, p)
}

// DELETE /api/v1/admin/plans/{id} — physical delete, but only when
// no user still references the plan (otherwise 409: rebind or delete
// those users first), no other plan names it as its fallback, and no
// downgraded user still has it saved as its original plan (a delete
// would strand the renewal-restore). Unlike users and inbounds, a
// plan has no soft-delete — it is a template, not a serving resource.
func (s *Server) handleDeletePlan(w http.ResponseWriter, r *http.Request) {
	planID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	p, err := s.Store.GetPlanByID(r.Context(), planID)
	if err != nil {
		http.Error(w, "plan not found", http.StatusNotFound)
		return
	}
	users, err := s.Store.ListUsers(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	for _, u := range users {
		if u.PlanID != nil && *u.PlanID == planID {
			http.Error(w, fmt.Sprintf("plan is still used by user %s", u.Username), http.StatusConflict)
			return
		}
		if u.OriginalPlanID != nil && *u.OriginalPlanID == planID {
			http.Error(w, fmt.Sprintf("plan is still the saved original plan of downgraded user %s", u.Username), http.StatusConflict)
			return
		}
	}
	plans, err := s.Store.ListPlans(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	for _, other := range plans {
		if other.FallbackPlanID != nil && *other.FallbackPlanID == planID {
			http.Error(w, fmt.Sprintf("plan is still the fallback plan of %s", other.Name), http.StatusConflict)
			return
		}
	}
	if err := s.Store.DeletePlan(r.Context(), planID); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "plan.delete", p.Name, fmt.Sprintf("plan:%d", planID))
	writeJSON(w, http.StatusOK, map[string]any{"id": planID, "deleted": true})
}

// --- inbounds ---

type createInboundRequest struct {
	ServerID       int64           `json:"server_id"`
	Protocol       string          `json:"protocol"`
	Port           int             `json:"port"`
	Settings       json.RawMessage `json:"settings"`
	StreamSettings json.RawMessage `json:"stream_settings"`
	Name           string          `json:"name"`
	GroupID        *int64          `json:"group_id"`
	Sort           int             `json:"sort"`
	// Group is the free-text group label (migration 012, ADR-015):
	// "" = ungrouped. Display metadata only — it never affects the
	// desired config.
	Group string `json:"group"`
	// BillingMultiplier is the inbound's node rate (ADR-025):
	// 0.1–100, default 1.0 when omitted. Billing metadata only —
	// it never affects the desired config.
	BillingMultiplier *float64 `json:"billing_multiplier"`
}

// portInUse reports whether an enabled inbound already listens on the
// port on this server — or the port is one of the Master's own listen
// ports on the local server (ADR-011). A disabled inbound does not
// reserve its port — the desired config only ever contains enabled
// inbounds. Every place that hands out or accepts a port goes through
// here (suggestPort, port-check, create, PATCH), so one check covers
// the whole path: a reserved port can neither be suggested nor
// created, even by a direct API call that bypasses the form.
func (s *Server) portInUse(ctx context.Context, serverID int64, port int, excludeID int64) (bool, error) {
	inbounds, err := s.Store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		return false, err
	}
	for _, in := range inbounds {
		if in.ID != excludeID && in.Enabled && in.Port == port {
			return true, nil
		}
	}
	if _, ok := s.reservedPortReason(ctx, serverID, port); ok {
		return true, nil
	}
	return false, nil
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	var req createInboundRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	serverID := req.ServerID
	if serverID == 0 {
		serverID = 1 // v0.1 single-machine: the local server.
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusBadRequest)
		return
	}
	protocol := req.Protocol
	if protocol == "" {
		protocol = "vless"
	}
	if protocol != "vless" && protocol != "trojan" && protocol != "shadowsocks" && protocol != "vmess" && protocol != "hysteria2" && protocol != "socks5" && protocol != "tunnel" {
		http.Error(w, "unsupported protocol "+protocol+": only vless, trojan, shadowsocks, vmess, hysteria2, socks5 and tunnel are supported", http.StatusBadRequest)
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		http.Error(w, "port must be 1-65535", http.StatusBadRequest)
		return
	}
	if req.Settings == nil || req.StreamSettings == nil {
		http.Error(w, "settings and stream_settings are required", http.StatusBadRequest)
		return
	}
	// Build the desired config and structurally validate it BEFORE
	// anything is persisted (doc §7/§8): a bad config never lands.
	if err := validateInbound(protocol, req.Port, req.Settings, req.StreamSettings, s.panelTLSDomain()); err != nil {
		http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
		return
	}
	group, err := validateGroupName(req.Group)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	billingMult := 1.0
	if req.BillingMultiplier != nil {
		billingMult = *req.BillingMultiplier
	}
	if !core.ValidateBillingMultiplier(billingMult) {
		http.Error(w, "billing_multiplier must be 0.1-100", http.StatusBadRequest)
		return
	}
	in, node, code, err := s.createInboundPersist(r, serverID, protocol, req.Port, req.Settings, req.StreamSettings, req.Name, req.GroupID, req.Sort, "expert", 0, group, billingMult)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
}

// POST /api/v1/admin/inbounds/{id}/clone — see
// internal/api/cross_server.go (same-server clone and cross-server
// clone share the handler there). Same-server clone copies protocol,
// settings and stream_settings verbatim, node name + "-副本", and a
// free port from the port-check suggestion (the source port is taken
// by the source itself, so the suggestion is always a different
// port). Clients are NOT copied — the clone starts with no grants,
// config_version=1, sync_status=pending, and goes through the normal
// apply flow. Audited as inbound.clone, not inbound.create.

// validateGroupName normalises a group label: surrounding spaces
// are trimmed, "" means ungrouped, and a label longer than 64
// characters is rejected (it is a filter chip, not a sentence).
func validateGroupName(group string) (string, error) {
	group = strings.TrimSpace(group)
	if len(group) > 64 {
		return "", fmt.Errorf("group must be at most 64 characters")
	}
	return group, nil
}

// createInboundPersist is the shared tail of inbound creation (expert
// JSON form and the simple form — internal/api/simple.go — and clone /
// move, internal/api/cross_server.go):
// port conflict check, default name, the transactional
// CreateInboundWithNode, auto-apply notification and the audit log.
// The caller must already have validated the desired config
// (validateInbound) — a bad config never reaches here. mode is
// "expert", "simple", "clone" or "move" and is recorded in the audit
// detail; a clone is audited as inbound.clone with its source, a move
// as inbound.move with its source and target server, and sourceID
// is 0 for non-clones. group is the free-text group label (ADR-015);
// a clone/move inherits its source's group. billingMultiplier is the
// node's rate (ADR-025): <= 0 means "unset" (the simple form and
// older callers pass 0) and folds as 1.0; a clone/move inherits its
// source's rate. A tunnel (ADR-024) is the one exception to the node
// rule: it is persisted with CreateInbound (no node) and the returned
// node is nil.
func (s *Server) createInboundPersist(r *http.Request, serverID int64, protocol string, port int, settingsRaw, streamRaw json.RawMessage, name string, groupID *int64, sort int, mode string, sourceID int64, group string, billingMultiplier float64) (*core.Inbound, *core.Node, int, error) {
	ctx := r.Context()
	inUse, err := s.portInUse(ctx, serverID, port, 0)
	if err != nil {
		return nil, nil, http.StatusInternalServerError, fmt.Errorf("internal error")
	}
	if inUse {
		return nil, nil, http.StatusConflict, s.portConflictError(ctx, serverID, port)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = fmt.Sprintf("启明-%d", port)
	}
	// Sort <= 0 means "append at the end" (migration 018, ADR-023):
	// the expert form's sort field defaults to 0, and simple /
	// clone / move pass 0 — none of them means "first". An explicit
	// positive sort is honoured as given.
	if sort <= 0 {
		next, err := s.Store.NextInboundSort(ctx, serverID)
		if err != nil {
			return nil, nil, http.StatusInternalServerError, fmt.Errorf("internal error")
		}
		sort = next
	}
	in := &core.Inbound{
		ServerID: serverID, Protocol: protocol, Port: port,
		Settings: string(settingsRaw), StreamSettings: string(streamRaw),
		ConfigVersion: 1, SyncStatus: "pending", Enabled: true, Group: group,
		Sort: sort, BillingMultiplier: billingMultiplier,
	}
	// A 0 rate means "unset" (simple form / clone of a pre-021 row):
	// the store normalises it to 1.0, and so does the response
	// below — the caller must not see a 0 rate on the created row.
	if in.BillingMultiplier <= 0 {
		in.BillingMultiplier = 1
	}
	// The inbound is the node's single source of truth (doc §4): the
	// node is auto-synced at creation. There is no create-node API.
	// A tunnel is the exception (ADR-024): it has no node at all —
	// it never appears in the node list, in subscriptions or in
	// client merges — so it is persisted without one and the
	// create response carries node: null.
	var node *core.Node
	if protocol == "tunnel" {
		if err := s.Store.CreateInbound(ctx, in); err != nil {
			if isUniqueViolation(err) {
				return nil, nil, http.StatusConflict, fmt.Errorf("port already in use on this server")
			}
			return nil, nil, http.StatusInternalServerError, fmt.Errorf("internal error")
		}
	} else {
		node = &core.Node{
			Name: name, GroupID: groupID, Enabled: true, Sort: sort,
		}
		if err := s.Store.CreateInboundWithNode(ctx, in, node); err != nil {
			if isUniqueViolation(err) {
				return nil, nil, http.StatusConflict, fmt.Errorf("port already in use on this server")
			}
			return nil, nil, http.StatusInternalServerError, fmt.Errorf("internal error")
		}
	}
	s.notifyApply(in.ID)
	action := "inbound.create"
	detail := fmt.Sprintf("protocol=%s port=%d mode=%s sync_status=pending", in.Protocol, in.Port, mode)
	if mode == "clone" || mode == "move" {
		action = "inbound." + mode
		detail += fmt.Sprintf(" source=inbound:%d target_server=%d", sourceID, serverID)
	}
	s.audit(r, action, fmt.Sprintf("inbound:%d", in.ID), detail)
	return in, node, 0, nil
}

// --- clients (grants) ---

type createClientRequest struct {
	InboundID int64 `json:"inbound_id"`
}

// clientPasswordForInbound picks the password shape for a new grant:
// an SS2022 inbound gets a fixed-length base64 key for its method,
// every other protocol gets a 22-char random password. The stored
// value is what desired-config and subscriptions merge verbatim.
func clientPasswordForInbound(in *core.Inbound) (string, error) {
	if in.Protocol == "shadowsocks" {
		var settings struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal([]byte(in.Settings), &settings); err == nil && xrayconf.IsSS2022Method(settings.Method) {
			return xrayconf.GenerateSS2022Key(settings.Method)
		}
	}
	return xrayconf.GeneratePassword(22)
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req createClientRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if req.InboundID <= 0 {
		http.Error(w, "inbound_id is required", http.StatusBadRequest)
		return
	}
	in, err := s.Store.GetInboundByID(r.Context(), req.InboundID)
	if err != nil {
		http.Error(w, "inbound not found", http.StatusBadRequest)
		return
	}
	if !in.Enabled {
		http.Error(w, "inbound is disabled", http.StatusBadRequest)
		return
	}
	if in.Protocol == "tunnel" {
		// A tunnel forwards raw bytes to a fixed destination — it
		// has no clients, no node and no subscription (ADR-024).
		// Granting a user on it would create a row that is never
		// merged into any config, so refuse it loudly instead.
		http.Error(w, "a tunnel inbound takes no clients", http.StatusBadRequest)
		return
	}
	if u.Status != core.StatusActive {
		http.Error(w, "user is not active", http.StatusBadRequest)
		return
	}
	if core.IsExpired(*u, time.Now()) {
		http.Error(w, "user expired", http.StatusBadRequest)
		return
	}
	clients, err := s.Store.ListClientsByUser(r.Context(), userID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	for _, c := range clients {
		if c.InboundID == req.InboundID {
			http.Error(w, "client already exists for this inbound", http.StatusConflict)
			return
		}
	}
	uuid, err := newUUIDv4()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// The password credential (Trojan / Shadowsocks, ADR-009) is
	// generated together with the uuid: one client row is one
	// credential bundle, and every protocol the user later gets an
	// inbound for already has its credential waiting. One exception:
	// an SS2022 inbound needs a fixed-length base64 key per user, not
	// a 22-char password — generate the right shape at grant time so
	// the grant response already carries the real key (the lazy
	// ensure in desired-config would otherwise replace it on the
	// first apply, and the response would be stale).
	password, err := clientPasswordForInbound(in)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	c := &core.Client{UserID: userID, InboundID: req.InboundID, UUID: uuid, Password: password, Enabled: true}
	if err := s.Store.CreateClient(r.Context(), c); err != nil {
		if isUniqueViolation(err) {
			http.Error(w, "client already exists for this inbound", http.StatusConflict)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// A new grant changes the merged desired config: bump the version
	// and mark the inbound pending so the Agent re-applies it.
	s.markInboundsPending(r.Context(), []int64{req.InboundID})
	s.audit(r, "client.create", fmt.Sprintf("user:%d inbound:%d", userID, req.InboundID), "uuid issued")
	writeJSON(w, http.StatusCreated, c)
}

// --- subscriptions ---

// issueSubscriptionRequest is the optional body of POST
// /users/{id}/subscriptions (v0.2 P1, ADR-013). Both fields are
// optional: absent means a plain unlimited subscription, exactly as
// before. max_uses caps the number of /sub/ hits; expires_at caps
// the lifetime (RFC 3339, must be in the future).
type issueSubscriptionRequest struct {
	MaxUses   *int       `json:"max_uses"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (s *Server) handleIssueSubscription(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetUserByID(r.Context(), userID); err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	var req issueSubscriptionRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	}
	if req.MaxUses != nil && *req.MaxUses < 1 {
		http.Error(w, "max_uses must be >= 1", http.StatusBadRequest)
		return
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
		http.Error(w, "expires_at must be in the future", http.StatusBadRequest)
		return
	}
	plaintext, hash, err := NewSubscriptionToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sub := &core.Subscription{UserID: userID, TokenHash: hash, MaxUses: req.MaxUses, ExpiresAt: req.ExpiresAt}
	if err := s.Store.CreateSubscription(r.Context(), sub); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	detail := fmt.Sprintf("subscription:%d", sub.ID)
	if req.MaxUses != nil {
		detail += fmt.Sprintf(" max_uses=%d", *req.MaxUses)
	}
	if req.ExpiresAt != nil {
		detail += fmt.Sprintf(" expires_at=%s", req.ExpiresAt.Format(time.RFC3339))
	}
	s.audit(r, "subscription.issue", fmt.Sprintf("user:%d", userID), detail)
	// The plaintext token is returned exactly once, in this response.
	// Only its hash is stored; it can never be read back again.
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": sub.ID, "user_id": sub.UserID, "token": plaintext,
		"max_uses": sub.MaxUses, "use_count": sub.UseCount,
		"expires_at": sub.ExpiresAt, "remaining_uses": sub.RemainingUses,
		"status": sub.Status, "created_at": sub.CreatedAt,
	})
}

func (s *Server) handleRevokeSubscription(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Optional body {"notify_telegram": true} (v0.3, ADR-035): parsed
	// before mutating, so a bad body fails before the revoke lands.
	notify, ok := decodeOptionalNotifyFlag(w, r)
	if !ok {
		return
	}
	sub, err := s.Store.GetSubscriptionByID(r.Context(), id)
	if err != nil {
		http.Error(w, "subscription not found", http.StatusNotFound)
		return
	}
	if err := s.Store.RevokeSubscription(r.Context(), id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Best-effort Telegram notice after a successful revoke: it never
	// fails the revoke, and the message carries no secret — the user
	// re-issues from the panel.
	notified, reason := false, ""
	if notify {
		if u, err := s.Store.GetUserByID(r.Context(), sub.UserID); err == nil {
			notified, reason = s.notifyUserTelegram(r.Context(), u, "您的订阅凭据已被管理员吊销，请重新获取订阅地址。")
		} else {
			reason = "用户不存在"
		}
	}
	detail := fmt.Sprintf("user:%d telegram_notified=%v", sub.UserID, notified)
	if reason != "" {
		detail += " (" + reason + ")"
	}
	s.audit(r, "subscription.revoke", fmt.Sprintf("subscription:%d", id), detail)
	resp := map[string]any{"id": id, "revoked": true}
	attachTelegramNotifyResult(resp, notified, reason)
	writeJSON(w, http.StatusOK, resp)
}

// --- password change (separate from PATCH: the password never travels
// in a general-purpose update body) ---

type changePasswordRequest struct {
	Password string `json:"password"`
	// NotifyTelegram (v0.3, ADR-035): also notify the user over Telegram
	// after the password change. Default false; the notice never
	// contains the new password.
	NotifyTelegram bool `json:"notify_telegram"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req changePasswordRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if len(req.Password) < 8 {
		http.Error(w, "password must be at least 8 characters", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.PasswordHash = hash
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Best-effort Telegram notice after a successful change (see
	// notifyUserTelegram: never fails the reset, never carries the
	// new password).
	notified, reason := false, ""
	if req.NotifyTelegram {
		notified, reason = s.notifyUserTelegram(r.Context(), u, "您的登录密码已被管理员重置。")
	}
	detail := fmt.Sprintf("telegram_notified=%v", notified)
	if reason != "" {
		detail += " (" + reason + ")"
	}
	s.audit(r, "user.password_change", u.Username, detail)
	resp := map[string]any{"id": u.ID, "updated": true}
	attachTelegramNotifyResult(resp, notified, reason)
	writeJSON(w, http.StatusOK, resp)
}

// --- user update / disable ---

// disableUser soft-disables a user and invalidates its grants (doc §6:
// on disable, the user's clients are disabled and its subscription
// tokens are revoked; traffic stats are kept for reconciliation).
// The user's inbounds are marked pending: their merged desired config
// just lost a client, so the Agent must re-apply them.
func (s *Server) disableUser(ctx context.Context, u *core.User) error {
	clients, _ := s.Store.ListClientsByUser(ctx, u.ID)
	u.Status = core.StatusDisabled
	if err := s.Store.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := s.Store.DisableClientsByUser(ctx, u.ID); err != nil {
		return err
	}
	if err := s.Store.RevokeSubscriptionsByUser(ctx, u.ID); err != nil {
		return err
	}
	ids := make([]int64, 0, len(clients))
	for _, c := range clients {
		ids = append(ids, c.InboundID)
	}
	s.markInboundsPending(ctx, ids)
	return nil
}

// PATCH /admin/users/{id} — only status / plan_id / expires_at /
// traffic_limit_bytes are mutable here. Password changes go through
// POST /admin/users/{id}/password; role/username are immutable.
//
// Renewal (ADR-025): extending expires_at into the future
// re-activates an expired user immediately (the scanner would do the
// same on its next tick — waiting up to 5 minutes for a paid renewal
// to take effect is not acceptable). A downgraded user renewed inside
// its grace period is restored to its original plan (quota re-based
// on the original plan); an admin explicitly setting plan_id in the
// same PATCH overrides the restore and clears the downgrade markers.
func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	fields, ok := decodePatchFields(w, r)
	if !ok {
		return
	}
	wasDisabled := u.Status == core.StatusDisabled
	var changed []string
	_, explicitStatus := fields["status"]
	_, explicitPlan := fields["plan_id"]
	_, renewedExpiry := fields["expires_at"]
	for k, raw := range fields {
		switch k {
		case "status":
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "status must be a string", http.StatusBadRequest)
				return
			}
			st := core.Status(v)
			if st != core.StatusActive && st != core.StatusDisabled && st != core.StatusExpired {
				http.Error(w, "status must be active, disabled or expired", http.StatusBadRequest)
				return
			}
			u.Status = st
			changed = append(changed, "status")
		case "plan_id":
			if string(raw) == "null" {
				u.PlanID = nil
			} else {
				var v int64
				if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
					http.Error(w, "plan_id must be a non-negative integer", http.StatusBadRequest)
					return
				}
				if v == 0 {
					u.PlanID = nil
				} else {
					if _, err := s.Store.GetPlanByID(r.Context(), v); err != nil {
						http.Error(w, "plan not found", http.StatusBadRequest)
						return
					}
					u.PlanID = &v
				}
			}
			changed = append(changed, "plan_id")
		case "expires_at":
			if string(raw) == "null" {
				u.ExpiresAt = nil
			} else {
				var v string
				if err := json.Unmarshal(raw, &v); err != nil {
					http.Error(w, "expires_at must be an RFC3339 string or null", http.StatusBadRequest)
					return
				}
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					http.Error(w, "expires_at must be an RFC3339 string or null", http.StatusBadRequest)
					return
				}
				u.ExpiresAt = &t
			}
			changed = append(changed, "expires_at")
		case "traffic_limit_bytes":
			var v int64
			if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
				http.Error(w, "traffic_limit_bytes must be >= 0", http.StatusBadRequest)
				return
			}
			u.TrafficLimitBytes = v
			changed = append(changed, "traffic_limit_bytes")
		default:
			http.Error(w, "unknown field "+k, http.StatusBadRequest)
			return
		}
	}
	if len(changed) == 0 {
		writeJSON(w, http.StatusOK, u)
		return
	}
	changed, err = s.finalizeUserPatch(r.Context(), u, userID, wasDisabled, explicitStatus, explicitPlan, renewedExpiry, changed)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "user.update", u.Username, "changed: "+strings.Join(changed, ","))
	writeJSON(w, http.StatusOK, u)
}

// finalizeUserPatch persists a mutated user and runs the shared
// renewal / re-activation side effects (ADR-025 restore, ADR-031
// renew): a downgraded user whose expiry moved into the future goes
// back to its original plan; an expired user whose expiry moved into
// the future re-activates now. It returns the updated changed list
// (restore/reactivate append plan_id/status) or an error. PATCH
// /users/{id} and POST /users/{id}/renew share it so the two paths
// can never drift apart.
func (s *Server) finalizeUserPatch(ctx context.Context, u *core.User, userID int64, wasDisabled bool, explicitStatus, explicitPlan, renewedExpiry bool, changed []string) ([]string, error) {
	// Renewal restore (ADR-025): a downgraded user whose expiry was
	// extended into the future goes back to its original plan — the
	// downgrade markers are cleared either way (an explicit plan_id
	// in the call is the admin's choice and wins over the restore).
	if u.OriginalPlanID != nil && u.Status != core.StatusDisabled {
		if explicitPlan {
			u.OriginalPlanID = nil
			u.DowngradedAt = nil
			u.GraceExpiresAt = nil
		} else if renewedExpiry && u.ExpiresAt != nil && u.ExpiresAt.After(time.Now()) {
			if orig, err := s.Store.GetPlanByID(ctx, *u.OriginalPlanID); err == nil && orig != nil {
				u.PlanID = &orig.ID
				u.TrafficLimitBytes = orig.TrafficLimitBytes
				changed = append(changed, "plan_id")
			}
			u.OriginalPlanID = nil
			u.DowngradedAt = nil
			u.GraceExpiresAt = nil
		}
	}
	// Extending an expired user's expiry into the future re-activates
	// it now (unless the caller explicitly set the status itself).
	if !explicitStatus && u.Status == core.StatusExpired && u.ExpiresAt != nil && u.ExpiresAt.After(time.Now()) {
		u.Status = core.StatusActive
		changed = append(changed, "status")
	}
	if u.Status == core.StatusDisabled && !wasDisabled {
		// disableUser persists the user itself (status + grants).
		return changed, s.disableUser(ctx, u)
	}
	if err := s.Store.UpdateUser(ctx, u); err != nil {
		return changed, err
	}
	// status / expires_at / traffic_limit_bytes all feed the
	// active-client filter (desired.go), so changing any of them
	// changes the desired config: mark the user's inbounds
	// pending so auto-apply re-runs. Without this, setting a
	// user expired (or re-enabling one) would leave the live
	// config serving the old membership.
	affectsActive := false
	for _, c := range changed {
		if c == "status" || c == "expires_at" || c == "traffic_limit_bytes" || c == "plan_id" {
			affectsActive = true
			break
		}
	}
	if affectsActive {
		// Re-enabling a disabled user restores its grants (the
		// mirror of disableUser): otherwise the grants stay
		// disabled forever and the user can never be served
		// again (ADR-003). Do it before marking pending so the
		// desired config includes them.
		if wasDisabled && u.Status == core.StatusActive {
			if err := s.Store.EnableClientsByUser(ctx, userID); err != nil {
				return changed, err
			}
		}
		clients, _ := s.Store.ListClientsByUser(ctx, userID)
		ids := make([]int64, 0, len(clients))
		for _, c := range clients {
			ids = append(ids, c.InboundID)
		}
		s.markInboundsPending(ctx, ids)
	}
	return changed, nil
}

// POST /admin/users/{id}/reset-traffic — clears one user's quota
// usage (ADR-025): deletes every traffic_stats row of the user, so
// the 30-day billed total drops to 0 and an over-limit cut ends.
// It does NOT touch the expiry (renewal is a separate PATCH) and
// does NOT touch inbound totals or unattributed rows. Admin only,
// audit-logged as user.traffic_reset with the deleted row count.
// The scanner's in-memory over-limit cut for the user is cleared
// and the user's inbounds are marked pending, so service resumes
// on the next apply instead of waiting for the next scan tick.
func (s *Server) handleResetUserTraffic(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Optional body {"notify_telegram": true} (v0.3, ADR-035): parsed
	// before mutating; an empty body stays valid (see
	// decodeOptionalNotifyFlag).
	notify, ok := decodeOptionalNotifyFlag(w, r)
	if !ok {
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	n, err := s.Store.ResetUserTraffic(r.Context(), userID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.scannerMu.Lock()
	delete(s.overLimitCut, userID)
	s.scannerMu.Unlock()
	s.markUserInboundsPending(r.Context(), userID)
	// Best-effort Telegram notice after a successful reset (see
	// notifyUserTelegram: never fails the reset).
	notified, reason := false, ""
	if notify {
		notified, reason = s.notifyUserTelegram(r.Context(), u, "您的流量用量已被管理员重置。")
	}
	detail := fmt.Sprintf("deleted %d traffic rows telegram_notified=%v", n, notified)
	if reason != "" {
		detail += " (" + reason + ")"
	}
	s.audit(r, "user.traffic_reset", u.Username, detail)
	resp := map[string]any{"user_id": userID, "deleted_rows": n}
	attachTelegramNotifyResult(resp, notified, reason)
	writeJSON(w, http.StatusOK, resp)
}

// DELETE /admin/users/{id} — soft-disable only, never a physical delete
// (doc §6). Idempotent: disabling an already-disabled user is a no-op.
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if u.Status != core.StatusDisabled {
		if err := s.disableUser(r.Context(), u); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		s.audit(r, "user.disable", u.Username, "")
	}
	writeJSON(w, http.StatusOK, u)
}

// --- inbound update / disable ---

// PATCH /admin/inbounds/{id} — settings / stream_settings / port /
// enabled / name. Changing anything that affects the desired Xray config
// bumps config_version and resets sync_status to pending (the Agent
// re-applies it); changing only the node display name does not.
// The node display name is auto-synced from the inbound (doc §4).
func (s *Server) handlePatchInbound(w http.ResponseWriter, r *http.Request) {
	inboundID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	in, err := s.Store.GetInboundByID(r.Context(), inboundID)
	if err != nil {
		http.Error(w, "inbound not found", http.StatusNotFound)
		return
	}
	fields, ok := decodePatchFields(w, r)
	if !ok {
		return
	}
	newSettings := json.RawMessage(in.Settings)
	newStream := json.RawMessage(in.StreamSettings)
	desiredChanged := false
	var changed []string
	var newName *string
	for k, raw := range fields {
		switch k {
		case "port":
			var v int
			if err := json.Unmarshal(raw, &v); err != nil || v < 1 || v > 65535 {
				http.Error(w, "port must be 1-65535", http.StatusBadRequest)
				return
			}
			if v != in.Port {
				inUse, err := s.portInUse(r.Context(), in.ServerID, v, in.ID)
				if err != nil {
					http.Error(w, "internal error", http.StatusInternalServerError)
					return
				}
				if inUse {
					http.Error(w, s.portConflictError(r.Context(), in.ServerID, v).Error(), http.StatusConflict)
					return
				}
				in.Port = v
				desiredChanged = true
			}
			changed = append(changed, "port")
		case "settings":
			newSettings = raw
			desiredChanged = true
			changed = append(changed, "settings")
		case "stream_settings":
			newStream = raw
			desiredChanged = true
			changed = append(changed, "stream_settings")
		case "enabled":
			var v bool
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "enabled must be a boolean", http.StatusBadRequest)
				return
			}
			if v != in.Enabled {
				in.Enabled = v
				desiredChanged = true
			}
			changed = append(changed, "enabled")
		case "name":
			var v string
			if err := json.Unmarshal(raw, &v); err != nil || strings.TrimSpace(v) == "" {
				http.Error(w, "name must be a non-empty string", http.StatusBadRequest)
				return
			}
			newName = &v
			changed = append(changed, "name")
		case "group":
			// Group is display metadata only (ADR-015): it never
			// bumps config_version and never triggers an apply, so
			// it does not set desiredChanged.
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "group must be a string", http.StatusBadRequest)
				return
			}
			g, err := validateGroupName(v)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			in.Group = g
			changed = append(changed, "group")
		case "billing_multiplier":
			// Node rate (ADR-025): billing metadata only, like
			// group — it never bumps config_version and never
			// triggers an apply, and it never rewrites history:
			// only traffic recorded after the change folds at the
			// new rate.
			var v float64
			if err := json.Unmarshal(raw, &v); err != nil || !core.ValidateBillingMultiplier(v) {
				http.Error(w, "billing_multiplier must be 0.1-100", http.StatusBadRequest)
				return
			}
			in.BillingMultiplier = v
			changed = append(changed, "billing_multiplier")
		default:
			http.Error(w, "unknown field "+k, http.StatusBadRequest)
			return
		}
	}
	if len(changed) == 0 {
		writeJSON(w, http.StatusOK, in)
		return
	}
	if desiredChanged {
		// Re-validate the (possibly changed) desired config before
		// persisting — a bad config never lands (doc §7/§8). The
		// protocol itself is immutable: changing it means new
		// settings of a different shape, so create a new inbound.
		if err := validateInbound(in.Protocol, in.Port, newSettings, newStream, s.panelTLSDomain()); err != nil {
			http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
			return
		}
		in.Settings = string(newSettings)
		in.StreamSettings = string(newStream)
		in.ConfigVersion++
		in.SyncStatus = "pending"
	}
	if err := s.Store.UpdateInbound(r.Context(), in); err != nil {
		if isUniqueViolation(err) {
			http.Error(w, "port already in use on this server", http.StatusConflict)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if newName != nil {
		if node, err := s.Store.GetNodeByInboundID(r.Context(), in.ID); err == nil && node != nil {
			node.Name = strings.TrimSpace(*newName)
			_ = s.Store.UpdateNode(r.Context(), node)
		}
	}
	if desiredChanged {
		s.notifyApply(in.ID)
	}
	s.audit(r, "inbound.update", fmt.Sprintf("inbound:%d", in.ID), "changed: "+strings.Join(changed, ","))
	writeJSON(w, http.StatusOK, in)
}

// DELETE /admin/inbounds/{id} — soft-disable only, never a physical
// delete (doc §6). The inbound leaves the desired config (version bump
// + pending so the Agent re-applies) and its nodes are disabled with it.
func (s *Server) handleDeleteInbound(w http.ResponseWriter, r *http.Request) {
	inboundID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	in, err := s.Store.GetInboundByID(r.Context(), inboundID)
	if err != nil {
		http.Error(w, "inbound not found", http.StatusNotFound)
		return
	}
	if in.Enabled {
		if err := s.disableInbound(r.Context(), in); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		s.notifyApply(in.ID)
		s.audit(r, "inbound.disable", fmt.Sprintf("inbound:%d", in.ID), fmt.Sprintf("port=%d", in.Port))
	}
	writeJSON(w, http.StatusOK, in)
}

// --- nodes (synced from inbounds — no create-node API, doc §4) ---

// POST /admin/nodes/{id}/toggle — flips the node's enabled flag, or sets
// it explicitly with {"enabled": true|false}. Only the flag is mutable
// here; name/sort go through PATCH /admin/nodes/{id}.
func (s *Server) handleToggleNode(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	n, err := s.Store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "bad request: invalid JSON", http.StatusBadRequest)
		return
	}
	if req.Enabled != nil {
		n.Enabled = *req.Enabled
	} else {
		n.Enabled = !n.Enabled
	}
	if err := s.Store.UpdateNode(r.Context(), n); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// A node toggle changes what subscriptions show, not the desired
	// Xray config — but notify anyway: the applier re-checks and skips
	// when the inbound is already synced, so this is free.
	s.notifyApply(n.InboundID)
	s.audit(r, "node.toggle", fmt.Sprintf("node:%d", n.ID), fmt.Sprintf("enabled=%v", n.Enabled))
	writeJSON(w, http.StatusOK, n)
}

// PATCH /admin/nodes/{id} — display-model fields only: enabled / sort /
// name. Protocol parameters live on the inbound and are never edited here.
func (s *Server) handlePatchNode(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	n, err := s.Store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	fields, ok := decodePatchFields(w, r)
	if !ok {
		return
	}
	var changed []string
	for k, raw := range fields {
		switch k {
		case "enabled":
			var v bool
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "enabled must be a boolean", http.StatusBadRequest)
				return
			}
			n.Enabled = v
			changed = append(changed, "enabled")
		case "sort":
			var v int
			if err := json.Unmarshal(raw, &v); err != nil || v < 0 {
				http.Error(w, "sort must be >= 0", http.StatusBadRequest)
				return
			}
			n.Sort = v
			changed = append(changed, "sort")
		case "name":
			var v string
			if err := json.Unmarshal(raw, &v); err != nil || strings.TrimSpace(v) == "" {
				http.Error(w, "name must be a non-empty string", http.StatusBadRequest)
				return
			}
			n.Name = strings.TrimSpace(v)
			changed = append(changed, "name")
		default:
			http.Error(w, "unknown field "+k, http.StatusBadRequest)
			return
		}
	}
	if len(changed) == 0 {
		writeJSON(w, http.StatusOK, n)
		return
	}
	if err := s.Store.UpdateNode(r.Context(), n); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.notifyApply(n.InboundID)
	s.audit(r, "node.update", fmt.Sprintf("node:%d", n.ID), "changed: "+strings.Join(changed, ","))
	writeJSON(w, http.StatusOK, n)
}
