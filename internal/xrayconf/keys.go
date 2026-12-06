// Simple-mode inbound helpers (v0.2): REALITY keypair generation via
// `xray x25519` and the fixed VLESS + REALITY + TCP + Vision template
// the simple form submits. The expert form still lets the user hand in
// arbitrary settings/stream JSON; the simple form only ever produces
// the template built here, so a beginner never writes JSON and never
// runs a command — the server generates the keypair and the shortId.
package xrayconf

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

// RealityKeypair is one `xray x25519` output: the private key stays in
// the inbound's stream_settings, the public key goes into subscriptions.
type RealityKeypair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// ParseRealityKeypairOutput parses the stdout of `xray x25519`:
//
//	PrivateKey: <base64url>
//	Password (PublicKey): <base64url>
//	Hash32: <base64url>
//
// Only the first two lines are read; Hash32 is ignored (it is a
// fingerprint of the public key, not a secret and not stored).
func ParseRealityKeypairOutput(out string) (RealityKeypair, error) {
	var kp RealityKeypair
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "PrivateKey:"); ok {
			kp.PrivateKey = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Password (PublicKey):"); ok {
			kp.PublicKey = strings.TrimSpace(v)
		}
	}
	if kp.PrivateKey == "" || kp.PublicKey == "" {
		return RealityKeypair{}, fmt.Errorf("xrayconf: could not parse x25519 output (no PrivateKey / Password (PublicKey) line)")
	}
	if !looksLikeX25519Key(kp.PrivateKey) || !looksLikeX25519Key(kp.PublicKey) {
		return RealityKeypair{}, fmt.Errorf("xrayconf: x25519 output did not contain valid-looking keys")
	}
	return kp, nil
}

// looksLikeX25519Key is a shape check, not a cryptographic validation:
// Xray emits 32 raw bytes as 43 base64url characters without padding.
func looksLikeX25519Key(s string) bool {
	if len(s) != 43 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// GenerateRealityKeypair runs `xray x25519` and returns the keypair.
// The binary path is the Master's configured xray binary (the same one
// auto-apply uses); a missing binary is an error, never a silent
// fallback to a fake key — a fake key would fail `xray -test` later
// and strand the inbound in failed.
func GenerateRealityKeypair(xrayBin string) (RealityKeypair, error) {
	if xrayBin == "" {
		xrayBin = "xray"
	}
	if _, err := exec.LookPath(xrayBin); err != nil {
		return RealityKeypair{}, fmt.Errorf("xrayconf: xray binary %q not found (set QIMING_XRAY_BIN): %w", xrayBin, err)
	}
	cmd := exec.Command(xrayBin, "x25519")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return RealityKeypair{}, fmt.Errorf("xrayconf: xray x25519 failed: %v: %s", err, stderr.String())
	}
	return ParseRealityKeypairOutput(stdout.String())
}

// NormalizeDest turns a user-typed REALITY target into the canonical
// "host:port" form and returns the bare host (the SNI). A bare host
// gets :443; an explicit port must be 1-65535. Anything with a scheme
// or a path is rejected — the dest is a TLS target, not a URL.
func NormalizeDest(dest string) (normalized, host string, err error) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return "", "", fmt.Errorf("dest is required")
	}
	if strings.Contains(dest, "://") || strings.Contains(dest, "/") {
		return "", "", fmt.Errorf("dest must be a host or host:port, not a URL")
	}
	host, port, splitErr := net.SplitHostPort(dest)
	if splitErr != nil {
		// No port given: treat the whole string as the host.
		if strings.Contains(dest, ":") && !strings.HasSuffix(dest, "]") {
			return "", "", fmt.Errorf("dest %q is not a valid host or host:port", dest)
		}
		host, port = dest, "443"
	}
	if host == "" {
		return "", "", fmt.Errorf("dest %q has no host", dest)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("dest port must be 1-65535")
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), host, nil
}

// validFingerprints is the uTLS fingerprint set Xray accepts for
// realitySettings.fingerprint. Anything else is rejected at the API
// boundary so a typo cannot strand the inbound in failed.
var validFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "safari": true, "ios": true,
	"android": true, "edge": true, "360": true, "qq": true, "random": true,
}

// ValidateShortID checks a REALITY shortId: 1-8 bytes of hex (2-16 hex
// chars). Xray requires a non-empty shortIds list; GenerateShortID(4)
// produces the usual 8-char form.
func ValidateShortID(shortID string) error {
	if shortID == "" {
		return fmt.Errorf("shortId is required")
	}
	b, err := hex.DecodeString(shortID)
	if err != nil || len(b) < 1 || len(b) > 8 {
		return fmt.Errorf("shortId must be 2-16 hex characters (1-8 bytes)")
	}
	return nil
}

// ValidateSpiderX checks a REALITY spiderX path (ADR-023): empty
// means unset; otherwise it must be a path — starting with "/" and
// free of whitespace. Xray treats it as the initial crawler path
// the handshake pretends to request.
func ValidateSpiderX(spiderX string) error {
	if spiderX == "" {
		return nil
	}
	if len(spiderX) > 256 {
		return fmt.Errorf("spiderX must be at most 256 characters")
	}
	if !strings.HasPrefix(spiderX, "/") {
		return fmt.Errorf("spiderX must start with \"/\" (e.g. \"/\")")
	}
	if strings.ContainsAny(spiderX, " \t\r\n") {
		return fmt.Errorf("spiderX must not contain whitespace")
	}
	return nil
}

// SimpleInboundSettings is the fixed settings JSON the simple form
// produces: no clients baked in (membership lives in the clients
// table and is merged at apply time — see desired.go), decryption none.
func SimpleInboundSettings() json.RawMessage {
	return json.RawMessage(`{"clients":[],"decryption":"none"}`)
}

// BuildSimpleInbound builds the settings / stream_settings pair for a
// simple-mode inbound from plain fields — no JSON anywhere in the
// request. dest is a host or host:port (see NormalizeDest); an empty
// fingerprint defaults to chrome; keys and shortId must already be
// supplied (generated by GenerateRealityKeypair / GenerateShortID when
// the caller leaves them blank). spiderX is the optional REALITY
// spider path (ADR-023, "" = unset).
func BuildSimpleInbound(port int, dest, fingerprint string, keys RealityKeypair, shortID, spiderX string) (settings, stream json.RawMessage, err error) {
	if port < 1 || port > 65535 {
		return nil, nil, fmt.Errorf("port must be 1-65535")
	}
	normalized, host, err := NormalizeDest(dest)
	if err != nil {
		return nil, nil, err
	}
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	if !validFingerprints[fingerprint] {
		return nil, nil, fmt.Errorf("unsupported fingerprint %q", fingerprint)
	}
	if keys.PrivateKey == "" || keys.PublicKey == "" {
		return nil, nil, fmt.Errorf("reality key pair is required")
	}
	if err := ValidateShortID(shortID); err != nil {
		return nil, nil, err
	}
	if err := ValidateSpiderX(spiderX); err != nil {
		return nil, nil, err
	}
	streamObj := map[string]any{
		"network":  "tcp",
		"security": "reality",
		"realitySettings": func() map[string]any {
			m := map[string]any{
				"dest":        normalized,
				"serverNames": []string{host},
				"privateKey":  keys.PrivateKey,
				"publicKey":   keys.PublicKey,
				"shortId":     shortID,
				"fingerprint": fingerprint,
			}
			if spiderX != "" {
				m["spiderX"] = spiderX
			}
			return m
		}(),
	}
	raw, err := json.Marshal(streamObj)
	if err != nil {
		return nil, nil, err
	}
	return SimpleInboundSettings(), raw, nil
}
