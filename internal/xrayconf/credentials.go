// Credential generation for the password-based protocols (v0.2,
// ADR-009): Trojan passwords, Shadowsocks passwords / SS2022 keys.
// VLESS keeps UUIDs (see internal/api/write.go newUUIDv4).
package xrayconf

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// passwordAlphabet is the unambiguous alphabet for generated Trojan /
// legacy-Shadowsocks passwords: no 0/O, 1/l confusion, all URL-safe.
const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"

// GeneratePassword returns a random n-character password from the
// unambiguous alphabet. Trojan and legacy-Shadowsocks passwords are
// arbitrary strings, so a random printable password is the right
// credential; SS2022 keys are NOT passwords — see GenerateSS2022Key.
func GeneratePassword(n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("xrayconf: password length must be > 0")
	}
	b := make([]byte, n)
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	for i, v := range raw {
		b[i] = passwordAlphabet[int(v)%len(passwordAlphabet)]
	}
	return string(b), nil
}

// SS2022 methods (multi-user) and their key lengths in bytes. The key
// is the base64 of exactly that many random bytes; Xray enforces the
// length (`bad key` otherwise) and rejects any other 2022 method for
// multi-user use.
var ss2022KeyBytes = map[string]int{
	"2022-blake3-aes-128-gcm": 16,
	"2022-blake3-aes-256-gcm": 32,
}

// legacySSMethods are the classic single-method ciphers, usable as
// the inbound method with per-client method + password.
var legacySSMethods = map[string]bool{
	"aes-128-gcm": true, "aes-256-gcm": true,
	"chacha20-poly1305": true, "xchacha20-poly1305": true,
}

// DefaultSSMethod is what simple mode offers first.
const DefaultSSMethod = "2022-blake3-aes-256-gcm"

// IsSS2022Method reports whether the method is a Shadowsocks 2022
// multi-user method (top-level method + password, per-client method
// must be empty).
func IsSS2022Method(method string) bool {
	_, ok := ss2022KeyBytes[method]
	return ok
}

// SS2022KeyBytes returns the required raw key length for an SS2022
// method, or 0 when the method is not SS2022.
func SS2022KeyBytes(method string) int {
	return ss2022KeyBytes[method]
}

// ValidateSSMethod accepts the six methods Qiming supports (ADR-009).
// 2022-blake3-chacha20-poly1305 is deliberately rejected: Xray
// supports it only for single-user inbounds, and multi-user configs
// fail with "only blake3-aes-*-gcm methods are supported".
func ValidateSSMethod(method string) error {
	if IsSS2022Method(method) || legacySSMethods[method] {
		return nil
	}
	if method == "2022-blake3-chacha20-poly1305" {
		return fmt.Errorf("xrayconf: method %q is not supported for multi-user Shadowsocks (Xray only allows 2022-blake3-aes-*-gcm)", method)
	}
	return fmt.Errorf("xrayconf: unsupported shadowsocks method %q", method)
}

// GenerateSS2022Key returns a fresh SS2022 key: base64 (standard,
// with padding) of the exact byte length the method requires.
func GenerateSS2022Key(method string) (string, error) {
	n := ss2022KeyBytes[method]
	if n == 0 {
		return "", fmt.Errorf("xrayconf: %q is not an SS2022 method", method)
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// SS2022KeyLen checks a base64 SS2022 key decodes to the length the
// method requires. It is the shape check the generator and the API
// validation share, so a wrong-length key is a 400, never a failed
// apply.
func SS2022KeyLen(method, key string) error {
	n := ss2022KeyBytes[method]
	if n == 0 {
		return fmt.Errorf("xrayconf: %q is not an SS2022 method", method)
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return fmt.Errorf("xrayconf: ss2022 key is not valid base64: %w", err)
	}
	if len(raw) != n {
		return fmt.Errorf("xrayconf: ss2022 key for %q must decode to %d bytes, got %d", method, n, len(raw))
	}
	return nil
}
