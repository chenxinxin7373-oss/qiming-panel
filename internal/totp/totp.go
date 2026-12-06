// Package totp implements the TOTP second factor (v0.2, ADR-021):
// RFC 6238 time-based one-time passwords, plus the recovery codes
// that cover a lost authenticator.
//
// The code itself is verified by the mature github.com/pquerna/otp
// library (ValidateCustom, ±1 step of clock skew); this package only
// adds the pieces around it that the panel needs:
//
//   - secret generation (20 random bytes, base32, no padding) and the
//     otpauth:// provisioning URI the authenticator app scans;
//   - AES-256-GCM encryption of the secret at rest. A hash would be
//     unusable — verifying a code needs the secret itself — so the
//     secret is stored encrypted under a server-side key, never
//     plaintext. The key lives in <data-dir>/totp.key (0600,
//     auto-generated) or QIMING_TOTP_KEY (base64, 32 bytes); losing
//     the key means enrolled authenticators must be re-enrolled,
//     which is the honest failure mode — there is no recovery path
//     that would not also defeat the encryption.
//   - recovery codes: 10 one-time codes, shown once at enrolment,
//     stored only as SHA-256 hashes (same pattern as subscription /
//     agent tokens), consumed atomically on use.
package totp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	// Period is the TOTP step (RFC 6238 §4.2, the authenticator-app
	// default). Digits is the code length every authenticator app
	// shows by default. Skew is the accepted clock drift, in steps:
	// one step either way, so a phone clock up to 30s off still
	// logs in, while a code from two steps away does not.
	Period = 30
	Digits = 6
	Skew   = 1
	// Issuer is the label authenticator apps show for the account.
	Issuer = "Qiming"
	// RecoveryCodeCount is how many one-time codes enrolment (and
	// each regeneration) issues.
	RecoveryCodeCount = 10
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a fresh random base32 secret (20 bytes,
// 160 bits — RFC 6238 §4.1 recommends at least 128 bits).
func GenerateSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32NoPad.EncodeToString(b), nil
}

// ProvisioningURI builds the otpauth:// URI the admin's authenticator
// app scans (or types in by hand from the secret). The format is the
// Google Authenticator key-URI format every TOTP app reads.
func ProvisioningURI(secret, username string) string {
	// The secret is base32 (A-Z2-7) and the label is URL-escaped by
	// hand: usernames are panel-local and may contain characters a
	// QR scanner would otherwise misread.
	label := strings.ReplaceAll(Issuer+":"+username, " ", "%20")
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		label, secret, Issuer, Digits, Period)
}

// Validate reports whether code is the current TOTP code for secret,
// accepting one step of clock skew either way. It never distinguishes
// "wrong code" from "bad secret" — both are false.
func Validate(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != Digits {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	ok, _ := totp.ValidateCustom(code, secret, now, totp.ValidateOpts{
		Period: uint(Period), Skew: uint(Skew), Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	return ok
}

// GenerateCodeAt is the test hook: the code for secret at time t.
// Production never calls it — it exists so tests can mint a code for
// a fixed instant without waiting for a wall-clock step.
func GenerateCodeAt(secret string, t time.Time) (string, error) {
	return totp.GenerateCodeCustom(secret, t, totp.ValidateOpts{
		Period: uint(Period), Skew: uint(Skew), Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
}

// --- secret encryption at rest ---

// EncryptSecret seals secret under key (32 bytes) with AES-256-GCM:
// nonce || ciphertext, base64. The nonce is random per encryption,
// so two encryptions of one secret never look alike.
func EncryptSecret(key []byte, secret string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("totp: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(secret), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret reverses EncryptSecret. A wrong key or a tampered
// ciphertext is an error, never a silently wrong secret.
func DecryptSecret(key []byte, enc string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("totp: decode: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("totp: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("totp: ciphertext too short")
	}
	nonce, sealed := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return "", errors.New("totp: decrypt failed (wrong key or tampered data)")
	}
	return string(plain), nil
}

// LoadOrCreateKey reads the 32-byte server key from path (base64 in a
// 0600 file), generating and storing one when the file is missing.
// The key file is the TOTP encryption root: guard it like the
// database — anyone holding it can decrypt every enrolled secret.
func LoadOrCreateKey(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, fmt.Errorf("totp: key file %s is not base64: %w", path, err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("totp: key file %s holds %d bytes, want 32", path, len(key))
		}
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("totp: read key file: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	if err := os.WriteFile(path, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("totp: write key file: %w", err)
	}
	return key, nil
}

// ParseKey decodes a base64 32-byte key from the environment
// (QIMING_TOTP_KEY). Empty means "not set".
func ParseKey(s string) ([]byte, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("totp: QIMING_TOTP_KEY is not base64: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("totp: QIMING_TOTP_KEY holds %d bytes, want 32", len(key))
	}
	return key, nil
}

// --- recovery codes ---

// The recovery alphabet skips lookalikes (0/O, 1/I) so a code read
// off a printed backup is not mis-typed.
const recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// GenerateRecoveryCodes returns n fresh codes plus their SHA-256
// hashes. The plaintext is shown to the admin exactly once — the
// caller stores only the hashes.
func GenerateRecoveryCodes(n int) (plaintext []string, hashes []string, err error) {
	plaintext = make([]string, 0, n)
	hashes = make([]string, 0, n)
	seen := map[string]bool{}
	for len(plaintext) < n {
		// 12 characters in 3 groups of 4: "XXXX-XXXX-XXXX".
		var sb strings.Builder
		for i := 0; i < 12; i++ {
			if i == 4 || i == 8 {
				sb.WriteByte('-')
			}
			var b [1]byte
			if _, err := rand.Read(b[:]); err != nil {
				return nil, nil, err
			}
			sb.WriteByte(recoveryAlphabet[int(b[0])%len(recoveryAlphabet)])
		}
		code := sb.String()
		if seen[code] {
			continue
		}
		seen[code] = true
		plaintext = append(plaintext, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return plaintext, hashes, nil
}

// HashRecoveryCode hashes a presented recovery code for lookup. The
// input is normalized first (dashes / spaces stripped, uppercased),
// so "xxxx-xxxx-xxxx" and "XXXXXXXXXXXX" match the same hash.
func HashRecoveryCode(code string) string {
	norm := NormalizeRecoveryCode(code)
	sum := sha256.Sum256([]byte(norm))
	return fmt.Sprintf("%x", sum)
}

// NormalizeRecoveryCode strips dashes and spaces and uppercases.
func NormalizeRecoveryCode(code string) string {
	code = strings.ReplaceAll(code, "-", "")
	code = strings.ReplaceAll(code, " ", "")
	return strings.ToUpper(strings.TrimSpace(code))
}

// IsRecoveryCodeShape reports whether s looks like a recovery code
// rather than a 6-digit TOTP code: anything that is not exactly six
// digits is tried as a recovery code first.
func IsRecoveryCodeShape(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) == Digits {
		for _, c := range s {
			if c < '0' || c > '9' {
				return true
			}
		}
		return false
	}
	return true
}
