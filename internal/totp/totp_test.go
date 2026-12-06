package totp

import (
	"strings"
	"testing"
	"time"
)

func TestValidateRoundTripAndDrift(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	now := time.Now().UTC()
	code, err := GenerateCodeAt(secret, now)
	if err != nil {
		t.Fatalf("GenerateCodeAt: %v", err)
	}
	if !Validate(secret, code, now) {
		t.Fatal("current code must validate")
	}
	// One step of clock skew either way is accepted.
	prev, _ := GenerateCodeAt(secret, now.Add(-Period*time.Second))
	next, _ := GenerateCodeAt(secret, now.Add(Period*time.Second))
	if !Validate(secret, prev, now) {
		t.Fatal("code from one step ago must validate (skew 1)")
	}
	if !Validate(secret, next, now) {
		t.Fatal("code from one step ahead must validate (skew 1)")
	}
	// Two steps away is rejected.
	far, _ := GenerateCodeAt(secret, now.Add(-2*Period*time.Second))
	if Validate(secret, far, now) {
		t.Fatal("code from two steps ago must not validate")
	}
	farFuture, _ := GenerateCodeAt(secret, now.Add(2*Period*time.Second))
	if Validate(secret, farFuture, now) {
		t.Fatal("code from two steps ahead must not validate")
	}
	// Wrong code, wrong secret, malformed codes.
	if Validate(secret, "000000", now) && code != "000000" {
		t.Fatal("wrong code must not validate")
	}
	other, _ := GenerateSecret()
	if Validate(other, code, now) {
		t.Fatal("code for another secret must not validate")
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", " 12345", "abcdef"} {
		if Validate(secret, bad, now) {
			t.Fatalf("malformed code %q must not validate", bad)
		}
	}
	// Whitespace around a good code is tolerated.
	if !Validate(secret, " "+code+" ", now) {
		t.Fatal("code with surrounding whitespace must validate")
	}
}

func TestProvisioningURI(t *testing.T) {
	uri := ProvisioningURI("JBSWY3DPEHPK3PXP", "admin")
	if !strings.HasPrefix(uri, "otpauth://totp/Qiming:admin?secret=JBSWY3DPEHPK3PXP") {
		t.Fatalf("unexpected URI: %s", uri)
	}
	if !strings.Contains(uri, "issuer=Qiming") || !strings.Contains(uri, "period=30") || !strings.Contains(uri, "digits=6") {
		t.Fatalf("URI missing parameters: %s", uri)
	}
}

func TestEncryptDecryptSecret(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	enc, err := EncryptSecret(key, "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	if enc == "JBSWY3DPEHPK3PXP" || strings.Contains(enc, "JBSWY3DPEHPK3PXP") {
		t.Fatal("ciphertext must not contain the plaintext secret")
	}
	// Same secret encrypts differently each time (random nonce).
	enc2, err := EncryptSecret(key, "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("EncryptSecret: %v", err)
	}
	if enc == enc2 {
		t.Fatal("two encryptions of one secret must differ")
	}
	plain, err := DecryptSecret(key, enc)
	if err != nil || plain != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("DecryptSecret: %q, %v", plain, err)
	}
	wrongKey := make([]byte, 32)
	for i := range wrongKey {
		wrongKey[i] = byte(255 - i)
	}
	if _, err := DecryptSecret(wrongKey, enc); err == nil {
		t.Fatal("decrypt with the wrong key must fail")
	}
	if _, err := DecryptSecret(key, enc[:len(enc)-4]+"AAAA"); err == nil {
		t.Fatal("decrypt of tampered ciphertext must fail")
	}
}

func TestRecoveryCodes(t *testing.T) {
	plain, hashes, err := GenerateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(plain) != RecoveryCodeCount || len(hashes) != RecoveryCodeCount {
		t.Fatalf("got %d plaintext / %d hashes, want %d", len(plain), len(hashes), RecoveryCodeCount)
	}
	seen := map[string]bool{}
	for i, code := range plain {
		if len(code) != 14 || code[4] != '-' || code[9] != '-' {
			t.Fatalf("code %q has the wrong shape", code)
		}
		if seen[code] {
			t.Fatalf("duplicate code %q", code)
		}
		seen[code] = true
		if hashes[i] == code || strings.Contains(hashes[i], code) {
			t.Fatal("hash must not contain the plaintext code")
		}
		if HashRecoveryCode(code) != hashes[i] {
			t.Fatalf("HashRecoveryCode mismatch for %q", code)
		}
		// Normalization: dashes / case / spaces do not matter.
		if HashRecoveryCode(strings.ToLower(strings.ReplaceAll(code, "-", ""))) != hashes[i] {
			t.Fatal("normalized recovery code must hash the same")
		}
	}
}

func TestIsRecoveryCodeShape(t *testing.T) {
	if IsRecoveryCodeShape("123456") {
		t.Fatal("6 digits is a TOTP code, not a recovery code")
	}
	for _, s := range []string{"ABCD-EFGH-IJKL", "12345", "1234567", "12345a", "abcd", ""} {
		if !IsRecoveryCodeShape(s) {
			t.Fatalf("%q should be treated as a recovery code shape", s)
		}
	}
}
