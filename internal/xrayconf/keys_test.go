package xrayconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cannedX25519 = `PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
Password (PublicKey): AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg
Hash32: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
`

func TestParseRealityKeypairOutput(t *testing.T) {
	kp, err := ParseRealityKeypairOutput(cannedX25519)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if kp.PrivateKey != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("private key mismatch: %q", kp.PrivateKey)
	}
	if kp.PublicKey != "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg" {
		t.Fatalf("public key mismatch: %q", kp.PublicKey)
	}
	// Garbage in, error out — never a half keypair.
	for _, bad := range []string{"", "PrivateKey: abc\n", "nothing here\n"} {
		if _, err := ParseRealityKeypairOutput(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestGenerateRealityKeypairRealBinary(t *testing.T) {
	bin := filepath.Join("..", "..", ".tools", "xray", "xray")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("no test xray binary at .tools/xray/xray")
	}
	abs, err := filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := GenerateRealityKeypair(abs)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !looksLikeX25519Key(kp.PrivateKey) || !looksLikeX25519Key(kp.PublicKey) {
		t.Fatalf("generated keys have wrong shape: %+v", kp)
	}
	if kp.PrivateKey == kp.PublicKey {
		t.Fatalf("private and public keys must differ")
	}
	// Two generations must differ (fresh randomness each time).
	kp2, err := GenerateRealityKeypair(abs)
	if err != nil {
		t.Fatalf("generate again: %v", err)
	}
	if kp.PrivateKey == kp2.PrivateKey {
		t.Fatalf("keypair generation is not random")
	}
}

func TestGenerateRealityKeypairMissingBinary(t *testing.T) {
	if _, err := GenerateRealityKeypair("/nonexistent/qiming-test-xray"); err == nil {
		t.Fatalf("expected error for a missing xray binary")
	}
}

func TestNormalizeDest(t *testing.T) {
	cases := []struct {
		in, wantNorm, wantHost string
		wantErr                bool
	}{
		{"www.microsoft.com", "www.microsoft.com:443", "www.microsoft.com", false},
		{"www.microsoft.com:443", "www.microsoft.com:443", "www.microsoft.com", false},
		{"  dl.google.com:8443  ", "dl.google.com:8443", "dl.google.com", false},
		{"127.0.0.1", "127.0.0.1:443", "127.0.0.1", false},
		{"", "", "", true},
		{"https://www.microsoft.com", "", "", true},
		{"www.microsoft.com/path", "", "", true},
		{"www.microsoft.com:0", "", "", true},
		{"www.microsoft.com:99999", "", "", true},
		{":443", "", "", true},
	}
	for _, c := range cases {
		norm, host, err := NormalizeDest(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("NormalizeDest(%q): expected error", c.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeDest(%q): %v", c.in, err)
			continue
		}
		if norm != c.wantNorm || host != c.wantHost {
			t.Errorf("NormalizeDest(%q) = (%q, %q), want (%q, %q)", c.in, norm, host, c.wantNorm, c.wantHost)
		}
	}
}

func TestValidateShortID(t *testing.T) {
	for _, good := range []string{"a1b2c3d4", "00", "0123456789abcdef"} {
		if err := ValidateShortID(good); err != nil {
			t.Errorf("ValidateShortID(%q): %v", good, err)
		}
	}
	for _, bad := range []string{"", "zz", "a1b2c3d", "0123456789abcdef00ff"} {
		if err := ValidateShortID(bad); err == nil {
			t.Errorf("ValidateShortID(%q): expected error", bad)
		}
	}
}

func TestBuildSimpleInbound(t *testing.T) {
	keys := RealityKeypair{
		PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		PublicKey:  "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg",
	}
	settings, stream, err := BuildSimpleInbound(443, "www.microsoft.com", "", keys, "a1b2c3d4", "")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if string(settings) != `{"clients":[],"decryption":"none"}` {
		t.Fatalf("settings = %s", settings)
	}
	s := string(stream)
	for _, want := range []string{
		`"network":"tcp"`, `"security":"reality"`,
		`"dest":"www.microsoft.com:443"`, `"serverNames":["www.microsoft.com"]`,
		`"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`,
		`"publicKey":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg"`,
		`"shortId":"a1b2c3d4"`, `"fingerprint":"chrome"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("stream %s is missing %s", s, want)
		}
	}
	// A bare host dest gets :443; an explicit port is kept.
	_, stream2, err := BuildSimpleInbound(8443, "dl.google.com:8443", "firefox", keys, "00112233", "")
	if err != nil {
		t.Fatalf("build with explicit port: %v", err)
	}
	if !strings.Contains(string(stream2), `"dest":"dl.google.com:8443"`) {
		t.Fatalf("stream2 = %s", stream2)
	}
	if !strings.Contains(string(stream2), `"fingerprint":"firefox"`) {
		t.Fatalf("stream2 = %s", stream2)
	}
	// Errors: bad port, bad dest, bad fingerprint, missing keys, bad shortId.
	bad := []struct {
		port        int
		dest, fp    string
		keys        RealityKeypair
		shortID     string
	}{
		{0, "www.microsoft.com", "", keys, "a1b2c3d4"},
		{443, "", "", keys, "a1b2c3d4"},
		{443, "www.microsoft.com", "not-a-fingerprint", keys, "a1b2c3d4"},
		{443, "www.microsoft.com", "", RealityKeypair{}, "a1b2c3d4"},
		{443, "www.microsoft.com", "", keys, ""},
	}
	for i, b := range bad {
		if _, _, err := BuildSimpleInbound(b.port, b.dest, b.fp, b.keys, b.shortID, ""); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}
