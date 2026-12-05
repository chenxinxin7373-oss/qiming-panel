package certdist

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The PEM blobs below are obviously fake test values — a truncated
// header and a made-up body, never a real certificate or key. They
// only exercise the file round-trip and the fingerprint, never any
// TLS handshake.
var (
	testCertPEM = []byte("-----BEGIN CERTIFICATE-----\nZmFrZWNlcnQ=\n-----END CERTIFICATE-----\n")
	testKeyPEM  = []byte("-----BEGIN PRIVATE KEY-----\nZmFrZWtleQ==\n-----END PRIVATE KEY-----\n")
)

func TestCertFileNameAndPaths(t *testing.T) {
	crt, key := CertFileName("panel.example.com")
	if crt != "certs/panel.example.com.crt" || key != "certs/panel.example.com.key" {
		t.Fatalf("CertFileName = %q, %q", crt, key)
	}
	// Forward slashes in the relative form, even though the absolute
	// form is OS-native.
	if !strings.Contains(crt, "/") || strings.Contains(crt, "\\") {
		t.Fatalf("relative path must use forward slashes: %q", crt)
	}
	absCrt, absKey := CertFilePaths("/var/lib/qiming", "panel.example.com")
	if absCrt != filepath.Join("/var/lib/qiming", "certs", "panel.example.com.crt") ||
		absKey != filepath.Join("/var/lib/qiming", "certs", "panel.example.com.key") {
		t.Fatalf("CertFilePaths = %q, %q", absCrt, absKey)
	}
}

func TestFingerprint(t *testing.T) {
	if Fingerprint(testCertPEM) != Fingerprint(testCertPEM) {
		t.Fatal("fingerprint must be deterministic")
	}
	if Fingerprint(testCertPEM) == Fingerprint(testKeyPEM) {
		t.Fatal("different blobs must have different fingerprints")
	}
	if len(Fingerprint(testCertPEM)) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex chars", Fingerprint(testCertPEM))
	}
}

func TestWriteReadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := WriteFiles(dir, "panel.example.com", testCertPEM, testKeyPEM); err != nil {
		t.Fatalf("WriteFiles: %v", err)
	}
	// The certs dir is 0700 and the files are 0600 — the key is as
	// sensitive as the ACME account key in the cache.
	if st, err := os.Stat(filepath.Join(dir, "certs")); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("certs dir mode = %v, err = %v", st.Mode(), err)
	}
	for _, p := range []string{"panel.example.com.crt", "panel.example.com.key"} {
		st, err := os.Stat(filepath.Join(dir, "certs", p))
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, want 0600", p, st.Mode())
		}
	}
	cert, key, err := ReadFiles(dir, "panel.example.com")
	if err != nil {
		t.Fatalf("ReadFiles: %v", err)
	}
	if string(cert) != string(testCertPEM) || string(key) != string(testKeyPEM) {
		t.Fatalf("round-trip mismatch: cert=%q key=%q", cert, key)
	}
}

func TestWriteFilesNoOpWhenUnchanged(t *testing.T) {
	dir := t.TempDir()
	if err := WriteFiles(dir, "panel.example.com", testCertPEM, testKeyPEM); err != nil {
		t.Fatalf("WriteFiles: %v", err)
	}
	crtPath := filepath.Join(dir, "certs", "panel.example.com.crt")
	before, err := os.Stat(crtPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	// A re-delivery of the same certificate must not churn the file.
	if err := WriteFiles(dir, "panel.example.com", testCertPEM, testKeyPEM); err != nil {
		t.Fatalf("WriteFiles again: %v", err)
	}
	after, err := os.Stat(crtPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("unchanged write must not touch the file")
	}
	// A changed certificate must replace it.
	other := []byte("-----BEGIN CERTIFICATE-----\nZGlmZmVyZW50\n-----END CERTIFICATE-----\n")
	if err := WriteFiles(dir, "panel.example.com", other, testKeyPEM); err != nil {
		t.Fatalf("WriteFiles changed: %v", err)
	}
	cert, _, err := ReadFiles(dir, "panel.example.com")
	if err != nil {
		t.Fatalf("ReadFiles: %v", err)
	}
	if string(cert) != string(other) {
		t.Fatalf("changed cert not written: %q", cert)
	}
}

func TestWriteFilesRejects(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name   string
		domain string
		cert   []byte
		key    []byte
	}{
		{"empty domain", "", testCertPEM, testKeyPEM},
		{"empty cert", "panel.example.com", nil, testKeyPEM},
		{"empty key", "panel.example.com", testCertPEM, nil},
	} {
		if err := WriteFiles(dir, tc.domain, tc.cert, tc.key); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

func TestResolveCertPaths(t *testing.T) {
	cfg := []byte(`{"inbounds":[
		{"port":8446,"protocol":"hysteria","streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"panel.example.com","certificates":[{"certificateFile":"certs/panel.example.com.crt","keyFile":"certs/panel.example.com.key"}]}}},
		{"port":8447,"protocol":"trojan","streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"panel.example.com","certificates":[{"certificateFile":"/abs/other.crt","keyFile":"/abs/other.key"}]}}},
		{"port":443,"protocol":"vless","streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"www.example.com:443"}}}
	]}`)
	out, err := ResolveCertPaths(cfg, "/var/lib/qiming")
	if err != nil {
		t.Fatalf("ResolveCertPaths: %v", err)
	}
	var parsed struct {
		Inbounds []struct {
			StreamSettings struct {
				TLS struct {
					Cert []struct {
						CertFile string `json:"certificateFile"`
						KeyFile  string `json:"keyFile"`
					} `json:"certificates"`
				} `json:"tlsSettings"`
				Reality struct {
					Dest string `json:"dest"`
				} `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// Relative distribution paths become absolute under the config dir.
	rel := parsed.Inbounds[0].StreamSettings.TLS.Cert
	if len(rel) != 1 || rel[0].CertFile != filepath.Join("/var/lib/qiming", "certs", "panel.example.com.crt") ||
		rel[0].KeyFile != filepath.Join("/var/lib/qiming", "certs", "panel.example.com.key") {
		t.Fatalf("relative paths not resolved: %+v", rel)
	}
	// Absolute paths pass through unchanged.
	abs := parsed.Inbounds[1].StreamSettings.TLS.Cert
	if len(abs) != 1 || abs[0].CertFile != "/abs/other.crt" || abs[0].KeyFile != "/abs/other.key" {
		t.Fatalf("absolute paths changed: %+v", abs)
	}
	// A non-TLS inbound is untouched.
	if parsed.Inbounds[2].StreamSettings.Reality.Dest != "www.example.com:443" {
		t.Fatalf("reality inbound changed: %+v", parsed.Inbounds[2])
	}
	// Invalid JSON is an error, not a silent pass-through.
	if _, err := ResolveCertPaths([]byte("{not json"), "/var/lib/qiming"); err == nil {
		t.Fatal("invalid JSON must be rejected")
	}
}

func TestIsRelativeCertPath(t *testing.T) {
	for _, tc := range []struct {
		p    string
		want bool
	}{
		{"certs/panel.example.com.crt", true},
		{"certs/panel.example.com.key", true},
		{"/var/lib/qiming/certs/panel.example.com.crt", false},
		{"panel.example.com.crt", false},
		{"", false},
	} {
		if got := IsRelativeCertPath(tc.p); got != tc.want {
			t.Fatalf("IsRelativeCertPath(%q) = %v, want %v", tc.p, got, tc.want)
		}
	}
}
