package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateDomain(t *testing.T) {
	good := []string{"panel.example.com", "qiming.example.org", "a-b.example.co.uk", "EXAMPLE.COM"}
	for _, d := range good {
		if err := ValidateDomain(d); err != nil {
			t.Errorf("ValidateDomain(%q) = %v, want nil", d, err)
		}
	}
	bad := map[string]string{
		"":                 "empty",
		"localhost":        "no dot",
		"192.0.2.1":        "IP",
		"*.example.com":    "wildcard",
		"exa mple.com":     "space",
		"-bad.example.com": "leading hyphen",
		"bad-.example.com": "trailing hyphen",
		"a.b":              "one-char TLD",
		"example..com":     "empty label",
	}
	for d, why := range bad {
		if err := ValidateDomain(d); err == nil {
			t.Errorf("ValidateDomain(%q) = nil, want error (%s)", d, why)
		}
	}
	if got := NormalizeDomain("  Panel.Example.COM. "); got != "panel.example.com" {
		t.Errorf("NormalizeDomain = %q, want panel.example.com", got)
	}
}

func TestConfigValidate(t *testing.T) {
	base := Config{Domain: "panel.example.com", CacheDir: t.TempDir()}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	for name, mut := range map[string]func(*Config){
		"bad domain":   func(c *Config) { c.Domain = "localhost" },
		"bad email":    func(c *Config) { c.Email = "not-an-email" },
		"no cache dir": func(c *Config) { c.CacheDir = "" },
	} {
		c := base
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", name)
		}
	}
}

func TestDirectoryURL(t *testing.T) {
	prod := Config{Domain: "panel.example.com", CacheDir: t.TempDir(), Staging: false}
	if got := prod.EffectiveDirectoryURL(); !strings.Contains(got, "acme-v02.api.letsencrypt.org") {
		t.Errorf("production directory = %q", got)
	}
	staging := prod
	staging.Staging = true
	if got := staging.EffectiveDirectoryURL(); !strings.Contains(got, "acme-staging-v02") {
		t.Errorf("staging directory = %q", got)
	}
	override := prod
	override.DirectoryURL = "https://127.0.0.1:14000/dir"
	if got := override.EffectiveDirectoryURL(); got != override.DirectoryURL {
		t.Errorf("override directory = %q", got)
	}
}

func TestNewManagerBadConfig(t *testing.T) {
	if _, err := NewManager(Config{Domain: "localhost", CacheDir: t.TempDir()}, nil); err == nil {
		t.Error("NewManager(localhost) = nil error, want error")
	}
}

func TestGetCertificateRejectsOtherDomain(t *testing.T) {
	mgr, err := NewManager(Config{Domain: "panel.example.com", CacheDir: t.TempDir(), Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	// HostPolicy must reject a different SNI before any network is
	// touched — no ACME server is running in this test.
	_, err = mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.com"})
	if err == nil {
		t.Error("GetCertificate(other domain) = nil error, want HostPolicy rejection")
	}
}

// Regression test for the autocert HostWhitelist footgun: the HTTP-01
// handler passes r.Host — which carries the port ("panel.example.com:80")
// — to the host policy, while GetCertificate passes the bare SNI name.
// A literal whitelist would 403 every HTTP-01 validation, leaving only
// TLS-ALPN-01 working.
func TestHostPolicyStripsPort(t *testing.T) {
	p := hostPolicy("panel.example.com")
	for _, host := range []string{"panel.example.com", "panel.example.com:80", "panel.example.com:443"} {
		if err := p(context.Background(), host); err != nil {
			t.Errorf("hostPolicy(%q) = %v, want nil", host, err)
		}
	}
	for _, host := range []string{"other.example.com", "other.example.com:80", "panel.example.com.evil.com", ""} {
		if err := p(context.Background(), host); err == nil {
			t.Errorf("hostPolicy(%q) = nil, want rejection", host)
		}
	}
}

func TestStatusNoCert(t *testing.T) {
	mgr, err := NewManager(Config{Domain: "panel.example.com", CacheDir: t.TempDir(), Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	st := mgr.Status(context.Background())
	if !st.Enabled || st.Domain != "panel.example.com" || !st.Staging || st.HasCert || !st.AutoRenew {
		t.Errorf("status with no cert = %+v", st)
	}
	if err := mgr.ForceRenew(context.Background()); err == nil {
		t.Error("ForceRenew with no cert = nil error, want error")
	}
}

// writeCachedCert drops a self-signed cert + key into a DirCache-shaped
// directory (key PEM first, then cert PEM — the autocert layout), so
// Status can report it from the cache without any issuance.
func writeCachedCert(t *testing.T, dir, domain string, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"Test CA"}, CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	var buf []byte
	buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...)
	buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(filepath.Join(dir, domain), buf, 0o600); err != nil {
		t.Fatalf("write cache file: %v", err)
	}
}

func TestStatusFromCache(t *testing.T) {
	dir := t.TempDir()
	notAfter := time.Now().Add(45 * 24 * time.Hour)
	writeCachedCert(t, dir, "panel.example.com", notAfter)
	mgr, err := NewManager(Config{Domain: "panel.example.com", CacheDir: dir, Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	st := mgr.Status(context.Background())
	if !st.HasCert || st.Source != "cache" || st.Issuer != "Test CA" {
		t.Errorf("status from cache = %+v", st)
	}
	if st.DaysLeft < 44 || st.DaysLeft > 45 {
		t.Errorf("days left = %d, want ~45", st.DaysLeft)
	}
	if st.RenewalDue {
		t.Error("45-day cert should not be renewal-due")
	}
	// A cert inside the renewal window reports due.
	dir2 := t.TempDir()
	writeCachedCert(t, dir2, "panel.example.com", time.Now().Add(10*24*time.Hour))
	mgr2, err := NewManager(Config{Domain: "panel.example.com", CacheDir: dir2, Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if st2 := mgr2.Status(context.Background()); !st2.RenewalDue {
		t.Errorf("10-day cert should be renewal-due, got %+v", st2)
	}
}

func TestForceRenewRestoresCacheOnFailure(t *testing.T) {
	// A cached cert exists, but the ACME directory is unreachable:
	// ForceRenew must fail AND leave the cached certificate intact,
	// so the Master keeps serving what it already had.
	dir := t.TempDir()
	writeCachedCert(t, dir, "panel.example.com", time.Now().Add(45*24*time.Hour))
	mgr, err := NewManager(Config{
		Domain: "panel.example.com", CacheDir: dir, Staging: true,
		DirectoryURL: "https://127.0.0.1:9/dir", InsecureDirectory: true,
	}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if !mgr.Status(context.Background()).HasCert {
		t.Fatal("setup: status should show the cached cert")
	}
	if err := mgr.ForceRenew(context.Background()); err == nil {
		t.Fatal("ForceRenew against an unreachable directory = nil error, want error")
	}
	st := mgr.Status(context.Background())
	if !st.HasCert {
		t.Error("ForceRenew failure destroyed the cached cert; it must be restored")
	}
	if st.Source != "cache" && st.Source != "memory" {
		t.Errorf("status after failed renew = %+v", st)
	}
}

func TestHolderSwap(t *testing.T) {
	h := NewHolder(nil)
	if h.Enabled() {
		t.Error("empty holder should not be enabled")
	}
	if _, err := h.GetCertificate(&tls.ClientHelloInfo{ServerName: "panel.example.com"}); err == nil {
		t.Error("GetCertificate with no manager = nil error, want error")
	}
	mgr, err := NewManager(Config{Domain: "panel.example.com", CacheDir: t.TempDir(), Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h.Set(mgr)
	if !h.Enabled() || h.Get() != mgr {
		t.Error("holder swap did not install the manager")
	}
	// The Holder TLS config delegates: a wrong SNI is rejected through
	// it, proving the live-swap path is wired.
	tlsCfg := h.TLSConfig()
	if _, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "other.example.com"}); err == nil {
		t.Error("holder TLSConfig accepted a non-whitelisted SNI")
	}
}

// TestExportPEMFromCache pins the certificate-distribution export
// (ADR-014 §4): the Master exports the current cached certificate +
// key as PEM, split by block type, so TLS inbounds can reference
// files. The exported pair must load as a real tls.Certificate for
// the panel domain, and an empty cache must error — never silently
// export nothing.
func TestExportPEMFromCache(t *testing.T) {
	dir := t.TempDir()
	notAfter := time.Now().Add(45 * 24 * time.Hour)
	writeCachedCert(t, dir, "panel.example.com", notAfter)
	mgr, err := NewManager(Config{Domain: "panel.example.com", CacheDir: dir, Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	certPEM, keyPEM, err := mgr.ExportPEM(context.Background())
	if err != nil {
		t.Fatalf("ExportPEM: %v", err)
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatal("ExportPEM returned empty PEM")
	}
	// The split is by block type: the cert blob holds only
	// CERTIFICATE blocks, the key blob only the private key.
	if strings.Contains(string(certPEM), "PRIVATE KEY") {
		t.Fatal("cert PEM must not contain the private key")
	}
	if strings.Contains(string(keyPEM), "CERTIFICATE") {
		t.Fatal("key PEM must not contain the certificate")
	}
	// The pair loads and matches the cached leaf.
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if leaf.DNSNames[0] != "panel.example.com" || !leaf.NotAfter.Truncate(time.Second).Equal(notAfter.Truncate(time.Second)) {
		t.Fatalf("leaf = %+v", leaf)
	}
	// A second export is identical — the cache did not change.
	certPEM2, keyPEM2, err := mgr.ExportPEM(context.Background())
	if err != nil {
		t.Fatalf("ExportPEM again: %v", err)
	}
	if string(certPEM) != string(certPEM2) || string(keyPEM) != string(keyPEM2) {
		t.Fatal("ExportPEM is not stable for an unchanged cache")
	}
}

// TestExportPEMNoCert errors when there is nothing to export: a TLS
// inbound must fail loudly at build time, never ship a config that
// points at a missing file.
func TestExportPEMNoCert(t *testing.T) {
	mgr, err := NewManager(Config{Domain: "panel.example.com", CacheDir: t.TempDir(), Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, _, err := mgr.ExportPEM(context.Background()); err == nil {
		t.Fatal("ExportPEM with no cached cert = nil error, want error")
	}
}

// newLeafCert builds an in-memory leaf certificate for noteServed:
// a fresh issuance the manager has not seen before.
func newLeafCert(t *testing.T, domain string, notAfter time.Time) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{Organization: []string{"Test CA"}, CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}}
}

// TestOnChangeFiresOnlyOnNewLeaf pins the renewal hook (ADR-014 §4):
// serving a leaf the manager has not seen before fires OnChange
// once with the domain; serving the same leaf again does not fire,
// so a renewal triggers exactly one re-issue of the TLS inbounds.
// Serving the cached leaf for the first time after a restart is NOT
// a new leaf: NewManager primes the known-leaf baseline from the
// cache, so the first handshake must not fire (previously it did,
// logging a bogus "cert: renewed" and bumping every TLS inbound's
// version once per restart).
func TestOnChangeFiresOnlyOnNewLeaf(t *testing.T) {
	dir := t.TempDir()
	writeCachedCert(t, dir, "panel.example.com", time.Now().Add(45*24*time.Hour))
	mgr, err := NewManager(Config{Domain: "panel.example.com", CacheDir: dir, Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	fired := make(chan string, 2)
	mgr.SetOnChange(func(domain string) { fired <- domain })
	// The hello must advertise ECDSA support: autocert serves an
	// ECDSA cert only to clients that support it, and looks up the
	// RSA ("+rsa") cache key otherwise — a bare ClientHelloInfo
	// would miss the cached ECDSA cert and try to issue instead.
	// supportsECDSA needs both a signature scheme and a cipher
	// suite, so both are set.
	hello := &tls.ClientHelloInfo{
		ServerName:       "panel.example.com",
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	}
	if _, err := mgr.GetCertificate(hello); err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	// First serve after (re)construction serves the cached leaf:
	// not a renewal, so no fire.
	select {
	case d := <-fired:
		t.Fatalf("OnChange fired for the cached leaf after restart: %q", d)
	case <-time.After(300 * time.Millisecond):
	}
	// A genuinely new leaf (a renewal) fires exactly once.
	renewed := newLeafCert(t, "panel.example.com", time.Now().Add(90*24*time.Hour))
	mgr.noteServed(renewed)
	select {
	case d := <-fired:
		if d != "panel.example.com" {
			t.Fatalf("OnChange domain = %q", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnChange did not fire on a new leaf")
	}
	// The same leaf again: no second fire. (noteServed directly:
	// a GetCertificate here would serve the older cached leaf and
	// correctly look like a change again.)
	mgr.noteServed(renewed)
	select {
	case d := <-fired:
		t.Fatalf("OnChange fired again for the same leaf: %q", d)
	case <-time.After(200 * time.Millisecond):
	}
}
