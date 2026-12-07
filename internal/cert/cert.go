// Package cert implements ACME automatic certificates for the Master
// (ADR-006), built on golang.org/x/crypto/acme/autocert — no
// hand-rolled ACME protocol.
//
// What it does:
//   - obtain a certificate for one configured domain from Let's Encrypt
//     (HTTP-01 on :80 and TLS-ALPN-01 on :443; both are served by
//     autocert, so whichever port the CA can reach is enough);
//   - cache the certificate + ACME account key under <data-dir>/acme
//     (autocert DirCache) and renew automatically ~30 days before
//     expiry;
//   - expose the certificate status and a manual renewal check to the
//     admin API (internal/api/cert.go).
//
// Security notes:
//   - The ACME account key and the certificate private key live only in
//     the cache directory (0600 files under the 0700 data dir). They are
//     never logged, never returned by any API, and never committed.
//   - Staging is the default: staging certificates are not publicly
//     trusted and exist only to avoid Let's Encrypt rate limits while
//     testing. Production must be enabled explicitly.
package cert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// LetsEncryptStagingURL is the staging ACME directory. Staging is the
// default (see Config.Staging) so a misconfiguration can never burn
// production rate limits.
const LetsEncryptStagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"

// RenewalWindow is how far ahead of expiry autocert starts renewing
// (autocert's own default is ~30 days; the admin "renew" endpoint uses
// the same window to decide whether a manual renewal is due).
const RenewalWindow = 30 * 24 * time.Hour

// Config is the ACME configuration. Domain is the only required field;
// everything else has a safe default. DirectoryURL overrides the
// Let's Encrypt directory (used by the e2e script against a local
// Pebble server); InsecureDirectory skips TLS verification of the
// ACME directory itself and is test-only — never enable it in
// production, it lets anyone impersonate the CA.
type Config struct {
	Domain            string
	Email             string
	Staging           bool
	CacheDir          string
	DirectoryURL      string
	InsecureDirectory bool
}

// Validate checks the config without touching the network. Domain must
// be a real public DNS hostname: autocert cannot issue for IPs,
// wildcards, or bare names, and Let's Encrypt cannot issue for
// localhost either.
func (c Config) Validate() error {
	if err := ValidateDomain(c.Domain); err != nil {
		return err
	}
	if c.Email != "" {
		if _, err := mail.ParseAddress(c.Email); err != nil {
			return fmt.Errorf("invalid ACME email %q: %w", c.Email, err)
		}
	}
	if c.CacheDir == "" {
		return errors.New("ACME cache directory is required")
	}
	return nil
}

// ValidateDomain reports whether domain can be a certificate domain.
// It is shared with the admin API so a bad domain is rejected the same
// way at startup and at runtime.
func ValidateDomain(domain string) error {
	d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if d == "" {
		return errors.New("domain is required")
	}
	if len(d) > 253 {
		return errors.New("domain is too long (max 253 characters)")
	}
	if strings.HasPrefix(d, "*.") {
		return errors.New("wildcard domains are not supported (HTTP-01/TLS-ALPN-01 cannot issue them)")
	}
	if ip := net.ParseIP(d); ip != nil {
		return fmt.Errorf("domain %q is an IP address, certificates need a DNS hostname", d)
	}
	if !strings.Contains(d, ".") {
		return fmt.Errorf("domain %q has no dot (e.g. \"panel.example.com\")", d)
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return fmt.Errorf("domain %q has an empty or over-long label", d)
		}
		if strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return fmt.Errorf("domain %q has a label starting or ending with '-'", d)
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("domain %q contains an invalid character %q", d, r)
			}
		}
	}
	if tld := labels[len(labels)-1]; len(tld) < 2 {
		return fmt.Errorf("domain %q has a one-character TLD", d)
	}
	return nil
}

// NormalizeDomain lowercases and trims a domain for storage/comparison.
func NormalizeDomain(domain string) string {
	return strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(domain), ".")))
}

// EffectiveDirectoryURL returns the ACME directory the manager talks to.
func (c Config) EffectiveDirectoryURL() string {
	if c.DirectoryURL != "" {
		return c.DirectoryURL
	}
	if c.Staging {
		return LetsEncryptStagingURL
	}
	return acme.LetsEncryptURL
}

// issuedCert is the in-memory record of the last certificate this
// Manager served (populated on first handshake / issuance).
type issuedCert struct {
	Issuer   string
	NotAfter time.Time
}

// Status is the certificate state reported by the admin API.
type Status struct {
	Enabled      bool      `json:"enabled"`
	Domain       string    `json:"domain"`
	Staging      bool      `json:"staging"`
	DirectoryURL string    `json:"directory_url,omitempty"`
	HasCert      bool      `json:"has_cert"`
	Issuer       string    `json:"issuer,omitempty"`
	NotAfter     time.Time `json:"not_after,omitempty"`
	DaysLeft     int       `json:"days_left,omitempty"`
	AutoRenew    bool      `json:"auto_renew"`
	CacheDir     string    `json:"cache_dir"`
	Source       string    `json:"source,omitempty"` // "memory" | "cache" | "" (no cert yet)
	RenewalDue   bool      `json:"renewal_due"`
}

// Manager wraps autocert.Manager. It is safe for concurrent use by
// the TLS handshake path and the admin API.
type Manager struct {
	cfg    Config
	m      *autocert.Manager
	record func(cert core.Certificate) // optional: persist newly issued certs
	// onChange, when set, is called (in a goroutine, best-effort)
	// whenever a NEW leaf certificate is served for the first time —
	// a fresh issuance or a renewal. The Master uses it to export
	// the certificate to the TLS inbounds and mark them pending
	// (internal/certdist, ADR-014 §4). It is never called for a
	// repeat handshake serving the same leaf, or for the first
	// handshake after a restart serving the cached leaf (that leaf
	// is primed into seen at construction, see NewManager).
	onChange func(domain string)

	mu sync.Mutex
	// last is the last certificate actually served this process
	// (Status reports it as Source "memory").
	last *issuedCert
	// seen is the leaf this Manager already knows about: the last
	// served leaf, or the cached leaf primed at construction when
	// the process has not served anything yet. noteServed compares
	// against seen, not last — otherwise the first handshake after
	// a restart (last == nil, same cached leaf) would look like a
	// renewal, log "cert: renewed", and bump every TLS inbound's
	// version once for no reason.
	seen *issuedCert
}

// SetOnChange installs the new-certificate hook (see onChange).
// ForceRenew propagates it to the fresh Manager it builds, so a
// forced renewal still notifies.
func (m *Manager) SetOnChange(fn func(domain string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onChange = fn
}

// hostPolicy allows exactly the configured domain. It strips any port
// suffix first: autocert's HTTP-01 handler passes r.Host (e.g.
// "example.com:80") to the policy, while GetCertificate passes the bare
// SNI name ("example.com"). autocert.HostWhitelist compares literally,
// so with it HTTP-01 would always 403 and only TLS-ALPN-01 could ever
// succeed.
func hostPolicy(domain string) autocert.HostPolicy {
	return func(_ context.Context, host string) error {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != domain {
			return fmt.Errorf("acme/autocert: host %q is not the configured domain %q", host, domain)
		}
		return nil
	}
}

// NewManager builds a Manager. The cache directory is created by
// autocert on first use. record, when non-nil, is called (in a
// goroutine, best-effort) whenever a newly issued certificate is
// served for the first time — it is how the certificates table gets
// its rows; the TLS handshake never waits for it.
func NewManager(cfg Config, record func(cert core.Certificate)) (*Manager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.Domain = NormalizeDomain(cfg.Domain)
	client := &acme.Client{DirectoryURL: cfg.EffectiveDirectoryURL()}
	if cfg.InsecureDirectory {
		client.HTTPClient = insecureHTTPClient()
	}
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: hostPolicy(cfg.Domain),
		Email:      cfg.Email,
		Cache:      autocert.DirCache(cfg.CacheDir),
		Client:     client,
	}
	// Prime http-01 support. autocert only tries the "http-01" challenge
	// if HTTPHandler was called at least once ("If HTTPHandler is never
	// called, the Manager will only use the tls-alpn-01 challenge").
	// Qiming's :80 listener calls HTTPHandler per incoming request,
	// which is too late for the first issuance: when the panel TLS port
	// is not :443 (e.g. an Xray inbound owns 443), LE validates
	// tls-alpn-01 against :443, so that challenge can never succeed;
	// autocert then retries with a fresh order, but its per-flow
	// challenge-type index is already exhausted, and the issuance
	// fails with "no viable challenge type found" without http-01
	// ever being tried. Calling HTTPHandler once here marks http-01
	// as available from the start; the returned handler is discarded.
	_ = m.HTTPHandler(nil)
	mgr := &Manager{cfg: cfg, m: m, record: record}
	// Prime the known-leaf baseline from the on-disk cache, so the
	// first handshake after a restart is not mistaken for a
	// renewal (see seen). With no cached cert yet there is nothing
	// to prime, and the first issuance still fires OnChange.
	mgr.primeFromCache()
	return mgr, nil
}

// primeFromCache records the leaf already in the autocert cache as
// the known leaf, without marking it served: Status still reports
// Source "cache" until a handshake actually serves it, and a
// renewal (a different NotAfter) still fires OnChange.
func (m *Manager) primeFromCache() {
	leaf := m.cachedLeaf(context.Background())
	if leaf == nil {
		return
	}
	m.seen = &issuedCert{Issuer: issuerOf(leaf), NotAfter: leaf.NotAfter}
}

// issuerOf returns the leaf's issuer display name: the first
// Organization entry, falling back to the Common Name.
func issuerOf(leaf *x509.Certificate) string {
	if len(leaf.Issuer.Organization) > 0 {
		return leaf.Issuer.Organization[0]
	}
	return leaf.Issuer.CommonName
}

// Config returns the effective configuration.
func (m *Manager) Config() Config { return m.cfg }

// TLSConfig returns a TLS config for an http.Server: it serves the
// managed certificate and answers TLS-ALPN-01 challenges (the
// acme-tls/1 ALPN entry is what makes that work).
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
		MinVersion:     tls.VersionTLS12,
	}
}

// HTTPHandler wraps a handler with HTTP-01 challenge support for the
// :80 listener. With a nil fallback, non-challenge requests are
// redirected to https (autocert's default).
func (m *Manager) HTTPHandler(fallback http.Handler) http.Handler {
	return m.m.HTTPHandler(fallback)
}

// GetCertificate implements tls.Config.GetCertificate. It delegates to
// autocert and remembers the leaf certificate it served, so Status
// can report issuer/expiry without re-reading the cache.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, err := m.m.GetCertificate(hello)
	if err != nil {
		return nil, err
	}
	m.noteServed(cert)
	return cert, nil
}

// noteServed records a served certificate. It is called on every
// handshake but only persists when the leaf actually changed (a new
// issuance or renewal), so the certificates table gets one row per
// issuance, not one per handshake. The comparison is against seen,
// which NewManager primes from the on-disk cache: a restart serving
// the same cached leaf is not a change.
func (m *Manager) noteServed(cert *tls.Certificate) {
	if len(cert.Certificate) == 0 {
		return
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return
	}
	issuer := issuerOf(leaf)
	m.mu.Lock()
	changed := m.seen == nil || !m.seen.NotAfter.Equal(leaf.NotAfter)
	if changed {
		m.seen = &issuedCert{Issuer: issuer, NotAfter: leaf.NotAfter}
	}
	// last tracks the last leaf actually served, even when it is the
	// primed cached leaf: Status then reports Source "memory" once
	// a handshake has served the certificate.
	m.last = m.seen
	onChange := m.onChange
	m.mu.Unlock()
	if changed && m.record != nil {
		rec := core.Certificate{
			Domain: m.cfg.Domain, Issuer: issuer,
			NotAfter: &leaf.NotAfter, ServerIDs: "[]",
		}
		go m.record(rec)
	}
	if changed && onChange != nil {
		go onChange(m.cfg.Domain)
	}
}

// Status reports the current certificate state. Sources, in order:
// the in-memory last-served cert, then the on-disk autocert cache
// (so a restart still reports a cached cert before the first
// handshake). It never triggers an issuance.
func (m *Manager) Status(ctx context.Context) Status {
	st := Status{
		Enabled: true, Domain: m.cfg.Domain, Staging: m.cfg.Staging,
		DirectoryURL: m.cfg.EffectiveDirectoryURL(),
		AutoRenew:    true, CacheDir: m.cfg.CacheDir,
	}
	m.mu.Lock()
	last := m.last
	m.mu.Unlock()
	if last != nil {
		st.HasCert = true
		st.Issuer = last.Issuer
		st.NotAfter = last.NotAfter
		st.Source = "memory"
	} else if leaf := m.cachedLeaf(ctx); leaf != nil {
		st.HasCert = true
		if len(leaf.Issuer.Organization) > 0 {
			st.Issuer = leaf.Issuer.Organization[0]
		} else if leaf.Issuer.CommonName != "" {
			st.Issuer = leaf.Issuer.CommonName
		}
		st.NotAfter = leaf.NotAfter
		st.Source = "cache"
	}
	if st.HasCert {
		st.DaysLeft = int(time.Until(st.NotAfter).Hours() / 24)
		st.RenewalDue = time.Until(st.NotAfter) <= RenewalWindow
	}
	return st
}

// cachedLeaf parses the leaf certificate from the autocert cache.
// The cache entry for a domain holds the private key PEM followed by
// the certificate chain PEMs; the first CERTIFICATE block is the leaf.
func (m *Manager) cachedLeaf(ctx context.Context) *x509.Certificate {
	if m.m.Cache == nil {
		return nil
	}
	data, err := m.m.Cache.Get(ctx, m.cfg.Domain)
	if err != nil {
		return nil
	}
	rest := data
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if leaf, err := x509.ParseCertificate(block.Bytes); err == nil {
			return leaf
		}
	}
	return nil
}

// ExportPEM returns the current certificate (leaf + chain) and
// private key PEMs from the autocert cache, for distribution to the
// TLS inbounds (internal/certdist, ADR-014 §4). The cache entry for
// a domain holds the private key PEM followed by the certificate
// chain PEMs; the split is by PEM block type, so an RSA key
// ("RSA PRIVATE KEY") and an ECDSA key ("EC PRIVATE KEY" /
// "PRIVATE KEY") are all handled. An error means "no certificate to
// export" — the caller must not build a TLS desired config without
// one, or Xray would fail to start on a missing file.
func (m *Manager) ExportPEM(ctx context.Context) (certPEM, keyPEM []byte, err error) {
	if m.m.Cache == nil {
		return nil, nil, errors.New("no certificate cache configured")
	}
	data, err := m.m.Cache.Get(ctx, m.cfg.Domain)
	if err != nil {
		return nil, nil, fmt.Errorf("no cached certificate for %q: %w", m.cfg.Domain, err)
	}
	var certBuf, keyBuf []byte
	rest := data
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		raw := pem.EncodeToMemory(block)
		if block.Type == "CERTIFICATE" {
			certBuf = append(certBuf, raw...)
		} else {
			keyBuf = append(keyBuf, raw...)
		}
	}
	if len(certBuf) == 0 || len(keyBuf) == 0 {
		return nil, nil, fmt.Errorf("cached certificate for %q is incomplete (missing certificate or key)", m.cfg.Domain)
	}
	return certBuf, keyBuf, nil
}

// ForceRenew forces a fresh issuance for the configured domain: it
// backs up the cached cert/key, evicts them, and asks autocert to
// obtain a new certificate. On failure the backed-up entries are
// restored, so a failed renewal never leaves the Master without the
// certificate it already had. Callers should only invoke it when the
// certificate is actually due (see Status.RenewalDue): every forced
// issuance counts against the CA rate limits.
func (m *Manager) ForceRenew(ctx context.Context) error {
	if !m.Status(ctx).HasCert {
		return errors.New("no certificate issued yet, nothing to renew")
	}
	cache := m.m.Cache
	if cache == nil {
		return errors.New("no certificate cache configured")
	}
	// Back up both possible cache keys: the default ECDSA cert lives
	// under the bare domain, an RSA cert under domain+"+rsa".
	keys := []string{m.cfg.Domain, m.cfg.Domain + "+rsa"}
	saved := map[string][]byte{}
	for _, k := range keys {
		if data, err := cache.Get(ctx, k); err == nil {
			saved[k] = data
		}
	}
	for _, k := range keys {
		_ = cache.Delete(ctx, k)
	}
	// A fresh autocert.Manager has no in-memory cert state, so with
	// the cache evicted its GetCertificate must run a full issuance.
	fresh, err := NewManager(m.cfg, m.record)
	if err != nil {
		m.restoreCache(ctx, cache, saved)
		return err
	}
	// The fresh Manager must notify like this one does: a forced
	// renewal is exactly the event the TLS inbounds need to hear
	// about (ADR-014 §4). Its GetCertificate below fires noteServed
	// on the fresh Manager, which calls this hook.
	fresh.onChange = m.onChange
	hello := &tls.ClientHelloInfo{ServerName: m.cfg.Domain}
	// Call the wrapper (not the inner autocert Manager) so the new
	// certificate is recorded in memory and in the store.
	if _, err := fresh.GetCertificate(hello); err != nil {
		m.restoreCache(ctx, cache, saved)
		return fmt.Errorf("renewal failed: %w", err)
	}
	// Point this Manager at the fresh state (it shares the same cache,
	// so future handshakes see the new certificate). Copy seen too:
	// the fresh Manager's baseline is the new leaf, and without it
	// the next handshake would fire OnChange a second time for a
	// renewal that already fired.
	m.mu.Lock()
	m.m = fresh.m
	m.last = fresh.last
	m.seen = fresh.seen
	m.mu.Unlock()
	return nil
}

func (m *Manager) restoreCache(ctx context.Context, cache autocert.Cache, saved map[string][]byte) {
	for k, data := range saved {
		_ = cache.Put(ctx, k, data)
	}
}

// insecureHTTPClient returns an HTTP client that skips TLS
// verification. It is used ONLY for talking to a test ACME directory
// (local Pebble) when Config.InsecureDirectory is set — never for
// production, where it would let anyone impersonate the CA.
func insecureHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only path, gated by Config.InsecureDirectory
		},
	}
}

// Holder is a live-swappable pointer to the current ACME Manager.
// The TLS server's GetCertificate closure reads through the Holder,
// so POST /cert/domain can swap the domain without restarting the
// Master process. A nil Manager means ACME is off.
type Holder struct {
	mu sync.RWMutex
	m  *Manager
}

// NewHolder builds a Holder around an optional initial Manager.
func NewHolder(m *Manager) *Holder { return &Holder{m: m} }

// Get returns the current Manager, or nil when ACME is off.
func (h *Holder) Get() *Manager {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.m
}

// Set swaps the current Manager (nil disables ACME for new handshakes).
func (h *Holder) Set(m *Manager) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.m = m
}

// Enabled reports whether a Manager is currently installed.
func (h *Holder) Enabled() bool { return h.Get() != nil }

// GetCertificate implements tls.Config.GetCertificate through the
// current Manager. It is the function the HTTPS server is built with.
func (h *Holder) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m := h.Get()
	if m == nil {
		return nil, errors.New("ACME is not enabled")
	}
	return m.GetCertificate(hello)
}

// TLSConfig returns a TLS config that serves the managed certificate
// through the Holder, so a domain swap takes effect on the next
// handshake without a restart.
func (h *Holder) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: h.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
		MinVersion:     tls.VersionTLS12,
	}
}

// HTTPHandler returns the HTTP-01 challenge handler for the :80
// listener, or nil when ACME is off (the caller then skips :80).
func (h *Holder) HTTPHandler(fallback http.Handler) http.Handler {
	m := h.Get()
	if m == nil {
		return nil
	}
	return m.HTTPHandler(fallback)
}

// ChallengeHandler returns a handler that delegates each request to
// the CURRENT Manager's HTTP-01 handler. The :80 listener is built
// once at startup, so without this indirection a live domain swap
// would leave :80 serving the old domain's challenge tokens (only
// TLS-ALPN-01 on :443 would keep working). With it, both challenge
// types follow the swap.
func (h *Holder) ChallengeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := h.Get()
		if m == nil {
			http.Error(w, "ACME is not enabled", http.StatusServiceUnavailable)
			return
		}
		m.HTTPHandler(nil).ServeHTTP(w, r)
	})
}
