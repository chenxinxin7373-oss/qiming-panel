package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/cert"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/certdist"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	_ "github.com/mattn/go-sqlite3"
)

// Certificate upload + API Token tests (ADR-032). The routes are
// registered here on a temp mux with the exact patterns router.go
// will use (the registration itself is the parent's step — see
// ADR-032 §5); the upload handler does its own session-or-token
// auth, so no middleware is wrapped around it.
func newCertUploadTestServer(t *testing.T) (*store.SQLiteStore, *Server, string, string) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "qiming.db")
	st, err := store.OpenSQLite(dsn)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.CreateServer(ctx, &core.Server{Name: "example.com", Status: "online"}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	hash, err := HashPassword("AdminPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := st.CreateUser(ctx, &core.User{
		Username: "admin", PasswordHash: hash, Role: core.RoleAdmin,
		Status: core.StatusActive, TrafficResetDay: 1,
	}); err != nil {
		t.Fatalf("CreateUser admin: %v", err)
	}
	srv := NewServer(st, "test")
	cfgDir := t.TempDir()
	srv.SetXrayConfigDir(cfgDir)
	srv.SetCertCacheDir(t.TempDir())
	srv.SetCertFactory(func(cfg cert.Config) (*cert.Manager, error) {
		return cert.NewManager(cfg, nil)
	})
	srv.SetCertHolder(cert.NewHolder(nil)) // ACME off by default.
	return st, srv, cfgDir, login(t, srv.Handler(), "admin", "AdminPass123")
}

func uploadTestMux(srv *Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/admin/certificates/upload", srv.handleCertUpload)
	mux.HandleFunc("POST /api/v1/admin/certificates/{domain}/revert-to-acme", srv.handleCertRevertToACME)
	mux.HandleFunc("GET /api/v1/admin/certificates/{domain}", srv.handleGetCertificate)
	mux.HandleFunc("GET /api/v1/admin/api-token", srv.handleGetAPIToken)
	mux.HandleFunc("POST /api/v1/admin/api-token", srv.handleCreateAPIToken)
	mux.HandleFunc("POST /api/v1/admin/api-token/rotate", srv.handleRotateAPIToken)
	mux.HandleFunc("DELETE /api/v1/admin/api-token", srv.handleDeleteAPIToken)
	return mux
}

// doReqHeaders is doReq with arbitrary headers (Bearer /
// MM-Authorization for the token-auth paths).
func doReqHeaders(t *testing.T, h http.Handler, method, path, body string, headers map[string]string) (int, string, http.Header) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String(), rec.Header()
}

// selfSignedCertPEM generates a fresh self-signed leaf for domain
// (ECDSA P-256, CN + SAN = domain) and returns its PEMs.
func selfSignedCertPEM(t *testing.T, domain string, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})
	return certPEM, keyPEM
}

// selfSignedKeyPEM is a fresh private key that matches no
// certificate in the test — the mismatched-pair case.
func selfSignedKeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func certUploadJSON(domain, certPEM, keyPEM string) string {
	b, _ := json.Marshal(map[string]string{
		"domain": domain, "cert_pem": certPEM, "key_pem": keyPEM,
	})
	return string(b)
}

type certUploadTestResponse struct {
	Domain      string `json:"domain"`
	Fingerprint string `json:"fingerprint"`
	ExpiresAt   string `json:"expires_at"`
	Source      string `json:"source"`
	Warning     string `json:"warning"`
}

type apiTokenCreateResponse struct {
	Token     string `json:"token"`
	CreatedAt string `json:"created_at"`
}

type apiTokenStatusResponse struct {
	Exists     bool    `json:"exists"`
	CreatedAt  *string `json:"created_at"`
	LastUsedAt *string `json:"last_used_at"`
}

func uploadCert(t *testing.T, mux http.Handler, cookie, domain string, certPEM, keyPEM []byte) (int, string) {
	t.Helper()
	code, body, _ := doReq(t, mux, "POST", "/api/v1/admin/certificates/upload",
		certUploadJSON(domain, string(certPEM), string(keyPEM)), cookie)
	return code, body
}

func TestCertUploadPEMSuccess(t *testing.T) {
	st, srv, cfgDir, cookie := newCertUploadTestServer(t)
	mux := uploadTestMux(srv)
	ctx := context.Background()
	notAfter := time.Now().Add(90 * 24 * time.Hour)
	certPEM, keyPEM := selfSignedCertPEM(t, "panel.example.com", notAfter)

	code, body := uploadCert(t, mux, cookie, "panel.example.com", certPEM, keyPEM)
	expectCode(t, "upload PEM", code, http.StatusOK, body)
	resp := mustDecode[certUploadTestResponse](t, body)
	if resp.Domain != "panel.example.com" || resp.Source != "upload" {
		t.Errorf("upload response = %+v, want domain panel.example.com source upload", resp)
	}
	if resp.Fingerprint != certdist.Fingerprint(certPEM) {
		t.Errorf("fingerprint = %q, want %q", resp.Fingerprint, certdist.Fingerprint(certPEM))
	}
	expires, err := time.Parse(time.RFC3339, resp.ExpiresAt)
	if err != nil || !expires.Equal(notAfter.Truncate(time.Second)) {
		t.Errorf("expires_at = %q (err %v), want %s", resp.ExpiresAt, err, notAfter.Truncate(time.Second))
	}
	if resp.Warning != "" {
		t.Errorf("warning = %q, want empty for a 90-day certificate", resp.Warning)
	}
	// The files landed on disk, byte-identical to the upload.
	gotCert, gotKey, err := certdist.ReadFiles(cfgDir, "panel.example.com")
	if err != nil {
		t.Fatalf("ReadFiles: %v", err)
	}
	if string(gotCert) != string(certPEM) || string(gotKey) != string(keyPEM) {
		t.Errorf("files on disk differ from the uploaded PEMs")
	}
	// The source marker says upload.
	if v, ok, _ := st.GetSetting(ctx, "cert.source.panel.example.com"); !ok || v != "upload" {
		t.Errorf("cert.source setting = %q (ok=%v), want upload", v, ok)
	}
	// The upload was audited.
	logs, err := st.ListAudit(ctx, 10)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, l := range logs {
		if l.Action == "cert.upload" && l.Target == "panel.example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("no cert.upload audit entry in %+v", logs)
	}
	// The info endpoint reports the same state across a reload.
	code, body, _ = doReq(t, mux, "GET", "/api/v1/admin/certificates/panel.example.com", "", cookie)
	expectCode(t, "get certificate", code, http.StatusOK, body)
	info := mustDecode[certUploadTestResponse](t, body)
	if info.Source != "upload" || info.Fingerprint != resp.Fingerprint {
		t.Errorf("certificate info = %+v, want source upload fingerprint %s", info, resp.Fingerprint)
	}
	// An unknown domain has no distributed certificate.
	code, _, _ = doReq(t, mux, "GET", "/api/v1/admin/certificates/other.example.com", "", cookie)
	expectCode(t, "get unknown certificate", code, http.StatusNotFound, "")
}

func TestCertUploadBase64Success(t *testing.T) {
	_, srv, cfgDir, cookie := newCertUploadTestServer(t)
	mux := uploadTestMux(srv)
	certPEM, keyPEM := selfSignedCertPEM(t, "panel.example.com", time.Now().Add(90*24*time.Hour))
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

	code, body, _ := doReq(t, mux, "POST", "/api/v1/admin/certificates/upload",
		certUploadJSON("panel.example.com", b64(certPEM), b64(keyPEM)), cookie)
	expectCode(t, "upload base64", code, http.StatusOK, body)
	resp := mustDecode[certUploadTestResponse](t, body)
	if resp.Source != "upload" || resp.Fingerprint != certdist.Fingerprint(certPEM) {
		t.Errorf("base64 upload response = %+v", resp)
	}
	gotCert, gotKey, err := certdist.ReadFiles(cfgDir, "panel.example.com")
	if err != nil {
		t.Fatalf("ReadFiles: %v", err)
	}
	if string(gotCert) != string(certPEM) || string(gotKey) != string(keyPEM) {
		t.Errorf("base64 upload landed different bytes on disk")
	}
}

func TestCertUploadValidation(t *testing.T) {
	_, srv, _, cookie := newCertUploadTestServer(t)
	mux := uploadTestMux(srv)

	certPEM, keyPEM := selfSignedCertPEM(t, "panel.example.com", time.Now().Add(90*24*time.Hour))
	expiredCert, expiredKey := selfSignedCertPEM(t, "panel.example.com", time.Now().Add(-time.Hour))
	otherCert, otherKey := selfSignedCertPEM(t, "other.example.com", time.Now().Add(90*24*time.Hour))

	cases := []struct {
		name   string
		domain string
		cert   []byte
		key    []byte
		want   string // substring of the 400 body
	}{
		{"mismatched key", "panel.example.com", certPEM, selfSignedKeyPEM(t), "不匹配"},
		{"expired certificate", "panel.example.com", expiredCert, expiredKey, "已过期"},
		{"domain mismatch", "panel.example.com", otherCert, otherKey, "不包含"},
		{"garbage PEM", "panel.example.com", []byte("not a pem at all"), keyPEM, "PEM"},
		{"missing key", "panel.example.com", certPEM, []byte(""), "必填"},
		{"IP domain", "192.0.2.1", certPEM, keyPEM, "IP"},
		{"no dot domain", "localhost", certPEM, keyPEM, "一个点"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := uploadCert(t, mux, cookie, tc.domain, tc.cert, tc.key)
			expectCode(t, tc.name, code, http.StatusBadRequest, body)
			if !strings.Contains(body, tc.want) {
				t.Errorf("400 body %q does not contain %q", body, tc.want)
			}
		})
	}

	// Expiring within 24h still uploads, but warns.
	soonCert, soonKey := selfSignedCertPEM(t, "panel.example.com", time.Now().Add(12*time.Hour))
	code, body := uploadCert(t, mux, cookie, "panel.example.com", soonCert, soonKey)
	expectCode(t, "expiring soon", code, http.StatusOK, body)
	if resp := mustDecode[certUploadTestResponse](t, body); resp.Warning == "" {
		t.Errorf("expiring-soon upload has no warning: %+v", resp)
	}

	// With ACME on, only the panel domain may be uploaded.
	cacheDir := t.TempDir()
	mgr, err := cert.NewManager(cert.Config{Domain: "panel.example.com", CacheDir: cacheDir, Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	srv.SetCertHolder(cert.NewHolder(mgr))
	code, body = uploadCert(t, mux, cookie, "other.example.com", otherCert, otherKey)
	expectCode(t, "non-panel domain with ACME on", code, http.StatusBadRequest, body)
	if !strings.Contains(body, "面板域名") {
		t.Errorf("400 body %q does not mention the panel domain", body)
	}
}

func TestAPITokenFlow(t *testing.T) {
	st, srv, _, cookie := newCertUploadTestServer(t)
	mux := uploadTestMux(srv)
	ctx := context.Background()
	certPEM, keyPEM := selfSignedCertPEM(t, "panel.example.com", time.Now().Add(90*24*time.Hour))

	// No token yet.
	code, body, _ := doReq(t, mux, "GET", "/api/v1/admin/api-token", "", cookie)
	expectCode(t, "token status empty", code, http.StatusOK, body)
	if st := mustDecode[apiTokenStatusResponse](t, body); st.Exists {
		t.Errorf("token status = %+v, want exists=false", st)
	}
	// Upload with no auth at all is 401.
	code, _, _ = doReq(t, mux, "POST", "/api/v1/admin/certificates/upload",
		certUploadJSON("panel.example.com", string(certPEM), string(keyPEM)), "")
	expectCode(t, "upload anonymous", code, http.StatusUnauthorized, "")

	// Create the token (session auth).
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/api-token", "{}", cookie)
	expectCode(t, "create token", code, http.StatusOK, body)
	created := mustDecode[apiTokenCreateResponse](t, body)
	token := created.Token
	if !strings.HasPrefix(token, "qm_") || len(token) != 3+64 {
		t.Errorf("token %q has the wrong shape (want qm_ + 64 hex)", token)
	}
	// Only the hash is stored — never the plaintext.
	if v, ok, _ := st.GetSetting(ctx, "api.token_hash"); !ok || v != HashToken(token) || v == token {
		t.Errorf("api.token_hash = %q (ok=%v), want sha256 of the token", v, ok)
	}
	// A second create is a conflict.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/api-token", "{}", cookie)
	expectCode(t, "create token twice", code, http.StatusConflict, body)

	// Bearer auth uploads without a session; MM-Authorization too.
	for _, hdr := range []map[string]string{
		{"Authorization": "Bearer " + token},
		{"MM-Authorization": token},
	} {
		code, body, _ := doReqHeaders(t, mux, "POST", "/api/v1/admin/certificates/upload",
			certUploadJSON("panel.example.com", string(certPEM), string(keyPEM)), hdr)
		expectCode(t, "upload with API token", code, http.StatusOK, body)
	}
	// A wrong token is 401.
	code, _, _ = doReqHeaders(t, mux, "POST", "/api/v1/admin/certificates/upload",
		certUploadJSON("panel.example.com", string(certPEM), string(keyPEM)),
		map[string]string{"Authorization": "Bearer qm_0000000000000000000000000000000000000000000000000000000000000000"})
	expectCode(t, "upload with wrong token", code, http.StatusUnauthorized, "")
	// last_used_at was recorded by the successful token auth.
	code, body, _ = doReq(t, mux, "GET", "/api/v1/admin/api-token", "", cookie)
	expectCode(t, "token status after use", code, http.StatusOK, body)
	if st := mustDecode[apiTokenStatusResponse](t, body); !st.Exists || st.LastUsedAt == nil || *st.LastUsedAt == "" {
		t.Errorf("token status after use = %+v, want exists + last_used_at", st)
	}

	// Rotate: the old token dies immediately, the new one works.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/api-token/rotate", "{}", cookie)
	expectCode(t, "rotate token", code, http.StatusOK, body)
	newToken := mustDecode[apiTokenCreateResponse](t, body).Token
	if newToken == token {
		t.Errorf("rotated token is identical to the old one")
	}
	code, _, _ = doReqHeaders(t, mux, "POST", "/api/v1/admin/certificates/upload",
		certUploadJSON("panel.example.com", string(certPEM), string(keyPEM)),
		map[string]string{"Authorization": "Bearer " + token})
	expectCode(t, "upload with rotated-out token", code, http.StatusUnauthorized, "")
	code, body, _ = doReqHeaders(t, mux, "POST", "/api/v1/admin/certificates/upload",
		certUploadJSON("panel.example.com", string(certPEM), string(keyPEM)),
		map[string]string{"Authorization": "Bearer " + newToken})
	expectCode(t, "upload with rotated token", code, http.StatusOK, body)

	// Revoke: the token stops working at once; a second revoke 404s.
	code, body, _ = doReq(t, mux, "DELETE", "/api/v1/admin/api-token", "", cookie)
	expectCode(t, "revoke token", code, http.StatusOK, body)
	code, _, _ = doReqHeaders(t, mux, "POST", "/api/v1/admin/certificates/upload",
		certUploadJSON("panel.example.com", string(certPEM), string(keyPEM)),
		map[string]string{"Authorization": "Bearer " + newToken})
	expectCode(t, "upload with revoked token", code, http.StatusUnauthorized, "")
	code, _, _ = doReq(t, mux, "DELETE", "/api/v1/admin/api-token", "", cookie)
	expectCode(t, "revoke token twice", code, http.StatusNotFound, "")
	code, body, _ = doReq(t, mux, "GET", "/api/v1/admin/api-token", "", cookie)
	expectCode(t, "token status after revoke", code, http.StatusOK, body)
	if st := mustDecode[apiTokenStatusResponse](t, body); st.Exists {
		t.Errorf("token status after revoke = %+v, want exists=false", st)
	}

	// The token lifecycle was audited.
	logs, err := st.ListAudit(ctx, 20)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	seen := map[string]bool{}
	for _, l := range logs {
		seen[l.Action] = true
	}
	for _, action := range []string{"api_token.create", "api_token.rotate", "api_token.revoke", "cert.upload"} {
		if !seen[action] {
			t.Errorf("no %s audit entry in %+v", action, logs)
		}
	}
}

func TestCertRevertToACME(t *testing.T) {
	st, srv, cfgDir, cookie := newCertUploadTestServer(t)
	mux := uploadTestMux(srv)
	ctx := context.Background()

	// Seed the autocert cache with an ACME certificate for the panel
	// domain: DirCache stores cert+key concatenated under the domain
	// name, which is exactly what Manager.ExportPEM reads back.
	cacheDir := t.TempDir()
	acmeCert, acmeKey := selfSignedCertPEM(t, "panel.example.com", time.Now().Add(90*24*time.Hour))
	if err := os.WriteFile(filepath.Join(cacheDir, "panel.example.com"),
		append(append([]byte{}, acmeCert...), acmeKey...), 0o600); err != nil {
		t.Fatalf("seed ACME cache: %v", err)
	}
	mgr, err := cert.NewManager(cert.Config{Domain: "panel.example.com", CacheDir: cacheDir, Staging: true}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	srv.SetCertHolder(cert.NewHolder(mgr))

	// Upload a different certificate for the panel domain.
	upCert, upKey := selfSignedCertPEM(t, "panel.example.com", time.Now().Add(60*24*time.Hour))
	code, body := uploadCert(t, mux, cookie, "panel.example.com", upCert, upKey)
	expectCode(t, "upload before revert", code, http.StatusOK, body)

	// While the source is upload, the builder path skips ACME: the
	// files on disk survive ensureTLSCertFiles untouched.
	if err := srv.ensureTLSCertFiles(ctx, "panel.example.com"); err != nil {
		t.Fatalf("ensureTLSCertFiles with upload source: %v", err)
	}
	if gotCert, _, err := certdist.ReadFiles(cfgDir, "panel.example.com"); err != nil || string(gotCert) != string(upCert) {
		t.Fatalf("ensureTLSCertFiles overwrote the upload (err %v)", err)
	}
	// The remote push path also serves the upload, not the ACME cert.
	bundle, err := srv.tlsCertBundle(ctx)
	if err != nil {
		t.Fatalf("tlsCertBundle with upload source: %v", err)
	}
	if string(bundle.CertPEM) != string(upCert) {
		t.Errorf("tlsCertBundle served the ACME certificate instead of the upload")
	}
	// An ACME renewal while the source is upload changes nothing.
	srv.HandleCertChanged("panel.example.com")
	if gotCert, _, err := certdist.ReadFiles(cfgDir, "panel.example.com"); err != nil || string(gotCert) != string(upCert) {
		t.Fatalf("HandleCertChanged overwrote the upload (err %v)", err)
	}

	// Revert: the ACME certificate is re-exported to disk and the
	// marker is cleared.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/certificates/panel.example.com/revert-to-acme", "{}", cookie)
	expectCode(t, "revert to ACME", code, http.StatusOK, body)
	var reverted map[string]string
	if err := json.Unmarshal([]byte(body), &reverted); err != nil {
		t.Fatalf("decode revert response: %v", err)
	}
	if reverted["source"] != "acme" || reverted["domain"] != "panel.example.com" {
		t.Errorf("revert response = %v, want domain panel.example.com source acme", reverted)
	}
	gotCert, gotKey, err := certdist.ReadFiles(cfgDir, "panel.example.com")
	if err != nil {
		t.Fatalf("ReadFiles after revert: %v", err)
	}
	if string(gotCert) != string(acmeCert) || string(gotKey) != string(acmeKey) {
		t.Errorf("files on disk after revert are not the ACME certificate")
	}
	if v, _, _ := st.GetSetting(ctx, "cert.source.panel.example.com"); v == "upload" {
		t.Errorf("source marker still upload after revert")
	}
	// Reverting again is a no-op success (the ACME cert re-exports).
	code, _, _ = doReq(t, mux, "POST", "/api/v1/admin/certificates/panel.example.com/revert-to-acme", "{}", cookie)
	expectCode(t, "revert twice", code, http.StatusOK, "")

	// A non-panel domain cannot revert while ACME is on.
	code, body, _ = doReq(t, mux, "POST", "/api/v1/admin/certificates/other.example.com/revert-to-acme", "{}", cookie)
	expectCode(t, "revert non-panel domain", code, http.StatusBadRequest, body)

	// With ACME off there is nothing to revert to.
	_, srv2, _, cookie2 := newCertUploadTestServer(t)
	mux2 := uploadTestMux(srv2)
	code, body, _ = doReq(t, mux2, "POST", "/api/v1/admin/certificates/panel.example.com/revert-to-acme", "{}", cookie2)
	expectCode(t, "revert with ACME off", code, http.StatusBadRequest, body)
	if !strings.Contains(body, "ACME 未启用") {
		t.Errorf("400 body %q does not say ACME is off", body)
	}
}
