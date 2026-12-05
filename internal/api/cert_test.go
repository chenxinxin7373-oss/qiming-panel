package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/cert"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// newCertTestServer builds a test API server with a cert holder
// installed (ACME off by default: no Manager). The factory builds
// real Managers against a temp cache dir so domain swaps exercise the
// same validation as production.
func newCertTestServer(t *testing.T) (*store.SQLiteStore, http.Handler, string, *cert.Holder) {
	t.Helper()
	st, _, dsn := newWriteTestServer(t)
	_ = dsn
	srv := NewServer(st, "test")
	srv.SetCertCacheDir(t.TempDir())
	srv.SetCertFactory(func(cfg cert.Config) (*cert.Manager, error) {
		return cert.NewManager(cfg, nil)
	})
	holder := cert.NewHolder(nil)
	srv.SetCertHolder(holder)
	return st, srv.Handler(), login(t, srv.Handler(), "admin", "AdminPass123"), holder
}

func TestCertStatusDisabled(t *testing.T) {
	_, h, adminCookie, _ := newCertTestServer(t)
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/cert/status", "", adminCookie)
	expectCode(t, "cert status", code, http.StatusOK, body)
	var st cert.Status
	st = mustDecode[cert.Status](t, body)
	if st.Enabled {
		t.Errorf("status with ACME off: enabled=true, want false")
	}
	// Renew without ACME is a conflict, not a 500.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/cert/renew", "{}", adminCookie)
	expectCode(t, "cert renew without ACME", code, http.StatusConflict, body)
	// Non-admins (and anonymous) cannot see cert state.
	code, _, _ = doReq(t, h, "GET", "/api/v1/admin/cert/status", "", "")
	expectCode(t, "cert status anonymous", code, http.StatusUnauthorized, "")
}

func TestCertSetDomainValidation(t *testing.T) {
	st, h, adminCookie, _ := newCertTestServer(t)
	ctx := context.Background()
	bad := []string{
		`{"domain":"localhost"}`,
		`{"domain":"192.0.2.1"}`,
		`{"domain":"*.example.com"}`,
		`{"domain":""}`,
		`{"domain":"panel.example.com","email":"not-an-email"}`,
	}
	for _, body := range bad {
		code, resp, _ := doReq(t, h, "POST", "/api/v1/admin/cert/domain", body, adminCookie)
		expectCode(t, "set domain "+body, code, http.StatusBadRequest, resp)
	}
	// A good domain persists (ACME off: no live swap, just storage).
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/cert/domain",
		`{"domain":"panel.example.com","email":"admin@example.com","staging":true}`, adminCookie)
	expectCode(t, "set domain good", code, http.StatusOK, body)
	if v, ok, _ := st.GetSetting(ctx, "acme.domain"); !ok || v != "panel.example.com" {
		t.Errorf("acme.domain setting = %q (ok=%v), want panel.example.com", v, ok)
	}
	if v, ok, _ := st.GetSetting(ctx, "acme.email"); !ok || v != "admin@example.com" {
		t.Errorf("acme.email setting = %q (ok=%v)", v, ok)
	}
	if v, ok, _ := st.GetSetting(ctx, "acme.staging"); !ok || v != "true" {
		t.Errorf("acme.staging setting = %q (ok=%v)", v, ok)
	}
	// Status now reports the configured domain even though ACME is off.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/cert/status", "", adminCookie)
	expectCode(t, "cert status after set", code, http.StatusOK, body)
	if !strings.Contains(body, "panel.example.com") {
		t.Errorf("status does not show the configured domain: %s", body)
	}
	// The change was audited.
	logs, err := st.ListAudit(ctx, 10)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, l := range logs {
		if l.Action == "cert.set_domain" && l.Target == "panel.example.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("no cert.set_domain audit entry in %+v", logs)
	}
}

func TestCertSetDomainLiveSwap(t *testing.T) {
	st, h, adminCookie, holder := newCertTestServer(t)
	// Install a running Manager (staging, temp cache) as main() would.
	mgr, err := cert.NewManager(cert.Config{
		Domain: "old.example.com", CacheDir: t.TempDir(), Staging: true,
	}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	holder.Set(mgr)
	_ = st
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/cert/domain",
		`{"domain":"new.example.com","staging":false}`, adminCookie)
	expectCode(t, "swap domain", code, http.StatusOK, body)
	if got := holder.Get().Config().Domain; got != "new.example.com" {
		t.Errorf("live manager domain = %q, want new.example.com", got)
	}
	if got := holder.Get().Config().Staging; got {
		t.Error("live manager staging should be false after the swap")
	}
	if v, ok, _ := st.GetSetting(context.Background(), "acme.domain"); !ok || v != "new.example.com" {
		t.Errorf("acme.domain setting = %q (ok=%v)", v, ok)
	}
}

func TestCertRenewNoCert(t *testing.T) {
	_, h, adminCookie, holder := newCertTestServer(t)
	mgr, err := cert.NewManager(cert.Config{
		Domain: "panel.example.com", CacheDir: t.TempDir(), Staging: true,
	}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	holder.Set(mgr)
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/cert/renew", "{}", adminCookie)
	expectCode(t, "renew with no cert", code, http.StatusConflict, body)
}

func TestCertHealthField(t *testing.T) {
	_, h, adminCookie, holder := newCertTestServer(t)
	code, body, _ := doReq(t, h, "GET", "/api/v1/health", "", "")
	expectCode(t, "health", code, http.StatusOK, body)
	if !strings.Contains(body, `"tls":"off"`) {
		t.Errorf("health without ACME should report tls:off: %s", body)
	}
	mgr, err := cert.NewManager(cert.Config{
		Domain: "panel.example.com", CacheDir: t.TempDir(), Staging: true,
	}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	holder.Set(mgr)
	code, body, _ = doReq(t, h, "GET", "/api/v1/health", "", "")
	expectCode(t, "health with ACME", code, http.StatusOK, body)
	if !strings.Contains(body, `"tls":"acme"`) || !strings.Contains(body, "panel.example.com") {
		t.Errorf("health with ACME should report tls:acme + domain: %s", body)
	}
	_ = adminCookie
}

