package api

// ACME certificate admin API (v0.2, ADR-006). All routes are admin-only
// (registered in router.go under /api/v1/admin/).
//
// The Master owns the ACME Manager in a live-swappable Holder
// (internal/cert): GET /cert/status reads it, POST /cert/domain swaps
// it without a restart, POST /cert/renew triggers a renewal check.
// Enabling ACME itself still needs a restart: the HTTPS listener is
// built at startup in cmd/master.

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/cert"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// certStatusResponse is cert.Status plus the configured-but-inactive
// domain when ACME is off (so the UI can show "domain set, restart
// to enable" instead of a blank card).
type certStatusResponse struct {
	cert.Status
	ConfiguredDomain string `json:"configured_domain,omitempty"`
}

// handleCertStatus reports the ACME state: enabled, domain, staging,
// issuer, expiry, days left, whether renewal is due, cache dir.
func (s *Server) handleCertStatus(w http.ResponseWriter, r *http.Request) {
	resp := certStatusResponse{}
	if v, ok, _ := s.Store.GetSetting(r.Context(), "acme.domain"); ok {
		resp.ConfiguredDomain = v
	}
	h := s.certHolder
	if h == nil || !h.Enabled() {
		resp.Enabled = false
		writeJSON(w, http.StatusOK, resp)
		return
	}
	st := h.Get().Status(r.Context())
	resp.Status = st
	writeJSON(w, http.StatusOK, resp)
}

// setCertDomainRequest is the POST /cert/domain body. Staging is a
// pointer so "not provided" (keep current) is distinct from false.
type setCertDomainRequest struct {
	Domain  string `json:"domain"`
	Email   string `json:"email,omitempty"`
	Staging *bool  `json:"staging,omitempty"`
}

// handleSetCertDomain validates and persists a new ACME domain (and
// optionally email/staging), then swaps the running Manager live so
// the next handshake uses the new domain. It does NOT enable ACME:
// if the Master started without ACME, the domain only takes effect
// on the next restart with QIMING_ACME_ENABLED=true.
func (s *Server) handleSetCertDomain(w http.ResponseWriter, r *http.Request) {
	var req setCertDomainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	domain := cert.NormalizeDomain(req.Domain)
	if err := cert.ValidateDomain(domain); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cfg := cert.Config{Domain: domain, Email: req.Email, Staging: true, CacheDir: s.certCacheDir}
	if s.certHolder != nil && s.certHolder.Enabled() {
		cur := s.certHolder.Get().Config()
		cfg = cur
		cfg.Domain = domain
		if req.Email != "" {
			cfg.Email = req.Email
		}
		if req.Staging != nil {
			cfg.Staging = *req.Staging
		}
	} else if req.Staging != nil {
		cfg.Staging = *req.Staging
	}
	if err := cfg.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	if err := s.Store.SetSetting(ctx, "acme.domain", domain); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := s.Store.SetSetting(ctx, "acme.email", cfg.Email); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	staging := "false"
	if cfg.Staging {
		staging = "true"
	}
	if err := s.Store.SetSetting(ctx, "acme.staging", staging); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Live swap: rebuild the Manager from the validated config.
	if s.certHolder != nil && s.certHolder.Enabled() {
		if s.certFactory == nil {
			http.Error(w, "certificate manager factory not configured", http.StatusInternalServerError)
			return
		}
		mgr, err := s.certFactory(cfg)
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid ACME config: %v", err), http.StatusBadRequest)
			return
		}
		s.certHolder.Set(mgr)
	}
	_ = s.Store.AppendAudit(ctx, &core.AuditLog{
		ActorUserID: adminActorID(r), Action: "cert.set_domain", Target: domain,
	})
	s.handleCertStatus(w, r)
}

// handleCertRenew is the manual renewal check. It never issues when
// the certificate is not due (every forced issuance counts against
// the CA rate limits); when due it forces a fresh issuance and
// reports the result.
func (s *Server) handleCertRenew(w http.ResponseWriter, r *http.Request) {
	h := s.certHolder
	if h == nil || !h.Enabled() {
		http.Error(w, "ACME is not enabled", http.StatusConflict)
		return
	}
	mgr := h.Get()
	st := mgr.Status(r.Context())
	if !st.HasCert {
		http.Error(w, "no certificate issued yet, nothing to renew", http.StatusConflict)
		return
	}
	if !st.RenewalDue {
		writeJSON(w, http.StatusOK, map[string]any{
			"renewed": false,
			"reason":  fmt.Sprintf("not due for renewal (%d days left)", st.DaysLeft),
			"domain":  st.Domain, "not_after": st.NotAfter, "days_left": st.DaysLeft,
		})
		return
	}
	if err := mgr.ForceRenew(r.Context()); err != nil {
		http.Error(w, fmt.Sprintf("renewal failed: %v", err), http.StatusInternalServerError)
		return
	}
	_ = s.Store.AppendAudit(r.Context(), &core.AuditLog{
		ActorUserID: adminActorID(r), Action: "cert.renew", Target: st.Domain,
	})
	fresh := mgr.Status(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"renewed": true,
		"domain":  fresh.Domain, "issuer": fresh.Issuer,
		"not_after": fresh.NotAfter, "days_left": fresh.DaysLeft,
	})
}

// adminActorID extracts the acting admin's user id from the request
// context (AuthMiddleware stores the *core.User there); nil when
// unavailable.
func adminActorID(r *http.Request) *int64 {
	if v := r.Context().Value(ctxUserKey); v != nil {
		if u, ok := v.(*core.User); ok && u != nil {
			id := u.ID
			return &id
		}
	}
	return nil
}

// certStatusForHealth returns the TLS state line for /health:
// "off", or "acme:<domain>".
func (s *Server) certStatusForHealth() (string, string) {
	if s.certHolder == nil || !s.certHolder.Enabled() {
		return "off", ""
	}
	return "acme", s.certHolder.Get().Config().Domain
}

// certCacheDirForStatus is the cache dir the API reports; main sets it
// alongside the Holder so the status card can show where certificates
// live even before the first issuance.
func (s *Server) certStatusCacheDir() string {
	if s.certCacheDir != "" {
		return s.certCacheDir
	}
	if s.certHolder != nil && s.certHolder.Enabled() {
		return s.certHolder.Get().Config().CacheDir
	}
	return ""
}
