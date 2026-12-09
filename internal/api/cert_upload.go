// Certificate upload + global API Token (v0.3, ADR-032).
//
// Two things MiaomiaoWu X has that Qiming did not: certificates can be
// uploaded over HTTPS (PEM or base64 PEM, e.g. from a Certimate
// webhook), and a global API Token authenticates those calls without
// a browser session. This file adds both, borrowing only the design
// idea — no MMW X code.
//
// Upload vs ACME precedence: an uploaded certificate wins over the
// ACME export until it is reverted. The source is recorded per
// domain in settings (cert.source.<domain> = "upload" | "acme",
// absent = acme); internal/api/tls.go consults it before every
// ACME re-export (ensureTLSCertFiles, HandleCertChanged,
// tlsCertBundle), so a rebuild or a renewal can never silently
// overwrite an upload.
//
// The API Token is stored as a SHA-256 hash only (api.token_hash);
// the plaintext (qm_ + 32 random bytes, hex) is returned exactly
// once, at creation / rotation. Upload accepts it as
// Authorization: Bearer or MM-Authorization (the webhook habit).
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/cert"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/certdist"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// Certificate sources (settings key cert.source.<domain>). Absent,
// empty, or anything else means ACME — the upload marker is the only
// non-default value, so an old database behaves exactly as before.
const (
	certSourceACME   = "acme"
	certSourceUpload = "upload"
)

// API Token settings keys. Only the hash is ever stored; the
// plaintext is returned once at creation / rotation and then
// unrecoverable (ADR-032 §2). An empty value counts as absent —
// there is no settings delete, so revoke clears by writing "".
const (
	apiTokenHashKey       = "api.token_hash"
	apiTokenCreatedAtKey  = "api.token_created_at"
	apiTokenLastUsedAtKey = "api.token_last_used_at"
)

// apiTokenPrefix marks a global API Token. Session tokens are bare
// hex, so the prefix also keeps the two token kinds apart at a
// glance (and in logs, where only the prefix is ever shown).
const apiTokenPrefix = "qm_"

// certExpiryWarningThreshold is the remaining lifetime below which
// an upload still succeeds but carries a warning: the certificate
// is valid, just about to stop being so.
const certExpiryWarningThreshold = 24 * time.Hour

// certSourceKey is the settings key recording a domain's
// certificate source.
func certSourceKey(domain string) string {
	return "cert.source." + domain
}

// certSource returns "upload" when the domain's live certificate was
// uploaded by an operator, "acme" otherwise (the default).
func (s *Server) certSource(ctx context.Context, domain string) string {
	if v, ok, _ := s.Store.GetSetting(ctx, certSourceKey(domain)); ok && v == certSourceUpload {
		return certSourceUpload
	}
	return certSourceACME
}

// setCertSource records a domain's certificate source. An empty
// source clears the marker (back to the ACME default).
func (s *Server) setCertSource(ctx context.Context, domain, source string) error {
	return s.Store.SetSetting(ctx, certSourceKey(domain), source)
}

// validateUploadDomain checks a domain the way cert.ValidateDomain
// does (length, wildcard, IP, dots, label shape, TLD), but with
// Chinese reasons: the upload endpoint answers 400 with a message
// the operator can act on without reading Go source.
func validateUploadDomain(domain string) error {
	d := cert.NormalizeDomain(domain)
	if d == "" {
		return errors.New("域名不能为空")
	}
	if len(d) > 253 {
		return errors.New("域名过长（最长 253 个字符）")
	}
	if strings.HasPrefix(d, "*.") {
		return errors.New("不支持通配符域名")
	}
	if ip := net.ParseIP(d); ip != nil {
		return errors.New("域名不能是 IP 地址，证书需要 DNS 主机名")
	}
	if !strings.Contains(d, ".") {
		return errors.New("域名至少包含一个点，例如 panel.example.com")
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return errors.New("域名标签为空或过长（每段 1–63 个字符）")
		}
		if strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return errors.New("域名标签不能以连字符开头或结尾")
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("域名包含非法字符 %q（只允许小写字母、数字和连字符）", r)
			}
		}
	}
	if len(labels[len(labels)-1]) < 2 {
		return errors.New("顶级域名至少 2 个字符")
	}
	return nil
}

// decodePEMInput accepts a raw PEM document or its base64 encoding
// (webhook callers send either) and returns the PEM bytes. A raw
// PEM is recognised by its BEGIN line; anything else is tried as
// base64 (whitespace-tolerant, padded or raw) and must decode to a
// PEM document. Either form is re-encoded canonically, so a pasted
// PEM and its base64 form land on disk as the same bytes — and the
// fingerprint is stable across input forms.
func decodePEMInput(input string) ([]byte, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, errors.New("内容为空")
	}
	if out, err := canonicalPEM([]byte(s)); err == nil {
		return out, nil
	}
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if raw, err := enc.DecodeString(compact); err == nil {
			if out, err := canonicalPEM(raw); err == nil {
				return out, nil
			}
		}
	}
	return nil, errors.New("不是有效的 PEM 或 base64 编码的 PEM")
}

// canonicalPEM re-encodes every PEM block in input in canonical
// form (pem.EncodeToMemory), dropping stray whitespace between
// blocks. A document with no PEM block is an error.
func canonicalPEM(input []byte) ([]byte, error) {
	var out []byte
	rest := input
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		out = append(out, pem.EncodeToMemory(block)...)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM block found")
	}
	return out, nil
}

// leafCert parses the first CERTIFICATE block of a PEM document.
func leafCert(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("证书不是有效的 PEM 证书")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("证书解析失败：%v", err)
	}
	return leaf, nil
}

// validatedCert is the outcome of validateCertPair: the fingerprint
// and expiry for the response, plus a warning when the certificate
// is valid but about to expire.
type validatedCert struct {
	fingerprint string
	expiresAt   time.Time
	warning     string
}

// validateCertPair checks an uploaded pair end to end: the PEMs
// parse, the private key matches the leaf, the leaf is not expired,
// and the leaf's SAN (or CN) covers the domain. An expiring-soon
// leaf (under 24h left) is a warning, not a rejection — the pair is
// still usable right now, and refusing it would strand an operator
// mid-rotation.
func validateCertPair(domain string, certPEM, keyPEM []byte, now time.Time) (validatedCert, error) {
	var out validatedCert
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return out, errors.New("证书与私钥不匹配或无法解析")
	}
	leaf, err := leafCert(certPEM)
	if err != nil {
		return out, err
	}
	if !leaf.NotAfter.After(now) {
		return out, errors.New("证书已过期")
	}
	if leaf.NotAfter.Before(now.Add(certExpiryWarningThreshold)) {
		out.warning = fmt.Sprintf("证书将于 %s 过期（剩余不足 24 小时），请尽快更换",
			leaf.NotAfter.Format(time.RFC3339))
	}
	covers := false
	for _, name := range leaf.DNSNames {
		if strings.EqualFold(name, domain) {
			covers = true
			break
		}
	}
	if !covers && strings.EqualFold(leaf.Subject.CommonName, domain) {
		covers = true
	}
	if !covers {
		return out, fmt.Errorf("证书的域名（SAN 或 CN）不包含 %q", domain)
	}
	out.fingerprint = certdist.Fingerprint(certPEM)
	out.expiresAt = leaf.NotAfter
	return out, nil
}

// --- dual authentication for the upload endpoint ---
//
// The upload route is registered directly on the top mux (not under
// the admin mux's AuthMiddleware + RequireAdmin): it must also
// accept a global API Token when there is no browser session.
// authenticateUpload tries an admin session first, then the token;
// (nil, false) means unauthenticated.

// adminSessionUser mirrors AuthMiddleware's session lookup (cookie
// or Bearer session token) and additionally requires role=admin.
// It does not refresh last_seen_at — that is the session
// middleware's job on the normal admin routes.
func (s *Server) adminSessionUser(r *http.Request) *core.User {
	token := ""
	if c, err := r.Cookie("qiming_session"); err == nil {
		token = c.Value
	}
	if token == "" {
		if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
			token = h[7:]
		}
	}
	if token == "" {
		return nil
	}
	sess, err := s.Store.GetSessionByTokenHash(r.Context(), HashToken(token))
	if err != nil || sess == nil || time.Now().After(sess.ExpiresAt) {
		return nil
	}
	u, err := s.Store.GetUserByID(r.Context(), sess.UserID)
	if err != nil || u == nil || u.Role != core.RoleAdmin {
		return nil
	}
	return u
}

// verifyAPIToken checks a presented global API Token against the
// stored SHA-256 hash (constant-time). The token comes from
// Authorization: Bearer or MM-Authorization. On success it records
// last_used_at — best effort, so a settings-write failure can never
// turn an authenticated request into an error.
func (s *Server) verifyAPIToken(r *http.Request) bool {
	presented := ""
	if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		presented = strings.TrimSpace(h[7:])
	}
	if presented == "" {
		presented = strings.TrimSpace(r.Header.Get("MM-Authorization"))
	}
	if presented == "" {
		return false
	}
	stored, ok, err := s.Store.GetSetting(r.Context(), apiTokenHashKey)
	if err != nil || !ok || stored == "" {
		return false
	}
	got := HashToken(presented)
	if len(got) != len(stored) || subtle.ConstantTimeCompare([]byte(got), []byte(stored)) != 1 {
		return false
	}
	_ = s.Store.SetSetting(r.Context(), apiTokenLastUsedAtKey, time.Now().Format(time.RFC3339))
	return true
}

// authenticateUpload returns the acting admin's id for a session,
// or (nil, true) for a valid API Token. (nil, false) is
// unauthenticated. A session is tried first: an admin in a browser
// keeps their own audit identity, and a Bearer session token never
// collides with a qm_ API Token anyway.
func (s *Server) authenticateUpload(r *http.Request) (*int64, bool) {
	if u := s.adminSessionUser(r); u != nil {
		id := u.ID
		return &id, false
	}
	if s.verifyAPIToken(r) {
		return nil, true
	}
	return nil, false
}

// --- certificate upload / revert / info ---

type certUploadRequest struct {
	Domain  string `json:"domain"`
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

type certUploadResponse struct {
	Domain      string `json:"domain"`
	Fingerprint string `json:"fingerprint"`
	ExpiresAt   string `json:"expires_at"`
	Source      string `json:"source"`
	Warning     string `json:"warning,omitempty"`
}

// handleCertUpload is POST /api/v1/admin/certificates/upload. It
// validates the pair, writes it to the node's certs dir (the same
// files the desired-config builder reads), marks the domain's source
// "upload" so ACME never overwrites it, and marks the TLS inbounds
// pending so the new certificate is re-applied. Auth is dual:
// admin session or global API Token (see authenticateUpload).
func (s *Server) handleCertUpload(w http.ResponseWriter, r *http.Request) {
	actorID, viaToken := s.authenticateUpload(r)
	if actorID == nil && !viaToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req certUploadRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "请求体不是有效的 JSON", http.StatusBadRequest)
		return
	}
	domain := cert.NormalizeDomain(req.Domain)
	if err := validateUploadDomain(domain); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.CertPEM == "" || req.KeyPEM == "" {
		http.Error(w, "cert_pem 与 key_pem 均为必填", http.StatusBadRequest)
		return
	}
	// Scope (ADR-014 §4, ADR-032 §1): with ACME on, TLS inbounds
	// only ever terminate with the panel domain, so only that
	// domain's certificate can be uploaded. With ACME off there is
	// no panel domain yet and any valid domain may be staged.
	if panel := s.panelTLSDomain(); panel != "" && domain != panel {
		http.Error(w, fmt.Sprintf("ACME 已启用时仅支持上传面板域名 %q 的证书", panel), http.StatusBadRequest)
		return
	}
	certPEM, err := decodePEMInput(req.CertPEM)
	if err != nil {
		http.Error(w, "cert_pem 不是有效的 PEM 或 base64 编码的 PEM", http.StatusBadRequest)
		return
	}
	keyPEM, err := decodePEMInput(req.KeyPEM)
	if err != nil {
		http.Error(w, "key_pem 不是有效的 PEM 或 base64 编码的 PEM", http.StatusBadRequest)
		return
	}
	vc, err := validateCertPair(domain, certPEM, keyPEM, time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	if s.xrayConfigDir == "" {
		http.Error(w, "xray config dir is not configured (SetXrayConfigDir)", http.StatusInternalServerError)
		return
	}
	if err := certdist.WriteFiles(s.xrayConfigDir, domain, certPEM, keyPEM); err != nil {
		http.Error(w, fmt.Sprintf("写入证书文件失败：%v", err), http.StatusInternalServerError)
		return
	}
	if err := s.setCertSource(ctx, domain, certSourceUpload); err != nil {
		http.Error(w, "保存证书来源标记失败", http.StatusInternalServerError)
		return
	}
	// Only the panel domain has TLS inbounds: an upload for another
	// domain (ACME off) has nothing to re-apply yet — the files
	// simply wait on disk until ACME is enabled for that domain.
	if s.panelTLSDomain() == domain {
		if n, err := s.markTLSInboundsPending(ctx); err != nil {
			log.Printf("cert: upload %q: mark TLS inbounds pending: %v", domain, err)
		} else if n > 0 {
			log.Printf("cert: uploaded %q — %d TLS inbound(s) marked pending for re-apply", domain, n)
		}
	}
	detail := fmt.Sprintf("fingerprint=%s expires_at=%s", vc.fingerprint, vc.expiresAt.Format(time.RFC3339))
	if viaToken {
		detail = "actor=api-token " + detail
	}
	_ = s.Store.AppendAudit(ctx, &core.AuditLog{
		ActorUserID: actorID, Action: "cert.upload", Target: domain, Detail: detail,
	})
	writeJSON(w, http.StatusOK, certUploadResponse{
		Domain: domain, Fingerprint: vc.fingerprint,
		ExpiresAt: vc.expiresAt.Format(time.RFC3339),
		Source:    certSourceUpload, Warning: vc.warning,
	})
}

// handleCertRevertToACME is POST
// /api/v1/admin/certificates/{domain}/revert-to-acme. It clears the
// upload marker, re-exports the ACME certificate to the node's certs
// dir, and marks the TLS inbounds pending. Only the panel domain
// while ACME is on: with ACME off there is nothing to revert to.
// If the re-export fails (e.g. no ACME certificate issued yet) the
// marker is restored, so the uploaded files keep serving instead of
// leaving the next rebuild with neither.
func (s *Server) handleCertRevertToACME(w http.ResponseWriter, r *http.Request) {
	domain := cert.NormalizeDomain(r.PathValue("domain"))
	if domain == "" {
		http.Error(w, "域名不能为空", http.StatusBadRequest)
		return
	}
	panel := s.panelTLSDomain()
	if panel == "" {
		http.Error(w, "ACME 未启用，无法恢复 ACME 证书", http.StatusBadRequest)
		return
	}
	if domain != panel {
		http.Error(w, fmt.Sprintf("仅面板域名 %q 可恢复 ACME 证书", panel), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	if err := s.setCertSource(ctx, domain, ""); err != nil {
		http.Error(w, "清除证书来源标记失败", http.StatusInternalServerError)
		return
	}
	if err := s.ensureTLSCertFiles(ctx, domain); err != nil {
		_ = s.setCertSource(ctx, domain, certSourceUpload)
		http.Error(w, fmt.Sprintf("从 ACME 重新导出证书失败：%v", err), http.StatusInternalServerError)
		return
	}
	if n, err := s.markTLSInboundsPending(ctx); err != nil {
		log.Printf("cert: revert %q: mark TLS inbounds pending: %v", domain, err)
	} else if n > 0 {
		log.Printf("cert: reverted %q to ACME — %d TLS inbound(s) marked pending for re-apply", domain, n)
	}
	s.audit(r, "cert.revert_to_acme", domain, "")
	writeJSON(w, http.StatusOK, map[string]any{"domain": domain, "source": certSourceACME})
}

type certInfoResponse struct {
	Domain      string `json:"domain"`
	Source      string `json:"source"`
	Fingerprint string `json:"fingerprint"`
	ExpiresAt   string `json:"expires_at"`
}

// handleGetCertificate is GET /api/v1/admin/certificates/{domain}:
// the distributed certificate for a domain (fingerprint, expiry,
// source), read back from the node's certs dir. The Cert page uses
// it to show the source and the revert button across reloads; 404
// means no certificate has been distributed for the domain yet.
func (s *Server) handleGetCertificate(w http.ResponseWriter, r *http.Request) {
	domain := cert.NormalizeDomain(r.PathValue("domain"))
	if domain == "" {
		http.Error(w, "域名不能为空", http.StatusBadRequest)
		return
	}
	if s.xrayConfigDir == "" {
		http.Error(w, "xray config dir is not configured (SetXrayConfigDir)", http.StatusInternalServerError)
		return
	}
	certPEM, _, err := certdist.ReadFiles(s.xrayConfigDir, domain)
	if err != nil {
		http.Error(w, fmt.Sprintf("域名 %q 没有已分发的证书", domain), http.StatusNotFound)
		return
	}
	leaf, err := leafCert(certPEM)
	if err != nil {
		http.Error(w, "证书文件损坏，无法解析", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, certInfoResponse{
		Domain: domain, Source: s.certSource(r.Context(), domain),
		Fingerprint: certdist.Fingerprint(certPEM),
		ExpiresAt:   leaf.NotAfter.Format(time.RFC3339),
	})
}

// --- global API Token ---

// newAPIToken generates a plaintext token and its SHA-256 hash.
// Only the hash is stored; the plaintext is shown exactly once.
func newAPIToken() (plaintext, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	plaintext = apiTokenPrefix + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(plaintext))
	return plaintext, hex.EncodeToString(sum[:]), nil
}

func (s *Server) apiTokenExists(ctx context.Context) bool {
	if v, ok, _ := s.Store.GetSetting(ctx, apiTokenHashKey); ok && v != "" {
		return true
	}
	return false
}

// handleGetAPIToken is GET /api/v1/admin/api-token: token status
// only — exists, created_at, last_used_at. The hash and the
// plaintext are never returned here (or anywhere else after
// creation).
func (s *Server) handleGetAPIToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	exists := s.apiTokenExists(ctx)
	resp := map[string]any{"exists": exists, "created_at": nil, "last_used_at": nil}
	if exists {
		if v, ok, _ := s.Store.GetSetting(ctx, apiTokenCreatedAtKey); ok && v != "" {
			resp["created_at"] = v
		}
		if v, ok, _ := s.Store.GetSetting(ctx, apiTokenLastUsedAtKey); ok && v != "" {
			resp["last_used_at"] = v
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleCreateAPIToken is POST /api/v1/admin/api-token: mint the
// token, but only when none exists (409 otherwise — rotate instead,
// so a stray double-click cannot silently orphan the token a
// webhook is using). The plaintext is in this response only.
func (s *Server) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if s.apiTokenExists(ctx) {
		http.Error(w, "API Token 已存在，请使用轮换接口生成新 Token", http.StatusConflict)
		return
	}
	plaintext, hash, err := newAPIToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now().Format(time.RFC3339)
	if err := s.Store.SetSetting(ctx, apiTokenHashKey, hash); err != nil {
		http.Error(w, "保存 API Token 失败", http.StatusInternalServerError)
		return
	}
	if err := s.Store.SetSetting(ctx, apiTokenCreatedAtKey, now); err != nil {
		http.Error(w, "保存 API Token 失败", http.StatusInternalServerError)
		return
	}
	_ = s.Store.SetSetting(ctx, apiTokenLastUsedAtKey, "")
	s.audit(r, "api_token.create", "api-token", "created_at="+now)
	writeJSON(w, http.StatusOK, map[string]any{"token": plaintext, "created_at": now})
}

// handleRotateAPIToken is POST /api/v1/admin/api-token/rotate: mint
// a new token and invalidate the old one immediately. It also works
// when no token exists yet (then it simply creates one). The
// plaintext is in this response only.
func (s *Server) handleRotateAPIToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	plaintext, hash, err := newAPIToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now().Format(time.RFC3339)
	if err := s.Store.SetSetting(ctx, apiTokenHashKey, hash); err != nil {
		http.Error(w, "保存 API Token 失败", http.StatusInternalServerError)
		return
	}
	if err := s.Store.SetSetting(ctx, apiTokenCreatedAtKey, now); err != nil {
		http.Error(w, "保存 API Token 失败", http.StatusInternalServerError)
		return
	}
	_ = s.Store.SetSetting(ctx, apiTokenLastUsedAtKey, "")
	s.audit(r, "api_token.rotate", "api-token", "created_at="+now)
	writeJSON(w, http.StatusOK, map[string]any{"token": plaintext, "created_at": now})
}

// handleDeleteAPIToken is DELETE /api/v1/admin/api-token: revoke the
// token — the hash is cleared, so the old plaintext stops working
// immediately. 404 when there is no token to revoke.
func (s *Server) handleDeleteAPIToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.apiTokenExists(ctx) {
		http.Error(w, "API Token 不存在", http.StatusNotFound)
		return
	}
	_ = s.Store.SetSetting(ctx, apiTokenHashKey, "")
	_ = s.Store.SetSetting(ctx, apiTokenCreatedAtKey, "")
	_ = s.Store.SetSetting(ctx, apiTokenLastUsedAtKey, "")
	s.audit(r, "api_token.revoke", "api-token", "")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}
