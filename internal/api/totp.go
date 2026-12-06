// TOTP two-factor auth for the admin account (v0.2, ADR-021).
//
// Enrolment is a two-step dance so a half-finished setup can never
// lock the admin out:
//  1. POST /totp/setup generates a secret, encrypts it under the
//     server key, and stores it as the *pending* secret. The live
//     secret (if any) keeps working; the response carries the
//     otpauth:// URI and the base32 secret exactly once, for the
//     authenticator app.
//  2. POST /totp/enable {code} verifies one code against the
//     pending secret. Only then is the pending secret promoted to
//     the live secret, TOTP marked enabled, and 10 one-time
//     recovery codes issued (plaintext in this response only,
//     hashes in the database).
//
// Disabling needs the current password plus one valid code — a
// TOTP code, or a recovery code when the phone is already lost.
// Recovery codes are also accepted at login, in the same field as
// the TOTP code. All three verify endpoints share the TOTP rate
// limiter (10/min per IP, same as login).
package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/totp"
)

// verifySecondFactor checks the second factor for a TOTP-enabled
// user. It returns (usedRecovery, ok): usedRecovery is true when the
// presented code was a one-time recovery code (consumed by this
// call — a second login with the same code fails). A 6-digit input
// is always tried as a TOTP code; anything else is tried as a
// recovery code. Both paths answer the same boolean — the caller
// must not distinguish them in its response.
func (s *Server) verifySecondFactor(ctx context.Context, u *core.User, code string) (bool, bool) {
	code = strings.TrimSpace(code)
	if code == "" || u.TOTPSecretEnc == "" {
		return false, false
	}
	if totp.IsRecoveryCodeShape(code) {
		used, err := s.Store.UseRecoveryCode(ctx, u.ID, totp.HashRecoveryCode(code), time.Now())
		if err != nil || !used {
			return false, false
		}
		return true, true
	}
	secret, err := totp.DecryptSecret(s.totpKey, u.TOTPSecretEnc)
	if err != nil {
		// A corrupt secret or a lost key must fail closed, never
		// fall through to "no second factor".
		return false, false
	}
	return false, totp.Validate(secret, code, time.Now())
}

// verifyPasswordAndCode checks the current password plus one valid
// second-factor code (TOTP or recovery) for a sensitive account
// change (disable / regenerate recovery codes). The password is
// checked first so a stolen recovery code alone cannot disable 2FA.
func (s *Server) verifyPasswordAndCode(ctx context.Context, u *core.User, password, code string) bool {
	if !CheckPassword(u.PasswordHash, password) {
		return false
	}
	_, ok := s.verifySecondFactor(ctx, u, code)
	return ok
}

// GET /api/v1/admin/totp/status — whether TOTP is on, since when,
// and how many recovery codes are left. The secret is never in it.
func (s *Server) handleTOTPStatus(w http.ResponseWriter, r *http.Request) {
	u := UserFromContext(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	remaining, _ := s.Store.CountUnusedRecoveryCodes(r.Context(), u.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":             u.TOTPEnabled,
		"totp_enabled_at":          u.TOTPEnabledAt,
		"recovery_codes_remaining": remaining,
		"has_pending_setup":        u.TOTPPendingSecretEnc != "",
	})
}

type totpCodeRequest struct {
	Code     string `json:"code"`
	Password string `json:"password"`
}

// POST /api/v1/admin/totp/setup — start enrolment: mint a pending
// secret, return its otpauth:// URI + base32 secret (once). Safe to
// call when TOTP is already on: the live secret is untouched until
// /totp/enable verifies the new one.
func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	u := UserFromContext(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	enc, err := totp.EncryptSecret(s.totpKey, secret)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	fresh, err := s.Store.GetUserByID(r.Context(), u.ID)
	if err != nil || fresh == nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	fresh.TOTPPendingSecretEnc = enc
	if err := s.Store.UpdateUser(r.Context(), fresh); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "totp.setup", u.Username, "TOTP setup started (pending secret issued)")
	writeJSON(w, http.StatusOK, map[string]any{
		"otpauth_uri": totp.ProvisioningURI(secret, u.Username),
		"secret":      secret,
	})
}

// POST /api/v1/admin/totp/enable {code} — verify one code against
// the pending secret, then promote it and issue recovery codes
// (plaintext in this response only).
func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	var req totpCodeRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	u := UserFromContext(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	fresh, err := s.Store.GetUserByID(r.Context(), u.ID)
	if err != nil || fresh == nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if fresh.TOTPPendingSecretEnc == "" {
		http.Error(w, "no pending TOTP setup: call /totp/setup first", http.StatusBadRequest)
		return
	}
	secret, err := totp.DecryptSecret(s.totpKey, fresh.TOTPPendingSecretEnc)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !totp.Validate(secret, strings.TrimSpace(req.Code), time.Now()) {
		http.Error(w, "invalid code", http.StatusUnauthorized)
		return
	}
	now := time.Now()
	fresh.TOTPSecretEnc = fresh.TOTPPendingSecretEnc
	fresh.TOTPPendingSecretEnc = ""
	fresh.TOTPEnabled = true
	fresh.TOTPEnabledAt = &now
	if err := s.Store.UpdateUser(r.Context(), fresh); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	plain, hashes, err := totp.GenerateRecoveryCodes(totp.RecoveryCodeCount)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := s.Store.CreateRecoveryCodes(r.Context(), fresh.ID, hashes); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "totp.enable", u.Username, "TOTP enabled")
	writeJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":   true,
		"recovery_codes": plain,
	})
}

// POST /api/v1/admin/totp/disable {password, code} — turn TOTP off.
// Needs the current password plus one valid code (TOTP, or a
// recovery code when the phone is already lost). Clears the secret,
// the pending secret and every recovery code.
func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	var req totpCodeRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	u := UserFromContext(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	fresh, err := s.Store.GetUserByID(r.Context(), u.ID)
	if err != nil || fresh == nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !fresh.TOTPEnabled {
		http.Error(w, "TOTP is not enabled", http.StatusBadRequest)
		return
	}
	if !s.verifyPasswordAndCode(r.Context(), fresh, req.Password, req.Code) {
		// Same 401 as a wrong TOTP code at login: no hint about
		// which of the two checks failed.
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	fresh.TOTPSecretEnc = ""
	fresh.TOTPPendingSecretEnc = ""
	fresh.TOTPEnabled = false
	fresh.TOTPEnabledAt = nil
	if err := s.Store.UpdateUser(r.Context(), fresh); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = s.Store.CreateRecoveryCodes(r.Context(), fresh.ID, nil)
	s.audit(r, "totp.disable", u.Username, "TOTP disabled")
	writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": false})
}

// POST /api/v1/admin/totp/recovery-codes {password, code} — replace
// the recovery codes with a fresh set (old codes stop working).
// The new plaintext codes are in this response only.
func (s *Server) handleTOTPRegenerateCodes(w http.ResponseWriter, r *http.Request) {
	var req totpCodeRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	u := UserFromContext(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	fresh, err := s.Store.GetUserByID(r.Context(), u.ID)
	if err != nil || fresh == nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !fresh.TOTPEnabled {
		http.Error(w, "TOTP is not enabled", http.StatusBadRequest)
		return
	}
	if !s.verifyPasswordAndCode(r.Context(), fresh, req.Password, req.Code) {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	plain, hashes, err := totp.GenerateRecoveryCodes(totp.RecoveryCodeCount)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := s.Store.CreateRecoveryCodes(r.Context(), fresh.ID, hashes); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "totp.recovery_codes", u.Username, "recovery codes regenerated")
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": plain})
}
