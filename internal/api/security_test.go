package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/totp"
)

// newSecurityTestServer is newWriteTestServer with the *Server kept:
// the TOTP / session tests need the server object (xray config dir,
// restart simulation) as well as the handler.
func newSecurityTestServer(t *testing.T) (*store.SQLiteStore, *Server, http.Handler) {
	t.Helper()
	// One temp dir for the whole fixture: t.TempDir() mints a new
	// numbered directory on every call, so it must be called once
	// and the result reused for the DB and the xray config dir.
	tmp := t.TempDir()
	dsn := filepath.Join(tmp, "qiming.db")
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
	srv.SetXrayConfigDir(tmp)
	return st, srv, srv.Handler()
}

func loginCode(t *testing.T, h http.Handler, username, password, code string) (int, string, http.Header) {
	t.Helper()
	body := fmt.Sprintf(`{"username":%q,"password":%q,"totp_code":%q}`, username, password, code)
	return doReq(t, h, "POST", "/api/v1/login", body, "")
}

func sessionCookie(hdr http.Header) string {
	for _, c := range hdr["Set-Cookie"] {
		if strings.HasPrefix(c, "qiming_session=") {
			return strings.SplitN(c, ";", 2)[0]
		}
	}
	return ""
}

// enableTOTP runs the setup + enable flow for the logged-in admin
// and returns the issued secret and recovery codes.
func enableTOTP(t *testing.T, h http.Handler, adminCookie string) (string, []string) {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/totp/setup", `{}`, adminCookie)
	expectCode(t, "totp setup", code, http.StatusOK, body)
	var setup struct {
		Secret     string `json:"secret"`
		OTPAUTHURI string `json:"otpauth_uri"`
	}
	setup = mustDecode[struct {
		Secret     string `json:"secret"`
		OTPAUTHURI string `json:"otpauth_uri"`
	}](t, body)
	if setup.Secret == "" || !strings.HasPrefix(setup.OTPAUTHURI, "otpauth://totp/Qiming:admin?secret=") {
		t.Fatalf("setup returned no usable secret/URI: %q", body)
	}
	// A wrong code must not enable.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/totp/enable", `{"code":"000000"}`, adminCookie)
	if code == http.StatusOK {
		// "000000" could theoretically be the real code; retry with
		// a code that is certainly wrong by construction.
		if got, _ := totp.GenerateCodeAt(setup.Secret, time.Now()); got != "000000" {
			t.Fatalf("enable with a wrong code succeeded: %q", body)
		}
	}
	good, err := totp.GenerateCodeAt(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("GenerateCodeAt: %v", err)
	}
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/totp/enable", fmt.Sprintf(`{"code":%q}`, good), adminCookie)
	expectCode(t, "totp enable", code, http.StatusOK, body)
	var enabled struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	enabled = mustDecode[struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}](t, body)
	if len(enabled.RecoveryCodes) != totp.RecoveryCodeCount {
		t.Fatalf("enable returned %d recovery codes, want %d", len(enabled.RecoveryCodes), totp.RecoveryCodeCount)
	}
	return setup.Secret, enabled.RecoveryCodes
}

func TestTOTPEnrolAndLoginFlow(t *testing.T) {
	st, _, h := newSecurityTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/totp/status", "", admin)
	expectCode(t, "totp status", code, http.StatusOK, body)
	if mustDecode[struct {
		Enabled bool `json:"totp_enabled"`
	}](t, body).Enabled {
		t.Fatal("TOTP must start disabled")
	}

	secret, recovery := enableTOTP(t, h, admin)

	// The secret must never be stored plaintext (or as a bare hash
	// the API could return): only AES-GCM ciphertext.
	u, err := st.GetUserByUsername(context.Background(), "admin")
	if err != nil || u == nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if !u.TOTPEnabled || u.TOTPSecretEnc == "" || u.TOTPSecretEnc == secret || strings.Contains(u.TOTPSecretEnc, secret) {
		t.Fatalf("secret storage wrong: enabled=%v enc=%q", u.TOTPEnabled, u.TOTPSecretEnc)
	}

	// Password-only login now fails — and its body is identical to
	// a wrong-password failure (no step is leaked).
	code, noCodeBody, _ := loginCode(t, h, "admin", "AdminPass123", "")
	expectCode(t, "login without TOTP", code, http.StatusUnauthorized, noCodeBody)
	code, wrongPassBody, _ := loginCode(t, h, "admin", "WrongPass", "")
	expectCode(t, "login wrong password", code, http.StatusUnauthorized, wrongPassBody)
	if noCodeBody != wrongPassBody {
		t.Fatalf("TOTP-missing body %q differs from wrong-password body %q — the step leaks", noCodeBody, wrongPassBody)
	}
	// Wrong TOTP code: same body again.
	code, wrongCodeBody, _ := loginCode(t, h, "admin", "AdminPass123", "000000")
	if code == http.StatusOK {
		if got, _ := totp.GenerateCodeAt(secret, time.Now()); got == "000000" {
			t.Skip("test code happened to be the real code")
		}
		t.Fatal("login with a wrong TOTP code succeeded")
	}
	expectCode(t, "login wrong TOTP", code, http.StatusUnauthorized, wrongCodeBody)
	if wrongCodeBody != wrongPassBody {
		t.Fatalf("wrong-TOTP body %q differs from wrong-password body %q", wrongCodeBody, wrongPassBody)
	}
	// Correct code logs in.
	good, _ := totp.GenerateCodeAt(secret, time.Now())
	code, _, hdr := loginCode(t, h, "admin", "AdminPass123", good)
	expectCode(t, "login with TOTP", code, http.StatusOK, "")
	if sessionCookie(hdr) == "" {
		t.Fatal("TOTP login set no session cookie")
	}
	// Recovery code logs in once, then is spent.
	code, _, hdr = loginCode(t, h, "admin", "AdminPass123", recovery[0])
	expectCode(t, "login with recovery code", code, http.StatusOK, "")
	if sessionCookie(hdr) == "" {
		t.Fatal("recovery-code login set no session cookie")
	}
	code, body, _ = loginCode(t, h, "admin", "AdminPass123", recovery[0])
	expectCode(t, "reused recovery code", code, http.StatusUnauthorized, body)
	// The other codes still work (count dropped by one).
	n, err := st.CountUnusedRecoveryCodes(context.Background(), u.ID)
	if err != nil || n != totp.RecoveryCodeCount-1 {
		t.Fatalf("unused recovery codes = %d, want %d (err %v)", n, totp.RecoveryCodeCount-1, err)
	}
}

func TestSessionPersistsAcrossRestart(t *testing.T) {
	st, _, h := newSecurityTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	// The session row exists in SQLite, hashed, never plaintext.
	sessions, err := st.ListSessions(context.Background())
	if err != nil || len(sessions) != 1 {
		t.Fatalf("ListSessions: %d rows, err %v", len(sessions), err)
	}
	if sessions[0].TokenHash == "" {
		t.Fatal("session token hash must be stored")
	}

	// "Restart": a brand-new Server over the same store must accept
	// the old cookie — nothing lived in process memory.
	srv2 := NewServer(st, "test")
	h2 := srv2.Handler()
	code, body, _ := doReq(t, h2, "GET", "/api/v1/admin/users", "", admin)
	expectCode(t, "session after restart", code, http.StatusOK, body)
}

func TestSessionRevokeAndLogout(t *testing.T) {
	st, _, h := newSecurityTestServer(t)
	admin1 := login(t, h, "admin", "AdminPass123")
	admin2 := login(t, h, "admin", "AdminPass123")

	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/sessions", "", admin1)
	expectCode(t, "list sessions", code, http.StatusOK, body)
	var list []struct {
		ID      int64 `json:"id"`
		Current bool  `json:"current"`
	}
	list = mustDecode[[]struct {
		ID      int64 `json:"id"`
		Current bool  `json:"current"`
	}](t, body)
	if len(list) != 2 {
		t.Fatalf("want 2 sessions, got %d", len(list))
	}
	var otherID int64
	current := 0
	for _, s := range list {
		if s.Current {
			current++
		} else {
			otherID = s.ID
		}
	}
	if current != 1 || otherID == 0 {
		t.Fatalf("exactly one session must be current: %+v", list)
	}
	// Revoke the other session: its cookie stops working.
	code, body, _ = doReq(t, h, "DELETE", fmt.Sprintf("/api/v1/admin/sessions/%d", otherID), "", admin1)
	expectCode(t, "revoke session", code, http.StatusOK, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", admin2)
	expectCode(t, "revoked session", code, http.StatusUnauthorized, body)
	// Revoke-all keeps the current session and drops the rest.
	admin3 := login(t, h, "admin", "AdminPass123")
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/sessions/revoke-all", `{}`, admin3)
	expectCode(t, "revoke all", code, http.StatusOK, body)
	var revoked struct {
		Revoked int64 `json:"revoked"`
	}
	revoked = mustDecode[struct {
		Revoked int64 `json:"revoked"`
	}](t, body)
	if revoked.Revoked != 1 {
		t.Fatalf("revoke-all revoked %d, want 1 (the admin1 session)", revoked.Revoked)
	}
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", admin1)
	expectCode(t, "revoked by revoke-all", code, http.StatusUnauthorized, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", admin3)
	expectCode(t, "current session survives revoke-all", code, http.StatusOK, body)
	// Logout deletes the row: the cookie is dead even to a new Server.
	code, body, _ = doReq(t, h, "POST", "/api/v1/logout", `{}`, admin3)
	expectCode(t, "logout", code, http.StatusOK, body)
	sessions, _ := st.ListSessions(context.Background())
	if len(sessions) != 0 {
		t.Fatalf("logout must delete the session row, %d left", len(sessions))
	}
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", admin3)
	expectCode(t, "after logout", code, http.StatusUnauthorized, body)
}

func TestTOTPDisable(t *testing.T) {
	_, _, h := newSecurityTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	secret, recovery := enableTOTP(t, h, admin)

	// Wrong password / wrong code both fail with the same 401.
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/totp/disable",
		`{"password":"WrongPass","code":"123456"}`, admin)
	expectCode(t, "disable wrong password", code, http.StatusUnauthorized, body)
	good, _ := totp.GenerateCodeAt(secret, time.Now())
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/totp/disable",
		fmt.Sprintf(`{"password":"AdminPass123","code":"000000"}`), admin)
	if code == http.StatusOK && good != "000000" {
		t.Fatal("disable with a wrong code succeeded")
	}
	// A recovery code also disables (the phone-is-lost path).
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/totp/disable",
		fmt.Sprintf(`{"password":"AdminPass123","code":%q}`, recovery[0]), admin)
	expectCode(t, "disable with recovery code", code, http.StatusOK, body)
	// Password-only login works again.
	code, _, _ = loginCode(t, h, "admin", "AdminPass123", "")
	expectCode(t, "login after disable", code, http.StatusOK, "")
}

func TestTOTPRegenerateCodes(t *testing.T) {
	_, _, h := newSecurityTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	secret, old := enableTOTP(t, h, admin)
	good, _ := totp.GenerateCodeAt(secret, time.Now())
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/totp/recovery-codes",
		fmt.Sprintf(`{"password":"AdminPass123","code":%q}`, good), admin)
	expectCode(t, "regenerate codes", code, http.StatusOK, body)
	var res struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	res = mustDecode[struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}](t, body)
	if len(res.RecoveryCodes) != totp.RecoveryCodeCount {
		t.Fatalf("regenerated %d codes, want %d", len(res.RecoveryCodes), totp.RecoveryCodeCount)
	}
	// Old codes are dead.
	code, _, _ = loginCode(t, h, "admin", "AdminPass123", old[0])
	expectCode(t, "old recovery code after regenerate", code, http.StatusUnauthorized, "")
	// New codes work.
	code, _, _ = loginCode(t, h, "admin", "AdminPass123", res.RecoveryCodes[0])
	expectCode(t, "new recovery code", code, http.StatusOK, "")
}

func TestXrayLogsEndpoint(t *testing.T) {
	st, srv, h := newSecurityTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	// The xray config dir is the fixture's temp dir: the log file
	// below is exactly the file the endpoint reads. A sibling file
	// the endpoint must never serve is planted next to it: the log
	// reader only ever opens the configured xray.log.
	dir := srv.xrayConfigDir
	if err := os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("TOP-SECRET-MARKER"), 0o600); err != nil {
		t.Fatalf("write secret.txt: %v", err)
	}
	logContent := "2026-12-06T10:00:00Z [Info] xray started\n" +
		"2026-12-06T10:00:01Z [Warning] failed to read config\n" +
		"2026-12-06T10:00:02Z [Error] inbound 443 bind failed\n" +
		"2026-12-06T10:00:03Z [Info] inbound 443 listening\n"
	if err := os.WriteFile(filepath.Join(dir, "xray.log"), []byte(logContent), 0o600); err != nil {
		t.Fatalf("write xray.log: %v", err)
	}

	// Unauthenticated / non-admin are refused before any file is read.
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/logs", "", "")
	expectCode(t, "logs unauthenticated", code, http.StatusUnauthorized, body)
	hash, _ := HashPassword("UserPass123")
	_ = st.CreateUser(context.Background(), &core.User{
		Username: "plain", PasswordHash: hash, Role: core.RoleUser,
		Status: core.StatusActive, TrafficResetDay: 1,
	})
	userCookie := login(t, h, "plain", "UserPass123")
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/logs", "", userCookie)
	expectCode(t, "logs non-admin", code, http.StatusForbidden, body)

	// Full read.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/logs", "", admin)
	expectCode(t, "logs", code, http.StatusOK, body)
	var res struct {
		Source  string   `json:"source"`
		Lines   []string `json:"lines"`
		Matched int      `json:"matched"`
	}
	res = mustDecode[struct {
		Source  string   `json:"source"`
		Lines   []string `json:"lines"`
		Matched int      `json:"matched"`
	}](t, body)
	if res.Source != "local" || len(res.Lines) != 4 || res.Matched != 4 {
		t.Fatalf("logs: %+v", res)
	}
	if strings.Contains(body, "TOP-SECRET-MARKER") {
		t.Fatal("log response leaked a sibling file's content")
	}
	// Level + keyword filters.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/logs?level=error", "", admin)
	expectCode(t, "logs level", code, http.StatusOK, body)
	res = mustDecode[struct {
		Source  string   `json:"source"`
		Lines   []string `json:"lines"`
		Matched int      `json:"matched"`
	}](t, body)
	if len(res.Lines) != 1 || !strings.Contains(res.Lines[0], "bind failed") {
		t.Fatalf("level filter: %+v", res)
	}
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/logs?keyword=listening", "", admin)
	expectCode(t, "logs keyword", code, http.StatusOK, body)
	res = mustDecode[struct {
		Source  string   `json:"source"`
		Lines   []string `json:"lines"`
		Matched int      `json:"matched"`
	}](t, body)
	if len(res.Lines) != 1 || res.Matched != 1 {
		t.Fatalf("keyword filter: %+v", res)
	}
	// Line cap: lines=1 keeps only the newest line.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/logs?lines=1", "", admin)
	expectCode(t, "logs lines=1", code, http.StatusOK, body)
	res = mustDecode[struct {
		Source  string   `json:"source"`
		Lines   []string `json:"lines"`
		Matched int      `json:"matched"`
	}](t, body)
	if len(res.Lines) != 1 || !strings.Contains(res.Lines[0], "listening") {
		t.Fatalf("lines cap: %+v", res)
	}
	// Invalid level / server are 400 / 404, not a file read.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/logs?level=trace", "", admin)
	expectCode(t, "logs bad level", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/logs?server_id=999", "", admin)
	expectCode(t, "logs bad server", code, http.StatusNotFound, body)
	// Remote server with no live Agent: 503, not stale logs.
	serverID, _ := registerRemoteServer(t, h, admin)
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/logs?server_id=%d", serverID), "", admin)
	expectCode(t, "logs remote offline", code, http.StatusServiceUnavailable, body)
}

// TestLogResponseDelivery ensures a log_response frame wakes the
// waiter registered by requestAgentLogs (the Master side of the
// remote-log round-trip).
func TestLogResponseDelivery(t *testing.T) {
	_, srv, _ := newSecurityTestServer(t)
	ch := make(chan agentproto.LogResponse, 1)
	srv.logMu.Lock()
	srv.logPending["req-1"] = ch
	srv.logMu.Unlock()
	srv.deliverAgentLogResponse(agentproto.LogResponse{RequestID: "req-1", Lines: []string{"a"}, Matched: 1, Exists: true})
	select {
	case resp := <-ch:
		if len(resp.Lines) != 1 || resp.Lines[0] != "a" {
			t.Fatalf("delivered wrong response: %+v", resp)
		}
	case <-time.After(time.Second):
		t.Fatal("log_response was not delivered to the waiter")
	}
	// An unsolicited response (no waiter) must not panic.
	srv.deliverAgentLogResponse(agentproto.LogResponse{RequestID: "req-unknown"})
}
