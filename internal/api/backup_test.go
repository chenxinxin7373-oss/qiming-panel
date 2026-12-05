package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	_ "github.com/mattn/go-sqlite3"
)

// doMultipart posts one file field ("file") to path.
func doMultipart(t *testing.T, h http.Handler, path, cookie string, filename string, content []byte) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write(content); err != nil {
		t.Fatalf("write part: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close writer: %v", err)
	}
	req := httptest.NewRequest("POST", path, &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// openDBRowCount opens a SQLite file read-only and counts rows in a table.
func openDBRowCount(t *testing.T, path, table string) int {
	t.Helper()
	db, err := sql.Open("sqlite3", path+"?mode=ro")
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s", table)).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestBackupDownloadMatchesDB: the backup endpoint streams a SQLite
// file whose logical content matches the live database.
func TestBackupDownloadMatchesDB(t *testing.T) {
	st, h, _ := newWriteTestServer(t)
	cookie := login(t, h, "admin", "AdminPass123")
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/users",
		`{"username":"carol","password":"Pass12345","role":"user"}`, cookie)
	expectCode(t, "create user", code, http.StatusCreated, body)

	req := httptest.NewRequest("POST", "/api/v1/admin/backup", nil)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("backup: got %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, "attachment;") || !strings.Contains(cd, ".db") {
		t.Fatalf("Content-Disposition %q, want an attachment .db filename", cd)
	}
	raw := rec.Body.Bytes()
	if string(raw[:16]) != "SQLite format 3\x00" {
		t.Fatalf("backup does not start with the SQLite header")
	}
	tmp := filepath.Join(t.TempDir(), "backup.db")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	// admin + carol in the backup, and the audit row for the backup.
	if n := openDBRowCount(t, tmp, "users"); n != 2 {
		t.Fatalf("backup users=%d, want 2", n)
	}
	if n := openDBRowCount(t, tmp, "schema_migrations"); n == 0 {
		t.Fatalf("backup has no schema_migrations rows")
	}
	logs, err := st.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, l := range logs {
		if l.Action == "backup.create" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no backup.create audit row")
	}
}

// TestRestoreRejectsInvalidFiles: a non-SQLite upload and a SQLite
// file without schema_migrations are both refused with 400, and the
// live database is untouched.
func TestRestoreRejectsInvalidFiles(t *testing.T) {
	_, h, _ := newWriteTestServer(t)
	cookie := login(t, h, "admin", "AdminPass123")

	code, body := doMultipart(t, h, "/api/v1/admin/restore", cookie, "evil.txt", []byte("not a database at all"))
	if code != http.StatusBadRequest {
		t.Fatalf("text upload: got %d, want 400 (body %q)", code, body)
	}
	// A real SQLite file, but not a Qiming database (no migrations).
	emptyDB := filepath.Join(t.TempDir(), "empty.db")
	db, err := sql.Open("sqlite3", emptyDB)
	if err != nil {
		t.Fatalf("open empty db: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE t (id INTEGER)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	_ = db.Close()
	raw, err := os.ReadFile(emptyDB)
	if err != nil {
		t.Fatalf("read empty db: %v", err)
	}
	code, body = doMultipart(t, h, "/api/v1/admin/restore", cookie, "empty.db", raw)
	if code != http.StatusBadRequest {
		t.Fatalf("non-Qiming sqlite upload: got %d, want 400 (body %q)", code, body)
	}
	// Missing file field is a 400 too.
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	_ = w.Close()
	req := httptest.NewRequest("POST", "/api/v1/admin/restore", &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no file field: got %d, want 400", rec.Code)
	}
	// The live database still has only the admin.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", cookie)
	expectCode(t, "list users", code, http.StatusOK, body)
	if !strings.Contains(body, `"username":"admin"`) {
		t.Fatalf("live users changed after rejected restores: %s", body)
	}
}

// TestRestoreSwapsFileAndKeepsServingOld: a valid Qiming database
// upload is accepted, the current database is backed up into
// data/backups/, and the running Master keeps serving the OLD data
// until restart (the response says restart_required).
func TestRestoreSwapsFileAndKeepsServingOld(t *testing.T) {
	st, h, dsn := newWriteTestServer(t)
	cookie := login(t, h, "admin", "AdminPass123")

	// Build a second, valid Qiming database with a marker user.
	otherDSN := filepath.Join(t.TempDir(), "other.db")
	other, err := store.OpenSQLite(otherDSN)
	if err != nil {
		t.Fatalf("open other db: %v", err)
	}
	hash, err := HashPassword("MarkerPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := other.CreateUser(context.Background(), &core.User{
		Username: "restored-user", PasswordHash: hash, Role: core.RoleUser,
		Status: core.StatusActive, TrafficResetDay: 1,
	}); err != nil {
		t.Fatalf("create marker user: %v", err)
	}
	// Checkpoint the WAL into the main file before closing: the
	// upload carries only the .db file, so the bytes themselves must
	// be self-consistent (no -wal sidecar comes along).
	checkpoint(t, otherDSN)
	_ = other.Close()
	raw, err := os.ReadFile(otherDSN)
	if err != nil {
		t.Fatalf("read other db: %v", err)
	}
	// The uploaded bytes alone must contain the marker user.
	rawCopy := filepath.Join(t.TempDir(), "raw-copy.db")
	if err := os.WriteFile(rawCopy, raw, 0o600); err != nil {
		t.Fatalf("write raw copy: %v", err)
	}
	if n := openDBRowCount(t, rawCopy, "users"); n != 1 {
		t.Fatalf("uploaded bytes users=%d, want 1 (marker only)", n)
	}

	code, body := doMultipart(t, h, "/api/v1/admin/restore", cookie, "other.db", raw)
	if code != http.StatusOK {
		t.Fatalf("restore: got %d, want 200 (body %q)", code, body)
	}
	var resp struct {
		Restored        bool   `json:"restored"`
		Backup          string `json:"backup"`
		RestartRequired bool   `json:"restart_required"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode restore response: %v", err)
	}
	if !resp.Restored || !resp.RestartRequired || resp.Backup == "" {
		t.Fatalf("restore response %+v, want restored + restart_required + backup path", resp)
	}
	// The backup in data/backups/ holds the OLD database (admin only).
	if _, err := os.Stat(resp.Backup); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}
	if n := openDBRowCount(t, resp.Backup, "users"); n != 1 {
		t.Fatalf("pre-restore backup users=%d, want 1 (admin only)", n)
	}
	// The swapped-in file on disk holds the marker user (the other
	// database was built fresh, so it has no admin row)...
	if n := openDBRowCount(t, dsn, "users"); n != 1 {
		t.Fatalf("restored file users=%d, want 1 (marker only)", n)
	}
	if n := openDBRowCountWhere(t, dsn, "users", "username='restored-user'"); n != 1 {
		t.Fatalf("restored file has no marker user")
	}
	// ...but the running Master still serves the OLD database: the
	// restore only takes effect after a restart.
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/users", "", cookie)
	expectCode(t, "list users after restore", code, http.StatusOK, body)
	if strings.Contains(body, "restored-user") {
		t.Fatalf("running Master serves the restored user before restart")
	}
	logs, err := st.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	found := false
	for _, l := range logs {
		if l.Action == "backup.restore" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no backup.restore audit row")
	}
}

// openDBRowCountWhere counts rows in a table matching a WHERE clause.
func openDBRowCountWhere(t *testing.T, path, table, where string) int {
	t.Helper()
	db, err := sql.Open("sqlite3", path+"?mode=ro")
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s", table, where)).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// checkpoint forces the WAL of the database at path into the main
// file, so the .db bytes alone are complete.
func checkpoint(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatalf("open for checkpoint: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
}
