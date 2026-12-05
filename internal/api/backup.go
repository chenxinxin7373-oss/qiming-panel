// Database backup / restore (v0.2 P0): the Master runs on one SQLite
// file, so a backup is a consistent snapshot of that file and a
// restore is a file swap. Neither touches the Xray live config —
// that has its own backup/rollback (internal/xrayconf).
//
// Backup: POST /api/v1/admin/backup streams a VACUUM INTO snapshot
// as an attachment. Restore: POST /api/v1/admin/restore takes a
// multipart upload (field "file"), validates the SQLite header and
// the schema_migrations table, backs the current database up into
// data/backups/, then swaps the file. The running Master keeps
// serving the OLD file (its open handle) until restart — the
// response says so, and the RUNBOOK documents the manual-copy
// fallback (stop Master, copy the file, start Master).
package api

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// maxRestoreBytes caps a restore upload: a Qiming database is
// megabytes at most; 256 MiB leaves ample headroom while bounding
// the temp file a bad upload can create.
const maxRestoreBytes = 256 << 20

// POST /api/v1/admin/backup — stream a consistent snapshot of the
// current SQLite file as a download. Admin only.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	if s.Store.DBPath() == "" {
		http.Error(w, "backup requires a file-backed database", http.StatusServiceUnavailable)
		return
	}
	filename := fmt.Sprintf("qiming-backup-%s.db", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	if err := s.Store.Backup(r.Context(), w); err != nil {
		// VACUUM INTO runs before any byte is written, so a failure
		// here means nothing was streamed yet — a plain 500 is safe.
		http.Error(w, "backup failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r, "backup.create", "database", "backup downloaded: "+filename)
}

// POST /api/v1/admin/restore — upload a .db file (multipart field
// "file"). The file must be a SQLite database with a
// schema_migrations table; otherwise 400 and nothing changes. On
// success the current database is backed up to data/backups/ and
// the file is swapped in — the Master must be restarted before the
// restored database takes effect (the response and the audit log
// both say so). The endpoint never restarts anything itself.
func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	dbPath := s.Store.DBPath()
	if dbPath == "" {
		http.Error(w, "restore requires a file-backed database", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRestoreBytes)
	if err := r.ParseMultipartForm(maxRestoreBytes); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	upload, _, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "multipart field \"file\" is required", http.StatusBadRequest)
		return
	}
	defer upload.Close()
	// Stage the upload in the database directory: the swap is one
	// atomic rename, which only works on the same filesystem.
	tmp, err := os.CreateTemp(filepath.Dir(dbPath), "qiming-restore-*.db")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op after a successful rename
	if _, err := io.Copy(tmp, upload); err != nil {
		_ = tmp.Close()
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := tmp.Close(); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := store.ValidateSQLiteFile(tmpPath); err != nil {
		http.Error(w, "invalid database file: "+err.Error(), http.StatusBadRequest)
		return
	}
	backupPath, err := s.Store.ReplaceDatabase(r.Context(), tmpPath)
	if err != nil {
		http.Error(w, "restore failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r, "backup.restore", "database",
		fmt.Sprintf("restored from upload; previous database backed up to %s; restart the Master to take effect", backupPath))
	writeJSON(w, http.StatusOK, map[string]any{
		"restored": true, "backup": backupPath, "restart_required": true,
	})
}
