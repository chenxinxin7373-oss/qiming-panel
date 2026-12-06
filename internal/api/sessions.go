// Persistent-session management (v0.2, ADR-021): list and revoke
// the SQLite-backed sessions created at login. Admin-only: the
// list covers every user's sessions (an admin who cannot see a
// stolen session cannot revoke it), and revoking is per-session or
// "all except mine".
package api

import (
	"net/http"
	"strconv"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// SessionView is a session row plus whether it is the caller's own
// current session. The token hash is never serialized
// (core.Session hides it).
type SessionView struct {
	core.Session
	Current bool `json:"current"`
}

// GET /api/v1/admin/sessions — every session, newest last-seen first.
func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.Store.ListSessions(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	cur := SessionFromContext(r.Context())
	views := make([]SessionView, 0, len(sessions))
	for i := range sessions {
		views = append(views, SessionView{
			Session: sessions[i],
			Current: cur != nil && sessions[i].ID == cur.ID,
		})
	}
	writeJSON(w, http.StatusOK, views)
}

// DELETE /api/v1/admin/sessions/{id} — revoke one session. Revoking
// the current session logs the caller out: the next request with
// that cookie answers 401, and the frontend returns to login.
func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := s.Store.DeleteSession(r.Context(), id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "session.revoke", "session:"+strconv.FormatInt(id, 10), "session revoked")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/v1/admin/sessions/revoke-all — revoke every session
// except the caller's own current one. "All" is the hammer for a
// suspected credential leak; sparing the current session keeps the
// admin who pulled it from locking themselves out mid-incident
// (use logout for that session instead).
func (s *Server) handleRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	cur := SessionFromContext(r.Context())
	exceptID := int64(0)
	if cur != nil {
		exceptID = cur.ID
	}
	n, err := s.Store.DeleteAllSessionsExcept(r.Context(), exceptID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "session.revoke_all", "", strconv.FormatInt(n, 10)+" session(s) revoked (current session kept)")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": n})
}
