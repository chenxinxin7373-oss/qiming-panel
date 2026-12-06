// Read handlers added for the admin UI (v0.1): per-user clients /
// subscriptions and per-inbound nodes. Read-only; they change no write
// logic. A logout handler lives here too — it really deletes the
// server-side session, it does not just clear client state.
package api

import (
	"net/http"
	"time"
)

// GET /api/v1/admin/users/{id}/clients — grants of one user.
func (s *Server) handleListUserClients(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetUserByID(r.Context(), userID); err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	clients, err := s.Store.ListClientsByUser(r.Context(), userID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, clients)
}

// GET /api/v1/admin/users/{id}/subscriptions — tokens of one user.
// Only metadata is returned: the token hash is never serialized and
// the plaintext token cannot be read back (it was shown once at issue).
func (s *Server) handleListUserSubscriptions(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetUserByID(r.Context(), userID); err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	subs, err := s.Store.ListSubscriptionsByUser(r.Context(), userID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, subs)
}

// GET /api/v1/admin/inbounds/{id}/nodes — nodes auto-synced from one inbound.
func (s *Server) handleListInboundNodes(w http.ResponseWriter, r *http.Request) {
	inboundID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetInboundByID(r.Context(), inboundID); err != nil {
		http.Error(w, "inbound not found", http.StatusNotFound)
		return
	}
	nodes, err := s.Store.ListNodesByInbound(r.Context(), inboundID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, nodes)
}

// POST /api/v1/logout — deletes the server-side session and clears the
// cookie. The UI calls this on 退出; without it a "logout" would only
// hide the page while the cookie stayed valid for up to 7 days.
// Sessions are persistent (ADR-021), so the delete hits SQLite —
// the row is gone even if the Master restarts afterwards.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("qiming_session"); err == nil && c.Value != "" {
		if sess, err := s.Store.GetSessionByTokenHash(r.Context(), HashToken(c.Value)); err == nil && sess != nil {
			_ = s.Store.DeleteSession(r.Context(), sess.ID)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: "qiming_session", Value: "", Path: "/",
		HttpOnly: true, Secure: s.secureCookies, SameSite: http.SameSiteLaxMode,
		MaxAge: -1, Expires: time.Unix(0, 0),
	})
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}
