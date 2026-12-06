package api

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

type ctxKey string

const ctxUserKey ctxKey = "qiming-user"
const ctxSessionKey ctxKey = "qiming-session"

// AuthMiddleware loads the session from the qiming_session cookie or a
// Bearer token and puts the user in the request context. No session means
// 401 — there is no anonymous access to /api/v1/ (only /api/v1/health
// and /api/v1/version are public).
//
// Sessions are persistent (v0.2, ADR-021): the token is hashed and
// looked up in the sessions table, so a Master restart keeps logins
// alive. An expired session is deleted on sight and answers 401 like
// an unknown token — the two are indistinguishable on purpose.
func (s *Server) AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := ""
		if c, err := r.Cookie("qiming_session"); err == nil {
			token = c.Value
		}
		if token == "" && len(r.Header.Get("Authorization")) > 7 {
			token = r.Header.Get("Authorization")[7:] // "Bearer "
		}
		if token == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sess, err := s.Store.GetSessionByTokenHash(r.Context(), HashToken(token))
		if err != nil || sess == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if time.Now().After(sess.ExpiresAt) {
			// Best effort: an expired row is garbage, but its
			// removal must never turn a 401 into a 500.
			_ = s.Store.DeleteSession(r.Context(), sess.ID)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		u, err := s.Store.GetUserByID(r.Context(), sess.UserID)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// last_seen_at is the "last active" column the session list
		// shows. It is refreshed at most once per 5 minutes per
		// session, so an active admin does not rewrite the row on
		// every single request.
		if time.Since(sess.LastSeenAt) > 5*time.Minute {
			_ = s.Store.TouchSession(r.Context(), sess.ID, time.Now())
			sess.LastSeenAt = time.Now()
		}
		ctx := context.WithValue(r.Context(), ctxUserKey, u)
		ctx = context.WithValue(ctx, ctxSessionKey, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// UserFromContext returns the authenticated user, if any.
func UserFromContext(ctx context.Context) *core.User {
	u, _ := ctx.Value(ctxUserKey).(*core.User)
	return u
}

// SessionFromContext returns the authenticated session, if any —
// the row the current request authenticated with. Revoke-all uses
// it to spare the caller's own session; the session list uses it
// to mark the current row.
func SessionFromContext(ctx context.Context) *core.Session {
	sess, _ := ctx.Value(ctxSessionKey).(*core.Session)
	return sess
}

// RequireAdmin only allows role=admin. Admin and user routes use
// different middleware by design (doc §8).
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := UserFromContext(r.Context())
		if u == nil || u.Role != core.RoleAdmin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireOwnership is the single ownership check (doc §8): every handler
// that fetches a resource by ID must go through it. A user may only
// access resources whose user_id equals their own id; admins are exempt
// only on admin routes (which use RequireAdmin instead).
// idParam is the path value holding the target user id.
func RequireOwnership(idParam string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := UserFromContext(r.Context())
		if u == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if u.Role == core.RoleAdmin {
			next.ServeHTTP(w, r)
			return
		}
		target, err := strconv.ParseInt(r.PathValue(idParam), 10, 64)
		if err != nil || target != u.ID {
			// Do not distinguish "not found" from "not yours": both are 404
			// to an ordinary user, so IDs cannot be probed.
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// --- rate limiting (login + subscription endpoints) ---

// limiter is a tiny per-key fixed-window limiter. It is deliberately
// simple: v0.1 needs login throttling, not a distributed limiter.
type limiter struct {
	mu     sync.Mutex
	hits   map[string][]time.Time
	limit  int
	window time.Duration
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{hits: map[string][]time.Time{}, limit: limit, window: window}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.limit {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	return true
}

func (l *limiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(r.RemoteAddr) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
