// Audit-log read endpoint (v0.2 P0): the audit_logs table has been
// written since v0.1, but nothing could read it back. This is the
// read side only — rows are append-only, there is no delete endpoint.
package api

import (
	"net/http"
	"strconv"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
)

// GET /api/v1/admin/audit-logs?limit=&offset=&actor=&action=&resource_type=
// — newest first, with the total matching count for pagination.
// limit defaults to 50 (max 200), offset defaults to 0. actor is a
// user id; action is an exact action name (e.g. "inbound.create");
// resource_type is the action's prefix before the first '.'
// (e.g. "inbound" matches "inbound.create", "inbound.auto_apply").
func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			offset = n
		}
	}
	f := store.AuditFilter{Limit: limit, Offset: offset}
	if v := q.Get("actor"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			f.Actor = &id
		} else {
			http.Error(w, "actor must be a positive user id", http.StatusBadRequest)
			return
		}
	}
	f.Action = q.Get("action")
	f.ResourceType = q.Get("resource_type")
	logs, total, err := s.Store.ListAuditFiltered(r.Context(), f)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": logs, "total": total, "limit": f.Limit, "offset": f.Offset,
	})
}
