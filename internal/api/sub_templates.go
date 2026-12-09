// V3 subscription templates (v0.3, ADR-033): admin CRUD for declarative
// Clash templates, plus the system-default switch. This round only
// supports format "clash" — the format is fixed at creation and the
// API rejects anything else, so a future format lands as a new
// renderer + a relaxed check, not a migration.
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/sub"
)

type createSubTemplateRequest struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	// Format is accepted but ignored: this round only supports
	// "clash", and anything else is a 400.
	Format string `json:"format"`
}

// GET /api/v1/admin/sub-templates — all templates, default first,
// then by id (the order the admin page shows).
func (s *Server) handleListSubTemplates(w http.ResponseWriter, r *http.Request) {
	templates, err := s.Store.ListSubTemplates(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if templates == nil {
		templates = []core.SubTemplate{}
	}
	writeJSON(w, http.StatusOK, templates)
}

// POST /api/v1/admin/sub-templates — {name, content}; format is
// fixed to clash, is_default starts false (use set-default to
// promote it afterwards).
func (s *Server) handleCreateSubTemplate(w http.ResponseWriter, r *http.Request) {
	var req createSubTemplateRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		http.Error(w, "模板名称必填", http.StatusBadRequest)
		return
	}
	if req.Format != "" && req.Format != "clash" {
		http.Error(w, "本轮只支持 clash 格式的模板", http.StatusBadRequest)
		return
	}
	if err := sub.ValidateTemplateContent(req.Content); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	t := &core.SubTemplate{Name: req.Name, Format: "clash", Content: req.Content}
	if err := s.Store.CreateSubTemplate(r.Context(), t); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "sub-template.create", t.Name, fmt.Sprintf("id=%d", t.ID))
	writeJSON(w, http.StatusCreated, t)
}

// GET /api/v1/admin/sub-templates/{id} — one template.
func (s *Server) handleGetSubTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	t, err := s.Store.GetSubTemplateByID(r.Context(), id)
	if err != nil {
		http.Error(w, "template not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// PATCH /api/v1/admin/sub-templates/{id} — name / content /
// is_default. content is re-validated the same way as on create.
// is_default=true promotes this template (clearing the others in
// one transaction, via the store); is_default=false only clears
// this row, leaving no default — subscriptions then fall back to
// the built-in renderer.
func (s *Server) handlePatchSubTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	t, err := s.Store.GetSubTemplateByID(r.Context(), id)
	if err != nil {
		http.Error(w, "template not found", http.StatusNotFound)
		return
	}
	fields, ok := decodePatchFields(w, r)
	if !ok {
		return
	}
	var changed []string
	for k, raw := range fields {
		switch k {
		case "name":
			var v string
			if err := json.Unmarshal(raw, &v); err != nil || strings.TrimSpace(v) == "" {
				http.Error(w, "模板名称不能为空", http.StatusBadRequest)
				return
			}
			t.Name = strings.TrimSpace(v)
			changed = append(changed, "name")
		case "content":
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "content must be a string", http.StatusBadRequest)
				return
			}
			if err := sub.ValidateTemplateContent(v); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			t.Content = v
			changed = append(changed, "content")
		case "is_default":
			var v bool
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "is_default must be a boolean", http.StatusBadRequest)
				return
			}
			if v {
				if err := s.Store.SetDefaultSubTemplate(r.Context(), id); err != nil {
					http.Error(w, "internal error", http.StatusInternalServerError)
					return
				}
				t.IsDefault = true
			} else {
				t.IsDefault = false
			}
			changed = append(changed, "is_default")
		default:
			http.Error(w, "unknown field "+k, http.StatusBadRequest)
			return
		}
	}
	if len(changed) == 0 {
		writeJSON(w, http.StatusOK, t)
		return
	}
	if err := s.Store.UpdateSubTemplate(r.Context(), t); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "sub-template.update", t.Name, "changed: "+strings.Join(changed, ","))
	writeJSON(w, http.StatusOK, t)
}

// DELETE /api/v1/admin/sub-templates/{id} — physical delete, but
// only when no plan still references the template (otherwise 409:
// rebind those plans first). The FK on plans.template_id is the
// backstop, not the mechanism — the API answers in Chinese before
// the database ever has to complain.
func (s *Server) handleDeleteSubTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	t, err := s.Store.GetSubTemplateByID(r.Context(), id)
	if err != nil {
		http.Error(w, "template not found", http.StatusNotFound)
		return
	}
	n, err := s.Store.CountPlansByTemplateID(r.Context(), id)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if n > 0 {
		http.Error(w, fmt.Sprintf("仍有 %d 个套餐使用该模板，请先解除绑定", n), http.StatusConflict)
		return
	}
	if err := s.Store.DeleteSubTemplate(r.Context(), id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "sub-template.delete", t.Name, fmt.Sprintf("id=%d", id))
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/v1/admin/sub-templates/{id}/set-default — make this the
// only default template (the store clears the others in the same
// transaction, so two defaults can never coexist).
func (s *Server) handleSetDefaultSubTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	t, err := s.Store.GetSubTemplateByID(r.Context(), id)
	if err != nil {
		http.Error(w, "template not found", http.StatusNotFound)
		return
	}
	if err := s.Store.SetDefaultSubTemplate(r.Context(), id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	t.IsDefault = true
	s.audit(r, "sub-template.set-default", t.Name, fmt.Sprintf("id=%d", id))
	writeJSON(w, http.StatusOK, t)
}
