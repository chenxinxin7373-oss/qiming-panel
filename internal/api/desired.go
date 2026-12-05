// Desired-config building: the single place where an inbound's stored
// settings meet the live membership in the clients table (architecture
// doc §7). The stored settings.clients is only a flow template — the
// clients that actually land in the generated config are the grants in
// the clients table, filtered to enabled grants whose user is active,
// unexpired and under quota. Every regeneration (inbound create/patch,
// client grant, disable) goes through here, so a client that was never
// merged cannot silently disappear from Xray, and a disabled/expired
// user cannot silently stay in it.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// activeClientsForInbound returns the grants that belong in the desired
// config for one inbound, in client-id order. A grant is dropped when
// the client row is disabled, the user is not active, the package has
// expired, or the user is over its traffic quota.
func (s *Server) activeClientsForInbound(ctx context.Context, inboundID int64) ([]core.Client, error) {
	all, err := s.Store.ListClientsByInbound(ctx, inboundID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []core.Client
	for _, c := range all {
		if !c.Enabled {
			continue
		}
		u, err := s.Store.GetUserByID(ctx, c.UserID)
		if err != nil || u == nil || u.Status != core.StatusActive {
			continue
		}
		if core.IsExpired(*u, now) {
			continue
		}
		up, down, err := s.Store.SumTrafficByUser(ctx, u.ID, now.AddDate(0, 0, -30))
		if err != nil {
			return nil, err
		}
		if core.IsOverLimit(*u, up, down) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// desiredConfigForInbound builds the full Xray config JSON for one
// inbound, merging the active clients from the clients table into
// settings.clients. It returns empty=true with the canonical empty
// config (ADR-003) when the inbound is disabled or has no active
// client — an empty VLESS inbound must never be applied, so the
// desired state in those cases is "no listeners at all", and the
// caller applies that instead of failing. Only a genuinely
// unbuildable config errors: unknown inbound, unsupported protocol,
// or unparseable settings / stream_settings.
func (s *Server) desiredConfigForInbound(ctx context.Context, inboundID int64) ([]byte, *core.Inbound, bool, error) {
	in, err := s.Store.GetInboundByID(ctx, inboundID)
	if err != nil {
		return nil, nil, false, err
	}
	if in.Protocol != "vless" {
		return nil, nil, false, fmt.Errorf("unsupported protocol %q (v0.1 only supports vless)", in.Protocol)
	}
	if !in.Enabled {
		return xrayconf.EmptyConfig(), in, true, nil
	}
	var settings inboundSettingsJSON
	if err := json.Unmarshal([]byte(in.Settings), &settings); err != nil {
		return nil, nil, false, fmt.Errorf("settings: %w", err)
	}
	var stream inboundStreamJSON
	if err := json.Unmarshal([]byte(in.StreamSettings), &stream); err != nil {
		return nil, nil, false, fmt.Errorf("stream_settings: %w", err)
	}
	flowByUUID := map[string]string{}
	for _, c := range settings.Clients {
		if c.Flow != "" {
			flowByUUID[c.ID] = c.Flow
		}
	}
	active, err := s.activeClientsForInbound(ctx, inboundID)
	if err != nil {
		return nil, nil, false, err
	}
	if len(active) == 0 {
		// Zero active clients is a normal, applicable state (ADR-003):
		// the empty config stops Xray serving this inbound, so a
		// disabled/expired/over-limit last user is actually cut off.
		return xrayconf.EmptyConfig(), in, true, nil
	}
	entries := make([]xrayconf.ClientEntry, 0, len(active))
	for _, c := range active {
		entries = append(entries, xrayconf.ClientEntry{ID: c.UUID, Flow: flowByUUID[c.UUID]})
	}
	r := stream.Reality
	fingerprint := r.Fingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	cfg, err := xrayconf.GenerateVLESSReality(xrayconf.InboundSpec{
		Port:    in.Port,
		Clients: entries,
		Reality: xrayconf.RealityParams{
			Dest: r.Dest, ServerNames: r.ServerNames, PrivateKey: r.PrivateKey,
			PublicKey: r.PublicKey, ShortID: r.ShortID, Fingerprint: fingerprint,
		},
	})
	if err != nil {
		return nil, nil, false, err
	}
	return cfg, in, false, nil
}

// markInboundsPending bumps config_version and resets sync_status for
// the given inbounds: the desired state changed, so the Agent must
// re-apply it. Used when a client grant changes the merged config.
func (s *Server) markInboundsPending(ctx context.Context, inboundIDs []int64) {
	seen := map[int64]bool{}
	for _, id := range inboundIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		in, err := s.Store.GetInboundByID(ctx, id)
		if err != nil || in == nil {
			continue
		}
		in.ConfigVersion++
		in.SyncStatus = "pending"
		_ = s.Store.UpdateInbound(ctx, in)
		// The desired state just changed: schedule an auto-apply for
		// the new version (debounced; a no-op without a syncer).
		s.notifyApply(id)
	}
}

// GET /api/v1/admin/inbounds/{id}/desired-config — the full Xray JSON
// for one inbound, with the active clients merged in. This is what the
// same-machine Agent applies; the Master never hands the Agent a config
// built any other way. When the inbound is disabled or has no active
// clients the response is 200 with the empty config and "empty": true
// (ADR-003) — never a 409: the empty config is a real, applicable
// desired state, not a failure.
func (s *Server) handleDesiredConfig(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	cfg, in, empty, err := s.desiredConfigForInbound(r.Context(), id)
	if err != nil {
		http.Error(w, "no desired config: "+err.Error(), http.StatusConflict)
		return
	}
	var raw json.RawMessage = cfg
	writeJSON(w, http.StatusOK, map[string]any{
		"inbound_id": id, "config_version": in.ConfigVersion, "config": raw, "empty": empty,
	})
}

// POST /api/v1/admin/inbounds/{id}/apply — manual one-click apply.
// Admin only. Works even when QIMING_AUTO_APPLY=false (that switch
// only gates the automatic triggers). 200: applied, or already synced
// and in sync (live config matches desired, Xray running — a no-op);
// a synced inbound whose live state drifted (e.g. Xray died) is
// revived by the apply instead of a hollow success (ADR-004). 409: no
// desired config can be built (unparseable settings or unsupported
// protocol). 500: the apply failed after retries — the inbound is left
// failed with the reason in sync_detail, never a fake 200.
//
// Remote server (v0.2): the apply is a push to the Agent, not a local
// apply. 200 means "pushed" (or "Agent offline — the push is queued
// in the pull path"); the inbound stays pending until the Agent
// reports the outcome, and the UI watches it settle.
func (s *Server) handleApplyInbound(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	in, err := s.Store.GetInboundByID(r.Context(), id)
	if err != nil {
		http.Error(w, "inbound not found", http.StatusNotFound)
		return
	}
	if sv, serr := s.Store.GetServerByID(r.Context(), in.ServerID); serr == nil && !isLocalServer(sv) {
		if err := s.agentNotifyInbound(id); err != nil {
			if errors.Is(err, ErrNoDesiredConfig) {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, in)
		return
	}
	if s.syncer == nil {
		http.Error(w, "auto-apply is not configured on this Master", http.StatusServiceUnavailable)
		return
	}
	var actor *int64
	if u := UserFromContext(r.Context()); u != nil {
		actor = &u.ID
	}
	_, _, _, err = s.syncer.ApplyNow(r.Context(), id, actor)
	in, rerr := s.Store.GetInboundByID(r.Context(), id)
	if rerr != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err != nil {
		if errors.Is(err, ErrNoDesiredConfig) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, in)
}

// POST /api/v1/admin/inbounds/{id}/sync-status — the Agent (or the
// operator, in same-machine mode) reports the outcome of an apply.
// Only "synced" and "failed" are accepted; every call is audit-logged,
// so the field is never updated behind the audit trail.
func (s *Server) handleSyncStatus(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req struct {
		SyncStatus string `json:"sync_status"`
		Detail     string `json:"detail"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.SyncStatus != "synced" && req.SyncStatus != "failed" {
		http.Error(w, "sync_status must be synced or failed", http.StatusBadRequest)
		return
	}
	in, err := s.Store.GetInboundByID(r.Context(), id)
	if err != nil {
		http.Error(w, "inbound not found", http.StatusNotFound)
		return
	}
	in.SyncStatus = req.SyncStatus
	if err := s.Store.UpdateInbound(r.Context(), in); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "inbound.sync", fmt.Sprintf("inbound:%d", id),
		fmt.Sprintf("sync_status=%s %s", req.SyncStatus, req.Detail))
	writeJSON(w, http.StatusOK, in)
}
