// Routing / outbound / forwarding-chain admin API (v0.2 P2,
// ADR-016). Everything here is admin-only and audit-logged, like
// the other write handlers. Nothing here applies anything itself:
// a routing change marks every inbound on the server pending, and
// the existing apply path (markInboundsPending -> notifyApply,
// debounced, version-guarded) carries the new spec to the live
// config — local via the same-machine applier, remote via the
// Agent push/pull. Routing is server-wide state, so the trigger is
// per server, not per inbound: every inbound's desired config
// embeds the same spec, and a change to any row changes all of
// them.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// --- spec building ---

// resolveTargetTag maps a rule / chain target to the Xray outbound
// tag it renders to. "freedom" and "blackhole" are the built-ins;
// "outbound" resolves to the custom outbound's tag.
func resolveTargetTag(kind string, outboundID *int64) string {
	switch kind {
	case "blackhole":
		return xrayconf.BlackholeOutboundTag
	case "outbound":
		if outboundID != nil {
			return xrayconf.OutboundTag(*outboundID)
		}
		return ""
	default: // freedom
		return xrayconf.FreedomOutboundTag
	}
}

// serverRoutingSpec builds one server's full routing spec from the
// store: enabled rules in sort order (chain rules first, by inbound
// id, so the order is deterministic), and only the custom outbounds
// those rules actually reference. An unreferenced outbound never
// enters the live config: creating one is a no-op until a rule or
// a chain targets it, and deleting the last reference removes it
// from the next apply. An outbound whose settings fail
// BuildOutbound fails the whole build: a broken outbound must fail
// the desired-config build loudly (ADR-008 §4), never ship a live
// config that references an unbuildable outbound.
func (s *Server) serverRoutingSpec(ctx context.Context, serverID int64) (xrayconf.RoutingSpec, error) {
	var spec xrayconf.RoutingSpec
	chains, err := s.Store.ListInboundChainsByServer(ctx, serverID)
	if err != nil {
		return spec, err
	}
	for _, c := range chains {
		if !c.Enabled {
			continue
		}
		tag := resolveTargetTag(c.TargetKind, c.TargetOutboundID)
		if tag == "" {
			return spec, fmt.Errorf("chain for inbound %d has no target outbound", c.InboundID)
		}
		spec.Rules = append(spec.Rules, xrayconf.RoutingRule{
			Source: "chain", InboundID: c.InboundID,
			InboundTags: []string{xrayconf.InboundTag(c.InboundID)},
			OutboundTag: tag,
		})
	}
	rules, err := s.Store.ListRoutingRulesByServer(ctx, serverID)
	if err != nil {
		return spec, err
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		rule, err := storedRuleToRoutingRule(r)
		if err != nil {
			return spec, fmt.Errorf("routing rule %d: %w", r.ID, err)
		}
		if r.UserID != nil {
			emails, err := s.userEmailsForRouting(ctx, serverID, *r.UserID)
			if err != nil {
				return spec, fmt.Errorf("routing rule %d: %w", r.ID, err)
			}
			rule.User = emails
		}
		spec.Rules = append(spec.Rules, rule)
	}
	// Only referenced outbounds enter the spec (see the doc above):
	// the set of tags the rules point at, minus the built-ins.
	referenced := map[string]bool{}
	for _, r := range spec.Rules {
		if r.OutboundTag != xrayconf.FreedomOutboundTag && r.OutboundTag != xrayconf.BlackholeOutboundTag {
			referenced[r.OutboundTag] = true
		}
	}
	if len(referenced) == 0 {
		return spec, nil
	}
	outbounds, err := s.Store.ListOutboundsByServer(ctx, serverID)
	if err != nil {
		return spec, err
	}
	for _, o := range outbounds {
		if !o.Enabled || !referenced[xrayconf.OutboundTag(o.ID)] {
			continue
		}
		built, err := xrayconf.BuildOutbound(xrayconf.OutboundTag(o.ID), o.Kind, json.RawMessage(o.Settings))
		if err != nil {
			return spec, fmt.Errorf("outbound %d (%s): %w", o.ID, o.Name, err)
		}
		spec.Outbounds = append(spec.Outbounds, built)
	}
	// A rule referencing an outbound that is gone or disabled is a
	// stored inconsistency (the API refuses to create one, and
	// refuses to disable a referenced one) — fail loudly instead
	// of rendering a rule Xray would reject.
	for tag := range referenced {
		found := false
		for _, o := range spec.Outbounds {
			if o.Tag == tag {
				found = true
				break
			}
		}
		if !found {
			return spec, fmt.Errorf("routing target %q has no enabled outbound", tag)
		}
	}
	return spec, nil
}

// userEmailsForRouting resolves a routing rule's user_id to the
// Xray "user" values it matches: every enabled client UUID (the
// client email) that user holds on an inbound of this server, in
// inbound-id order (deterministic — the same rule renders the same
// user list on every build). The UUID is per (user, inbound) grant,
// never per user, so one user is several emails and all of them
// must be listed, or the rule would miss the user's other inbounds.
// A user with no client on this server is an error, not an empty
// list: a rule with "user": [] would be meaningless, and failing
// loudly here is the ADR-008 §4 rule for stored inconsistencies
// (the same stance as a rule pointing at a deleted outbound).
func (s *Server) userEmailsForRouting(ctx context.Context, serverID, userID int64) ([]string, error) {
	if _, err := s.Store.GetUserByID(ctx, userID); err != nil {
		return nil, fmt.Errorf("user %d not found", userID)
	}
	inbounds, err := s.Store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	onServer := map[int64]bool{}
	for _, in := range inbounds {
		onServer[in.ID] = true
	}
	clients, err := s.Store.ListClientsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	// Inbound-id order, so the rendered list is stable across
	// builds (ListClientsByUser makes no order promise).
	sort.Slice(clients, func(i, j int) bool { return clients[i].InboundID < clients[j].InboundID })
	seen := map[string]bool{}
	var emails []string
	for _, c := range clients {
		if !c.Enabled || !onServer[c.InboundID] || c.UUID == "" {
			continue
		}
		if seen[c.UUID] {
			continue
		}
		seen[c.UUID] = true
		emails = append(emails, c.UUID)
	}
	if len(emails) == 0 {
		return nil, fmt.Errorf("user %d has no client on this server", userID)
	}
	return emails, nil
}

// validateRuleUser checks a rule's optional user scope at write
// time: the user must exist and hold at least one enabled client
// on this server, or the rule could never match — the spec build
// would fail it loudly on the next apply, so refuse it here
// instead, like validateRuleTarget refuses a missing outbound.
func (s *Server) validateRuleUser(ctx context.Context, serverID int64, userID *int64) error {
	if userID == nil {
		return nil
	}
	if _, err := s.userEmailsForRouting(ctx, serverID, *userID); err != nil {
		return err
	}
	return nil
}

// storedRuleToRoutingRule converts one stored rule row to the
// resolved RoutingRule. The match_text is split on commas (the
// writer validated each item); a rule whose stored value no longer
// parses fails the build loudly instead of shipping a half rule.
func storedRuleToRoutingRule(r core.RoutingRule) (xrayconf.RoutingRule, error) {
	rule := xrayconf.RoutingRule{
		ID: r.ID, Source: "rule", OutboundTag: resolveTargetTag(r.TargetKind, r.TargetOutboundID),
	}
	if rule.OutboundTag == "" {
		return rule, fmt.Errorf("no target outbound")
	}
	split := func(s string) []string {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		parts := strings.Split(s, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	switch r.Kind {
	case "domain":
		rule.Domains = split(r.MatchText)
	case "ip":
		rule.IPs = split(r.MatchText)
	case "port":
		rule.Port = strings.TrimSpace(r.MatchText)
	case "protocol":
		rule.Protocols = split(r.MatchText)
	case "inbound":
		if r.InboundID == nil {
			return rule, fmt.Errorf("inbound rule without inbound_id")
		}
		rule.InboundTags = []string{xrayconf.InboundTag(*r.InboundID)}
	default:
		return rule, fmt.Errorf("unknown kind %q", r.Kind)
	}
	if strings.TrimSpace(r.Networks) != "" {
		rule.Networks = split(r.Networks)
	}
	return rule, nil
}

// markServerRoutingChanged marks every inbound on the server
// pending and schedules its apply: the routing spec is embedded in
// every inbound's desired config, so any routing / outbound /
// chain change changes all of them. The per-server debounce in
// notifyApply collapses the burst into one merged apply (local),
// and the Agent push covers each inbound on the next heartbeat
// (remote). It is a no-op for a server with no inbounds — there is
// nothing to apply the spec to yet; the next inbound created on
// that server picks it up at build time.
func (s *Server) markServerRoutingChanged(ctx context.Context, serverID int64) {
	inbounds, err := s.Store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		return
	}
	ids := make([]int64, 0, len(inbounds))
	for _, in := range inbounds {
		ids = append(ids, in.ID)
	}
	s.markInboundsPending(ctx, ids)
}

// --- shared validation ---

// validateRuleTarget checks a rule / chain target: freedom and
// blackhole take no outbound id; outbound needs an existing,
// enabled outbound on the same server.
func (s *Server) validateRuleTarget(ctx context.Context, serverID int64, kind string, outboundID *int64) error {
	switch kind {
	case "freedom", "blackhole":
		if outboundID != nil {
			return fmt.Errorf("target_kind %q takes no outbound", kind)
		}
		return nil
	case "outbound":
		if outboundID == nil {
			return fmt.Errorf("target_kind outbound needs target_outbound_id")
		}
		o, err := s.Store.GetOutboundByID(ctx, *outboundID)
		if err != nil || o == nil {
			return fmt.Errorf("target outbound not found")
		}
		if o.ServerID != serverID {
			return fmt.Errorf("target outbound belongs to another server")
		}
		if !o.Enabled {
			return fmt.Errorf("target outbound is disabled")
		}
		return nil
	default:
		return fmt.Errorf("unknown target_kind %q (only freedom, blackhole, outbound)", kind)
	}
}

// validateRuleMatch checks a rule's kind / match value / inbound
// reference before it is saved. Inbound rules must name an inbound
// on the same server; the match value itself is checked by
// xrayconf.ValidateRuleMatch.
func (s *Server) validateRuleMatch(ctx context.Context, serverID int64, kind, matchText string, inboundID *int64) error {
	switch kind {
	case "domain", "ip", "port", "protocol":
		if inboundID != nil {
			return fmt.Errorf("kind %q takes no inbound_id", kind)
		}
		return xrayconf.ValidateRuleMatch(kind, matchText)
	case "inbound":
		if strings.TrimSpace(matchText) != "" {
			return fmt.Errorf("kind inbound takes no match_text")
		}
		if inboundID == nil {
			return fmt.Errorf("kind inbound needs inbound_id")
		}
		in, err := s.Store.GetInboundByID(ctx, *inboundID)
		if err != nil || in == nil {
			return fmt.Errorf("inbound not found")
		}
		if in.ServerID != serverID {
			return fmt.Errorf("inbound belongs to another server")
		}
		return nil
	default:
		return fmt.Errorf("unknown kind %q (only domain, ip, port, protocol, inbound)", kind)
	}
}

// nextSort returns max(sort)+1 for a new row on a server (rules and
// outbounds share the pattern: append at the end, reorder moves).
func nextSort(current []int) int {
	max := 0
	for _, v := range current {
		if v > max {
			max = v
		}
	}
	return max + 1
}

// --- outbounds ---

// GET /api/v1/admin/servers/{id}/outbounds — custom outbounds of
// one server, in display order. Built-ins (freedom / blackhole)
// are not rows and are not listed: the frontend renders them as
// fixed targets.
func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	outbounds, err := s.Store.ListOutboundsByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, outbounds)
}

type createOutboundRequest struct {
	Name     string          `json:"name"`
	Kind     string          `json:"kind"`
	Settings json.RawMessage `json:"settings"`
	Enabled  *bool           `json:"enabled"`
}

// POST /api/v1/admin/servers/{id}/outbounds — create a custom
// outbound. The settings are dry-run through BuildOutbound, so a
// bad credential shape or method is refused here instead of
// failing the next apply of the whole server. A new outbound does
// not change any live config by itself (nothing references it
// yet), so no apply is triggered — the first rule or chain that
// targets it triggers one.
func (s *Server) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	var req createOutboundRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	if len(req.Name) > 64 {
		http.Error(w, "name is too long (max 64)", http.StatusBadRequest)
		return
	}
	switch req.Kind {
	case "vless", "trojan", "shadowsocks", "vmess":
	case "warp":
		// A WARP outbound is rendered from a registered account,
		// never hand-written: POST /servers/{id}/warp/register.
		http.Error(w, "kind warp is managed by WARP registration (POST /servers/{id}/warp/register), not created manually", http.StatusBadRequest)
		return
	default:
		http.Error(w, "unknown kind (only vless, trojan, shadowsocks, vmess)", http.StatusBadRequest)
		return
	}
	if len(req.Settings) == 0 {
		http.Error(w, "settings is required", http.StatusBadRequest)
		return
	}
	var settingsObj map[string]any
	if err := json.Unmarshal(req.Settings, &settingsObj); err != nil {
		http.Error(w, "settings must be a JSON object", http.StatusBadRequest)
		return
	}
	if _, err := xrayconf.BuildOutbound("qm-out-0", req.Kind, req.Settings); err != nil {
		http.Error(w, "invalid settings: "+err.Error(), http.StatusBadRequest)
		return
	}
	existing, err := s.Store.ListOutboundsByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sorts := make([]int, 0, len(existing))
	for _, o := range existing {
		sorts = append(sorts, o.Sort)
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	o := &core.Outbound{
		ServerID: serverID, Name: req.Name, Kind: req.Kind,
		Settings: string(req.Settings), Enabled: enabled, Sort: nextSort(sorts),
	}
	if err := s.Store.CreateOutbound(r.Context(), o); err != nil {
		if isUniqueViolation(err) {
			http.Error(w, "an outbound with this name already exists on this server", http.StatusConflict)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "outbound.create", fmt.Sprintf("outbound:%d", o.ID),
		fmt.Sprintf("server=%d name=%s kind=%s", serverID, o.Name, o.Kind))
	writeJSON(w, http.StatusCreated, o)
}

// PATCH /api/v1/admin/outbounds/{id} — rename / change kind /
// settings / enabled / sort. A kind or settings change is
// dry-run through BuildOutbound first. Disabling an outbound that
// a rule or chain targets is refused (409): the live config would
// reference a tag that is no longer emitted. A change that
// affects the live config (kind, settings, enabled) marks the
// whole server pending; a pure rename / reorder does not.
func (s *Server) handlePatchOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	o, err := s.Store.GetOutboundByID(r.Context(), id)
	if err != nil {
		http.Error(w, "outbound not found", http.StatusNotFound)
		return
	}
	fields, ok := decodePatchFields(w, r)
	if !ok {
		return
	}
	// A WARP outbound's settings come from its registered account
	// (ADR-018): the kind and the settings are managed, not edited.
	// Rename / enable / reorder are harmless and stay allowed.
	if o.Kind == "warp" {
		if _, ok := fields["kind"]; ok {
			http.Error(w, "a WARP outbound cannot change kind; delete it via DELETE /servers/{id}/warp and re-register", http.StatusBadRequest)
			return
		}
		if _, ok := fields["settings"]; ok {
			http.Error(w, "WARP outbound settings are managed by registration; delete it via DELETE /servers/{id}/warp and re-register to rotate", http.StatusBadRequest)
			return
		}
	}
	affectsLive := false
	if raw, ok := fields["name"]; ok {
		var name string
		if err := json.Unmarshal(raw, &name); err != nil {
			http.Error(w, "bad request: name must be a string", http.StatusBadRequest)
			return
		}
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 64 {
			http.Error(w, "bad request: name must be 1-64 chars", http.StatusBadRequest)
			return
		}
		o.Name = name
	}
	if raw, ok := fields["kind"]; ok {
		var kind string
		if err := json.Unmarshal(raw, &kind); err != nil {
			http.Error(w, "bad request: kind must be a string", http.StatusBadRequest)
			return
		}
		switch kind {
		case "vless", "trojan", "shadowsocks", "vmess":
		default:
			http.Error(w, "unknown kind (only vless, trojan, shadowsocks, vmess)", http.StatusBadRequest)
			return
		}
		if kind != o.Kind {
			affectsLive = true
		}
		o.Kind = kind
	}
	if raw, ok := fields["settings"]; ok {
		var settingsObj map[string]any
		if err := json.Unmarshal(raw, &settingsObj); err != nil {
			http.Error(w, "bad request: settings must be a JSON object", http.StatusBadRequest)
			return
		}
		if _, err := xrayconf.BuildOutbound(xrayconf.OutboundTag(o.ID), o.Kind, raw); err != nil {
			http.Error(w, "invalid settings: "+err.Error(), http.StatusBadRequest)
			return
		}
		if string(raw) != o.Settings {
			affectsLive = true
		}
		o.Settings = string(raw)
	}
	if raw, ok := fields["enabled"]; ok {
		var enabled bool
		if err := json.Unmarshal(raw, &enabled); err != nil {
			http.Error(w, "bad request: enabled must be a boolean", http.StatusBadRequest)
			return
		}
		if !enabled && o.Enabled {
			rules, chains, err := s.Store.CountOutboundReferences(r.Context(), o.ID)
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			if rules+chains > 0 {
				http.Error(w, fmt.Sprintf("outbound is referenced by %d routing rule(s) and %d chain(s); remove the references first", rules, chains), http.StatusConflict)
				return
			}
		}
		if enabled != o.Enabled {
			affectsLive = true
		}
		o.Enabled = enabled
	}
	if raw, ok := fields["sort"]; ok {
		var sortVal int
		if err := json.Unmarshal(raw, &sortVal); err != nil || sortVal < 0 {
			http.Error(w, "bad request: sort must be a non-negative integer", http.StatusBadRequest)
			return
		}
		o.Sort = sortVal
	}
	if err := s.Store.UpdateOutbound(r.Context(), o); err != nil {
		if isUniqueViolation(err) {
			http.Error(w, "an outbound with this name already exists on this server", http.StatusConflict)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "outbound.update", fmt.Sprintf("outbound:%d", o.ID),
		fmt.Sprintf("server=%d name=%s kind=%s enabled=%v", o.ServerID, o.Name, o.Kind, o.Enabled))
	// Only a referenced outbound is in the live spec (unreferenced
	// outbounds are pruned at build time): an edit to an
	// unreferenced one changes no live config and triggers no apply.
	if affectsLive {
		rules, chains, err := s.Store.CountOutboundReferences(r.Context(), o.ID)
		if err == nil && rules+chains > 0 {
			s.markServerRoutingChanged(r.Context(), o.ServerID)
		}
	}
	writeJSON(w, http.StatusOK, o)
}

// DELETE /api/v1/admin/outbounds/{id} — refused (409) while any
// routing rule or chain targets the outbound. Deleting an
// unreferenced outbound does not change any live config, so no
// apply is triggered.
func (s *Server) handleDeleteOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	o, err := s.Store.GetOutboundByID(r.Context(), id)
	if err != nil {
		http.Error(w, "outbound not found", http.StatusNotFound)
		return
	}
	// A WARP outbound is deleted together with its account, via
	// DELETE /servers/{id}/warp — deleting the row alone would
	// orphan the account and strand the next re-register on a 409.
	if o.Kind == "warp" {
		http.Error(w, "a WARP outbound is deleted together with its account via DELETE /servers/{id}/warp", http.StatusConflict)
		return
	}
	rules, chains, err := s.Store.CountOutboundReferences(r.Context(), id)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if rules+chains > 0 {
		http.Error(w, fmt.Sprintf("outbound is referenced by %d routing rule(s) and %d chain(s); remove the references first", rules, chains), http.StatusConflict)
		return
	}
	if err := s.Store.DeleteOutbound(r.Context(), id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "outbound.delete", fmt.Sprintf("outbound:%d", id),
		fmt.Sprintf("server=%d name=%s kind=%s", o.ServerID, o.Name, o.Kind))
	w.WriteHeader(http.StatusNoContent)
}

// --- routing rules ---

// GET /api/v1/admin/servers/{id}/routing/rules — rules of one
// server, in match order (sort, id).
func (s *Server) handleListRoutingRules(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	rules, err := s.Store.ListRoutingRulesByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

type createRoutingRuleRequest struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	MatchText        string `json:"match_text"`
	InboundID        *int64 `json:"inbound_id"`
	Networks         string `json:"networks"`
	TargetKind       string `json:"target_kind"`
	TargetOutboundID *int64 `json:"target_outbound_id"`
	// UserID (v0.2, ADR-024) is the optional per-user scope: nil =
	// all users, set = only this user's traffic. It is validated
	// like the target (the user must hold a client on this server).
	UserID  *int64 `json:"user_id"`
	Enabled *bool  `json:"enabled"`
}

// POST /api/v1/admin/servers/{id}/routing/rules — create a rule at
// the end of the match order. The match value, networks and target
// are validated before the row is written; a rule that would fail
// the live config is refused here. Creating a rule marks the whole
// server pending (the spec changes for every inbound).
func (s *Server) handleCreateRoutingRule(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	var req createRoutingRuleRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if len(req.Name) > 64 {
		http.Error(w, "name is too long (max 64)", http.StatusBadRequest)
		return
	}
	if err := s.validateRuleMatch(r.Context(), serverID, req.Kind, req.MatchText, req.InboundID); err != nil {
		http.Error(w, "invalid match: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := xrayconf.ValidateRuleNetworks(req.Networks); err != nil {
		http.Error(w, "invalid networks: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.TargetKind == "" {
		req.TargetKind = "freedom"
	}
	if err := s.validateRuleTarget(r.Context(), serverID, req.TargetKind, req.TargetOutboundID); err != nil {
		http.Error(w, "invalid target: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.validateRuleUser(r.Context(), serverID, req.UserID); err != nil {
		http.Error(w, "invalid user: "+err.Error(), http.StatusBadRequest)
		return
	}
	existing, err := s.Store.ListRoutingRulesByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sorts := make([]int, 0, len(existing))
	for _, ru := range existing {
		sorts = append(sorts, ru.Sort)
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	rule := &core.RoutingRule{
		ServerID: serverID, Name: req.Name, Kind: req.Kind,
		MatchText: strings.TrimSpace(req.MatchText), InboundID: req.InboundID,
		Networks: req.Networks, TargetKind: req.TargetKind,
		TargetOutboundID: req.TargetOutboundID, UserID: req.UserID, Enabled: enabled,
		Sort: nextSort(sorts),
	}
	if err := s.Store.CreateRoutingRule(r.Context(), rule); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	userScope := "all"
	if rule.UserID != nil {
		userScope = fmt.Sprintf("user=%d", *rule.UserID)
	}
	s.audit(r, "routing.rule.create", fmt.Sprintf("routing_rule:%d", rule.ID),
		fmt.Sprintf("server=%d kind=%s match=%s target=%s %s", serverID, rule.Kind, rule.MatchText, rule.TargetKind, userScope))
	s.markServerRoutingChanged(r.Context(), serverID)
	writeJSON(w, http.StatusCreated, rule)
}

// PATCH /api/v1/admin/routing/rules/{id} — edit a rule. Any change
// except a pure rename marks the whole server pending (the match
// order or the target changed, so the live spec changed).
func (s *Server) handlePatchRoutingRule(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	rule, err := s.Store.GetRoutingRuleByID(r.Context(), id)
	if err != nil {
		http.Error(w, "routing rule not found", http.StatusNotFound)
		return
	}
	fields, ok := decodePatchFields(w, r)
	if !ok {
		return
	}
	affectsLive := false
	// The kind / match / inbound triple is validated together
	// after applying the patch fields, so a PATCH that changes
	// the kind and the match in one call validates the new pair,
	// not a half-old one.
	newKind, newMatch, newInbound := rule.Kind, rule.MatchText, rule.InboundID
	if raw, ok := fields["name"]; ok {
		var name string
		if err := json.Unmarshal(raw, &name); err != nil {
			http.Error(w, "bad request: name must be a string", http.StatusBadRequest)
			return
		}
		name = strings.TrimSpace(name)
		if len(name) > 64 {
			http.Error(w, "bad request: name is too long (max 64)", http.StatusBadRequest)
			return
		}
		rule.Name = name
	}
	if raw, ok := fields["kind"]; ok {
		var kind string
		if err := json.Unmarshal(raw, &kind); err != nil {
			http.Error(w, "bad request: kind must be a string", http.StatusBadRequest)
			return
		}
		newKind = kind
	}
	if raw, ok := fields["match_text"]; ok {
		var matchText string
		if err := json.Unmarshal(raw, &matchText); err != nil {
			http.Error(w, "bad request: match_text must be a string", http.StatusBadRequest)
			return
		}
		newMatch = strings.TrimSpace(matchText)
	}
	if raw, ok := fields["inbound_id"]; ok {
		var inboundID *int64
		if string(raw) != "null" {
			var v int64
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "bad request: inbound_id must be an integer or null", http.StatusBadRequest)
				return
			}
			inboundID = &v
		}
		newInbound = inboundID
	}
	if newKind != rule.Kind || newMatch != rule.MatchText || !sameInt64Ptr(newInbound, rule.InboundID) {
		if err := s.validateRuleMatch(r.Context(), rule.ServerID, newKind, newMatch, newInbound); err != nil {
			http.Error(w, "invalid match: "+err.Error(), http.StatusBadRequest)
			return
		}
		rule.Kind, rule.MatchText, rule.InboundID = newKind, newMatch, newInbound
		affectsLive = true
	}
	if raw, ok := fields["networks"]; ok {
		var networks string
		if err := json.Unmarshal(raw, &networks); err != nil {
			http.Error(w, "bad request: networks must be a string", http.StatusBadRequest)
			return
		}
		if err := xrayconf.ValidateRuleNetworks(networks); err != nil {
			http.Error(w, "invalid networks: "+err.Error(), http.StatusBadRequest)
			return
		}
		if networks != rule.Networks {
			affectsLive = true
		}
		rule.Networks = networks
	}
	// The target pair is validated together, like the match triple.
	newTargetKind, newTargetOutbound := rule.TargetKind, rule.TargetOutboundID
	if raw, ok := fields["target_kind"]; ok {
		var targetKind string
		if err := json.Unmarshal(raw, &targetKind); err != nil {
			http.Error(w, "bad request: target_kind must be a string", http.StatusBadRequest)
			return
		}
		newTargetKind = targetKind
	}
	if raw, ok := fields["target_outbound_id"]; ok {
		var targetOutboundID *int64
		if string(raw) != "null" {
			var v int64
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "bad request: target_outbound_id must be an integer or null", http.StatusBadRequest)
				return
			}
			targetOutboundID = &v
		}
		newTargetOutbound = targetOutboundID
	}
	if newTargetKind != rule.TargetKind || !sameInt64Ptr(newTargetOutbound, rule.TargetOutboundID) {
		if err := s.validateRuleTarget(r.Context(), rule.ServerID, newTargetKind, newTargetOutbound); err != nil {
			http.Error(w, "invalid target: "+err.Error(), http.StatusBadRequest)
			return
		}
		rule.TargetKind, rule.TargetOutboundID = newTargetKind, newTargetOutbound
		affectsLive = true
	}
	if raw, ok := fields["user_id"]; ok {
		var userID *int64
		if string(raw) != "null" {
			var v int64
			if err := json.Unmarshal(raw, &v); err != nil {
				http.Error(w, "bad request: user_id must be an integer or null", http.StatusBadRequest)
				return
			}
			userID = &v
		}
		if !sameInt64Ptr(userID, rule.UserID) {
			if err := s.validateRuleUser(r.Context(), rule.ServerID, userID); err != nil {
				http.Error(w, "invalid user: "+err.Error(), http.StatusBadRequest)
				return
			}
			rule.UserID = userID
			affectsLive = true
		}
	}
	if raw, ok := fields["enabled"]; ok {
		var enabled bool
		if err := json.Unmarshal(raw, &enabled); err != nil {
			http.Error(w, "bad request: enabled must be a boolean", http.StatusBadRequest)
			return
		}
		if enabled != rule.Enabled {
			affectsLive = true
		}
		rule.Enabled = enabled
	}
	if raw, ok := fields["sort"]; ok {
		var sortVal int
		if err := json.Unmarshal(raw, &sortVal); err != nil || sortVal < 0 {
			http.Error(w, "bad request: sort must be a non-negative integer", http.StatusBadRequest)
			return
		}
		if sortVal != rule.Sort {
			affectsLive = true
		}
		rule.Sort = sortVal
	}
	if err := s.Store.UpdateRoutingRule(r.Context(), rule); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "routing.rule.update", fmt.Sprintf("routing_rule:%d", rule.ID),
		fmt.Sprintf("server=%d kind=%s match=%s target=%s enabled=%v sort=%d", rule.ServerID, rule.Kind, rule.MatchText, rule.TargetKind, rule.Enabled, rule.Sort))
	if affectsLive {
		s.markServerRoutingChanged(r.Context(), rule.ServerID)
	}
	writeJSON(w, http.StatusOK, rule)
}

func sameInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// DELETE /api/v1/admin/routing/rules/{id} — deleting a rule marks
// the whole server pending (the spec loses a rule).
func (s *Server) handleDeleteRoutingRule(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	rule, err := s.Store.GetRoutingRuleByID(r.Context(), id)
	if err != nil {
		http.Error(w, "routing rule not found", http.StatusNotFound)
		return
	}
	if err := s.Store.DeleteRoutingRule(r.Context(), id); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "routing.rule.delete", fmt.Sprintf("routing_rule:%d", id),
		fmt.Sprintf("server=%d kind=%s match=%s", rule.ServerID, rule.Kind, rule.MatchText))
	s.markServerRoutingChanged(r.Context(), rule.ServerID)
	w.WriteHeader(http.StatusNoContent)
}

type reorderRoutingRulesRequest struct {
	RuleIDs []int64 `json:"rule_ids"`
}

// POST /api/v1/admin/servers/{id}/routing/rules/reorder — set the
// match order in one call: rule_ids is the full new order (every
// rule of the server, exactly once). A partial or foreign id list
// is refused — a half order would silently change which rule wins
// first. Reordering marks the whole server pending.
func (s *Server) handleReorderRoutingRules(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	var req reorderRoutingRulesRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	existing, err := s.Store.ListRoutingRulesByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if len(req.RuleIDs) != len(existing) {
		http.Error(w, "rule_ids must list every rule of the server exactly once", http.StatusBadRequest)
		return
	}
	want := make(map[int64]bool, len(existing))
	for _, ru := range existing {
		want[ru.ID] = true
	}
	for _, id := range req.RuleIDs {
		if !want[id] {
			http.Error(w, fmt.Sprintf("rule %d does not belong to this server", id), http.StatusBadRequest)
			return
		}
		delete(want, id)
	}
	if len(want) != 0 {
		http.Error(w, "rule_ids must list every rule of the server exactly once", http.StatusBadRequest)
		return
	}
	// A no-op reorder (same order) does not bump versions.
	unchanged := true
	for i, ru := range existing {
		if ru.ID != req.RuleIDs[i] {
			unchanged = false
			break
		}
	}
	if unchanged {
		writeJSON(w, http.StatusOK, existing)
		return
	}
	if err := s.Store.ReorderRoutingRules(r.Context(), serverID, req.RuleIDs); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	updated, err := s.Store.ListRoutingRulesByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "routing.rule.reorder", fmt.Sprintf("server:%d", serverID),
		fmt.Sprintf("rule_ids=%v", req.RuleIDs))
	s.markServerRoutingChanged(r.Context(), serverID)
	writeJSON(w, http.StatusOK, updated)
}

// --- rule tester ---

type routeTestRequest struct {
	Domain    string `json:"domain"`
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Network   string `json:"network"`
	Protocol  string `json:"protocol"`
	InboundID int64  `json:"inbound_id"`
	// UserID (v0.2, ADR-024) scopes the test to one user's traffic:
	// the tester resolves it to that user's client emails on this
	// server, the same values the live config's "user" field
	// carries. 0 means "no user given" — a per-user rule then
	// cannot match, exactly like live traffic with no identity.
	UserID int64 `json:"user_id"`
}

// POST /api/v1/admin/servers/{id}/routing/test — pure rule
// matching: given a domain / IP / port, which outbound would the
// current (stored, enabled) rules send it to? No traffic is sent
// and nothing is applied: the answer is arithmetic over the spec
// the next apply would render. The test reads the stored state,
// not the live config — a pending change is already reflected
// here, before the apply lands it. A user_id scopes the test to
// one user's traffic (per-user rules only match when the test
// names their user); without it, per-user rules never match.
func (s *Server) handleRouteTest(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	var req routeTestRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Domain = strings.TrimSpace(req.Domain)
	req.IP = strings.TrimSpace(req.IP)
	req.Network = strings.ToLower(strings.TrimSpace(req.Network))
	req.Protocol = strings.ToLower(strings.TrimSpace(req.Protocol))
	if req.Domain == "" && req.IP == "" && req.Port <= 0 && req.Protocol == "" && req.InboundID <= 0 && req.UserID <= 0 {
		http.Error(w, "give at least one of domain, ip, port, protocol, inbound_id, user_id", http.StatusBadRequest)
		return
	}
	if req.Network != "" && req.Network != "tcp" && req.Network != "udp" {
		http.Error(w, "network must be tcp or udp", http.StatusBadRequest)
		return
	}
	if req.InboundID > 0 {
		in, err := s.Store.GetInboundByID(r.Context(), req.InboundID)
		if err != nil || in == nil {
			http.Error(w, "inbound not found", http.StatusBadRequest)
			return
		}
		if in.ServerID != serverID {
			http.Error(w, "inbound belongs to another server", http.StatusBadRequest)
			return
		}
	}
	var userEmails []string
	if req.UserID > 0 {
		emails, err := s.userEmailsForRouting(r.Context(), serverID, req.UserID)
		if err != nil {
			http.Error(w, "invalid user: "+err.Error(), http.StatusBadRequest)
			return
		}
		userEmails = emails
	}
	spec, err := s.serverRoutingSpec(r.Context(), serverID)
	if err != nil {
		http.Error(w, "cannot build routing spec: "+err.Error(), http.StatusConflict)
		return
	}
	res := xrayconf.MatchRoute(spec, xrayconf.MatchRequest{
		Domain: req.Domain, IP: req.IP, Port: req.Port,
		Network: req.Network, Protocol: req.Protocol, InboundID: req.InboundID,
		UserEmails: userEmails,
	})
	writeJSON(w, http.StatusOK, res)
}

// --- forwarding chains ---

// GET /api/v1/admin/servers/{id}/chains — chains of one server's
// inbounds (inbounds without a chain are absent, not null rows).
func (s *Server) handleListInboundChains(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	chains, err := s.Store.ListInboundChainsByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, chains)
}

type setInboundChainRequest struct {
	TargetKind       string `json:"target_kind"`
	TargetOutboundID *int64 `json:"target_outbound_id"`
	Enabled          *bool  `json:"enabled"`
}

// POST /api/v1/admin/inbounds/{id}/chain — set (create or replace)
// the forwarding chain of one inbound. target_kind is blackhole or
// outbound; a chain to freedom is not stored — DELETE the chain
// instead. Setting a chain marks the whole server pending (the
// shared spec gains a chain rule).
func (s *Server) handleSetInboundChain(w http.ResponseWriter, r *http.Request) {
	inboundID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	in, err := s.Store.GetInboundByID(r.Context(), inboundID)
	if err != nil {
		http.Error(w, "inbound not found", http.StatusNotFound)
		return
	}
	var req setInboundChainRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	switch req.TargetKind {
	case "blackhole":
		if req.TargetOutboundID != nil {
			http.Error(w, "target_kind blackhole takes no outbound", http.StatusBadRequest)
			return
		}
	case "outbound":
		if req.TargetOutboundID == nil {
			http.Error(w, "target_kind outbound needs target_outbound_id", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "unknown target_kind (only blackhole, outbound — use DELETE to chain to freedom)", http.StatusBadRequest)
		return
	}
	if err := s.validateRuleTarget(r.Context(), in.ServerID, req.TargetKind, req.TargetOutboundID); err != nil {
		http.Error(w, "invalid target: "+err.Error(), http.StatusBadRequest)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	chain := &core.InboundChain{
		InboundID: inboundID, TargetKind: req.TargetKind,
		TargetOutboundID: req.TargetOutboundID, Enabled: enabled,
	}
	if err := s.Store.UpsertInboundChain(r.Context(), chain); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "inbound.chain.set", fmt.Sprintf("inbound:%d", inboundID),
		fmt.Sprintf("server=%d target=%s enabled=%v", in.ServerID, req.TargetKind, enabled))
	s.markServerRoutingChanged(r.Context(), in.ServerID)
	writeJSON(w, http.StatusOK, chain)
}

// DELETE /api/v1/admin/inbounds/{id}/chain — remove the chain: the
// inbound's traffic goes direct (freedom) again. Marks the whole
// server pending.
func (s *Server) handleDeleteInboundChain(w http.ResponseWriter, r *http.Request) {
	inboundID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	in, err := s.Store.GetInboundByID(r.Context(), inboundID)
	if err != nil {
		http.Error(w, "inbound not found", http.StatusNotFound)
		return
	}
	if err := s.Store.DeleteInboundChain(r.Context(), inboundID); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "inbound.chain.delete", fmt.Sprintf("inbound:%d", inboundID),
		fmt.Sprintf("server=%d", in.ServerID))
	s.markServerRoutingChanged(r.Context(), in.ServerID)
	w.WriteHeader(http.StatusNoContent)
}
