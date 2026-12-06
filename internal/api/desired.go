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

	"github.com/chenxinxin7373-oss/qiming-panel/internal/certdist"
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
		// Quota on folded bytes (ADR-025): the same number the
		// scanner reads, so the config filter and the timer agree.
		billed, err := s.Store.SumBilledTrafficByUser(ctx, u.ID, now.AddDate(0, 0, -30))
		if err != nil {
			return nil, err
		}
		if core.IsOverLimitBilled(*u, billed) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// ensureClientPassword returns the client's password credential,
// generating and persisting one when the row has none (v0.2,
// ADR-009). Rows created before migration 007 have an empty password;
// the Master backfills them at startup, and this is the last line of
// defence so a Trojan / Shadowsocks inbound never loses a client for
// want of a credential. The uuid path never calls this.
func (s *Server) ensureClientPassword(ctx context.Context, c *core.Client) (string, error) {
	if c.Password != "" {
		return c.Password, nil
	}
	password, err := xrayconf.GeneratePassword(22)
	if err != nil {
		return "", err
	}
	if err := s.Store.SetClientPassword(ctx, c.ID, password); err != nil {
		return "", err
	}
	c.Password = password
	return password, nil
}

// ensureSS2022ClientKey returns the client's SS2022 key for the
// method, generating and persisting one when the row has none — or
// when the stored password is not a valid key for the method (a
// pre-007 row holds a generic random password, which is the wrong
// shape for SS2022). A valid stored key is ALWAYS reused: regenerating
// on every desired-config build would rotate the user's password on
// every apply and break existing subscriptions. Client rows are per
// (user, inbound), so the key stored here is only ever used by this
// inbound's protocol.
func (s *Server) ensureSS2022ClientKey(ctx context.Context, c *core.Client, method string) (string, error) {
	if err := xrayconf.SS2022KeyLen(method, c.Password); err == nil {
		return c.Password, nil
	}
	key, err := xrayconf.GenerateSS2022Key(method)
	if err != nil {
		return "", err
	}
	if err := s.Store.SetClientPassword(ctx, c.ID, key); err != nil {
		return "", err
	}
	c.Password = key
	return key, nil
}

// tlsSpecForInbound resolves the TLS parameters for a TLS inbound
// (Trojan + TLS, Hysteria2, ADR-014 §4): the panel domain — an empty
// stored serverName means the panel domain, anything else must equal
// it (custom domains are not supported yet) — and the certificate
// paths: absolute on the local server (the Master knows its config
// dir), relative "certs/<domain>.crt" on a remote one (the Agent
// resolves them against its own config dir at apply time, and the
// Master pushes the bundle with the command). For a local inbound
// it also ensures the exported files exist (see
// ensureTLSCertFiles): the desired build owns the local files, so a
// rebuild after a renewal restores them before the apply.
func (s *Server) tlsSpecForInbound(ctx context.Context, in *core.Inbound, stream inboundStreamJSON) (xrayconf.TLSSpec, error) {
	domain := s.panelTLSDomain()
	if domain == "" {
		return xrayconf.TLSSpec{}, fmt.Errorf("TLS inbound requires ACME: no panel-domain certificate is available (enable ACME first)")
	}
	serverName := stream.TLS.ServerName
	if serverName == "" {
		serverName = domain
	}
	if serverName != domain {
		return xrayconf.TLSSpec{}, fmt.Errorf("only the panel domain %q is supported for TLS inbounds (custom domains are not supported yet)", domain)
	}
	sv, err := s.Store.GetServerByID(ctx, in.ServerID)
	if err != nil {
		return xrayconf.TLSSpec{}, err
	}
	if isLocalServer(sv) {
		if err := s.ensureTLSCertFiles(ctx, domain); err != nil {
			return xrayconf.TLSSpec{}, err
		}
		crt, key := certdist.CertFilePaths(s.xrayConfigDir, domain)
		return xrayconf.TLSSpec{ServerName: domain, CertFile: crt, KeyFile: key}, nil
	}
	crt, key := certdist.CertFileName(domain)
	return xrayconf.TLSSpec{ServerName: domain, CertFile: crt, KeyFile: key}, nil
}

// desiredConfigForInbound builds one inbound's desired config and
// injects the server's routing spec into it (v0.2 P2, ADR-016): the
// enabled rules, chains and custom outbounds of the inbound's
// server, identical in every inbound's config on that server. The
// injection is skipped when the inbound is empty (disabled / zero
// active clients — the canonical empty config never carries
// routing) and when the server has no routing state at all (the
// config keeps its plain freedom-outbound shape). A spec that
// fails to build (e.g. a broken outbound row) fails the desired
// build: the apply fails loudly instead of shipping a config
// without the routing the operator configured (ADR-008 §4).
func (s *Server) desiredConfigForInbound(ctx context.Context, inboundID int64) ([]byte, *core.Inbound, bool, error) {
	cfg, in, empty, err := s.buildDesiredConfigForInbound(ctx, inboundID)
	if err != nil || empty {
		return cfg, in, empty, err
	}
	spec, err := s.serverRoutingSpec(ctx, in.ServerID)
	if err != nil {
		return nil, nil, false, err
	}
	if spec.IsEmpty() {
		return cfg, in, empty, nil
	}
	cfg, err = xrayconf.InjectRouting(cfg, spec)
	if err != nil {
		return nil, nil, false, err
	}
	return cfg, in, empty, nil
}

// buildDesiredConfigForInbound is the per-protocol config builder
// (see desiredConfigForInbound for the routing injection that wraps
// it). It builds one inbound's config from the stored settings,
// merging the active clients from the clients table into
// settings.clients. It returns empty=true with the canonical empty
// config (ADR-003) when the inbound is disabled or has no active
// client — an empty VLESS inbound must never be applied, so the
// desired state in those cases is "no listeners at all", and the
// caller applies that instead of failing. Only a genuinely
// unbuildable config errors: unknown inbound, unsupported protocol,
// or unparseable settings / stream_settings.
//
// The credential merged in depends on the protocol (ADR-009,
// ADR-014): VLESS and VMess take the client's uuid (VMess + the
// cipher from stored settings, default aes-128-gcm), Trojan,
// Shadowsocks and Hysteria2 take the client's password; Shadowsocks
// additionally takes the method (+ the server key for SS2022) from
// the inbound's stored settings. Trojan + TLS and Hysteria2 also
// take the panel-domain TLS parameters (tlsSpecForInbound) — the
// certificate paths, never the certificate itself, which travels
// through the distribution, not the config. A tunnel (ADR-024)
// takes no credential and no client merge at all: its desired
// config is the dokodemo-door forwarder built from its settings,
// and it is never the empty config while enabled.
func (s *Server) buildDesiredConfigForInbound(ctx context.Context, inboundID int64) ([]byte, *core.Inbound, bool, error) {
	in, err := s.Store.GetInboundByID(ctx, inboundID)
	if err != nil {
		return nil, nil, false, err
	}
	switch in.Protocol {
	case "vless", "trojan", "shadowsocks", "vmess", "hysteria2", "socks5", "tunnel":
	default:
		return nil, nil, false, fmt.Errorf("unsupported protocol %q (only vless, trojan, shadowsocks, vmess, hysteria2, socks5 and tunnel are supported)", in.Protocol)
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
	if in.Protocol == "tunnel" {
		// Tunnel (ADR-024): a raw forwarder with no clients — the
		// zero-client empty-config rule does not apply (there is
		// never a client to wait for), and no client merge runs.
		// An enabled tunnel always listens; a disabled one took
		// the empty-config branch above.
		tun, err := xrayconf.ParseTunnelSettings(json.RawMessage(in.Settings))
		if err != nil {
			return nil, nil, false, err
		}
		cfg, err := xrayconf.GenerateTunnel(xrayconf.TunnelSpec{
			Port: in.Port, Tag: xrayconf.InboundTag(in.ID),
			Address: tun.Address, DestPort: tun.Port, UDP: tun.UDP,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return cfg, in, false, nil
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
	r := stream.Reality
	fingerprint := r.Fingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	switch in.Protocol {
	case "vless":
		network := stream.Network
		if network == "" {
			network = "tcp"
		}
		tp := transportParams(stream)
		spec := xrayconf.VLESSStreamSpec{
			Port: in.Port, Tag: xrayconf.InboundTag(in.ID),
			Network: network, Security: stream.Security, Transport: tp,
			Reality: xrayconf.RealityParams{
				Dest: r.Dest, ServerNames: r.ServerNames, PrivateKey: r.PrivateKey,
				PublicKey: r.PublicKey, ShortID: r.ShortID, Fingerprint: fingerprint,
				SpiderX: r.SpiderX,
			},
		}
		// The Vision flow only runs over TCP+REALITY (ADR-019):
		// a template written for TCP must not leak a flow into a
		// WS / gRPC / XHTTP config — the generator rejects it,
		// so strip it here, where the template meets the live
		// membership.
		if network == "tcp" && stream.Security == "reality" {
			flowByUUID := map[string]string{}
			for _, c := range settings.Clients {
				if c.Flow != "" {
					flowByUUID[c.ID] = c.Flow
				}
			}
			entries := make([]xrayconf.ClientEntry, 0, len(active))
			for _, c := range active {
				entries = append(entries, xrayconf.ClientEntry{ID: c.UUID, Flow: flowByUUID[c.UUID], Email: c.UUID})
			}
			spec.Clients = entries
		} else {
			entries := make([]xrayconf.ClientEntry, 0, len(active))
			for _, c := range active {
				entries = append(entries, xrayconf.ClientEntry{ID: c.UUID, Email: c.UUID})
			}
			spec.Clients = entries
		}
		if stream.Security == "tls" {
			tlsSpec, err := s.tlsSpecForInbound(ctx, in, stream)
			if err != nil {
				return nil, nil, false, err
			}
			spec.TLS = tlsSpec
		}
		cfg, err := xrayconf.GenerateVLESSStream(spec)
		if err != nil {
			return nil, nil, false, err
		}
		return cfg, in, false, nil
	case "trojan":
		if stream.Security == "tls" {
			tlsSpec, err := s.tlsSpecForInbound(ctx, in, stream)
			if err != nil {
				return nil, nil, false, err
			}
			entries := make([]xrayconf.TrojanClientEntry, 0, len(active))
			for i := range active {
				password, err := s.ensureClientPassword(ctx, &active[i])
				if err != nil {
					return nil, nil, false, err
				}
				entries = append(entries, xrayconf.TrojanClientEntry{Password: password, Email: active[i].UUID})
			}
			cfg, err := xrayconf.GenerateTrojanTLS(xrayconf.TrojanTLSSpec{
				Port: in.Port, Tag: xrayconf.InboundTag(in.ID), Clients: entries, TLS: tlsSpec,
			})
			if err != nil {
				return nil, nil, false, err
			}
			return cfg, in, false, nil
		}
		entries := make([]xrayconf.TrojanClientEntry, 0, len(active))
		for i := range active {
			password, err := s.ensureClientPassword(ctx, &active[i])
			if err != nil {
				return nil, nil, false, err
			}
			entries = append(entries, xrayconf.TrojanClientEntry{Password: password, Email: active[i].UUID})
		}
		network := stream.Network
		if network == "" {
			network = "tcp"
		}
		cfg, err := xrayconf.GenerateTrojanStream(xrayconf.TrojanStreamSpec{
			Port:    in.Port,
			Tag:     xrayconf.InboundTag(in.ID),
			Clients: entries,
			Network: network, Security: stream.Security, Transport: transportParams(stream),
			Reality: xrayconf.RealityParams{
				Dest: r.Dest, ServerNames: r.ServerNames, PrivateKey: r.PrivateKey,
				PublicKey: r.PublicKey, ShortID: r.ShortID, Fingerprint: fingerprint,
				SpiderX: r.SpiderX,
			},
		})
		if err != nil {
			return nil, nil, false, err
		}
		return cfg, in, false, nil
	case "vmess":
		entries := make([]xrayconf.VMessClientEntry, 0, len(active))
		for _, c := range active {
			entries = append(entries, xrayconf.VMessClientEntry{ID: c.UUID, Email: c.UUID})
		}
		security := stream.Security
		if security == "none" {
			security = ""
		}
		spec := xrayconf.VMessSpec{
			Port: in.Port, Tag: xrayconf.InboundTag(in.ID), Clients: entries,
			Network: stream.Network, WSPath: stream.WS.Path, WSHost: transportParams(stream).WSHost,
			Cipher: settings.Security, Security: security,
		}
		if security == "tls" {
			tlsSpec, err := s.tlsSpecForInbound(ctx, in, stream)
			if err != nil {
				return nil, nil, false, err
			}
			spec.TLS = tlsSpec
		}
		cfg, err := xrayconf.GenerateVMess(spec)
		if err != nil {
			return nil, nil, false, err
		}
		return cfg, in, false, nil
	case "socks5":
		// SOCKS5 accounts: username = the panel username, password
		// = the client's password credential (ADR-019). The
		// username lookup is per client; a missing user row drops
		// that grant instead of failing the whole inbound — the
		// active-client filter already dropped disabled users,
		// so this is only a defence against a deleted user row.
		accounts := make([]xrayconf.SocksAccount, 0, len(active))
		for i := range active {
			u, err := s.Store.GetUserByID(ctx, active[i].UserID)
			if err != nil || u == nil {
				continue
			}
			password, err := s.ensureClientPassword(ctx, &active[i])
			if err != nil {
				return nil, nil, false, err
			}
			accounts = append(accounts, xrayconf.SocksAccount{User: u.Username, Password: password})
		}
		if len(accounts) == 0 {
			return xrayconf.EmptyConfig(), in, true, nil
		}
		cfg, err := xrayconf.GenerateSocks(xrayconf.SocksSpec{
			Port: in.Port, Tag: xrayconf.InboundTag(in.ID), Accounts: accounts,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return cfg, in, false, nil
	case "hysteria2":
		tlsSpec, err := s.tlsSpecForInbound(ctx, in, stream)
		if err != nil {
			return nil, nil, false, err
		}
		entries := make([]xrayconf.Hysteria2ClientEntry, 0, len(active))
		for i := range active {
			password, err := s.ensureClientPassword(ctx, &active[i])
			if err != nil {
				return nil, nil, false, err
			}
			entries = append(entries, xrayconf.Hysteria2ClientEntry{Password: password, Email: active[i].UUID})
		}
		cfg, err := xrayconf.GenerateHysteria2(xrayconf.Hysteria2Spec{
			Port: in.Port, Tag: xrayconf.InboundTag(in.ID), Clients: entries, TLS: tlsSpec,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return cfg, in, false, nil
	default: // shadowsocks
		if err := xrayconf.ValidateSSMethod(settings.Method); err != nil {
			return nil, nil, false, fmt.Errorf("settings.method: %w", err)
		}
		entries := make([]xrayconf.SSClientEntry, 0, len(active))
		for i := range active {
			c := &active[i]
			if xrayconf.IsSS2022Method(settings.Method) {
				key, err := s.ensureSS2022ClientKey(ctx, c, settings.Method)
				if err != nil {
					return nil, nil, false, err
				}
				entries = append(entries, xrayconf.SSClientEntry{Password: key, Email: c.UUID})
			} else {
				password, err := s.ensureClientPassword(ctx, c)
				if err != nil {
					return nil, nil, false, err
				}
				entries = append(entries, xrayconf.SSClientEntry{Password: password, Method: settings.Method, Email: c.UUID})
			}
		}
		cfg, err := xrayconf.GenerateShadowsocks(xrayconf.ShadowsocksSpec{
			Port: in.Port, Tag: xrayconf.InboundTag(in.ID), Method: settings.Method, Password: settings.Password,
			Clients: entries,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return cfg, in, false, nil
	}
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
