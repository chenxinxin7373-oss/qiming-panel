// WARP admin API (v0.2 P2, ADR-018). A WARP account is one
// registered Cloudflare WARP identity per server: the panel
// registers it (POST .../warp/register), renders a kind="warp"
// outbounds row from it, and deletes both together (DELETE
// .../warp). The row itself is a normal outbound row afterwards:
// routing rules and forwarding chains target it, the reference
// protection refuses to delete it while referenced, and the spec
// builder renders it as an Xray wireguard outbound — no separate
// downlink path exists.
//
// The private key never leaves the server: the status response
// serialises core.WarpAccount, whose private key and client_id
// carry `json:"-"`. Registration needs network access to
// Cloudflare's client API; a failure is a 502 with the cause, and
// no partial state is kept (an outbound row that fails to create
// rolls the account row back).
package api

import (
	"context"
	"fmt"
	"net/http"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/warp"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// warpClient returns the WARP registration client: the one main
// installed (from QIMING_WARP_API_BASE), or a default client
// against Cloudflare's client API when none was installed (tests
// that never install one get the default, which only matters when
// they actually register).
func (s *Server) warpRegClient() *warp.Client {
	if s.warpClient != nil {
		return s.warpClient
	}
	return warp.NewClient("")
}

// SetWarpClient installs the WARP registration client. main sets
// it from QIMING_WARP_API_BASE ("" = Cloudflare's client API);
// tests inject a client pointed at a mock server.
func (s *Server) SetWarpClient(c *warp.Client) { s.warpClient = c }

// warpStatusResponse is the GET /servers/{id}/warp body: the
// account's public fields plus the rendered outbound row id (nil
// when the row was deleted directly — the API refuses that, see
// handleDeleteOutbound, so nil only ever appears on a database
// that predates the guard).
type warpStatusResponse struct {
	Account    *core.WarpAccount `json:"account"`
	OutboundID *int64            `json:"outbound_id,omitempty"`
}

// findWarpOutbound returns the kind="warp" outbound row of a
// server, or nil when there is none. There is at most one: the
// register handler creates exactly one per account, and the
// manual create path refuses kind=warp.
func (s *Server) findWarpOutbound(ctx context.Context, serverID int64) (*core.Outbound, error) {
	outbounds, err := s.Store.ListOutboundsByServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	for i := range outbounds {
		if outbounds[i].Kind == "warp" {
			return &outbounds[i], nil
		}
	}
	return nil, nil
}

func (s *Server) warpStatus(ctx context.Context, serverID int64) (warpStatusResponse, error) {
	var resp warpStatusResponse
	acct, err := s.Store.GetWarpAccountByServer(ctx, serverID)
	if err != nil {
		return resp, err
	}
	resp.Account = acct
	if row, err := s.findWarpOutbound(ctx, serverID); err != nil {
		return resp, err
	} else if row != nil {
		resp.OutboundID = &row.ID
	}
	return resp, nil
}

// POST /api/v1/admin/servers/{id}/warp/register — register a fresh
// WARP account for the server and render its outbound row. 409
// while an account already exists (delete it first to rotate).
// The outbound row is unreferenced when created, so no apply is
// triggered — a rule or chain must target it first (ADR-016 §6).
func (s *Server) handleWarpRegister(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	// A Get error means "no account" here (sql.ErrNoRows when
	// never registered) — the convention of the other Get handlers
	// in this package. A real storage failure surfaces at the
	// create below instead of blocking the register on a read.
	if existing, err := s.Store.GetWarpAccountByServer(r.Context(), serverID); err == nil && existing != nil {
		http.Error(w, "this server already has a WARP account; delete it first to re-register", http.StatusConflict)
		return
	}
	kp, err := warp.GenerateKeypair()
	if err != nil {
		http.Error(w, "internal error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	acct, err := s.warpRegClient().Register(r.Context(), kp)
	if err != nil {
		// Registration talks to Cloudflare: a network or API
		// failure is a 502, not a 500 — the panel is fine, the
		// upstream is not (or not reachable from here).
		http.Error(w, "warp registration failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	settings, err := acct.OutboundSettings()
	if err != nil {
		http.Error(w, "internal error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Dry-run the render before storing anything: a settings blob
	// BuildOutbound refuses must never land in the database.
	if _, err := xrayconf.BuildOutbound("qm-out-0", "warp", settings); err != nil {
		http.Error(w, "internal error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	stored := &core.WarpAccount{
		ServerID: serverID, AccountID: acct.AccountID, DeviceID: acct.DeviceID,
		LicenseKey: acct.LicenseKey, ClientID: acct.ClientID, PrivateKey: acct.PrivateKey,
		PublicKey: acct.PublicKey, IPv4: acct.IPv4, IPv6: acct.IPv6,
		PeerPublicKey: acct.PeerPublicKey, Endpoint: acct.Endpoint,
	}
	if err := s.Store.CreateWarpAccount(r.Context(), stored); err != nil {
		if isUniqueViolation(err) {
			http.Error(w, "this server already has a WARP account; delete it first to re-register", http.StatusConflict)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// The outbound row: "WARP", suffixed when the name is taken
	// by an unrelated row (a manual outbound may already be
	// called WARP — the name is display-only, the kind is what
	// matters). A failure here rolls the account row back: a
	// stored account without its outbound would be dead state.
	name := "WARP"
	var row *core.Outbound
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			name = fmt.Sprintf("WARP-%d", attempt+1)
		}
		candidate := &core.Outbound{
			ServerID: serverID, Name: name, Kind: "warp",
			Settings: string(settings), Enabled: true, Sort: 0,
		}
		if err := s.Store.CreateOutbound(r.Context(), candidate); err == nil {
			row = candidate
			break
		} else if !isUniqueViolation(err) {
			_ = s.Store.DeleteWarpAccount(r.Context(), serverID)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	if row == nil {
		_ = s.Store.DeleteWarpAccount(r.Context(), serverID)
		http.Error(w, "could not create the WARP outbound row (name WARP is taken)", http.StatusConflict)
		return
	}
	s.audit(r, "warp.register", fmt.Sprintf("server:%d", serverID),
		fmt.Sprintf("account=%s endpoint=%s outbound=%d", stored.AccountID, stored.Endpoint, row.ID))
	resp, err := s.warpStatus(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

// GET /api/v1/admin/servers/{id}/warp — the WARP account status
// of one server (404 when never registered). The private key is
// never in the response (core.WarpAccount hides it).
func (s *Server) handleWarpStatus(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	acct, err := s.Store.GetWarpAccountByServer(r.Context(), serverID)
	if err != nil || acct == nil {
		http.Error(w, "no WARP account on this server", http.StatusNotFound)
		return
	}
	resp, err := s.warpStatus(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// DELETE /api/v1/admin/servers/{id}/warp — delete the account and
// its outbound row together. 409 while any routing rule or chain
// targets the outbound row (the same reference protection as a
// manual outbound delete). Deleting the account stops the tunnel:
// the next apply drops the wireguard outbound from the live
// config, so traffic that was routed to WARP falls back to the
// default freedom outbound.
func (s *Server) handleWarpDelete(w http.ResponseWriter, r *http.Request) {
	serverID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	acct, err := s.Store.GetWarpAccountByServer(r.Context(), serverID)
	if err != nil || acct == nil {
		http.Error(w, "no WARP account on this server", http.StatusNotFound)
		return
	}
	row, err := s.findWarpOutbound(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if row != nil {
		rules, chains, err := s.Store.CountOutboundReferences(r.Context(), row.ID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if rules+chains > 0 {
			http.Error(w, fmt.Sprintf("WARP outbound is referenced by %d routing rule(s) and %d chain(s); remove the references first", rules, chains), http.StatusConflict)
			return
		}
		if err := s.Store.DeleteOutbound(r.Context(), row.ID); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	if err := s.Store.DeleteWarpAccount(r.Context(), serverID); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "warp.delete", fmt.Sprintf("server:%d", serverID),
		fmt.Sprintf("account=%s endpoint=%s", acct.AccountID, acct.Endpoint))
	// The outbound row was referenced by the spec until now (if
	// it was referenced at all the 409 above already fired, so
	// this only matters when the row existed unreferenced — the
	// spec never carried it, and no apply is needed). When the
	// row was referenced the delete is refused, so a live-spec
	// change can never sneak past here unapplied.
	w.WriteHeader(http.StatusNoContent)
}
