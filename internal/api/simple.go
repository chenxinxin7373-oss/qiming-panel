// Simple-mode inbound handlers (v0.2, ADR-007): create an inbound
// without writing JSON and without running `xray x25519` by hand.
// The simple form only ever produces the fixed VLESS + REALITY + TCP +
// Vision template (xrayconf.BuildSimpleInbound); the expert JSON form
// in write.go is untouched and stays available for debugging.
//
// Endpoints (all admin-only, under /api/v1/admin/):
//
//	POST /reality/keypair    — fresh REALITY keypair + shortId
//	POST /inbounds/simple    — create from plain fields
//	GET  /inbounds/port-check?server_id=&port= — conflict + suggestion
//	POST /reality/probe      — TCP latency to dest candidates
//	GET  /inbounds/{id}/link — vless:// link of the first active client
//	POST /inbounds/{id}/ping — TCP dial to the inbound port
package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/sub"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// POST /reality/keypair — generates a fresh REALITY keypair with the
// Master's xray binary (`xray x25519`) plus a random shortId. Nothing
// is persisted: the caller stores the pair by creating an inbound
// (simple create auto-generates when the keys are omitted, so the UI
// only calls this to preview / regenerate before submitting). A
// missing xray binary is a 500 with a plain-language reason — never a
// fake keypair, which would fail `xray -test` later and strand the
// inbound in failed.
func (s *Server) handleGenerateRealityKeypair(w http.ResponseWriter, r *http.Request) {
	keys, err := xrayconf.GenerateRealityKeypair(s.xrayBin)
	if err != nil {
		http.Error(w, "cannot generate REALITY keypair: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"private_key": keys.PrivateKey,
		"public_key":  keys.PublicKey,
		"short_id":    xrayconf.GenerateShortID(4),
	})
}

type createSimpleInboundRequest struct {
	ServerID int64  `json:"server_id"`
	Protocol string `json:"protocol"` // vless (default), trojan, shadowsocks, vmess, hysteria2
	Port     int    `json:"port"`     // 0 = default 443
	Name     string `json:"name"`
	// Group is the free-text group label (migration 012, ADR-015).
	Group       string `json:"group"`
	Dest        string `json:"dest"` // host or host:port, e.g. www.microsoft.com (vless/trojan+reality)
	Fingerprint string `json:"fingerprint"`
	PrivateKey  string `json:"private_key"` // both or neither; neither = auto-generate
	PublicKey   string `json:"public_key"`
	ShortID     string `json:"short_id"` // empty = auto-generate
	Method      string `json:"method"`   // shadowsocks method, empty = default
	// Security selects the trojan variant: "reality" (default) or
	// "tls" (Trojan + TLS, panel-domain certificate — needs ACME).
	Security string `json:"security"`
	// Network selects the vmess transport: "tcp" (default) or "ws".
	Network string `json:"network"`
	// WSPath / WSHost are the vmess WebSocket path and Host header
	// (ws only; empty path defaults to /vmess, empty host omits the
	// header). They double as the VLESS + WS + TLS path / Host.
	WSPath string `json:"ws_path"`
	WSHost string `json:"ws_host"`
	// Transport selects the vless / trojan transport (ADR-019):
	// "tcp" (default), "ws", "grpc" or "xhttp". Only the legal
	// combinations are reachable — the handler rejects the rest.
	Transport string `json:"transport"`
	// GRPCServiceName is the gRPC service name (grpc only; empty =
	// the default "grpc").
	GRPCServiceName string `json:"grpc_service_name"`
	// XHTTPPath / XHTTPMode / XHTTPHost are the XHTTP path, mode and
	// Host header (xhttp only; empty path defaults to /xhttp,
	// empty mode to auto, empty host omits the header).
	XHTTPPath string `json:"xhttp_path"`
	XHTTPMode string `json:"xhttp_mode"`
	XHTTPHost string `json:"xhttp_host"`
	// SpiderX is the optional REALITY spider path (ADR-023): "" =
	// unset, otherwise a "/"-prefixed path written to
	// realitySettings.spiderX. Only the REALITY combinations use it.
	SpiderX string `json:"spider_x"`
	// BillingMultiplier is the inbound's node rate (ADR-025):
	// 0.1–100, default 1.0 when omitted.
	BillingMultiplier *float64 `json:"billing_multiplier"`
}

// POST /inbounds/simple — create an inbound from plain fields, no
// JSON and no command line. The protocol selects the template
// (ADR-009, ADR-014): vless and trojan share the VLESS + REALITY +
// TCP + Vision shape (trojan only swaps the credential from uuid to
// password); trojan with security=tls is Trojan + TLS on the panel
// domain's ACME certificate (needs ACME, no dest, no keypair);
// shadowsocks takes a method and gets its server key auto-generated
// for SS2022; vmess takes a transport (tcp/ws, ws path + host) and
// uses aes-128-gcm; hysteria2 is TLS over UDP on the panel domain's
// certificate (needs ACME). Keys and shortId are auto-generated when
// omitted; the port defaults to 443. The built settings/stream go
// through the exact same validation and persistence as the expert
// form (validateInbound + createInboundPersist), so a simple inbound
// is byte-identical in kind to an expert one — only the input differs.
// simpleRealityKeys resolves the REALITY keypair + shortId for a
// simple-mode REALITY inbound: both keys supplied, or both omitted
// to auto-generate (shortId auto-generated when blank). It writes
// the error response itself and reports ok=false when it did, so
// the caller just returns.
func (s *Server) simpleRealityKeys(w http.ResponseWriter, req createSimpleInboundRequest) (xrayconf.RealityKeypair, string, bool) {
	keys := xrayconf.RealityKeypair{PrivateKey: req.PrivateKey, PublicKey: req.PublicKey}
	switch {
	case keys.PrivateKey == "" && keys.PublicKey == "":
		var err error
		keys, err = xrayconf.GenerateRealityKeypair(s.xrayBin)
		if err != nil {
			http.Error(w, "cannot generate REALITY keypair: "+err.Error(), http.StatusInternalServerError)
			return keys, "", false
		}
	case keys.PrivateKey == "" || keys.PublicKey == "":
		http.Error(w, "private_key and public_key must be provided together, or both omitted to auto-generate", http.StatusBadRequest)
		return keys, "", false
	}
	shortID := req.ShortID
	if shortID == "" {
		shortID = xrayconf.GenerateShortID(4)
	}
	return keys, shortID, true
}

func (s *Server) handleCreateSimpleInbound(w http.ResponseWriter, r *http.Request) {
	var req createSimpleInboundRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	serverID := req.ServerID
	if serverID == 0 {
		serverID = 1
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusBadRequest)
		return
	}
	port := req.Port
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		http.Error(w, "port must be 1-65535", http.StatusBadRequest)
		return
	}
	protocol := req.Protocol
	if protocol == "" {
		protocol = "vless"
	}
	if protocol != "vless" && protocol != "trojan" && protocol != "shadowsocks" && protocol != "vmess" && protocol != "hysteria2" && protocol != "socks5" {
		http.Error(w, "unsupported protocol "+protocol+": only vless, trojan, shadowsocks, vmess, hysteria2 and socks5 are supported", http.StatusBadRequest)
		return
	}
	group, gerr := validateGroupName(req.Group)
	if gerr != nil {
		http.Error(w, gerr.Error(), http.StatusBadRequest)
		return
	}
	billingMult := 1.0
	if req.BillingMultiplier != nil {
		billingMult = *req.BillingMultiplier
	}
	if billingMult < 0.1 || billingMult > 100 {
		http.Error(w, "billing_multiplier must be 0.1-100", http.StatusBadRequest)
		return
	}
	if protocol == "shadowsocks" {
		method := req.Method
		if method == "" {
			method = xrayconf.DefaultSSMethod
		}
		settings, stream, err := xrayconf.BuildSimpleShadowsocks(method)
		if err != nil {
			http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
			http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
			return
		}
		in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
		if err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
		return
	}
	if protocol == "socks5" {
		settings, stream, err := xrayconf.BuildSimpleSocks()
		if err != nil {
			http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
			http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
			return
		}
		in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
		if err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
		return
	}
	if protocol == "vmess" {
		if req.Security == "tls" {
			if req.Network != "" && req.Network != "tcp" {
				http.Error(w, "vmess+tls is only offered over tcp, not "+req.Network, http.StatusBadRequest)
				return
			}
			settings, stream, err := xrayconf.BuildSimpleVMessTLS()
			if err != nil {
				http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
				http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
				return
			}
			in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
			return
		}
		if req.Security != "" {
			http.Error(w, "security must be tls (vmess only offers plain tcp/ws or tcp+tls)", http.StatusBadRequest)
			return
		}
		settings, stream, err := xrayconf.BuildSimpleVMess(req.Network, req.WSPath, req.WSHost)
		if err != nil {
			http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
			http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
			return
		}
		in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
		if err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
		return
	}
	if protocol == "hysteria2" || (protocol == "trojan" && req.Security == "tls" && (req.Transport == "" || req.Transport == "tcp")) {
		// TLS inbounds (ADR-014 §4): no dest, no REALITY keypair —
		// the certificate is the panel domain's, distributed by the
		// desired-config builder. Validation fails loudly when ACME
		// is off (no certificate to terminate with). A non-TCP
		// transport with security=tls is not a TLS inbound — it
		// falls through to the transport switch, which rejects it
		// (Trojan offers no ws / xhttp, and grpc only with
		// REALITY).
		var settings, stream json.RawMessage
		var err error
		if protocol == "hysteria2" {
			settings, stream, err = xrayconf.BuildSimpleHysteria2()
		} else {
			settings, stream, err = xrayconf.BuildSimpleTrojanTLS()
		}
		if err != nil {
			http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
			http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
			return
		}
		in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
		if err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
		return
	}
	// Multi-transport combinations (ADR-019): the transport selects
	// the combination, and only the legal ones are reachable. TCP
	// falls through to the reality / tls paths below; anything else
	// is built here and returned, so the generic path below only
	// ever sees TCP+REALITY.
	if protocol == "vless" || protocol == "trojan" {
		transport := req.Transport
		if transport == "" {
			transport = "tcp"
		}
		switch transport {
		case "tcp":
			// Fall through to the reality / tls paths below.
		case "ws":
			if protocol != "vless" {
				http.Error(w, "trojan does not offer ws (only vless ws+tls)", http.StatusBadRequest)
				return
			}
			if req.Security != "" && req.Security != "tls" {
				http.Error(w, "vless ws only offers tls (security must be tls)", http.StatusBadRequest)
				return
			}
			settings, stream, err := xrayconf.BuildSimpleVLESSWS(req.WSPath, req.WSHost)
			if err != nil {
				http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
				http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
				return
			}
			in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
			return
		case "grpc":
			if req.Security != "" && req.Security != "reality" {
				http.Error(w, "grpc only offers reality (security must be reality)", http.StatusBadRequest)
				return
			}
			if strings.TrimSpace(req.Dest) == "" {
				http.Error(w, "dest is required (REALITY \u56de\u843d\u76ee\u6807\u57df\u540d\uff0c\u5982 www.microsoft.com)", http.StatusBadRequest)
				return
			}
			keys, shortID, ok := s.simpleRealityKeys(w, req)
			if !ok {
				return
			}
			var settings, stream json.RawMessage
			var err error
			if protocol == "trojan" {
				settings, stream, err = xrayconf.BuildSimpleTrojanGRPC(req.Dest, req.Fingerprint, keys, shortID, req.GRPCServiceName, req.SpiderX)
			} else {
				settings, stream, err = xrayconf.BuildSimpleVLESSGRPC(req.Dest, req.Fingerprint, keys, shortID, req.GRPCServiceName, req.SpiderX)
			}
			if err != nil {
				http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
				http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
				return
			}
			in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
			return
		case "xhttp":
			if protocol != "vless" {
				http.Error(w, "trojan does not offer xhttp (only vless xhttp+reality / xhttp+tls)", http.StatusBadRequest)
				return
			}
			security := req.Security
			if security == "" {
				security = "reality"
			}
			if security != "reality" && security != "tls" {
				http.Error(w, "vless xhttp only offers reality or tls", http.StatusBadRequest)
				return
			}
			var settings, stream json.RawMessage
			var err error
			if security == "tls" {
				settings, stream, err = xrayconf.BuildSimpleVLESSXHTTP("tls", "", "", xrayconf.RealityKeypair{}, "", req.XHTTPPath, req.XHTTPMode, req.XHTTPHost, "")
			} else {
				if strings.TrimSpace(req.Dest) == "" {
					http.Error(w, "dest is required (REALITY \u56de\u843d\u76ee\u6807\u57df\u540d\uff0c\u5982 www.microsoft.com)", http.StatusBadRequest)
					return
				}
				keys, shortID, ok := s.simpleRealityKeys(w, req)
				if !ok {
					return
				}
				settings, stream, err = xrayconf.BuildSimpleVLESSXHTTP("reality", req.Dest, req.Fingerprint, keys, shortID, req.XHTTPPath, req.XHTTPMode, req.XHTTPHost, req.SpiderX)
			}
			if err != nil {
				http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
				http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
				return
			}
			in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
			return
		default:
			http.Error(w, "unsupported transport "+transport+" (only tcp, ws, grpc and xhttp)", http.StatusBadRequest)
			return
		}
	}
	if req.Security != "" && req.Security != "reality" {
		// A security value only means something for trojan (reality
		// vs tls, handled above); anything else is a typo, not a
		// silent default.
		http.Error(w, "security must be reality or tls (trojan only)", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Dest) == "" {
		http.Error(w, "dest is required (REALITY 回落目标域名，如 www.microsoft.com)", http.StatusBadRequest)
		return
	}
	keys := xrayconf.RealityKeypair{PrivateKey: req.PrivateKey, PublicKey: req.PublicKey}
	switch {
	case keys.PrivateKey == "" && keys.PublicKey == "":
		var err error
		keys, err = xrayconf.GenerateRealityKeypair(s.xrayBin)
		if err != nil {
			http.Error(w, "cannot generate REALITY keypair: "+err.Error(), http.StatusInternalServerError)
			return
		}
	case keys.PrivateKey == "" || keys.PublicKey == "":
		http.Error(w, "private_key and public_key must be provided together, or both omitted to auto-generate", http.StatusBadRequest)
		return
	}
	shortID := req.ShortID
	if shortID == "" {
		shortID = xrayconf.GenerateShortID(4)
	}
	var settings, stream json.RawMessage
	var err error
	if protocol == "trojan" {
		settings, stream, err = xrayconf.BuildSimpleTrojan(port, req.Dest, req.Fingerprint, keys, shortID, req.SpiderX)
	} else {
		settings, stream, err = xrayconf.BuildSimpleInbound(port, req.Dest, req.Fingerprint, keys, shortID, req.SpiderX)
	}
	if err != nil {
		http.Error(w, "invalid inbound: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateInbound(protocol, port, settings, stream, s.panelTLSDomain()); err != nil {
		http.Error(w, "invalid inbound config: "+err.Error(), http.StatusBadRequest)
		return
	}
	in, node, code, err := s.createInboundPersist(r, serverID, protocol, port, settings, stream, req.Name, nil, 0, "simple", 0, group, billingMult)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inbound": in, "node": node})
}

// portCheckCandidates are tried in order when the requested port is
// taken: the usual alt-HTTPS ports first, then a few high ports.
var portCheckCandidates = []int{8443, 2053, 2083, 2087, 2096, 8080, 8880, 10000, 20000, 30000, 40000, 50000}

// suggestPort returns the preferred port when it is free on this
// server, otherwise the first free candidate, otherwise a random free
// port in 10000-60000 (checked against the DB, like portInUse), or 0
// when nothing was found. "Free" here means no enabled Qiming inbound
// uses it — an unrelated process squatting the port still surfaces at
// apply time as a failed apply, exactly as today.
func (s *Server) suggestPort(ctx context.Context, serverID int64, preferred int) (int, error) {
	inUse, err := s.portInUse(ctx, serverID, preferred, 0)
	if err != nil {
		return 0, err
	}
	if !inUse {
		return preferred, nil
	}
	for _, p := range portCheckCandidates {
		if p == preferred {
			continue
		}
		inUse, err := s.portInUse(ctx, serverID, p, 0)
		if err != nil {
			return 0, err
		}
		if !inUse {
			return p, nil
		}
	}
	for range 20 {
		n, err := rand.Int(rand.Reader, big.NewInt(50000))
		if err != nil {
			return 0, err
		}
		p := 10000 + int(n.Int64())
		inUse, err := s.portInUse(ctx, serverID, p, 0)
		if err != nil {
			return 0, err
		}
		if !inUse {
			return p, nil
		}
	}
	return 0, nil
}

// GET /inbounds/port-check?server_id=&port= — reports whether the port
// is already used by an enabled inbound on this server, or is one of
// the Master's own listen ports (ADR-011), and suggests a free one.
// The form calls it on blur, before submitting, so a conflict is a
// friendly inline hint instead of a post-submit 409. "reason" is only
// present when in_use: it tells the form why — an inbound, or the
// panel itself ("已被面板自身占用（面板 HTTPS 端口）").
func (s *Server) handlePortCheck(w http.ResponseWriter, r *http.Request) {
	serverID := int64(1)
	if q := r.URL.Query().Get("server_id"); q != "" {
		if v, err := strconv.ParseInt(q, 10, 64); err == nil && v > 0 {
			serverID = v
		}
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusBadRequest)
		return
	}
	port, err := strconv.Atoi(r.URL.Query().Get("port"))
	if err != nil || port < 1 || port > 65535 {
		http.Error(w, "port must be 1-65535", http.StatusBadRequest)
		return
	}
	inUse, err := s.portInUse(r.Context(), serverID, port, 0)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	suggested, err := s.suggestPort(r.Context(), serverID, port)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	resp := map[string]any{
		"server_id": serverID, "port": port, "in_use": inUse, "suggested_port": suggested,
	}
	if inUse {
		if label, ok := s.reservedPortReason(r.Context(), serverID, port); ok {
			resp["reason"] = "已被面板自身占用（" + label + "）"
		} else {
			resp["reason"] = "已被该服务器上的另一个入站占用"
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// randomFreePort returns a random free port in 10000-60000 for the
// simple-mode default (ADR-023): no fixed default port — MMW X's
// simple mode also generates a random free port, and a random default
// avoids the "every fresh install fights over 443" collision. "Free"
// is the same check portInUse makes: no enabled inbound on this
// server uses it, and it is not one of the Master's own listen ports
// (ADR-011, local server only). After 20 random tries it falls back
// to suggestPort's candidate list, so a nearly-full range still
// returns something usable instead of an error.
func (s *Server) randomFreePort(ctx context.Context, serverID int64) (int, error) {
	for range 20 {
		n, err := rand.Int(rand.Reader, big.NewInt(50000))
		if err != nil {
			return 0, err
		}
		p := 10000 + int(n.Int64())
		inUse, err := s.portInUse(ctx, serverID, p, 0)
		if err != nil {
			return 0, err
		}
		if !inUse {
			return p, nil
		}
	}
	return s.suggestPort(ctx, serverID, 443)
}

// GET /inbounds/suggest-port?server_id= — one random free port for
// the simple-mode create form's default. The form fetches it once
// when it opens; the user can still type 443 or any other port. The
// port is only a suggestion: creation still re-checks with portInUse,
// so a race with another admin surfaces as a 409, never a silent
// overwrite.
func (s *Server) handleSuggestPort(w http.ResponseWriter, r *http.Request) {
	serverID := int64(1)
	if q := r.URL.Query().Get("server_id"); q != "" {
		if v, err := strconv.ParseInt(q, 10, 64); err == nil && v > 0 {
			serverID = v
		}
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusBadRequest)
		return
	}
	port, err := s.randomFreePort(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if port == 0 {
		http.Error(w, "no free port found on this server", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"server_id": serverID, "port": port})
}

type reorderInboundsRequest struct {
	ServerID int64   `json:"server_id"`
	IDs      []int64 `json:"ids"` // the server's inbound ids in the new order
}

// POST /inbounds/reorder — persist a drag-to-reorder result
// (ADR-023). The ids must be exactly the server's inbound set
// (UpdateInboundSorts enforces it); a filtered list can never be
// submitted, so the frontend only enables dragging with the "all
// groups" filter. A reorder is display metadata, like a group
// change: it does not bump config_version and does not trigger an
// apply — the merged live config picks the new order up at the next
// apply, and subscriptions render from the DB immediately.
func (s *Server) handleReorderInbounds(w http.ResponseWriter, r *http.Request) {
	var req reorderInboundsRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	serverID := req.ServerID
	if serverID == 0 {
		serverID = 1
	}
	if _, err := s.Store.GetServerByID(r.Context(), serverID); err != nil {
		http.Error(w, "server not found", http.StatusBadRequest)
		return
	}
	if len(req.IDs) == 0 {
		http.Error(w, "ids must not be empty", http.StatusBadRequest)
		return
	}
	if err := s.Store.UpdateInboundSorts(r.Context(), serverID, req.IDs); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.audit(r, "inbound.reorder", fmt.Sprintf("server:%d", serverID),
		fmt.Sprintf("ids=%v", req.IDs))
	inbounds, err := s.Store.ListInboundsByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"inbounds": inbounds})
}

type probeRequest struct {
	Hosts []string `json:"hosts"` // 1-8, host or host:port
}

type probeResult struct {
	Host      string `json:"host"`
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// POST /reality/probe — TCP-dials each dest candidate from the Master
// (3s timeout each, concurrently) and reports reachability + latency.
// The simple form uses it for "探测延迟" on one host and "自动选最优"
// across the presets. The Master dials directly: a failure means the
// Master cannot reach that target, which is exactly what a REALITY
// fallback to it would hit.
func (s *Server) handleRealityProbe(w http.ResponseWriter, r *http.Request) {
	var req probeRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if len(req.Hosts) == 0 || len(req.Hosts) > 8 {
		http.Error(w, "hosts must contain 1-8 entries", http.StatusBadRequest)
		return
	}
	normalized := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		n, _, err := xrayconf.NormalizeDest(h)
		if err != nil {
			http.Error(w, fmt.Sprintf("invalid host %q: %v", h, err), http.StatusBadRequest)
			return
		}
		normalized = append(normalized, n)
	}
	results := make([]probeResult, len(normalized))
	var wg sync.WaitGroup
	for i, host := range normalized {
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			start := time.Now()
			conn, err := net.DialTimeout("tcp", host, 3*time.Second)
			if err != nil {
				results[i] = probeResult{Host: host, OK: false, LatencyMs: -1, Error: err.Error()}
				return
			}
			_ = conn.Close()
			results[i] = probeResult{Host: host, OK: true, LatencyMs: time.Since(start).Milliseconds()}
		}(i, host)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

// inboundLinkNode builds the sub.Node for one inbound + one client, so
// the link endpoint renders exactly what subscriptions render — no
// second link builder to drift. The credential depends on the protocol
// (ADR-009, ADR-014): uuid for VLESS / VMess, password for Trojan /
// Shadowsocks / Hysteria2 (an SS2022 key is ensured here too, so the
// copied link and the live config never disagree). The SNI for a TLS
// inbound is the panel domain (an empty stored serverName means the
// panel domain — see tlsSpecForInbound).
func (s *Server) inboundLinkNode(ctx context.Context, in *core.Inbound, c *core.Client) (sub.Node, error) {
	var stream inboundStreamJSON
	if err := json.Unmarshal([]byte(in.StreamSettings), &stream); err != nil {
		return sub.Node{}, fmt.Errorf("stream_settings: %w", err)
	}
	var settings inboundSettingsJSON
	if err := json.Unmarshal([]byte(in.Settings), &settings); err != nil {
		return sub.Node{}, fmt.Errorf("settings: %w", err)
	}
	name := fmt.Sprintf("启明-%d", in.Port)
	if node, err := s.Store.GetNodeByInboundID(ctx, in.ID); err == nil && node != nil && node.Name != "" {
		name = node.Name
	}
	address := ""
	if sv, err := s.Store.GetServerByID(ctx, in.ServerID); err == nil && sv != nil {
		address = sv.DialAddress()
	}
	sni := ""
	if len(stream.Reality.ServerNames) > 0 {
		sni = stream.Reality.ServerNames[0]
	}
	network := stream.Network
	if network == "" {
		network = "tcp"
	}
	wsHost := stream.WS.Host
	if wsHost == "" {
		wsHost = stream.WS.Headers.Host
	}
	xhttpHost := stream.XHTTP.Host
	if xhttpHost == "" {
		xhttpHost = stream.XHTTP.Headers.Host
	}
	node := sub.Node{
		Name: name, Address: address, Port: in.Port,
		Protocol: in.Protocol, Network: network,
		Security: stream.Security, SNI: sni,
		PublicKey: stream.Reality.PublicKey, ShortID: stream.Reality.ShortID,
		SpiderX:     stream.Reality.SpiderX,
		Fingerprint: stream.Reality.Fingerprint,
		WSPath:      stream.WS.Path, WSHost: wsHost,
		GRPCServiceName: stream.GRPC.ServiceName,
		XHTTPPath:       stream.XHTTP.Path, XHTTPMode: stream.XHTTP.Mode, XHTTPHost: xhttpHost,
	}
	switch in.Protocol {
	case "vless":
		node.UUID = c.UUID
		// The Vision flow only runs over TCP+REALITY (ADR-019):
		// a WS / gRPC / XHTTP node must not carry it.
		if network == "tcp" && stream.Security == "reality" {
			node.Flow = "xtls-rprx-vision"
			for _, cl := range settings.Clients {
				if cl.ID == c.UUID && cl.Flow != "" {
					node.Flow = cl.Flow
				}
			}
		}
		if stream.Security == "tls" {
			node.SNI = stream.TLS.ServerName
			if node.SNI == "" {
				node.SNI = s.panelTLSDomain()
			}
			node.PublicKey = ""
			node.ShortID = ""
			node.SpiderX = ""
		}
	case "vmess":
		node.UUID = c.UUID
		node.Cipher = settings.Security
		if node.Cipher == "" {
			node.Cipher = xrayconf.DefaultVMessCipher
		}
		if stream.Security == "tls" {
			node.SNI = stream.TLS.ServerName
			if node.SNI == "" {
				node.SNI = s.panelTLSDomain()
			}
		}
	case "trojan":
		password, err := s.ensureClientPassword(ctx, c)
		if err != nil {
			return sub.Node{}, err
		}
		node.Password = password
		if stream.Security == "tls" {
			node.SNI = stream.TLS.ServerName
			if node.SNI == "" {
				node.SNI = s.panelTLSDomain()
			}
			node.PublicKey = ""
			node.ShortID = ""
			node.SpiderX = ""
		}
	case "hysteria2":
		password, err := s.ensureClientPassword(ctx, c)
		if err != nil {
			return sub.Node{}, err
		}
		node.Password = password
		node.Network = "udp"
		node.SNI = stream.TLS.ServerName
		if node.SNI == "" {
			node.SNI = s.panelTLSDomain()
		}
	case "shadowsocks":
		node.Method = settings.Method
		if xrayconf.IsSS2022Method(settings.Method) {
			key, err := s.ensureSS2022ClientKey(ctx, c, settings.Method)
			if err != nil {
				return sub.Node{}, err
			}
			// Combined serverKey:userKey — see buildSubNodes: the
			// client needs both for the SIP022 EIH chain.
			node.Password = settings.Password + ":" + key
		} else {
			password, err := s.ensureClientPassword(ctx, c)
			if err != nil {
				return sub.Node{}, err
			}
			node.Password = password
		}
	case "socks5":
		password, err := s.ensureClientPassword(ctx, c)
		if err != nil {
			return sub.Node{}, err
		}
		node.Password = password
		if u, err := s.Store.GetUserByID(ctx, c.UserID); err == nil && u != nil {
			node.Username = u.Username
		}
	default:
		return sub.Node{}, fmt.Errorf("unsupported protocol %q", in.Protocol)
	}
	return node, nil
}

// GET /inbounds/{id}/link — the vless:// link of the first enabled
// client on this inbound (lowest id). 404 when the inbound has no
// active client: there is no link to copy yet — the UI disables the
// button in that case instead of copying a dead link.
func (s *Server) handleInboundLink(w http.ResponseWriter, r *http.Request) {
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
	clients, err := s.Store.ListClientsByInbound(r.Context(), inboundID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var first *core.Client
	enabled := 0
	for i := range clients {
		if clients[i].Enabled {
			enabled++
			if first == nil {
				first = &clients[i]
			}
		}
	}
	if first == nil {
		http.Error(w, "no active client on this inbound", http.StatusNotFound)
		return
	}
	node, err := s.inboundLinkNode(r.Context(), in, first)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	out, err := sub.RenderLinks([]sub.Node{node})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"link": strings.TrimSpace(out), "client_count": enabled,
	})
}

// POST /inbounds/{id}/ping — TCP-dials the inbound's port and reports
// reachability + latency. The dial target is the Master itself for a
// local server (127.0.0.1:port — the managed Xray listens there) and
// the server's address for a remote one. A stopped inbound (disabled
// or zero-client empty config) answers ok:false, which is the honest
// result — the row shows "未监听", not a crash. The implementation is
// shared with the background prober (s.pingInbound, ADR-015), so a
// manual ping and a scheduled probe can never disagree; Hysteria2
// (UDP) is checked against the local bind table instead of dialled.
func (s *Server) handleInboundPing(w http.ResponseWriter, r *http.Request) {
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
	ok, latency, errMsg, target := s.pingInbound(r.Context(), in)
	resp := map[string]any{
		"ok": ok, "latency_ms": latency, "target": target,
	}
	if errMsg != "" {
		resp["error"] = errMsg
	}
	writeJSON(w, http.StatusOK, resp)
}
