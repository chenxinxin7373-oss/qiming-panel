// Xray log viewer (v0.2, ADR-021): GET /api/v1/admin/logs
//
//   - Local server: reads the Master's own <xray-config-dir>/xray.log
//     through xrayconf.ReadLogTail — the only file this endpoint
//     ever reads. There is no path parameter, so no traversal is
//     possible by construction; the response carries the matched
//     lines, never the file path.
//   - Remote server: the Master asks the Agent over the live
//     WebSocket ("log_request" / "log_response", agentproto). The
//     Agent reads its own xray.log with the same reader and caps.
//     An offline Agent answers 503: the HTTP pull channel has no
//     round-trip for an ad-hoc read, so its logs are reported
//     unavailable instead of silently stale.
//
// Every read is bounded: at most 1000 lines out of the newest 1 MiB,
// plus keyword / level filters applied server-side.
package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// logRequestTimeout bounds a remote log fetch: an Agent that never
// answers must not hang the admin's request forever.
const logRequestTimeout = 15 * time.Second

type logResponse struct {
	ServerID        int64    `json:"server_id"`
	Source          string   `json:"source"` // "local" | "agent"
	Lines           []string `json:"lines"`
	Matched         int      `json:"matched"`
	Truncated       bool     `json:"truncated"`
	WindowTruncated bool     `json:"window_truncated"`
	Exists          bool     `json:"exists"`
}

// GET /api/v1/admin/logs?server_id=1&lines=200&keyword=&level=
// server_id defaults to 1 (the local server).
func (s *Server) handleXrayLogs(w http.ResponseWriter, r *http.Request) {
	serverID := int64(1)
	if q := r.URL.Query().Get("server_id"); q != "" {
		v, err := strconv.ParseInt(q, 10, 64)
		if err != nil || v <= 0 {
			http.Error(w, "bad request: invalid server_id", http.StatusBadRequest)
			return
		}
		serverID = v
	}
	lines := xrayconf.DefaultLogMaxLines
	if q := r.URL.Query().Get("lines"); q != "" {
		v, err := strconv.Atoi(q)
		if err != nil || v <= 0 {
			http.Error(w, "bad request: invalid lines", http.StatusBadRequest)
			return
		}
		lines = v
	}
	keyword := strings.TrimSpace(r.URL.Query().Get("keyword"))
	if len(keyword) > 200 {
		http.Error(w, "bad request: keyword too long", http.StatusBadRequest)
		return
	}
	level := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("level")))
	switch level {
	case "", "debug", "info", "warning", "warn", "error":
	default:
		http.Error(w, "bad request: unknown level (debug|info|warning|error)", http.StatusBadRequest)
		return
	}
	sv, err := s.Store.GetServerByID(r.Context(), serverID)
	if err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	opts := xrayconf.LogReadOptions{MaxLines: lines, Keyword: keyword, Level: level}
	if isLocalServer(sv) {
		if s.xrayConfigDir == "" {
			http.Error(w, "xray log not configured on this master", http.StatusServiceUnavailable)
			return
		}
		res, err := xrayconf.ReadLogTail(filepath.Join(s.xrayConfigDir, "xray.log"), opts)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, logResponse{
			ServerID: serverID, Source: "local", Lines: nonNilLines(res.Lines),
			Matched: res.Matched, Truncated: res.Truncated,
			WindowTruncated: res.WindowTruncated, Exists: res.Exists,
		})
		return
	}
	// Remote server: the Agent must be connected on the WebSocket
	// right now (ADR-021 §4 — the HTTP pull channel cannot carry an
	// ad-hoc read). A disconnected Agent is 503, not an empty page.
	if !s.agentIsConnected(serverID) {
		http.Error(w, "agent offline: connect the agent to fetch its logs", http.StatusServiceUnavailable)
		return
	}
	resp, err := s.requestAgentLogs(serverID, agentproto.LogRequest{
		MaxLines: lines, Keyword: keyword, Level: level,
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("agent log request failed: %v", err), http.StatusBadGateway)
		return
	}
	if resp.Error != "" {
		http.Error(w, fmt.Sprintf("agent log error: %s", resp.Error), http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, logResponse{
		ServerID: serverID, Source: "agent", Lines: nonNilLines(resp.Lines),
		Matched: resp.Matched, Truncated: resp.Truncated,
		WindowTruncated: resp.WindowTruncated, Exists: resp.Exists,
	})
}

func nonNilLines(lines []string) []string {
	if lines == nil {
		return []string{}
	}
	return lines
}

// requestAgentLogs sends one log_request over the Agent's WebSocket
// and waits for its log_response (matched by request id). A
// duplicate request id is impossible in practice (16 random bytes),
// but the pending map is still cleaned up on every exit path so a
// late reply can never leak a waiter.
func (s *Server) requestAgentLogs(serverID int64, req agentproto.LogRequest) (agentproto.LogResponse, error) {
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return agentproto.LogResponse{}, err
	}
	req.RequestID = hex.EncodeToString(idBytes[:])
	ch := make(chan agentproto.LogResponse, 1)
	s.logMu.Lock()
	s.logPending[req.RequestID] = ch
	s.logMu.Unlock()
	defer func() {
		s.logMu.Lock()
		delete(s.logPending, req.RequestID)
		s.logMu.Unlock()
	}()
	if !s.agentSend(serverID, "log_request", req) {
		return agentproto.LogResponse{}, fmt.Errorf("agent not connected")
	}
	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(logRequestTimeout):
		return agentproto.LogResponse{}, fmt.Errorf("agent did not answer within %s", logRequestTimeout)
	}
}

// deliverAgentLogResponse hands a log_response frame to its waiter.
// Called from the Agent WebSocket read loop (internal/api/agent.go).
func (s *Server) deliverAgentLogResponse(resp agentproto.LogResponse) {
	s.logMu.Lock()
	ch, ok := s.logPending[resp.RequestID]
	if ok {
		delete(s.logPending, resp.RequestID)
	}
	s.logMu.Unlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}
