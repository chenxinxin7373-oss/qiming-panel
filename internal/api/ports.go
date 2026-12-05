// Reserved ports (ADR-011): the Master's own listen ports are off
// limits for inbounds. The 2026-12-06 clone bug was the trigger —
// the port suggestion handed out 8443, the panel's own TLS port,
// because the suggestion only excluded ports already used by an
// inbound. The clone was zero-client so nothing broke; the moment a
// client was added, the merged apply would have failed the whole
// batch (ADR-008) — inbound 1 included — even though it was still
// serving.
//
// The reserved set comes from the Master's actual listen
// configuration (main.go passes it in via SetReservedPorts), never
// from hardcoded numbers: the panel port, the TLS port and the ACME
// HTTP-01 port are all configurable. It applies to the local server
// only — a remote Agent host runs on another machine, so the
// Master's ports can never collide there.
package api

import (
	"context"
	"fmt"
)

// reservedPortReason reports whether port is one of the Master's own
// listen ports on serverID, with the human-readable label
// ("面板 HTTPS 端口" etc.). A missing server row is not local, so a
// lookup failure is permissive rather than fatal — callers validate
// the server first.
func (s *Server) reservedPortReason(ctx context.Context, serverID int64, port int) (string, bool) {
	if len(s.reservedPorts) == 0 {
		return "", false
	}
	label, ok := s.reservedPorts[port]
	if !ok {
		return "", false
	}
	sv, err := s.Store.GetServerByID(ctx, serverID)
	if err != nil || sv == nil || !isLocalServer(sv) {
		return "", false
	}
	return label, true
}

// portConflictError is the 409 error for a taken port: a reserved
// port gets its own message naming the Master listener, so the
// operator knows the port is not merely busy — it belongs to the
// panel itself. Anything else is the generic in-use message.
func (s *Server) portConflictError(ctx context.Context, serverID int64, port int) error {
	if label, ok := s.reservedPortReason(ctx, serverID, port); ok {
		return fmt.Errorf("端口 %d 已被面板自身占用（%s），请换一个端口", port, label)
	}
	return fmt.Errorf("port already in use on this server")
}
