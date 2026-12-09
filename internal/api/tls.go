// TLS certificate distribution on the Master (v0.2 P1, ADR-014
// §4). The panel domain's ACME certificate is the only certificate
// Qiming distributes: Trojan + TLS and Hysteria2 inbounds terminate
// TLS with it. The chain is:
//
//   - panelTLSDomain: the domain, from the live ACME Manager (""
//     when ACME is off — a TLS inbound then cannot be created or
//     built, instead of stranding it in failed).
//   - tlsCertBundle: the current certificate + key PEMs, exported
//     from the autocert cache, for the Agent channel.
//   - ensureTLSCertFiles: the same PEMs written to the local node's
//     <config-dir>/certs/ (the local Xray reads them from there).
//   - HandleCertChanged: the OnChange hook cert.Manager calls when a
//     new leaf is served (issuance or renewal) — re-export, and mark
//     every TLS inbound pending so the new certificate is re-applied
//     locally or re-pushed to its Agent. No operator step, no
//     restart: the next auto-apply (debounced, ~1s) carries it.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/certdist"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// panelTLSDomain returns the panel domain the TLS inbounds
// terminate with, or "" when ACME is off. Only the panel domain is
// supported (ADR-014 §4): a custom domain per inbound would need a
// per-inbound certificate source that does not exist yet.
func (s *Server) panelTLSDomain() string {
	if s.certHolder == nil || !s.certHolder.Enabled() {
		return ""
	}
	return s.certHolder.Get().Config().Domain
}

// tlsCertBundle exports the current panel-domain certificate for
// distribution to a node. An error means "no certificate to
// distribute" — the caller must not build or push a TLS desired
// config without one. When the domain's source is "upload"
// (ADR-032), the bundle comes from the files on disk, not the ACME
// holder: the holder still caches the panel's own ACME certificate,
// which is the wrong certificate for a node that must serve the
// upload. The local path (ensureTLSCertFiles) and the remote
// push/pull path (agent.go) both go through here, so both stay
// consistent with the upload.
func (s *Server) tlsCertBundle(ctx context.Context) (agentproto.CertBundle, error) {
	domain := s.panelTLSDomain()
	if domain == "" {
		return agentproto.CertBundle{}, fmt.Errorf("ACME is not enabled: no panel-domain certificate to distribute")
	}
	if s.certSource(ctx, domain) == certSourceUpload {
		certPEM, keyPEM, err := certdist.ReadFiles(s.xrayConfigDir, domain)
		if err != nil {
			return agentproto.CertBundle{}, fmt.Errorf("uploaded certificate for %q is not on disk: %w", domain, err)
		}
		return agentproto.CertBundle{Domain: domain, CertPEM: certPEM, KeyPEM: keyPEM}, nil
	}
	certPEM, keyPEM, err := s.certHolder.Get().ExportPEM(ctx)
	if err != nil {
		return agentproto.CertBundle{}, err
	}
	return agentproto.CertBundle{Domain: domain, CertPEM: certPEM, KeyPEM: keyPEM}, nil
}

// ensureTLSCertFiles writes the current panel-domain certificate to
// the local node's certs dir (<config-dir>/certs/), when it differs
// from what is on disk. It is called from the desired-config builder
// for every local TLS inbound, so a rebuild after a renewal (or
// after the files were deleted) restores them before the apply —
// the desired build, not a separate step, owns the local files.
//
// When the domain's source is "upload" (ADR-032), the ACME
// re-export is skipped: the files on disk ARE the certificate, and
// re-exporting would overwrite the upload on every rebuild. The
// builder reads the files from disk (tlsSpecForInbound), never the
// holder, so skipping here is all it takes. A missing file is an
// error, not a silent re-export — the operator must re-upload.
func (s *Server) ensureTLSCertFiles(ctx context.Context, domain string) error {
	if s.xrayConfigDir == "" {
		return fmt.Errorf("xray config dir is not configured (SetXrayConfigDir)")
	}
	if s.certSource(ctx, domain) == certSourceUpload {
		if _, _, err := certdist.ReadFiles(s.xrayConfigDir, domain); err != nil {
			return fmt.Errorf("uploaded certificate for %q is missing from disk: %w (re-upload it)", domain, err)
		}
		return nil
	}
	bundle, err := s.tlsCertBundle(ctx)
	if err != nil {
		return err
	}
	if bundle.Domain != domain {
		return fmt.Errorf("certificate domain mismatch: have %q, want %q", bundle.Domain, domain)
	}
	return certdist.WriteFiles(s.xrayConfigDir, domain, bundle.CertPEM, bundle.KeyPEM)
}

// isTLSInbound reports whether an inbound terminates TLS (Trojan +
// TLS, Hysteria2): its stream_settings security is "tls". A
// REALITY inbound is not one — its TLS is the decoy handshake, and
// no certificate is involved.
func isTLSInbound(inJSON string) bool {
	var stream struct {
		Security string `json:"security"`
	}
	if err := json.Unmarshal([]byte(inJSON), &stream); err != nil {
		return false
	}
	return stream.Security == "tls"
}

// HandleCertChanged is the OnChange hook for the ACME Manager (wired
// in cmd/master): a new leaf certificate was just served — a fresh
// issuance or a renewal. It re-exports the certificate to the local
// node's certs dir and marks every TLS inbound on every server
// pending, so the new certificate is re-applied (locally) or
// re-pushed to its Agent (remote) by the normal auto-apply path.
// A failure here is logged, never fatal: the inbounds stay pending
// and the next trigger retries — a missed renewal must not take the
// panel down with it.
//
// When the domain's source is "upload" (ADR-032), a renewal changes
// nothing the TLS inbounds serve — they serve the uploaded files —
// so the hook does nothing at all: no re-export, no pending
// marking. The renewed ACME certificate still lands in the cache
// for the panel's own HTTPS listener; it is distributed again only
// after a revert to ACME.
func (s *Server) HandleCertChanged(domain string) {
	ctx := context.Background()
	if s.certSource(ctx, domain) == certSourceUpload {
		log.Printf("cert: ACME renewal for %q ignored for distribution: certificate source is upload (revert to ACME to resume)", domain)
		return
	}
	if err := s.ensureTLSCertFiles(ctx, domain); err != nil {
		log.Printf("cert: re-export after renewal for %q failed: %v", domain, err)
	}
	n, err := s.markTLSInboundsPending(ctx)
	if err != nil {
		log.Printf("cert: list servers for renewal re-apply: %v", err)
		return
	}
	if n == 0 {
		return
	}
	log.Printf("cert: renewed %q — %d TLS inbound(s) marked pending for re-apply", domain, n)
	_ = s.Store.AppendAudit(ctx, &core.AuditLog{
		Action: "cert.renewed", Target: domain,
		Detail: fmt.Sprintf("tls_inbounds=%d", n),
	})
}

// markTLSInboundsPending marks every TLS inbound on every server
// pending (version bump + notify), so the next auto-apply
// re-applies it — locally from the files on disk, remotely by
// re-pushing the bundle. It is shared by the ACME renewal hook
// (HandleCertChanged) and the certificate upload / revert endpoints
// (ADR-032): the trigger is the same, only the certificate source
// differs. It returns the number of inbounds marked.
func (s *Server) markTLSInboundsPending(ctx context.Context) (int, error) {
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for _, sv := range servers {
		inbounds, err := s.Store.ListInboundsByServer(ctx, sv.ID)
		if err != nil {
			log.Printf("cert: list inbounds for server %d: %v", sv.ID, err)
			continue
		}
		for _, in := range inbounds {
			if isTLSInbound(in.StreamSettings) {
				ids = append(ids, in.ID)
			}
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	// markInboundsPending bumps the version and notifies: the local
	// applier rebuilds the desired config (which re-ensures the
	// files), the remote path re-pushes the new bundle with the
	// command. Either way the inbound re-applies at a new version.
	s.markInboundsPending(ctx, ids)
	return len(ids), nil
}
