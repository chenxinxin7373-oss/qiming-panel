// Agent one-click upgrade (v0.2 P2, ADR-017): the Master hosts Agent
// release binaries and triggers an upgrade over the existing
// Master-Agent transport (WebSocket command or HTTP pull / heartbeat
// answer). The Agent downloads its platform's binary, verifies the
// SHA-256 the Master sent in the upgrade command, pre-flights the new
// binary (`-version`), and only then swaps it in and re-execs itself.
// A failed download / checksum / pre-flight leaves the old binary
// running and reports failure — the Agent never runs an unverified
// binary, and its config (agent-state.json + live config) is never
// touched by an upgrade.
//
// Release layout on disk (default <data-dir>/agent-releases, see
// SetAgentReleasesDir):
//   <dir>/<version>/qiming-agent-<os>-<arch>
// The admin uploads one file per (version, platform); the Master
// never builds or fetches a binary itself — the release comes from
// the operator (CI or a local `go build`), so a bad binary is the
// operator's to fix, and the Agent's checksum + pre-flight checks
// are the guard against a corrupted upload.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// Upgrade statuses (migration 014, ADR-017): the Master-side state
// machine. "pending" means the admin asked and the command has not
// been acknowledged yet; "upgrading" means the Agent reported it
// started; "done" means the Agent now reports the target version;
// "failed" carries the reason in upgrade_error.
const (
	upgradeStatusIdle      = "idle"
	upgradeStatusPending   = "pending"
	upgradeStatusUpgrading = "upgrading"
	upgradeStatusFailed    = "failed"
	upgradeStatusDone      = "done"
)

var (
	// validReleaseVersion is a plain version label, never a path: no
	// separators, no "..", at most 64 chars. "v0.2.0" is the usual
	// form; the Agent compares it verbatim with its own version
	// string, so the admin must upload the version the binary
	// actually reports (a mismatch fails the pre-flight check).
	validReleaseVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// validPlatformPart is one half of a GOOS/GOARCH pair.
	validPlatformPartRe = regexp.MustCompile(`^[a-z0-9]+$`)
)

// validReleaseVersion reports whether v is a safe release label.
func validReleaseVersion(v string) bool {
	return validReleaseVersionRe.MatchString(v) && !strings.Contains(v, "..")
}

// validPlatform reports whether p is a GOOS/GOARCH pair.
func validPlatform(p string) bool {
	osName, arch, ok := strings.Cut(p, "/")
	return ok && validPlatformPartRe.MatchString(osName) && validPlatformPartRe.MatchString(arch)
}

// releaseFileName is the on-disk file for one platform's binary.
func releaseFileName(platform string) string {
	return "qiming-agent-" + strings.ReplaceAll(platform, "/", "-")
}

// releasePath resolves the file for (version, platform) inside the
// releases dir. An empty releases dir means "upgrades not
// configured" — every lookup fails closed, never a silent default.
func (s *Server) releasePath(version, platform string) (string, error) {
	if s.agentReleasesDir == "" {
		return "", fmt.Errorf("agent releases directory is not configured")
	}
	if !validReleaseVersion(version) {
		return "", fmt.Errorf("invalid release version %q", version)
	}
	if !validPlatform(platform) {
		return "", fmt.Errorf("invalid platform %q (want GOOS/GOARCH, e.g. linux/amd64)", platform)
	}
	return filepath.Join(s.agentReleasesDir, version, releaseFileName(platform)), nil
}

// releaseSHA256 hashes the release binary for (version, platform).
// The hash is computed on demand — releases are small (~15MB) and
// upgrades are rare — so there is no manifest to drift from the
// files on disk.
func (s *Server) releaseSHA256(version, platform string) (string, error) {
	path, err := s.releasePath(version, platform)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("release %s for %s is not uploaded: %w", version, platform, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ReleaseBinary is one platform's uploaded binary in a release.
type ReleaseBinary struct {
	Platform string `json:"platform"`
	Size     int64  `json:"size_bytes"`
	SHA256   string `json:"sha256"`
}

// AgentRelease is one uploaded version and its platforms.
type AgentRelease struct {
	Version  string          `json:"version"`
	Binaries []ReleaseBinary `json:"binaries"`
}

// listReleases scans the releases dir: every version directory and
// the qiming-agent-* files inside it, with size + SHA-256. A version
// directory with no binary file is skipped (an interrupted upload
// leaves an empty directory, not a phantom release).
func (s *Server) listReleases() ([]AgentRelease, error) {
	out := []AgentRelease{}
	if s.agentReleasesDir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(s.agentReleasesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() || !validReleaseVersion(e.Name()) {
			continue
		}
		rel := AgentRelease{Version: e.Name()}
		files, err := os.ReadDir(filepath.Join(s.agentReleasesDir, e.Name()))
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasPrefix(f.Name(), "qiming-agent-") {
				continue
			}
			platform := strings.TrimPrefix(f.Name(), "qiming-agent-")
			platform = strings.Replace(platform, "-", "/", 1)
			if !validPlatform(platform) {
				continue
			}
			info, err := f.Info()
			if err != nil {
				continue
			}
			sum, err := s.releaseSHA256(e.Name(), platform)
			if err != nil {
				continue
			}
			rel.Binaries = append(rel.Binaries, ReleaseBinary{
				Platform: platform, Size: info.Size(), SHA256: sum,
			})
		}
		if len(rel.Binaries) == 0 {
			continue
		}
		sort.Slice(rel.Binaries, func(i, j int) bool { return rel.Binaries[i].Platform < rel.Binaries[j].Platform })
		out = append(out, rel)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out, nil
}

// GET /api/v1/admin/agent/releases — uploaded Agent releases.
func (s *Server) handleListAgentReleases(w http.ResponseWriter, r *http.Request) {
	rels, err := s.listReleases()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if rels == nil {
		rels = []AgentRelease{}
	}
	writeJSON(w, http.StatusOK, rels)
}

// POST /api/v1/admin/agent/releases — upload one release binary.
// Multipart form: version (e.g. v0.2.1), platform (GOOS/GOARCH,
// default linux/amd64), binary (the file). The upload is capped at
// 100MB and written via a temp file + rename, so an interrupted
// upload never leaves a half-written binary behind. Re-uploading
// the same (version, platform) replaces the file — the SHA-256 in
// an upgrade command is always computed from the file on disk, so a
// replacement is picked up by the next upgrade, never by a
// half-applied one.
func (s *Server) handleUploadAgentRelease(w http.ResponseWriter, r *http.Request) {
	if s.agentReleasesDir == "" {
		http.Error(w, "agent releases directory is not configured", http.StatusInternalServerError)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 100<<20)
	if err := r.ParseMultipartForm(100 << 20); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	version := strings.TrimSpace(r.FormValue("version"))
	if !validReleaseVersion(version) {
		http.Error(w, "version is required (e.g. v0.2.1, no slashes)", http.StatusBadRequest)
		return
	}
	platform := strings.TrimSpace(r.FormValue("platform"))
	if platform == "" {
		platform = "linux/amd64"
	}
	if !validPlatform(platform) {
		http.Error(w, "platform must be GOOS/GOARCH (e.g. linux/amd64)", http.StatusBadRequest)
		return
	}
	file, _, err := r.FormFile("binary")
	if err != nil {
		http.Error(w, "binary file is required", http.StatusBadRequest)
		return
	}
	defer file.Close()
	dir := filepath.Join(s.agentReleasesDir, version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	size, err := io.Copy(tmp, file)
	if err != nil {
		_ = tmp.Close()
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if size == 0 {
		_ = tmp.Close()
		http.Error(w, "binary file is empty", http.StatusBadRequest)
		return
	}
	if err := tmp.Close(); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if err := os.Rename(tmpName, filepath.Join(dir, releaseFileName(platform))); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sum, err := s.releaseSHA256(version, platform)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "agent.release_upload", fmt.Sprintf("release:%s", version),
		fmt.Sprintf("platform=%s size=%d sha256=%.12s", platform, size, sum))
	writeJSON(w, http.StatusCreated, map[string]any{
		"version": version, "platform": platform, "size_bytes": size, "sha256": sum,
	})
}

// --- upgrade state machine ---

// applyUpgradeResult folds an Agent's UpgradeResult into the
// server's upgrade state. A result for a different target version
// than the one requested is stale (an old Agent reporting late, or
// a re-delivered frame) and is ignored — it must never overwrite
// the state of a newer upgrade. "succeeded" is the Agent reporting
// it already runs the target (no download was needed); a successful
// binary swap is reported by the new process's hello instead (see
// maybeMarkUpgradeDone).
func (s *Server) applyUpgradeResult(ctx context.Context, serverID int64, res agentproto.UpgradeResult) error {
	sv, err := s.Store.GetServerByID(ctx, serverID)
	if err != nil {
		return err
	}
	if res.TargetVersion == "" || res.TargetVersion != sv.UpgradeTargetVersion {
		log.Printf("agent: server %d upgrade result for %q ignored (current target %q)", serverID, res.TargetVersion, sv.UpgradeTargetVersion)
		return nil
	}
	switch res.Status {
	case "started":
		if sv.UpgradeStatus == upgradeStatusPending {
			sv.UpgradeStatus = upgradeStatusUpgrading
			sv.UpgradeError = ""
		}
	case "succeeded":
		sv.UpgradeStatus = upgradeStatusDone
		sv.UpgradeError = ""
	case "failed":
		sv.UpgradeStatus = upgradeStatusFailed
		sv.UpgradeError = truncateDetail(res.Error, 500)
	default:
		log.Printf("agent: server %d upgrade result with unknown status %q", serverID, res.Status)
		return nil
	}
	if err := s.Store.UpdateServer(ctx, sv); err != nil {
		return err
	}
	_ = s.Store.AppendAudit(ctx, &core.AuditLog{
		ActorUserID: nil, Action: "server.upgrade_result",
		Target: fmt.Sprintf("server:%d", serverID),
		Detail: fmt.Sprintf("target=%s status=%s %s", res.TargetVersion, res.Status, truncateDetail(res.Error, 200)),
	})
	log.Printf("agent: server %d upgrade to %s: %s", serverID, res.TargetVersion, res.Status)
	return nil
}

// maybeMarkUpgradeDone reconciles the upgrade state from the
// Agent's reported version: when a server with a pending,
// in-progress or failed upgrade reports exactly the target version,
// the upgrade is done — the new binary re-exec'd and reconnected,
// which is the only success signal a binary swap produces (the old
// process cannot report its own replacement). The reported version
// is ground truth: a "failed" report can only be stale once the
// Agent demonstrably runs the target. Call after every touchAgent
// that carries a version.
func (s *Server) maybeMarkUpgradeDone(ctx context.Context, sv *core.Server) {
	if sv == nil || sv.UpgradeTargetVersion == "" || sv.AgentVersion != sv.UpgradeTargetVersion {
		return
	}
	if sv.UpgradeStatus != upgradeStatusPending && sv.UpgradeStatus != upgradeStatusUpgrading && sv.UpgradeStatus != upgradeStatusFailed {
		return
	}
	sv.UpgradeStatus = upgradeStatusDone
	sv.UpgradeError = ""
	if err := s.Store.UpdateServer(ctx, sv); err != nil {
		log.Printf("agent: server %d mark upgrade done: %v", sv.ID, err)
		return
	}
	log.Printf("agent: server %d upgrade to %s done (agent reports %s)", sv.ID, sv.UpgradeTargetVersion, sv.AgentVersion)
}

// upgradeCommandForServer builds the upgrade Command for a server
// whose upgrade is pending (or in progress while the Agent still
// reports an older version — e.g. it restarted mid-upgrade and lost
// its in-progress state). It returns nil when no upgrade is due.
// The SHA-256 is computed from the release file on disk, so the
// Agent verifies exactly the bytes the Master hosts. When the
// release binary is missing for the Agent's platform, the upgrade
// is marked failed here — the delivery attempt is the honest place
// to surface it — and no command is sent.
func (s *Server) upgradeCommandForServer(ctx context.Context, sv *core.Server, platform, agentVersion string) (*agentproto.Command, error) {
	if sv == nil || sv.UpgradeTargetVersion == "" {
		return nil, nil
	}
	if sv.UpgradeStatus != upgradeStatusPending && sv.UpgradeStatus != upgradeStatusUpgrading {
		return nil, nil
	}
	if agentVersion != "" && agentVersion == sv.UpgradeTargetVersion {
		// Already there — the hello/heartbeat path marks it done;
		// never send a command that would re-download the same
		// version (the Agent would no-op it, but the round-trip is
		// pointless and the log noise hides real upgrades).
		return nil, nil
	}
	if platform == "" {
		platform = sv.AgentPlatform
	}
	if platform == "" {
		return nil, nil
	}
	sum, err := s.releaseSHA256(sv.UpgradeTargetVersion, platform)
	if err != nil {
		// The release the admin requested is not on disk for this
		// platform (deleted after the request, or uploaded for the
		// wrong platform). Fail the upgrade instead of sending a
		// command the Agent could never satisfy.
		sv.UpgradeStatus = upgradeStatusFailed
		sv.UpgradeError = fmt.Sprintf("no release binary for platform %s: %v", platform, err)
		if uerr := s.Store.UpdateServer(ctx, sv); uerr != nil {
			log.Printf("agent: server %d mark upgrade failed: %v", sv.ID, uerr)
		}
		log.Printf("agent: server %d upgrade to %s failed: %v", sv.ID, sv.UpgradeTargetVersion, err)
		return nil, nil
	}
	return &agentproto.Command{
		ID:   fmt.Sprintf("upgrade-%d-%s", sv.ID, sv.UpgradeTargetVersion),
		Kind: "upgrade",
		Upgrade: &agentproto.UpgradeSpec{
			Version: sv.UpgradeTargetVersion, SHA256: sum,
		},
		IssuedAt: time.Now().UTC(),
	}, nil
}

// --- admin: trigger ---

type upgradeServerRequest struct {
	Version string `json:"version"`
}

// POST /api/v1/admin/servers/{id}/upgrade — request a one-click
// Agent upgrade to the given release version. Refused for the local
// server (it has no Agent) and when the Agent never reported a
// platform (the Master cannot pick a binary) or no release binary
// exists for that platform (upload it first). The upgrade is
// recorded as pending and the command is pushed over the WebSocket
// when the Agent is connected; otherwise it rides the Agent's next
// heartbeat / pull, like any other command. The response is the
// server row — poll GET /servers for the upgrade_status transition
// (pending -> upgrading -> done, or failed with upgrade_error).
func (s *Server) handleUpgradeServer(w http.ResponseWriter, r *http.Request) {
	id, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req upgradeServerRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	version := strings.TrimSpace(req.Version)
	if !validReleaseVersion(version) {
		http.Error(w, "version is required (e.g. v0.2.1)", http.StatusBadRequest)
		return
	}
	sv, err := s.Store.GetServerByID(r.Context(), id)
	if err != nil {
		http.Error(w, "server not found", http.StatusNotFound)
		return
	}
	if isLocalServer(sv) {
		http.Error(w, "the local server has no agent to upgrade", http.StatusBadRequest)
		return
	}
	if sv.AgentVersion == version {
		http.Error(w, "agent already runs "+version, http.StatusConflict)
		return
	}
	if sv.AgentPlatform == "" {
		http.Error(w, "agent has never connected, so its platform is unknown — the agent must connect once before it can be upgraded", http.StatusConflict)
		return
	}
	if _, err := s.releaseSHA256(version, sv.AgentPlatform); err != nil {
		http.Error(w, fmt.Sprintf("no release %s for platform %s — upload it first", version, sv.AgentPlatform), http.StatusNotFound)
		return
	}
	sv.UpgradeStatus = upgradeStatusPending
	sv.UpgradeTargetVersion = version
	sv.UpgradeError = ""
	if err := s.Store.UpdateServer(r.Context(), sv); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Best effort: when the Agent is connected over WebSocket the
	// command goes out immediately; otherwise the heartbeat / pull
	// path delivers it — the inbound stays pending either way, and
	// the upgrade is never lost.
	if cmd, err := s.upgradeCommandForServer(r.Context(), sv, sv.AgentPlatform, sv.AgentVersion); err == nil && cmd != nil {
		s.agentSend(sv.ID, "command", cmd)
	}
	s.audit(r, "server.upgrade", fmt.Sprintf("server:%d", sv.ID),
		fmt.Sprintf("target=%s platform=%s", version, sv.AgentPlatform))
	writeJSON(w, http.StatusOK, sv)
}

// --- agent: download + result ---

// GET /api/v1/agent/download?version=&os=&arch= — the Agent's
// release download (agent-token auth, like every other Agent
// endpoint). The Agent verifies the SHA-256 from its upgrade
// command against these bytes before it swaps anything in.
func (s *Server) handleAgentDownload(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.authenticateAgent(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	version := strings.TrimSpace(r.URL.Query().Get("version"))
	platform := strings.TrimSpace(r.URL.Query().Get("os")) + "/" + strings.TrimSpace(r.URL.Query().Get("arch"))
	path, err := s.releasePath(version, platform)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// The download must be for this server's own upgrade target:
	// an Agent asking for an unrelated version is either confused
	// or probing — refuse, so a release is only ever fetched as
	// part of a requested upgrade. Checked before the file exists
	// so the answer does not leak whether that version was uploaded.
	if version != sv.UpgradeTargetVersion {
		http.Error(w, "no upgrade to "+version+" is pending for this server", http.StatusForbidden)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "release not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", releaseFileName(platform)))
	http.ServeContent(w, r, releaseFileName(platform), info.ModTime(), f)
}

// POST /api/v1/agent/upgrade-result — an Agent reports an upgrade
// outcome (started / succeeded / failed). A successful binary swap
// never arrives here: the old process execs the new binary, and the
// new process's hello carries the new version (see
// maybeMarkUpgradeDone).
func (s *Server) handleAgentUpgradeResult(w http.ResponseWriter, r *http.Request) {
	sv, ok := s.authenticateAgent(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var res agentproto.UpgradeResult
	if !decodeJSONBody(w, r, &res) {
		return
	}
	if res.AgentVersion != "" {
		s.touchAgent(r.Context(), sv, res.AgentVersion, nil, "", nil, nil)
	}
	if err := s.applyUpgradeResult(r.Context(), sv.ID, res); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
