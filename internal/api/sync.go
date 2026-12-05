// Auto-apply: the same-machine Master applies pending inbounds to the
// local Xray itself (architecture doc §4 — "everything that happens on
// a timer" lives in one scheduler, not scattered across handlers).
//
// The unit of an apply is a SERVER, not one inbound (ADR-008): one
// live config file holds every inbound on the server, merged with
// xrayconf.MergeConfigs — the same merge the remote Agent uses, so
// the two paths cannot drift. Flow per run, reusing the existing
// pieces instead of a second implementation: buildMerged builds each
// inbound's desired config (clients merged in) and merges them →
// xray -test → Manager.Apply (backup → write → ProcessManager
// restart → TCP probe) → the result is written back per inbound with
// a version-guarded CAS, so a slow apply can never mark a newer
// pending version as synced. A disabled inbound, or an enabled one
// with zero active clients, contributes no listener to the merged
// config (ADR-003): it still ends synced, with the "empty:" marker
// in sync_detail — and only when EVERY inbound on the server is
// empty is the live config the canonical empty config.
//
// Rules:
//   - Trigger: any write that marks an inbound pending (create/patch/
//     disable inbound, grant/disable client, disable user, node toggle)
//     calls Server.notifyApply, which debounces per server (default
//     1s): several writes in one burst — even on different inbounds
//     of the same server — apply once, at the newest versions.
//   - Startup: Start() ensures every inbound, not just pending ones
//     (ADR-004). A restart must restore service: a synced inbound
//     whose Xray process died (or whose live config drifted) is
//     re-applied at its current version — no version bump, no
//     pending flicker. An inbound already in sync (live config
//     byte-identical to the merged desired config, Xray running) is
//     skipped, so a restart does not pointlessly restart Xray.
//   - Retry: a failed apply retries up to MaxRetries times with growing
//     backoff, then stops at failed with the error in sync_detail. No
//     infinite restart loop. A build failure (e.g. unparseable settings
//     or an unsupported protocol) is not retried — retrying cannot fix
//     it — and fails the whole batch, because a merged config that
//     silently drops an inbound would stop serving it without telling
//     anyone. Zero active clients is NOT a build failure: the inbound
//     simply contributes no listener (ADR-003).
//   - Concurrency: one apply per server at a time (per-server lock);
//     the manual /apply endpoint waits on the same lock. The actual
//     config write + Xray restart is further serialized across
//     servers by applyMu, since there is only one live config file.
//   - Staleness: the apply captures each inbound's config_version at
//     start; if a write bumps a version mid-apply, the completion
//     write for that inbound is skipped (CAS mismatch) and the new
//     version is re-triggered instead.
//   - Failure honesty: a failed merged apply marks EVERY inbound in
//     the batch failed with the reason. The merged apply is the only
//     way any of them reaches its desired state, so a failed run must
//     never leave one of them showing a synced it did not earn —
//     that was the 2026-12-06 incident (deleting one inbound wrote
//     an empty live config while the other still showed synced v5).
//   - Switch: QIMING_AUTO_APPLY=false disables automatic triggers;
//     manual POST /inbounds/{id}/apply keeps working.
package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

// emptyAppliedDetail is the sync_detail written when an apply
// succeeds with the empty config (ADR-003). sync_status is still
// "synced" — the apply worked — but the detail tells the operator and
// the UI that the inbound is stopped because it has no active clients,
// so a synced-but-stopped inbound is never mistaken for a failure or
// for a normally serving one. The "empty:" prefix is the stable marker
// the frontend keys on; keep it.
const emptyAppliedDetail = "empty: no active clients - inbound stopped (empty config applied)"

// ErrNoDesiredConfig marks a build failure: no desired config can be
// built for the inbound (unparseable settings, unsupported protocol).
// It is not retried by the auto-applier, and the manual /apply endpoint
// maps it to 409 (an apply failure after retries is a 500 instead).
// Zero active clients is NOT this error: it builds the empty config
// and applies normally (ADR-003).
var ErrNoDesiredConfig = errors.New("no desired config can be built")

// AutoApplyConfig wires the auto-applier. Zero values get the defaults
// (Debounce 1s, MaxRetries 3, RetryDelays 2s/5s/10s, ProbeTimeout 10s).
// Apply, when set, replaces the real xray apply (tests inject a stub);
// nil means "apply for real" and requires XrayBin + ConfigDir.
type AutoApplyConfig struct {
	Enabled   bool
	XrayBin   string
	ConfigDir string
	// StatsAPIPort is the localhost port of the Xray stats API
	// (ADR-012), injected into every merged live config by
	// xrayconf.MergeConfigs. 0 means "no stats API" (tests that
	// build a config without a local Xray); production passes
	// xrayconf.DefaultStatsAPIPort or QIMING_STATS_API_PORT.
	StatsAPIPort int
	Debounce     time.Duration
	MaxRetries   int
	RetryDelays  []time.Duration
	ProbeTimeout time.Duration
	// Apply runs one apply of cfg for the server's merged config.
	// inboundID is the triggering inbound (for logging/records
	// only — the cfg is what matters). The real implementation is
	// realApply; tests inject a stub that records calls.
	Apply func(ctx context.Context, inboundID int64, cfg []byte) error
}

// AutoApplier debounces, serializes and retries applies per server.
type AutoApplier struct {
	store     store.Store
	build     func(ctx context.Context, id int64) ([]byte, *core.Inbound, bool, error)
	enabled   bool
	xrayBin   string
	configDir string
	// statsAPIPort is the Xray stats API port injected into merged
	// live configs (ADR-012); 0 disables the injection.
	statsAPIPort int
	debounce     time.Duration
	maxRetries   int
	retryDelays  []time.Duration
	probeTimeout time.Duration
	apply        func(ctx context.Context, inboundID int64, cfg []byte) error
	// useRealApply tracks whether apply is realApply: func values cannot
	// be compared in Go, so State() cannot test apply == realApply.
	useRealApply bool

	mu sync.Mutex
	// timers and locks are keyed by server id: the unit of an apply
	// is a server (ADR-008), so notifies for several inbounds of
	// the same server collapse into one debounced, serialized run.
	timers map[int64]*time.Timer
	locks  map[int64]*sync.Mutex
	// applyMu serializes the actual config writes + Xray restarts
	// across servers. There is only one live config file, so two
	// servers applying at once would overwrite each other's
	// config; the per-server locks alone cannot prevent that.
	applyMu sync.Mutex
	stopped bool
	stopCh  chan struct{}
	// inflight tracks applies currently running, inbound id ->
	// config_version they started on. "syncing" is never written
	// to the database (the sync_status CHECK only admits
	// pending/synced/failed): it is a transient, in-memory state,
	// and the list endpoint overlays it so the UI can show an apply
	// in progress. A merged run registers every inbound in its
	// batch, so all of them show syncing while it runs. If the
	// Master restarts mid-apply, nothing is left stuck in
	// "syncing" — the inbounds are still pending and the startup
	// scan picks them up.
	inflight map[int64]int64
}

// NewAutoApplier builds the applier; it does not start anything.
// Use Start to pick up inbounds that were already pending.
func NewAutoApplier(st store.Store, build func(ctx context.Context, id int64) ([]byte, *core.Inbound, bool, error), cfg AutoApplyConfig) *AutoApplier {
	debounce := cfg.Debounce
	if debounce <= 0 {
		debounce = time.Second
	}
	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	if cfg.MaxRetries == 0 {
		maxRetries = 3
	}
	delays := cfg.RetryDelays
	if len(delays) == 0 {
		delays = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}
	}
	probeTimeout := cfg.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = 10 * time.Second
	}
	a := &AutoApplier{
		store: st, build: build,
		enabled: cfg.Enabled, xrayBin: cfg.XrayBin, configDir: cfg.ConfigDir,
		statsAPIPort: cfg.StatsAPIPort,
		debounce:     debounce, maxRetries: maxRetries, retryDelays: delays,
		probeTimeout: probeTimeout,
		timers:       map[int64]*time.Timer{},
		locks:        map[int64]*sync.Mutex{},
		inflight:     map[int64]int64{},
		stopCh:       make(chan struct{}),
	}
	if cfg.Apply != nil {
		a.apply = cfg.Apply
	} else {
		a.apply = a.realApply
		a.useRealApply = true
	}
	return a
}

// State reports the applier's health for /api/v1/health: "enabled",
// "disabled", or "error: ..." when the xray binary is missing. A stub
// Apply (tests) skips the binary check.
func (a *AutoApplier) State() string {
	if !a.enabled {
		return "disabled"
	}
	if a.useRealApply {
		if _, err := exec.LookPath(a.xrayBin); err != nil {
			return fmt.Sprintf("error: xray binary %q not found", a.xrayBin)
		}
	}
	return "enabled"
}

// Start picks up inbounds left over by an earlier run — a restart
// must not strand them, and must not strand service either (ADR-004).
// Pending/syncing inbounds are applied as usual; synced and failed
// inbounds get an ensure-apply, which re-applies only if the live
// state drifted (Xray down, or live config != desired). Only call
// when enabled.
func (a *AutoApplier) Start(ctx context.Context) error {
	if !a.enabled {
		return nil
	}
	servers, err := a.store.ListServers(ctx)
	if err != nil {
		return err
	}
	for _, sv := range servers {
		// v0.2: remote servers are ensured by their Agents (hello →
		// Master sends the final state), never by the local
		// applier — it would write another server's config into
		// the local Xray.
		if !isLocalServer(&sv) {
			continue
		}
		inbounds, err := a.store.ListInboundsByServer(ctx, sv.ID)
		if err != nil {
			return err
		}
		for _, in := range inbounds {
			// Notify schedules an ensure run for every status (see
			// Notify): pending inbounds are applied, synced ones
			// are re-applied only if the live state drifted.
			a.Notify(in.ID)
		}
	}
	return nil
}

// IsApplying reports whether an apply is currently in flight for id.
// The list endpoint overlays "syncing" from this — the value is never
// persisted in the database.
func (a *AutoApplier) IsApplying(id int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.inflight[id]
	return ok
}

// Stop cancels pending debounce timers. In-flight applies finish; new
// triggers are ignored afterwards.
func (a *AutoApplier) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	a.stopped = true
	close(a.stopCh)
	for _, t := range a.timers {
		t.Stop()
	}
	a.timers = map[int64]*time.Timer{}
}

func (a *AutoApplier) lockFor(serverID int64) *sync.Mutex {
	a.mu.Lock()
	defer a.mu.Unlock()
	if l, ok := a.locks[serverID]; ok {
		return l
	}
	l := &sync.Mutex{}
	a.locks[serverID] = l
	return l
}

// Notify schedules an ensure-apply for the server that owns id after
// the debounce window, merging bursts: re-notifying resets the timer.
// The run is per server (ADR-008), so notifies for several inbounds
// of the same server collapse into one apply of the merged config.
// No-op when disabled or stopped, or when the inbound no longer
// exists. The run is an "ensure" (ADR-004): pending inbounds are
// applied, and synced ones are re-applied only if the live state
// drifted (Xray down or live config != merged desired) — so the
// startup scan can Notify every inbound and already-serving ones are
// skipped.
func (a *AutoApplier) Notify(id int64) {
	if !a.enabled {
		return
	}
	in, err := a.store.GetInboundByID(context.Background(), id)
	if err != nil || in == nil {
		// The inbound is gone (or the store is down): there is no
		// server to schedule an apply for.
		return
	}
	serverID := in.ServerID
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	if t, ok := a.timers[serverID]; ok {
		t.Stop()
	}
	a.timers[serverID] = time.AfterFunc(a.debounce, func() {
		a.mu.Lock()
		delete(a.timers, serverID)
		a.mu.Unlock()
		_ = a.run(id, false, nil, true)
	})
}

// XrayRunning reports whether the managed Xray process is alive (the
// pid file points at a live process). Used by the startup ensure and
// by /health (ADR-004).
func (a *AutoApplier) XrayRunning() bool {
	return xrayconf.NewProcessManager(a.xrayBin, a.configDir).IsRunning()
}

// liveConfig reads the live config.json, if any.
func (a *AutoApplier) liveConfig() ([]byte, error) {
	return os.ReadFile(filepath.Join(a.configDir, "config.json"))
}

// mergedOutcome is one inbound's part in a merged apply run: the
// config_version the run was built from, and whether the inbound is
// empty (disabled / zero active clients) — an empty inbound
// contributes no listener to the merged config but still ends synced
// with the empty: marker (ADR-003).
type mergedOutcome struct {
	id      int64
	version int64
	empty   bool
}

// buildMerged builds the merged live config for every inbound on one
// local server: each inbound's desired config (via the per-inbound
// build func) merged with xrayconf.MergeConfigs — the same merge the
// remote Agent uses, so the two paths cannot drift. An empty inbound
// (disabled / zero active clients) contributes no listener; when
// every inbound is empty the merged config is the canonical empty
// config (ADR-003). Any per-inbound build failure fails the whole
// batch: a merged config that silently drops an inbound would stop
// serving it without telling anyone — that is exactly the failure
// this change fixes — so the run fails loud and marks every inbound
// in the batch failed instead of writing a partial config.
func (a *AutoApplier) buildMerged(ctx context.Context, serverID int64) ([]byte, []mergedOutcome, error) {
	inbounds, err := a.store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		return nil, nil, err
	}
	outcomes := make([]mergedOutcome, 0, len(inbounds))
	var serving [][]byte
	for _, in := range inbounds {
		cfg, _, empty, err := a.build(ctx, in.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("inbound %d: %w", in.ID, err)
		}
		outcomes = append(outcomes, mergedOutcome{id: in.ID, version: in.ConfigVersion, empty: empty})
		if !empty {
			serving = append(serving, cfg)
		}
	}
	merged, err := xrayconf.MergeConfigs(serving, a.statsAPIPort)
	if err != nil {
		return nil, nil, err
	}
	return merged, outcomes, nil
}

// inSync reports whether the live Xray state already matches the
// merged desired config for the whole server: the live config file
// is byte-identical to the merged config and the Xray process is
// running. Any doubt (unbuildable desired config, missing live file,
// dead process) returns false so the caller re-applies instead of
// assuming.
func (a *AutoApplier) inSync(ctx context.Context, serverID int64) bool {
	cfg, _, err := a.buildMerged(ctx, serverID)
	if err != nil {
		return false
	}
	live, err := a.liveConfig()
	if err != nil {
		return false
	}
	if !bytes.Equal(live, cfg) {
		return false
	}
	return a.XrayRunning()
}

// ApplyNow applies id's server immediately (the manual /apply
// endpoint): the merged config for the whole server, not just this
// inbound — a manual apply must never leave a sibling inbound out
// of the live file. It cancels any pending debounce timer for the
// server so the operator does not wait for it, waits for an
// in-flight apply on the same server, and is a no-op success when
// every inbound on the server is already synced AND in sync (live
// config matches the merged desired config, Xray running). If a
// synced inbound drifted (e.g. Xray died), the manual apply revives
// it instead of reporting a hollow success. It works even when
// automatic triggers are disabled.
func (a *AutoApplier) ApplyNow(ctx context.Context, id int64, actor *int64) (version int64, status, detail string, err error) {
	in, err := a.store.GetInboundByID(ctx, id)
	if err != nil {
		return 0, "", "", err
	}
	a.mu.Lock()
	if t, ok := a.timers[in.ServerID]; ok {
		t.Stop()
		delete(a.timers, in.ServerID)
	}
	a.mu.Unlock()
	err = a.run(id, true, actor, true)
	in, rerr := a.store.GetInboundByID(ctx, id)
	if rerr != nil {
		return 0, "", "", rerr
	}
	return in.ConfigVersion, in.SyncStatus, in.SyncDetail, err
}

// run performs one apply attempt sequence for the server that owns
// triggerID. It is serialized per server by lockFor; manual=true is
// the /apply endpoint (same flow, recorded as actor "inbound.apply"
// instead of "inbound.auto_apply"). ensure=true (startup scan,
// manual apply, auto trigger) also runs when every inbound is
// already synced, but only actually applies when the live state
// drifted — see inSync. The version is never bumped here: a startup
// ensure re-applies the current versions, so restored inbounds keep
// their config_version and their synced status.
func (a *AutoApplier) run(triggerID int64, manual bool, actor *int64, ensure bool) error {
	origin := "auto"
	if manual {
		origin = "manual"
	}
	ctx := context.Background()
	trigger, err := a.store.GetInboundByID(ctx, triggerID)
	if err != nil {
		return err
	}
	serverID := trigger.ServerID
	lock := a.lockFor(serverID)
	lock.Lock()
	defer lock.Unlock()

	// Snapshot the batch: every inbound on this server, with the
	// version this run is built from. The merged apply is atomic
	// per server — one live file, one restart — so the outcome is
	// written back per inbound, each guarded by its own version.
	batch, err := a.store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		return err
	}
	versions := make(map[int64]int64, len(batch))
	allSynced := true
	for _, in := range batch {
		versions[in.ID] = in.ConfigVersion
		if in.SyncStatus != "synced" {
			allSynced = false
		}
	}
	if allSynced {
		if !ensure {
			return nil
		}
		// Startup / manual ensure: skip the apply when Xray is
		// already serving exactly the merged config — a restart
		// must not pointlessly restart Xray (ADR-004).
		if a.inSync(ctx, serverID) {
			log.Printf("auto-apply: server %d already in sync, skipping apply", serverID)
			return nil
		}
	}

	// Register the in-flight apply for every inbound in the batch
	// so the list endpoint can overlay "syncing" on all of them
	// (never written to the DB — see inflight). The per-server
	// lock already serializes runs; the version guard that
	// matters is the finishAll() CAS below.
	a.mu.Lock()
	for id, v := range versions {
		a.inflight[id] = v
	}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		for id := range versions {
			delete(a.inflight, id)
		}
		a.mu.Unlock()
	}()

	// Build the merged desired config. A disabled inbound, or an
	// enabled one with zero active clients, contributes no listener
	// (ADR-003) — a normal, applicable state, not a build failure.
	merged, outcomes, err := a.buildMerged(ctx, serverID)
	if err != nil {
		// No merged config can be built (e.g. unparseable
		// settings, duplicate port): retrying cannot fix it. Fail
		// fast, no retry — and fail the whole batch, never a
		// partial write.
		err = fmt.Errorf("%w: %w", ErrNoDesiredConfig, err)
		a.finishAll(ctx, outcomesFromBatch(batch), err, origin, actor)
		return err
	}

	var applyErr error
	for attempt := 0; ; attempt++ {
		// The live config is one file per server (merged):
		// serialize the actual write + Xray restart across
		// servers so two applies cannot overwrite each other's
		// config.
		a.applyMu.Lock()
		applyErr = a.apply(ctx, triggerID, merged)
		a.applyMu.Unlock()
		if applyErr == nil {
			break
		}
		if attempt >= a.maxRetries {
			break
		}
		if !a.sleepOrStop(a.retryDelay(attempt)) {
			break
		}
		// A newer write during the backoff supersedes this attempt:
		// stop retrying and let the fresh trigger own the new
		// version(s).
		if changed := a.versionsChanged(ctx, serverID, versions); len(changed) > 0 {
			for _, id := range changed {
				a.Notify(id)
			}
			return applyErr
		}
	}
	a.finishAll(ctx, outcomes, applyErr, origin, actor)
	return applyErr
}

// versionsChanged returns the batch inbounds whose config_version no
// longer matches the snapshot (a write landed mid-apply).
func (a *AutoApplier) versionsChanged(ctx context.Context, serverID int64, snapshot map[int64]int64) []int64 {
	cur, err := a.store.ListInboundsByServer(ctx, serverID)
	if err != nil {
		return nil
	}
	var changed []int64
	for _, in := range cur {
		if v, ok := snapshot[in.ID]; ok && v != in.ConfigVersion {
			changed = append(changed, in.ID)
		}
	}
	return changed
}

// outcomesFromBatch builds finish outcomes from a batch snapshot
// (used when the merged build itself failed, so no per-inbound
// empty flags are known — they do not matter for a failed write).
func outcomesFromBatch(batch []core.Inbound) []mergedOutcome {
	outcomes := make([]mergedOutcome, 0, len(batch))
	for _, in := range batch {
		outcomes = append(outcomes, mergedOutcome{id: in.ID, version: in.ConfigVersion})
	}
	return outcomes
}

// finishAll writes the merged apply outcome, one inbound at a time,
// each guarded by the version the run was built from: a newer write
// wins, and the new version is re-triggered instead of being
// mislabelled with this attempt's result. On success every inbound
// in the batch ends synced — serving ones with a clear detail, empty
// ones with the empty: marker (ADR-003). On failure every inbound in
// the batch ends failed with the reason: the merged apply is the only
// way any of them reaches its desired state, so a failed run must
// never leave one of them showing a synced it did not earn.
func (a *AutoApplier) finishAll(ctx context.Context, outcomes []mergedOutcome, applyErr error, origin string, actor *int64) {
	for _, o := range outcomes {
		status, detail := "synced", ""
		if applyErr != nil {
			status, detail = "failed", truncateDetail(applyErr.Error(), 500)
		} else if o.empty {
			// The apply succeeded, but this inbound contributes no
			// listener to the merged config: it is stopped because
			// it has no active clients (ADR-003). Record that in
			// sync_detail so a synced-but-stopped inbound is
			// distinguishable from a normally serving one — in
			// the UI and in the audit trail.
			detail = emptyAppliedDetail
		}
		ok, err := a.store.UpdateInboundSyncStatus(ctx, o.id, o.version, status, detail)
		if err != nil {
			log.Printf("auto-apply: write back inbound %d: %v", o.id, err)
			continue
		}
		if !ok {
			a.Notify(o.id)
			continue
		}
		// One log line per finished inbound, so the operator (and
		// the e2e script) can see that auto-apply actually ran,
		// without digging through the audit table.
		log.Printf("auto-apply: inbound %d config_version=%d %s (%s) %s", o.id, o.version, status, origin, detail)
		action := "inbound.auto_apply"
		if origin == "manual" {
			action = "inbound.apply"
		}
		_ = a.store.AppendAudit(ctx, &core.AuditLog{
			ActorUserID: actor, Action: action, Target: fmt.Sprintf("inbound:%d", o.id),
			Detail: fmt.Sprintf("config_version=%d sync_status=%s %s", o.version, status, detail),
		})
	}
}

func (a *AutoApplier) retryDelay(attempt int) time.Duration {
	if attempt < len(a.retryDelays) {
		return a.retryDelays[attempt]
	}
	return a.retryDelays[len(a.retryDelays)-1]
}

// sleepOrStop waits d unless the applier was stopped.
func (a *AutoApplier) sleepOrStop(d time.Duration) bool {
	select {
	case <-a.stopCh:
		return false
	case <-time.After(d):
		return true
	}
}

// realApply is the production apply: Manager.Apply (xray -test, backup,
// write, restart) then a TCP probe; on probe failure it rolls the config
// back and restarts Xray on the previous config, mirroring cmd/agent.
func (a *AutoApplier) realApply(_ context.Context, _ int64, cfg []byte) error {
	listeners, err := xrayconf.InboundListeners(cfg)
	if err != nil {
		return err
	}
	mgr := &xrayconf.Manager{ConfigDir: a.configDir, XrayBin: a.xrayBin}
	pm := xrayconf.NewProcessManager(a.xrayBin, a.configDir)
	if err := mgr.Apply(cfg, func() error { return pm.Restart() }); err != nil {
		// Apply already rolled the config file back; bring the process
		// back up on that old config (best effort).
		_ = pm.Restart()
		return err
	}
	if err := pm.ProbeListeners(listeners, a.probeTimeout); err != nil {
		detail := fmt.Sprintf("probe failed: %v", err)
		if rbErr := mgr.Rollback(); rbErr != nil {
			detail += fmt.Sprintf("; rollback failed: %v", rbErr)
		}
		if rerr := pm.Restart(); rerr != nil {
			detail += fmt.Sprintf("; restart on rolled-back config failed: %v", rerr)
		} else {
			detail += "; xray restarted on the previous config"
		}
		return fmt.Errorf("%s", detail)
	}
	return nil
}

func truncateDetail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
