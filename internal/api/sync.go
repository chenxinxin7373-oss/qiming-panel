// Auto-apply: the same-machine Master applies pending inbounds to the
// local Xray itself (architecture doc §4 — "everything that happens on
// a timer" lives in one scheduler, not scattered across handlers).
//
// Flow per inbound, reusing the existing pieces instead of a second
// implementation: desiredConfigForInbound builds the desired config
// (clients merged in) → xray -test → Manager.Apply (backup → write →
// ProcessManager restart → TCP probe) → the result is written back with
// a version-guarded CAS, so a slow apply can never mark a newer pending
// version as synced. A disabled inbound, or an enabled inbound with
// zero active clients, has the empty config as its desired state
// (ADR-003): no listeners, so Xray actually stops serving it — v0.1's
// live config holds a single inbound.
//
// Rules:
//   - Trigger: any write that marks an inbound pending (create/patch/
//     disable inbound, grant/disable client, disable user, node toggle)
//     calls Server.notifyApply, which debounces per inbound (default 1s):
//     several writes in one burst apply once, at the newest version.
//   - Startup: Start() ensures every inbound, not just pending ones
//     (ADR-004). A restart must restore service: a synced inbound
//     whose Xray process died (or whose live config drifted) is
//     re-applied at its current version — no version bump, no
//     pending flicker. An inbound already in sync (live config
//     byte-identical to desired, Xray running) is skipped, so a
//     restart does not pointlessly restart Xray.
//   - Retry: a failed apply retries up to MaxRetries times with growing
//     backoff, then stops at failed with the error in sync_detail. No
//     infinite restart loop. A build failure (e.g. unparseable settings
//     or an unsupported protocol) is not retried — retrying cannot fix
//     it. Zero active clients is NOT a build failure: it applies the
//     empty config through the normal flow (ADR-003).
//   - Concurrency: one apply per inbound at a time (per-inbound lock);
//     the manual /apply endpoint waits on the same lock.
//   - Staleness: the apply captures config_version at start; if a write
//     bumps the version mid-apply, the completion write is skipped (CAS
//     mismatch) and the new version is re-triggered instead.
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
	Enabled      bool
	XrayBin      string
	ConfigDir    string
	Debounce     time.Duration
	MaxRetries   int
	RetryDelays  []time.Duration
	ProbeTimeout time.Duration
	// Apply runs one apply of cfg for inbound id. The real implementation
	// is realApply; tests inject a stub that records calls.
	Apply func(ctx context.Context, inboundID int64, cfg []byte) error
}

// AutoApplier debounces, serializes and retries applies per inbound.
type AutoApplier struct {
	store        store.Store
	build        func(ctx context.Context, id int64) ([]byte, *core.Inbound, bool, error)
	enabled      bool
	xrayBin      string
	configDir    string
	debounce     time.Duration
	maxRetries   int
	retryDelays  []time.Duration
	probeTimeout time.Duration
	apply        func(ctx context.Context, inboundID int64, cfg []byte) error
	// useRealApply tracks whether apply is realApply: func values cannot
	// be compared in Go, so State() cannot test apply == realApply.
	useRealApply bool

	mu      sync.Mutex
	timers  map[int64]*time.Timer
	locks   map[int64]*sync.Mutex
	// applyMu serializes the actual config writes + Xray restarts
	// across inbounds. v0.1's live config is one file holding a
	// single inbound (ADR-002), so two inbounds applying at once
	// would overwrite each other's config; the per-inbound locks
	// alone cannot prevent that.
	applyMu sync.Mutex
	stopped bool
	stopCh  chan struct{}
	// inflight tracks applies currently running, id -> config_version
	// they started on. "syncing" is never written to the database (the
	// sync_status CHECK only admits pending/synced/failed): it is a
	// transient, in-memory state, and the list endpoint overlays it so
	// the UI can show an apply in progress. If the Master restarts
	// mid-apply, nothing is left stuck in "syncing" — the inbound is
	// still pending and the startup scan picks it up.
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
		debounce: debounce, maxRetries: maxRetries, retryDelays: delays,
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

func (a *AutoApplier) lockFor(id int64) *sync.Mutex {
	a.mu.Lock()
	defer a.mu.Unlock()
	if l, ok := a.locks[id]; ok {
		return l
	}
	l := &sync.Mutex{}
	a.locks[id] = l
	return l
}

// Notify schedules an ensure-apply for id after the debounce window,
// merging bursts: re-notifying resets the timer. No-op when disabled
// or stopped. The run is an "ensure" (ADR-004): a pending inbound is
// applied, and a synced one is re-applied only if the live state
// drifted (Xray down or live config != desired) — so the startup scan
// can Notify every inbound and already-serving ones are skipped.
func (a *AutoApplier) Notify(id int64) {
	if !a.enabled {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	if t, ok := a.timers[id]; ok {
		t.Stop()
	}
	a.timers[id] = time.AfterFunc(a.debounce, func() {
		a.mu.Lock()
		delete(a.timers, id)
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

// inSync reports whether the live Xray state already matches the
// desired config for id: the live config file is byte-identical to
// the desired config and the Xray process is running. Any doubt
// (unbuildable desired config, missing live file, dead process)
// returns false so the caller re-applies instead of assuming.
func (a *AutoApplier) inSync(ctx context.Context, id int64) bool {
	cfg, _, _, err := a.build(ctx, id)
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

// ApplyNow applies id immediately (the manual /apply endpoint). It
// cancels any pending debounce timer so the operator does not wait for
// it, waits for an in-flight apply on the same inbound, and is a
// no-op success when the inbound is already synced AND in sync
// (live config matches desired, Xray running). If a synced inbound
// drifted (e.g. Xray died), the manual apply revives it instead of
// reporting a hollow success. It works even when automatic triggers
// are disabled.
func (a *AutoApplier) ApplyNow(ctx context.Context, id int64, actor *int64) (version int64, status, detail string, err error) {
	a.mu.Lock()
	if t, ok := a.timers[id]; ok {
		t.Stop()
		delete(a.timers, id)
	}
	a.mu.Unlock()
	err = a.run(id, true, actor, true)
	in, rerr := a.store.GetInboundByID(ctx, id)
	if rerr != nil {
		return 0, "", "", rerr
	}
	return in.ConfigVersion, in.SyncStatus, in.SyncDetail, err
}

// run performs one apply attempt sequence for id. It is serialized per
// inbound by lockFor; manual=true is the /apply endpoint (same flow,
// recorded as actor "inbound.apply" instead of "inbound.auto_apply").
// ensure=true (startup scan, manual apply) also runs for a synced
// inbound, but only actually applies when the live state drifted —
// see inSync. The version is never bumped here: a startup ensure
// re-applies the current version, so a restored inbound keeps its
// config_version and its synced status.
func (a *AutoApplier) run(id int64, manual bool, actor *int64, ensure bool) error {
	origin := "auto"
	if manual {
		origin = "manual"
	}
	lock := a.lockFor(id)
	lock.Lock()
	defer lock.Unlock()
	ctx := context.Background()

	in, err := a.store.GetInboundByID(ctx, id)
	if err != nil {
		return err
	}
	if in.SyncStatus == "synced" {
		if !ensure {
			return nil
		}
		// Startup / manual ensure: skip the apply when Xray is
		// already serving exactly this config — a restart must
		// not pointlessly restart Xray (ADR-004).
		if a.inSync(ctx, id) {
			log.Printf("auto-apply: inbound %d already in sync at config_version=%d, skipping apply", id, in.ConfigVersion)
			return nil
		}
	}
	version := in.ConfigVersion

	// Register the in-flight apply so the list endpoint can overlay
	// "syncing" (it is never written to the DB — see inflight). The
	// per-inbound lock already serializes runs; the version guard that
	// matters is the finish() CAS below.
	a.mu.Lock()
	a.inflight[id] = version
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.inflight, id)
		a.mu.Unlock()
	}()

	// Build the desired config. A disabled inbound, or an enabled one
	// with zero active clients, builds the empty config (ADR-003) —
	// a normal, applicable state, not a build failure.
	var cfg []byte
	var empty bool
	cfg, _, empty, err = a.build(ctx, id)
	if err != nil {
		// No desired config can be built (e.g. unparseable settings):
		// retrying cannot fix it. Fail fast, no retry.
		err = fmt.Errorf("%w: %w", ErrNoDesiredConfig, err)
		a.finish(ctx, id, version, err, origin, actor, false)
		return err
	}

	var applyErr error
	for attempt := 0; ; attempt++ {
		// The live config is one file (single-inbound assumption):
		// serialize the actual write + Xray restart across inbounds
		// so two applies cannot overwrite each other's config.
		a.applyMu.Lock()
		applyErr = a.apply(ctx, id, cfg)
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
		// A newer write during the backoff supersedes this attempt: stop
		// retrying and let the fresh trigger own the new version.
		cur, err := a.store.GetInboundByID(ctx, id)
		if err != nil || cur.ConfigVersion != version {
			a.Notify(id)
			return applyErr
		}
	}
	a.finish(ctx, id, version, applyErr, origin, actor, empty)
	return applyErr
}

// finish writes the apply outcome, guarded by the captured version: a
// newer write wins, and the new version is re-triggered instead of
// being mislabelled with this attempt's result.
func (a *AutoApplier) finish(ctx context.Context, id, version int64, applyErr error, origin string, actor *int64, empty bool) {
	status, detail := "synced", ""
	if applyErr != nil {
		status, detail = "failed", truncateDetail(applyErr.Error(), 500)
	} else if empty {
		// The apply succeeded, but the live config is empty: the
		// inbound is stopped because it has no active clients
		// (ADR-003). Record that in sync_detail so a synced-but-
		// stopped inbound is distinguishable from a normally
		// serving one — in the UI and in the audit trail.
		detail = emptyAppliedDetail
	}
	ok, err := a.store.UpdateInboundSyncStatus(ctx, id, version, status, detail)
	if err != nil {
		log.Printf("auto-apply: write back inbound %d: %v", id, err)
		return
	}
	if !ok {
		a.Notify(id)
		return
	}
	// One log line per finished apply, so the operator (and the e2e
	// script) can see that auto-apply actually ran, without digging
	// through the audit table.
	log.Printf("auto-apply: inbound %d config_version=%d %s (%s) %s", id, version, status, origin, detail)
	action := "inbound.auto_apply"
	if origin == "manual" {
		action = "inbound.apply"
	}
	_ = a.store.AppendAudit(ctx, &core.AuditLog{
		ActorUserID: actor, Action: action, Target: fmt.Sprintf("inbound:%d", id),
		Detail: fmt.Sprintf("config_version=%d sync_status=%s %s", version, status, detail),
	})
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
	ports, err := xrayconf.InboundPorts(cfg)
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
	if err := pm.Probe(ports, a.probeTimeout); err != nil {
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
