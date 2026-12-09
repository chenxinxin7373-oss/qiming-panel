// Package api implements the HTTP layer: REST under /api/v1/ and
// subscriptions under /sub/, with different auth (ADR-001 §4).
// Admin routes and user routes use separate middleware by design.
package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/cert"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/hostmetrics"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/sub"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/telegram"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/warp"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xraystats"
)

// Server wires the store to HTTP handlers.
type Server struct {
	Store   store.Store
	Version string
	// loginLimiter throttles /api/v1/login; subLimiter throttles /sub/.
	loginLimiter *limiter
	subLimiter   *limiter
	// totpLimiter throttles the TOTP verify endpoints (enable /
	// disable / regenerate): a 6-digit code has only 10^6 values,
	// so guessing must stay slow (ADR-021).
	totpLimiter *limiter
	// sessionTTL is the login session lifetime (default
	// DefaultSessionTTL, 7 days); main sets it from
	// QIMING_SESSION_TTL. 0 means "default".
	sessionTTL time.Duration
	// totpKey seals TOTP secrets at rest (AES-256-GCM, ADR-021).
	// main sets the persistent key from <data-dir>/totp.key or
	// QIMING_TOTP_KEY; NewServer generates an ephemeral one so
	// tests (which never call the setter) still work — an
	// ephemeral key means enrolled authenticators break on
	// restart, so production must always set the persistent key.
	totpKey []byte
	// logMu guards logPending: in-flight remote log requests, by
	// request id, waiting for the Agent's "log_response" frame
	// (internal/api/logs.go, ADR-021).
	logMu      sync.Mutex
	logPending map[string]chan agentproto.LogResponse
	// syncer is the same-machine auto-applier (internal/api/sync.go).
	// Nil means auto-apply was never configured: Notify is a no-op and
	// only the manual /apply endpoint (which needs a syncer too) is
	// unavailable — handlers must check before calling it.
	syncer *AutoApplier
	// autoApplyNote is the health-report line for the applier
	// ("enabled" / "disabled" / "error: ..."), set by ConfigureAutoApply.
	autoApplyNote string
	// agentMu guards agentConns; agentSweeperStop stops the offline
	// sweeper goroutine (internal/api/agent.go, v0.2).
	agentMu          sync.Mutex
	agentConns       map[int64]*agentConn
	agentSweeperStop chan struct{}
	// scannerMu guards scannerStop and overLimitCut; scannerStop
	// stops the user-status scanner goroutine (internal/api/scanner.go,
	// v0.2 P0). overLimitCut remembers which users the scanner
	// currently has cut for over-limit, so the cut / recovery
	// transition is applied exactly once.
	scannerMu    sync.Mutex
	scannerStop  chan struct{}
	overLimitCut map[int64]bool
	// certHolder is the live-swappable ACME Manager (internal/api/cert.go,
	// v0.2). Nil when ACME is off. certFactory builds a Manager from a
	// config (set by main, which owns the store recorder); the admin API
	// uses it to swap the domain at runtime.
	certHolder   *cert.Holder
	certFactory  func(cert.Config) (*cert.Manager, error)
	certCacheDir string
	// xrayBin is the Master's configured xray-core binary (set by main
	// from -xray-bin / QIMING_XRAY_BIN). The simple-mode keypair
	// endpoint shells out to it for `xray x25519`; "" means "xray" on
	// PATH (xrayconf.GenerateRealityKeypair applies the same default).
	xrayBin string
	// xrayConfigDir is the local node's Xray config dir (set by main
	// from -xray-config-dir / QIMING_XRAY_CONFIG_DIR, default
	// <data-dir>/xray). The TLS certificate distribution writes the
	// panel-domain certificate to <xrayConfigDir>/certs/
	// (internal/api/tls.go, ADR-014 §4); "" means "not configured"
	// and a TLS desired build fails instead of writing nowhere.
	xrayConfigDir string
	// agentReleasesDir is where uploaded Agent release binaries live
	// (<dir>/<version>/qiming-agent-<os>-<arch>, v0.2 P2, ADR-017).
	// Set by main from -agent-releases-dir / QIMING_AGENT_RELEASES_DIR,
	// default <data-dir>/agent-releases. "" means "upgrades not
	// configured": release lookups fail closed.
	agentReleasesDir string
	// reservedPorts maps a port the Master process itself listens on
	// to a human-readable label ("面板 HTTPS 端口" etc.), set by main
	// from the configured listen addresses (-addr / QIMING_TLS_ADDR /
	// QIMING_ACME_HTTP_ADDR). Empty means "no reservations" (tests
	// and any deployment that never sets it). Inbound creation,
	// port-check and port suggestion all treat these as taken on the
	// local server only (internal/api/ports.go, ADR-011).
	reservedPorts map[int]string
	// secureCookies marks the session cookie Secure (only when the
	// Master itself serves HTTPS, i.e. ACME is on — main sets it).
	secureCookies bool
	// trafficMu guards trafficStop, trafficCfg, trafficPoller,
	// trafficLastErr and trafficLastPrune (internal/api/collector.go,
	// v0.2 P1). The collector polls the local Xray's stats API on a
	// ticker; remote servers' traffic arrives on their Agents'
	// heartbeats instead.
	trafficMu        sync.Mutex
	trafficStop      chan struct{}
	trafficCfg       TrafficCollectorConfig
	trafficPoller    *xraystats.Poller
	trafficLastErr   string
	trafficLastPrune time.Time
	// probeMu guards probeCfg and probeStop; probeRunMu serialises
	// ProbeOnce runs — the ticker and a manual POST /probe/run must
	// never interleave rows (internal/api/probe.go, v0.2 P1).
	probeMu    sync.Mutex
	probeStop  chan struct{}
	probeCfg   ProbeConfig
	probeRunMu sync.Mutex
	// hostSampler is this Master's own host-metrics sampler
	// (internal/hostmetrics, ADR-022): the local server row's
	// metrics are collected live at read time, like its Xray state,
	// never from the database. One sampler for the whole Server:
	// CPU% is a delta between Collect calls, so the sampler must
	// be shared by the probe summary, the servers list and the
	// prober instead of re-created per read.
	hostSampler *hostmetrics.Sampler
	// loopbackAddr is the Master's own listen address as a dial
	// target ("127.0.0.1:<panel-port>", ADR-022): the prober times
	// a TCP connect to it as the local server's loopback latency —
	// the local equivalent of a remote Agent's heartbeat RTT. ""
	// means "not configured" (tests, or an unparseable addr): the
	// local latency stays -1 and the page says 本地 without a
	// number. Set by main from the actual listen address.
	loopbackAddr string
	// warpClient is the WARP registration client (internal/api/warp.go,
	// v0.2 P2). Nil means "default client against Cloudflare's client
	// API"; main installs one from QIMING_WARP_API_BASE, tests inject
	// a mock. The field is only read by the warp handlers.
	warpClient *warp.Client
	// telegramMu guards telegramCancel / telegramBot / telegramRunning
	// / telegramUsername (internal/api/telegram.go, v0.2 P2): the
	// long-polling Bot API client. telegramAPIBase overrides the Bot
	// API root (tests / e2e point it at a mock server); "" means
	// https://api.telegram.org. telegramPollTimeout is the
	// getUpdates long-poll timeout (default 30s; the e2e script
	// shortens it via QIMING_TELEGRAM_POLL_TIMEOUT).
	telegramMu          sync.Mutex
	telegramCancel      context.CancelFunc
	telegramBot         *telegram.Bot
	telegramRunning     bool
	telegramUsername    string
	telegramAPIBase     string
	telegramPollTimeout time.Duration
}

// SetCertHolder installs the ACME holder (nil disables the cert API).
func (s *Server) SetCertHolder(h *cert.Holder) { s.certHolder = h }

// SetCertFactory installs the Manager factory used for live domain swaps.
func (s *Server) SetCertFactory(f func(cert.Config) (*cert.Manager, error)) {
	s.certFactory = f
}

// SetCertCacheDir records where certificates are cached (shown in status).
func (s *Server) SetCertCacheDir(dir string) { s.certCacheDir = dir }

// SetXrayBin records the Master's xray-core binary path (simple-mode
// REALITY keypair generation shells out to it).
func (s *Server) SetXrayBin(bin string) { s.xrayBin = bin }

// SetXrayConfigDir records the local node's Xray config dir (the
// live config.json and the certs/ distribution dir live there).
func (s *Server) SetXrayConfigDir(dir string) { s.xrayConfigDir = dir }

// SetAgentReleasesDir records where uploaded Agent release binaries
// live (internal/api/upgrade.go, ADR-017). "" disables upgrades.
func (s *Server) SetAgentReleasesDir(dir string) { s.agentReleasesDir = dir }

// SetReservedPorts records the Master's own listen ports (port ->
// label, e.g. 8443 -> "面板 HTTPS 端口"), from the configured listen
// addresses. Call once at startup from main; a nil/empty map means
// no reservations. See internal/api/ports.go (ADR-011).
func (s *Server) SetReservedPorts(ports map[int]string) { s.reservedPorts = ports }

// SetLoopbackProbeAddr records the Master's own listen address as
// the loopback probe target (ADR-022): the prober times a TCP
// connect to it as the local server's latency. addr is a listen
// address (":12889", "127.0.0.1:8443", "[::1]:443", or a bare
// port); it is normalised to 127.0.0.1:<port> — the dial is a
// loopback measurement, the configured host part is irrelevant.
// An unparseable addr leaves the target unset: the local latency
// stays -1 instead of probing a wrong address.
func (s *Server) SetLoopbackProbeAddr(addr string) {
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(addr)); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p >= 1 && p <= 65535 {
			s.loopbackAddr = fmt.Sprintf("127.0.0.1:%d", p)
		}
		return
	}
	if p, err := strconv.Atoi(strings.TrimSpace(addr)); err == nil && p >= 1 && p <= 65535 {
		s.loopbackAddr = fmt.Sprintf("127.0.0.1:%d", p)
	}
}

// SetSecureCookies makes the session cookie Secure (HTTPS only).
func (s *Server) SetSecureCookies(v bool) { s.secureCookies = v }

// SetSessionTTL sets the login session lifetime (0 = default 7d).
func (s *Server) SetSessionTTL(d time.Duration) { s.sessionTTL = d }

// sessionTTLOrDefault is the effective session lifetime.
func (s *Server) sessionTTLOrDefault() time.Duration {
	if s.sessionTTL > 0 {
		return s.sessionTTL
	}
	return DefaultSessionTTL
}

// SetTOTPKey installs the persistent TOTP encryption key (32 bytes).
// main loads it from <data-dir>/totp.key or QIMING_TOTP_KEY; a
// server that never gets one keeps the ephemeral key NewServer made.
func (s *Server) SetTOTPKey(key []byte) {
	if len(key) == 32 {
		s.totpKey = key
	}
}

// NewServer builds the API server. Version is the build version string.
func NewServer(st store.Store, version string) *Server {
	// Ephemeral TOTP key (see the totpKey field doc): replaced by
	// main with the persistent key. crypto/rand cannot fail in
	// practice; a nil key would fail closed in the handlers.
	ephemeralKey := make([]byte, 32)
	_, _ = rand.Read(ephemeralKey)
	return &Server{
		Store:         st,
		Version:       version,
		loginLimiter:  newLimiter(10, time.Minute),
		subLimiter:    newLimiter(60, time.Minute),
		totpLimiter:   newLimiter(10, time.Minute),
		totpKey:       ephemeralKey,
		logPending:    map[string]chan agentproto.LogResponse{},
		autoApplyNote: "disabled",
		agentConns:    map[int64]*agentConn{},
		overLimitCut:  map[int64]bool{},
		// WARP registration client (ADR-018): QIMING_WARP_API_BASE
		// overrides Cloudflare's client API (tests / e2e point it
		// at a mock server). main may override it with
		// SetWarpClient; a nil client means "default".
		warpClient: warp.NewClient(os.Getenv("QIMING_WARP_API_BASE")),
		// Telegram Bot API base (ADR-018): QIMING_TELEGRAM_API_BASE
		// overrides https://api.telegram.org (tests / e2e point it
		// at a mock server). "" means the real Bot API.
		telegramAPIBase: os.Getenv("QIMING_TELEGRAM_API_BASE"),
		// The prober's documented defaults (ADR-015): ConfigureProber
		// overrides them at boot; a test server that never configures
		// the prober still probes and reports with these.
		probeCfg: DefaultProbeConfig(),
		// The local host-metrics sampler (ADR-022): shared by the
		// probe summary, the servers list and the prober, so the
		// CPU delta always advances from the last read, whoever
		// made it.
		hostSampler: hostmetrics.NewSampler(),
	}
}

// ConfigureAutoApply installs the same-machine auto-applier. It does
// not start anything; call StartAutoApply after the store is ready.
// When cfg.Enabled is false only the manual /apply endpoint works.
func (s *Server) ConfigureAutoApply(cfg AutoApplyConfig) {
	s.syncer = NewAutoApplier(s.Store, s.desiredConfigForInbound, cfg)
	s.autoApplyNote = s.syncer.State()
}

// StartAutoApply picks up inbounds left pending by an earlier run.
// No-op when auto-apply was never configured.
func (s *Server) StartAutoApply() error {
	if s.syncer == nil {
		return nil
	}
	if err := s.syncer.Start(context.Background()); err != nil {
		return err
	}
	// Startup orphan-plan repair (ADR-036): a plan row can only
	// go missing under the API's nose (direct DB edit / stale
	// restore — plan deletion is 409-guarded while referenced),
	// so the boot scan fixes what the API could never create.
	// A failure here must never block the panel from starting.
	if fixed, err := repairOrphanPlanBindings(context.Background(), s.Store); err != nil {
		log.Printf("plan repair: startup orphan plan scan failed: %v", err)
	} else if len(fixed) > 0 {
		log.Printf("plan repair: fixed %d orphan plan binding(s) at startup", len(fixed))
	}
	return nil
}

// StopAutoApply cancels pending debounce timers (tests / shutdown).
func (s *Server) StopAutoApply() {
	if s.syncer != nil {
		s.syncer.Stop()
	}
}

// notifyApply schedules an apply for id after the debounce window —
// through the channel that owns the inbound's server. A local
// server's inbound goes to the same-machine auto-applier (v0.1);
// a remote server's inbound is pushed to its Agent over the
// WebSocket (v0.2, internal/api/agent.go). When the Agent is
// offline the push is a no-op and the Agent pulls the same state on
// its next heartbeat or reconnect — the inbound simply stays
// pending until the Agent reports. Nil-safe: with no syncer and no
// Agent channel configured it does nothing, so the existing write
// handlers keep working unchanged in tests that never configure it.
func (s *Server) notifyApply(id int64) {
	ctx := context.Background()
	in, err := s.Store.GetInboundByID(ctx, id)
	if err != nil || in == nil {
		if s.syncer != nil {
			s.syncer.Notify(id)
		}
		return
	}
	sv, err := s.Store.GetServerByID(ctx, in.ServerID)
	if isLocalServer(sv) {
		_ = err // a missing server row falls back to the local applier.
		if s.syncer != nil {
			s.syncer.Notify(id)
		}
		return
	}
	// Remote server: the local applier must never touch it (it
	// would write another server's config into the local Xray).
	// A build failure here only means the push is skipped — the
	// inbound stays pending for the operator to fix, exactly as a
	// failed local apply would.
	_ = s.agentNotifyInbound(id)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Handler returns the full mux: public health/version, /api/v1/ (session
// auth) and /sub/ (token auth, separate middleware).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/version", s.handleVersion)
	mux.Handle("POST /api/v1/login", s.loginLimiter.middleware(http.HandlerFunc(s.handleLogin)))
	mux.Handle("POST /api/v1/logout", s.AuthMiddleware(http.HandlerFunc(s.handleLogout)))
	// Certificate upload (ADR-032) is registered on the top mux, not
	// under the admin mux: its handler does its own dual auth
	// (admin session or global API Token) and must not be wrapped in
	// AuthMiddleware / RequireAdmin. The more specific pattern wins
	// over the /api/v1/admin/ subtree mount below.
	mux.HandleFunc("POST /api/v1/admin/certificates/upload", s.handleCertUpload)

	// Admin routes.
	admin := http.NewServeMux()
	admin.HandleFunc("GET /users", s.handleListUsers)
	admin.HandleFunc("GET /overview", s.handleOverview)
	admin.HandleFunc("POST /users", s.handleCreateUser)
	admin.HandleFunc("GET /users/{id}/clients", s.handleListUserClients)
	admin.HandleFunc("GET /users/{id}/subscriptions", s.handleListUserSubscriptions)
	admin.HandleFunc("GET /users/{id}/traffic", s.handleUserTraffic)
	admin.HandleFunc("GET /inbounds/{id}/traffic", s.handleInboundTraffic)
	admin.HandleFunc("GET /inbounds/{id}/nodes", s.handleListInboundNodes)
	admin.HandleFunc("GET /plans", s.handleListPlans)
	admin.HandleFunc("POST /plans", s.handleCreatePlan)
	admin.HandleFunc("GET /plans/{id}", s.handleGetPlan)
	// Subscription templates (v0.3, ADR-033).
	admin.HandleFunc("GET /sub-templates", s.handleListSubTemplates)
	admin.HandleFunc("POST /sub-templates", s.handleCreateSubTemplate)
	admin.HandleFunc("GET /sub-templates/{id}", s.handleGetSubTemplate)
	admin.HandleFunc("PATCH /sub-templates/{id}", s.handlePatchSubTemplate)
	admin.HandleFunc("DELETE /sub-templates/{id}", s.handleDeleteSubTemplate)
	admin.HandleFunc("POST /sub-templates/{id}/set-default", s.handleSetDefaultSubTemplate)
	admin.HandleFunc("PATCH /plans/{id}", s.handlePatchPlan)
	admin.HandleFunc("DELETE /plans/{id}", s.handleDeletePlan)
	admin.HandleFunc("GET /audit-logs", s.handleListAuditLogs)
	admin.HandleFunc("POST /backup", s.handleBackup)
	admin.HandleFunc("POST /restore", s.handleRestore)
	admin.HandleFunc("POST /inbounds/{id}/clone", s.handleCloneInbound)
	admin.HandleFunc("GET /inbounds", s.handleListInbounds)
	admin.HandleFunc("POST /inbounds", s.handleCreateInbound)
	admin.HandleFunc("POST /inbounds/simple", s.handleCreateSimpleInbound)
	admin.HandleFunc("GET /inbounds/port-check", s.handlePortCheck)
	admin.HandleFunc("GET /inbounds/suggest-port", s.handleSuggestPort)
	admin.HandleFunc("POST /inbounds/reorder", s.handleReorderInbounds)
	admin.HandleFunc("GET /inbounds/{id}/link", s.handleInboundLink)
	admin.HandleFunc("POST /inbounds/{id}/ping", s.handleInboundPing)
	admin.HandleFunc("GET /probe", s.handleProbeSummary)
	admin.HandleFunc("POST /probe/run", s.handleProbeRun)
	admin.HandleFunc("GET /probe/history", s.handleProbeHistory)
	admin.HandleFunc("POST /reality/keypair", s.handleGenerateRealityKeypair)
	admin.HandleFunc("POST /reality/probe", s.handleRealityProbe)
	admin.HandleFunc("GET /servers", s.handleListServers)
	admin.HandleFunc("POST /servers", s.handleRegisterServer)
	admin.HandleFunc("POST /servers/{id}/revoke", s.handleRevokeServerToken)
	admin.HandleFunc("DELETE /servers/{id}", s.handleDeleteServer)
	// Cross-server clone / move (v0.2 P2, ADR-017).
	admin.HandleFunc("POST /inbounds/{id}/move", s.handleMoveInbound)
	// Agent one-click upgrade (v0.2 P2, ADR-017): release hosting
	// (admin upload + list) and the per-server upgrade trigger.
	admin.HandleFunc("GET /agent/releases", s.handleListAgentReleases)
	admin.HandleFunc("POST /agent/releases", s.handleUploadAgentRelease)
	admin.HandleFunc("POST /servers/{id}/upgrade", s.handleUpgradeServer)
	admin.HandleFunc("GET /cert/status", s.handleCertStatus)
	admin.HandleFunc("POST /cert/domain", s.handleSetCertDomain)
	admin.HandleFunc("POST /cert/renew", s.handleCertRenew)
	// Certificate upload + API Token (v0.3, ADR-032).
	admin.HandleFunc("POST /certificates/{domain}/revert-to-acme", s.handleCertRevertToACME)
	admin.HandleFunc("GET /certificates/{domain}", s.handleGetCertificate)
	admin.HandleFunc("GET /api-token", s.handleGetAPIToken)
	admin.HandleFunc("POST /api-token", s.handleCreateAPIToken)
	admin.HandleFunc("POST /api-token/rotate", s.handleRotateAPIToken)
	admin.HandleFunc("DELETE /api-token", s.handleDeleteAPIToken)
	admin.HandleFunc("GET /inbounds/{id}/desired-config", s.handleDesiredConfig)
	admin.HandleFunc("POST /inbounds/{id}/sync-status", s.handleSyncStatus)
	admin.HandleFunc("POST /inbounds/{id}/apply", s.handleApplyInbound)
	// Routing / outbounds / forwarding chains (v0.2 P2, ADR-016).
	admin.HandleFunc("GET /servers/{id}/outbounds", s.handleListOutbounds)
	admin.HandleFunc("POST /servers/{id}/outbounds", s.handleCreateOutbound)
	admin.HandleFunc("PATCH /outbounds/{id}", s.handlePatchOutbound)
	admin.HandleFunc("DELETE /outbounds/{id}", s.handleDeleteOutbound)
	admin.HandleFunc("POST /servers/{id}/warp/register", s.handleWarpRegister)
	admin.HandleFunc("GET /servers/{id}/warp", s.handleWarpStatus)
	admin.HandleFunc("DELETE /servers/{id}/warp", s.handleWarpDelete)
	admin.HandleFunc("GET /telegram/status", s.handleTelegramStatus)
	admin.HandleFunc("POST /telegram/settings", s.handleTelegramSettings)
	admin.HandleFunc("POST /telegram/test", s.handleTelegramTest)
	admin.HandleFunc("POST /telegram/notify", s.handleTelegramNotify)
	// Telegram user binding (v0.3, ADR-035).
	admin.HandleFunc("POST /users/{id}/telegram/bind-code", s.handleTelegramBindCode)
	admin.HandleFunc("GET /users/{id}/telegram", s.handleTelegramBindingStatus)
	admin.HandleFunc("DELETE /users/{id}/telegram", s.handleTelegramUnbind)
	// TOTP two-factor auth + persistent sessions (v0.2, ADR-021).
	// The verify endpoints are rate-limited like login: a 6-digit
	// code must not be brute-forceable.
	admin.HandleFunc("GET /totp/status", s.handleTOTPStatus)
	admin.HandleFunc("POST /totp/setup", s.handleTOTPSetup)
	admin.Handle("POST /totp/enable", s.totpLimiter.middleware(http.HandlerFunc(s.handleTOTPEnable)))
	admin.Handle("POST /totp/disable", s.totpLimiter.middleware(http.HandlerFunc(s.handleTOTPDisable)))
	admin.Handle("POST /totp/recovery-codes", s.totpLimiter.middleware(http.HandlerFunc(s.handleTOTPRegenerateCodes)))
	admin.HandleFunc("GET /sessions", s.handleListSessions)
	admin.HandleFunc("DELETE /sessions/{id}", s.handleDeleteSession)
	admin.HandleFunc("POST /sessions/revoke-all", s.handleRevokeAllSessions)
	// Xray log viewer (v0.2, ADR-021): local logs from the Master's
	// own xray.log, remote logs over the Agent's WebSocket.
	admin.HandleFunc("GET /logs", s.handleXrayLogs)
	admin.HandleFunc("GET /servers/{id}/routing/rules", s.handleListRoutingRules)
	admin.HandleFunc("POST /servers/{id}/routing/rules", s.handleCreateRoutingRule)
	admin.HandleFunc("PATCH /routing/rules/{id}", s.handlePatchRoutingRule)
	admin.HandleFunc("DELETE /routing/rules/{id}", s.handleDeleteRoutingRule)
	admin.HandleFunc("POST /servers/{id}/routing/rules/reorder", s.handleReorderRoutingRules)
	admin.HandleFunc("POST /servers/{id}/routing/test", s.handleRouteTest)
	admin.HandleFunc("GET /servers/{id}/routing/canvas", s.handleRoutingCanvas)
	admin.HandleFunc("GET /servers/{id}/routing/reconciliation", s.handleRoutingReconciliation)
	admin.HandleFunc("GET /consistency", s.handleConsistencyCheck)
	admin.HandleFunc("POST /consistency/repair", s.handleConsistencyRepair)
	admin.HandleFunc("GET /servers/{id}/chains", s.handleListInboundChains)
	admin.HandleFunc("POST /inbounds/{id}/chain", s.handleSetInboundChain)
	admin.HandleFunc("DELETE /inbounds/{id}/chain", s.handleDeleteInboundChain)
	admin.HandleFunc("POST /users/{id}/clients", s.handleCreateClient)
	admin.HandleFunc("POST /users/{id}/subscriptions", s.handleIssueSubscription)
	admin.HandleFunc("POST /users/{id}/password", s.handleChangePassword)
	admin.HandleFunc("POST /users/{id}/reset-traffic", s.handleResetUserTraffic)
	admin.HandleFunc("POST /users/{id}/renew", s.handleRenewUser)
	admin.HandleFunc("GET /billing/settings", s.handleGetBillingSettings)
	admin.HandleFunc("POST /billing/settings", s.handleUpdateBillingSettings)
	admin.HandleFunc("POST /subscriptions/{id}/revoke", s.handleRevokeSubscription)
	admin.HandleFunc("POST /nodes/{id}/toggle", s.handleToggleNode)
	admin.HandleFunc("PATCH /users/{id}", s.handlePatchUser)
	admin.HandleFunc("PATCH /inbounds/{id}", s.handlePatchInbound)
	admin.HandleFunc("PATCH /nodes/{id}", s.handlePatchNode)
	admin.HandleFunc("DELETE /users/{id}", s.handleDeleteUser)
	admin.HandleFunc("DELETE /inbounds/{id}", s.handleDeleteInbound)
	mux.Handle("/api/v1/admin/", http.StripPrefix("/api/v1/admin",
		s.AuthMiddleware(RequireAdmin(admin))))

	// User routes — ownership enforced per resource (see middleware.go).
	// The pattern must live on this mux, not on a nested mux: a nested
	// mux only populates PathValue("id") after it matches, i.e. after
	// RequireOwnership has already run — so a nested registration made
	// every ordinary-user request 404. Registering here lets the mux
	// match first, then the middleware reads the id.
	mux.Handle("GET /api/v1/users/{id}",
		s.AuthMiddleware(RequireOwnership("id", http.HandlerFunc(s.handleGetUser))))

	// Subscription endpoints: token auth only, never session auth.
	mux.Handle("GET /sub/{token}", s.subLimiter.middleware(http.HandlerFunc(s.handleSubscription)))

	// Agent transport (v0.2, internal/api/agent.go): token auth, never
	// session auth. The Agent dials out to the Master; the Master
	// never opens a connection to an Agent.
	mux.HandleFunc("GET /api/v1/agent/ws", s.handleAgentWS)
	mux.HandleFunc("GET /api/v1/agent/pull", s.handleAgentPull)
	mux.HandleFunc("POST /api/v1/agent/heartbeat", s.handleAgentHeartbeat)
	mux.HandleFunc("POST /api/v1/agent/result", s.handleAgentResult)
	mux.HandleFunc("GET /api/v1/agent/download", s.handleAgentDownload)
	mux.HandleFunc("POST /api/v1/agent/upgrade-result", s.handleAgentUpgradeResult)

	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	status := "ok"
	if s.syncer != nil && s.syncer.enabled && s.autoApplyNote != "enabled" {
		// Auto-apply is on but cannot run (e.g. the xray binary is
		// missing): say so loudly instead of silently piling up
		// pending inbounds. Still HTTP 200 — health is a status
		// report, and load balancers / the e2e script treat any 2xx
		// as "the Master is up".
		status = "degraded"
	}
	resp := map[string]any{
		"status": status, "auto_apply": s.autoApplyNote,
	}
	if tls, domain := s.certStatusForHealth(); tls != "off" {
		resp["tls"] = tls
		resp["domain"] = domain
	} else {
		resp["tls"] = "off"
	}
	if s.syncer != nil {
		// ADR-004: report the Xray process state, and degrade when
		// an inbound should be served but Xray is down (the
		// restart-outage symptom) — even if the Master itself is
		// fine. Disabled / zero-client (empty:) inbounds are
		// stopped by design and do not count.
		if s.syncer.XrayRunning() {
			resp["xray"] = "running"
		} else {
			resp["xray"] = "stopped"
			if s.xrayDownWhileServing(r.Context()) {
				status = "degraded"
				resp["status"] = status
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// xrayDownWhileServing reports whether any inbound should currently
// be served (enabled, synced, non-empty desired state) while the
// managed Xray process is not running.
func (s *Server) xrayDownWhileServing(ctx context.Context) bool {
	if s.syncer == nil || s.syncer.XrayRunning() {
		return false
	}
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		return false
	}
	for _, sv := range servers {
		inbounds, err := s.Store.ListInboundsByServer(ctx, sv.ID)
		if err != nil {
			continue
		}
		for _, in := range inbounds {
			if in.Enabled && in.SyncStatus == "synced" && !strings.HasPrefix(in.SyncDetail, "empty:") {
				return true
			}
		}
	}
	return false
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"version": s.Version, "name": "qiming"})
}

// --- login ---
//
// Two-step login (v0.2, ADR-021): password first, then — when the
// account has TOTP enabled — the 6-digit authenticator code (or a
// one-time recovery code, in the same field). Every failure answers
// the same 401 "invalid credentials", whether the password was
// wrong, the TOTP code was wrong, or no code was given at all: the
// response never says which step failed. The frontend therefore
// always shows the (optional) TOTP field and lets the admin fill it
// when their account needs it, instead of the server signalling
// "password correct, now the code".
//
// A successful login writes a persistent session row (SQLite, not
// process memory) that survives a Master restart, and sets the
// HttpOnly session cookie for the configured lifetime (default 7d).

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	invalid := func() {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
	}
	u, err := s.Store.GetUserByUsername(r.Context(), req.Username)
	if err != nil || u == nil || !CheckPassword(u.PasswordHash, req.Password) {
		// Same response whether the user exists or the password is wrong.
		invalid()
		return
	}
	if u.Status != core.StatusActive {
		http.Error(w, "account disabled", http.StatusForbidden)
		return
	}
	if u.TOTPEnabled {
		usedRecovery, ok := s.verifySecondFactor(r.Context(), u, req.TOTPCode)
		if !ok {
			invalid()
			return
		}
		if usedRecovery {
			s.audit(r, "login.recovery_code", u.Username, "logged in with a one-time recovery code")
		}
	}
	token, err := NewSessionToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	ttl := s.sessionTTLOrDefault()
	ua := r.UserAgent()
	if len(ua) > 255 {
		ua = ua[:255]
	}
	sess := &core.Session{
		TokenHash: HashToken(token), UserID: u.ID, UserAgent: ua,
		ExpiresAt: time.Now().Add(ttl),
	}
	if err := s.Store.CreateSession(r.Context(), sess); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Expired rows are garbage: prune them opportunistically on
	// login so the sessions table does not grow forever. A prune
	// failure is not a login failure.
	_, _ = s.Store.DeleteExpiredSessions(r.Context(), time.Now())
	http.SetCookie(w, &http.Cookie{
		Name:     "qiming_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secureCookies, // true only when the Master serves HTTPS (ACME on).
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	})
	_ = s.Store.AppendAudit(r.Context(), &core.AuditLog{
		ActorUserID: &u.ID, Action: "login", Target: u.Username,
	})
	writeJSON(w, http.StatusOK, map[string]any{"user_id": u.ID, "username": u.Username, "role": u.Role})
}

// --- admin handlers (read-only in the v0.1 skeleton) ---

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Store.ListUsers(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// One aggregate query for the 30-day usage column (ADR-012):
	// the same window the scanner's quota check uses. The column
	// is folded (billable) traffic (ADR-025): the quota number,
	// not the raw byte count.
	used30d, _ := s.Store.SumBilledTrafficAllUsers(r.Context(), time.Now().AddDate(0, 0, -30))
	items := make([]userListItem, 0, len(users))
	for i := range users {
		items = append(items, userListItem{User: &users[i], Traffic30dBytes: used30d[users[i].ID]})
	}
	writeJSON(w, http.StatusOK, items)
}

// userListItem is a User plus its 30-day traffic total, for the users
// list (ADR-012). The total is up+down in the quota window.
type userListItem struct {
	*core.User
	Traffic30dBytes int64 `json:"traffic_30d_bytes"`
}

func (s *Server) handleListPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.Store.ListPlans(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, plans)
}

// inboundListItem is an Inbound plus its enabled-client count, for the
// inbound list (simple-mode rows show how many users are on each node
// without a second round-trip per row), plus its traffic (ADR-012):
// today, and the total over the retention window.
type inboundListItem struct {
	*core.Inbound
	ClientCount       int   `json:"client_count"`
	TrafficTodayBytes int64 `json:"traffic_today_bytes"`
	TrafficTotalBytes int64 `json:"traffic_total_bytes"`
}

func (s *Server) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	// ?server_id= selects the server (default 1, the local server).
	// v0.1 listed only the local server; v0.2 lists any server's
	// inbounds the same way.
	serverID := int64(1)
	if q := r.URL.Query().Get("server_id"); q != "" {
		if v, err := strconv.ParseInt(q, 10, 64); err == nil && v > 0 {
			serverID = v
		}
	}
	inbounds, err := s.Store.ListInboundsByServer(r.Context(), serverID)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// ?group= filters by group label (ADR-015): the empty value
	// means "ungrouped". The filter is exact, after trimming — the
	// probe page and the inbounds page both use it, and the
	// distinct values for the filter chips come from the rows
	// themselves (there is no groups table).
	if q := strings.TrimSpace(r.URL.Query().Get("group")); r.URL.Query().Has("group") {
		filtered := inbounds[:0]
		for _, in := range inbounds {
			if in.Group == q {
				filtered = append(filtered, in)
			}
		}
		inbounds = filtered
	}
	// "syncing" is transient: the applier tracks in-flight applies in
	// memory and this overlays it, so the UI sees an apply in progress
	// without the value ever being persisted (see AutoApplier).
	if s.syncer != nil {
		for i := range inbounds {
			if s.syncer.IsApplying(inbounds[i].ID) {
				inbounds[i].SyncStatus = "syncing"
			}
		}
	}
	items := make([]inboundListItem, 0, len(inbounds))
	today := todayStart()
	totalSince := time.Now().AddDate(0, 0, -s.trafficWindowDays())
	for i := range inbounds {
		count := 0
		if clients, err := s.Store.ListClientsByInbound(r.Context(), inbounds[i].ID); err == nil {
			for _, c := range clients {
				if c.Enabled {
					count++
				}
			}
		}
		item := inboundListItem{Inbound: &inbounds[i], ClientCount: count}
		if up, down, err := s.Store.SumInboundTraffic(r.Context(), inbounds[i].ID, today); err == nil {
			item.TrafficTodayBytes = up + down
		}
		if up, down, err := s.Store.SumInboundTraffic(r.Context(), inbounds[i].ID, totalSince); err == nil {
			item.TrafficTotalBytes = up + down
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, items)
}

// --- user handlers ---

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	// Ownership was already enforced by RequireOwnership("id").
	var id int64
	if _, err := fmt.Sscanf(r.PathValue("id"), "%d", &id); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

// --- subscription ---

// renderClashSubscription renders a Clash subscription for a user,
// choosing the template in this order (v0.3, ADR-033):
//
//  1. the template bound to the user's plan (plan.template_id),
//  2. the system default template (is_default),
//  3. the built-in renderer (sub.RenderClash) when neither exists.
//
// A bound or default template that fails to render is an error, not
// a silent fall back to the built-in renderer: falling back would
// make the admin believe the template was in effect while clients
// got something else. A missing template row (deleted out from
// under a plan — the API's 409 guard should prevent it) falls
// through to the next choice instead of failing the subscription.
func (s *Server) renderClashSubscription(ctx context.Context, u *core.User, nodes []sub.Node) (string, error) {
	var content string
	if u.PlanID != nil {
		if plan, err := s.Store.GetPlanByID(ctx, *u.PlanID); err == nil && plan != nil && plan.TemplateID != nil {
			if tpl, err := s.Store.GetSubTemplateByID(ctx, *plan.TemplateID); err == nil && tpl != nil {
				content = tpl.Content
			}
		}
	}
	if content == "" {
		if tpl, err := s.Store.GetDefaultSubTemplate(ctx); err == nil && tpl != nil {
			content = tpl.Content
		}
	}
	if content == "" {
		return sub.RenderClash(nodes)
	}
	return sub.RenderClashTemplated(nodes, content)
}

// handleSubscription serves /sub/{token}?client=clash|singbox|links|surge|loon|shadowrocket|stash|qx|surfboard|egern.
// Flow (doc §7): hash token -> load subscription -> load user, reject
// expired/disabled -> enforce the token's own limits (ADR-013) ->
// filter nodes by plan -> build intermediate model -> render. The
// renderer never sees the token or the user.
//
// Temporary subscriptions (v0.2 P1, ADR-013): an expired token and an
// exhausted token both answer 410 Gone — the token existed but is no
// longer usable. An unknown token still answers 404, so existence is
// never leaked. Expiry is checked before consuming, so an expired
// token never burns a use; the atomic consume (one UPDATE with the
// limit in the WHERE clause) is what enforces max_uses under
// concurrency. A hit counts once it is consumed, even if rendering
// below fails afterwards.
//
// Format selection: an explicit ?client= wins; with no parameter the
// User-Agent decides (sub.ResolveClient), and an unrecognised
// User-Agent gets the generic link list.
func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	subRec, err := s.Store.GetSubscriptionByTokenHash(r.Context(), HashToken(token))
	if err != nil || subRec == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), subRec.UserID)
	if err != nil || u == nil || u.Status != core.StatusActive || core.IsExpired(*u, time.Now()) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if subRec.ExpiresAt != nil && time.Now().After(*subRec.ExpiresAt) {
		http.Error(w, "subscription expired", http.StatusGone)
		return
	}
	ok, err := s.Store.ConsumeSubscription(r.Context(), subRec.ID, r.UserAgent())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "subscription exhausted", http.StatusGone)
		return
	}
	// Traffic quota: over-limit users get an empty subscription, not an
	// error (clients then show no nodes instead of a confusing 403).
	// Quota on folded bytes (ADR-025).
	billed, _ := s.Store.SumBilledTrafficByUser(r.Context(), u.ID, time.Now().AddDate(0, 0, -30))
	nodes, err := s.buildSubNodes(r.Context(), u)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if core.IsOverLimitBilled(*u, billed) {
		nodes = nil
	}
	client := sub.ResolveClient(r.URL.Query().Get("client"), r.UserAgent())
	switch client {
	case "singbox":
		out, err := sub.RenderSingBox(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(out)
	case "links":
		out, err := sub.RenderLinks(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(out))
	case "surge":
		out, err := sub.RenderSurge(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(out))
	case "loon":
		out, err := sub.RenderLoon(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(out))
	case "shadowrocket":
		out, err := sub.RenderShadowrocket(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(out))
	case "stash":
		out, err := sub.RenderStash(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write([]byte(out))
	case "qx":
		out, err := sub.RenderQX(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(out))
	case "surfboard":
		out, err := sub.RenderSurfboard(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(out))
	case "egern":
		out, err := sub.RenderEgern(nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write([]byte(out))
	default: // clash is the default
		out, err := s.renderClashSubscription(r.Context(), u, nodes)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write([]byte(out))
	}
}

// buildSubNodes assembles the intermediate model from the user's clients
// + inbounds. The inbound is the single source of truth (doc §4).
func (s *Server) buildSubNodes(ctx context.Context, u *core.User) ([]sub.Node, error) {
	clients, err := s.Store.ListClientsByUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	nodes, err := s.Store.ListNodesForUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	nameByInbound := map[int64]string{}
	for _, n := range nodes {
		nameByInbound[n.InboundID] = n.Name
	}
	var out []sub.Node
	// sortByInbound parallels out: the inbound sort of each node,
	// for the display-order sort at the end (ADR-023).
	var sortByInbound []int
	for _, c := range clients {
		if !c.Enabled {
			continue
		}
		in, err := s.Store.GetInboundByID(ctx, c.InboundID)
		if err != nil || in == nil || !in.Enabled {
			continue
		}
		switch in.Protocol {
		case "vless", "trojan", "shadowsocks", "vmess", "hysteria2", "tuic", "socks5":
		default:
			continue
		}
		var settings struct {
			Method   string `json:"method"`
			Password string `json:"password"`
			// Security is the VMess cipher (top-level in the stored
			// template, ADR-014 §2).
			Security string `json:"security"`
			Clients  []struct {
				ID   string `json:"id"`
				Flow string `json:"flow"`
			} `json:"clients"`
		}
		var stream struct {
			Network  string `json:"network"`
			Security string `json:"security"`
			Reality  struct {
				Dest        string   `json:"dest"`
				ServerNames []string `json:"serverNames"`
				PublicKey   string   `json:"publicKey"`
				ShortID     string   `json:"shortId"`
				Fingerprint string   `json:"fingerprint"`
				// SpiderX is the optional REALITY spider path
				// (realitySettings.spiderX, ADR-023); "" = unset.
				SpiderX string `json:"spiderX"`
			} `json:"realitySettings"`
			WS struct {
				Path    string `json:"path"`
				Host    string `json:"host"`
				Headers struct {
					Host string `json:"Host"`
				} `json:"headers"`
			} `json:"wsSettings"`
			GRPC struct {
				ServiceName string `json:"serviceName"`
			} `json:"grpcSettings"`
			XHTTP struct {
				Path    string `json:"path"`
				Mode    string `json:"mode"`
				Host    string `json:"host"`
				Headers struct {
					Host string `json:"Host"`
				} `json:"headers"`
			} `json:"xhttpSettings"`
			TLS struct {
				ServerName string `json:"serverName"`
			} `json:"tlsSettings"`
		}
		if err := json.Unmarshal([]byte(in.Settings), &settings); err != nil {
			continue
		}
		if err := json.Unmarshal([]byte(in.StreamSettings), &stream); err != nil {
			continue
		}
		sni := ""
		if len(stream.Reality.ServerNames) > 0 {
			sni = stream.Reality.ServerNames[0]
		}
		name := nameByInbound[in.ID]
		if name == "" {
			name = fmt.Sprintf("qiming-%d", in.Port)
		}
		// The server address comes from servers.address (migration 003).
		// Name is only a display label; DialAddress keeps the legacy
		// fallback for rows whose address was never backfilled.
		address := ""
		if sv, err := s.Store.GetServerByID(ctx, in.ServerID); err == nil && sv != nil {
			address = sv.DialAddress()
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
			Name:            name,
			Address:         address,
			Port:            in.Port,
			Protocol:        in.Protocol,
			Network:         network,
			Security:        stream.Security,
			SNI:             sni,
			PublicKey:       stream.Reality.PublicKey,
			ShortID:         stream.Reality.ShortID,
			SpiderX:         stream.Reality.SpiderX,
			Fingerprint:     stream.Reality.Fingerprint,
			WSPath:          stream.WS.Path,
			WSHost:          wsHost,
			GRPCServiceName: stream.GRPC.ServiceName,
			XHTTPPath:       stream.XHTTP.Path,
			XHTTPMode:       stream.XHTTP.Mode,
			XHTTPHost:       xhttpHost,
		}
		// The credential depends on the protocol (ADR-009, ADR-014):
		// uuid for VLESS / VMess (VMess + the cipher from stored
		// settings), password for Trojan / Shadowsocks / Hysteria2,
		// uuid + password for TUIC. An SS2022 key is ensured (never
		// regenerated when valid) so the subscription and the live
		// config agree. The SNI for a TLS inbound is the panel
		// domain (an empty stored serverName means the panel domain).
		switch in.Protocol {
		case "vless":
			node.UUID = c.UUID
			// The Vision flow only runs over TCP+REALITY (ADR-019).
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
			password, err := s.ensureClientPassword(ctx, &c)
			if err != nil {
				return nil, err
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
			password, err := s.ensureClientPassword(ctx, &c)
			if err != nil {
				return nil, err
			}
			node.Password = password
			node.Network = "udp"
			node.SNI = stream.TLS.ServerName
			if node.SNI == "" {
				node.SNI = s.panelTLSDomain()
			}
		case "tuic":
			// Dormant until the TUIC sidecar lands (ADR-014 §5):
			// no TUIC inbound can exist yet, so this branch never
			// runs — it is here so the subscription half is complete
			// the day creation opens.
			password, err := s.ensureClientPassword(ctx, &c)
			if err != nil {
				return nil, err
			}
			node.UUID = c.UUID
			node.Password = password
			node.Network = "udp"
			node.SNI = stream.TLS.ServerName
			if node.SNI == "" {
				node.SNI = s.panelTLSDomain()
			}
		case "shadowsocks":
			node.Method = settings.Method
			if xrayconf.IsSS2022Method(settings.Method) {
				key, err := s.ensureSS2022ClientKey(ctx, &c, settings.Method)
				if err != nil {
					return nil, err
				}
				// SIP022 §3.1.4 / Xray shadowsocks_2022 (verified
				// against 26.11.9 source): a multi-user client sends
				// Salt + EIH + header, and the EIH is the user-key
				// hash encrypted under the SERVER key — so the client
				// needs both keys, colon-joined, master first and
				// user last (WriteTCPRequest builds the EIH chain
				// from pskList[:-1] and the session key from
				// pskList[-1]). A bare user key makes the server
				// reject the handshake ("invalid request").
				node.Password = settings.Password + ":" + key
			} else {
				password, err := s.ensureClientPassword(ctx, &c)
				if err != nil {
					return nil, err
				}
				node.Password = password
			}
		case "socks5":
			password, err := s.ensureClientPassword(ctx, &c)
			if err != nil {
				return nil, err
			}
			node.Password = password
			if u, err := s.Store.GetUserByID(ctx, c.UserID); err == nil && u != nil {
				node.Username = u.Username
			}
		}
		out = append(out, node)
		sortByInbound = append(sortByInbound, in.Sort)
	}
	// Subscription order follows the inbound display order (sort,
	// id) — ADR-023: the loop above walks the user's clients in
	// grant order, which is not the order the admin arranged. A
	// stable sort by the inbound's sort keeps equal-sort rows in
	// grant order.
	sort.SliceStable(out, func(i, j int) bool { return sortByInbound[i] < sortByInbound[j] })
	return out, nil
}
