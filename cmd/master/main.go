// Command qiming is the Master entrypoint (build product: qiming).
// It serves the embedded React UI, the REST API under /api/v1/ and
// subscriptions under /sub/. Default port 12889 (configurable).
package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/api"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/cert"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/totp"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/warp"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
	webassets "github.com/chenxinxin7373-oss/qiming-panel/web"
)

var version = "v0.2.0-dev"

func main() {
	addr := flag.String("addr", ":12889", "listen address, e.g. :12889")
	dataDir := flag.String("data-dir", "./data", "data directory (SQLite file, xray config, backups)")
	dbDSN := flag.String("db", "", "SQLite DSN (default: <data-dir>/qiming.db)")
	xrayBin := flag.String("xray-bin", "xray", "path to the xray-core binary")
	xrayConfigDir := flag.String("xray-config-dir", "", "directory holding the live xray config.json (default: <data-dir>/xray)")
	agentReleasesDir := flag.String("agent-releases-dir", "", "directory holding uploaded Agent release binaries (default: <data-dir>/agent-releases)")
	flag.Parse()

	if v := os.Getenv("QIMING_ADDR"); v != "" && *addr == ":12889" {
		*addr = v
	}
	if v := os.Getenv("QIMING_DATA_DIR"); v != "" && *dataDir == "./data" {
		*dataDir = v
	}
	if v := os.Getenv("QIMING_XRAY_BIN"); v != "" && *xrayBin == "xray" {
		*xrayBin = v
	}
	// Agent releases (v0.2 P2, ADR-017): QIMING_AGENT_RELEASES_DIR
	// overrides the flag; the default is <data-dir>/agent-releases.
	releasesDir := *agentReleasesDir
	if releasesDir == "" {
		if v := os.Getenv("QIMING_AGENT_RELEASES_DIR"); v != "" {
			releasesDir = v
		} else {
			releasesDir = filepath.Join(*dataDir, "agent-releases")
		}
	}
	configDir := *xrayConfigDir
	if configDir == "" {
		if v := os.Getenv("QIMING_XRAY_CONFIG_DIR"); v != "" {
			configDir = v
		} else {
			configDir = filepath.Join(*dataDir, "xray")
		}
	}
	// QIMING_AUTO_APPLY=false turns off the automatic triggers; the
	// manual POST /inbounds/{id}/apply endpoint keeps working.
	autoApply := true
	if v := os.Getenv("QIMING_AUTO_APPLY"); v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "false", "0", "no", "off":
			autoApply = false
		case "true", "1", "yes", "on":
			autoApply = true
		default:
			log.Printf("warning: invalid QIMING_AUTO_APPLY %q, treating as true", v)
		}
	}

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	dsn := *dbDSN
	if dsn == "" {
		dsn = filepath.Join(*dataDir, "qiming.db")
	}
	st, err := store.OpenSQLite(dsn)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	if err := ensureLocalServer(st); err != nil {
		log.Fatalf("ensure local server: %v", err)
	}
	if err := ensureAdmin(st); err != nil {
		log.Fatalf("ensure admin: %v", err)
	}

	// v0.2 (ADR-009): clients created before migration 007 have no
	// password credential. Backfill them at startup so Trojan /
	// Shadowsocks inbounds always have complete credential bundles;
	// a failure here is not fatal — the lazy ensure in the
	// desired-config / subscription builders covers the rest.
	if n, err := api.BackfillClientPasswords(context.Background(), st); err != nil {
		log.Printf("warning: backfill client passwords: %v (%d done)", err, n)
	} else if n > 0 {
		log.Printf("backfilled passwords for %d pre-007 client(s)", n)
	}

	apiSrv := api.NewServer(st, version)
	apiSrv.SetXrayBin(*xrayBin)
	// Session lifetime (v0.2, ADR-021): QIMING_SESSION_TTL is a Go
	// duration (default 7 days / 168h, the MMW X default). Sessions
	// are SQLite rows now, so the value only decides expiry — a
	// restart no longer logs anyone out.
	sessionTTL := api.DefaultSessionTTL
	if v := os.Getenv("QIMING_SESSION_TTL"); v != "" {
		if d, err := time.ParseDuration(strings.TrimSpace(v)); err != nil || d <= 0 {
			log.Printf("warning: invalid QIMING_SESSION_TTL %q, using %s", v, sessionTTL)
		} else {
			sessionTTL = d
		}
	}
	apiSrv.SetSessionTTL(sessionTTL)
	// TOTP encryption key (v0.2, ADR-021): QIMING_TOTP_KEY (base64,
	// 32 bytes) wins; otherwise <data-dir>/totp.key, auto-generated
	// 0600 on first boot. The key seals enrolled TOTP secrets — a
	// lost key means re-enrolment, so back it up with the database.
	totpKey, err := totp.ParseKey(os.Getenv("QIMING_TOTP_KEY"))
	if err != nil {
		log.Fatalf("TOTP key: %v", err)
	}
	if totpKey == nil {
		totpKey, err = totp.LoadOrCreateKey(filepath.Join(*dataDir, "totp.key"))
		if err != nil {
			log.Fatalf("TOTP key: %v", err)
		}
	}
	apiSrv.SetTOTPKey(totpKey)
	apiSrv.SetAgentReleasesDir(releasesDir)
	// The directory Xray's live config lives in — the api server
	// needs it to write the exported panel-domain certificate files
	// (certs/<domain>.crt/.key, ADR-014 §4) that local TLS inbounds
	// reference by absolute path.
	apiSrv.SetXrayConfigDir(configDir)
	// Xray stats API port (v0.2 P1, ADR-012): the localhost port the
	// merged live config's dokodemo-door "api" inbound listens on.
	// QIMING_STATS_API_PORT overrides the default 10085; the same
	// value feeds the local collector below.
	statsAPIPort := xrayconf.DefaultStatsAPIPort
	if v := os.Getenv("QIMING_STATS_API_PORT"); v != "" {
		if p, err := strconv.Atoi(strings.TrimSpace(v)); err != nil || p < 1 || p > 65535 {
			log.Printf("warning: invalid QIMING_STATS_API_PORT %q, using %d", v, statsAPIPort)
		} else {
			statsAPIPort = p
		}
	}
	apiSrv.ConfigureAutoApply(api.AutoApplyConfig{
		Enabled: autoApply, XrayBin: *xrayBin, ConfigDir: configDir,
		StatsAPIPort: statsAPIPort,
	})
	apiSrv.StartAgentSweeper(0) // v0.2: mark silent remote Agents offline.
	defer apiSrv.StopAgentSweeper()

	// Traffic collector (v0.2 P1, ADR-012): polls the local Xray's
	// stats API and records the deltas. QIMING_STATS_ENABLED=false
	// disables collection (and pruning); QIMING_STATS_INTERVAL is a
	// Go duration (default 60s); QIMING_TRAFFIC_RETENTION_DAYS is
	// how long daily rows are kept (default 90).
	statsEnabled := envBool("QIMING_STATS_ENABLED", true)
	statsInterval := time.Minute
	if v := os.Getenv("QIMING_STATS_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			log.Printf("warning: invalid QIMING_STATS_INTERVAL %q, using 1m", v)
		} else {
			statsInterval = d
		}
	}
	retentionDays := 90
	if v := os.Getenv("QIMING_TRAFFIC_RETENTION_DAYS"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err != nil || n < 1 {
			log.Printf("warning: invalid QIMING_TRAFFIC_RETENTION_DAYS %q, using 90", v)
		} else {
			retentionDays = n
		}
	}
	apiSrv.ConfigureTrafficCollector(api.TrafficCollectorConfig{
		Enabled:  statsEnabled,
		APIAddr:  fmt.Sprintf("127.0.0.1:%d", statsAPIPort),
		Interval: statsInterval, RetentionDays: retentionDays,
	})
	apiSrv.StartTrafficCollector()
	defer apiSrv.StopTrafficCollector()

	// User-status scanner (v0.2 P0, ADR-010): re-checks expiry /
	// over-limit on a ticker so a user who expires overnight is cut
	// without waiting for the next write. Default 5m; set
	// QIMING_SCAN_INTERVAL to a Go duration (e.g. "10m", "30s").
	scanInterval := 5 * time.Minute
	if v := os.Getenv("QIMING_SCAN_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			log.Printf("warning: invalid QIMING_SCAN_INTERVAL %q, using 5m", v)
		} else {
			scanInterval = d
		}
	}
	apiSrv.StartScanner(scanInterval)
	defer apiSrv.StopScanner()

	// Telegram bot (v0.2 P2, ADR-018): long-polling Bot API client.
	// QIMING_TELEGRAM_BOT_TOKEN is the default token source (the DB
	// setting telegram.bot_token overrides it); QIMING_TELEGRAM_API_BASE
	// overrides the Bot API root (tests / e2e point it at a mock
	// server). No token = bot off, not an error.
	// QIMING_TELEGRAM_POLL_TIMEOUT is the getUpdates long-poll hold
	// (a Go duration, default 30s).
	if v := os.Getenv("QIMING_TELEGRAM_POLL_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			log.Printf("warning: invalid QIMING_TELEGRAM_POLL_TIMEOUT %q, using 30s", v)
		} else {
			apiSrv.SetTelegramPollTimeout(d)
		}
	}
	apiSrv.StartTelegramBot()
	defer apiSrv.StopTelegramBot()

	// WARP registration client (v0.2 P2, ADR-018): QIMING_WARP_API_BASE
	// overrides Cloudflare's client API root (tests / e2e point it at
	// a local mock server); "" means the real API.
	apiSrv.SetWarpClient(warp.NewClient(os.Getenv("QIMING_WARP_API_BASE")))

	// Prober (v0.2 P1, ADR-015): background inbound latency / server
	// online observation, persisted as probe_history for the probe
	// page. QIMING_PROBE_ENABLED=false disables it;
	// QIMING_PROBE_INTERVAL is a Go duration (default 5m);
	// QIMING_PROBE_RETENTION_HOURS is how long samples are kept
	// (default 24); QIMING_PROBE_MAX_PER_TARGET caps the samples
	// kept per inbound / server (default 100). Probing is
	// observation only: it never touches sync_status and never
	// triggers an apply.
	probeEnabled := envBool("QIMING_PROBE_ENABLED", true)
	probeInterval := 5 * time.Minute
	if v := os.Getenv("QIMING_PROBE_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			log.Printf("warning: invalid QIMING_PROBE_INTERVAL %q, using 5m", v)
		} else {
			probeInterval = d
		}
	}
	probeRetentionHours := 24
	if v := os.Getenv("QIMING_PROBE_RETENTION_HOURS"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err != nil || n < 1 {
			log.Printf("warning: invalid QIMING_PROBE_RETENTION_HOURS %q, using 24", v)
		} else {
			probeRetentionHours = n
		}
	}
	probeMaxPerTarget := 100
	if v := os.Getenv("QIMING_PROBE_MAX_PER_TARGET"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err != nil || n < 1 {
			log.Printf("warning: invalid QIMING_PROBE_MAX_PER_TARGET %q, using 100", v)
		} else {
			probeMaxPerTarget = n
		}
	}
	apiSrv.ConfigureProber(api.ProbeConfig{
		Enabled: probeEnabled, Interval: probeInterval,
		RetentionHours: probeRetentionHours, MaxPerTarget: probeMaxPerTarget,
	})
	apiSrv.StartProber()
	defer apiSrv.StopProber()

	// ACME automatic certificates (v0.2, ADR-006). Env vars are the
	// defaults; DB settings (written by POST /api/v1/admin/cert/domain)
	// override them. Enabling needs a restart — the listeners below
	// are built once at startup.
	acmeEnabled := envBool("QIMING_ACME_ENABLED", false)
	acmeCfg := cert.Config{
		Domain:            os.Getenv("QIMING_DOMAIN"),
		Email:             os.Getenv("QIMING_ACME_EMAIL"),
		Staging:           envBool("QIMING_ACME_STAGING", true),
		CacheDir:          filepath.Join(*dataDir, "acme"),
		DirectoryURL:      os.Getenv("QIMING_ACME_DIRECTORY_URL"),
		InsecureDirectory: envBool("QIMING_ACME_INSECURE_DIRECTORY", false),
	}
	tlsAddr := os.Getenv("QIMING_TLS_ADDR")
	if tlsAddr == "" {
		tlsAddr = ":443"
	}
	httpChallengeAddr := os.Getenv("QIMING_ACME_HTTP_ADDR")
	if httpChallengeAddr == "" {
		httpChallengeAddr = ":80"
	}
	if v, ok := getSetting(st, "acme.domain"); ok && v != "" {
		acmeCfg.Domain = v
	}
	if v, ok := getSetting(st, "acme.email"); ok {
		acmeCfg.Email = v
	}
	if v, ok := getSetting(st, "acme.staging"); ok {
		acmeCfg.Staging = v == "true"
	}
	if v, ok := getSetting(st, "acme.directory_url"); ok && v != "" {
		acmeCfg.DirectoryURL = v
	}
	if v, ok := getSetting(st, "acme.enabled"); ok {
		acmeEnabled = v == "true"
	}
	certRecorder := func(c core.Certificate) {
		_ = st.CreateCertificate(context.Background(), &c)
	}
	var certHolder *cert.Holder
	if acmeEnabled {
		mgr, err := cert.NewManager(acmeCfg, certRecorder)
		if err != nil {
			log.Fatalf("ACME config invalid: %v (set QIMING_DOMAIN to a public DNS hostname, e.g. panel.example.com)", err)
		}
		// Certificate renewal → re-issue TLS inbounds (ADR-014 §4):
		// when the leaf changes, the exported files are refreshed
		// and every TLS inbound is marked pending, so auto-apply
		// re-applies locally or re-pushes to the Agent with the new
		// bundle. The hook is set on the initial manager AND on
		// every manager the factory builds (domain swaps), or a
		// renewal after a domain change would silently serve the
		// old certificate to new connections.
		mgr.SetOnChange(func(domain string) { apiSrv.HandleCertChanged(domain) })
		certHolder = cert.NewHolder(mgr)
		apiSrv.SetCertHolder(certHolder)
		apiSrv.SetCertCacheDir(acmeCfg.CacheDir)
		apiSrv.SetCertFactory(func(cfg cert.Config) (*cert.Manager, error) {
			m, err := cert.NewManager(cfg, certRecorder)
			if err != nil {
				return nil, err
			}
			m.SetOnChange(func(domain string) { apiSrv.HandleCertChanged(domain) })
			return m, nil
		})
		apiSrv.SetSecureCookies(true)
	}
	if err := apiSrv.StartAutoApply(); err != nil {
		log.Printf("auto-apply startup scan: %v", err)
	}
	// Reserved ports (ADR-011): the Master's own listen ports are off
	// limits for inbounds — suggestPort / port-check / create / PATCH
	// all treat them as taken on the local server. The values come
	// from the actual listen configuration, never hardcoded numbers:
	// the plain panel port is always reserved, and the TLS + ACME
	// HTTP-01 ports only when ACME is actually on — with ACME off,
	// 443/80 stay free for inbounds (the v0.1 default). The plain
	// panel port stays reserved in ACME mode too: the panel falls
	// back to it when ACME is switched off, and the deployment maps
	// it — an inbound squatting there would break the next startup.
	reserved := map[int]string{}
	if p, ok := addrPort(*addr); ok {
		reserved[p] = "面板 HTTP 端口"
	}
	if acmeEnabled {
		if p, ok := addrPort(tlsAddr); ok {
			reserved[p] = "面板 HTTPS 端口"
		}
		if p, ok := addrPort(httpChallengeAddr); ok {
			reserved[p] = "ACME HTTP-01 端口"
		}
	}
	// The Xray stats API port (ADR-012) is a localhost listener of
	// the Master's own Xray: an inbound squatting on it would make
	// Xray fail to start and take the whole server dark. Reserved on
	// the local server only — a remote Agent host runs on another
	// machine, and its own stats port is the Agent's -stats-api-port.
	reserved[statsAPIPort] = "Xray 流量统计 API 端口"
	apiSrv.SetReservedPorts(reserved)
	// Loopback latency probe (ADR-022): the local server row's
	// latency is a TCP connect to the Master's own listen address.
	// In ACME mode the plain listener is not started, so the TLS
	// address is the target — a connect needs no TLS handshake.
	if certHolder != nil {
		apiSrv.SetLoopbackProbeAddr(tlsAddr)
	} else {
		apiSrv.SetLoopbackProbeAddr(*addr)
	}
	if !autoApply {
		// ADR-004: with automatic triggers off, a restart does NOT
		// bring Xray back — say so at startup, not only in docs.
		log.Printf("WARNING: auto-apply is disabled (QIMING_AUTO_APPLY=false) — Xray will not be started automatically on restart; after a restart, restore service with POST /api/v1/admin/inbounds/{id}/apply for each inbound")
	}
	mux := http.NewServeMux()
	mux.Handle("/api/v1/", apiSrv.Handler())
	mux.Handle("/sub/", apiSrv.Handler())
	mux.Handle("/", frontendHandler())

	if certHolder != nil {
		// ACME mode: the panel serves HTTPS only (the plain :12889
		// listener is NOT started — a session cookie over plain HTTP
		// would defeat the point of the certificate).
		serveACME(mux, certHolder, tlsAddr, httpChallengeAddr, acmeCfg)
		return
	}
	srv := &http.Server{
		Addr:         *addr,
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
	}
	log.Printf("qiming %s listening on %s (data: %s)", version, *addr, *dataDir)
	log.Printf("auto-apply: enabled=%v xray=%s config-dir=%s", autoApply, *xrayBin, configDir)
	if autoApply {
		if _, err := exec.LookPath(*xrayBin); err != nil {
			log.Printf("WARNING: auto-apply is enabled but the xray binary %q was not found — pending inbounds will pile up as failed; set QIMING_XRAY_BIN or QIMING_AUTO_APPLY=false", *xrayBin)
		}
	}
	log.Printf("health: http://127.0.0.1%s/api/v1/health", strings.TrimPrefix(*addr, ":"))
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

// addrPort extracts the TCP port from a listen address like
// ":12889", "127.0.0.1:8443" or "[::1]:8443". A bare port ("12889")
// is accepted too. ok=false when the address carries no usable port
// (an unparseable address is skipped, not fatal — the reservation is
// a guard, and a bad listen address fails startup loudly elsewhere).
func addrPort(addr string) (int, bool) {
	if _, portStr, err := net.SplitHostPort(addr); err == nil {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return 0, false
		}
		return p, true
	}
	if p, err := strconv.Atoi(strings.TrimSpace(addr)); err == nil && p >= 1 && p <= 65535 {
		return p, true
	}
	return 0, false
}

// envBool reads a boolean env var with a default.
func envBool(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "false", "0", "no", "off":
		return false
	case "true", "1", "yes", "on":
		return true
	default:
		log.Printf("warning: invalid %s %q, treating as %v", key, v, def)
		return def
	}
}

// getSetting reads one settings row; ok=false when unset (or on error,
// which is logged — a settings read failure must not kill startup).
func getSetting(st store.Store, key string) (string, bool) {
	v, ok, err := st.GetSetting(context.Background(), key)
	if err != nil {
		log.Printf("warning: read setting %s: %v", key, err)
		return "", false
	}
	return v, ok
}

// serveACME serves the Master over HTTPS with autocert.
//
//   - :80 (httpChallengeAddr) runs the HTTP-01 challenge handler. If
//     it cannot bind, startup continues with a warning: TLS-ALPN-01
//     on the TLS port still works, so issuance can still succeed.
//   - tlsAddr (default :443) serves the panel + API + Agent wss://.
//     A bind failure here is fatal: the usual cause is an Xray inbound
//     already on 443 — move the inbound to another port, or point
//     QIMING_TLS_ADDR at a free port (and put a TLS terminator in front
//     if the panel must stay on 443).
func serveACME(mux http.Handler, holder *cert.Holder, tlsAddr, httpChallengeAddr string, cfg cert.Config) {
	if ln, err := net.Listen("tcp", httpChallengeAddr); err != nil {
		log.Printf("WARNING: ACME HTTP-01 listener on %s failed: %v — HTTP-01 challenges will not work; TLS-ALPN-01 on %s still applies", httpChallengeAddr, err, tlsAddr)
	} else {
		go func() {
			// ChallengeHandler delegates per-request to the current
			// Manager, so a live domain swap keeps HTTP-01 working.
			if err := http.Serve(ln, holder.ChallengeHandler()); err != nil {
				log.Printf("ACME HTTP-01 listener stopped: %v", err)
			}
		}()
		log.Printf("ACME HTTP-01 challenge listener on %s", httpChallengeAddr)
	}
	tlsLn, err := net.Listen("tcp", tlsAddr)
	if err != nil {
		log.Fatalf("ACME TLS listener on %s failed: %v — the port is already in use (an Xray inbound on 443 is the usual cause: move the inbound to another port, or set QIMING_TLS_ADDR to a free port)", tlsAddr, err)
	}
	srv := &http.Server{
		Handler:      mux,
		TLSConfig:    holder.TLSConfig(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
	}
	ca := "Let's Encrypt production"
	if cfg.Staging {
		ca = "Let's Encrypt staging (not publicly trusted — set QIMING_ACME_STAGING=false for production)"
	}
	if cfg.DirectoryURL != "" {
		ca = "custom ACME directory " + cfg.DirectoryURL
	}
	log.Printf("qiming %s listening on %s with ACME (domain %s, %s)", version, tlsAddr, cfg.Domain, ca)
	log.Printf("panel: https://%s/ — Agent: qiming-agent -master https://%s -token ...", cfg.Domain, cfg.Domain)
	log.Printf("health: https://%s/api/v1/health", cfg.Domain)
	if err := srv.ServeTLS(tlsLn, "", ""); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

// frontendHandler serves the embedded React build. If the UI was never
// built, web/dist/index.html is the placeholder explaining how to build it.
func frontendHandler() http.Handler {
	sub, err := fs.Sub(webassets.Dist, "dist")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "frontend not built: run `cd web && npm install && npm run build`", http.StatusServiceUnavailable)
		})
	}
	return http.FileServer(http.FS(sub))
}

// ensureLocalServer creates the single-machine server row (id 1) if the
// database is fresh, and backfills the dialable address on existing
// rows created before migration 003. v0.1 is single-machine;
// multi-machine servers are v0.2.
//
// Address source, in order: QIMING_SERVER_ADDRESS, QIMING_SERVER_NAME
// (kept for compatibility — it used to double as the dial address),
// then the stored name if it is itself a valid address. Name stays a
// display label; subscriptions never read it as an address anymore.
func ensureLocalServer(st store.Store) error {
	addr := os.Getenv("QIMING_SERVER_ADDRESS")
	if addr == "" {
		addr = os.Getenv("QIMING_SERVER_NAME")
	}
	if addr != "" && !core.ValidAddress(addr) {
		log.Printf("warning: QIMING_SERVER_ADDRESS/QIMING_SERVER_NAME %q is not a valid hostname/IP, ignoring it", addr)
		addr = ""
	}
	servers, err := st.ListServers(context.Background())
	if err != nil {
		return err
	}
	if len(servers) == 0 {
		name := os.Getenv("QIMING_SERVER_NAME")
		if name == "" {
			name = "local"
		}
		return st.CreateServer(context.Background(), &core.Server{Name: name, Address: addr, Status: "online", IsLocal: true})
	}
	// v0.2 upgrade: a v0.1 database has no is_local flag yet. The
	// lowest-id server is the same-machine server by construction
	// (v0.1 only ever created one), so mark it local once.
	anyLocal := false
	for _, sv := range servers {
		if sv.IsLocal {
			anyLocal = true
			break
		}
	}
	if !anyLocal {
		sv := servers[0]
		sv.IsLocal = true
		if err := st.UpdateServer(context.Background(), &sv); err != nil {
			return err
		}
		log.Printf("marked server %d as the local server", sv.ID)
	}
	for _, sv := range servers {
		if sv.Address != "" {
			continue
		}
		fill := addr
		if fill == "" && core.ValidAddress(sv.Name) && sv.Name != "localhost" {
			fill = sv.Name
		}
		if fill == "" {
			continue
		}
		sv.Address = fill
		if err := st.UpdateServer(context.Background(), &sv); err != nil {
			return err
		}
		log.Printf("backfilled server %d address from %q", sv.ID, fill)
	}
	return nil
}

// ensureAdmin creates the initial admin only when no admin exists.
// Priority: QIMING_ADMIN_USER / QIMING_ADMIN_PASSWORD env, else a random
// password printed exactly once in the startup log.
func ensureAdmin(st store.Store) error {
	n, err := st.CountAdmins(context.Background())
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	user := os.Getenv("QIMING_ADMIN_USER")
	pass := os.Getenv("QIMING_ADMIN_PASSWORD")
	if user == "" {
		user = "admin"
	}
	if pass == "" {
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		pass = fmt.Sprintf("%x", b)
		log.Printf("!!! FIRST RUN: initial admin %q created with password %q — log in and change it immediately", user, pass)
	} else {
		log.Printf("initial admin %q created from environment", user)
	}
	hash, err := api.HashPassword(pass)
	if err != nil {
		return err
	}
	return st.CreateUser(context.Background(), &core.User{
		Username: user, PasswordHash: hash, Role: core.RoleAdmin, Status: core.StatusActive, TrafficResetDay: 1,
	})
}
