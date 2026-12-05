// Command qiming-agent is the Agent entrypoint (build product: qiming-agent).
// Two modes:
//   - One-shot (v0.1): -apply takes a desired Xray config, validates
//     it with Xray itself, backs up the live config, applies it,
//     restarts the managed xray process against it, and probes the
//     inbound ports. A probe failure rolls the config back and
//     restarts xray against the previous config, so a bad apply can
//     never leave the server dark.
//   - Remote (v0.2): -master + -token runs the Agent as a daemon
//     serving one Master over WebSocket (primary) + HTTP pull
//     (fallback). See remote.go; the command / result shapes
//     (agentproto) are shared with the one-shot path.
// Usage:
//   qiming-agent -apply /path/to/desired-config.json -config-dir ./data/xray -xray-bin /path/to/xray
//   qiming-agent -master http://127.0.0.1:12889 -token <agent-token> -config-dir ./data/xray -xray-bin /path/to/xray
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/certdist"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

var version = "v0.2.0-dev"

func main() {
	applyPath := flag.String("apply", "", "path to the desired Xray config JSON to apply")
	configDir := flag.String("config-dir", "./data/xray", "directory holding the live xray config.json")
	xrayBin := flag.String("xray-bin", "xray", "path to the xray-core binary")
	probeTimeout := flag.Duration("probe-timeout", 10*time.Second, "how long to wait for inbound ports to accept connections after a restart")
	// Remote mode (v0.2): serve one Master over WebSocket + HTTP pull.
	masterURL := flag.String("master", "", "Master base URL, e.g. http://127.0.0.1:12889 (remote mode)")
	token := flag.String("token", "", "per-server Agent token issued when the server is registered")
	heartbeatInterval := flag.Duration("heartbeat-interval", agentproto.HeartbeatInterval, "how often to report liveness to the Master")
	pullInterval := flag.Duration("pull-interval", agentproto.HeartbeatInterval, "how often to poll the Master over HTTP when the WebSocket is down")
	// Stats API (ADR-012): the localhost port this Agent's Xray
	// listens on for the StatsService. It is injected into the merged
	// live config and polled before every heartbeat. Use a different
	// port from the Master when the two share a machine (the e2e
	// script does); 0 disables stats collection.
	statsAPIPort := flag.Int("stats-api-port", xrayconf.DefaultStatsAPIPort, "localhost port of this Agent's Xray stats API (0 disables traffic collection)")
	disableWS := flag.Bool("disable-websocket", false, "force HTTP-pull mode (no WebSocket; mainly for testing the fallback)")
	insecureTLS := flag.Bool("insecure-tls", false, "TEST ONLY: skip TLS verification of the Master (local Pebble / self-signed masters); never use in production")
	showVersion := flag.Bool("version", false, "print the agent version and exit (used by the one-click upgrade pre-flight, ADR-017)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("qiming-agent %s\n", version)
		os.Exit(0)
	}

	if *masterURL != "" || *token != "" {
		// Remote mode takes precedence: -apply is the v0.1
		// one-shot path and the two modes never mix.
		runRemote(remoteConfig{
			MasterURL: *masterURL, Token: *token,
			ConfigDir: *configDir, XrayBin: *xrayBin,
			StatsAPIPort:      *statsAPIPort,
			ProbeTimeout:      *probeTimeout,
			HeartbeatInterval: *heartbeatInterval, PullInterval: *pullInterval,
			DisableWS: *disableWS, InsecureTLS: *insecureTLS,
		})
		return
	}

	if *applyPath == "" {
		fmt.Fprintf(os.Stderr, "qiming-agent %s\n", version)
		fmt.Fprintf(os.Stderr, "one-shot: qiming-agent -apply <desired-config.json> -config-dir <dir> -xray-bin <xray>\n")
		fmt.Fprintf(os.Stderr, "remote:   qiming-agent -master http://<master>:12889 -token <agent-token> -config-dir <dir> -xray-bin <xray>\n")
		os.Exit(2)
	}

	raw, err := os.ReadFile(*applyPath)
	if err != nil {
		log.Fatalf("read desired config: %v", err)
	}
	// Relative certificate paths ("certs/<domain>.crt", ADR-014 §4)
	// resolve against the config dir before `xray -test` runs —
	// Xray resolves relative cert paths against the binary's
	// directory, not the config file.
	raw, err = certdist.ResolveCertPaths(raw, *configDir)
	if err != nil {
		log.Fatalf("resolve certificate paths: %v", err)
	}
	listeners, err := xrayconf.InboundListeners(raw)
	if err != nil {
		log.Fatalf("parse desired config: %v", err)
	}

	// Idempotency: every apply is a Command with a unique ID and a target
	// config version. In same-machine mode the version is carried in the
	// file name / caller; here we record the command we executed.
	idBytes := make([]byte, 16)
	_, _ = rand.Read(idBytes)
	cmd := agentproto.Command{
		ID:            hex.EncodeToString(idBytes),
		ConfigVersion: time.Now().Unix(),
		Kind:          "apply_config",
		DesiredConfig: raw,
		IssuedAt:      time.Now().UTC(),
	}

	mgr := &xrayconf.Manager{ConfigDir: *configDir, XrayBin: *xrayBin}
	pm := xrayconf.NewProcessManager(*xrayBin, *configDir)

	// Apply validates (xray -test), backs up, writes, then restarts the
	// managed process. On a restart failure Apply already rolled the
	// config file back; bring the process back up on that old config.
	applyErr := mgr.Apply(raw, func() error { return pm.Restart() })
	if applyErr != nil {
		log.Printf("apply failed: %v; restarting xray on the rolled-back config", applyErr)
		if rerr := pm.Restart(); rerr != nil {
			log.Printf("restart after failed apply also failed: %v", rerr)
		}
		finish(cmd, applyErr)
	}

	// The config is written and xray restarted against it — now prove
	// it actually serves: every inbound listener must accept a
	// connection (UDP listeners are checked by socket bind, TCP by
	// dial — a TCP-only probe would fail every Hysteria2 apply).
	if err := pm.ProbeListeners(listeners, *probeTimeout); err != nil {
		log.Printf("probe failed: %v; rolling back", err)
		rbErr := mgr.Rollback()
		rerr := pm.Restart()
		detail := fmt.Sprintf("probe failed: %v", err)
		if rbErr != nil {
			detail += fmt.Sprintf("; rollback failed: %v", rbErr)
		}
		if rerr != nil {
			detail += fmt.Sprintf("; restart on rolled-back config failed: %v", rerr)
		} else {
			detail += "; xray restarted on the previous config"
		}
		finish(cmd, fmt.Errorf("%s", detail))
	}

	log.Printf("applied config (listeners %v); xray is serving", listeners)
	finish(cmd, nil)
}

func finish(cmd agentproto.Command, err error) {
	result := agentproto.Result{
		CommandID:     cmd.ID,
		ConfigVersion: cmd.ConfigVersion,
		OK:            err == nil,
		AppliedAt:     time.Now().UTC(),
		AgentVersion:  version,
	}
	if err != nil {
		result.Error = err.Error()
	}
	out, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(out))
	if err != nil {
		os.Exit(1)
	}
}
