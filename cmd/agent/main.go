// Command qiming-agent is the Agent entrypoint (build product: qiming-agent).
// v0.1: same-machine mode only. It takes a desired Xray config, validates
// it with Xray itself, backs up the live config, applies it, restarts the
// managed xray process against it, and probes the inbound ports. A probe
// failure rolls the config back and restarts xray against the previous
// config, so a bad apply can never leave the server dark. The
// multi-machine WebSocket / HTTP-pull transport is v0.2; the command /
// result shapes (agentproto) are already final.
// Usage:
//   qiming-agent -apply /path/to/desired-config.json -config-dir ./data/xray -xray-bin /path/to/xray
// The desired config normally comes from the Master:
//   curl -b cookies.txt $MASTER/api/v1/admin/inbounds/1/desired-config
// After a successful apply, report it to the Master (same-machine: the
// operator or a wrapper script calls it — the agent has no Master URL):
//   curl -b cookies.txt -X POST $MASTER/api/v1/admin/inbounds/1/sync-status \
//     -d '{"sync_status":"synced"}'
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
	"github.com/chenxinxin7373-oss/qiming-panel/internal/xrayconf"
)

var version = "v0.1.0-skeleton"

func main() {
	applyPath := flag.String("apply", "", "path to the desired Xray config JSON to apply")
	configDir := flag.String("config-dir", "./data/xray", "directory holding the live xray config.json")
	xrayBin := flag.String("xray-bin", "xray", "path to the xray-core binary")
	probeTimeout := flag.Duration("probe-timeout", 10*time.Second, "how long to wait for inbound ports to accept connections after a restart")
	flag.Parse()

	if *applyPath == "" {
		fmt.Fprintf(os.Stderr, "qiming-agent %s (same-machine mode, v0.1)\n", version)
		fmt.Fprintf(os.Stderr, "usage: qiming-agent -apply <desired-config.json> -config-dir <dir> -xray-bin <xray>\n")
		fmt.Fprintf(os.Stderr, "multi-machine mode (WebSocket / HTTP pull) is v0.2.\n")
		os.Exit(2)
	}

	raw, err := os.ReadFile(*applyPath)
	if err != nil {
		log.Fatalf("read desired config: %v", err)
	}
	ports, err := xrayconf.InboundPorts(raw)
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
	// it actually serves: every inbound port must accept a connection.
	if err := pm.Probe(ports, *probeTimeout); err != nil {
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

	log.Printf("applied config (ports %v); xray is serving", ports)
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
