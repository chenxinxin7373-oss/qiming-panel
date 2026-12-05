// Package xrayconf generates, validates, backs up and rolls back the
// Xray desired configuration (architecture doc §7).
// Rule: a config that fails validation never touches the live config,
// and a failed liveness probe rolls back to the previous backup.
package xrayconf

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"
)

// RealityParams are the VLESS + REALITY parameters for one inbound.
// v0.1 only supports this combination (Vision flow over TCP).
type RealityParams struct {
	Dest        string   `json:"dest"` // e.g. "www.microsoft.com:443"
	ServerNames []string `json:"serverNames"`
	PrivateKey  string   `json:"privateKey"`
	PublicKey   string   `json:"publicKey"`
	ShortID     string   `json:"shortId"`
	Fingerprint string   `json:"fingerprint"` // e.g. "chrome"
}

// ClientEntry is one entry of settings.clients in the desired config:
// the UUID of a granted client plus its flow. The entries always come
// from the clients table (merged by the caller), never from the inbound's
// stored settings JSON — settings.clients in the DB is only a template
// for the flow, the live membership lives in clients.
type ClientEntry struct {
	ID   string `json:"id"`
	Flow string `json:"flow"` // "xtls-rprx-vision"
}

// InboundSpec is the input to GenerateVLESSReality. Clients is the full
// merged list of active grants for this inbound; it must not be empty.
type InboundSpec struct {
	Port    int           `json:"port"`
	Clients []ClientEntry `json:"clients"`
	Reality RealityParams `json:"reality"`
}

// EmptyConfig returns the canonical empty Xray config: no listeners,
// freedom outbound only. It is the live config for an inbound that
// must stop serving — a disabled inbound, or an enabled inbound with
// zero active clients (ADR-003). Applying it stops Xray listening on
// that inbound's port; re-granting a client rebuilds the normal
// config. The bytes are stable so tests and the e2e script can compare
// live vs desired exactly.
func EmptyConfig() []byte {
	return []byte(`{"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"protocol":"freedom"}]}`)
}

// GenerateVLESSReality builds the full Xray config JSON for one
// VLESS + REALITY inbound (plus a freedom outbound). It does NOT write
// anything to disk — writing goes through Manager.Apply. Clients must
// not be empty: a zero-client inbound is served by EmptyConfig, never
// by a VLESS inbound with an empty clients list.
func GenerateVLESSReality(spec InboundSpec) ([]byte, error) {
	if spec.Port <= 0 || spec.Port > 65535 {
		return nil, fmt.Errorf("xrayconf: invalid port %d", spec.Port)
	}
	if len(spec.Clients) == 0 {
		return nil, fmt.Errorf("xrayconf: inbound on port %d has no clients", spec.Port)
	}
	clients := make([]any, 0, len(spec.Clients))
	seen := map[string]bool{}
	for _, c := range spec.Clients {
		if len(c.ID) != 36 {
			return nil, fmt.Errorf("xrayconf: uuid must be 36 chars, got %d", len(c.ID))
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("xrayconf: duplicate client uuid %s", c.ID)
		}
		seen[c.ID] = true
		flow := c.Flow
		if flow == "" {
			flow = "xtls-rprx-vision"
		}
		if flow != "xtls-rprx-vision" {
			return nil, fmt.Errorf("xrayconf: unsupported flow %q (v0.1 only supports xtls-rprx-vision)", flow)
		}
		clients = append(clients, map[string]any{"id": c.ID, "flow": flow})
	}
	if spec.Reality.PublicKey == "" || spec.Reality.PrivateKey == "" {
		return nil, fmt.Errorf("xrayconf: reality key pair is required")
	}
	// v26.11.9 requires the "shortIds" array (the singular "shortId"
	// alone fails with `empty "shortIds"`). Emit both: shortIds is what
	// current Xray reads, shortId keeps older Xray versions working.
	if spec.Reality.ShortID == "" {
		return nil, fmt.Errorf("xrayconf: reality shortId is required")
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"port":     spec.Port,
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    clients,
					"decryption": "none",
				},
				"streamSettings": map[string]any{
					"network":  "tcp",
					"security": "reality",
					"realitySettings": map[string]any{
						"dest":        spec.Reality.Dest,
						"serverNames": spec.Reality.ServerNames,
						"privateKey":  spec.Reality.PrivateKey,
						"publicKey":   spec.Reality.PublicKey,
						"shortId":     spec.Reality.ShortID,
						"shortIds":    []string{spec.Reality.ShortID},
						"fingerprint": spec.Reality.Fingerprint,
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"protocol": "freedom"},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// ValidateStructural checks the config parses and carries only
// supported inbounds, each with at least one client. It never shells
// out. An explicitly empty config (no inbounds at all) is valid — it
// is the empty config (ADR-003) and must pass so it can be applied.
// What is still rejected: invalid JSON, an unsupported protocol, and
// a half-built config — an inbound that is present but has zero
// clients. The empty state must be "no inbounds", never "an inbound
// with no clients". v0.2 accepts vless, trojan and shadowsocks
// (ADR-009); the per-protocol client shape is checked too: VLESS
// clients carry a uuid, Trojan clients a password, Shadowsocks
// clients a password (plus a method for legacy methods, empty for
// SS2022 — Xray rejects anything else).
func ValidateStructural(raw []byte) error {
	if !json.Valid(raw) {
		return fmt.Errorf("xrayconf: config is not valid JSON")
	}
	var cfg struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Port     int    `json:"port"`
			Settings struct {
				Method   string `json:"method"`
				Password string `json:"password"`
				Clients  []struct {
					ID       string `json:"id"`
					Password string `json:"password"`
					Method   string `json:"method"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("xrayconf: %w", err)
	}
	if len(cfg.Inbounds) == 0 {
		// The empty config: no listeners. Valid by design (ADR-003).
		return nil
	}
	for _, in := range cfg.Inbounds {
		switch in.Protocol {
		case "vless":
			if len(in.Settings.Clients) == 0 {
				return fmt.Errorf("xrayconf: inbound on port %d has no clients", in.Port)
			}
			for _, c := range in.Settings.Clients {
				if c.ID == "" {
					return fmt.Errorf("xrayconf: vless inbound on port %d has a client without uuid", in.Port)
				}
			}
		case "trojan":
			if len(in.Settings.Clients) == 0 {
				return fmt.Errorf("xrayconf: inbound on port %d has no clients", in.Port)
			}
			for _, c := range in.Settings.Clients {
				if c.Password == "" {
					return fmt.Errorf("xrayconf: trojan inbound on port %d has a client without password", in.Port)
				}
			}
		case "shadowsocks":
			if in.Settings.Method == "" {
				return fmt.Errorf("xrayconf: shadowsocks inbound on port %d has no method", in.Port)
			}
			if err := ValidateSSMethod(in.Settings.Method); err != nil {
				return err
			}
			if len(in.Settings.Clients) == 0 {
				return fmt.Errorf("xrayconf: inbound on port %d has no clients", in.Port)
			}
			for _, c := range in.Settings.Clients {
				if c.Password == "" {
					return fmt.Errorf("xrayconf: shadowsocks inbound on port %d has a client without password", in.Port)
				}
				if IsSS2022Method(in.Settings.Method) {
					if c.Method != "" {
						return fmt.Errorf("xrayconf: ss2022 clients must have an empty method")
					}
					if err := SS2022KeyLen(in.Settings.Method, c.Password); err != nil {
						return err
					}
				} else if c.Method == "" {
					return fmt.Errorf("xrayconf: legacy shadowsocks inbound on port %d has a client without method", in.Port)
				}
			}
			if IsSS2022Method(in.Settings.Method) && in.Settings.Password == "" {
				return fmt.Errorf("xrayconf: ss2022 inbound on port %d requires a top-level password", in.Port)
			}
		default:
			return fmt.Errorf("xrayconf: unsupported protocol %q (only vless, trojan and shadowsocks are supported)", in.Protocol)
		}
	}
	return nil
}

// TestConfig runs only the Xray binary's own check (`xray -test`) on
// raw, without the structural VLESS checks. It is the validation path
// for configs that are valid Xray but not a VLESS inbound — currently
// the empty config applied when an inbound is disabled or has zero
// active clients (see internal/api/sync.go and ADR-003). A missing
// binary is an error, never a pass.
func TestConfig(xrayBin string, raw []byte) error {
	if _, err := exec.LookPath(xrayBin); err != nil {
		return fmt.Errorf("xrayconf: xray binary %q not found: %w", xrayBin, err)
	}
	tmp, err := os.CreateTemp("", "qiming-xray-test-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	cmd := exec.Command(xrayBin, "-test", "-config", tmp.Name())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("xrayconf: xray -test failed: %v: %s", err, stderr.String())
	}
	return nil
}

// ValidateWithXray runs the Xray binary's own check (`xray -test`).
// If the binary is absent, it returns a descriptive error — the caller
// must treat that as "cannot verify", not as "valid".
func ValidateWithXray(xrayBin string, raw []byte) error {
	if err := ValidateStructural(raw); err != nil {
		return err
	}
	return TestConfig(xrayBin, raw)
}

// MergeConfigs builds the single live Xray config from per-inbound
// desired configs: every config contributes its inbounds, and the
// outbounds collapse to one freedom outbound (all per-inbound configs
// already carry the same one). With no serving inbounds the canonical
// empty config is the merged state — Xray runs with no listeners
// (ADR-003). This is the ONE merge implementation for both the
// same-machine applier (internal/api/sync.go) and the remote Agent
// (cmd/agent/remote.go): two copies would drift, and a drift here is
// a live-config bug. Two configs that listen on the same port fail
// the whole merge — a merged config with a port clash can never be
// applied, and failing here keeps the bad config off disk entirely
// (the create-time port check normally prevents this; the merge check
// is the backstop for rows that got in any other way).
func MergeConfigs(configs [][]byte) ([]byte, error) {
	var inbounds []json.RawMessage
	var logRaw json.RawMessage
	ports := map[int]bool{}
	for _, raw := range configs {
		var cfg struct {
			Log      json.RawMessage   `json:"log"`
			Inbounds []json.RawMessage `json:"inbounds"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, fmt.Errorf("xrayconf: merge: unparsable desired config: %w", err)
		}
		if logRaw == nil && cfg.Log != nil {
			logRaw = cfg.Log
		}
		for _, inRaw := range cfg.Inbounds {
			var in struct {
				Port int `json:"port"`
			}
			if err := json.Unmarshal(inRaw, &in); err != nil {
				return nil, fmt.Errorf("xrayconf: merge: unparsable inbound: %w", err)
			}
			if ports[in.Port] {
				return nil, fmt.Errorf("xrayconf: merge: duplicate inbound port %d", in.Port)
			}
			ports[in.Port] = true
			inbounds = append(inbounds, inRaw)
		}
	}
	if len(inbounds) == 0 {
		return EmptyConfig(), nil
	}
	if logRaw == nil {
		logRaw = json.RawMessage(`{"loglevel":"warning"}`)
	}
	merged, err := json.Marshal(map[string]any{
		"log":       logRaw,
		"inbounds":  inbounds,
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	})
	if err != nil {
		return nil, err
	}
	return merged, nil
}

// GenerateShortID returns a hex short-id of the given byte length.
func GenerateShortID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Manager owns the live config file and its backups.
type Manager struct {
	ConfigDir string // holds config.json + backups/
	XrayBin   string
	// Validate, when set, overrides ValidateWithXray (tests inject a stub).
	Validate func(raw []byte) error
}

func (m *Manager) configPath() string { return filepath.Join(m.ConfigDir, "config.json") }
func (m *Manager) backupDir() string  { return filepath.Join(m.ConfigDir, "backups") }

// Backup copies the live config to backups/, keeping the newest 5.
func (m *Manager) Backup() (string, error) {
	raw, err := os.ReadFile(m.configPath())
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil // nothing live yet — nothing to back up.
		}
		return "", err
	}
	if err := os.MkdirAll(m.backupDir(), 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("config-%s.json", time.Now().UTC().Format("20060102-150405"))
	dst := filepath.Join(m.backupDir(), name)
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		return "", err
	}
	// Prune to the newest 5.
	entries, _ := filepath.Glob(filepath.Join(m.backupDir(), "config-*.json"))
	sort.Strings(entries)
	for len(entries) > 5 {
		_ = os.Remove(entries[0])
		entries = entries[1:]
	}
	return dst, nil
}

// Rollback restores the newest backup as the live config.
func (m *Manager) Rollback() error {
	entries, _ := filepath.Glob(filepath.Join(m.backupDir(), "config-*.json"))
	if len(entries) == 0 {
		return fmt.Errorf("xrayconf: no backup to roll back to")
	}
	sort.Strings(entries)
	raw, err := os.ReadFile(entries[len(entries)-1])
	if err != nil {
		return err
	}
	return os.WriteFile(m.configPath(), raw, 0o600)
}

// Apply validates, backs up, writes and (via the caller-supplied reload)
// activates a new desired config. The reload step is injected so the
// Master can reload Xray in-process in tests and via the Agent in prod.
// On reload failure Apply itself rolls back: if a backup exists the live
// config is restored, otherwise (first apply) the just-written file is
// removed so no unproven config stays live. The caller must still
// restart the Xray process against the restored config.
func (m *Manager) Apply(raw []byte, reload func() error) error {
	validate := m.Validate
	if validate == nil {
		validate = func(b []byte) error { return ValidateWithXray(m.XrayBin, b) }
	}
	if err := validate(raw); err != nil {
		return fmt.Errorf("xrayconf: validation failed, live config untouched: %w", err)
	}
	backupPath, err := m.Backup()
	if err != nil {
		return fmt.Errorf("xrayconf: backup failed: %w", err)
	}
	if err := os.MkdirAll(m.ConfigDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(m.configPath(), raw, 0o600); err != nil {
		return err
	}
	if reload != nil {
		if err := reload(); err != nil {
			rbErr := m.rollbackAfterFailedReload(backupPath)
			if rbErr != nil {
				return fmt.Errorf("xrayconf: reload failed: %v; rollback also failed: %v", err, rbErr)
			}
			return fmt.Errorf("xrayconf: reload failed, rolled back to previous config: %w", err)
		}
	}
	return nil
}

// rollbackAfterFailedReload restores the backup taken before the failed
// apply, or removes the just-written config when there was nothing live
// before (first apply).
func (m *Manager) rollbackAfterFailedReload(backupPath string) error {
	if backupPath != "" {
		return m.Rollback()
	}
	return os.Remove(m.configPath())
}

// InboundPorts parses the inbound ports out of a desired config, for
// liveness probing after an apply.
func InboundPorts(raw []byte) ([]int, error) {
	var cfg struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("xrayconf: %w", err)
	}
	ports := make([]int, 0, len(cfg.Inbounds))
	for _, in := range cfg.Inbounds {
		ports = append(ports, in.Port)
	}
	return ports, nil
}
