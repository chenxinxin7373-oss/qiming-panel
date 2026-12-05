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
	"strconv"
	"strings"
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
//
// Email is the client's UUID (v0.2, ADR-012): Xray's stats API keys
// user counters by the client's email field
// ("user>>><email>>>>traffic>>>uplink"), so the email is the
// attribution key that maps a counter back to the clients row. It is
// the UUID for every protocol (Trojan / Shadowsocks rows carry a UUID
// too), never a username or anything identifying the person.
type ClientEntry struct {
	ID    string `json:"id"`
	Flow  string `json:"flow"` // "xtls-rprx-vision"
	Email string `json:"email,omitempty"`
}

// InboundSpec is the input to GenerateVLESSReality. Clients is the full
// merged list of active grants for this inbound; it must not be empty.
// Tag is the inbound's Xray tag (xrayconf.InboundTag); the stats API
// keys inbound counters by it
// ("inbound>>><tag>>>>traffic>>>uplink"). Empty means "no tag" —
// only tests that build a config without a server context leave it
// empty; production always sets it.
type InboundSpec struct {
	Port    int           `json:"port"`
	Tag     string        `json:"tag,omitempty"`
	Clients []ClientEntry `json:"clients"`
	Reality RealityParams `json:"reality"`
}

// DefaultStatsAPIPort is the localhost port the Xray stats API
// (dokodemo-door "api" inbound) listens on when the caller does not
// configure another one (ADR-012). It is bound on 127.0.0.1 only, so
// no firewall or Docker mapping is involved — but it must still be
// reserved from inbound port suggestions (ADR-011): an inbound
// squatting on it would make Xray fail to start and take the whole
// server dark.
const DefaultStatsAPIPort = 10085

// StatsAPITag is the tag of the dokodemo-door inbound that serves the
// Xray StatsService, and of the blackhole outbound its traffic is
// routed to. The collector skips this tag when aggregating inbound
// traffic: it only carries the collector's own stats queries, not
// user traffic.
const StatsAPITag = "api"

// InboundTagPrefix prefixes every serving inbound's tag, so the stats
// counter name "inbound>>><tag>>>>traffic>>>uplink" maps back to the
// inbound id (ADR-012).
const InboundTagPrefix = "qiming-"

// InboundTag returns the Xray tag for one inbound id.
func InboundTag(id int64) string { return fmt.Sprintf("%s%d", InboundTagPrefix, id) }

// ParseInboundTag recovers the inbound id from a stats counter tag.
// ok=false for the stats API's own tag ("api") and for any tag that
// is not ours — the collector skips those instead of guessing.
func ParseInboundTag(tag string) (int64, bool) {
	idStr, ok := strings.CutPrefix(tag, InboundTagPrefix)
	if !ok || idStr == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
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
		entry := map[string]any{"id": c.ID, "flow": flow}
		if c.Email != "" {
			entry["email"] = c.Email
		}
		clients = append(clients, entry)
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
	inbound := map[string]any{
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
	}
	// The tag is what the stats API keys the inbound's counters by
	// (ADR-012). A tag-less inbound is only built by tests that
	// predate tags: Xray accepts a missing tag, and the collector
	// simply cannot attribute that inbound's counters. Production
	// always sets the tag.
	if spec.Tag != "" {
		inbound["tag"] = spec.Tag
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{inbound},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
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
// (ADR-009), vmess and hysteria (ADR-014); the per-protocol client
// shape is checked too: VLESS clients carry a uuid, Trojan clients
// a password, Shadowsocks clients a password (plus a method for
// legacy methods, empty for SS2022 — Xray rejects anything else),
// VMess clients a uuid (alterId 0, cipher aes-128-gcm by default),
// Hysteria2 clients an "auth" password (Xray's hysteria protocol,
// version 2 — anything else is not a Hysteria2 inbound). TUIC has
// no case here on purpose: Xray-core has no TUIC inbound (ADR-014
// §5), so a config claiming one must fail, not pass. The stats API
// inbound (tag "api", dokodemo-door, injected by MergeConfigs,
// ADR-012) is skipped: it is not a serving inbound — it has no
// clients by design — and its Xray validity is still checked by the
// `xray -test` half of ValidateWithXray.
func ValidateStructural(raw []byte) error {
	if !json.Valid(raw) {
		return fmt.Errorf("xrayconf: config is not valid JSON")
	}
	var cfg struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Port     int    `json:"port"`
			Settings struct {
				Version  int    `json:"version"`
				Method   string `json:"method"`
				Password string `json:"password"`
				Clients  []struct {
					ID       string `json:"id"`
					Password string `json:"password"`
					Auth     string `json:"auth"`
					Method   string `json:"method"`
				} `json:"clients"`
			} `json:"settings"`
		} `json:"inbounds"`
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
		Routing struct {
			Rules []struct {
				Type        string `json:"type"`
				OutboundTag string `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("xrayconf: %w", err)
	}
	// Outbounds (ADR-016): the protocol must be one Qiming emits,
	// and every routing rule's outboundTag must resolve to an
	// outbound in this config. A tag-less freedom outbound counts
	// as "freedom" (the pre-routing shape); a tag-less blackhole
	// counts as "blackhole" — the stats "api" outbound is always
	// tagged, so it resolves by its own tag. This is the structural
	// backstop for a rule pointing at a deleted outbound; the
	// strict check is `xray -test` in ValidateWithXray.
	knownTags := map[string]bool{}
	for _, o := range cfg.Outbounds {
		switch o.Protocol {
		case "freedom", "blackhole", "vless", "trojan", "shadowsocks", "vmess", "wireguard":
		default:
			return fmt.Errorf("xrayconf: unsupported outbound protocol %q (only freedom, blackhole, vless, trojan, shadowsocks, vmess, wireguard)", o.Protocol)
		}
		if o.Tag != "" {
			if knownTags[o.Tag] {
				return fmt.Errorf("xrayconf: duplicate outbound tag %q", o.Tag)
			}
			knownTags[o.Tag] = true
		}
		if o.Protocol == "freedom" {
			knownTags[FreedomOutboundTag] = true
		}
		if o.Protocol == "blackhole" {
			knownTags[BlackholeOutboundTag] = true
		}
	}
	for _, r := range cfg.Routing.Rules {
		if r.Type != "" && r.Type != "field" {
			return fmt.Errorf("xrayconf: unsupported routing rule type %q (only field)", r.Type)
		}
		if r.OutboundTag == "" {
			return fmt.Errorf("xrayconf: routing rule without outboundTag")
		}
		if !knownTags[r.OutboundTag] {
			return fmt.Errorf("xrayconf: routing rule targets unknown outbound %q", r.OutboundTag)
		}
	}
	if len(cfg.Inbounds) == 0 {
		// The empty config: no listeners. Valid by design (ADR-003).
		return nil
	}
	for _, in := range cfg.Inbounds {
		if in.Tag == StatsAPITag {
			// The injected stats API inbound (ADR-012): not a
			// serving inbound, no clients by design.
			continue
		}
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
		case "vmess":
			if len(in.Settings.Clients) == 0 {
				return fmt.Errorf("xrayconf: inbound on port %d has no clients", in.Port)
			}
			for _, c := range in.Settings.Clients {
				if c.ID == "" {
					return fmt.Errorf("xrayconf: vmess inbound on port %d has a client without uuid", in.Port)
				}
			}
		case "hysteria":
			// Xray's Hysteria2 inbound: protocol "hysteria",
			// version 2, clients authenticated by "auth"
			// (ADR-014 §3). Version 1 is not offered — its
			// wire protocol is incompatible and its clients
			// are a different ecosystem.
			if in.Settings.Version != 2 {
				return fmt.Errorf("xrayconf: hysteria inbound on port %d must be version 2 (Hysteria2)", in.Port)
			}
			if len(in.Settings.Clients) == 0 {
				return fmt.Errorf("xrayconf: inbound on port %d has no clients", in.Port)
			}
			for _, c := range in.Settings.Clients {
				if c.Auth == "" {
					return fmt.Errorf("xrayconf: hysteria inbound on port %d has a client without auth password", in.Port)
				}
			}
		default:
			return fmt.Errorf("xrayconf: unsupported protocol %q (only vless, trojan, shadowsocks, vmess and hysteria are supported)", in.Protocol)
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
//
// Routing (v0.2 P2, ADR-016): each per-inbound config carries the
// server's full routing spec (rules + custom outbounds, injected by
// InjectRouting), so the merged config takes the routing.rules and
// outbounds sections from the inputs — they must agree across
// configs (MergeRoutingSections fails the merge when they do not:
// a stale Agent entry must never mix old and new rules). A config
// without a routing section counts as "no user rules". The stats
// rule (api inbound -> api blackhole) is appended after the user
// rules when apiPort > 0: it only matches the "api" inbound tag, so
// its position after the user rules cannot shadow them, and the
// chain rules (first in the user list) keep their priority over
// everything else.
//
// apiPort is the localhost port of the Xray stats API (ADR-012).
// When it is > 0 and at least one inbound is serving, the merged
// config gains the stats / policy / api sections, a dokodemo-door
// "api" inbound on 127.0.0.1:apiPort, a blackhole "api" outbound and
// the routing rule that sends API traffic to it. The stats sections
// live here — at merge time, not in the per-inbound generators —
// because they belong to the live file (one Xray, one API), not to
// any single inbound: a per-inbound config carrying its own api
// inbound would collide on the port the moment two inbounds merged.
// apiPort <= 0 means "no stats API" (unit tests of pure merge
// semantics); the empty config never carries the API either, so a
// zero-client server runs Xray with no listeners and no stats — the
// collector treats the unreachable API as "nothing to collect this
// round", not as an error to retry loudly.
func MergeConfigs(configs [][]byte, apiPort int) ([]byte, error) {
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
	routingRaw, outboundsRaw, err := MergeRoutingSections(configs)
	if err != nil {
		return nil, err
	}
	var outbounds []any
	if err := json.Unmarshal(outboundsRaw, &outbounds); err != nil {
		return nil, fmt.Errorf("xrayconf: merge: unparsable outbounds: %w", err)
	}
	merged := map[string]any{
		"log":       logRaw,
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}
	if routingRaw != nil {
		var routing map[string]any
		if err := json.Unmarshal(routingRaw, &routing); err != nil {
			return nil, fmt.Errorf("xrayconf: merge: unparsable routing: %w", err)
		}
		merged["routing"] = routing
	}
	if apiPort > 0 {
		// Stats API (ADR-012): the api inbound must not collide
		// with a serving inbound's port — the merge already failed
		// above on duplicates, and the port is reserved from
		// inbound suggestions (ADR-011), so this is a backstop,
		// not the only guard.
		if ports[apiPort] {
			return nil, fmt.Errorf("xrayconf: merge: stats api port %d collides with a serving inbound", apiPort)
		}
		if err := injectStatsAPI(merged, apiPort); err != nil {
			return nil, err
		}
	}
	out, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// injectStatsAPI adds the Xray stats sections to a merged config
// (ADR-012). The shape is the canonical one from Xray's own docs,
// verified against xray-core 26.11.9: "stats": {} enables the
// service, policy level 0 turns on per-user uplink/downlink
// counters, policy.system turns on the per-inbound counters (the
// level-0 statsInbound* flags alone do NOT create them — verified
// live), and the api inbound + routing rule expose StatsService on
// 127.0.0.1:port. The api inbound's own traffic is excluded from
// inbound aggregation by tag (StatsAPITag).
//
// The api outbound and rule are APPENDED to whatever the merge
// already produced (ADR-016): a server with user routing rules
// keeps them, and the stats rule goes last — it only matches the
// "api" inbound tag, so it cannot shadow a user rule, and the
// chain rules at the head of the list keep their priority.
func injectStatsAPI(merged map[string]any, apiPort int) error {
	inbounds, _ := merged["inbounds"].([]json.RawMessage)
	inbounds = append(inbounds, json.RawMessage(fmt.Sprintf(
		`{"port":%d,"listen":"127.0.0.1","protocol":"dokodemo-door","settings":{"address":"127.0.0.1"},"tag":%q}`,
		apiPort, StatsAPITag)))
	merged["inbounds"] = inbounds
	outbounds, _ := merged["outbounds"].([]any)
	outbounds = append(outbounds, map[string]any{"protocol": "blackhole", "tag": StatsAPITag})
	merged["outbounds"] = outbounds
	merged["stats"] = map[string]any{}
	merged["policy"] = map[string]any{
		"levels": map[string]any{
			"0": map[string]any{"statsUserUplink": true, "statsUserDownlink": true},
		},
		"system": map[string]any{"statsInboundUplink": true, "statsInboundDownlink": true},
	}
	merged["api"] = map[string]any{"tag": StatsAPITag, "services": []string{"StatsService"}}
	statsRule := map[string]any{"type": "field", "inboundTag": []string{StatsAPITag}, "outboundTag": StatsAPITag}
	if existing, ok := merged["routing"].(map[string]any); ok {
		rules, _ := existing["rules"].([]any)
		existing["rules"] = append(rules, statsRule)
	} else {
		merged["routing"] = map[string]any{
			"rules": []any{statsRule},
		}
	}
	return nil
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
// liveness probing after an apply. The stats API inbound (tag "api",
// ADR-012) is skipped: it is a localhost-only control listener, not a
// serving inbound, and probing it would only prove the collector's own
// endpoint answers.
func InboundPorts(raw []byte) ([]int, error) {
	listeners, err := InboundListeners(raw)
	if err != nil {
		return nil, err
	}
	ports := make([]int, 0, len(listeners))
	for _, l := range listeners {
		ports = append(ports, l.Port)
	}
	return ports, nil
}

// Listener is one serving inbound's listen socket, for liveness
// probing after an apply. Network is "tcp" or "udp": Hysteria2 is
// QUIC over UDP, so a TCP dial to its port would never answer and a
// TCP-only probe would fail every Hysteria2 apply (ADR-014 §3).
type Listener struct {
	Port    int
	Network string // "tcp" | "udp"
}

// InboundListeners parses the serving inbounds out of a desired
// config with their networks. The stats API inbound (tag "api",
// ADR-012) is skipped like in InboundPorts. The network comes from
// the Xray protocol, not the stream network name alone: "hysteria"
// inbounds listen on UDP even though their stream network is named
// "hysteria", and every other serving protocol Qiming generates
// listens on TCP.
func InboundListeners(raw []byte) ([]Listener, error) {
	var cfg struct {
		Inbounds []struct {
			Port     int    `json:"port"`
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("xrayconf: %w", err)
	}
	listeners := make([]Listener, 0, len(cfg.Inbounds))
	for _, in := range cfg.Inbounds {
		if in.Tag == StatsAPITag {
			continue
		}
		network := "tcp"
		if in.Protocol == "hysteria" {
			network = "udp"
		}
		listeners = append(listeners, Listener{Port: in.Port, Network: network})
	}
	return listeners, nil
}
