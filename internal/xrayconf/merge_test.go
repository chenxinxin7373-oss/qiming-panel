package xrayconf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func mergedPorts(t *testing.T, raw []byte) []int {
	t.Helper()
	var cfg struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
		Outbounds []struct {
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("merged config is not JSON: %v", err)
	}
	if len(cfg.Outbounds) != 1 || cfg.Outbounds[0].Protocol != "freedom" {
		t.Fatalf("merged outbounds = %+v, want one freedom", cfg.Outbounds)
	}
	ports := make([]int, 0, len(cfg.Inbounds))
	for _, in := range cfg.Inbounds {
		ports = append(ports, in.Port)
	}
	return ports
}

// TestMergeConfigsMultiple: two serving configs merge into one live
// config with both listeners, and the result passes Xray's own
// validation — merging must not produce a config Xray rejects.
func TestMergeConfigsMultiple(t *testing.T) {
	a, err := GenerateVLESSReality(testSpec(t, 24443, "11111111-2222-3333-4444-555555555555"))
	if err != nil {
		t.Fatalf("generate A: %v", err)
	}
	b, err := GenerateVLESSReality(testSpec(t, 24444, "22222222-2222-3333-4444-555555555555"))
	if err != nil {
		t.Fatalf("generate B: %v", err)
	}
	merged, err := MergeConfigs([][]byte{a, b}, 0)
	if err != nil {
		t.Fatalf("MergeConfigs: %v", err)
	}
	ports := mergedPorts(t, merged)
	if len(ports) != 2 || ports[0] != 24443 || ports[1] != 24444 {
		t.Fatalf("merged ports = %v, want [24443 24444]", ports)
	}
	if err := ValidateStructural(merged); err != nil {
		t.Fatalf("merged config fails structural validation: %v", err)
	}
	bin := filepath.Join("..", "..", ".tools", "xray", "xray")
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("xray binary not present at %s", bin)
	}
	if err := TestConfig(bin, merged); err != nil {
		t.Fatalf("merged config fails xray -test: %v", err)
	}
}

// TestMergeConfigsEmpty: an empty input, or only empty entries,
// merges to the canonical empty config; an empty entry mixed with a
// serving one contributes nothing.
func TestMergeConfigsEmpty(t *testing.T) {
	merged, err := MergeConfigs(nil, 0)
	if err != nil {
		t.Fatalf("MergeConfigs(nil, 0): %v", err)
	}
	if string(merged) != string(EmptyConfig()) {
		t.Fatalf("empty merge = %s, want the canonical empty config", merged)
	}
	merged, err = MergeConfigs([][]byte{EmptyConfig()}, 0)
	if err != nil {
		t.Fatalf("MergeConfigs(empty entry): %v", err)
	}
	if string(merged) != string(EmptyConfig()) {
		t.Fatalf("merge of an empty entry = %s, want the canonical empty config", merged)
	}
	a, err := GenerateVLESSReality(testSpec(t, 24443, "11111111-2222-3333-4444-555555555555"))
	if err != nil {
		t.Fatalf("generate A: %v", err)
	}
	merged, err = MergeConfigs([][]byte{EmptyConfig(), a, EmptyConfig()}, 0)
	if err != nil {
		t.Fatalf("MergeConfigs mixed: %v", err)
	}
	ports := mergedPorts(t, merged)
	if len(ports) != 1 || ports[0] != 24443 {
		t.Fatalf("mixed merge ports = %v, want [24443]", ports)
	}
}

// TestMergeConfigsDuplicatePort: two configs that listen on the same
// port fail the WHOLE merge — a merged config with a port clash can
// never be applied, so nothing is produced at all.
func TestMergeConfigsDuplicatePort(t *testing.T) {
	a, err := GenerateVLESSReality(testSpec(t, 24443, "11111111-2222-3333-4444-555555555555"))
	if err != nil {
		t.Fatalf("generate A: %v", err)
	}
	b, err := GenerateVLESSReality(testSpec(t, 24444, "22222222-2222-3333-4444-555555555555"))
	if err != nil {
		t.Fatalf("generate B: %v", err)
	}
	// Same port twice: the second config is a copy of the first.
	if _, err := MergeConfigs([][]byte{a, a}, 0); err == nil {
		t.Fatal("duplicate port merged without error")
	}
	// Different ports still merge fine (control).
	if _, err := MergeConfigs([][]byte{a, b}, 0); err != nil {
		t.Fatalf("different ports must merge: %v", err)
	}
}

// TestMergeConfigsStatsAPI: with a stats API port, the merged config
// gains the stats / policy / api sections, a dokodemo-door "api"
// inbound on 127.0.0.1:port, a blackhole "api" outbound and the
// routing rule — and the whole thing still passes Xray's own
// validation. With port 0 nothing is injected (pure merge).
func TestMergeConfigsStatsAPI(t *testing.T) {
	a, err := GenerateVLESSReality(testSpec(t, 24443, "11111111-2222-3333-4444-555555555555"))
	if err != nil {
		t.Fatalf("generate A: %v", err)
	}
	merged, err := MergeConfigs([][]byte{a}, 10085)
	if err != nil {
		t.Fatalf("MergeConfigs with stats: %v", err)
	}
	var cfg struct {
		Stats  map[string]any `json:"stats"`
		Policy struct {
			Levels map[string]map[string]bool `json:"levels"`
			System map[string]bool            `json:"system"`
		} `json:"policy"`
		API struct {
			Tag      string   `json:"tag"`
			Services []string `json:"services"`
		} `json:"api"`
		Inbounds []struct {
			Port     int    `json:"port"`
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Listen   string `json:"listen"`
		} `json:"inbounds"`
		Outbounds []struct {
			Protocol string `json:"protocol"`
			Tag      string `json:"tag"`
		} `json:"outbounds"`
		Routing struct {
			Rules []struct {
				InboundTag  []string `json:"inboundTag"`
				OutboundTag string   `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(merged, &cfg); err != nil {
		t.Fatalf("decode merged: %v", err)
	}
	if cfg.Stats == nil {
		t.Fatal("merged config lacks stats section")
	}
	if !cfg.Policy.Levels["0"]["statsUserUplink"] || !cfg.Policy.Levels["0"]["statsUserDownlink"] {
		t.Fatalf("policy levels = %+v, want user uplink+downlink", cfg.Policy.Levels)
	}
	if !cfg.Policy.System["statsInboundUplink"] || !cfg.Policy.System["statsInboundDownlink"] {
		t.Fatalf("policy system = %+v, want inbound uplink+downlink", cfg.Policy.System)
	}
	if cfg.API.Tag != "api" || len(cfg.API.Services) != 1 || cfg.API.Services[0] != "StatsService" {
		t.Fatalf("api section = %+v, want tag api + StatsService", cfg.API)
	}
	if len(cfg.Inbounds) != 2 || cfg.Inbounds[1].Port != 10085 || cfg.Inbounds[1].Tag != "api" ||
		cfg.Inbounds[1].Protocol != "dokodemo-door" || cfg.Inbounds[1].Listen != "127.0.0.1" {
		t.Fatalf("inbounds = %+v, want serving inbound + api inbound on 127.0.0.1:10085", cfg.Inbounds)
	}
	if len(cfg.Outbounds) != 2 || cfg.Outbounds[1].Protocol != "blackhole" || cfg.Outbounds[1].Tag != "api" {
		t.Fatalf("outbounds = %+v, want freedom + blackhole api", cfg.Outbounds)
	}
	if len(cfg.Routing.Rules) != 1 || len(cfg.Routing.Rules[0].InboundTag) != 1 ||
		cfg.Routing.Rules[0].InboundTag[0] != "api" || cfg.Routing.Rules[0].OutboundTag != "api" {
		t.Fatalf("routing = %+v, want api -> api", cfg.Routing)
	}
	// InboundPorts skips the api inbound: probing must only cover
	// serving inbounds.
	ports, err := InboundPorts(merged)
	if err != nil {
		t.Fatalf("InboundPorts: %v", err)
	}
	if len(ports) != 1 || ports[0] != 24443 {
		t.Fatalf("InboundPorts = %v, want [24443]", ports)
	}
	bin := filepath.Join("..", "..", ".tools", "xray", "xray")
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("xray binary not present at %s", bin)
	}
	if err := TestConfig(bin, merged); err != nil {
		t.Fatalf("merged config with stats fails xray -test: %v", err)
	}
	// The applier validates the merged config with ValidateWithXray
	// (structural checks + xray -test). The injected dokodemo-door
	// api inbound must pass it: it is skipped by the structural
	// check (no clients by design) and validated by xray -test.
	// This is the exact path that failed on the first e2e run
	// ("unsupported protocol dokodemo-door") before the skip.
	if err := ValidateWithXray(bin, merged); err != nil {
		t.Fatalf("merged config with stats fails ValidateWithXray: %v", err)
	}
	// Port 0: pure merge, no stats sections.
	plain, err := MergeConfigs([][]byte{a}, 0)
	if err != nil {
		t.Fatalf("MergeConfigs port 0: %v", err)
	}
	var plainCfg struct {
		Stats json.RawMessage `json:"stats"`
		API   json.RawMessage `json:"api"`
	}
	if err := json.Unmarshal(plain, &plainCfg); err != nil {
		t.Fatalf("decode plain merged: %v", err)
	}
	if plainCfg.Stats != nil || plainCfg.API != nil {
		t.Fatal("port 0 merge injected stats sections")
	}
	// The stats port colliding with a serving inbound fails the
	// whole merge — an Xray that cannot bind its API port must never
	// be applied.
	if _, err := MergeConfigs([][]byte{a}, 24443); err == nil {
		t.Fatal("stats port colliding with a serving inbound merged without error")
	}
	// The empty config never carries the API, even with a port.
	empty, err := MergeConfigs(nil, 10085)
	if err != nil {
		t.Fatalf("MergeConfigs(nil, 10085): %v", err)
	}
	if string(empty) != string(EmptyConfig()) {
		t.Fatalf("empty merge with stats port = %s, want the canonical empty config", empty)
	}
}

// TestMergeConfigsBadEntry: an unparsable entry fails the whole merge.
func TestMergeConfigsBadEntry(t *testing.T) {
	if _, err := MergeConfigs([][]byte{[]byte(`{not json`)}, 0); err == nil {
		t.Fatal("unparsable entry merged without error")
	}
}
