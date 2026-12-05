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
	merged, err := MergeConfigs([][]byte{a, b})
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
	merged, err := MergeConfigs(nil)
	if err != nil {
		t.Fatalf("MergeConfigs(nil): %v", err)
	}
	if string(merged) != string(EmptyConfig()) {
		t.Fatalf("empty merge = %s, want the canonical empty config", merged)
	}
	merged, err = MergeConfigs([][]byte{EmptyConfig()})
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
	merged, err = MergeConfigs([][]byte{EmptyConfig(), a, EmptyConfig()})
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
	if _, err := MergeConfigs([][]byte{a, a}); err == nil {
		t.Fatal("duplicate port merged without error")
	}
	// Different ports still merge fine (control).
	if _, err := MergeConfigs([][]byte{a, b}); err != nil {
		t.Fatalf("different ports must merge: %v", err)
	}
}

// TestMergeConfigsBadEntry: an unparsable entry fails the whole merge.
func TestMergeConfigsBadEntry(t *testing.T) {
	if _, err := MergeConfigs([][]byte{[]byte(`{not json`)}); err == nil {
		t.Fatal("unparsable entry merged without error")
	}
}
