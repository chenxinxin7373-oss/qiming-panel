package agentproto

import (
	"encoding/json"
	"testing"
	"time"
)

func TestEnvelopeRoundTrip(t *testing.T) {
	hello := Hello{
		ProtocolVersion: ProtocolVersion,
		AgentVersion:    "v0.2.0-dev",
		Hostname:        "agent-1",
		XrayRunning:     true,
		Applied:         []AppliedVersion{{InboundID: 7, ConfigVersion: 3}},
	}
	frame, err := MarshalEnvelope("hello", hello)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}
	msgType, payload, err := UnmarshalEnvelope(frame)
	if err != nil {
		t.Fatalf("UnmarshalEnvelope: %v", err)
	}
	if msgType != "hello" {
		t.Fatalf("type = %q, want hello", msgType)
	}
	var back Hello
	if err := json.Unmarshal(payload, &back); err != nil {
		t.Fatalf("decode hello: %v", err)
	}
	if back.AgentVersion != hello.AgentVersion || len(back.Applied) != 1 ||
		back.Applied[0].InboundID != 7 || back.Applied[0].ConfigVersion != 3 {
		t.Fatalf("hello round-trip mismatch: %+v", back)
	}
}

func TestEnvelopeBadFrame(t *testing.T) {
	if _, _, err := UnmarshalEnvelope([]byte("{not json")); err == nil {
		t.Fatal("bad frame decoded without error")
	}
	if _, _, err := UnmarshalEnvelope([]byte(`{"type":"hello"}`)); err != nil {
		t.Fatalf("envelope without payload should decode: %v", err)
	}
}

func TestLogRequestResponseRoundTrip(t *testing.T) {
	req := LogRequest{RequestID: "req-9", MaxLines: 50, Keyword: "failed", Level: "error"}
	frame, err := MarshalEnvelope("log_request", req)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}
	msgType, payload, err := UnmarshalEnvelope(frame)
	if err != nil || msgType != "log_request" {
		t.Fatalf("unmarshal: type=%q err=%v", msgType, err)
	}
	var back LogRequest
	if err := json.Unmarshal(payload, &back); err != nil || back != req {
		t.Fatalf("log_request round-trip mismatch: %+v, %v", back, err)
	}
	resp := LogResponse{RequestID: "req-9", Lines: []string{"[Error] x"}, Matched: 1, Exists: true}
	frame, err = MarshalEnvelope("log_response", resp)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}
	msgType, payload, err = UnmarshalEnvelope(frame)
	if err != nil || msgType != "log_response" {
		t.Fatalf("unmarshal: type=%q err=%v", msgType, err)
	}
	var backResp LogResponse
	if err := json.Unmarshal(payload, &backResp); err != nil {
		t.Fatalf("decode log_response: %v", err)
	}
	if backResp.RequestID != "req-9" || len(backResp.Lines) != 1 || !backResp.Exists {
		t.Fatalf("log_response round-trip mismatch: %+v", backResp)
	}
}

func TestCommandResultJSON(t *testing.T) {
	cmd := Command{
		ID: "cmd-1-v2", InboundID: 1, ConfigVersion: 2,
		Kind: "apply_config", DesiredConfig: json.RawMessage(`{"inbounds":[]}`),
		Empty: true, IssuedAt: time.Now().UTC(),
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatalf("marshal command: %v", err)
	}
	var back Command
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal command: %v", err)
	}
	if back.InboundID != 1 || back.ConfigVersion != 2 || !back.Empty {
		t.Fatalf("command round-trip mismatch: %+v", back)
	}
}

func TestIsStale(t *testing.T) {
	now := time.Now()
	if IsStale(now.Add(-time.Minute), now) {
		t.Fatal("1 minute without contact is not stale (threshold is 3 heartbeats = 90s)")
	}
	if !IsStale(now.Add(-2*time.Minute), now) {
		t.Fatal("2 minutes without contact must be stale")
	}
	if IsStale(now, now) {
		t.Fatal("just-seen server is not stale")
	}
}

// TestHeartbeatHostMetricsRoundTrip (ADR-022): a heartbeat carrying
// the host snapshot + RTT survives the envelope, and an old
// heartbeat without them still decodes (nil Host, RTTMs 0) — the
// fields are backward compatible by construction.
func TestHeartbeatHostMetricsRoundTrip(t *testing.T) {
	cpu, mem, disk := 12.5, 45.0, 60.0
	hb := Heartbeat{
		AgentVersion: "v0.2.0-dev", XrayRunning: true, RTTMs: 42,
		Host:       &HostMetrics{CPUPercent: &cpu, MemPercent: &mem, DiskPercent: &disk},
		ReportedAt: time.Now().UTC().Truncate(time.Second),
	}
	frame, err := MarshalEnvelope("heartbeat", hb)
	if err != nil {
		t.Fatalf("MarshalEnvelope: %v", err)
	}
	msgType, payload, err := UnmarshalEnvelope(frame)
	if err != nil || msgType != "heartbeat" {
		t.Fatalf("unmarshal: type=%q err=%v", msgType, err)
	}
	var back Heartbeat
	if err := json.Unmarshal(payload, &back); err != nil {
		t.Fatalf("decode heartbeat: %v", err)
	}
	if back.RTTMs != 42 || back.Host == nil ||
		*back.Host.CPUPercent != 12.5 || *back.Host.MemPercent != 45 || *back.Host.DiskPercent != 60 {
		t.Fatalf("heartbeat round-trip mismatch: %+v", back)
	}
	// Old heartbeat JSON (no host / rtt_ms): decodes, fields absent.
	var old Heartbeat
	if err := json.Unmarshal([]byte(`{"agent_version":"v0.1.0","xray_running":true}`), &old); err != nil {
		t.Fatalf("decode old heartbeat: %v", err)
	}
	if old.Host != nil || old.RTTMs != 0 {
		t.Fatalf("old heartbeat must have nil Host and 0 RTTMs: %+v", old)
	}
	// A partial host snapshot (first sample: no CPU baseline) keeps
	// the measured fields and omits CPU on the wire.
	partial := Heartbeat{Host: &HostMetrics{MemPercent: &mem}}
	raw, _ := json.Marshal(partial)
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("decode partial heartbeat: %v", err)
	}
	host, ok := wire["host"].(map[string]any)
	if !ok {
		t.Fatalf("partial heartbeat has no host object: %s", raw)
	}
	if _, ok := host["cpu_percent"]; ok {
		t.Fatalf("partial host must omit cpu_percent: %s", raw)
	}
	if host["mem_percent"] != float64(45) {
		t.Fatalf("partial host mem_percent: %v", host["mem_percent"])
	}
}
