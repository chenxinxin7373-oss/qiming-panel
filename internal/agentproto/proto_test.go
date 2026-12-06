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
