package xraystats

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestParseCounterName(t *testing.T) {
	cases := []struct {
		name string
		want Counter
		ok   bool
	}{
		{"user>>>11111111-2222-3333-4444-555555555555>>>traffic>>>uplink",
			Counter{KindUser, "11111111-2222-3333-4444-555555555555", "uplink"}, true},
		{"user>>>11111111-2222-3333-4444-555555555555>>>traffic>>>downlink",
			Counter{KindUser, "11111111-2222-3333-4444-555555555555", "downlink"}, true},
		{"inbound>>>qiming-7>>>traffic>>>uplink",
			Counter{KindInbound, "qiming-7", "uplink"}, true},
		{"inbound>>>api>>>traffic>>>downlink",
			Counter{KindInbound, "api", "downlink"}, true},
		// Not traffic counters — skipped, never an error.
		{"user>>>x>>>traffic>>>online", Counter{}, false},
		{"outbound>>>direct>>>traffic>>>uplink", Counter{}, false},
		{"user>>>x>>>traffic", Counter{}, false},
		{"inbound>>>>>>traffic>>>uplink", Counter{}, false},
		{"", Counter{}, false},
		{">>>traffic>>>uplink", Counter{}, false},
	}
	for _, c := range cases {
		got, ok := ParseCounterName(c.name)
		if ok != c.ok || got != c.want {
			t.Fatalf("ParseCounterName(%q) = %+v, %v; want %+v, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestQueryParsesCLIJSON(t *testing.T) {
	// The CLI prints protobuf JSON: zero-value counters omit
	// "value" entirely, and an empty result is {}.
	raw := []byte(`{"stat": [{"name": "user>>>u1>>>traffic>>>uplink", "value": 88}, {"name": "user>>>u1>>>traffic>>>downlink"}, {"name": "inbound>>>qiming-7>>>traffic>>>uplink", "value": 242}]}`)
	var resp queryResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Stat) != 3 || resp.Stat[0].Value != 88 || resp.Stat[1].Value != 0 || resp.Stat[2].Value != 242 {
		t.Fatalf("parsed stats = %+v", resp.Stat)
	}
	var empty queryResponse
	if err := json.Unmarshal([]byte(`{}`), &empty); err != nil {
		t.Fatalf("unmarshal {}: %v", err)
	}
	if len(empty.Stat) != 0 {
		t.Fatalf("empty response parsed %d stats", len(empty.Stat))
	}
}

func stubQuery(stats []Stat) func(context.Context, string, string) ([]Stat, error) {
	return func(context.Context, string, string) ([]Stat, error) { return stats, nil }
}

var errTestQuery = errors.New("test query error")

// TestPollerDeltas: the first poll only seeds baselines; the second
// reports the movement; a counter that goes down (Xray restart)
// reports its current value as the delta.
func TestPollerDeltas(t *testing.T) {
	ctx := context.Background()
	first := []Stat{
		{Name: "user>>>u1>>>traffic>>>uplink", Value: 100},
		{Name: "user>>>u1>>>traffic>>>downlink", Value: 50},
		{Name: "inbound>>>qiming-7>>>traffic>>>uplink", Value: 1000},
		{Name: "inbound>>>api>>>traffic>>>uplink", Value: 10},
	}
	second := []Stat{
		{Name: "user>>>u1>>>traffic>>>uplink", Value: 188},
		{Name: "user>>>u1>>>traffic>>>downlink", Value: 50}, // unchanged
		{Name: "inbound>>>qiming-7>>>traffic>>>uplink", Value: 1242},
		{Name: "inbound>>>api>>>traffic>>>uplink", Value: 10},
	}
	third := []Stat{ // Xray restarted: counters reset, then grew again.
		{Name: "user>>>u1>>>traffic>>>uplink", Value: 40},
		{Name: "user>>>u1>>>traffic>>>downlink", Value: 20},
		{Name: "inbound>>>qiming-7>>>traffic>>>uplink", Value: 500},
	}
	calls := 0
	rounds := [][]Stat{first, second, third}
	p := NewPoller("xray", "127.0.0.1:10085", WithQuery(func(context.Context, string, string) ([]Stat, error) {
		defer func() { calls++ }()
		return rounds[calls], nil
	}))

	snap, err := p.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	if len(snap.Users) != 0 || len(snap.Inbounds) != 0 {
		t.Fatalf("first poll reported %+v, want empty (baseline seed)", snap)
	}
	snap, err = p.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if d := snap.Users["u1"]; d.Up != 88 || d.Down != 0 {
		t.Fatalf("user u1 delta = %+v, want {88 0}", d)
	}
	if d := snap.Inbounds["qiming-7"]; d.Up != 242 || d.Down != 0 {
		t.Fatalf("inbound qiming-7 delta = %+v, want {242 0}", d)
	}
	// The api inbound's counters are parsed like any other inbound
	// counter here — the exclusion of the "api" tag lives in the
	// recorder (api/traffic.go), not in the poller.
	if d := snap.Inbounds["api"]; d.Up != 0 {
		t.Fatalf("api inbound delta = %+v, want 0 (unchanged)", d)
	}
	snap, err = p.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll 3: %v", err)
	}
	if d := snap.Users["u1"]; d.Up != 40 || d.Down != 20 {
		t.Fatalf("user u1 delta after restart = %+v, want {40 20}", d)
	}
	if d := snap.Inbounds["qiming-7"]; d.Up != 500 {
		t.Fatalf("inbound qiming-7 delta after restart = %+v, want {500 0}", d)
	}
}

// TestPollerNewCounterReportsFullValue is the regression test for
// the first e2e-traffic run: a user counter that appears AFTER the
// collector's first poll was created after that poll (value 0 at
// creation), so its whole current value is this interval's traffic
// — it must be reported, not swallowed as a baseline. The old code
// seeded every first-sighted counter and lost a new user's first
// bytes (the inbound delta was recorded while the user's first 74
// bytes vanished). A counter already present on the FIRST poll is
// still only seeded (Xray may predate the collector).
func TestPollerNewCounterReportsFullValue(t *testing.T) {
	ctx := context.Background()
	first := []Stat{
		{Name: "inbound>>>qiming-1>>>traffic>>>uplink", Value: 1000},
		{Name: "user>>>u-old>>>traffic>>>uplink", Value: 5000},
	}
	second := []Stat{
		{Name: "inbound>>>qiming-1>>>traffic>>>uplink", Value: 1305},
		{Name: "user>>>u-old>>>traffic>>>uplink", Value: 5000},
		// u-new connected after poll 1: its counter appears here
		// with the traffic of this interval only.
		{Name: "user>>>u-new>>>traffic>>>uplink", Value: 74},
		{Name: "user>>>u-new>>>traffic>>>downlink", Value: 0},
	}
	calls := 0
	rounds := [][]Stat{first, second}
	p := NewPoller("xray", "127.0.0.1:10085", WithQuery(func(context.Context, string, string) ([]Stat, error) {
		defer func() { calls++ }()
		return rounds[calls], nil
	}))

	snap, err := p.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	if len(snap.Users) != 0 || len(snap.Inbounds) != 0 {
		t.Fatalf("first poll reported %+v, want empty (baseline seed)", snap)
	}
	snap, err = p.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if d := snap.Users["u-new"]; d.Up != 74 || d.Down != 0 {
		t.Fatalf("new user delta = %+v, want {74 0} (first traffic must not be swallowed)", d)
	}
	if d := snap.Inbounds["qiming-1"]; d.Up != 305 || d.Down != 0 {
		t.Fatalf("inbound delta = %+v, want {305 0}", d)
	}
	if _, ok := snap.Users["u-old"]; ok {
		t.Fatalf("unchanged old user reported %+v, want nothing", snap.Users["u-old"])
	}
}

// TestPollerQueryErrorKeepsBaselines: a failed poll must not advance
// the baselines — the next good poll still reports the traffic the
// failed poll missed.
func TestPollerQueryErrorKeepsBaselines(t *testing.T) {
	ctx := context.Background()
	rounds := [][]Stat{
		{{Name: "user>>>u1>>>traffic>>>uplink", Value: 100}},
		nil, // failing round
		{{Name: "user>>>u1>>>traffic>>>uplink", Value: 150}},
	}
	calls := 0
	p := NewPoller("xray", "127.0.0.1:10085", WithQuery(func(context.Context, string, string) ([]Stat, error) {
		defer func() { calls++ }()
		if rounds[calls] == nil {
			return nil, errTestQuery
		}
		return rounds[calls], nil
	}))
	if _, err := p.Poll(ctx); err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	if _, err := p.Poll(ctx); err == nil {
		t.Fatal("failing query returned no error")
	}
	snap, err := p.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll 3: %v", err)
	}
	if d := snap.Users["u1"]; d.Up != 50 {
		t.Fatalf("user u1 delta = %+v, want {50 0}", d)
	}
}

// TestPollerSkipsUnknownCounters: counters that are not user/inbound
// traffic counters never reach the snapshot.
func TestPollerSkipsUnknownCounters(t *testing.T) {
	ctx := context.Background()
	first := []Stat{
		{Name: "user>>>u1>>>traffic>>>uplink", Value: 10},
		{Name: "outbound>>>direct>>>traffic>>>uplink", Value: 999},
		{Name: "user>>>u1>>>traffic>>>online", Value: 1},
	}
	second := []Stat{
		{Name: "user>>>u1>>>traffic>>>uplink", Value: 20},
		{Name: "outbound>>>direct>>>traffic>>>uplink", Value: 1999},
		{Name: "user>>>u1>>>traffic>>>online", Value: 2},
	}
	calls := 0
	rounds := [][]Stat{first, second}
	p := NewPoller("xray", "127.0.0.1:10085", WithQuery(func(context.Context, string, string) ([]Stat, error) {
		defer func() { calls++ }()
		return rounds[calls], nil
	}))
	if _, err := p.Poll(ctx); err != nil {
		t.Fatalf("Poll 1: %v", err)
	}
	snap, err := p.Poll(ctx)
	if err != nil {
		t.Fatalf("Poll 2: %v", err)
	}
	if len(snap.Users) != 1 || len(snap.Inbounds) != 0 {
		t.Fatalf("snapshot = %+v, want only u1", snap)
	}
	if d := snap.Users["u1"]; d.Up != 10 {
		t.Fatalf("user u1 delta = %+v, want {10 0}", d)
	}
}
