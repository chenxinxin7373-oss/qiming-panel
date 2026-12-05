package xrayconf

import (
	"encoding/json"
	"testing"
)

// TestGenerateEmitsStatsAttribution (ADR-012): every generated config
// carries the stats attribution fields — the inbound tag and each
// client's email (= the client's UUID) — and Xray accepts them on all
// three protocols. Without the email there is no user counter to
// attribute; without the tag there is no inbound counter to aggregate.
func TestGenerateEmitsStatsAttribution(t *testing.T) {
	uuid := "11111111-2222-3333-4444-555555555555"
	bin := xrayBin(t)

	check := func(t *testing.T, name string, raw []byte) {
		t.Helper()
		var parsed struct {
			Inbounds []struct {
				Tag      string `json:"tag"`
				Protocol string `json:"protocol"`
				Settings struct {
					Clients []struct {
						ID       string `json:"id"`
						Password string `json:"password"`
						Email    string `json:"email"`
					} `json:"clients"`
				} `json:"settings"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("%s: unmarshal: %v", name, err)
		}
		if len(parsed.Inbounds) != 1 {
			t.Fatalf("%s: %d inbounds", name, len(parsed.Inbounds))
		}
		in := parsed.Inbounds[0]
		if in.Tag != "qiming-7" {
			t.Fatalf("%s: tag = %q, want qiming-7", name, in.Tag)
		}
		if len(in.Settings.Clients) != 1 || in.Settings.Clients[0].Email != uuid {
			t.Fatalf("%s: clients = %+v, want one client with email %s", name, in.Settings.Clients, uuid)
		}
		if err := TestConfig(bin, raw); err != nil {
			t.Fatalf("%s: xray -test: %v", name, err)
		}
	}

	priv, pub := testRealityKeys(t)
	reality := RealityParams{
		Dest: "www.example.com:443", ServerNames: []string{"www.example.com"},
		PrivateKey: priv, PublicKey: pub, ShortID: "a1b2c3d4", Fingerprint: "chrome",
	}
	vless, err := GenerateVLESSReality(InboundSpec{
		Port: 24443, Tag: InboundTag(7),
		Clients: []ClientEntry{{ID: uuid, Flow: "xtls-rprx-vision", Email: uuid}},
		Reality: reality,
	})
	if err != nil {
		t.Fatalf("vless: %v", err)
	}
	check(t, "vless", vless)

	trojan, err := GenerateTrojanReality(TrojanSpec{
		Port: 24444, Tag: InboundTag(7),
		Clients: []TrojanClientEntry{{Password: "TestTrojanPassword22", Email: uuid}},
		Reality: reality,
	})
	if err != nil {
		t.Fatalf("trojan: %v", err)
	}
	check(t, "trojan", trojan)

	key, err := GenerateSS2022Key("2022-blake3-aes-256-gcm")
	if err != nil {
		t.Fatalf("GenerateSS2022Key: %v", err)
	}
	ss2022, err := GenerateShadowsocks(ShadowsocksSpec{
		Port: 24445, Tag: InboundTag(7), Method: "2022-blake3-aes-256-gcm", Password: key,
		Clients: []SSClientEntry{{Password: key, Email: uuid}},
	})
	if err != nil {
		t.Fatalf("ss2022: %v", err)
	}
	check(t, "ss2022", ss2022)

	legacy, err := GenerateShadowsocks(ShadowsocksSpec{
		Port: 24446, Tag: InboundTag(7), Method: "aes-256-gcm",
		Clients: []SSClientEntry{{Password: "TestLegacyPassword22", Method: "aes-256-gcm", Email: uuid}},
	})
	if err != nil {
		t.Fatalf("ss legacy: %v", err)
	}
	check(t, "ss legacy", legacy)
}

// TestInboundTagRoundTrip: the tag format and its parser agree, and
// foreign tags (the stats API's own "api" tag, hand-edited tags) do
// not parse as inbound ids.
func TestInboundTagRoundTrip(t *testing.T) {
	if got := InboundTag(7); got != "qiming-7" {
		t.Fatalf("InboundTag(7) = %q", got)
	}
	for _, tc := range []struct {
		tag string
		id  int64
		ok  bool
	}{
		{"qiming-7", 7, true},
		{"qiming-123", 123, true},
		{"api", 0, false},
		{"qiming-", 0, false},
		{"qiming-0", 0, false},
		{"qiming-abc", 0, false},
		{"other-7", 0, false},
		{"", 0, false},
	} {
		id, ok := ParseInboundTag(tc.tag)
		if ok != tc.ok || id != tc.id {
			t.Fatalf("ParseInboundTag(%q) = %d, %v; want %d, %v", tc.tag, id, ok, tc.id, tc.ok)
		}
	}
}
