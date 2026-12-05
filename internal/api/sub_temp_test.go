package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
)

// Temporary subscriptions + User-Agent detection (v0.2 P1, ADR-013).

// doReqUA is doReq with an explicit User-Agent header (doReq sends
// none, which r.UserAgent() reads as "").
func doReqUA(t *testing.T, h http.Handler, method, path, body, cookie, ua string) (int, string, http.Header) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String(), rec.Header()
}

type issuedTemp struct {
	ID            int64  `json:"id"`
	Token         string `json:"token"`
	MaxUses       *int   `json:"max_uses"`
	UseCount      int    `json:"use_count"`
	ExpiresAt     string `json:"expires_at"`
	RemainingUses *int   `json:"remaining_uses"`
	Status        string `json:"status"`
}

// tempSetup builds a user with one VLESS inbound granted, and returns
// the handler, admin cookie and user id.
func tempSetup(t *testing.T) (http.Handler, string, int64) {
	t.Helper()
	_, _, h, admin := newSimpleTestServer(t, "fake")
	userID := protoTestUser(t, h, admin)
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple",
		`{"dest":"www.microsoft.com"}`, admin)
	expectCode(t, "simple vless create", code, http.StatusCreated, body)
	in := mustDecode[simpleCreated](t, body).Inbound
	protoGrant(t, h, admin, userID, in.ID)
	return h, admin, userID
}

func issueTemp(t *testing.T, h http.Handler, admin string, userID int64, reqBody string) issuedTemp {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID), reqBody, admin)
	expectCode(t, "issue temp subscription", code, http.StatusCreated, body)
	return mustDecode[issuedTemp](t, body)
}

func TestTempSubscriptionUseLimit(t *testing.T) {
	h, admin, userID := tempSetup(t)
	issued := issueTemp(t, h, admin, userID, `{"max_uses":2}`)
	if issued.MaxUses == nil || *issued.MaxUses != 2 || issued.UseCount != 0 ||
		issued.RemainingUses == nil || *issued.RemainingUses != 2 || issued.Status != "active" {
		t.Fatalf("issued temp subscription: %+v", issued)
	}
	// Two hits succeed; the third is 410 Gone.
	for i := 1; i <= 2; i++ {
		code, body, _ := doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
		expectCode(t, fmt.Sprintf("temp pull %d", i), code, http.StatusOK, body)
		if !strings.Contains(body, "vless://") {
			t.Fatalf("temp pull %d missing node:\n%s", i, body)
		}
	}
	code, body, _ := doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
	expectCode(t, "temp pull 3 (exhausted)", code, http.StatusGone, body)
	// The list endpoint shows the spent state (remaining 0, exhausted).
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID), "", admin)
	expectCode(t, "list subscriptions", code, http.StatusOK, body)
	subs := mustDecode[[]core.Subscription](t, body)
	if len(subs) != 1 || subs[0].UseCount != 2 || subs[0].RemainingUses == nil ||
		*subs[0].RemainingUses != 0 || subs[0].Status != "exhausted" {
		t.Fatalf("listed temp subscription: %+v", subs)
	}
	// A fourth hit stays 410: exhaustion is terminal, not flapping.
	code, _, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
	expectCode(t, "temp pull 4 (still exhausted)", code, http.StatusGone, "")
}

func TestTempSubscriptionExpiry(t *testing.T) {
	h, admin, userID := tempSetup(t)
	// Bad limits are rejected at issue time.
	code, _, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID),
		`{"max_uses":0}`, admin)
	expectCode(t, "max_uses 0 rejected", code, http.StatusBadRequest, "")
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID),
		`{"expires_at":"2020-01-01T00:00:00Z"}`, admin)
	expectCode(t, "past expires_at rejected", code, http.StatusBadRequest, "")
	code, _, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID),
		`{"expires_at":"not-a-date"}`, admin)
	expectCode(t, "malformed expires_at rejected", code, http.StatusBadRequest, "")

	issued := issueTemp(t, h, admin, userID,
		fmt.Sprintf(`{"expires_at":%q}`, time.Now().Add(150*time.Millisecond).Format(time.RFC3339Nano)))
	if issued.Status != "active" {
		t.Fatalf("issued temp subscription: %+v", issued)
	}
	code, _, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
	expectCode(t, "pull before expiry", code, http.StatusOK, "")
	time.Sleep(400 * time.Millisecond)
	code, body, _ := doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
	expectCode(t, "pull after expiry", code, http.StatusGone, body)
	if !strings.Contains(body, "expired") {
		t.Fatalf("expired body should say so: %q", body)
	}
	// An expired token does not consume a use: the hit before expiry
	// was the only one counted.
	code, body, _ = doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID), "", admin)
	expectCode(t, "list subscriptions", code, http.StatusOK, body)
	subs := mustDecode[[]core.Subscription](t, body)
	if len(subs) != 1 || subs[0].UseCount != 1 || subs[0].Status != "expired" {
		t.Fatalf("listed expired subscription: %+v", subs)
	}
}

// TestTempSubscriptionConcurrency proves the atomic counter (ADR-013):
// 40 concurrent hits on a max_uses=10 token yield exactly 10
// successes and 30 Gone — no overshoot, no lost count.
func TestTempSubscriptionConcurrency(t *testing.T) {
	h, admin, userID := tempSetup(t)
	issued := issueTemp(t, h, admin, userID, `{"max_uses":10}`)

	const goroutines = 40
	codes := make([]int, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code, _, _ := doReq(t, h, "GET", "/sub/"+issued.Token+"?client=links", "", "")
			codes[i] = code
		}(i)
	}
	wg.Wait()
	ok, gone, other := 0, 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusOK:
			ok++
		case http.StatusGone:
			gone++
		default:
			other++
		}
	}
	if ok != 10 || gone != 30 || other != 0 {
		t.Fatalf("concurrent pulls: ok=%d gone=%d other=%d (want 10/30/0)", ok, gone, other)
	}
	code, body, _ := doReq(t, h, "GET", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", userID), "", admin)
	expectCode(t, "list subscriptions", code, http.StatusOK, body)
	subs := mustDecode[[]core.Subscription](t, body)
	if len(subs) != 1 || subs[0].UseCount != 10 || subs[0].Status != "exhausted" {
		t.Fatalf("listed subscription after race: %+v", subs)
	}
}

func TestSubscriptionUserAgentDetection(t *testing.T) {
	h, admin, userID := tempSetup(t)
	issued := issueTemp(t, h, admin, userID, `{}`)

	cases := []struct {
		ua, client, want string
	}{
		{"Surge iOS/6.0.0", "", "[Proxy]"},
		{"Surge iOS/6.0.0", "", "vless, example.com, 443"},
		{"Loon/3.5.2", "", "VLESS,example.com,443"},
		{"ClashX/1.0", "", "proxies:"},
		{"Mihomo/1.0", "", "proxies:"},
		{"sing-box/1.11.0", "", `"type": "vless"`},
		{"curl/8.0", "", "vless://"},
		{"", "", "vless://"}, // no UA at all -> generic links
		// An explicit ?client= always wins over the User-Agent.
		{"Surge iOS/6.0.0", "clash", "proxies:"},
		{"Loon/3.5.2", "singbox", `"type": "vless"`},
	}
	for i, c := range cases {
		path := "/sub/" + issued.Token
		if c.client != "" {
			path += "?client=" + c.client
		}
		code, body, _ := doReqUA(t, h, "GET", path, "", "", c.ua)
		expectCode(t, fmt.Sprintf("UA case %d (%q/%q)", i, c.ua, c.client), code, http.StatusOK, body)
		if !strings.Contains(body, c.want) {
			t.Fatalf("UA case %d (%q/%q): body missing %q:\n%s", i, c.ua, c.client, c.want, body)
		}
	}
	// An unknown ?client= value keeps the historical Clash default.
	code, body, _ := doReq(t, h, "GET", "/sub/"+issued.Token+"?client=bogus", "", "")
	expectCode(t, "unknown client param", code, http.StatusOK, body)
	if !strings.Contains(body, "proxies:") {
		t.Fatalf("unknown client param should default to clash:\n%s", body)
	}
}

// TestSubscriptionSurgeLoonEndpoints covers ?client=surge|loon end to
// end, including the Surge Trojan omission (ADR-013): a user with a
// Trojan and a Shadowsocks node gets an ss line but no trojan line in
// Surge, and both nodes in Loon.
func TestSubscriptionSurgeLoonEndpoints(t *testing.T) {
	_, _, h, admin := newSimpleTestServer(t, "fake")
	userID := protoTestUser(t, h, admin)
	for _, req := range []string{
		`{"protocol":"trojan","port":8443,"dest":"www.microsoft.com"}`,
		`{"protocol":"shadowsocks","port":8388,"method":"aes-256-gcm"}`,
	} {
		code, body, _ := doReq(t, h, "POST", "/api/v1/admin/inbounds/simple", req, admin)
		expectCode(t, "simple create", code, http.StatusCreated, body)
		protoGrant(t, h, admin, userID, mustDecode[simpleCreated](t, body).Inbound.ID)
	}
	issued := issueTemp(t, h, admin, userID, `{}`)

	code, body, _ := doReq(t, h, "GET", "/sub/"+issued.Token+"?client=surge", "", "")
	expectCode(t, "surge subscription", code, http.StatusOK, body)
	if !strings.Contains(body, "[Proxy]") || !strings.Contains(body, "[Proxy Group]") {
		t.Fatalf("surge subscription missing sections:\n%s", body)
	}
	if !strings.Contains(body, "ss, example.com, 8388") {
		t.Fatalf("surge subscription missing ss node:\n%s", body)
	}
	if strings.Contains(body, "trojan,") {
		t.Fatalf("surge subscription must not contain a trojan line:\n%s", body)
	}

	code, body, _ = doReq(t, h, "GET", "/sub/"+issued.Token+"?client=loon", "", "")
	expectCode(t, "loon subscription", code, http.StatusOK, body)
	if !strings.Contains(body, "[Proxy]") || !strings.Contains(body, "[Proxy Group]") {
		t.Fatalf("loon subscription missing sections:\n%s", body)
	}
	if !strings.Contains(body, "Trojan,example.com,8443") || !strings.Contains(body, "Shadowsocks,example.com,8388") {
		t.Fatalf("loon subscription missing trojan/ss nodes:\n%s", body)
	}
}
