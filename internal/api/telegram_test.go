package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockTelegramAPI is a fake Telegram Bot API for the admin-API
// tests: getMe returns a fixed bot, sendMessage records deliveries,
// getUpdates serves one canned /status update (once) and then
// nothing. It accepts any token.
type mockTelegramAPI struct {
	mu      sync.Mutex
	server  *httptest.Server
	sent    []telegramSent
	updates bool // whether the canned /status update is still pending
}

type telegramSent struct {
	ChatID int64
	Text   string
}

func newMockTelegramAPI(t *testing.T) *mockTelegramAPI {
	t.Helper()
	m := &mockTelegramAPI{updates: true}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 2 || !strings.HasPrefix(parts[0], "bot") {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		writeOK := func(result any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result})
		}
		switch parts[1] {
		case "getMe":
			writeOK(map[string]any{"id": 999, "is_bot": true, "first_name": "Qiming", "username": "qiming_test_bot"})
		case "sendMessage":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			var chatID int64
			fmt.Sscanf(r.Form.Get("chat_id"), "%d", &chatID)
			m.mu.Lock()
			m.sent = append(m.sent, telegramSent{ChatID: chatID, Text: r.Form.Get("text")})
			m.mu.Unlock()
			writeOK(map[string]any{"message_id": len(m.sent)})
		case "getUpdates":
			m.mu.Lock()
			pending := m.updates
			m.updates = false
			m.mu.Unlock()
			if pending {
				writeOK([]any{map[string]any{
					"update_id": 1,
					"message": map[string]any{
						"message_id": 1,
						"chat":       map[string]any{"id": 111111, "type": "private"},
						"text":       "/status",
					},
				}})
				return
			}
			writeOK([]any{})
		default:
			http.Error(w, "unknown method", http.StatusNotFound)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockTelegramAPI) sentMessages() []telegramSent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]telegramSent, len(m.sent))
	copy(out, m.sent)
	return out
}

func (m *mockTelegramAPI) waitForText(t *testing.T, substr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, s := range m.sentMessages() {
			if strings.Contains(s.Text, substr) {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("mock telegram never received a message containing %q; sent = %v", substr, m.sentMessages())
}

func TestTelegramSettingsAndPoller(t *testing.T) {
	mock := newMockTelegramAPI(t)
	t.Setenv("QIMING_TELEGRAM_API_BASE", mock.server.URL)
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	// Initially unconfigured and not running.
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/telegram/status", "", admin)
	expectCode(t, "telegram status initially", code, http.StatusOK, body)
	var status telegramStatusResponse
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("status decode: %v", err)
	}
	if status.Configured || status.Running {
		t.Fatalf("initial status = %+v, want unconfigured", status)
	}

	// Test without a token is refused.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/telegram/test", `{"chat_id":111111}`, admin)
	expectCode(t, "telegram test without token", code, http.StatusBadRequest, body)

	// Bad settings are refused.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/telegram/settings",
		`{"bot_token":"has space","admin_chat_ids":"111111"}`, admin)
	expectCode(t, "token with space", code, http.StatusBadRequest, body)
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/telegram/settings",
		`{"admin_chat_ids":"not-a-number"}`, admin)
	expectCode(t, "bad admin chat ids", code, http.StatusBadRequest, body)

	// Configure: the poller starts in place, consumes the canned
	// /status update, and replies through the mock.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/telegram/settings",
		`{"bot_token":"test-token","admin_chat_ids":"111111","enabled":true}`, admin)
	expectCode(t, "telegram settings", code, http.StatusOK, body)
	if strings.Contains(body, "test-token") {
		t.Fatalf("settings response must never echo the token: %s", body)
	}
	// The status endpoint reports configured + running (the poller
	// starts synchronously in the settings handler).
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/telegram/status", "", admin)
	expectCode(t, "telegram status after settings", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("status decode: %v", err)
	}
	if !status.Configured || !status.Enabled || !status.Running {
		t.Fatalf("status after settings = %+v, want configured+enabled+running", status)
	}
	if len(status.AdminChats) != 1 || status.AdminChats[0] != 111111 {
		t.Fatalf("admin chats = %v", status.AdminChats)
	}
	// The poller delivers the /status reply (live store read).
	mock.waitForText(t, "Qiming 状态", 5*time.Second)

	// The test endpoint proves the token + delivery.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/telegram/test", `{"chat_id":111111}`, admin)
	expectCode(t, "telegram test", code, http.StatusOK, body)
	var testResp struct {
		Username string `json:"username"`
		ChatID   int64  `json:"chat_id"`
	}
	if err := json.Unmarshal([]byte(body), &testResp); err != nil {
		t.Fatalf("test decode: %v", err)
	}
	if testResp.Username != "qiming_test_bot" || testResp.ChatID != 111111 {
		t.Fatalf("test response = %+v", testResp)
	}
	mock.waitForText(t, "测试消息", 5*time.Second)

	// Manual notify reaches the bound admin chat.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/telegram/notify", `{"text":"hello admins"}`, admin)
	expectCode(t, "telegram notify", code, http.StatusOK, body)
	mock.waitForText(t, "hello admins", 5*time.Second)

	// Disabling stops the poller; notify then refuses.
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/telegram/settings", `{"enabled":false}`, admin)
	expectCode(t, "disable telegram", code, http.StatusOK, body)
	code, body, _ = doReq(t, h, "GET", "/api/v1/admin/telegram/status", "", admin)
	expectCode(t, "status after disable", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("status decode: %v", err)
	}
	if status.Running {
		t.Fatalf("status after disable = %+v, want not running", status)
	}
	code, body, _ = doReq(t, h, "POST", "/api/v1/admin/telegram/notify", `{"text":"x"}`, admin)
	expectCode(t, "notify while stopped", code, http.StatusBadRequest, body)
}

func TestTelegramConfigFromEnv(t *testing.T) {
	mock := newMockTelegramAPI(t)
	t.Setenv("QIMING_TELEGRAM_API_BASE", mock.server.URL)
	t.Setenv("QIMING_TELEGRAM_BOT_TOKEN", "env-token")
	t.Setenv("QIMING_TELEGRAM_ADMIN_CHAT_IDS", "222222")
	_, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")

	// The env token counts as configured (the DB setting, when
	// present, overrides it — tested by the settings flow above).
	code, body, _ := doReq(t, h, "GET", "/api/v1/admin/telegram/status", "", admin)
	expectCode(t, "telegram status from env", code, http.StatusOK, body)
	var status telegramStatusResponse
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("status decode: %v", err)
	}
	if !status.Configured || !status.Enabled {
		t.Fatalf("status from env = %+v, want configured+enabled", status)
	}
	if len(status.AdminChats) != 1 || status.AdminChats[0] != 222222 {
		t.Fatalf("admin chats from env = %v", status.AdminChats)
	}
}
