package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockBotAPI is a fake Telegram Bot API: it records sendMessage
// calls and serves canned getUpdates. It accepts any token.
type mockBotAPI struct {
	mu       sync.Mutex
	server   *httptest.Server
	sent     []sentMessage
	updates  []Update
	getMeErr string
}

type sentMessage struct {
	ChatID int64
	Text   string
}

func newMockBotAPI(t *testing.T, updates []Update) *mockBotAPI {
	t.Helper()
	m := &mockBotAPI{updates: updates}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Path: /bot<token>/<method>
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 2 || !strings.HasPrefix(parts[0], "bot") {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		method := parts[1]
		writeOK := func(result any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result})
		}
		switch method {
		case "getMe":
			if m.getMeErr != "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"ok":false,"error_code":401,"description":"Unauthorized"}`))
				return
			}
			writeOK(User{ID: 999, IsBot: true, FirstName: "Qiming", Username: "qiming_test_bot"})
		case "sendMessage":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			var chatID int64
			fmt.Sscanf(r.Form.Get("chat_id"), "%d", &chatID)
			m.mu.Lock()
			m.sent = append(m.sent, sentMessage{ChatID: chatID, Text: r.Form.Get("text")})
			m.mu.Unlock()
			writeOK(map[string]any{"message_id": len(m.sent), "chat": map[string]any{"id": chatID}, "text": r.Form.Get("text")})
		case "getUpdates":
			// Serve the canned updates once, then empty.
			m.mu.Lock()
			ups := m.updates
			m.updates = nil
			m.mu.Unlock()
			if ups == nil {
				ups = []Update{}
			}
			writeOK(ups)
		default:
			http.Error(w, "unknown method", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	m.server = srv
	return m
}

func (m *mockBotAPI) sentMessages() []sentMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]sentMessage, len(m.sent))
	copy(out, m.sent)
	return out
}

func TestClientGetMeAndSend(t *testing.T) {
	mock := newMockBotAPI(t, nil)
	c := NewClient(mock.server.URL, "test-token")
	me, err := c.GetMe(context.Background())
	if err != nil {
		t.Fatalf("GetMe: %v", err)
	}
	if me.Username != "qiming_test_bot" || !me.IsBot {
		t.Fatalf("getMe = %+v", me)
	}
	if err := c.SendMessage(context.Background(), 111111, "hello"); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	sent := mock.sentMessages()
	if len(sent) != 1 || sent[0].ChatID != 111111 || sent[0].Text != "hello" {
		t.Fatalf("sent = %v", sent)
	}
}

func TestClientUnauthorized(t *testing.T) {
	mock := newMockBotAPI(t, nil)
	mock.getMeErr = "Unauthorized"
	c := NewClient(mock.server.URL, "bad-token")
	if _, err := c.GetMe(context.Background()); err == nil {
		t.Fatalf("GetMe with a bad token must fail")
	}
}

func TestClientNoToken(t *testing.T) {
	c := NewClient("http://127.0.0.1:1", "")
	if _, err := c.GetMe(context.Background()); err == nil {
		t.Fatalf("GetMe without a token must fail before any request")
	}
}

func TestClientGetUpdates(t *testing.T) {
	updates := []Update{
		{UpdateID: 10, Message: &Message{MessageID: 1, Chat: Chat{ID: 111111, Type: "private"}, Text: "/status"}},
		{UpdateID: 11, Message: &Message{MessageID: 2, Chat: Chat{ID: 111111, Type: "private"}, Text: "plain text"}},
	}
	mock := newMockBotAPI(t, updates)
	c := NewClient(mock.server.URL, "test-token")
	got, err := c.GetUpdates(context.Background(), 0, 1)
	if err != nil {
		t.Fatalf("GetUpdates: %v", err)
	}
	if len(got) != 2 || got[0].UpdateID != 10 || got[1].Message.Text != "plain text" {
		t.Fatalf("updates = %+v", got)
	}
	// Second call: drained.
	got, err = c.GetUpdates(context.Background(), 12, 1)
	if err != nil {
		t.Fatalf("GetUpdates again: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("second GetUpdates = %v, want empty", got)
	}
}

func TestBotCommands(t *testing.T) {
	mock := newMockBotAPI(t, nil)
	c := NewClient(mock.server.URL, "test-token")
	bot := NewBot(c, []int64{111111}, map[string]CommandFunc{
		"/status": func(ctx context.Context, msg *Message) (string, error) { return "status-ok", nil },
		"/help":   func(ctx context.Context, msg *Message) (string, error) { return "help-ok", nil },
		"/start":  func(ctx context.Context, msg *Message) (string, error) { return "start-ok", nil },
		"/traffic": func(ctx context.Context, msg *Message) (string, error) { return "traffic-ok", nil },
		"/nodes":  func(ctx context.Context, msg *Message) (string, error) { return "nodes-ok", nil },
	})
	ctx := context.Background()
	reply := func(updateID int64, chatID int64, text string) string {
		t.Helper()
		if err := bot.HandleUpdate(ctx, Update{UpdateID: updateID, Message: &Message{MessageID: 1, Chat: Chat{ID: chatID, Type: "private"}, Text: text}}); err != nil {
			t.Fatalf("HandleUpdate %q: %v", text, err)
		}
		sent := mock.sentMessages()
		if len(sent) == 0 {
			t.Fatalf("HandleUpdate %q sent nothing", text)
		}
		return sent[len(sent)-1].Text
	}

	// /start works before binding and reveals the chat id.
	if got := reply(1, 222222, "/start"); !strings.Contains(got, "222222") {
		t.Fatalf("/start reply = %q, must contain the chat id", got)
	}
	// /status from an unbound chat is refused without leaking state.
	if got := reply(2, 222222, "/status"); !strings.Contains(got, "未绑定") || strings.Contains(got, "status-ok") {
		t.Fatalf("unbound /status reply = %q", got)
	}
	// /status from an admin chat runs the handler (with @suffix and args tolerated).
	if got := reply(3, 111111, "/status@qiming_test_bot extra"); got != "status-ok" {
		t.Fatalf("admin /status reply = %q", got)
	}
	// Unknown command gets help, not silence.
	if got := reply(4, 111111, "/bogus"); !strings.Contains(got, "未知命令") {
		t.Fatalf("unknown command reply = %q", got)
	}
	// Plain text is ignored silently.
	before := len(mock.sentMessages())
	if err := bot.HandleUpdate(ctx, Update{UpdateID: 5, Message: &Message{MessageID: 1, Chat: Chat{ID: 111111}, Text: "hello"}}); err != nil {
		t.Fatalf("plain text: %v", err)
	}
	if len(mock.sentMessages()) != before {
		t.Fatalf("plain text must not trigger a reply")
	}
	// Non-text messages are ignored.
	if err := bot.HandleUpdate(ctx, Update{UpdateID: 6, Message: &Message{MessageID: 1, Chat: Chat{ID: 111111}}}); err != nil {
		t.Fatalf("non-text: %v", err)
	}
	if len(mock.sentMessages()) != before {
		t.Fatalf("non-text must not trigger a reply")
	}
	// A handler error becomes a short failure reply, not a leak.
	errBot := NewBot(c, []int64{111111}, map[string]CommandFunc{
		"/status": func(ctx context.Context, msg *Message) (string, error) { return "", fmt.Errorf("db down: secret-path") },
	})
	if err := errBot.HandleUpdate(ctx, Update{UpdateID: 7, Message: &Message{MessageID: 1, Chat: Chat{ID: 111111}, Text: "/status"}}); err != nil {
		t.Fatalf("handler error: %v", err)
	}
	last := mock.sentMessages()
	if !strings.Contains(last[len(last)-1].Text, "执行失败") || strings.Contains(last[len(last)-1].Text, "secret-path") {
		t.Fatalf("error reply = %q", last[len(last)-1].Text)
	}
}

func TestBotNotify(t *testing.T) {
	mock := newMockBotAPI(t, nil)
	c := NewClient(mock.server.URL, "test-token")
	bot := NewBot(c, []int64{111111, 222222}, nil)
	if err := bot.Notify(context.Background(), "alert text"); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	sent := mock.sentMessages()
	if len(sent) != 2 {
		t.Fatalf("Notify sent %d messages, want 2 (one per admin)", len(sent))
	}
	// No admins: no-op, no error.
	empty := NewBot(c, nil, nil)
	if err := empty.Notify(context.Background(), "nobody"); err != nil {
		t.Fatalf("Notify with no admins: %v", err)
	}
	if len(mock.sentMessages()) != 2 {
		t.Fatalf("Notify with no admins must send nothing")
	}
}

func TestPollerRunsOnce(t *testing.T) {
	updates := []Update{
		{UpdateID: 5, Message: &Message{MessageID: 1, Chat: Chat{ID: 111111, Type: "private"}, Text: "/status"}},
	}
	mock := newMockBotAPI(t, updates)
	c := NewClient(mock.server.URL, "test-token")
	bot := NewBot(c, []int64{111111}, map[string]CommandFunc{
		"/status": func(ctx context.Context, msg *Message) (string, error) { return "polled-status", nil },
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		(&Poller{Client: c, Bot: bot, Timeout: time.Second, RetryWait: 100 * time.Millisecond}).Run(ctx)
		close(done)
	}()
	// The /status reply must arrive while the poller runs.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, s := range mock.sentMessages() {
			if s.Text == "polled-status" {
				cancel()
				<-done
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("poller never delivered the /status reply; sent = %v", mock.sentMessages())
}

func TestSendMessageTruncates(t *testing.T) {
	mock := newMockBotAPI(t, nil)
	c := NewClient(mock.server.URL, "test-token")
	long := strings.Repeat("x", 5000)
	if err := c.SendMessage(context.Background(), 111111, long); err != nil {
		t.Fatalf("SendMessage long: %v", err)
	}
	sent := mock.sentMessages()
	if len(sent[0].Text) > 4100 || !strings.Contains(sent[0].Text, "截断") {
		t.Fatalf("long message was not truncated: len=%d", len(sent[0].Text))
	}
}
