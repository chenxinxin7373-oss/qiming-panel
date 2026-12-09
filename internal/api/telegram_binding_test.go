// Telegram 用户绑定与重置通知测试 (v0.3, ADR-035).
//
// 绑定接口尚未在 router.go 接线（由协调人统一做），所以绑定端点
// 用临时 mux 注册（同 ADR-034 的 TestRoutingReconciliation* 的做法）；
// bot 的 /start 与 /unbind 直接调 telegramDispatchUpdate，不真的连
// Telegram——发信走 QIMING_TELEGRAM_API_BASE 指向的 mock（见
// telegram_test.go 的 newMockTelegramAPI）。
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/store"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/telegram"
	_ "github.com/mattn/go-sqlite3"
)

// newBindingTestEnv 建一个带 mock Bot API 的测试环境：env 必须在
// NewServer 之前设好（telegramAPIBase 在构造时从环境读）。
func newBindingTestEnv(t *testing.T) (*store.SQLiteStore, *Server, http.Handler, *mockTelegramAPI) {
	t.Helper()
	mock := newMockTelegramAPI(t)
	t.Setenv("QIMING_TELEGRAM_API_BASE", mock.server.URL)
	st, _, _ := newWriteTestServer(t)
	srv := NewServer(st, "test")
	return st, srv, srv.Handler(), mock
}

// bindingTestMux 用临时 mux 注册三个绑定接口（router.go 未接线）。
func bindingTestMux(srv *Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/admin/users/{id}/telegram/bind-code", srv.handleTelegramBindCode)
	mux.HandleFunc("GET /api/v1/admin/users/{id}/telegram", srv.handleTelegramBindingStatus)
	mux.HandleFunc("DELETE /api/v1/admin/users/{id}/telegram", srv.handleTelegramUnbind)
	return mux
}

// startTestTelegramBot 经 settings 接口启动 bot（mock token），并把
// bot 用户名写死，避免 getMe 异步回填带来的竞态。
func startTestTelegramBot(t *testing.T, h http.Handler, admin string, srv *Server) {
	t.Helper()
	code, body, _ := doReq(t, h, "POST", "/api/v1/admin/telegram/settings",
		`{"bot_token":"test-token","admin_chat_ids":"111111","enabled":true}`, admin)
	expectCode(t, "start test telegram bot", code, http.StatusOK, body)
	srv.telegramMu.Lock()
	srv.telegramUsername = "qiming_test_bot"
	srv.telegramMu.Unlock()
	t.Cleanup(srv.StopTelegramBot)
}

func createBindingTestUser(t *testing.T, st *store.SQLiteStore, username string) *core.User {
	t.Helper()
	hash, err := HashPassword("UserPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	u := &core.User{
		Username: username, PasswordHash: hash, Role: core.RoleUser,
		Status: core.StatusActive, TrafficResetDay: 1,
	}
	if err := st.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("CreateUser %s: %v", username, err)
	}
	return u
}

func testTelegramBot(t *testing.T, srv *Server) *telegram.Bot {
	t.Helper()
	srv.telegramMu.Lock()
	defer srv.telegramMu.Unlock()
	if srv.telegramBot == nil {
		t.Fatal("telegram bot is not running")
	}
	return srv.telegramBot
}

// dispatchBotText 模拟一条来自 chatID 的 Telegram 消息走分发入口。
func dispatchBotText(t *testing.T, srv *Server, bot *telegram.Bot, chatID int64, text string) {
	t.Helper()
	err := srv.telegramDispatchUpdate(context.Background(), bot, telegram.Update{
		UpdateID: 1000 + chatID,
		Message: &telegram.Message{
			MessageID: 1,
			Chat:      telegram.Chat{ID: chatID, Type: "private"},
			Text:      text,
		},
	})
	if err != nil {
		t.Fatalf("dispatch %q: %v", text, err)
	}
}

// sentToChat 返回 mock 发往某 chat 的消息（按发送顺序）。
func sentToChat(mock *mockTelegramAPI, chatID int64) []telegramSent {
	var out []telegramSent
	for _, s := range mock.sentMessages() {
		if s.ChatID == chatID {
			out = append(out, s)
		}
	}
	return out
}

func lastSentToChat(t *testing.T, mock *mockTelegramAPI, chatID int64) telegramSent {
	t.Helper()
	sent := sentToChat(mock, chatID)
	if len(sent) == 0 {
		t.Fatalf("mock sent nothing to chat %d (all sent = %v)", chatID, mock.sentMessages())
	}
	return sent[len(sent)-1]
}

func TestTelegramBindingMigrationColumns(t *testing.T) {
	_, _, dsn := newWriteTestServer(t)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM pragma_table_info('users') WHERE name IN ('telegram_chat_id','telegram_bind_code_hash','telegram_bind_expires_at')`)
	if err != nil {
		t.Fatalf("pragma query: %v", err)
	}
	var cols []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		cols = append(cols, name)
	}
	_ = rows.Close()
	if len(cols) != 3 {
		t.Fatalf("telegram columns = %v, want all 3", cols)
	}
	var idx string
	err = db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='users' AND name='idx_users_telegram_chat_id'`).Scan(&idx)
	if err != nil {
		t.Fatalf("telegram chat index missing: %v", err)
	}
}

func TestTelegramBindFlow(t *testing.T) {
	st, srv, h, mock := newBindingTestEnv(t)
	admin := login(t, h, "admin", "AdminPass123")
	alice := createBindingTestUser(t, st, "alice")
	mux := bindingTestMux(srv)
	ctx := context.Background()

	// 未绑定时状态接口返回 bound=false + chat_id null。
	code, body, _ := doReq(t, mux, "GET", fmt.Sprintf("/api/v1/admin/users/%d/telegram", alice.ID), "", "")
	expectCode(t, "binding status before bind", code, http.StatusOK, body)
	var status telegramBindingStatusResponse
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("status decode: %v", err)
	}
	if status.Bound || status.ChatID != nil {
		t.Fatalf("status before bind = %+v, want unbound", status)
	}

	startTestTelegramBot(t, h, admin, srv)

	// 生成绑定码：8 位无歧义字符，15 分钟过期，deep link 带 bot 名。
	code, body, _ = doReq(t, mux, "POST", fmt.Sprintf("/api/v1/admin/users/%d/telegram/bind-code", alice.ID), "", "")
	expectCode(t, "bind-code", code, http.StatusOK, body)
	var bc telegramBindCodeResponse
	if err := json.Unmarshal([]byte(body), &bc); err != nil {
		t.Fatalf("bind-code decode: %v", err)
	}
	if len(bc.BindCode) != 8 {
		t.Fatalf("bind code %q: want 8 chars", bc.BindCode)
	}
	for _, ch := range bc.BindCode {
		if !strings.ContainsRune(telegramBindCodeAlphabet, ch) {
			t.Fatalf("bind code %q contains ambiguous char %q", bc.BindCode, ch)
		}
	}
	if ttl := time.Until(bc.ExpiresAt); ttl < 14*time.Minute || ttl > 16*time.Minute {
		t.Fatalf("bind code expires in %v, want ~15m", ttl)
	}
	if bc.BotUsername != "qiming_test_bot" {
		t.Fatalf("bot username = %q", bc.BotUsername)
	}
	if bc.DeepLink != "https://t.me/qiming_test_bot?start="+bc.BindCode {
		t.Fatalf("deep link = %q", bc.DeepLink)
	}
	// 库里只存 hash，不存明文。
	stored, err := st.GetUserByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if stored.TelegramBindCodeHash == "" || stored.TelegramBindCodeHash == bc.BindCode {
		t.Fatalf("bind code hash not stored as hash: %q", stored.TelegramBindCodeHash)
	}
	if stored.TelegramBindCodeHash != hashTelegramBindCode(bc.BindCode) {
		t.Fatalf("stored hash does not match the issued code")
	}

	// 模拟 bot 的 /start：绑定成功，码一次失效。
	bot := testTelegramBot(t, srv)
	dispatchBotText(t, srv, bot, 777001, "/start "+bc.BindCode)
	if got := lastSentToChat(t, mock, 777001).Text; !strings.Contains(got, "绑定成功") || !strings.Contains(got, "alice") {
		t.Fatalf("/start reply = %q, want bind success for alice", got)
	}
	stored, err = st.GetUserByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if stored.TelegramChatID == nil || *stored.TelegramChatID != 777001 {
		t.Fatalf("chat_id after bind = %v, want 777001", stored.TelegramChatID)
	}
	if stored.TelegramBindCodeHash != "" || stored.TelegramBindExpiresAt != nil {
		t.Fatalf("bind code not cleared after use: hash=%q expires=%v", stored.TelegramBindCodeHash, stored.TelegramBindExpiresAt)
	}
	code, body, _ = doReq(t, mux, "GET", fmt.Sprintf("/api/v1/admin/users/%d/telegram", alice.ID), "", "")
	expectCode(t, "binding status after bind", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("status decode: %v", err)
	}
	if !status.Bound || status.ChatID == nil || *status.ChatID != 777001 {
		t.Fatalf("status after bind = %+v, want bound 777001", status)
	}

	// 同一码二次使用失败。
	dispatchBotText(t, srv, bot, 777001, "/start "+bc.BindCode)
	if got := lastSentToChat(t, mock, 777001).Text; !strings.Contains(got, "绑定码无效或已过期") {
		t.Fatalf("second /start reply = %q, want invalid-code message", got)
	}

	// 过期码被拒，且不改已绑的 chat_id。
	code, body, _ = doReq(t, mux, "POST", fmt.Sprintf("/api/v1/admin/users/%d/telegram/bind-code", alice.ID), "", "")
	expectCode(t, "bind-code again", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &bc); err != nil {
		t.Fatalf("bind-code decode: %v", err)
	}
	stored, _ = st.GetUserByID(ctx, alice.ID)
	past := time.Now().Add(-time.Minute)
	stored.TelegramBindExpiresAt = &past
	if err := st.UpdateUser(ctx, stored); err != nil {
		t.Fatalf("expire code: %v", err)
	}
	dispatchBotText(t, srv, bot, 777001, "/start "+bc.BindCode)
	if got := lastSentToChat(t, mock, 777001).Text; !strings.Contains(got, "绑定码无效或已过期") {
		t.Fatalf("expired /start reply = %q, want invalid-code message", got)
	}
	stored, _ = st.GetUserByID(ctx, alice.ID)
	if stored.TelegramChatID == nil || *stored.TelegramChatID != 777001 {
		t.Fatalf("chat_id after expired code = %v, want still 777001", stored.TelegramChatID)
	}

	// 管理员 DELETE 解绑。
	code, body, _ = doReq(t, mux, "DELETE", fmt.Sprintf("/api/v1/admin/users/%d/telegram", alice.ID), "", "")
	expectCode(t, "unbind", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &status); err != nil {
		t.Fatalf("unbind decode: %v", err)
	}
	if status.Bound || status.ChatID != nil {
		t.Fatalf("status after unbind = %+v, want unbound", status)
	}
	stored, _ = st.GetUserByID(ctx, alice.ID)
	if stored.TelegramChatID != nil {
		t.Fatalf("chat_id after unbind = %v, want nil", stored.TelegramChatID)
	}
}

func TestTelegramUnbindCommand(t *testing.T) {
	st, srv, h, mock := newBindingTestEnv(t)
	admin := login(t, h, "admin", "AdminPass123")
	alice := createBindingTestUser(t, st, "alice")
	mux := bindingTestMux(srv)
	ctx := context.Background()
	startTestTelegramBot(t, h, admin, srv)
	bot := testTelegramBot(t, srv)

	bind := func() {
		t.Helper()
		code, body, _ := doReq(t, mux, "POST", fmt.Sprintf("/api/v1/admin/users/%d/telegram/bind-code", alice.ID), "", "")
		expectCode(t, "bind-code", code, http.StatusOK, body)
		var bc telegramBindCodeResponse
		if err := json.Unmarshal([]byte(body), &bc); err != nil {
			t.Fatalf("bind-code decode: %v", err)
		}
		dispatchBotText(t, srv, bot, 777001, "/start "+bc.BindCode)
	}

	// 绑定的 chat_id 可解绑。
	bind()
	dispatchBotText(t, srv, bot, 777001, "/unbind")
	if got := lastSentToChat(t, mock, 777001).Text; !strings.Contains(got, "已解绑") {
		t.Fatalf("/unbind reply = %q, want unbound message", got)
	}
	stored, _ := st.GetUserByID(ctx, alice.ID)
	if stored.TelegramChatID != nil {
		t.Fatalf("chat_id after /unbind = %v, want nil", stored.TelegramChatID)
	}

	// 陌生 chat_id 解绑失败，且不改数据。
	bind()
	dispatchBotText(t, srv, bot, 999999, "/unbind")
	if got := lastSentToChat(t, mock, 999999).Text; !strings.Contains(got, "你还没有绑定") {
		t.Fatalf("stranger /unbind reply = %q, want not-bound message", got)
	}
	stored, _ = st.GetUserByID(ctx, alice.ID)
	if stored.TelegramChatID == nil || *stored.TelegramChatID != 777001 {
		t.Fatalf("chat_id after stranger /unbind = %v, want still 777001", stored.TelegramChatID)
	}
}

func TestTelegramNotifyOnPasswordReset(t *testing.T) {
	st, srv, h, mock := newBindingTestEnv(t)
	admin := login(t, h, "admin", "AdminPass123")
	alice := createBindingTestUser(t, st, "alice")
	bob := createBindingTestUser(t, st, "bob")
	mux := bindingTestMux(srv)
	startTestTelegramBot(t, h, admin, srv)
	bot := testTelegramBot(t, srv)

	// alice 绑定到 777001。
	code, body, _ := doReq(t, mux, "POST", fmt.Sprintf("/api/v1/admin/users/%d/telegram/bind-code", alice.ID), "", "")
	expectCode(t, "bind-code", code, http.StatusOK, body)
	var bc telegramBindCodeResponse
	if err := json.Unmarshal([]byte(body), &bc); err != nil {
		t.Fatalf("bind-code decode: %v", err)
	}
	dispatchBotText(t, srv, bot, 777001, "/start "+bc.BindCode)

	type notifyResp struct {
		TelegramNotified bool    `json:"telegram_notified"`
		TelegramReason   *string `json:"telegram_reason"`
	}

	// 已绑定用户：收到通知，消息里绝不含新密码。
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/password", alice.ID),
		`{"password":"NewPass1234","notify_telegram":true}`, admin)
	expectCode(t, "password reset with notify", code, http.StatusOK, body)
	var nr notifyResp
	if err := json.Unmarshal([]byte(body), &nr); err != nil {
		t.Fatalf("notify response decode: %v", err)
	}
	if !nr.TelegramNotified || nr.TelegramReason != nil {
		t.Fatalf("notify response = %+v, want notified=true, no reason", nr)
	}
	var notice string
	for _, s := range sentToChat(mock, 777001) {
		if strings.Contains(s.Text, "您的登录密码已被管理员重置") {
			notice = s.Text
		}
	}
	if notice == "" {
		t.Fatalf("no password-reset notice to chat 777001; sent = %v", mock.sentMessages())
	}
	if strings.Contains(notice, "NewPass1234") {
		t.Fatalf("notice must never contain the new password: %q", notice)
	}
	// 密码确实改了：新密码能登录。
	_ = login(t, h, "alice", "NewPass1234")

	// 未绑定用户：重置成功，telegram_notified=false + 原因，且不发信。
	before := len(mock.sentMessages())
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/password", bob.ID),
		`{"password":"BobPass1234","notify_telegram":true}`, admin)
	expectCode(t, "password reset unbound with notify", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &nr); err != nil {
		t.Fatalf("notify response decode: %v", err)
	}
	if nr.TelegramNotified || nr.TelegramReason == nil || *nr.TelegramReason != "用户未绑定 Telegram" {
		t.Fatalf("unbound notify response = %+v, want notified=false + 未绑定原因", nr)
	}
	if got := len(mock.sentMessages()); got != before {
		t.Fatalf("unbound reset sent %d messages, want none new", got-before)
	}
	_ = login(t, h, "bob", "BobPass1234")

	// 默认不通知：不带 notify_telegram 时 telegram_notified=false。
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/password", alice.ID),
		`{"password":"AnotherPass123"}`, admin)
	expectCode(t, "password reset without notify", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &nr); err != nil {
		t.Fatalf("notify response decode: %v", err)
	}
	if nr.TelegramNotified {
		t.Fatalf("default notify response = %+v, want notified=false", nr)
	}
}

func TestTelegramNotifyWithoutBot(t *testing.T) {
	// 不配 mock、不启动 bot：notify 不让重置失败。用户先直接写库
	// 绑定（不经过 bot），这样才能走到“bot 未运行”这个分支——
	// 未绑定用户会先因“未绑定”返回，那是另一条分支。
	st, h, _ := newWriteTestServer(t)
	admin := login(t, h, "admin", "AdminPass123")
	alice := createBindingTestUser(t, st, "alice")
	chatID := int64(777001)
	alice.TelegramChatID = &chatID
	if err := st.UpdateUser(context.Background(), alice); err != nil {
		t.Fatalf("bind alice in store: %v", err)
	}

	type notifyResp struct {
		TelegramNotified bool    `json:"telegram_notified"`
		TelegramReason   *string `json:"telegram_reason"`
	}
	code, body, _ := doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/password", alice.ID),
		`{"password":"NewPass1234","notify_telegram":true}`, admin)
	expectCode(t, "password reset without bot", code, http.StatusOK, body)
	var nr notifyResp
	if err := json.Unmarshal([]byte(body), &nr); err != nil {
		t.Fatalf("notify response decode: %v", err)
	}
	if nr.TelegramNotified || nr.TelegramReason == nil || *nr.TelegramReason != "Telegram bot 未运行" {
		t.Fatalf("no-bot notify response = %+v, want notified=false + bot 未运行", nr)
	}
	// 重置本身成功：新密码能登录。
	_ = login(t, h, "alice", "NewPass1234")
}

func TestTelegramNotifyOnTrafficResetAndRevoke(t *testing.T) {
	st, srv, h, mock := newBindingTestEnv(t)
	admin := login(t, h, "admin", "AdminPass123")
	alice := createBindingTestUser(t, st, "alice")
	mux := bindingTestMux(srv)
	startTestTelegramBot(t, h, admin, srv)
	bot := testTelegramBot(t, srv)

	// alice 绑定到 777001。
	code, body, _ := doReq(t, mux, "POST", fmt.Sprintf("/api/v1/admin/users/%d/telegram/bind-code", alice.ID), "", "")
	expectCode(t, "bind-code", code, http.StatusOK, body)
	var bc telegramBindCodeResponse
	if err := json.Unmarshal([]byte(body), &bc); err != nil {
		t.Fatalf("bind-code decode: %v", err)
	}
	dispatchBotText(t, srv, bot, 777001, "/start "+bc.BindCode)

	type notifyResp struct {
		TelegramNotified bool    `json:"telegram_notified"`
		TelegramReason   *string `json:"telegram_reason"`
	}
	var nr notifyResp

	// 流量重置带通知。
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/reset-traffic", alice.ID),
		`{"notify_telegram":true}`, admin)
	expectCode(t, "traffic reset with notify", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &nr); err != nil {
		t.Fatalf("notify response decode: %v", err)
	}
	if !nr.TelegramNotified || nr.TelegramReason != nil {
		t.Fatalf("traffic reset notify response = %+v, want notified=true", nr)
	}
	found := false
	for _, s := range sentToChat(mock, 777001) {
		if strings.Contains(s.Text, "您的流量用量已被管理员重置") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no traffic-reset notice to chat 777001; sent = %v", mock.sentMessages())
	}

	// 吊销订阅带通知。
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", alice.ID), `{}`, admin)
	expectCode(t, "issue subscription", code, http.StatusCreated, body)
	var issued struct {
		ID    int64  `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &issued); err != nil {
		t.Fatalf("issue decode: %v", err)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/subscriptions/%d/revoke", issued.ID),
		`{"notify_telegram":true}`, admin)
	expectCode(t, "revoke with notify", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &nr); err != nil {
		t.Fatalf("notify response decode: %v", err)
	}
	if !nr.TelegramNotified || nr.TelegramReason != nil {
		t.Fatalf("revoke notify response = %+v, want notified=true", nr)
	}
	found = false
	for _, s := range sentToChat(mock, 777001) {
		if strings.Contains(s.Text, "您的订阅凭据已被管理员吊销") {
			found = true
		}
		if strings.Contains(s.Text, issued.Token) {
			t.Fatalf("notice must never contain the subscription token: %q", s.Text)
		}
	}
	if !found {
		t.Fatalf("no revoke notice to chat 777001; sent = %v", mock.sentMessages())
	}

	// 空 body 保持兼容：两个接口都不带 body 时仍 200 且不通知。
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/reset-traffic", alice.ID), "", admin)
	expectCode(t, "traffic reset empty body", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &nr); err != nil {
		t.Fatalf("notify response decode: %v", err)
	}
	if nr.TelegramNotified {
		t.Fatalf("empty-body traffic reset = %+v, want notified=false", nr)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/users/%d/subscriptions", alice.ID), `{}`, admin)
	expectCode(t, "issue subscription 2", code, http.StatusCreated, body)
	if err := json.Unmarshal([]byte(body), &issued); err != nil {
		t.Fatalf("issue decode: %v", err)
	}
	code, body, _ = doReq(t, h, "POST", fmt.Sprintf("/api/v1/admin/subscriptions/%d/revoke", issued.ID), "", admin)
	expectCode(t, "revoke empty body", code, http.StatusOK, body)
	if err := json.Unmarshal([]byte(body), &nr); err != nil {
		t.Fatalf("notify response decode: %v", err)
	}
	if nr.TelegramNotified {
		t.Fatalf("empty-body revoke = %+v, want notified=false", nr)
	}
}
