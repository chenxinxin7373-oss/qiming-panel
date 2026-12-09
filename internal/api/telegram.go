// Telegram bot admin API + background poller (v0.2 P2, ADR-018).
//
// The bot is a long-polling Bot API client (internal/telegram):
// /start reveals the chat id for binding, /status /traffic /nodes
// report panel state to bound admin chats, and the scanner pushes
// a summary to the admins whenever it changes a user's service
// state. The token lives in the settings table
// (telegram.bot_token) or the QIMING_TELEGRAM_BOT_TOKEN env var —
// the DB setting, when present, overrides the env var (the ACME
// pattern, migration 006). The token is write-only: no API ever
// returns it, and it is never logged or written to an audit detail.
//
// The bot is off unless a token is configured AND it is enabled.
// Enabling needs a restart of nothing: POST /telegram/settings
// restarts the poller in place. Without a real token the bot
// cannot talk to api.telegram.org at all — the client, the
// dispatcher and the whole loop are covered by mock-server tests
// (internal/telegram) and scripts/e2e-telegram.sh against a local
// mock Bot API. A real token comes from @BotFather; the RUNBOOK
// documents enabling and verification.
package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/telegram"
)

// Telegram settings keys (settings table, migration 006).
const (
	settingTelegramToken      = "telegram.bot_token"
	settingTelegramAdminChats = "telegram.admin_chat_ids"
	settingTelegramEnabled    = "telegram.enabled"
)

// telegramConfig is the resolved bot configuration: the token
// (DB setting overrides QIMING_TELEGRAM_BOT_TOKEN), the admin
// chat ids (DB setting overrides QIMING_TELEGRAM_ADMIN_CHAT_IDS,
// comma-separated), and enabled (DB setting overrides
// QIMING_TELEGRAM_ENABLED; default true when a token is set — a
// token configured anywhere means the operator wants the bot).
type telegramConfig struct {
	Token   string
	Admins  []int64
	Enabled bool
}

func parseTelegramAdminChats(raw string) ([]int64, error) {
	var out []int64
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid admin chat id %q", part)
		}
		out = append(out, id)
	}
	return out, nil
}

func (s *Server) telegramConfig(ctx context.Context) (telegramConfig, error) {
	var cfg telegramConfig
	token := os.Getenv("QIMING_TELEGRAM_BOT_TOKEN")
	if v, ok, err := s.Store.GetSetting(ctx, settingTelegramToken); err != nil {
		return cfg, err
	} else if ok && v != "" {
		token = v
	}
	cfg.Token = token
	adminsRaw := os.Getenv("QIMING_TELEGRAM_ADMIN_CHAT_IDS")
	if v, ok, err := s.Store.GetSetting(ctx, settingTelegramAdminChats); err != nil {
		return cfg, err
	} else if ok {
		adminsRaw = v
	}
	admins, err := parseTelegramAdminChats(adminsRaw)
	if err != nil {
		return cfg, err
	}
	cfg.Admins = admins
	// Enabled: DB setting wins; env next; default is "a token is
	// configured" — setting a token is the act of enabling.
	enabled := token != ""
	if v := os.Getenv("QIMING_TELEGRAM_ENABLED"); v != "" {
		enabled = v == "true" || v == "1" || v == "yes" || v == "on"
	}
	if v, ok, err := s.Store.GetSetting(ctx, settingTelegramEnabled); err != nil {
		return cfg, err
	} else if ok && v != "" {
		enabled = v == "true"
	}
	cfg.Enabled = enabled
	return cfg, nil
}

// telegramClient builds a Bot API client from the resolved config.
// The base URL is s.telegramAPIBase (QIMING_TELEGRAM_API_BASE,
// "" = the real api.telegram.org).
func (s *Server) telegramClient(token string) *telegram.Client {
	return telegram.NewClient(s.telegramAPIBase, token)
}

// telegramBot builds the dispatcher with the panel's command
// handlers. The handlers read live store state on every command —
// a /status reply is never a stale snapshot.
//
// 注意（v0.3, ADR-035）："/start" 与 "/unbind" 不走这里的 map——
// Bot.HandleUpdate 硬编码了 /start 的固定文案、且未知命令先过管理
// 员白名单，所以带码的 /start 与 /unbind 由 runTelegramPollLoop 经
// telegramDispatchUpdate 拦截（见 telegram_binding.go）；map 里
// 的 "/start" 占位永不被调到，留着只为 HelpText 列出它。
func (s *Server) newTelegramBot(client *telegram.Client, admins []int64) *telegram.Bot {
	return telegram.NewBot(client, admins, map[string]telegram.CommandFunc{
		"/status":  s.telegramCmdStatus,
		"/traffic": s.telegramCmdTraffic,
		"/nodes":   s.telegramCmdNodes,
		"/help":    func(ctx context.Context, msg *telegram.Message) (string, error) { return "", nil },
		"/start":   func(ctx context.Context, msg *telegram.Message) (string, error) { return "", nil },
	})
}

// StartTelegramBot starts the poller when a token is configured
// and the bot is enabled. It is a no-op otherwise (no token = bot
// off, not an error). main calls it once at boot; the settings
// handler restarts the bot through refreshTelegramBot.
func (s *Server) StartTelegramBot() {
	s.telegramMu.Lock()
	defer s.telegramMu.Unlock()
	s.startTelegramBotLocked()
}

// startTelegramBotLocked (re)starts the poller; the caller holds
// telegramMu. It first stops a running poller so a settings change
// never leaves two pollers racing on the same token.
func (s *Server) startTelegramBotLocked() {
	if s.telegramCancel != nil {
		s.telegramCancel()
		s.telegramCancel = nil
		s.telegramBot = nil
		s.telegramRunning = false
	}
	cfg, err := s.telegramConfig(context.Background())
	if err != nil {
		log.Printf("telegram: read config: %v", err)
		return
	}
	if cfg.Token == "" || !cfg.Enabled {
		return
	}
	client := s.telegramClient(cfg.Token)
	bot := s.newTelegramBot(client, cfg.Admins)
	ctx, cancel := context.WithCancel(context.Background())
	s.telegramCancel = cancel
	s.telegramBot = bot
	s.telegramRunning = true
	pollTimeout := s.telegramPollTimeout
	if pollTimeout <= 0 {
		pollTimeout = 30 * time.Second
	}
	go s.runTelegramPollLoop(ctx, client, bot, pollTimeout)
	// Prove the token at startup (async — a bad token must not
	// block boot, but the operator should see it in the log).
	go func() {
		me, err := client.GetMe(context.Background())
		if err != nil {
			log.Printf("telegram: getMe failed (check the bot token): %v", err)
			return
		}
		s.telegramMu.Lock()
		s.telegramUsername = me.Username
		s.telegramMu.Unlock()
		log.Printf("telegram: bot @%s polling (%d admin chat(s))", me.Username, len(cfg.Admins))
	}()
}

// StopTelegramBot stops the poller (shutdown / tests).
func (s *Server) StopTelegramBot() {
	s.telegramMu.Lock()
	defer s.telegramMu.Unlock()
	if s.telegramCancel != nil {
		s.telegramCancel()
		s.telegramCancel = nil
	}
	s.telegramBot = nil
	s.telegramRunning = false
}

// SetTelegramPollTimeout overrides the getUpdates long-poll hold
// (main reads QIMING_TELEGRAM_POLL_TIMEOUT; tests use seconds).
func (s *Server) SetTelegramPollTimeout(d time.Duration) {
	s.telegramMu.Lock()
	defer s.telegramMu.Unlock()
	s.telegramPollTimeout = d
}

// telegramNotify sends text to the bound admin chats through the
// running bot. No-op when the bot is not running (no token, or
// disabled) — callers must not treat "bot off" as an error.
func (s *Server) telegramNotify(ctx context.Context, text string) {
	s.telegramMu.Lock()
	bot := s.telegramBot
	s.telegramMu.Unlock()
	if bot == nil {
		return
	}
	if err := bot.Notify(ctx, text); err != nil {
		log.Printf("telegram: notify failed: %v", err)
	}
}

// telegramNotifyScan pushes one summary line to the admins when
// the user-status scanner changed a service state (ADR-010 audit
// actions are the durable record; this is only the push). Only
// transitions are reported — a quiet scan sends nothing.
func (s *Server) telegramNotifyScan(ctx context.Context, res scanResult) {
	if res.changed() == 0 {
		return
	}
	parts := []string{}
	if res.Expired > 0 {
		parts = append(parts, fmt.Sprintf("到期停用 %d 人", res.Expired))
	}
	if res.Restored > 0 {
		parts = append(parts, fmt.Sprintf("到期恢复 %d 人", res.Restored))
	}
	if res.Downgraded > 0 {
		parts = append(parts, fmt.Sprintf("到期降级 %d 人", res.Downgraded))
	}
	if res.OverLimit > 0 {
		parts = append(parts, fmt.Sprintf("超量停用 %d 人", res.OverLimit))
	}
	if res.UnderLimit > 0 {
		parts = append(parts, fmt.Sprintf("超量恢复 %d 人", res.UnderLimit))
	}
	s.telegramNotify(ctx, "Qiming 扫描："+strings.Join(parts, "，"))
}

// --- admin API ---

// telegramStatusResponse is the GET /telegram/status body. The
// token is never in it — only whether one is configured.
type telegramStatusResponse struct {
	Configured bool    `json:"configured"`
	Enabled    bool    `json:"enabled"`
	Running    bool    `json:"running"`
	Username   string  `json:"username,omitempty"`
	AdminChats []int64 `json:"admin_chat_ids"`
}

// GET /api/v1/admin/telegram/status — bot state for the settings
// page. A token configured only via env still counts as configured.
func (s *Server) handleTelegramStatus(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.telegramConfig(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.telegramMu.Lock()
	running, username := s.telegramRunning, s.telegramUsername
	s.telegramMu.Unlock()
	admins := cfg.Admins
	if admins == nil {
		admins = []int64{}
	}
	writeJSON(w, http.StatusOK, telegramStatusResponse{
		Configured: cfg.Token != "", Enabled: cfg.Enabled,
		Running: running, Username: username, AdminChats: admins,
	})
}

type telegramSettingsRequest struct {
	BotToken     *string `json:"bot_token"`
	AdminChatIDs *string `json:"admin_chat_ids"`
	Enabled      *bool   `json:"enabled"`
}

// POST /api/v1/admin/telegram/settings — set the token, the admin
// chat ids (comma-separated) and the enabled flag. Any subset may
// be given; bot_token "" clears the token (and stops the bot). The
// token value is never echoed back and never lands in an audit
// detail. After saving, the poller restarts in place.
func (s *Server) handleTelegramSettings(w http.ResponseWriter, r *http.Request) {
	var req telegramSettingsRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.BotToken != nil {
		token := strings.TrimSpace(*req.BotToken)
		if token != "" && (strings.ContainsAny(token, " \t\n") || len(token) > 128) {
			http.Error(w, "bot_token looks invalid", http.StatusBadRequest)
			return
		}
		if err := s.Store.SetSetting(r.Context(), settingTelegramToken, token); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	if req.AdminChatIDs != nil {
		if _, err := parseTelegramAdminChats(*req.AdminChatIDs); err != nil {
			http.Error(w, "invalid admin_chat_ids: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.Store.SetSetting(r.Context(), settingTelegramAdminChats, strings.TrimSpace(*req.AdminChatIDs)); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	if req.Enabled != nil {
		val := "false"
		if *req.Enabled {
			val = "true"
		}
		if err := s.Store.SetSetting(r.Context(), settingTelegramEnabled, val); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	s.audit(r, "telegram.settings", "telegram",
		fmt.Sprintf("token_set=%v admins_set=%v enabled_set=%v", req.BotToken != nil, req.AdminChatIDs != nil, req.Enabled != nil))
	// Restart the poller with the new config (a token change must
	// not leave the old token polling).
	s.telegramMu.Lock()
	s.startTelegramBotLocked()
	s.telegramMu.Unlock()
	s.handleTelegramStatus(w, r)
}

// POST /api/v1/admin/telegram/test — prove the token and the
// delivery path: getMe (the token is valid) then a test message to
// chat_id (or the first bound admin chat). 400 when no token is
// configured or no chat is given and none is bound. The response
// carries the bot username and the chat the test went to.
func (s *Server) handleTelegramTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ChatID *int64 `json:"chat_id"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	cfg, err := s.telegramConfig(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if cfg.Token == "" {
		http.Error(w, "no bot token configured", http.StatusBadRequest)
		return
	}
	chatID := int64(0)
	if req.ChatID != nil {
		chatID = *req.ChatID
	} else if len(cfg.Admins) > 0 {
		chatID = cfg.Admins[0]
	}
	if chatID == 0 {
		http.Error(w, "give chat_id or bind an admin chat first", http.StatusBadRequest)
		return
	}
	client := s.telegramClient(cfg.Token)
	me, err := client.GetMe(r.Context())
	if err != nil {
		http.Error(w, "telegram getMe failed (check the bot token): "+err.Error(), http.StatusBadGateway)
		return
	}
	if err := client.SendMessage(r.Context(), chatID, "Qiming 测试消息：机器人工作正常。"); err != nil {
		http.Error(w, "telegram sendMessage failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	s.audit(r, "telegram.test", "telegram", fmt.Sprintf("chat_id=%d bot=@%s", chatID, me.Username))
	writeJSON(w, http.StatusOK, map[string]any{"username": me.Username, "chat_id": chatID})
}

// POST /api/v1/admin/telegram/notify — send an admin-written
// message to every bound admin chat (a manual push, and the way to
// verify delivery without waiting for a scanner transition).
func (s *Server) handleTelegramNotify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Text = strings.TrimSpace(req.Text)
	if req.Text == "" || len(req.Text) > 4000 {
		http.Error(w, "text is required (max 4000 chars)", http.StatusBadRequest)
		return
	}
	s.telegramMu.Lock()
	bot := s.telegramBot
	s.telegramMu.Unlock()
	if bot == nil {
		http.Error(w, "telegram bot is not running (no token or disabled)", http.StatusBadRequest)
		return
	}
	if len(bot.Admins) == 0 {
		http.Error(w, "no admin chat bound", http.StatusBadRequest)
		return
	}
	if err := bot.Notify(r.Context(), req.Text); err != nil {
		http.Error(w, "telegram send failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	s.audit(r, "telegram.notify", "telegram", fmt.Sprintf("admins=%d chars=%d", len(bot.Admins), len(req.Text)))
	writeJSON(w, http.StatusOK, map[string]any{"sent_to": len(bot.Admins)})
}

// --- bot commands (live store reads) ---

func formatBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	default:
		return fmt.Sprintf("%.2f GB", float64(n)/(1024*1024*1024))
	}
}

// telegramCmdStatus reports the panel at a glance: servers, users,
// inbounds and today's traffic.
func (s *Server) telegramCmdStatus(ctx context.Context, msg *telegram.Message) (string, error) {
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		return "", err
	}
	online := 0
	inbounds := 0
	serving := 0
	for _, sv := range servers {
		if sv.Status == "online" {
			online++
		}
		ins, err := s.Store.ListInboundsByServer(ctx, sv.ID)
		if err != nil {
			return "", err
		}
		for _, in := range ins {
			inbounds++
			if in.Enabled && in.SyncStatus == "synced" {
				serving++
			}
		}
	}
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		return "", err
	}
	active := 0
	for _, u := range users {
		if u.Status == core.StatusActive {
			active++
		}
	}
	totals, err := s.Store.SumTrafficAllUsers(ctx, todayStart())
	if err != nil {
		return "", err
	}
	var today int64
	for _, v := range totals {
		today += v
	}
	return fmt.Sprintf("Qiming 状态\n服务器：%d 台（在线 %d）\n用户：%d 人（正常 %d）\n入站：%d 个（已同步 %d）\n今日流量：%s",
		len(servers), online, len(users), active, inbounds, serving, formatBytes(today)), nil
}

// telegramCmdTraffic lists today's top users by traffic.
func (s *Server) telegramCmdTraffic(ctx context.Context, msg *telegram.Message) (string, error) {
	totals, err := s.Store.SumTrafficAllUsers(ctx, todayStart())
	if err != nil {
		return "", err
	}
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		return "", err
	}
	names := map[int64]string{}
	for _, u := range users {
		names[u.ID] = u.Username
	}
	type row struct {
		name  string
		bytes int64
	}
	rows := make([]row, 0, len(totals))
	var total int64
	for id, b := range totals {
		rows = append(rows, row{names[id], b})
		total += b
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].bytes > rows[j].bytes })
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("今日流量（合计 %s）\n", formatBytes(total)))
	if len(rows) == 0 {
		sb.WriteString("今日暂无流量。")
		return sb.String(), nil
	}
	for i, r := range rows {
		if i >= 5 {
			break
		}
		sb.WriteString(fmt.Sprintf("%d. %s：%s\n", i+1, r.name, formatBytes(r.bytes)))
	}
	return strings.TrimRight(sb.String(), "\n"), nil
}

// telegramCmdNodes lists every inbound with its sync state and
// today's traffic.
func (s *Server) telegramCmdNodes(ctx context.Context, msg *telegram.Message) (string, error) {
	servers, err := s.Store.ListServers(ctx)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("节点\n")
	any := false
	for _, sv := range servers {
		ins, err := s.Store.ListInboundsByServer(ctx, sv.ID)
		if err != nil {
			return "", err
		}
		for _, in := range ins {
			any = true
			node, _ := s.Store.GetNodeByInboundID(ctx, in.ID)
			name := fmt.Sprintf("入站 %d", in.ID)
			if node != nil && node.Name != "" {
				name = node.Name
			}
			up, down, err := s.Store.SumInboundTraffic(ctx, in.ID, todayStart())
			if err != nil {
				return "", err
			}
			state := in.SyncStatus
			if !in.Enabled {
				state = "已停用"
			}
			sb.WriteString(fmt.Sprintf("· %s（%s，%d 端口）：%s，今日 %s\n",
				name, in.Protocol, in.Port, state, formatBytes(up+down)))
		}
	}
	if !any {
		sb.WriteString("暂无入站。")
		return sb.String(), nil
	}
	return strings.TrimRight(sb.String(), "\n"), nil
}
