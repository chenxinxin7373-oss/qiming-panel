// Telegram 用户绑定 + 重置通知 (v0.3, ADR-035).
//
// 绑定：管理员为用户生成一个 8 位绑定码（只存 SHA-256 hash，15 分钟
// 过期，明文只在生成接口返回一次），用户在 Telegram 里给机器人发
// /start <绑定码> 完成绑定，chat_id 存到 users.telegram_chat_id。
// /start 带码与 /unbind 必须绕过管理员白名单——白名单在
// internal/telegram.Bot.HandleUpdate 里硬编码（/start 固定回固定文
// 案、未知命令先过白名单），本 ADR 不动那个包，所以分发拦截放在
// 这里：runTelegramPollLoop 在调 bot.HandleUpdate 之前先看命令，
// 带码的 /start 与 /unbind 由本文件的 handler 处理，其余原样交给
// Bot（裸 /start 仍回 chat_id 提示，/status 等仍走白名单）。
//
// 通知：重置接口（改密码 / 重置流量 / 吊销订阅）成功后，若请求带
// notify_telegram=true 且用户已绑定且 bot 在运行，就发一条中文通知。
// 通知内容绝不含密码、token、UUID 等秘密，只写“重置了什么 + 时间”。
// 通知是 best-effort：未绑定、bot 未运行、发送失败都不让重置失败，
// 响应里用 telegram_notified / telegram_reason 说明结果。
package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/core"
	"github.com/chenxinxin7373-oss/qiming-panel/internal/telegram"
)

// telegramBindCodeTTL 是绑定码的有效期：15 分钟，过期作废，需重新生成。
const telegramBindCodeTTL = 15 * time.Minute

// telegramBindCodeAlphabet 是绑定码的字符集：去掉 0/O/1/I，避免
// 用户在 Telegram 里手打时认错。
const telegramBindCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// generateTelegramBindCode 生成一个 8 位绑定码（crypto/rand）。
func generateTelegramBindCode() (string, error) {
	var sb strings.Builder
	sb.Grow(8)
	max := big.NewInt(int64(len(telegramBindCodeAlphabet)))
	for i := 0; i < 8; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		sb.WriteByte(telegramBindCodeAlphabet[n.Int64()])
	}
	return sb.String(), nil
}

// hashTelegramBindCode 只存 hash（与订阅 / 会话 token 同一惯例：
// SHA-256 hex，见 auth.go HashToken）。明文码永不落库。
func hashTelegramBindCode(code string) string { return HashToken(code) }

// --- admin API ---

type telegramBindCodeResponse struct {
	BindCode    string    `json:"bind_code"`
	ExpiresAt   time.Time `json:"expires_at"`
	BotUsername string    `json:"bot_username,omitempty"`
	DeepLink    string    `json:"deep_link,omitempty"`
}

// POST /api/v1/admin/users/{id}/telegram/bind-code — 生成绑定码。
// 明文码只在这一次响应里出现；重复生成覆盖旧码（旧码立即失效）。
// bot 用户名取不到时只给码，不给 deep link。
func (s *Server) handleTelegramBindCode(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	code, err := generateTelegramBindCode()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	expires := time.Now().Add(telegramBindCodeTTL)
	u.TelegramBindCodeHash = hashTelegramBindCode(code)
	u.TelegramBindExpiresAt = &expires
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "user.telegram_bind_code", u.Username,
		fmt.Sprintf("expires_at=%s", expires.Format(time.RFC3339)))
	s.telegramMu.Lock()
	username := s.telegramUsername
	s.telegramMu.Unlock()
	resp := telegramBindCodeResponse{BindCode: code, ExpiresAt: expires, BotUsername: username}
	if username != "" {
		resp.DeepLink = fmt.Sprintf("https://t.me/%s?start=%s", username, code)
	}
	writeJSON(w, http.StatusOK, resp)
}

type telegramBindingStatusResponse struct {
	Bound  bool   `json:"bound"`
	ChatID *int64 `json:"chat_id"`
}

// GET /api/v1/admin/users/{id}/telegram — 绑定状态（chat_id 为 null
// 表示未绑定）。
func (s *Server) handleTelegramBindingStatus(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, telegramBindingStatusResponse{
		Bound: u.TelegramChatID != nil, ChatID: u.TelegramChatID,
	})
}

// DELETE /api/v1/admin/users/{id}/telegram — 解绑（清 chat_id 与绑定码）。
func (s *Server) handleTelegramUnbind(w http.ResponseWriter, r *http.Request) {
	userID, err := parsePathID(r, "id")
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	u, err := s.Store.GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	detail := "was_unbound"
	if u.TelegramChatID != nil {
		detail = fmt.Sprintf("chat_id=%d", *u.TelegramChatID)
	}
	u.TelegramChatID = nil
	u.TelegramBindCodeHash = ""
	u.TelegramBindExpiresAt = nil
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.audit(r, "user.telegram_unbind", u.Username, detail)
	writeJSON(w, http.StatusOK, telegramBindingStatusResponse{Bound: false, ChatID: nil})
}

// --- bot 端：/start <绑定码> 与 /unbind ---

// telegramCommandAndArgs 把消息文本拆成命令与参数："/start ABC123"、
// "/start@qiming_bot ABC123" 都得到 ("/start", ["ABC123"])。
func telegramCommandAndArgs(text string) (string, []string) {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
		return "", nil
	}
	cmd := fields[0]
	if i := strings.Index(cmd, "@"); i >= 0 {
		cmd = cmd[:i]
	}
	return cmd, fields[1:]
}

// telegramDispatchUpdate 是 poll 循环的入口：带码的 /start 与 /unbind
// 在这里处理（绕过管理员白名单，只处理绑定，别放行其他命令），
// 其余消息原样交给 bot.HandleUpdate（裸 /start 仍回 chat_id 提示，
// /status /traffic /nodes 仍走白名单）。
func (s *Server) telegramDispatchUpdate(ctx context.Context, bot *telegram.Bot, u telegram.Update) error {
	if u.Message == nil || strings.TrimSpace(u.Message.Text) == "" {
		return nil
	}
	msg := u.Message
	cmd, args := telegramCommandAndArgs(msg.Text)
	var reply string
	var err error
	switch cmd {
	case "/start":
		if len(args) == 0 {
			// 裸 /start：交给 Bot 的固定文案（chat_id 提示）。
			return bot.HandleUpdate(ctx, u)
		}
		reply, err = s.telegramCmdBindStart(ctx, msg, args[0])
	case "/unbind":
		reply, err = s.telegramCmdUnbind(ctx, msg)
	default:
		return bot.HandleUpdate(ctx, u)
	}
	if err != nil {
		return bot.Client.SendMessage(ctx, msg.Chat.ID, "命令执行失败，请稍后重试。")
	}
	return bot.Client.SendMessage(ctx, msg.Chat.ID, reply)
}

// telegramCmdBindStart 处理 /start <绑定码>：按 hash 查用户并校验
// 未过期，绑定发送者的 chat_id，清绑定码（一次有效，二次使用即
// 失效）。过期码清掉旧码再拒绝。查不到或过期都回同一句话，不透露
// 是“码不对”还是“已过期”。
func (s *Server) telegramCmdBindStart(ctx context.Context, msg *telegram.Message, code string) (string, error) {
	const invalid = "绑定码无效或已过期，请在面板重新生成。"
	want := hashTelegramBindCode(strings.TrimSpace(code))
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		return "", err
	}
	var target *core.User
	for i := range users {
		u := &users[i]
		if u.TelegramBindCodeHash == "" || len(u.TelegramBindCodeHash) != len(want) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(u.TelegramBindCodeHash), []byte(want)) == 1 {
			target = u
			break
		}
	}
	if target == nil {
		return invalid, nil
	}
	if target.TelegramBindExpiresAt == nil || time.Now().After(*target.TelegramBindExpiresAt) {
		// 过期码：清掉，免得一直占着；用户只能重新生成。
		target.TelegramBindCodeHash = ""
		target.TelegramBindExpiresAt = nil
		if err := s.Store.UpdateUser(ctx, target); err != nil {
			return "", err
		}
		return invalid, nil
	}
	chatID := msg.Chat.ID
	target.TelegramChatID = &chatID
	target.TelegramBindCodeHash = ""
	target.TelegramBindExpiresAt = nil
	if err := s.Store.UpdateUser(ctx, target); err != nil {
		return "", err
	}
	return fmt.Sprintf("绑定成功：Telegram 已绑定到用户 %s。\n之后管理员重置密码、流量或吊销订阅时，可以选择通过 Telegram 通知你。\n发送 /unbind 可随时解绑。", target.Username), nil
}

// telegramCmdUnbind 处理 /unbind：仅当发送者 chat_id 与某用户存的
// telegram_chat_id 一致时清掉它，否则回“你还没有绑定”。
func (s *Server) telegramCmdUnbind(ctx context.Context, msg *telegram.Message) (string, error) {
	users, err := s.Store.ListUsers(ctx)
	if err != nil {
		return "", err
	}
	for i := range users {
		u := &users[i]
		if u.TelegramChatID != nil && *u.TelegramChatID == msg.Chat.ID {
			u.TelegramChatID = nil
			u.TelegramBindCodeHash = ""
			u.TelegramBindExpiresAt = nil
			if err := s.Store.UpdateUser(ctx, u); err != nil {
				return "", err
			}
			return "已解绑：该 Telegram 会话不再接收 Qiming 通知。", nil
		}
	}
	return "你还没有绑定 Qiming：请先在面板生成绑定码，再发送 /start <绑定码>。", nil
}

// runTelegramPollLoop 是 long-poll 循环：与 telegram.Poller.Run 相同
// 的语义（offset 推进、失败睡 5 秒重试、ctx 取消即停），只是分发
// 走 telegramDispatchUpdate，以便 /start 绑定与 /unbind 绕过白名单。
// Poller 本身没有分发钩子，循环只好放在 api 层（见文件头注释）。
func (s *Server) runTelegramPollLoop(ctx context.Context, client *telegram.Client, bot *telegram.Bot, timeout time.Duration) {
	timeoutSec := 30
	if timeout > 0 {
		timeoutSec = int(timeout.Seconds())
		if timeoutSec < 1 {
			timeoutSec = 1
		}
		if timeoutSec > 50 {
			timeoutSec = 50
		}
	}
	var offset int64
	for {
		updates, err := client.GetUpdates(ctx, offset, timeoutSec)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("telegram: poller: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			if err := s.telegramDispatchUpdate(ctx, bot, u); err != nil {
				log.Printf("telegram: poller: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}

// --- 重置通知（best-effort） ---

// notifyUserTelegram 给已绑定用户发一条重置通知。what 只写“重置了
// 什么”，绝不含秘密（密码 / token / UUID 一个字都不进消息）。
// 返回 (notified, reason)：未绑定、bot 未运行、发送失败时 notified
// 为 false，reason 是中文短句；成功时 reason 为 ""。调用方绝不能因
// 此失败——通知失败不是重置失败。
func (s *Server) notifyUserTelegram(ctx context.Context, u *core.User, what string) (bool, string) {
	if u.TelegramChatID == nil {
		return false, "用户未绑定 Telegram"
	}
	s.telegramMu.Lock()
	bot := s.telegramBot
	s.telegramMu.Unlock()
	if bot == nil {
		return false, "Telegram bot 未运行"
	}
	text := fmt.Sprintf("Qiming 通知\n%s\n时间：%s\n请登录面板查看详情。",
		what, time.Now().Format("2006-01-02 15:04"))
	if err := bot.Client.SendMessage(ctx, *u.TelegramChatID, text); err != nil {
		log.Printf("telegram: notify user %s failed: %v", u.Username, err)
		return false, "发送失败"
	}
	return true, ""
}

// attachTelegramNotifyResult 把通知结果写进重置接口的响应：成功时
// 只给 telegram_notified=true，失败时再给 telegram_reason。
func attachTelegramNotifyResult(resp map[string]any, notified bool, reason string) {
	resp["telegram_notified"] = notified
	if reason != "" {
		resp["telegram_reason"] = reason
	}
}
