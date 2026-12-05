// Package telegram is a minimal Telegram Bot API client (v0.2 P2,
// ADR-018): getMe / sendMessage / getUpdates long polling, a
// command dispatcher with an admin allow-list, and a poller that
// runs the dispatcher in the background.
//
// The Bot API is plain HTTPS with a bot token; no Telegram library
// is used or vendored. The token is never logged and never appears
// in an API response — the admin API only reports whether one is
// configured.
//
// Verification without a real token: the client and the dispatcher
// are covered by mock-server tests here, and scripts/e2e-telegram.sh
// drives the whole loop (settings -> test message -> /status reply)
// against a local mock Bot API. Talking to the real api.telegram.org
// needs a token from @BotFather, which only the operator has.
package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is the real Telegram Bot API. Override it (NewClient)
// for tests — scripts/e2e-telegram.sh points it at a local mock.
const DefaultBaseURL = "https://api.telegram.org"

// DefaultTimeout bounds one Bot API call.
const DefaultTimeout = 35 * time.Second

// Client calls the Bot API. Token is the bot token from @BotFather.
// BaseURL is the API root without a trailing slash.
type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// NewClient builds a client for baseURL ("" means DefaultBaseURL)
// and token.
func NewClient(baseURL, token string) *Client {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: DefaultTimeout}
}

// User is a Telegram user (the bot itself for getMe, the sender for
// a message).
type User struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	Username  string `json:"username,omitempty"`
}

// Chat is the conversation a message arrived in. For a bot the
// admin allow-list is chat ids: a private chat's id is the user's
// id, a group chat's id is negative.
type Chat struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Title string `json:"title,omitempty"`
}

// Message is one incoming message. Text is "" for non-text
// messages (photos, stickers, …) — the dispatcher ignores those.
type Message struct {
	MessageID int64  `json:"message_id"`
	From      *User  `json:"from,omitempty"`
	Chat      Chat   `json:"chat"`
	Text      string `json:"text,omitempty"`
}

// Update is one getUpdates item.
type Update struct {
	UpdateID int64    `json:"update_id"`
	Message  *Message `json:"message,omitempty"`
}

// apiResponse is the Bot API envelope: {"ok":true,"result":...}.
type apiResponse[T any] struct {
	OK          bool   `json:"ok"`
	Result      T      `json:"result"`
	Description string `json:"description,omitempty"`
}

// call performs one Bot API method call and decodes the result.
// method is "getMe", "sendMessage" or "getUpdates"; params are
// form-encoded (the Bot API accepts JSON too, but form encoding
// keeps the mock server trivial). A non-ok envelope is an error
// carrying Telegram's description — never a silent empty result.
func (c *Client) call(ctx context.Context, method string, params url.Values) ([]byte, error) {
	if c.Token == "" {
		return nil, fmt.Errorf("telegram: no bot token configured")
	}
	endpoint := fmt.Sprintf("%s/bot%s/%s", c.BaseURL, c.Token, method)
	var body io.Reader
	if params != nil {
		body = strings.NewReader(params.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return nil, err
	}
	if params != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("telegram: %s failed: %w", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("telegram: read %s response: %w", method, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("telegram: %s: HTTP %d: %s", method, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// GetMe proves the token: it returns the bot's own user record.
// A 401 here means the token is wrong or revoked — the admin API
// surfaces that through POST /telegram/test.
func (c *Client) GetMe(ctx context.Context) (User, error) {
	var me User
	raw, err := c.call(ctx, "getMe", nil)
	if err != nil {
		return me, err
	}
	var env apiResponse[User]
	if err := json.Unmarshal(raw, &env); err != nil {
		return me, fmt.Errorf("telegram: getMe: invalid response: %w", err)
	}
	if !env.OK {
		return me, fmt.Errorf("telegram: getMe: %s", env.Description)
	}
	return env.Result, nil
}

// SendMessage sends text to a chat. Telegram caps one message at
// 4096 characters; longer texts are truncated with a marker rather
// than failing — a status reply must never fail on length.
func (c *Client) SendMessage(ctx context.Context, chatID int64, text string) error {
	if len(text) > 4000 {
		text = text[:4000] + "\n…（过长已截断）"
	}
	params := url.Values{
		"chat_id": {strconv.FormatInt(chatID, 10)},
		"text":    {text},
	}
	raw, err := c.call(ctx, "sendMessage", params)
	if err != nil {
		return err
	}
	var env apiResponse[json.RawMessage]
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("telegram: sendMessage: invalid response: %w", err)
	}
	if !env.OK {
		return fmt.Errorf("telegram: sendMessage: %s", env.Description)
	}
	return nil
}

// GetUpdates long-polls for updates after offset (offset 0 = from
// the beginning). timeoutSec is the long-poll hold time (0-50 for
// the real API; the mock returns immediately). The caller advances
// the offset past each processed update_id.
func (c *Client) GetUpdates(ctx context.Context, offset int64, timeoutSec int) ([]Update, error) {
	params := url.Values{
		"offset":         {strconv.FormatInt(offset, 10)},
		"timeout":        {strconv.Itoa(timeoutSec)},
		"allowed_updates": {`["message"]`},
	}
	raw, err := c.call(ctx, "getUpdates", params)
	if err != nil {
		return nil, err
	}
	var env apiResponse[[]Update]
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("telegram: getUpdates: invalid response: %w", err)
	}
	if !env.OK {
		return nil, fmt.Errorf("telegram: getUpdates: %s", env.Description)
	}
	if env.Result == nil {
		return []Update{}, nil
	}
	return env.Result, nil
}

// --- command dispatcher ---

// CommandFunc handles one bot command: it receives the message and
// returns the reply text. An error becomes a short error reply —
// the handler must never leak internal detail (tokens, paths) into
// the chat.
type CommandFunc func(ctx context.Context, msg *Message) (string, error)

// Bot routes incoming messages to command handlers. Only chats in
// Admins may run commands (except /start, which must work before
// binding so the admin can learn the chat id to allow-list, and
// /help, which only lists commands). Admins is a set of chat ids;
// an empty set means "nobody is bound yet".
type Bot struct {
	Client   *Client
	Admins   map[int64]bool
	Handlers map[string]CommandFunc
}

// NewBot builds a bot. admins is the allow-listed chat ids;
// handlers maps "/command" (with the leading slash, without the
// optional "@botname" suffix) to its function.
func NewBot(client *Client, admins []int64, handlers map[string]CommandFunc) *Bot {
	set := map[int64]bool{}
	for _, id := range admins {
		set[id] = true
	}
	return &Bot{Client: client, Admins: set, Handlers: handlers}
}

// IsAdmin reports whether a chat id may run commands.
func (b *Bot) IsAdmin(chatID int64) bool { return b.Admins[chatID] }

// HelpText lists the commands. Handlers registered after NewBot
// appear here too — the text is built from the live map.
func (b *Bot) HelpText() string {
	var sb strings.Builder
	sb.WriteString("Qiming 机器人命令：\n")
	for _, cmd := range []string{"/start", "/help", "/status", "/traffic", "/nodes"} {
		if _, ok := b.Handlers[cmd]; ok {
			sb.WriteString(cmd + "\n")
		}
	}
	sb.WriteString("只有加入管理员列表的会话可以使用命令（/start 除外）。")
	return sb.String()
}

// commandOf extracts the command from a message text: "/status",
// "/status@qiming_bot" and "/status args" all become "/status"
// (args are dropped — Qiming commands take none).
func commandOf(text string) string {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "/") {
		return ""
	}
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	cmd := fields[0]
	if i := strings.Index(cmd, "@"); i >= 0 {
		cmd = cmd[:i]
	}
	return cmd
}

// HandleUpdate processes one update: it replies in the chat the
// message came from. Non-message updates and non-text messages are
// ignored (nil error, no reply). A message from an unbound chat
// gets the binding hint — and nothing else, so a stranger cannot
// probe the panel's state through the bot.
func (b *Bot) HandleUpdate(ctx context.Context, u Update) error {
	if u.Message == nil || strings.TrimSpace(u.Message.Text) == "" {
		return nil
	}
	msg := u.Message
	cmd := commandOf(msg.Text)
	chatID := msg.Chat.ID
	switch cmd {
	case "/start":
		return b.Client.SendMessage(ctx, chatID,
			fmt.Sprintf("Qiming 机器人已就绪。\n当前会话 chat_id 为 %d。\n请管理员把该 ID 加入面板「Telegram 设置」的管理员列表，之后即可使用命令。\n\n%s", chatID, b.HelpText()))
	case "/help":
		return b.Client.SendMessage(ctx, chatID, b.HelpText())
	case "":
		// Not a command: ignore silently — the bot is not a
		// chatbot, and replying to every stray message would spam
		// the admin's chat.
		return nil
	}
	if !b.IsAdmin(chatID) {
		return b.Client.SendMessage(ctx, chatID,
			fmt.Sprintf("该会话未绑定为管理员（chat_id %d），无法使用命令。请管理员把该 ID 加入面板「Telegram 设置」的管理员列表。", chatID))
	}
	fn, ok := b.Handlers[cmd]
	if !ok {
		return b.Client.SendMessage(ctx, chatID, "未知命令。\n\n"+b.HelpText())
	}
	reply, err := fn(ctx, msg)
	if err != nil {
		return b.Client.SendMessage(ctx, chatID, "命令执行失败，请稍后重试。")
	}
	return b.Client.SendMessage(ctx, chatID, reply)
}

// Notify sends text to every admin chat. It is the push interface
// the scanner and the manual /telegram/notify endpoint use. A
// failure to one chat does not block the others; the last error is
// returned. With no admins bound it is a no-op (nil).
func (b *Bot) Notify(ctx context.Context, text string) error {
	var lastErr error
	sent := 0
	for chatID := range b.Admins {
		if err := b.Client.SendMessage(ctx, chatID, text); err != nil {
			lastErr = err
			continue
		}
		sent++
	}
	if sent == 0 && lastErr != nil {
		return lastErr
	}
	return nil
}

// --- poller ---

// Poller runs the long-poll loop: getUpdates, dispatch each update
// to the bot, advance the offset. It stops when ctx is cancelled.
// A failed poll (network blip, bad token) sleeps briefly and
// retries — a transient failure must not kill the bot, and a bad
// token must not spin the loop hot. OnError, when set, is called
// for poll errors (the API layer logs them); dispatch errors are
// reported the same way (the bot already replied to the user when
// it could).
type Poller struct {
	Client    *Client
	Bot       *Bot
	Timeout   time.Duration // getUpdates long-poll hold (default 30s)
	RetryWait time.Duration // sleep after a failed poll (default 5s)
	OnError   func(error)
}

// Run blocks until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	timeoutSec := 30
	if p.Timeout > 0 {
		timeoutSec = int(p.Timeout.Seconds())
		if timeoutSec < 1 {
			timeoutSec = 1
		}
		if timeoutSec > 50 {
			timeoutSec = 50
		}
	}
	retryWait := 5 * time.Second
	if p.RetryWait > 0 {
		retryWait = p.RetryWait
	}
	var offset int64
	for {
		updates, err := p.Client.GetUpdates(ctx, offset, timeoutSec)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if p.OnError != nil {
				p.OnError(err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(retryWait):
			}
			continue
		}
		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			if err := p.Bot.HandleUpdate(ctx, u); err != nil {
				if p.OnError != nil {
					p.OnError(err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}
