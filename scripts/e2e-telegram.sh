#!/usr/bin/env bash
# 启明 Qiming v0.2 P2 — Telegram 机器人端到端实测（临时环境，用完清理）
# 链路：面板启动（Bot API 指向本地 mock）→ 配置 token + 管理员
#      → 轮询器启动 → 消费 mock 的 /status 更新 → mock 收到状态回复
#      → /telegram/test 发测试消息 → /telegram/notify 推送 → 关闭机器人。
# 用法：./scripts/e2e-telegram.sh
# 临时端口：面板 12996 / mock Telegram API 12995。
# 临时数据目录 /tmp/qiming-e2e-telegram。
#
# 注意：token 是 mock 专用的占位符（"test-token"），不是真实 token；mock
# 接受任何 token。本脚本验证的是设置 → 启动 → 轮询 → 命令 → 推送的整条
# 链，不是真实 Telegram。真实启用需要 @BotFather 的 token，见 RUNBOOK。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-telegram
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12996
MOCK_PORT=12995
GO=$HOME/workspace/.tools/go/bin/go
# The e2e admin password is generated per run, so no credential
# literal lives in this script.
ADMIN_PW="e2e-telegram-$(date +%s)"
XRAY=$ROOT/.tools/xray/xray

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_log <substring> [timeout]: poll the mock send log until a
# message containing the substring appears.
wait_log() {
  local want="$1" timeout="${2:-15}" i=0
  for i in $(seq 1 "$timeout"); do
    grep -F -q "$want" "$E2E/mock-sent.log" 2>/dev/null && { echo "mock received: $want"; return 0; }
    sleep 1
  done
  echo "mock send log never contained $want:" >&2
  cat "$E2E/mock-sent.log" 2>/dev/null || echo "(no log)" >&2
  return 1
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA"
cd "$ROOT"

step "1. 编译 qiming（含 Telegram 页前端）"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
(cd web && npm run build >/dev/null) || fail "frontend build failed"
grep -q "Telegram 机器人" web/dist/assets/*.js || fail "telegram page not in the built frontend bundle"
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master

step "2. 启动 mock Telegram API（端口 $MOCK_PORT）"
: > "$E2E/mock-sent.log"
python3 "$ROOT/scripts/mock-telegram-api.py" "$MOCK_PORT" "$E2E/mock-sent.log" >"$E2E/mock.out" 2>&1 &
MOCK_PID=$!
sleep 1
curl -fsS -X POST "http://127.0.0.1:$MOCK_PORT/bottest-token/getMe" -o /dev/null || fail "mock telegram api did not come up"
echo "mock telegram api up (pid $MOCK_PID)"

step "3. 启动临时 qiming（端口 12996，Bot API 指向 mock）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD="$ADMIN_PW" \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
QIMING_TELEGRAM_API_BASE="http://127.0.0.1:$MOCK_PORT" \
QIMING_TELEGRAM_POLL_TIMEOUT=5s \
"$BIN/qiming" -addr :12996 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID 2>/dev/null || true; kill $MOCK_PID 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"

step "4. 登录 → Telegram 未配置"
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"'"$ADMIN_PW"'"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/telegram/status" -o "$E2E/tg-status.json"
python3 - "$E2E/tg-status.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["configured"] is False and d["running"] is False, d
print("telegram initially unconfigured")
EOF
code=$(curl -sS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/telegram/test" \
  -H 'Content-Type: application/json' -d '{"chat_id":111111}' -o /dev/null -w "%{http_code}")
[ "$code" = "400" ] || fail "telegram test without token returned $code, want 400"

step "5. 配置 token + 管理员 → 轮询器启动，/status 更新得到回复"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/telegram/settings" \
  -H 'Content-Type: application/json' \
  -d '{"bot_token":"test-token","admin_chat_ids":"111111","enabled":true}' -o "$E2E/tg-settings.json"
python3 - "$E2E/tg-settings.json" <<'EOF'
import json, sys
raw = open(sys.argv[1]).read()
assert "test-token" not in raw, "settings response echoes the token"
d = json.loads(raw)
assert d["configured"] is True and d["running"] is True, d
assert d["admin_chat_ids"] == [111111], d
print("telegram configured + running")
EOF
# 轮询器消费 mock 的 /status 更新，回复里有面板总览。
wait_log "Qiming 状态" 15 || fail "poller did not answer the /status update"
python3 - "$E2E/mock-sent.log" <<'EOF'
import json, sys
msgs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
status = [m for m in msgs if "Qiming 状态" in m["text"]]
assert status and status[0]["chat_id"] == 111111, msgs
assert "服务器" in status[0]["text"] and "用户" in status[0]["text"], status[0]
print("poller /status reply ok:", status[0]["text"].splitlines()[0])
EOF

step "6. /telegram/test 发测试消息 → mock 收到"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/telegram/test" \
  -H 'Content-Type: application/json' -d '{"chat_id":111111}' -o "$E2E/tg-test.json"
python3 - "$E2E/tg-test.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["username"] == "qiming_test_bot" and d["chat_id"] == 111111, d
print("test endpoint ok:", d)
EOF
wait_log "测试消息" 10 || fail "test message never arrived at the mock"

step "7. /telegram/notify 向管理员推送"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/telegram/notify" \
  -H 'Content-Type: application/json' -d '{"text":"e2e-notify-marker"}' -o "$E2E/tg-notify.json"
python3 - "$E2E/tg-notify.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["sent_to"] == 1, d
print("notify ok:", d)
EOF
wait_log "e2e-notify-marker" 10 || fail "notify never arrived at the mock"

step "8. 关闭机器人 → 状态 running=false，notify 被拒绝"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/telegram/settings" \
  -H 'Content-Type: application/json' -d '{"enabled":false}' -o "$E2E/tg-off.json"
python3 - "$E2E/tg-off.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["running"] is False and d["configured"] is True, d
print("telegram stopped, token kept")
EOF
code=$(curl -sS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/telegram/notify" \
  -H 'Content-Type: application/json' -d '{"text":"x"}' -o /dev/null -w "%{http_code}")
[ "$code" = "400" ] || fail "notify while stopped returned $code, want 400"

echo
echo "ALL TELEGRAM E2E STEPS PASSED"
