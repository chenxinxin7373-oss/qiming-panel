#!/usr/bin/env bash
# 启明 Qiming v0.1 — 重启恢复端到端实测（ADR-004，临时环境，用完清理）
# 链路：登录 → 套餐 → 用户 → 入站 → 开通 → 签发订阅 → 自动 synced
#      → 杀掉 Master + Xray 模拟重启 → 重启 Master → Xray 重新监听同一
#        端口、sync_status 仍 synced、config_version 不变、live 配置逐字节不变
#      → 停用唯一用户 → 空配置停服 → 再重启 → 仍停服（端口关闭、synced +
#        empty: 标记、健康接口仍 ok）
#      → 重新启用用户 → 自动恢复 synced、端口重新监听
# 用法：./scripts/e2e-restart.sh
# 临时端口 13999（面板）/ 24453（入站），临时数据目录 /tmp/qiming-restart；
# 密钥对由 xray x25519 现场生成，跑完随目录删除。
#
# 注意：本脚本不做真实客户端握手断言——沙箱里 Xray >=26.5 的 freedom
# 默认 finalRules 会拦截私有/保留地址目标（见 RUNBOOK），握手隧道本身已
# 由独立实验验证（ADR-003）。这里的存活证明是：端口监听 + 期望配置与
# live 配置一致 + xray -test 通过。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-restart
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:13999
INBOUND_PORT=24453
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_status <want> [timeout_seconds]: poll the inbound list until
# sync_status is <want>.
wait_status() {
  local want="$1" timeout="${2:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["sync_status"])')
    [ "$got" = "$want" ] && { echo "sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "sync_status stayed $got, want $want" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds"
  return 1
}

# wait_health [timeout_seconds]: poll /health until HTTP 200.
wait_health() {
  local timeout="${1:-30}" i=0
  for i in $(seq 1 "$timeout"); do
    curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && return 0
    sleep 0.5
  done
  echo "master did not come up within ${timeout}s" >&2
  return 1
}

# wait_listen <port> [timeout_seconds]: poll ss until the port listens.
wait_listen() {
  local port="$1" timeout="${2:-60}" i=0
  for i in $(seq 1 "$timeout"); do
    ss -ltn 2>/dev/null | grep -q ":$port" && { echo "port $port listening after ~${i}s"; return 0; }
    sleep 1
  done
  echo "port $port never started listening within ${timeout}s" >&2
  return 1
}

inbound_field() {
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" \
    | python3 -c "import sys,json;d=json.load(sys.stdin)[0];print(d$1)"
}

# start_master <logfile>: (re)start qiming on the same data dir.
# Sessions are in-memory, so every restart needs a fresh login.
start_master() {
  local log="$1"
  QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
  QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
  "$BIN/qiming" -addr :13999 -data-dir "$DATA" >"$log" 2>&1 &
  MASTER_PID=$!
  wait_health 30 || fail "master did not come up (see $log)"
  echo "master up (pid $MASTER_PID, log $log)"
}

login() {
  curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"AdminPass123"}' >/dev/null \
    || fail "login failed"
}

# stop_all: kill the master and the managed Xray, like a host restart.
stop_all() {
  kill $MASTER_PID 2>/dev/null || true
  wait $MASTER_PID 2>/dev/null || true
  if [ -f "$DATA/xray/xray.pid" ]; then
    kill "$(cat "$DATA/xray/xray.pid")" 2>/dev/null || true
  fi
  pkill -f "qiming-restart/data/xray" 2>/dev/null || true
  sleep 1
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA"
cd "$ROOT"

# NOTE: every command here must end with `|| true`: under `set -e` a
# single failing `kill` (e.g. an already-dead pid) aborts the rest of
# the trap, so the pkill below would never run and Xray processes
# would leak (ADR-002).
trap 'kill ${MASTER_PID:-} 2>/dev/null || true; pkill -f "qiming-restart/data/xray" 2>/dev/null || true; true' EXIT

step "1. 编译 qiming"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 生成 REALITY 密钥对（xray x25519）"
KEYS=$("$XRAY" x25519)
PRIV=$(printf '%s' "$KEYS" | sed -n 's/^PrivateKey: //p')
PUB=$(printf '%s' "$KEYS" | sed -n 's/^Password (PublicKey): //p')
[ -n "$PRIV" ] && [ -n "$PUB" ] || fail "key generation failed"

step "3. 启动临时 qiming（端口 13999，临时数据目录）"
start_master "$E2E/master1.log"
curl -fsS "$BASE/api/v1/health" | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["status"]=="ok" and d["auto_apply"]=="enabled", d;print("health:", d)'

step "4. 登录 → 套餐 → 用户"
login
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}' >/dev/null
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}' >/dev/null

step "5. 建入站（VLESS+REALITY，端口 $INBOUND_PORT）"
python3 - "$PRIV" "$PUB" > "$E2E/inbound.json" <<'EOF'
import json, sys
priv, pub = sys.argv[1], sys.argv[2]
print(json.dumps({
  "server_id": 1, "protocol": "vless", "port": 24453, "name": "启明-测试-重启",
  "settings": {"clients": [], "decryption": "none"},
  "stream_settings": {"network": "tcp", "security": "reality",
    "realitySettings": {"dest": "www.example.com:443",
      "serverNames": ["www.example.com"],
      "privateKey": priv, "publicKey": pub,
      "shortId": "a1b2c3d4", "fingerprint": "chrome"}}}))
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' -d @"$E2E/inbound.json" >/dev/null

step "6. 开通 client → 签发订阅（全程不跑 qiming-agent -apply）"
CLIENT=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}')
UUID=$(echo "$CLIENT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["uuid"])')
SUB=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/subscriptions" \
  -H 'Content-Type: application/json' -d '{}')
TOKEN=$(echo "$SUB" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
echo "client uuid=$UUID token_len=${#TOKEN}"

step "7. 等待自动下发：synced，Xray 监听 $INBOUND_PORT"
wait_status synced 60 || fail "auto-apply did not reach synced"
wait_listen $INBOUND_PORT 10 || fail "xray not listening on $INBOUND_PORT after auto-apply"
VERSION_BEFORE=$(inbound_field "['config_version']")
LIVE_SHA_BEFORE=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
echo "config_version=$VERSION_BEFORE live_sha=$LIVE_SHA_BEFORE"

step "8. 重启 1：杀掉 Master + Xray → 重启 Master，服务必须恢复"
T0=$(date +%s)
stop_all
if ss -ltn 2>/dev/null | grep -q ":$INBOUND_PORT"; then fail "xray still listening after kill"; fi
echo "port $INBOUND_PORT closed after kill (outage reproduced)"
start_master "$E2E/master2.log"
wait_listen $INBOUND_PORT 60 || fail "xray did NOT come back after master restart (the bug)"
T1=$(date +%s)
echo "RESTORED in $((T1 - T0))s from kill to listening"
login
wait_status synced 60 || fail "sync_status not synced after restart"
VERSION_AFTER=$(inbound_field "['config_version']")
LIVE_SHA_AFTER=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
[ "$VERSION_AFTER" = "$VERSION_BEFORE" ] || fail "config_version changed across restart: $VERSION_BEFORE -> $VERSION_AFTER (ensure must not bump)"
[ "$LIVE_SHA_AFTER" = "$LIVE_SHA_BEFORE" ] || fail "live config changed across restart"
echo "version=$VERSION_AFTER (unchanged), live config byte-identical"
grep -q "auto-apply: inbound 1" "$E2E/master2.log" || fail "no auto-apply ensure in master2.log"
# desired-config must equal the live config (minus the stats API
# sections MergeConfigs injects, ADR-012), and pass xray -test.
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/desired.json"
python3 - "$E2E/desired.json" "$DATA/xray/config.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["config"]
live = json.load(open(sys.argv[2]))
for k in ("stats", "policy", "api", "routing"):
    assert k in live, f"live config lacks {k} (stats API)"
    live.pop(k)
live["inbounds"] = [i for i in live["inbounds"] if i.get("tag") != "api"]
live["outbounds"] = [o for o in live["outbounds"] if o.get("tag") != "api"]
assert d == live, "desired != live after restart (after stripping stats sections)"
print("desired-config == live config after restart (+ stats API sections)")
EOF
"$XRAY" -test -config "$DATA/xray/config.json" | grep -q "Configuration OK." || fail "xray -test failed after restart"
curl -fsS "$BASE/api/v1/health" | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["status"]=="ok" and d["xray"]=="running", d;print("health after restore:", d)'

step "9. 停用唯一用户 → 空配置停服"
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/users/2" \
  -H 'Content-Type: application/json' -d '{"status":"disabled"}' >/dev/null
wait_status synced 60 || fail "auto-apply did not reach synced after disabling last user"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];assert d.get("sync_detail","").startswith("empty:"), d;print("sync_detail:", d["sync_detail"])'
if ss -ltn 2>/dev/null | grep -q ":$INBOUND_PORT"; then fail "xray still listening after zero-client apply"; fi
echo "port $INBOUND_PORT closed (stopped as designed)"

step "10. 重启 2：停服状态下重启，仍须停服（不能把已停用用户放回来）"
stop_all
start_master "$E2E/master3.log"
login
wait_status synced 60 || fail "sync_status not synced after second restart"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];assert d.get("sync_detail","").startswith("empty:"), d;print("sync_detail after restart:", d["sync_detail"])'
if ss -ltn 2>/dev/null | grep -q ":$INBOUND_PORT"; then fail "xray listening after restart of a stopped inbound (disabled user came back)"; fi
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
assert c == {"log": {"loglevel": "warning"}, "inbounds": [], "outbounds": [{"protocol": "freedom"}]}, c
print("live config is still the empty config after restart")
EOF
curl -fsS "$BASE/api/v1/health" | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["status"]=="ok", d;print("health with stopped inbound (status ok):", d)'
# The startup ensure also (re)starts Xray on the empty config — it
# takes ~1s past the debounce, so poll until the process is up. A
# stopped inbound must not leave Xray down: the next re-enable would
# still work, but health must not flap and the process model stays
# "Xray always running after any apply".
for i in $(seq 1 15); do
  XRAY_STATE=$(curl -fsS "$BASE/api/v1/health" | python3 -c 'import sys,json;print(json.load(sys.stdin)["xray"])')
  [ "$XRAY_STATE" = "running" ] && { echo "xray process running on empty config after ~${i}s"; break; }
  sleep 1
done
[ "$XRAY_STATE" = "running" ] || fail "xray process not running after restart of a stopped inbound"

step "11. 重新启用用户 → 自动恢复 synced，端口重新监听"
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/users/2" \
  -H 'Content-Type: application/json' -d '{"status":"active"}' >/dev/null
wait_status synced 60 || fail "auto-apply did not reach synced after re-enabling user"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];assert d.get("sync_detail","")=="", d;print("sync_detail cleared")'
wait_listen $INBOUND_PORT 10 || fail "xray not listening after re-enable"

echo
echo "======== RESTART E2E ALL GREEN ========"
echo "master logs: $E2E/master1.log master2.log master3.log"
echo "data dir:   $DATA  (removed by cleanup below)"

# Explicit cleanup (the trap above is the backstop).
kill $MASTER_PID 2>/dev/null || true
wait $MASTER_PID 2>/dev/null || true
pkill -f "qiming-restart/data/xray" 2>/dev/null || true
sleep 1
rm -rf "$E2E"
if ss -ltn 2>/dev/null | grep -q ":$INBOUND_PORT\|:13999"; then
  echo "WARNING: ports still listening after cleanup" >&2
else
  echo "cleanup OK: temp dir removed, ports 13999/$INBOUND_PORT released"
fi
trap - EXIT
