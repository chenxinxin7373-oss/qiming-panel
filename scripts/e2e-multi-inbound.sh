#!/usr/bin/env bash
# 启明 Qiming v0.2 — 本机多入站合并下发端到端实测（ADR-008，临时环境，用完清理）
# 链路：建入站 A → 下发 synced → 建入站 B → 一次合并下发、两端口都监听
#      → 删 B → A 仍监听、仍 synced（2026-12-06 真机事故回归：删 B 之前会
#        把 live 配置写成空配置，Xray 停掉 A 的端口、面板却还显示 synced）
#      → 建入站 C → 合并下发 → 重启 Master → 启动 ensure 不重启 Xray、
#        live 配置逐字节不变
# 用法：./scripts/e2e-multi-inbound.sh
# 临时端口 12999（面板）/ 24443（入站 A）/ 24444（入站 B）/ 24445（入站 C），
# 临时数据目录 /tmp/qiming-e2e-multi；密钥对由 xray x25519 现场生成。
# 只验证到“下发 synced + 端口监听 + live 配置合并”，不做真实客户端握手——
# 握手是 e2e-local.sh 第 10 步的事，沙箱里因 finalRules 限制走不通（已知问题）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-multi
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12999
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_all_synced [timeout_seconds]: poll the inbound list until EVERY
# inbound is synced.
wait_all_synced() {
  local timeout="${1:-60}" i=0
  for i in $(seq 1 "$timeout"); do
    if curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null | python3 -c '
import sys, json
items = json.load(sys.stdin)
sys.exit(0 if items and all(x["sync_status"] == "synced" for x in items) else 1)'; then
      echo "all synced after ~${i}s"
      return 0
    fi
    sleep 1
  done
  echo "inbounds did not all reach synced" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds"
  return 1
}

# live_ports: the serving listener ports in the live config,
# comma-joined. The stats API inbound (tag "api", ADR-012) is not a
# serving inbound and is excluded.
live_ports() {
  python3 -c 'import json,sys;print(",".join(str(x["port"]) for x in json.load(open(sys.argv[1]))["inbounds"] if x.get("tag") != "api"))' "$DATA/xray/config.json"
}

expect_live_ports() {
  local want="$1" got
  got=$(live_ports)
  [ "$got" = "$want" ] || fail "live config ports=$got, want $want"
  echo "live config ports=$got"
}

# make_inbound_json <port> <name> <outfile>: one expert-mode inbound
# body (same REALITY keypair for every inbound — Xray allows that).
make_inbound_json() {
  python3 - "$PRIV" "$PUB" "$1" "$2" > "$3" <<'EOF'
import json, sys
priv, pub, port, name = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
print(json.dumps({
  "server_id": 1, "protocol": "vless", "port": port, "name": name,
  "settings": {"clients": [], "decryption": "none"},
  "stream_settings": {"network": "tcp", "security": "reality",
    "realitySettings": {"dest": "www.example.com:443",
      "serverNames": ["www.example.com"],
      "privateKey": priv, "publicKey": pub,
      "shortId": "a1b2c3d4", "fingerprint": "chrome"}}}))
EOF
}

# create_inbound <port> <name>: POSTs the inbound, grants alice a
# client on it, and prints the inbound id.
create_inbound() {
  local port="$1"
  local name="$2"
  local file="$E2E/inbound-$port.json"
  local id
  make_inbound_json "$port" "$name" "$file"
  id=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
    -H 'Content-Type: application/json' -d @"$file" \
    | python3 -c 'import sys,json;print(json.load(sys.stdin)["inbound"]["id"])')
  curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
    -H 'Content-Type: application/json' -d "{\"inbound_id\":$id}" > /dev/null
  echo "$id"
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA"
cd "$ROOT"

step "1. 编译 qiming"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 生成 REALITY 密钥对（xray x25519）"
KEYS=$("$XRAY" x25519)
PRIV=$(printf '%s' "$KEYS" | sed -n 's/^PrivateKey: //p')
PUB=$(printf '%s' "$KEYS" | sed -n 's/^Password (PublicKey): //p')
[ -n "$PRIV" ] && [ -n "$PUB" ] || fail "key generation failed"

step "3. 启动临时 qiming（端口 12999，临时数据目录）"
start_master() {
  local log="$1"
  QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
  QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
  "$BIN/qiming" -addr :12999 -data-dir "$DATA" >"$log" 2>&1 &
  MASTER_PID=$!
  for i in $(seq 1 30); do
    curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
    sleep 0.5
  done
  curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
  echo "master up (pid $MASTER_PID)"
}
start_master "$E2E/master.log"
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID 2>/dev/null || true; pkill -f "qiming-e2e-multi/data/xray" 2>/dev/null || true; true' EXIT

step "4. 登录 → 套餐 → 用户"
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}' | python3 -m json.tool

step "5. 建入站 A（24443）→ 下发 synced，Xray 监听 24443"
ID_A=$(create_inbound 24443 "启明-测试-A")
echo "inbound A id=$ID_A"
wait_all_synced 60 || fail "inbound A did not reach synced"
ss -ltn | grep -q ":24443" || fail "xray not listening on 24443 after auto-apply"
expect_live_ports 24443

step "6. 建入站 B（24444）→ 合并下发，两端口都监听"
ID_B=$(create_inbound 24444 "启明-测试-B")
echo "inbound B id=$ID_B"
wait_all_synced 60 || fail "inbounds A+B did not reach synced"
ss -ltn | grep -q ":24443" || fail "xray stopped listening on 24443 after adding B"
ss -ltn | grep -q ":24444" || fail "xray not listening on 24444 after auto-apply"
expect_live_ports 24443,24444
"$XRAY" -test -config "$DATA/xray/config.json" 2>&1 | tail -1
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);assert len(d)==2 and all(x["sync_status"]=="synced" for x in d), d;print("both inbounds synced:", [(x["id"],x["port"]) for x in d])'

step "7. 删入站 B → A 仍监听、仍 synced（2026-12-06 事故回归）"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/inbounds/$ID_B" | python3 -m json.tool
wait_all_synced 60 || fail "inbounds did not settle after deleting B"
ss -ltn | grep -q ":24443" || fail "REGRESSION: xray stopped listening on 24443 after deleting B"
if ss -ltn | grep -q ":24444"; then fail "xray still listening on 24444 after deleting B"; fi
expect_live_ports 24443
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" \
  | python3 -c 'import sys,json;d={x["id"]:x for x in json.load(sys.stdin)};a=d[int(sys.argv[1])];assert a["sync_status"]=="synced" and not a.get("sync_detail","").startswith("empty:"), a;print("A still synced with a clear detail after deleting B")' "$ID_A"

step "8. 建入站 C（24445）→ 合并下发，两端口都监听"
ID_C=$(create_inbound 24445 "启明-测试-C")
echo "inbound C id=$ID_C"
wait_all_synced 60 || fail "inbounds A+C did not reach synced"
ss -ltn | grep -q ":24443" || fail "xray not listening on 24443 after adding C"
ss -ltn | grep -q ":24445" || fail "xray not listening on 24445 after auto-apply"
expect_live_ports 24443,24445

step "9. 重启 Master → 启动 ensure 不重启 Xray、live 配置逐字节不变"
LIVE_SHA=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
PID_BEFORE=$(cat "$DATA/xray/xray.pid")
kill $MASTER_PID 2>/dev/null || true
sleep 1
start_master "$E2E/master2.log"
# Sessions are in-memory: a Master restart invalidates the cookie
# (known design, not a bug), so log in again before polling.
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}' > /dev/null
wait_all_synced 60 || fail "inbounds did not stay synced after master restart"
LIVE_SHA2=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
[ "$LIVE_SHA" = "$LIVE_SHA2" ] || fail "live config changed across master restart"
PID_AFTER=$(cat "$DATA/xray/xray.pid")
[ "$PID_BEFORE" = "$PID_AFTER" ] || fail "xray restarted across master restart (pid $PID_BEFORE -> $PID_AFTER)"
ss -ltn | grep -q ":24443" || fail "xray not listening on 24443 after master restart"
ss -ltn | grep -q ":24445" || fail "xray not listening on 24445 after master restart"
# The startup scan is debounced (1s), so poll for the skip line
# instead of grepping immediately after the (instant) status poll.
for i in $(seq 1 10); do
  grep -q "already in sync" "$E2E/master2.log" && break
  sleep 1
done
grep -q "already in sync" "$E2E/master2.log" || fail "no already-in-sync skip in master2.log"
echo "RESTART OK: merged live config byte-identical, xray pid unchanged, ensure skipped the apply"

echo
echo "E2E-MULTI-INBOUND OK: 多入站合并下发全流程通过（A+B 合并 → 删 B 不影响 A → A+C 合并 → 重启不重启 Xray）"

# Cleanup: stop the master (trap also kills stragglers) and remove the
# temp dir — keys, tokens, cookies and the SQLite DB go with it.
kill $MASTER_PID 2>/dev/null || true
rm -rf "$E2E"
echo "cleaned up $E2E"
