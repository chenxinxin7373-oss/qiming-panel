#!/usr/bin/env bash
# 启明 Qiming v0.1 — 真实 Xray 端到端实测（临时环境，用完清理）
# 链路：登录 → 套餐 → 用户 → 入站 → 开通 → 签发订阅
#      → 自动下发（无人工 qiming-agent -apply）→ xray -test → 进程监听
#      → 订阅一致 → 真实客户端握手（Xray 作客户端，经 VLESS+REALITY 访本地 HTTP）
#      → 回滚（坏配置 / 端口冲突，仍走 qiming-agent 直接下发）
#      → 坏配置自动下发失败 → 回滚 → 状态 failed → 手动修正后 POST /apply 恢复 synced
#      → 停用唯一用户 → 空配置自动下发、端口停服、真实客户端握手失败
#      → 重新启用用户 → 自动恢复 synced、握手恢复
# 用法：./scripts/e2e-local.sh
# 临时端口 12999（面板）/ 24443（入站）/ 24501（冲突端口）/ 11080（客户端 socks）/ 18080（本地 HTTP），
# 临时数据目录 /tmp/qiming-e2e；密钥对由 xray x25519 现场生成，跑完随目录删除。
#
# 注意：本机环境的 no_proxy 含 127.0.0.1，而 curl 即使对命令行给的
# --socks5-hostname 也会遵守 no_proxy——不处理的话握手 curl 会直连
# 本地 HTTP 服务器、绕过 SOCKS 代理，造成“握手成功”的假阳性。
# 因此下面所有握手 curl 都用 `env -u no_proxy -u NO_PROXY` 清掉它，
# 并且步骤 10 在启动客户端 Xray 之前先断言一次“不走代理就失败”，
# 证明请求确实经过了 SOCKS 代理。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12999
INBOUND_PORT=24443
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

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA"
cd "$ROOT"

step "1. 编译 qiming / qiming-agent"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming-agent" ./cmd/agent
"$XRAY" version

step "2. 生成 REALITY 密钥对（xray x25519）"
KEYS=$("$XRAY" x25519)
PRIV=$(printf '%s' "$KEYS" | sed -n 's/^PrivateKey: //p')
PUB=$(printf '%s' "$KEYS" | sed -n 's/^Password (PublicKey): //p')
[ -n "$PRIV" ] && [ -n "$PUB" ] || fail "key generation failed"

step "3. 启动临时 qiming（端口 12999，临时数据目录，自动下发默认开启）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
"$BIN/qiming" -addr :12999 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true`: under `set -e` a
# single failing `kill` (e.g. an already-dead pid, or an unset
# HOLDER_PID expanding to a bare `kill`) aborts the rest of the trap,
# so the pkill below would never run and Xray processes would leak.
trap 'kill $MASTER_PID 2>/dev/null || true; kill ${HOLDER_PID:-} 2>/dev/null || true; kill ${CLIENT_PID:-} 2>/dev/null || true; kill ${HTTP_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e/data/xray" 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"
curl -fsS "$BASE/api/v1/health" | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["status"]=="ok" and d["auto_apply"]=="enabled", d;print("health:", d)'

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

step "5. 建入站（VLESS+REALITY，端口 $INBOUND_PORT）"
python3 - "$PRIV" "$PUB" > "$E2E/inbound.json" <<'EOF'
import json, sys
priv, pub = sys.argv[1], sys.argv[2]
print(json.dumps({
  "server_id": 1, "protocol": "vless", "port": 24443, "name": "启明-测试-01",
  "settings": {"clients": [], "decryption": "none"},
  "stream_settings": {"network": "tcp", "security": "reality",
    "realitySettings": {"dest": "www.example.com:443",
      "serverNames": ["www.example.com"],
      "privateKey": priv, "publicKey": pub,
      "shortId": "a1b2c3d4", "fingerprint": "chrome"}}}))
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' -d @"$E2E/inbound.json" | python3 -m json.tool

step "6. 开通 client → 签发订阅（全程不跑 qiming-agent -apply）"
CLIENT=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}')
echo "$CLIENT" | python3 -m json.tool
UUID=$(echo "$CLIENT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["uuid"])')
SUB=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/subscriptions" \
  -H 'Content-Type: application/json' -d '{}')
TOKEN=$(echo "$SUB" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
echo "token issued (len ${#TOKEN})"

step "7. 等待自动下发：sync_status=synced，Xray 监听 $INBOUND_PORT"
wait_status synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray not listening on $INBOUND_PORT after auto-apply"
grep -q "auto-apply: inbound 1" "$E2E/master.log" || fail "no auto-apply log line in master.log"
[ -f "$DATA/xray/config.json" ] || fail "live config.json missing"
echo "AUTO-APPLY OK: no manual qiming-agent -apply, xray listening on $INBOUND_PORT"

step "8. 拉期望配置，xray -test，核对 live 配置与期望配置一致"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" \
  -o "$E2E/desired.json"
python3 - "$E2E/desired.json" "$E2E/desired-raw.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
json.dump(d["config"], open(sys.argv[2], "w"))
print("config_version:", d["config_version"], "inbound:", d["inbound_id"])
EOF
"$XRAY" -test -config "$E2E/desired-raw.json" 2>&1 | tail -2
grep -q '"shortIds"' "$E2E/desired-raw.json" || fail "desired config lacks shortIds"
python3 - "$E2E/desired-raw.json" "$UUID" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
assert c["inbounds"][0]["tag"] == "qiming-1", c["inbounds"][0]
clients = c["inbounds"][0]["settings"]["clients"]
assert [x["id"] for x in clients] == [sys.argv[2]], clients
assert clients[0]["flow"] == "xtls-rprx-vision"
assert clients[0]["email"] == sys.argv[2], "stats attribution email must be the client uuid (ADR-012)"
print("desired config has the granted client merged, flow xtls-rprx-vision, email=uuid, tag=qiming-1")
EOF
python3 - "$E2E/desired-raw.json" "$DATA/xray/config.json" <<'EOF'
import json, sys
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
# ADR-012: the live config is the desired config PLUS the stats API
# sections MergeConfigs injects (stats/policy/api/routing, the
# dokodemo-door "api" inbound, the blackhole "api" outbound). Strip
# those before comparing, then assert they are present.
for k in ("stats", "policy", "api", "routing"):
    assert k in b, f"live config lacks {k} (stats API)"
    b.pop(k)
api = [i for i in b["inbounds"] if i.get("tag") == "api"]
assert len(api) == 1 and api[0]["port"] == 10085 and api[0]["listen"] == "127.0.0.1", api
assert api[0]["protocol"] == "dokodemo-door", api
b["inbounds"] = [i for i in b["inbounds"] if i.get("tag") != "api"]
b["outbounds"] = [o for o in b["outbounds"] if o.get("tag") != "api"]
assert a == b, "live config differs from desired config (after stripping stats sections)"
print("live config.json == desired config + stats API sections (api inbound on 127.0.0.1:10085)")
EOF

step "9. 拉 Clash 订阅，核对节点地址/pbk/sid/SNI"
curl -fsS "$BASE/sub/$TOKEN?client=clash" -o "$E2E/clash.yaml"
cat "$E2E/clash.yaml"
grep -q "server: 127.0.0.1" "$E2E/clash.yaml" || fail "clash: server address mismatch"
grep -q "public-key: $PUB" "$E2E/clash.yaml" || fail "clash: pbk mismatch"
grep -q "short-id: a1b2c3d4" "$E2E/clash.yaml" || fail "clash: sid mismatch"
grep -q "servername: www.example.com" "$E2E/clash.yaml" || fail "clash: sni mismatch"
grep -q "$UUID" "$E2E/clash.yaml" || fail "clash: uuid missing"
echo "clash subscription matches the inbound"

step "10. 真实客户端握手：Xray 作客户端 → VLESS+REALITY → 本地 HTTP"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$E2E" >/dev/null 2>&1 &
HTTP_PID=$!
echo "hello-from-local-http" > "$E2E/index.html"
python3 - "$PUB" "$UUID" > "$E2E/client.json" <<'EOF'
import json, sys
pub, uuid = sys.argv[1], sys.argv[2]
print(json.dumps({
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": 11080, "protocol": "socks",
    "settings": {"auth": "noauth", "udp": False}}],
  "outbounds": [{"protocol": "vless",
    "settings": {"vnext": [{"address": "127.0.0.1", "port": 24443,
      "users": [{"id": uuid, "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"serverName": "www.example.com",
        "publicKey": pub, "shortId": "a1b2c3d4", "fingerprint": "chrome"}}}]}))
EOF
"$XRAY" -test -config "$E2E/client.json" 2>&1 | tail -1
# Pre-check (false-positive guard): with no client Xray running, the
# fetch through the SOCKS proxy must fail — proving the request really
# goes through the proxy and not direct to the local HTTP server.
if env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/index.html 2>/dev/null; then
  fail "pre-check: fetch succeeded with no client xray running (proxy bypass?)"
fi
echo "PRE-CHECK OK: fetch fails without the client xray (no proxy bypass)"
"$XRAY" -config "$E2E/client.json" > "$E2E/client.log" 2>&1 &
CLIENT_PID=$!
sleep 2
env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/index.html \
  || fail "client handshake / proxied fetch failed"
kill $CLIENT_PID $HTTP_PID 2>/dev/null; wait $CLIENT_PID 2>/dev/null || true; wait $HTTP_PID 2>/dev/null || true
echo "HANDSHAKE OK: VLESS+REALITY+Vision carried a real HTTP request through the panel's Xray"

step "11. 回滚测试 A：故意写坏的配置（非法 JSON，仍走 qiming-agent 直接下发）"
LIVE_BEFORE=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
printf '{ this is not json' > "$E2E/broken.json"
if "$BIN/qiming-agent" -apply "$E2E/broken.json" -config-dir "$DATA/xray" -xray-bin "$XRAY" 2>"$E2E/broken.err"; then
  fail "agent accepted broken config"
fi
cat "$E2E/broken.err"
LIVE_AFTER=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
[ "$LIVE_BEFORE" = "$LIVE_AFTER" ] || fail "live config was touched by broken apply"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray stopped serving after broken apply"
echo "ROLLBACK A OK: broken config rejected, live config byte-identical, xray still serving"

step "12. 回滚测试 B：xray -test 能过、但端口被占（启动失败，仍走 qiming-agent）"
python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', 24501)); s.listen(1); time.sleep(30)" &
HOLDER_PID=$!
sleep 0.5
python3 - "$E2E/desired-raw.json" "$E2E/desired-b.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
c["inbounds"][0]["port"] = 24501
json.dump(c, open(sys.argv[2], "w"))
EOF
"$XRAY" -test -config "$E2E/desired-b.json" 2>&1 | tail -1
if "$BIN/qiming-agent" -apply "$E2E/desired-b.json" -config-dir "$DATA/xray" -xray-bin "$XRAY" 2>"$E2E/conflict.err"; then
  fail "agent accepted port-conflict config"
fi
cat "$E2E/conflict.err"
LIVE_AFTER_B=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
[ "$LIVE_BEFORE" = "$LIVE_AFTER_B" ] || fail "live config was not rolled back after port conflict"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray not serving on $INBOUND_PORT after rollback"
kill $HOLDER_PID 2>/dev/null; wait $HOLDER_PID 2>/dev/null || true; unset HOLDER_PID
echo "ROLLBACK B OK: port-conflict apply failed, live config rolled back, xray still serving $INBOUND_PORT"

step "13. 自动下发失败：把入站端口改到被占用的 24501"
python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', 24501)); s.listen(1); time.sleep(120)" &
HOLDER_PID=$!
sleep 0.5
GOOD_SHA=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/inbounds/1" \
  -H 'Content-Type: application/json' -d '{"port":24501}' | python3 -m json.tool
# Auto-apply retries (2s/5s/10s backoff) then stops at failed.
wait_status failed 90 || fail "auto-apply did not reach failed on port conflict"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];print("sync_detail:",d.get("sync_detail",""));assert d.get("sync_detail"), "no failure detail"'
LIVE_AFTER_FAIL=$(sha256sum "$DATA/xray/config.json" | cut -d' ' -f1)
[ "$GOOD_SHA" = "$LIVE_AFTER_FAIL" ] || fail "live config was damaged by failed auto-apply"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray stopped serving $INBOUND_PORT after failed auto-apply"
echo "AUTO-FAIL OK: status failed with detail, live config rolled back, xray still serving $INBOUND_PORT"

step "14. 手动修正后点「立即下发」恢复 synced（端口 24501）"
kill $HOLDER_PID 2>/dev/null; wait $HOLDER_PID 2>/dev/null || true; unset HOLDER_PID
sleep 0.5
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/1/apply" \
  -H 'Content-Type: application/json' -d '{}' | python3 -m json.tool
wait_status synced 30 || fail "manual apply did not reach synced"
ss -ltn | grep -q ":24501" || fail "xray not listening on 24501 after manual apply"
echo "MANUAL APPLY OK: POST /apply returned 200, xray now serving 24501"

step "15. 新端口上再握手一次（VLESS+REALITY，24501）"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$E2E" >/dev/null 2>&1 &
HTTP_PID=$!
python3 - "$PUB" "$UUID" > "$E2E/client2.json" <<'EOF'
import json, sys
pub, uuid = sys.argv[1], sys.argv[2]
print(json.dumps({
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": 11080, "protocol": "socks",
    "settings": {"auth": "noauth", "udp": False}}],
  "outbounds": [{"protocol": "vless",
    "settings": {"vnext": [{"address": "127.0.0.1", "port": 24501,
      "users": [{"id": uuid, "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"serverName": "www.example.com",
        "publicKey": pub, "shortId": "a1b2c3d4", "fingerprint": "chrome"}}}]}))
EOF
"$XRAY" -config "$E2E/client2.json" > "$E2E/client2.log" 2>&1 &
CLIENT_PID=$!
sleep 2
env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/index.html \
  || fail "client handshake on 24501 failed"
kill $CLIENT_PID $HTTP_PID 2>/dev/null; wait $CLIENT_PID 2>/dev/null || true; wait $HTTP_PID 2>/dev/null || true
echo "HANDSHAKE 24501 OK"

step "16. 停用唯一用户 → 空配置自动下发（ADR-003），端口停服，握手失败"
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/users/2" \
  -H 'Content-Type: application/json' -d '{"status":"disabled"}' | python3 -m json.tool
# desired-config is now 200 + empty:true (was 409 before ADR-003).
CODE=$(curl -s -o "$E2E/desired2.json" -w '%{http_code}' -b "$E2E/cookies.txt" \
  "$BASE/api/v1/admin/inbounds/1/desired-config")
echo "desired-config after disable: HTTP $CODE (expect 200 + empty:true)"
[ "$CODE" = "200" ] || fail "expected 200 for zero active clients, got $CODE"
python3 - "$E2E/desired2.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("empty") is True, d
assert d["config"]["inbounds"] == [], d["config"]
print("desired-config is the empty config (empty:true, inbounds:[])")
EOF
# Auto-apply (no manual -apply) must reach synced — with the empty
# marker in sync_detail, not failed — within a few seconds.
wait_status synced 60 || fail "auto-apply did not reach synced after disabling last user"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];print("sync_detail:",d.get("sync_detail",""));assert d.get("sync_detail","").startswith("empty:"), "no empty: marker on stopped inbound"'
# The live config is the empty config and Xray stopped listening.
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
assert c == {"log": {"loglevel": "warning"}, "inbounds": [], "outbounds": [{"protocol": "freedom"}]}, c
print("live config.json is the empty config")
EOF
if ss -ltn | grep -q ":24501"; then fail "xray still listening on 24501 after zero-client apply"; fi
echo "PORT 24501 CLOSED: xray stopped serving the inbound"
# Real client handshake must now fail (server side is gone).
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$E2E" >/dev/null 2>&1 &
HTTP_PID=$!
"$XRAY" -config "$E2E/client2.json" > "$E2E/client3.log" 2>&1 &
CLIENT_PID=$!
sleep 2
if env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/index.html 2>/dev/null; then
  fail "client handshake unexpectedly succeeded after the inbound was stopped"
fi
kill $CLIENT_PID $HTTP_PID 2>/dev/null; wait $CLIENT_PID 2>/dev/null || true; wait $HTTP_PID 2>/dev/null || true; unset CLIENT_PID HTTP_PID
echo "HANDSHAKE FAILS AS EXPECTED: disabled user cannot connect"

step "17. 重新启用用户 → 自动恢复 synced，握手恢复"
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/users/2" \
  -H 'Content-Type: application/json' -d '{"status":"active"}' | python3 -m json.tool
wait_status synced 60 || fail "auto-apply did not reach synced after re-enabling user"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];print("sync_detail after restore:",repr(d.get("sync_detail","")));assert d.get("sync_detail","")=="", "restored inbound should have a clear sync_detail"'
ss -ltn | grep -q ":24501" || fail "xray not listening on 24501 after re-enable"
python3 - "$DATA/xray/config.json" "$UUID" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
clients = c["inbounds"][0]["settings"]["clients"]
assert [x["id"] for x in clients] == [sys.argv[2]], clients
print("live config is back to the normal config with alice's UUID")
EOF
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$E2E" >/dev/null 2>&1 &
HTTP_PID=$!
"$XRAY" -config "$E2E/client2.json" > "$E2E/client4.log" 2>&1 &
CLIENT_PID=$!
sleep 2
env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/index.html \
  || fail "client handshake failed after re-enable"
kill $CLIENT_PID $HTTP_PID 2>/dev/null; wait $CLIENT_PID 2>/dev/null || true; wait $HTTP_PID 2>/dev/null || true; unset CLIENT_PID HTTP_PID
echo "HANDSHAKE RESTORED OK: re-enabled user connects again"

echo
echo "======== E2E ALL GREEN ========"
echo "master log: $E2E/master.log"
echo "data dir:   $DATA  (removed by cleanup below)"

# Cleanup: stop the master (trap also kills stragglers) and remove the
# temp dir — keys, tokens, cookies and the SQLite DB go with it.
kill $MASTER_PID 2>/dev/null || true
rm -rf "$E2E"
echo "cleaned up $E2E"
