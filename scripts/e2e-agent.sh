#!/usr/bin/env bash
# 启明 Qiming v0.2 — 多服务器 Agent 传输端到端实测（临时环境，用完清理）
# 链路：Master（:12999）→ 注册远程服务器 → 建入站（server_id=远程）
#      → Agent（WebSocket）连上 → 下发期望配置 → Agent 侧 Xray 监听
#      → 真实客户端握手（Xray 作客户端，经 VLESS+REALITY；
#        沙箱无公网出口，握手后出站拨号会被 Xray 的 finalRules 挡住，
#        但 Agent 日志里的 finalrule 拦截行证明 REALITY 鉴权已通过、
#        VLESS 会话已建立——鉴权失败会静默回落，日志里什么都没有）
#      → 改入站端口 → WS 重推并同步
#      → 杀掉 Agent → 入站停留在 pending（离线不丢状态）
#      → Agent 以 -disable-websocket 重启（纯 HTTP 拉取）→ 停用/启用
#        用户仍能同步（拉取兜底）
#      → Agent 切回 WebSocket → 重连对齐最终状态
# 用法：./scripts/e2e-agent.sh
# 临时端口 12999（面板）/ 24443→24444（Agent 入站）/ 11080（客户端 socks）/ 18080（本地 HTTP），
# 临时数据目录 /tmp/qiming-e2e-agent；密钥对由 xray x25519 现场生成，跑完随目录删除。
#
# 注意：本机环境的 no_proxy 含 127.0.0.1，而 curl 即使对命令行给的
# --socks5-hostname 也会遵守 no_proxy——不处理的话握手 curl 会直连
# 本地 HTTP 服务器、绕过 SOCKS 代理，造成“握手成功”的假阳性。
# 因此下面所有握手 curl 都用 `env -u no_proxy -u NO_PROXY` 清掉它。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-agent
BIN=$E2E/bin
DATA=$E2E/data
AGENT_DIR=$E2E/agent-xray
BASE=http://127.0.0.1:12999
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_status <server_id> <want> [timeout_seconds]: poll the inbound
# list of one server until sync_status is <want>.
wait_status() {
  local server_id="$1" want="$2" timeout="${3:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=$server_id" 2>/dev/null \
      | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["sync_status"])')
    [ "$got" = "$want" ] && { echo "sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "sync_status stayed $got, want $want" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=$server_id"
  return 1
}

# wait_server_online [timeout_seconds]: poll the servers list until
# the remote server (id 2) reports online.
wait_server_online() {
  local timeout="${1:-30}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" 2>/dev/null \
      | python3 -c 'import sys,json;print([s for s in json.load(sys.stdin) if s["id"]==2][0]["status"])')
    [ "$got" = "online" ] && { echo "server 2 online after ~${i}s"; return 0; }
    sleep 1
  done
  echo "server 2 status stayed $got, want online" >&2
  return 1
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA" "$AGENT_DIR"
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

step "3. 启动临时 Master（端口 12999，临时数据目录）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
"$BIN/qiming" -addr :12999 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true`: under `set -e` a
# single failing `kill` aborts the rest of the trap, so the pkill
# below would never run and Xray processes would leak.
trap 'kill $MASTER_PID 2>/dev/null || true; kill ${AGENT_PID:-} 2>/dev/null || true; kill ${CLIENT_PID:-} 2>/dev/null || true; kill ${HTTP_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e-agent" 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"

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

step "5. 注册远程服务器（签发 Agent token，只显示一次）"
REG=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers" \
  -H 'Content-Type: application/json' \
  -d '{"name":"edge-1","address":"127.0.0.1"}')
echo "$REG" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("server:",d["server"]["id"],d["server"]["name"],"status:",d["server"]["status"]);assert d["token"],"empty token"'
SERVER_ID=$(echo "$REG" | python3 -c 'import sys,json;print(json.load(sys.stdin)["server"]["id"])')
TOKEN=$(echo "$REG" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
[ "$SERVER_ID" = "2" ] || fail "remote server id = $SERVER_ID, want 2"
[ ${#TOKEN} -eq 64 ] || fail "token length = ${#TOKEN}, want 64"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" | python3 -c 'import sys,json;ss=json.load(sys.stdin);print("servers:",[(s["id"],s["name"],s["status"]) for s in ss]);assert not any("agent_token_hash" in json.dumps(s) for s in ss), "token hash leaked in list"'

step "6. 在远程服务器上建入站（VLESS+REALITY，端口 24443）"
python3 - "$PRIV" "$PUB" "$SERVER_ID" > "$E2E/inbound.json" <<'EOF'
import json, sys
priv, pub, server_id = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({
  "server_id": server_id, "protocol": "vless", "port": 24443, "name": "启明-远端-01",
  "settings": {"clients": [], "decryption": "none"},
  "stream_settings": {"network": "tcp", "security": "reality",
    "realitySettings": {"dest": "www.example.com:443",
      "serverNames": ["www.example.com"],
      "privateKey": priv, "publicKey": pub,
      "shortId": "a1b2c3d4", "fingerprint": "chrome"}}}))
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' -d @"$E2E/inbound.json" | python3 -m json.tool
# The local applier must never touch a remote inbound: no local live
# config may exist at this point (the local server has no inbounds).
[ ! -f "$DATA/xray/config.json" ] || fail "local applier wrote a live config for a remote inbound"

step "7. 开通 client（alice 在远程入站上）"
CLIENT=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}')
echo "$CLIENT" | python3 -m json.tool
UUID=$(echo "$CLIENT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["uuid"])')

step "8. 启动 Agent（WebSocket 模式），等它上线 + 入站 synced"
"$BIN/qiming-agent" -master "$BASE" -token "$TOKEN" \
  -config-dir "$AGENT_DIR" -xray-bin "$XRAY" -stats-api-port 10086 \
  -heartbeat-interval 2s -pull-interval 2s >"$E2E/agent.log" 2>&1 &
AGENT_PID=$!
wait_server_online 30 || fail "agent did not come online"
wait_status 2 synced 60 || fail "agent did not sync the inbound over WebSocket"
ss -ltn | grep -q ":24443" || fail "agent xray not listening on 24443"
grep -q "websocket connected" "$E2E/agent.log" || fail "agent log shows no websocket connection"
grep -q "applied inbound 1" "$E2E/agent.log" || fail "agent log shows no apply"
echo "WS SYNC OK: agent online, inbound synced, xray listening on 24443"

step "8b. 远端服务器主机指标 + 往返延迟（ADR-022）：心跳上报进 servers 行与探针汇总"
# The Agent's hello carries mem/disk at once; CPU needs two samples
# and RTT needs one answered ping — heartbeats run every 2s here,
# so poll until all four are present (30s cap).
for i in $(seq 1 30); do
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" -o "$E2E/servers.json" 2>/dev/null || true
  READY=$(python3 -c '
import json
ss = json.load(open("'$E2E'/servers.json"))
sv = [s for s in ss if s["id"] == 2][0]
ok = all(sv.get(k) is not None for k in ("cpu_percent", "mem_percent", "disk_percent", "rtt_ms"))
print("True" if ok else "False")' 2>/dev/null || echo False)
  [ "$READY" = "True" ] && break
  sleep 1
done
[ "$READY" = "True" ] || fail "remote server metrics/rtt never appeared after 30s"
python3 - "$E2E/servers.json" <<'EOF'
import json, sys
ss = json.load(open(sys.argv[1]))
sv = [s for s in ss if s["id"] == 2][0]
assert sv["status"] == "online" and sv["xray_running"] is True, sv
assert sv["rtt_ms"] >= 0, sv
for k in ("cpu_percent", "mem_percent", "disk_percent"):
    assert 0 <= sv[k] <= 100, (k, sv[k])
assert sv["metrics_at"], sv
print(f"remote metrics: cpu {sv['cpu_percent']:.1f}% mem {sv['mem_percent']:.1f}% disk {sv['disk_percent']:.1f}% rtt {sv['rtt_ms']}ms")
EOF
# The probe summary shows the same stored heartbeat values.
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/probe" -o "$E2E/probe-agent.json"
python3 - "$E2E/probe-agent.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
sv = [s for s in d["servers"] if s["id"] == 2][0]
assert sv["rtt_ms"] is not None and sv["rtt_ms"] >= 0, sv
assert sv["cpu_percent"] is not None and sv["mem_percent"] is not None and sv["disk_percent"] is not None, sv
assert sv["xray_running"] is True, sv
print(f"probe summary remote: rtt {sv['rtt_ms']}ms, cpu {sv['cpu_percent']:.1f}% mem {sv['mem_percent']:.1f}% disk {sv['disk_percent']:.1f}%")
EOF
echo "REMOTE METRICS OK: heartbeat host snapshot + RTT visible on servers list and probe summary"

step "9. Agent 的 live 配置与期望配置一致"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/desired.json"
python3 - "$E2E/desired.json" "$E2E/desired-raw.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
json.dump(d["config"], open(sys.argv[2], "w"))
print("config_version:", d["config_version"])
EOF
python3 - "$E2E/desired-raw.json" "$AGENT_DIR/config.json" <<'EOF'
import json, sys
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
# ADR-012: the Agent's live config is the desired config PLUS the
# stats API sections MergeConfigs injects. Strip those before
# comparing, then assert they are present (api inbound on the Agent's
# stats port 10086 — distinct from the Master's 10085, the two share
# this machine in this test).
for k in ("stats", "policy", "api", "routing"):
    assert k in b, f"agent live config lacks {k} (stats API)"
    b.pop(k)
api = [i for i in b["inbounds"] if i.get("tag") == "api"]
assert len(api) == 1 and api[0]["port"] == 10086 and api[0]["listen"] == "127.0.0.1", api
b["inbounds"] = [i for i in b["inbounds"] if i.get("tag") != "api"]
b["outbounds"] = [o for o in b["outbounds"] if o.get("tag") != "api"]
assert a == b, "agent live config differs from desired config (after stripping stats sections)"
print("agent live config.json == desired config + stats API sections (api inbound on 127.0.0.1:10086)")
EOF

step "10. 真实客户端握手：Xray 作客户端 → VLESS+REALITY → Agent 的 Xray"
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
# fetch through the SOCKS proxy must fail.
if env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/index.html 2>/dev/null; then
  fail "pre-check: fetch succeeded with no client xray running (proxy bypass?)"
fi
echo "PRE-CHECK OK: fetch fails without the client xray (no proxy bypass)"
"$XRAY" -config "$E2E/client.json" > "$E2E/client.log" 2>&1 &
CLIENT_PID=$!
sleep 2
# The fetch itself is expected to fail in this sandbox: the Agent's
# Xray has no public egress, and its freedom outbound blocks the
# private target 127.0.0.1:18080 (finalRules). What proves the tunnel
# is the Agent-side log line: the block happens only after REALITY
# authentication passed and the VLESS session was established. An
# authentication failure would fall back silently with no such line.
env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/index.html 2>/dev/null || true
sleep 1
kill $CLIENT_PID 2>/dev/null; wait $CLIENT_PID 2>/dev/null || true; unset CLIENT_PID
if grep -qi "reality verification failed\|reality.*failed" "$E2E/client.log"; then
  cat "$E2E/client.log"
  fail "client log shows a REALITY authentication failure"
fi
grep -qi "finalrule\|blackhol" "$AGENT_DIR/xray.log" || { echo "--- agent xray.log ---"; cat "$AGENT_DIR/xray.log"; fail "no finalRules block in agent xray.log — the tunnel did not establish"; }
echo "HANDSHAKE OK: REALITY authentication passed (Agent log shows the post-auth finalRules block), VLESS session established"

step "11. 改入站端口 24443 → 24444：WS 重推并同步"
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/inbounds/1" \
  -H 'Content-Type: application/json' -d '{"port":24444}' | python3 -m json.tool
wait_status 2 synced 60 || fail "agent did not re-sync after port change"
ss -ltn | grep -q ":24444" || fail "agent xray not listening on 24444 after port change"
if ss -ltn | grep -q ":24443"; then fail "agent xray still listening on old port 24443"; fi
echo "WS RE-PUSH OK: port change applied over WebSocket, now serving 24444"

step "12. 杀掉 Agent → 改入站（停用用户）→ 入站停留在 pending"
kill $AGENT_PID 2>/dev/null; wait $AGENT_PID 2>/dev/null || true; unset AGENT_PID
sleep 1
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/users/2" \
  -H 'Content-Type: application/json' -d '{"status":"disabled"}' | python3 -m json.tool
sleep 3
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=2" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];print("sync_status while agent down:",d["sync_status"]);assert d["sync_status"]=="pending", d'
echo "OFFLINE OK: no fake sync while the Agent is down"

step "13. Agent 以纯 HTTP 拉取模式重启 → 停用同步（空配置），再启用恢复"
"$BIN/qiming-agent" -master "$BASE" -token "$TOKEN" \
  -config-dir "$AGENT_DIR" -xray-bin "$XRAY" -disable-websocket -stats-api-port 10086 \
  -heartbeat-interval 2s -pull-interval 2s >"$E2E/agent-pull.log" 2>&1 &
AGENT_PID=$!
wait_status 2 synced 60 || fail "agent did not sync over HTTP pull"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=2" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];print("sync_detail:",d.get("sync_detail",""));assert d.get("sync_detail","").startswith("empty:"), "no empty: marker on stopped inbound"'
if ss -ltn | grep -q ":24444"; then fail "agent xray still listening on 24444 after zero-client pull sync"; fi
echo "PULL SYNC OK: disabled user synced to the empty config over HTTP pull, port closed"
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/users/2" \
  -H 'Content-Type: application/json' -d '{"status":"active"}' | python3 -m json.tool
wait_status 2 synced 60 || fail "agent did not restore over HTTP pull"
ss -ltn | grep -q ":24444" || fail "agent xray not listening on 24444 after re-enable over pull"
echo "PULL RESTORE OK: re-enabled user synced over HTTP pull, serving 24444 again"

step "14. Agent 切回 WebSocket：重连对齐最终状态，不重复下发"
kill $AGENT_PID 2>/dev/null; wait $AGENT_PID 2>/dev/null || true; unset AGENT_PID
"$BIN/qiming-agent" -master "$BASE" -token "$TOKEN" \
  -config-dir "$AGENT_DIR" -xray-bin "$XRAY" -stats-api-port 10086 \
  -heartbeat-interval 2s -pull-interval 2s >"$E2E/agent2.log" 2>&1 &
AGENT_PID=$!
wait_server_online 30 || fail "agent did not come back online over WebSocket"
sleep 3
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=2" | python3 -c 'import sys,json;d=json.load(sys.stdin)[0];print("sync_status after reconnect:",d["sync_status"],"version:",d["config_version"]);assert d["sync_status"]=="synced" and d["config_version"]==5, d'
# Version count: create v1 → open client v2 → port change v3 →
# disable user v4 → re-enable v5.
ss -ltn | grep -q ":24444" || fail "agent xray not listening on 24444 after reconnect"
if grep -q "applied inbound 1" "$E2E/agent2.log"; then fail "agent re-applied an already-applied version on reconnect (must be a no-op)"; fi
echo "RECONNECT OK: hello diff found nothing behind, no redundant apply"

echo
echo "======== E2E-AGENT ALL GREEN ========"
echo "master log: $E2E/master.log"
echo "agent log:  $E2E/agent.log"

# Cleanup: stop the master and agent (trap also kills stragglers) and
# remove the temp dir — keys, tokens, cookies and the SQLite DB go
# with it.
kill $MASTER_PID $AGENT_PID $HTTP_PID 2>/dev/null || true
rm -rf "$E2E"
echo "cleaned up $E2E"
