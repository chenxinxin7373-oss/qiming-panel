#!/usr/bin/env bash
# 启明 Qiming v0.2 P2 — 跨节点克隆/移动 + Agent 一键升级端到端实测（临时环境，用完清理）
# 链路：Master（:12998）→ 注册 edge-1 / edge-2 → edge-1 上建入站 + 开通用户
#      → 两个 Agent（WebSocket）连上 → 入站 synced
#      → 跨节点克隆到 edge-2（指定端口 24453；密钥对在目标重新生成）
#      → 给克隆开通用户 → edge-2 的 live 配置含克隆入站
#      → 跨节点移动源入站到 edge-2（指定端口 24454；客户端跟随，源入站停用）
#      → 订阅自动指向新节点 → 真实客户端握手（Xray 作客户端，经 VLESS+REALITY）
#      → 上传新版 Agent 发布 → 一键升级 edge-2 的 Agent → 新版本重连、状态 done、继续服务
#      → 上传损坏的发布 → 升级 edge-1 的 Agent → 预检失败、旧版本继续运行、配置不丢
# 用法：./scripts/e2e-crossnode.sh
# 临时端口 12998（面板）/ 24443（edge-1 源入站）/ 24453（克隆）/ 24454（移动后）/
#   11081（客户端 socks）/ 18081（本地 HTTP），临时数据目录 /tmp/qiming-e2e-crossnode；
#   密钥对由 xray x25519 现场生成，跑完随目录删除。
#
# 注意 1：两个 Agent 与 Master 共用一台机器，所以克隆/移动必须用显式端口
# （24453 / 24454）——建议端口会优先取源端口 24443，但那只在目标服务器的
# 数据库层面空闲，同一台宿主机上 Agent 1 的 Xray 已经占着 24443，Agent 2
# 绑定会失败。端口建议逻辑本身由单元测试覆盖（空闲时优先取源端口）。
# 注意 2：本机环境的 no_proxy 含 127.0.0.1，而 curl 即使对命令行给的
# --socks5-hostname 也会遵守 no_proxy——不处理的话握手 curl 会直连
# 本地 HTTP 服务器、绕过 SOCKS 代理，造成“握手成功”的假阳性。
# 因此下面所有握手 curl 都用 `env -u no_proxy -u NO_PROXY` 清掉它。
# 注意 3：密钥、token、UUID 只在内存与临时文件里流转，脚本绝不 echo 它们；
# 公钥是否不同的比较只输出 True/False，不输出密钥本身。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-crossnode
BIN=$E2E/bin
DATA=$E2E/data
AGENT1_DIR=$E2E/agent1-xray
AGENT2_DIR=$E2E/agent2-xray
BASE=http://127.0.0.1:12998
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_status <server_id> <want> [timeout_seconds]: poll the inbound
# list of one server until the FIRST row's sync_status is <want>.
wait_status() {
  local server_id="$1" want="$2" timeout="${3:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=$server_id" 2>/dev/null \
      | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["sync_status"])')
    [ "$got" = "$want" ] && { echo "server $server_id sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "server $server_id sync_status stayed $got, want $want" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=$server_id"
  return 1
}

# wait_inbound_status <server_id> <inbound_id> <want> [timeout]:
# poll one inbound until its sync_status is <want>.
wait_inbound_status() {
  local server_id="$1" inbound_id="$2" want="$3" timeout="${4:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=$server_id" 2>/dev/null \
      | python3 -c "import sys,json;print([x for x in json.load(sys.stdin) if x['id']==$inbound_id][0]['sync_status'])")
    [ "$got" = "$want" ] && { echo "inbound $inbound_id sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "inbound $inbound_id sync_status stayed $got, want $want" >&2
  return 1
}

# wait_server_online <server_id> [timeout_seconds]
wait_server_online() {
  local server_id="$1" timeout="${2:-30}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" 2>/dev/null \
      | python3 -c "import sys,json;print([s for s in json.load(sys.stdin) if s['id']==$server_id][0]['status'])")
    [ "$got" = "online" ] && { echo "server $server_id online after ~${i}s"; return 0; }
    sleep 1
  done
  echo "server $server_id status stayed $got, want online" >&2
  return 1
}

# wait_upgrade <server_id> <want_status> [timeout_seconds]: poll the
# servers list until the server's upgrade_status is <want_status>.
wait_upgrade() {
  local server_id="$1" want="$2" timeout="${3:-90}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" 2>/dev/null \
      | python3 -c "import sys,json;print([s for s in json.load(sys.stdin) if s['id']==$server_id][0].get('upgrade_status',''))")
    [ "$got" = "$want" ] && { echo "server $server_id upgrade_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "server $server_id upgrade_status stayed $got, want $want" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" | python3 -m json.tool
  return 1
}

# wait_upgrade_any <server_id> <want1> <want2> [timeout_seconds]: poll
# until the server's upgrade_status is want1 OR want2 (an upgrade can
# go pending -> upgrading -> done faster than the 1s poll, so waiting
# for "upgrading" alone can miss it entirely).
wait_upgrade_any() {
  local server_id="$1" want1="$2" want2="$3" timeout="${4:-90}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" 2>/dev/null \
      | python3 -c "import sys,json;print([s for s in json.load(sys.stdin) if s['id']==$server_id][0].get('upgrade_status',''))")
    if [ "$got" = "$want1" ] || [ "$got" = "$want2" ]; then echo "server $server_id upgrade_status=$got after ~${i}s"; return 0; fi
    sleep 1
  done
  echo "server $server_id upgrade_status stayed $got, want $want1 or $want2" >&2
  return 1
}
wait_agent_version() {
  local server_id="$1" want="$2" timeout="${3:-90}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" 2>/dev/null \
      | python3 -c "import sys,json;print([s for s in json.load(sys.stdin) if s['id']==$server_id][0].get('agent_version',''))")
    [ "$got" = "$want" ] && { echo "server $server_id agent_version=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "server $server_id agent_version stayed $got, want $want" >&2
  return 1
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA" "$AGENT1_DIR" "$AGENT2_DIR" "$E2E/releases"
cd "$ROOT"

step "1. 编译 qiming / qiming-agent / 升级版 qiming-agent（v0.2.0-test-upgraded）"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming-agent-1" ./cmd/agent
cp "$BIN/qiming-agent-1" "$BIN/qiming-agent-2"
CGO_ENABLED=1 "$GO" build -ldflags "-X main.version=v0.2.0-test-upgraded" -o "$BIN/qiming-agent-upgraded" ./cmd/agent
"$BIN/qiming-agent-1" -version
"$BIN/qiming-agent-upgraded" -version
"$XRAY" version

step "2. 生成 REALITY 密钥对（xray x25519）"
KEYS=$("$XRAY" x25519)
PRIV=$(printf '%s' "$KEYS" | sed -n 's/^PrivateKey: //p')
PUB=$(printf '%s' "$KEYS" | sed -n 's/^Password (PublicKey): //p')
[ -n "$PRIV" ] && [ -n "$PUB" ] || fail "key generation failed"

step "3. 启动临时 Master（端口 12998，临时数据目录）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
QIMING_AGENT_RELEASES_DIR="$E2E/releases" \
"$BIN/qiming" -addr :12998 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true`: under `set -e` a
# single failing `kill` aborts the rest of the trap, so the pkill
# below would never run and Xray processes would leak.
# The pkill patterns are deliberately narrow (agent config dirs and
# the Master's data dir): a bare "qiming-e2e-crossnode" pattern would
# also match an invoking shell whose own command line merely mentions
# the temp dir (e.g. `rm -rf /tmp/qiming-e2e-crossnode`).
trap 'kill $MASTER_PID 2>/dev/null || true; kill ${AGENT1_PID:-} 2>/dev/null || true; kill ${AGENT2_PID:-} 2>/dev/null || true; kill ${CLIENT_PID:-} 2>/dev/null || true; kill ${HTTP_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e-crossnode/agent[12]-xray" 2>/dev/null || true; pkill -f "qiming-e2e-crossnode/data" 2>/dev/null || true; true' EXIT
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

step "5. 注册两台远程服务器 edge-1 / edge-2"
REG1=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers" \
  -H 'Content-Type: application/json' \
  -d '{"name":"edge-1","address":"127.0.0.1"}')
TOKEN1=$(echo "$REG1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
REG2=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers" \
  -H 'Content-Type: application/json' \
  -d '{"name":"edge-2","address":"127.0.0.1"}')
TOKEN2=$(echo "$REG2" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
echo "$REG1" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("server:",d["server"]["id"],d["server"]["name"]);assert d["server"]["id"]==2'
echo "$REG2" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("server:",d["server"]["id"],d["server"]["name"]);assert d["server"]["id"]==3'

step "6. 在 edge-1 上建入站（VLESS+REALITY，端口 24443）并开通 alice"
python3 - "$PRIV" "$PUB" > "$E2E/inbound.json" <<'EOF'
import json, sys
priv, pub = sys.argv[1], sys.argv[2]
print(json.dumps({
  "server_id": 2, "protocol": "vless", "port": 24443, "name": "启明-远端-01",
  "settings": {"clients": [], "decryption": "none"},
  "stream_settings": {"network": "tcp", "security": "reality",
    "realitySettings": {"dest": "www.example.com:443",
      "serverNames": ["www.example.com"],
      "privateKey": priv, "publicKey": pub,
      "shortId": "a1b2c3d4", "fingerprint": "chrome"}}}))
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' -d @"$E2E/inbound.json" | python3 -m json.tool
CLIENT=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}')
UUID=$(echo "$CLIENT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["uuid"])')
echo "alice granted on inbound 1"

step "7. 启动两个 Agent（各用独立的二进制副本与配置目录），等上线 + 入站 synced"
"$BIN/qiming-agent-1" -master "$BASE" -token "$TOKEN1" \
  -config-dir "$AGENT1_DIR" -xray-bin "$XRAY" -stats-api-port 10086 \
  -heartbeat-interval 2s -pull-interval 2s >"$E2E/agent1.log" 2>&1 &
AGENT1_PID=$!
"$BIN/qiming-agent-2" -master "$BASE" -token "$TOKEN2" \
  -config-dir "$AGENT2_DIR" -xray-bin "$XRAY" -stats-api-port 10087 \
  -heartbeat-interval 2s -pull-interval 2s >"$E2E/agent2.log" 2>&1 &
AGENT2_PID=$!
wait_server_online 2 30 || fail "agent 1 did not come online"
wait_server_online 3 30 || fail "agent 2 did not come online"
wait_status 2 synced 60 || fail "agent 1 did not sync the inbound"
ss -ltn | grep -q ":24443" || fail "agent 1 xray not listening on 24443"
echo "DUAL AGENT OK: both online, edge-1 inbound synced, xray listening on 24443"

step "8. 跨节点克隆：入站 1 → edge-2（端口 24453），密钥对重新生成、客户端不复制"
CLONE=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/1/clone" \
  -H 'Content-Type: application/json' -d '{"target_server_id":3,"port":24453}')
echo "$CLONE" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("clone inbound:",d["inbound"]["id"],"server:",d["inbound"]["server_id"],"port:",d["inbound"]["port"],"node:",d["node"]["name"]);assert d["inbound"]["server_id"]==3 and d["inbound"]["port"]==24453'
CLONE_ID=$(echo "$CLONE" | python3 -c 'import sys,json;print(json.load(sys.stdin)["inbound"]["id"])')
[ "$CLONE_ID" = "2" ] || fail "clone id = $CLONE_ID, want 2"
# 密钥不同（只比较，不输出密钥本身）+ 客户端数为 0。
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=3" > "$E2E/clone-list.json"
python3 - "$PRIV" "$PUB" "$E2E/clone-list.json" <<'EOF'
import json, sys
src_priv, src_pub = sys.argv[1], sys.argv[2]
rows = json.load(open(sys.argv[3]))
assert len(rows) == 1, rows
row = rows[0]
r = json.loads(row["stream_settings"])["realitySettings"]
print("clone keys differ from source:", r["privateKey"] != src_priv and r["publicKey"] != src_pub and r["shortId"] != "a1b2c3d4")
assert r["privateKey"] != src_priv and r["publicKey"] != src_pub and r["shortId"] != "a1b2c3d4", "clone reused the source keypair"
assert r["dest"] == "www.example.com:443" and r["fingerprint"] == "chrome", "clone lost dest/fingerprint"
assert row["client_count"] == 0, "clone must start with no clients"
print("clone dest/fingerprint preserved, client_count=0")
EOF

step "9. 给克隆开通 alice → edge-2 的 live 配置含克隆入站（24453）"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d "{\"inbound_id\":$CLONE_ID}" | python3 -m json.tool
wait_inbound_status 3 "$CLONE_ID" synced 60 || fail "agent 2 did not sync the clone"
ss -ltn | grep -q ":24453" || fail "agent 2 xray not listening on 24453"
python3 - "$AGENT2_DIR/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
ports = sorted(i["port"] for i in cfg["inbounds"] if i.get("tag") != "api")
print("agent2 live inbound ports:", ports)
assert 24453 in ports, "clone inbound missing from agent 2 live config"
EOF
echo "CROSS-NODE CLONE OK: target live config holds the clone with fresh keys"

step "10. 跨节点移动：入站 1 → edge-2（端口 24454），客户端跟随、源入站停用"
MOVE=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/1/move" \
  -H 'Content-Type: application/json' -d '{"target_server_id":3,"port":24454}')
echo "$MOVE" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("moved inbound:",d["inbound"]["id"],"server:",d["inbound"]["server_id"],"port:",d["inbound"]["port"],"clients_moved:",d["clients_moved"],"source enabled:",d["source_inbound"]["enabled"]);assert d["inbound"]["server_id"]==3 and d["inbound"]["port"]==24454 and d["clients_moved"]==1 and not d["source_inbound"]["enabled"]'
MOVED_ID=$(echo "$MOVE" | python3 -c 'import sys,json;print(json.load(sys.stdin)["inbound"]["id"])')
[ "$MOVED_ID" = "3" ] || fail "moved id = $MOVED_ID, want 3"
wait_inbound_status 3 "$MOVED_ID" synced 60 || fail "agent 2 did not sync the moved inbound"
wait_inbound_status 2 1 synced 60 || fail "agent 1 did not sync the source disable"
sleep 2
if ss -ltn | grep -q ":24443"; then fail "agent 1 xray still listening on 24443 after the move"; fi
ss -ltn | grep -q ":24454" || fail "agent 2 xray not listening on 24454"
python3 - "$AGENT1_DIR/config.json" "$AGENT2_DIR/config.json" <<'EOF'
import json, sys
a = json.load(open(sys.argv[1])); b = json.load(open(sys.argv[2]))
pa = sorted(i["port"] for i in a["inbounds"] if i.get("tag") != "api")
pb = sorted(i["port"] for i in b["inbounds"] if i.get("tag") != "api")
print("agent1 live ports:", pa, "agent2 live ports:", pb)
assert pa == [], "agent 1 must serve nothing after the move"
assert pb == [24453, 24454], "agent 2 must serve the clone + the moved inbound"
EOF
# alice 的客户端现在指向新入站，UUID 不变；订阅只含新节点。
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/users/2/clients" | python3 -c "import sys,json;cs=json.load(sys.stdin);print('alice clients:',[(c['inbound_id'],c['enabled']) for c in cs]);assert sorted(c['inbound_id'] for c in cs)==[2,3]"
SUB=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/subscriptions" \
  -H 'Content-Type: application/json' -d '{}')
SUBTOKEN=$(echo "$SUB" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -fsS "$BASE/sub/$SUBTOKEN?client=links" > "$E2E/links.txt"
python3 - "$E2E/links.txt" <<'EOF'
import sys
links = open(sys.argv[1]).read()
print("subscription links:", links.count("vless://"), "nodes")
assert ":24453" in links and ":24454" in links, "subscription must list the clone + moved nodes"
assert ":24443" not in links, "subscription must not list the disabled source node"
EOF
echo "CROSS-NODE MOVE OK: clients followed, source disabled, subscription updated"

step "11. 真实客户端握手：Xray 作客户端 → 移动后的入站（24454，edge-2）"
python3 -m http.server 18081 --bind 127.0.0.1 --directory "$E2E" >/dev/null 2>&1 &
HTTP_PID=$!
echo "hello-from-local-http" > "$E2E/index.html"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=3" > "$E2E/moved-list.json"
python3 - "$UUID" "$E2E/moved-list.json" > "$E2E/client.json" <<'EOF'
import json, sys
uuid = sys.argv[1]
rows = json.load(open(sys.argv[2]))
moved = [x for x in rows if x["id"] == 3][0]
r = json.loads(moved["stream_settings"])["realitySettings"]
print(json.dumps({
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": 11081, "protocol": "socks",
    "settings": {"auth": "noauth", "udp": False}}],
  "outbounds": [{"protocol": "vless",
    "settings": {"vnext": [{"address": "127.0.0.1", "port": 24454,
      "users": [{"id": uuid, "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"serverName": "www.example.com",
        "publicKey": r["publicKey"], "shortId": r["shortId"], "fingerprint": "chrome"}}}]}))
EOF
"$XRAY" -test -config "$E2E/client.json" 2>&1 | tail -1
if env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11081 http://127.0.0.1:18081/index.html 2>/dev/null; then
  fail "pre-check: fetch succeeded with no client xray running (proxy bypass?)"
fi
echo "PRE-CHECK OK: fetch fails without the client xray (no proxy bypass)"
"$XRAY" -config "$E2E/client.json" > "$E2E/client.log" 2>&1 &
CLIENT_PID=$!
sleep 2
# 沙箱无公网出口，Agent 的 freedom 出站会挡住私有目标 127.0.0.1:18081
# （finalRules）。鉴权通过的证明是 Agent 侧日志里的拦截行——鉴权失败会
# 静默回落，日志里什么都没有。
env -u no_proxy -u NO_PROXY curl -fsS --socks5-hostname 127.0.0.1:11081 http://127.0.0.1:18081/index.html 2>/dev/null || true
sleep 1
kill $CLIENT_PID 2>/dev/null; wait $CLIENT_PID 2>/dev/null || true; unset CLIENT_PID
if grep -qi "reality verification failed\|reality.*failed" "$E2E/client.log"; then
  cat "$E2E/client.log"
  fail "client log shows a REALITY authentication failure"
fi
grep -qi "finalrule\|blackhol" "$AGENT2_DIR/xray.log" || { echo "--- agent2 xray.log ---"; cat "$AGENT2_DIR/xray.log"; fail "no finalRules block in agent2 xray.log — the tunnel did not establish"; }
echo "HANDSHAKE OK: moved inbound serves with fresh keys + followed client"

step "12. 上传新版 Agent 发布 v0.2.0-test-upgraded，一键升级 edge-2 的 Agent"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/agent/releases" \
  -F "version=v0.2.0-test-upgraded" -F "platform=linux/amd64" \
  -F "binary=@$BIN/qiming-agent-upgraded" | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/agent/releases" | python3 -c 'import sys,json;rs=json.load(sys.stdin);print("releases:",[(r["version"],[b["platform"] for b in r["binaries"]]) for r in rs]);assert len(rs)==1 and rs[0]["version"]=="v0.2.0-test-upgraded"'
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/3/upgrade" \
  -H 'Content-Type: application/json' -d '{"version":"v0.2.0-test-upgraded"}' | python3 -m json.tool
wait_upgrade_any 3 upgrading done 30 || fail "edge-2 upgrade never started"
wait_agent_version 3 v0.2.0-test-upgraded 90 || fail "edge-2 agent did not report the new version"
wait_upgrade 3 done 30 || fail "edge-2 upgrade never reached done"
# 升级后 Agent 继续服务：端口还在监听，入站仍 synced，已应用状态不丢。
ss -ltn | grep -q ":24453" || fail "agent 2 xray not listening on 24453 after upgrade"
ss -ltn | grep -q ":24454" || fail "agent 2 xray not listening on 24454 after upgrade"
wait_inbound_status 3 "$MOVED_ID" synced 30 || fail "moved inbound not synced after upgrade"
python3 - "$AGENT2_DIR/agent-state.json" <<'EOF'
import json, sys
st = json.load(open(sys.argv[1]))
print("agent2 applied state after upgrade:", sorted((int(k), v["config_version"]) for k, v in st.items()))
assert "2" in st and "3" in st, "applied state lost inbounds across the upgrade"
EOF
grep -q "upgrading to v0.2.0-test-upgraded" "$E2E/agent2.log" || fail "agent 2 log shows no upgrade"
echo "AGENT UPGRADE OK: new version reconnected, status done, still serving"

step "13. 升级失败路径：上传损坏的发布，升级 edge-1 的 Agent → 预检失败、旧版继续运行"
printf 'this is not an agent binary\n' > "$E2E/bad-agent"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/agent/releases" \
  -F "version=v0.2.0-test-bad" -F "platform=linux/amd64" \
  -F "binary=@$E2E/bad-agent" | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/2/upgrade" \
  -H 'Content-Type: application/json' -d '{"version":"v0.2.0-test-bad"}' | python3 -m json.tool
wait_upgrade 2 failed 90 || fail "edge-1 upgrade never reached failed"
wait_agent_version 2 v0.2.0-dev 10 || fail "edge-1 agent version changed after a failed upgrade"
wait_server_online 2 30 || fail "edge-1 agent went offline after a failed upgrade"
grep -q "pre-flight failed" "$E2E/agent1.log" || { echo "--- agent1 log ---"; tail -20 "$E2E/agent1.log"; fail "agent 1 log shows no pre-flight failure"; }
# 旧二进制还在原位（没被换掉），已应用状态还在。
"$BIN/qiming-agent-1" -version
[ ! -f "$BIN/qiming-agent-1.bak" ] || fail "a .bak appeared after a failed upgrade (the binary must not have been swapped)"
python3 - "$AGENT1_DIR/agent-state.json" <<'EOF'
import json, sys
st = json.load(open(sys.argv[1]))
print("agent1 applied state after failed upgrade:", sorted((int(k), v["config_version"]) for k, v in st.items()))
assert "1" in st, "applied state lost after a failed upgrade"
EOF
echo "FAILED UPGRADE OK: old version still running, config intact, failure reported"

echo
echo "======== E2E-CROSSNODE ALL GREEN ========"
echo "master log: $E2E/master.log"
echo "agent1 log: $E2E/agent1.log"
echo "agent2 log: $E2E/agent2.log"

# Cleanup: stop the master and agents (trap also kills stragglers) and
# remove the temp dir — keys, tokens, cookies and the SQLite DB go
# with it.
kill $MASTER_PID $AGENT1_PID $AGENT2_PID $HTTP_PID 2>/dev/null || true
rm -rf "$E2E"
echo "cleaned up $E2E"
