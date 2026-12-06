#!/usr/bin/env bash
# 启明 Qiming v0.2 — Tunnel 入站 + 按用户路由出站端到端实测（临时环境，用完清理）
# 链路：简易创建 VLESS+REALITY 入站 → 给 alice / bob 开通 client
#      → 建 Tunnel（监听端口转发到本地 HTTP）→ 真实转发取回目标页面
#      → Tunnel 不进节点列表、不产生订阅节点、不接受开通
#      → 按用户规则（bob → VLESS 远端出站、alice → blackhole）→
#        desired-config 与 live 配置里的 user 字段 → 规则测试按用户演算
#      → 真实流量 A/B：同一入站、同一目标，bob 走出站取回页面、alice 被拦截
#      → 删除 Tunnel 不影响其他入站（多入站合并回归）→ 删规则、alice 改走
#        出站后恢复
# 用法：./scripts/e2e-tunnel-routing.sh
# 临时端口：面板 12998 / 入站 24456 / Tunnel 24480 / UDP Tunnel 24481 /
#          本地 HTTP 18082 / 第二台 Xray 24556 / SOCKS5 出口 11090 /
#          客户端 socks 11081（alice）/ 11082（bob）。
# 临时数据目录 /tmp/qiming-e2e-tunnel。
#
# 为什么真实流量不用公网目标：本沙箱的 DNS 把所有公网域名解析到
# 198.18.0.0/15（CGNAT），Xray >= 26.5 的 freedom 出站默认 finalRules
# 会黑洞这类地址——经面板 freedom 出站访问公网在本环境注定失败，
# 与规则无关。所以出口链是本地的：bob 的规则指向一台手写配置的
# 第二台 Xray（VLESS+REALITY 入站），它的路由把目标端口 18082 发往
# 一个极简 Python SOCKS5 服务，由后者直拨本地 HTTP 服务器。alice
# 的拦截与恢复只取决于规则本身，不取决于出口。
# 所有握手 curl 都清掉 no_proxy（见 e2e-local.sh 的假阳性教训），
# 并在启动客户端 Xray 前先断言“不走代理就失败”。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-tunnel
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12998
INBOUND_PORT=24456
TUNNEL_PORT=24480
TUNNEL_UDP_PORT=24481
HTTP_PORT=18082
XRAY2_PORT=24556
SOCKS_PORT=11090
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray

# All PIDs the trap may kill: initialise here so `set -u` never trips
# on a trap that fires before a process started.
MASTER_PID= CLIENT_ALICE_PID= CLIENT_BOB_PID= HTTP_PID= XRAY2_PID= SOCKS_PID=

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_status <status> [timeout]: poll the inbound list until the
# row for the VLESS inbound (port 24456) reaches the wanted status.
wait_status() {
  local want="$1" timeout="${2:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print([x for x in json.load(sys.stdin) if x["port"]==24456][0]["sync_status"])')
    [ "$got" = "$want" ] && { echo "sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "sync_status stayed $got (want $want)" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds"
  return 1
}

# wait_port_status <port> <status> [timeout]: same, for any inbound
# port. Step 11 needs this: after deleting the tunnels the VLESS
# inbound is ALREADY synced, so wait_status returns instantly and
# the script would read the live config before the debounced apply
# (triggered by the deletes) has run. Waiting on the deleted rows
# themselves forces the wait to cover the disable apply.
wait_port_status() {
  local port="$1" want="$2" timeout="${3:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print([x for x in json.load(sys.stdin) if x["port"]=='"$port"'][0]["sync_status"])')
    [ "$got" = "$want" ] && { echo "port $port sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "port $port sync_status stayed $got (want $want)" >&2
  return 1
}
wait_tunnel_status() {
  local want="$1" timeout="${2:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print([x for x in json.load(sys.stdin) if x["port"]==24480][0]["sync_status"])')
    [ "$got" = "$want" ] && { echo "tunnel sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "tunnel sync_status stayed $got (want $want)" >&2
  return 1
}

# fetch_via <socks_port> <url> [curl args...]: one HTTP fetch through
# a client xray.
fetch_via() {
  local port="$1"; shift
  env -u no_proxy -u NO_PROXY curl -fsS -m 15 --socks5-hostname "127.0.0.1:$port" "$@"
}

# test_route <body> <want_tag> <want_source>: one rule-tester call.
test_route() {
  local body="$1" want_tag="$2" want_source="$3"
  curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/test" \
    -H 'Content-Type: application/json' -d "$body" -o "$E2E/test.json"
  python3 - "$E2E/test.json" "$want_tag" "$want_source" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["outbound_tag"] == sys.argv[2] and d["source"] == sys.argv[3], d
print(f"test -> {d['outbound_tag']} ({d['source']})")
EOF
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA" "$E2E/www"
cd "$ROOT"

step "1. 编译 qiming（含 Tunnel / 按用户路由前端）"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
(cd web && npm run build >/dev/null) || fail "frontend build failed"
grep -q "Tunnel（端口转发）" web/dist/assets/*.js || fail "tunnel section not in the built frontend bundle"
grep -q "用户（可选" web/dist/assets/*.js || fail "per-user rule form not in the built frontend bundle"
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 启动临时 qiming（端口 12998）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='test-only-e2e-tunnel' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
"$BIN/qiming" -addr :12998 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID $CLIENT_ALICE_PID $CLIENT_BOB_PID $HTTP_PID $XRAY2_PID $SOCKS_PID 2>/dev/null || true; pkill -f "qiming-e2e-tunnel/data/xray" 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"

step "3. 登录 → 套餐 → 用户 alice / bob"
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"test-only-e2e-tunnel"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' -d '{"username":"bob","password":"BobPass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z"}' | python3 -m json.tool

step "4. 简易创建 VLESS+REALITY 入站（端口 $INBOUND_PORT），给 alice / bob 开通 client"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"port\":$INBOUND_PORT,\"dest\":\"www.microsoft.com\"}" -o "$E2E/created.json"
python3 - "$E2E/created.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
ib = d["inbound"]
assert ib["protocol"] == "vless" and ib["port"] == 24456, (ib["protocol"], ib["port"])
assert d["node"] is not None, "vless inbound must have a node"
print("vless simple create ok, inbound id:", ib["id"])
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}' -o "$E2E/client-alice.json"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/3/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}' -o "$E2E/client-bob.json"
python3 - "$E2E/created.json" "$E2E/client-alice.json" "$E2E/client-bob.json" <<'EOF'
import json, sys
ib = json.load(open(sys.argv[1]))["inbound"]
stream = json.loads(ib["stream_settings"])["realitySettings"]
alice = json.load(open(sys.argv[2]))["uuid"]
bob = json.load(open(sys.argv[3]))["uuid"]
assert alice != bob, "alice and bob must have different client uuids"
open("/tmp/qiming-e2e-tunnel/ids.txt", "w").write(
    f"PUB={stream['publicKey']}\nSID={stream['shortId']}\nALICE={alice}\nBOB={bob}\n")
print("alice uuid:", alice)
print("bob uuid:", bob)
print("reality shortId:", stream["shortId"])
EOF
# shellcheck disable=SC1091
. "$E2E/ids.txt"

step "5. 等待自动下发 synced，Xray 监听入站端口"
wait_status synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray not listening on $INBOUND_PORT after auto-apply"
echo "panel xray listening on $INBOUND_PORT"

step "6. 客户端 Xray（alice / bob）就绪 + 假阳性预检"
for who in alice bob; do
  if [ "$who" = alice ]; then UUID="$ALICE"; PORT=11081; else UUID="$BOB"; PORT=11082; fi
  python3 - "$PUB" "$SID" "$UUID" "$PORT" > "$E2E/client-$who.json" <<'EOF'
import json, sys
pub, sid, uuid, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
print(json.dumps({
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": port, "protocol": "socks",
    "settings": {"auth": "noauth", "udp": False}}],
  "outbounds": [{"protocol": "vless",
    "settings": {"vnext": [{"address": "127.0.0.1", "port": 24456,
      "users": [{"id": uuid, "flow": "xtls-rprx-vision", "encryption": "none"}]}]},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"serverName": "www.microsoft.com",
        "publicKey": pub, "shortId": sid, "fingerprint": "chrome"}}}]}))
EOF
  "$XRAY" -test -config "$E2E/client-$who.json" 2>&1 | tail -1
done
# Pre-check (false-positive guard): with no client xray running, the
# fetches through the SOCKS proxies must fail.
if fetch_via 11081 "http://127.0.0.1:$HTTP_PORT/index.html" 2>/dev/null; then fail "pre-check: alice fetch succeeded with no client xray (proxy bypass?)"; fi
if fetch_via 11082 "http://127.0.0.1:$HTTP_PORT/index.html" 2>/dev/null; then fail "pre-check: bob fetch succeeded with no client xray (proxy bypass?)"; fi
echo "PRE-CHECK OK: fetches fail without the client xrays (no proxy bypass)"
"$XRAY" -config "$E2E/client-alice.json" > "$E2E/client-alice.log" 2>&1 &
CLIENT_ALICE_PID=$!
"$XRAY" -config "$E2E/client-bob.json" > "$E2E/client-bob.log" 2>&1 &
CLIENT_BOB_PID=$!
sleep 2

step "7. 出口链：本地 HTTP 目标 + Python SOCKS5 + 第二台 Xray（VLESS+REALITY）"
echo "hello-from-tunnel-target" > "$E2E/www/index.html"
python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$E2E/www" >/dev/null 2>&1 &
HTTP_PID=$!
sleep 1
curl -fsS "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-tunnel-target || fail "local http target did not come up"
# Minimal no-auth SOCKS5 CONNECT server (test scaffolding only): the
# second Xray's socks outbound dials it, and it dials the target
# directly — the hop that lets a proxied fetch reach a loopback
# destination Xray's freedom finalRules would blackhole.
cat > "$E2E/socks5.py" <<'EOF'
import socket, struct, threading

def recvn(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise OSError("eof")
        buf += chunk
    return buf

def handle(conn):
    try:
        ver, nmethods = recvn(conn, 2)
        if ver != 5:
            return
        recvn(conn, nmethods)
        conn.sendall(b"\x05\x00")
        ver, cmd, _, atyp = recvn(conn, 4)
        if ver != 5 or cmd != 1:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        if atyp == 1:
            addr = socket.inet_ntoa(recvn(conn, 4))
        elif atyp == 3:
            addr = recvn(conn, recvn(conn, 1)[0]).decode()
        elif atyp == 4:
            addr = socket.inet_ntop(socket.AF_INET6, recvn(conn, 16))
        else:
            return
        port = struct.unpack(">H", recvn(conn, 2))[0]
        try:
            out = socket.create_connection((addr, port), timeout=10)
        except OSError:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        def pump(a, b):
            try:
                while True:
                    d = a.recv(65536)
                    if not d:
                        break
                    b.sendall(d)
            except OSError:
                pass
            finally:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        threading.Thread(target=pump, args=(conn, out), daemon=True).start()
        pump(out, conn)
        out.close()
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 11090))
srv.listen(16)
print("socks5 listening on 127.0.0.1:11090", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
EOF
python3 "$E2E/socks5.py" > "$E2E/socks5.log" 2>&1 &
SOCKS_PID=$!
sleep 1
grep -q "socks5 listening" "$E2E/socks5.log" || fail "socks5 server did not start"
# The SOCKS5 hop itself works (direct check, no Xray involved).
curl -fsS -m 10 --socks5-hostname "127.0.0.1:$SOCKS_PORT" "http://127.0.0.1:$HTTP_PORT/index.html" \
  | grep -q hello-from-tunnel-target || fail "socks5 hop cannot reach the http target"
echo "SOCKS5 HOP OK: direct socks fetch returns the marker page"
# Second Xray: a VLESS+REALITY inbound (the panel's per-user outbound
# dials it) whose routing sends the target port to the SOCKS5 hop.
KEYS=$("$XRAY" x25519)
FAR_PRIV=$(printf '%s' "$KEYS" | sed -n 's/^PrivateKey: //p')
FAR_PUB=$(printf '%s' "$KEYS" | sed -n 's/^Password (PublicKey): //p')
[ -n "$FAR_PRIV" ] && [ -n "$FAR_PUB" ] || fail "second xray key generation failed"
FAR_SID=$(python3 -c 'import secrets;print(secrets.token_hex(4))')
FAR_UUID=$(python3 -c 'import uuid;print(uuid.uuid4())')
python3 - "$FAR_PRIV" "$FAR_PUB" "$FAR_SID" "$FAR_UUID" > "$E2E/xray2.json" <<'EOF'
import json, sys
priv, pub, sid, uuid = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
print(json.dumps({
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": 24556, "protocol": "vless", "tag": "xray2-in",
    "settings": {"clients": [{"id": uuid, "flow": "xtls-rprx-vision", "email": uuid}],
      "decryption": "none"},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"dest": "www.microsoft.com:443",
        "serverNames": ["www.microsoft.com"], "privateKey": priv,
        "publicKey": pub, "shortId": sid, "shortIds": [sid], "fingerprint": "chrome"}}}],
  "outbounds": [
    {"protocol": "socks", "tag": "socks-out",
     "settings": {"servers": [{"address": "127.0.0.1", "port": 11090}]}},
    {"protocol": "freedom"}],
  "routing": {"rules": [
    {"type": "field", "port": "18082", "outboundTag": "socks-out"}]}}))
EOF
"$XRAY" -test -config "$E2E/xray2.json" 2>&1 | tail -1
"$XRAY" -config "$E2E/xray2.json" > "$E2E/xray2.log" 2>&1 &
XRAY2_PID=$!
sleep 2
ss -ltn | grep -q ":$XRAY2_PORT" || fail "second xray not listening on $XRAY2_PORT"
echo "SECOND XRAY OK: listening on $XRAY2_PORT (VLESS+REALITY, exit via SOCKS5)"

step "8. 建 Tunnel（:$TUNNEL_PORT → 127.0.0.1:$HTTP_PORT），真实转发取回目标页面"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' \
  -d "{\"server_id\":1,\"protocol\":\"tunnel\",\"port\":$TUNNEL_PORT,\"name\":\"tun-test\",\"settings\":{\"address\":\"127.0.0.1\",\"port\":$HTTP_PORT},\"stream_settings\":{}}" \
  -o "$E2E/tunnel.json"
python3 - "$E2E/tunnel.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["inbound"]["protocol"] == "tunnel" and d["inbound"]["port"] == 24480, d
assert d["node"] is None, "tunnel must not auto-create a node"
print("tunnel created, inbound id:", d["inbound"]["id"])
EOF
TUNNEL_ID=$(python3 -c 'import json;print(json.load(open("'$E2E'/tunnel.json"))["inbound"]["id"])')
# A grant on a tunnel is refused: it has no clients.
code=$(curl -sS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d "{\"inbound_id\":$TUNNEL_ID}" -o /dev/null -w "%{http_code}")
[ "$code" = "400" ] || fail "grant on tunnel returned $code, want 400"
echo "grant on tunnel correctly refused (400)"
# A UDP tunnel renders network tcp,udp (config-level check; the live
# UDP forward is not exercised — no UDP echo target in this script).
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' \
  -d "{\"server_id\":1,\"protocol\":\"tunnel\",\"port\":$TUNNEL_UDP_PORT,\"settings\":{\"address\":\"127.0.0.1\",\"port\":$HTTP_PORT,\"udp\":true},\"stream_settings\":{}}" \
  -o "$E2E/tunnel-udp.json"
wait_tunnel_status synced 60 || fail "auto-apply after tunnel create did not reach synced"
wait_status synced 60 || fail "vless inbound not synced after tunnel create"
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
by_port = {i["port"]: i for i in cfg["inbounds"]}
tun = by_port.get(24480)
assert tun is not None and tun["protocol"] == "dokodemo-door", by_port
assert tun["settings"] == {"address": "127.0.0.1", "port": 18082, "network": "tcp"}, tun["settings"]
assert tun["tag"] == "qiming-2", tun["tag"]
udp = by_port.get(24481)
assert udp is not None and udp["settings"]["network"] == "tcp,udp", udp
assert by_port[24456]["protocol"] == "vless", by_port
print("live config: vless + dokodemo-door 24480 (tcp) + dokodemo-door 24481 (tcp,udp)")
EOF
"$XRAY" -test -config "$DATA/xray/config.json" 2>&1 | tail -1
ss -ltn | grep -q ":$TUNNEL_PORT" || fail "xray not listening on tunnel port $TUNNEL_PORT"
# Real forwarding: the marker page comes back through the tunnel port.
curl -fsS "http://127.0.0.1:$TUNNEL_PORT/index.html" | grep -q hello-from-tunnel-target \
  || fail "tunnel did not forward to the target page"
echo "TUNNEL FORWARD OK: marker page retrieved through :$TUNNEL_PORT"
# The tunnel's desired config is the forwarder itself, never empty.
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/$TUNNEL_ID/desired-config" -o "$E2E/tunnel-desired.json"
python3 - "$E2E/tunnel-desired.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["empty"] is False, d
ins = d["config"]["inbounds"]
assert len(ins) == 1 and ins[0]["protocol"] == "dokodemo-door", ins
print("tunnel desired-config is the dokodemo-door forwarder, not empty")
EOF
# The tunnel has no node and no subscription node: alice's links
# subscription must not mention the tunnel port.
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/subscriptions" \
  -H 'Content-Type: application/json' -d '{}' -o "$E2E/sub.json"
TOKEN=$(python3 -c 'import json;print(json.load(open("'$E2E'/sub.json"))["token"])')
curl -fsS "$BASE/sub/$TOKEN?client=links" -o "$E2E/links.txt"
if grep -q "24480" "$E2E/links.txt"; then fail "subscription contains the tunnel port (tunnel leaked into nodes)"; fi
grep -q "24456" "$E2E/links.txt" || fail "subscription lost the vless node"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/$TUNNEL_ID/nodes" | python3 -c 'import sys,json;assert json.load(sys.stdin)==[], "tunnel nodes not empty"'
echo "TUNNEL ISOLATION OK: no node, no subscription node, no grant"

step "9. 按用户规则：bob → VLESS 远端出站；desired-config / live 配置 / 测试器按用户演算"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/outbounds" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"exit-2nd\",\"kind\":\"vless\",\"settings\":{\"address\":\"127.0.0.1\",\"port\":$XRAY2_PORT,\"uuid\":\"$FAR_UUID\",\"security\":\"reality\",\"serverName\":\"www.microsoft.com\",\"publicKey\":\"$FAR_PUB\",\"shortId\":\"$FAR_SID\"}}" \
  -o "$E2E/outbound.json"
python3 - "$E2E/outbound.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["kind"] == "vless" and d["name"] == "exit-2nd", d
print("outbound created, id:", d["id"])
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/rules" \
  -H 'Content-Type: application/json' \
  -d '{"name":"bob via exit","kind":"inbound","inbound_id":1,"target_kind":"outbound","target_outbound_id":1,"user_id":3}' -o "$E2E/rule-bob.json"
python3 - "$E2E/rule-bob.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["user_id"] == 3 and d["target_outbound_id"] == 1, d
print("per-user rule created, id:", d["id"])
EOF
wait_status synced 60 || fail "auto-apply after per-user rule did not reach synced"
python3 - "$BOB" "$DATA/xray/config.json" <<'EOF'
import json, sys
bob = sys.argv[1]
cfg = json.load(open(sys.argv[2]))
rules = cfg["routing"]["rules"]
assert len(rules) == 2, rules  # 1 user rule + stats api rule
r = rules[0]
assert r["inboundTag"] == ["qiming-1"] and r["outboundTag"] == "qm-out-1", r
assert r["user"] == [bob], r
assert rules[1]["outboundTag"] == "api", rules[1]
tags = [o.get("tag") for o in cfg["outbounds"]]
assert "qm-out-1" in tags, tags
print("live config: user rule first (inboundTag qiming-1, user=[bob uuid], qm-out-1), stats rule last")
EOF
"$XRAY" -test -config "$DATA/xray/config.json" 2>&1 | tail -1
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/desired.json"
python3 - "$E2E/desired.json" "$BOB" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
rules = d["config"]["routing"]["rules"]
assert rules[0]["user"] == [sys.argv[2]] and rules[0]["outboundTag"] == "qm-out-1", rules[0]
print("desired-config carries the per-user rule with bob's uuid")
EOF
test_route '{"inbound_id":1,"user_id":3}' qm-out-1 rule
test_route '{"inbound_id":1,"user_id":2}' freedom default
test_route '{"inbound_id":1}' freedom default
# Real traffic: bob's fetch goes through his rule's outbound to the
# marker page; alice (no rule yet) cannot reach it — her traffic
# leaves through freedom, which blackholes loopback targets.
fetch_via 11082 "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-tunnel-target \
  || fail "bob could not fetch the marker page through his per-user rule"
echo "BOB VIA OUTBOUND OK: marker page retrieved through the per-user rule"
if fetch_via 11081 "http://127.0.0.1:$HTTP_PORT/index.html" 2>/dev/null | grep -q hello-from-tunnel-target; then
  fail "alice fetched the marker page with no rule (should be freedom-blocked)"
fi
echo "ALICE DEFAULT OK: no rule, no marker page"

step "10. 再加 alice → blackhole：同一入站、同一目标——alice 被拦截，bob 不受影响"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/rules" \
  -H 'Content-Type: application/json' \
  -d '{"name":"alice drop","kind":"inbound","inbound_id":1,"target_kind":"blackhole","user_id":2}' -o "$E2E/rule-alice.json"
wait_status synced 60 || fail "auto-apply after alice rule did not reach synced"
python3 - "$ALICE" "$DATA/xray/config.json" <<'EOF'
import json, sys
alice = sys.argv[1]
cfg = json.load(open(sys.argv[2]))
rules = cfg["routing"]["rules"]
assert len(rules) == 3, rules  # bob rule, alice rule, stats api rule
users = {tuple(r.get("user", [])): r["outboundTag"] for r in rules if "user" in r}
assert users.get((alice,)) == "blackhole", users
print("live config: both per-user rules present, alice -> blackhole")
EOF
test_route '{"inbound_id":1,"user_id":2}' blackhole rule
test_route '{"inbound_id":1,"user_id":3}' qm-out-1 rule
if fetch_via 11081 "http://127.0.0.1:$HTTP_PORT/index.html" 2>/dev/null | grep -q hello-from-tunnel-target; then
  fail "alice fetched the marker page despite the blackhole per-user rule"
fi
echo "ALICE BLOCKED OK: her traffic hits the blackhole rule"
fetch_via 11082 "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-tunnel-target \
  || fail "bob could not fetch the marker page after the alice rule was added"
echo "BOB STILL OK: his rule is unaffected by alice's rule"
# The tunnel still forwards while the per-user rules are live.
curl -fsS "http://127.0.0.1:$TUNNEL_PORT/index.html" | grep -q hello-from-tunnel-target \
  || fail "tunnel stopped forwarding after the routing change"

step "11. 删除 Tunnel：其他入站不受影响（多入站合并回归）"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/vless-before.json"
TUNNEL_UDP_ID=$(python3 -c 'import json;print(json.load(open("'$E2E'/tunnel-udp.json"))["inbound"]["id"])')
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/inbounds/$TUNNEL_ID" -o /dev/null -w "%{http_code}\n"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/inbounds/$TUNNEL_UDP_ID" -o /dev/null -w "%{http_code}\n"
# Wait on the DELETED rows, not the VLESS row: the VLESS inbound is
# already synced, so wait_status would return instantly and the
# script would read the live config before the debounced disable
# apply has run.
wait_port_status 24480 synced 60 || fail "auto-apply after tunnel delete did not reach synced (tcp tunnel)"
wait_port_status 24481 synced 60 || fail "auto-apply after tunnel delete did not reach synced (udp tunnel)"
python3 - "$DATA/xray/config.json" "$E2E/vless-before.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
ports = sorted(i["port"] for i in cfg["inbounds"] if i.get("tag") != "api")
assert ports == [24456], ports
before = json.load(open(sys.argv[2]))["config"]
live = {i["port"]: i for i in cfg["inbounds"] if i.get("tag") != "api"}
want = {i["port"]: i for i in before["inbounds"]}
assert live == want, (live, want)
print("live config: only the vless inbound left, desired inbounds byte-identical")
EOF
"$XRAY" -test -config "$DATA/xray/config.json" 2>&1 | tail -1
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray stopped listening on $INBOUND_PORT after tunnel delete"
if curl -fsS -m 3 "http://127.0.0.1:$TUNNEL_PORT/index.html" 2>/dev/null; then
  fail "tunnel port still answers after delete"
fi
echo "TUNNEL DELETE OK: listener gone, vless inbound untouched"
# Per-user routing still works after the tunnel delete.
if fetch_via 11081 "http://127.0.0.1:$HTTP_PORT/index.html" 2>/dev/null | grep -q hello-from-tunnel-target; then
  fail "alice fetched the marker page after tunnel delete (rule should still hold)"
fi
fetch_via 11082 "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-tunnel-target \
  || fail "bob could not fetch after tunnel delete"

step "12. alice 改走出站：删 alice 的拦截规则、改建出站规则，她取回页面"
ALICE_RULE_ID=$(python3 -c 'import json;print(json.load(open("'$E2E'/rule-alice.json"))["id"])')
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/routing/rules/$ALICE_RULE_ID" -o /dev/null -w "%{http_code}\n"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/rules" \
  -H 'Content-Type: application/json' \
  -d '{"name":"alice via exit","kind":"inbound","inbound_id":1,"target_kind":"outbound","target_outbound_id":1,"user_id":2}' -o "$E2E/rule-alice2.json"
wait_status synced 60 || fail "auto-apply after alice rule change did not reach synced"
test_route '{"inbound_id":1,"user_id":2}' qm-out-1 rule
fetch_via 11081 "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-tunnel-target \
  || fail "alice could not fetch the marker page after switching to the outbound rule"
echo "ALICE RESTORED OK: the block was the rule — same user, same target, now via the outbound"
fetch_via 11082 "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-tunnel-target \
  || fail "bob could not fetch at the end"
echo "BOB STILL OK at the end"

echo
echo "ALL TUNNEL + PER-USER ROUTING E2E STEPS PASSED"
