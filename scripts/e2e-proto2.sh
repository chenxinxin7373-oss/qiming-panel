#!/usr/bin/env bash
# 启明 Qiming v0.2 — VMess / Hysteria2 / Trojan+TLS 协议扩展端到端实测（临时环境，用完清理）
# 链路：Pebble 签发面板域名证书（qiming.test）→ 简易创建 VMess TCP / VMess WS /
#      Hysteria2 / Trojan+TLS 入站 → 自动下发 synced → 期望配置 xray -test
#      → 面板生成的入站 JSON 原样拼成测试服务端 → 真实 Xray 客户端握手
#      （VMess TCP、VMess WS、Trojan+TLS 各取回一次真实页面；Hysteria2 见下）
#      → 订阅十种格式都含新协议节点
# 用法：./scripts/e2e-proto2.sh
# 临时端口：面板 HTTPS :443（ACME 模式无明文监听）/ ACME http-01 :80 / Pebble :14000
#          / 入站 24450 (hysteria2) + 24451 (trojan-tls) + 24452 (vmess tcp) + 24453 (vmess ws)
#          / 测试服务端 24454-24457 / egress socks 11084
#          / 客户端 socks 11104 (vmess tcp) + 11105 (vmess ws) + 11106 (hysteria2) + 11107 (trojan-tls)
#          / HTTP 目标 18084。临时数据目录 /tmp/qiming-e2e-proto2。
#
# 沙箱说明（ADR-014 附）：
# - 与 e2e-proto.sh 相同：Xray ≥26.5 的 freedom 出站默认 finalRules 会挡
#   127.0.0.1 这类保留地址，且沙箱没有直连公网出口，所以测试服务端用
#   socks 出站指向一个本地 egress Xray，egress 的 freedom 出站带
#   "finalRules": [{"action": "allow"}]。这只是测试脚手架——产品配置
#   必须保留默认拦截（否则面板用户能打到 Master 的回环服务，是 SSRF 洞）。
# - Hysteria2 的真实握手在沙箱里做不了：沙箱对 UDP sendmsg 一律返回
#   EPERM（IPv4 与 IPv6 回环都一样，python 直发也一样），QUIC 的第一个
#   包就发不出去——这是沙箱限制，不是 Qiming 的问题。脚本对 Hysteria2 只
#   验证到“服务端配置 xray -test 通过 + 进程绑定 UDP 端口 + 客户端配置
#   xray -test 通过 + 客户端 dial 时报 operation not permitted（证明失败
#   点在沙箱 UDP，不在配置）”，并明确记为“沙箱内未验证握手”。真机验证
#   （有 UDP 的环境）仍需在部署后补一次。
# - Trojan+TLS 与 Hysteria2 的客户端不认 Pebble CA（不在系统信任库），
#   且 Xray 26.11.9 已删 allowInsecure，改用 pinnedPeerCertSha256
#  （把导出的 leaf 证书指纹钉死）——见脚本内注释。
# - Hysteria2 客户端的形态经实测确定（Xray-core 26.11.9，见 ADR-014 §3）：
#   settings 是 {"version": 2, "address", "port"}（没有 servers 数组），
#   密码在 streamSettings.hysteriaSettings {"version": 2, "auth"} 里。
#   写成 settings.servers 会被静默忽略，Server.Address 为 nil，dial 时在
#   tls.WithDestination 里 nil 指针 panic——不要照抄 sing-box 的形态。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-proto2
BIN=$E2E/bin
DATA=$E2E/data
BASE=https://qiming.test
DOMAIN=qiming.test
HY2_PORT=24450
TROJAN_TLS_PORT=24451
VMESS_PORT=24452
VMESS_WS_PORT=24453
TEST_HY2_PORT=24454
TEST_TROJAN_TLS_PORT=24455
TEST_VMESS_PORT=24456
TEST_VMESS_WS_PORT=24457
EGRESS_PORT=11084
HTTP_PORT=18084
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray
# Pebble MUST be v1.0.1 — see e2e-acme.sh 的 PEBBLE 说明（v2 的 finalize
# 响应缺 Location，autocert 会失败）。
PEBBLE=${PEBBLE:-$HOME/go/bin/pebble}

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# /etc/hosts 在沙箱里是只读挂载：与 e2e-acme.sh 相同，用 unshare -m 进
# 挂载命名空间，把加了 qiming.test 的副本 bind 到 /etc/hosts 上
# （只影响命名空间内的进程，真实文件不动）。
if [ -z "${E2E_PROTO2_IN_NS:-}" ]; then
  rm -rf "$E2E"; mkdir -p "$E2E"
  cp /etc/hosts "$E2E/hosts"
  printf '127.0.0.1 %s\n' "$DOMAIN" >> "$E2E/hosts"
  command -v unshare >/dev/null || fail "unshare not found (needed for the /etc/hosts bind mount)"
  E2E_PROTO2_IN_NS=1 exec unshare -m sh -c 'mount --bind "$0" /etc/hosts && exec "$@"' "$E2E/hosts" "$0" "$@"
fi

command -v openssl >/dev/null || fail "openssl not found"
[ -x "$PEBBLE" ] || fail "pebble not found at $PEBBLE (go install github.com/letsencrypt/pebble/cmd/pebble@v1.0.1 — v1 only, see e2e-acme.sh)"
[ "$(id -u)" = "0" ] || fail "run as root (needs :80/:443)"
export no_proxy="$no_proxy,$DOMAIN"
export NO_PROXY="$NO_PROXY,$DOMAIN"
"$XRAY" version

mkdir -p "$BIN" "$DATA"
cd "$ROOT"

# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill ${MASTER_PID:-} 2>/dev/null || true; kill ${PEBBLE_PID:-} 2>/dev/null || true; kill ${HTTP_PID:-} 2>/dev/null || true; kill ${EGRESS_PID:-} 2>/dev/null || true; kill ${SERVER_PID:-} 2>/dev/null || true; kill ${VMESS_CLI_PID:-} 2>/dev/null || true; kill ${VMESS_WS_CLI_PID:-} 2>/dev/null || true; kill ${TROJAN_TLS_CLI_PID:-} 2>/dev/null || true; kill ${HY2_CLI_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e-proto2/data/xray" 2>/dev/null || true; true' EXIT

# wait_all_synced [timeout]: poll the inbound list until every row is synced.
wait_all_synced() {
  local timeout="${1:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print(",".join(x["sync_status"] for x in json.load(sys.stdin)))')
    case "$got" in
      synced,synced,synced,synced) echo "sync_status=$got after ~${i}s"; return 0 ;;
      *failed*) echo "an inbound failed: $got" >&2; return 1 ;;
    esac
    sleep 1
  done
  echo "sync_status stayed $got" >&2
  curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds"
  return 1
}

# fetch_via <socks-port> <timeout>: must print hello-from-local-http.
fetch_via() {
  local port="$1" timeout="$2"
  env -u no_proxy -u NO_PROXY curl -sS --max-time "$timeout" \
    --socks5-hostname "127.0.0.1:$port" "http://127.0.0.1:$HTTP_PORT/index.html"
}

rm -rf "$E2E/bin" "$E2E/data" "$E2E/www"; mkdir -p "$BIN" "$DATA" "$E2E/www"
echo -n "hello-from-local-http" > "$E2E/www/index.html"

step "1. 编译 qiming"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master

step "2. 生成 Pebble 自己的 TLS 证书并启动本地 ACME 服务器"
openssl req -x509 -newkey rsa:2048 -keyout "$E2E/pebble-key.pem" -out "$E2E/pebble-cert.pem" \
  -days 2 -nodes -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" 2>/dev/null
cat > "$E2E/pebble-config.json" <<EOF
{"pebble": {
  "listenAddress": "127.0.0.1:14000",
  "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$E2E/pebble-cert.pem",
  "privateKey": "$E2E/pebble-key.pem",
  "httpPort": 80,
  "tlsPort": 443,
  "ocspResponderURL": ""
}}
EOF
"$PEBBLE" -config "$E2E/pebble-config.json" >"$E2E/pebble.log" 2>&1 &
PEBBLE_PID=$!
for i in $(seq 1 30); do
  curl -kfsS -o /dev/null "https://127.0.0.1:14000/dir" 2>/dev/null && break
  sleep 0.5
done
curl -kfsS "https://127.0.0.1:14000/dir" | python3 -c 'import sys,json;d=json.load(sys.stdin);print("pebble directory:",d["newNonce"])' || fail "pebble did not come up"
echo "pebble up (pid $PEBBLE_PID)"

step "3. 启动 Master（ACME 开启，域名 $DOMAIN，Pebble 目录；面板只走 HTTPS :443）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
QIMING_ACME_ENABLED=true QIMING_DOMAIN="$DOMAIN" QIMING_ACME_EMAIL="test@example.com" \
QIMING_ACME_STAGING=false QIMING_ACME_DIRECTORY_URL="https://127.0.0.1:14000/dir" \
QIMING_ACME_INSECURE_DIRECTORY=true QIMING_TLS_ADDR=":443" QIMING_ACME_HTTP_ADDR=":80" \
"$BIN/qiming" -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# 首次 HTTPS 握手即触发签发：等健康检查通（带 -k，Pebble CA 不在系统信任库）。
for i in $(seq 1 60); do
  curl -kfsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 1
done
curl -kfsS "$BASE/api/v1/health" | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["tls"]=="acme",d;print("health tls:",d["tls"])' || fail "master did not come up over HTTPS"
echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" 2>/dev/null \
  | openssl x509 -noout -subject | grep -q "CN *= *$DOMAIN" || fail "leaf CN is not $DOMAIN"
echo "master up over HTTPS, leaf CN=$DOMAIN (pid $MASTER_PID)"

step "4. 登录 → 套餐 → 用户"
curl -kfsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}' | python3 -m json.tool
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}' | python3 -m json.tool
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}' | python3 -m json.tool

step "5. 简易创建四个入站：Hysteria2 $HY2_PORT、Trojan+TLS $TROJAN_TLS_PORT、VMess TCP $VMESS_PORT、VMess WS $VMESS_WS_PORT"
# 创建顺序决定入站 ID：hy2=1、trojan-tls=2、vmess=3、vmess-ws=4，后面步骤按此编号。
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"hysteria2\",\"port\":$HY2_PORT}" -o "$E2E/hy2.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"trojan\",\"port\":$TROJAN_TLS_PORT,\"security\":\"tls\"}" -o "$E2E/trojan-tls.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"vmess\",\"port\":$VMESS_PORT}" -o "$E2E/vmess.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"vmess\",\"port\":$VMESS_WS_PORT,\"network\":\"ws\",\"ws_path\":\"/vmess\",\"ws_host\":\"cdn.example.com\"}" -o "$E2E/vmess-ws.json"
python3 - "$E2E/vmess.json" "$E2E/vmess-ws.json" "$E2E/hy2.json" "$E2E/trojan-tls.json" <<'EOF'
import json, sys
v, w, h, t = (json.load(open(p))["inbound"] for p in sys.argv[1:])
assert (v["protocol"], v["port"]) == ("vmess", 24452), v
assert json.loads(v["stream_settings"]) == {"network": "tcp"}, v["stream_settings"]
assert v["settings"] == '{"clients":[]}', v["settings"]
assert (w["protocol"], w["port"]) == ("vmess", 24453), w
ws = json.loads(w["stream_settings"])
assert ws == {"network": "ws", "wsSettings": {"path": "/vmess", "headers": {"Host": "cdn.example.com"}}}, ws
assert (h["protocol"], h["port"]) == ("hysteria2", 24450), h
hs = json.loads(h["stream_settings"])
assert hs == {"network": "hysteria", "security": "tls", "tlsSettings": {"serverName": "", "alpn": ["h3"]}}, hs
assert (t["protocol"], t["port"]) == ("trojan", 24451), t
ts = json.loads(t["stream_settings"])
assert ts == {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": ""}}, ts
print("simple creates ok: vmess tcp/ws, hysteria2 + trojan-tls (empty serverName = panel domain)")
EOF
# 反向：TUIC 建不出（Xray 无 TUIC 入站，ADR-014 §5）；Trojan+TLS 自定义域名 400。
code=$(curl -ksS -o /dev/null -w '%{http_code}' -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' -d '{"protocol":"tuic","port":24458}')
[ "$code" = "400" ] || fail "tuic simple create returned $code, want 400"
code=$(curl -ksS -o /dev/null -w '%{http_code}' -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' -d '{"server_id":1,"protocol":"trojan","port":24459,"settings":{"clients":[]},"stream_settings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"other.example.com"}}}')
[ "$code" = "400" ] || fail "trojan-tls custom domain returned $code, want 400"
echo "negative checks ok: tuic 400, trojan-tls custom domain 400"

step "6. 给 alice 开通四个入站的 client"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":3}' -o "$E2E/vmess-client.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":4}' -o "$E2E/vmess-ws-client.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}' -o "$E2E/hy2-client.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":2}' -o "$E2E/trojan-tls-client.json"
python3 - "$E2E/vmess-client.json" "$E2E/hy2-client.json" "$E2E/trojan-tls-client.json" <<'EOF'
import json, sys
v, h, t = (json.load(open(p)) for p in sys.argv[1:])
assert v["uuid"], v
assert len(h["password"]) == 22 and len(t["password"]) == 22, (h, t)
assert len({v["uuid"], h["uuid"], t["uuid"]}) == 3, "grants must have distinct uuids"
print("grants ok: vmess uuid, hysteria2/trojan-tls 22-char passwords")
EOF

step "7. 等待自动下发 synced，Xray 监听四个入站端口（Hysteria2 是 UDP）"
wait_all_synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$VMESS_PORT" || fail "xray not listening on $VMESS_PORT (vmess tcp)"
ss -ltn | grep -q ":$VMESS_WS_PORT" || fail "xray not listening on $VMESS_WS_PORT (vmess ws)"
ss -ltn | grep -q ":$TROJAN_TLS_PORT" || fail "xray not listening on $TROJAN_TLS_PORT (trojan-tls)"
ss -lun | grep -q ":$HY2_PORT" || fail "xray not listening on UDP $HY2_PORT (hysteria2)"
echo "panel xray listening: tcp $VMESS_PORT/$VMESS_WS_PORT/$TROJAN_TLS_PORT, udp $HY2_PORT"

step "8. 期望配置：四个入站都 xray -test 通过；TLS 入站引用导出的证书文件"
for id in 1 2 3 4; do
  curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/$id/desired-config" -o "$E2E/desired-$id.json"
done
python3 - "$E2E/desired-1.json" "$E2E/desired-2.json" "$E2E/desired-3.json" "$E2E/desired-4.json" <<'EOF'
import json, sys
for i, path in enumerate(sys.argv[1:], 1):
    d = json.load(open(path))
    json.dump(d["config"], open(path.replace("desired-", "desired-raw-"), "w"))
print("desired configs extracted")
EOF
for f in "$E2E/desired-raw-1.json" "$E2E/desired-raw-2.json" "$E2E/desired-raw-3.json" "$E2E/desired-raw-4.json"; do
  "$XRAY" -test -config "$f" 2>&1 | tail -1
done
python3 - "$E2E/desired-raw-1.json" "$E2E/desired-raw-2.json" "$E2E/desired-raw-3.json" "$E2E/desired-raw-4.json" <<'EOF'
import json, sys
h, t, v, w = (json.load(open(p))["inbounds"][0] for p in sys.argv[1:])
assert h["protocol"] == "hysteria" and h["settings"]["version"] == 2, h
assert h["settings"]["clients"][0]["auth"], h["settings"]
assert h["streamSettings"]["network"] == "hysteria" and h["streamSettings"]["tlsSettings"]["alpn"] == ["h3"], h
assert h["streamSettings"]["tlsSettings"]["serverName"] == "qiming.test", h
assert t["protocol"] == "trojan" and t["streamSettings"]["security"] == "tls", t
assert "realitySettings" not in t["streamSettings"], "trojan-tls must not carry realitySettings"
assert t["streamSettings"]["tlsSettings"]["serverName"] == "qiming.test", t
assert v["protocol"] == "vmess" and v["settings"]["clients"][0]["alterId"] == 0, v
assert v["settings"]["clients"][0]["security"] == "aes-128-gcm", v
assert w["streamSettings"]["network"] == "ws" and w["streamSettings"]["wsSettings"]["path"] == "/vmess", w
assert w["streamSettings"]["wsSettings"]["headers"]["Host"] == "cdn.example.com", w
print("desired configs merge the granted credentials correctly")
EOF
# 证书分发：导出的文件存在、CN 是面板域名、期望配置引用的是绝对路径。
CRT="$DATA/xray/certs/qiming.test.crt"
KEY="$DATA/xray/certs/qiming.test.key"
[ -f "$CRT" ] && [ -f "$KEY" ] || fail "exported cert files missing under $DATA/xray/certs"
openssl x509 -in "$CRT" -noout -subject | grep -q "CN *= *qiming.test" || fail "exported cert CN is not qiming.test"
openssl x509 -in "$CRT" -noout -subject -issuer | grep -qi "pebble" || fail "exported cert issuer is not Pebble"
grep -q "\"certificateFile\": \"$CRT\"" "$E2E/desired-raw-1.json" || fail "hy2 desired config does not reference the exported cert by absolute path"
grep -q "\"certificateFile\": \"$CRT\"" "$E2E/desired-raw-2.json" || fail "trojan-tls desired config does not reference the exported cert by absolute path"
echo "cert distribution ok: exported files exist (CN=qiming.test, issuer Pebble), desired configs reference them absolutely"

step "9. 拼测试服务端：面板生成的四个入站 + socks 出口（经本地 egress）"
python3 - "$E2E/desired-raw-1.json" "$E2E/desired-raw-2.json" "$E2E/desired-raw-3.json" "$E2E/desired-raw-4.json" "$E2E/server.json" <<'EOF'
import json, sys
h, t, v, w = (json.load(open(p)) for p in sys.argv[1:5])
hin, tin, vin, win = h["inbounds"][0], t["inbounds"][0], v["inbounds"][0], w["inbounds"][0]
hin["port"] = 24454
tin["port"] = 24455
vin["port"] = 24456
win["port"] = 24457
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [hin, tin, vin, win],
    # TEST-ONLY: the socks egress lets the sandbox reach the local HTTP
    # target; product config keeps freedom's default finalRules block.
    "outbounds": [{"protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 11084}]}}],
}
json.dump(cfg, open(sys.argv[5], "w"), indent=2)
print("test server config: hy2:24454 + trojan-tls:24455 + vmess:24456 + vmess-ws:24457 -> socks egress:11084")
EOF
"$XRAY" -test -config "$E2E/server.json" 2>&1 | tail -1

step "10. 启动 egress + 本地 HTTP 目标 + 测试服务端"
cat > "$E2E/egress.json" <<'EOF'
{
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": 11084, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],
  "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
}
EOF
"$XRAY" -config "$E2E/egress.json" >"$E2E/egress.log" 2>&1 &
EGRESS_PID=$!
python3 -m http.server $HTTP_PORT --bind 127.0.0.1 --directory "$E2E/www" >"$E2E/http.log" 2>&1 &
HTTP_PID=$!
sleep 1
"$XRAY" -config "$E2E/server.json" >"$E2E/server.log" 2>&1 &
SERVER_PID=$!
sleep 2
ss -ltn | grep -q ":$TEST_VMESS_PORT" || fail "test server not listening on $TEST_VMESS_PORT"
ss -ltn | grep -q ":$TEST_TROJAN_TLS_PORT" || fail "test server not listening on $TEST_TROJAN_TLS_PORT"
ss -lun | grep -q ":$TEST_HY2_PORT" || fail "test server not listening on UDP $TEST_HY2_PORT"
curl -fsS "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-local-http || fail "local http target not serving"
echo "egress + http + test server up"
# 客户端钉死 leaf 指纹（Xray 26.11.9 已删 allowInsecure；Pebble CA 不在系统信任库）。
FP=$(openssl x509 -in "$CRT" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr 'A-F' 'a-f')
echo "leaf sha256 fingerprint: $FP"

step "11. VMess TCP 真实握手：取回页面（前后检查）"
python3 - "$E2E/desired-raw-3.json" "$E2E/vmess-client.json" "$E2E/vmess-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
c = json.load(open(sys.argv[2]))
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11104, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "vmess",
        # Xray JSON 出站的 VMess 形态是 vnext[].users[]（不是 servers[]；
        # servers[] 只出现在 vmess:// 订阅链接的 JSON 里）：
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 24456,
                                "users": [{"id": c["uuid"], "alterId": 0, "security": "aes-128-gcm"}]}]},
        "streamSettings": {"network": "tcp"},
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("vmess tcp client config built (uuid from grant)")
EOF
if fetch_via 11104 3 2>/dev/null; then fail "pre-check: fetch succeeded without the vmess client running"; fi
echo "pre-check ok: no vmess client, fetch fails"
"$XRAY" -config "$E2E/vmess-client-xray.json" >"$E2E/vmess-client.log" 2>&1 &
VMESS_CLI_PID=$!
sleep 2
OUT=$(fetch_via 11104 20) || fail "vmess tcp handshake fetch failed (see $E2E/vmess-client.log, $E2E/server.log)"
[ "$OUT" = "hello-from-local-http" ] || fail "vmess tcp fetch returned unexpected body: $OUT"
echo "VMESS TCP HANDSHAKE OK: $OUT"
kill $VMESS_CLI_PID 2>/dev/null || true
sleep 1
if fetch_via 11104 3 2>/dev/null; then fail "post-check: fetch succeeded after killing the vmess client"; fi
echo "post-check ok: vmess client killed, fetch fails"
unset VMESS_CLI_PID

step "12. VMess WS 真实握手：取回页面（前后检查）"
python3 - "$E2E/desired-raw-4.json" "$E2E/vmess-ws-client.json" "$E2E/vmess-ws-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
c = json.load(open(sys.argv[2]))
ws = d["streamSettings"]["wsSettings"]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11105, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "vmess",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 24457,
                                "users": [{"id": c["uuid"], "alterId": 0, "security": "aes-128-gcm"}]}]},
        "streamSettings": {"network": "ws", "wsSettings": ws},
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("vmess ws client config built (path + Host from desired config)")
EOF
if fetch_via 11105 3 2>/dev/null; then fail "pre-check: fetch succeeded without the vmess-ws client running"; fi
echo "pre-check ok: no vmess-ws client, fetch fails"
"$XRAY" -config "$E2E/vmess-ws-client-xray.json" >"$E2E/vmess-ws-client.log" 2>&1 &
VMESS_WS_CLI_PID=$!
sleep 2
OUT=$(fetch_via 11105 20) || fail "vmess ws handshake fetch failed (see $E2E/vmess-ws-client.log, $E2E/server.log)"
[ "$OUT" = "hello-from-local-http" ] || fail "vmess ws fetch returned unexpected body: $OUT"
echo "VMESS WS HANDSHAKE OK: $OUT"
kill $VMESS_WS_CLI_PID 2>/dev/null || true
sleep 1
if fetch_via 11105 3 2>/dev/null; then fail "post-check: fetch succeeded after killing the vmess-ws client"; fi
echo "post-check ok: vmess-ws client killed, fetch fails"
unset VMESS_WS_CLI_PID

step "13. Trojan+TLS 真实握手：取回页面（前后检查）"
python3 - "$E2E/trojan-tls-client.json" "$FP" "$E2E/trojan-tls-client-xray.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
fp = sys.argv[2]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11107, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "trojan",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 24455, "password": c["password"]}]},
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"serverName": "qiming.test", "pinnedPeerCertSha256": fp},
        },
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("trojan-tls client config built (password from grant, leaf fingerprint pinned)")
EOF
if fetch_via 11107 3 2>/dev/null; then fail "pre-check: fetch succeeded without the trojan-tls client running"; fi
echo "pre-check ok: no trojan-tls client, fetch fails"
"$XRAY" -config "$E2E/trojan-tls-client-xray.json" >"$E2E/trojan-tls-client.log" 2>&1 &
TROJAN_TLS_CLI_PID=$!
sleep 2
OUT=$(fetch_via 11107 20) || fail "trojan-tls handshake fetch failed (see $E2E/trojan-tls-client.log, $E2E/server.log)"
[ "$OUT" = "hello-from-local-http" ] || fail "trojan-tls fetch returned unexpected body: $OUT"
echo "TROJAN+TLS HANDSHAKE OK: $OUT"
kill $TROJAN_TLS_CLI_PID 2>/dev/null || true
sleep 1
if fetch_via 11107 3 2>/dev/null; then fail "post-check: fetch succeeded after killing the trojan-tls client"; fi
echo "post-check ok: trojan-tls client killed, fetch fails"
unset TROJAN_TLS_CLI_PID

step "14. Hysteria2：配置验证到 dial 边界（沙箱 UDP 被禁，握手本身做不了，见文件头）"
python3 - "$E2E/hy2-client.json" "$FP" "$E2E/hy2-client-xray.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
fp = sys.argv[2]
# Hysteria2 client shape, verified against Xray-core 26.11.9 source
# (infra/conf/hysteria.go + transport/internet/hysteria/config.proto):
# settings = {"version": 2, "address", "port"}; the password lives in
# streamSettings.hysteriaSettings = {"version": 2, "auth"}.
cfg = {
    "log": {"loglevel": "debug"},
    "inbounds": [{"port": 11106, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "hysteria",
        "settings": {"version": 2, "address": "127.0.0.1", "port": 24454},
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": {"serverName": "qiming.test", "pinnedPeerCertSha256": fp, "alpn": ["h3"]},
            "hysteriaSettings": {"version": 2, "auth": c["password"]},
        },
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("hysteria2 client config built (password from grant, leaf fingerprint pinned)")
EOF
"$XRAY" -test -config "$E2E/hy2-client-xray.json" 2>&1 | tail -1
"$XRAY" -config "$E2E/hy2-client-xray.json" >"$E2E/hy2-client.log" 2>&1 &
HY2_CLI_PID=$!
sleep 2
# The fetch MUST fail here — but for the sandbox reason, not a config
# reason: the client log must show the UDP sendmsg EPERM, proving the
# dial was attempted with a valid config and died on the sandbox.
if fetch_via 11106 10 2>/dev/null; then
  echo "NOTE: hysteria2 fetch unexpectedly succeeded — the sandbox may allow UDP now; treat as a pass"
else
  echo "fetch failed as expected in this sandbox; checking the failure point..."
  sleep 1 # let the client flush its log
  grep -q "operation not permitted" "$E2E/hy2-client.log" \
    || fail "hy2 client did not fail on the sandbox UDP block — see $E2E/hy2-client.log (a config error would fail differently)"
  grep -q "dialing to udp:127.0.0.1:24454" "$E2E/hy2-client.log" \
    || fail "hy2 client never attempted the UDP dial — see $E2E/hy2-client.log"
  echo "HYSTERIA2 NOT VERIFIED IN SANDBOX (expected): client dialed udp:127.0.0.1:24454 and died on sendmsg EPERM — sandbox blocks UDP, not a config error"
fi
kill $HY2_CLI_PID 2>/dev/null || true
unset HY2_CLI_PID

step "15. 订阅十种格式都含新协议节点"
TOKEN=$(curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/subscriptions" \
  -H 'Content-Type: application/json' -d '{}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
for fmt in clash singbox links surge loon shadowrocket stash qx surfboard egern; do
  curl -kfsS "$BASE/sub/$TOKEN?client=$fmt" -o "$E2E/sub-$fmt.txt"
done
grep -q "type: vmess" "$E2E/sub-clash.txt" || fail "clash subscription lacks vmess node"
grep -q "type: hysteria2" "$E2E/sub-clash.txt" || fail "clash subscription lacks hysteria2 node"
grep -q "type: trojan" "$E2E/sub-clash.txt" || fail "clash subscription lacks trojan node"
grep -q "sni: qiming.test" "$E2E/sub-clash.txt" || fail "clash subscription lacks the panel-domain SNI"
grep -q '"type": "vmess"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks vmess outbound"
grep -q '"type": "hysteria2"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks hysteria2 outbound"
grep -q '"type": "trojan"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks trojan outbound"
grep -q "^vmess://" "$E2E/sub-links.txt" || fail "links subscription lacks vmess:// link"
grep -q "^hysteria2://" "$E2E/sub-links.txt" || fail "links subscription lacks hysteria2:// link"
grep -q "^trojan://" "$E2E/sub-links.txt" || fail "links subscription lacks trojan:// link"
grep -q "hysteria2://" "$E2E/sub-links.txt" && grep -q "sni=qiming.test" "$E2E/sub-links.txt" || fail "hysteria2 link lacks the panel-domain SNI"
grep -q "vmess," "$E2E/sub-surge.txt" || fail "surge subscription lacks vmess node"
grep -q "hysteria2," "$E2E/sub-surge.txt" || fail "surge subscription lacks hysteria2 node"
grep -q "trojan," "$E2E/sub-surge.txt" || fail "surge subscription lacks trojan node"
grep -q "VMess," "$E2E/sub-loon.txt" || fail "loon subscription lacks VMess node"
grep -q "Hysteria2," "$E2E/sub-loon.txt" || fail "loon subscription lacks Hysteria2 node"
grep -q "Trojan," "$E2E/sub-loon.txt" || fail "loon subscription lacks Trojan node"
# New formats (ADR-020): Shadowrocket is the base64 link list
# (decode it first); Stash is full Mihomo YAML; QX renders VMess
# + Trojan+TLS and omits Hysteria2; Surfboard renders all three;
# Egern renders all three in its native YAML.
python3 - "$E2E/sub-shadowrocket.txt" <<'EOF'
import base64, sys
links = base64.b64decode(open(sys.argv[1]).read()).decode()
assert "vmess://" in links and "hysteria2://" in links and "trojan://" in links, links
assert "tuic://" not in links, links
print("shadowrocket subscription decodes to vmess:// + hysteria2:// + trojan:// links, no tuic")
EOF
grep -q "type: vmess" "$E2E/sub-stash.txt" || fail "stash subscription lacks vmess node"
grep -q "type: hysteria2" "$E2E/sub-stash.txt" || fail "stash subscription lacks hysteria2 node"
grep -q "type: trojan" "$E2E/sub-stash.txt" || fail "stash subscription lacks trojan node"
grep -q "proxy-groups:" "$E2E/sub-stash.txt" || fail "stash subscription lacks proxy-groups"
grep -q "^vmess=" "$E2E/sub-qx.txt" || fail "qx subscription lacks vmess node"
grep -q "^trojan=" "$E2E/sub-qx.txt" || fail "qx subscription lacks trojan node"
grep -q "(hysteria2): omitted" "$E2E/sub-qx.txt" || fail "qx subscription lacks the hysteria2 omission comment"
grep -q "vmess," "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks vmess node"
grep -q "hysteria2," "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks hysteria2 node"
grep -q "trojan," "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks trojan node"
grep -q "  - vmess:" "$E2E/sub-egern.txt" || fail "egern subscription lacks vmess node"
grep -q "  - hysteria2:" "$E2E/sub-egern.txt" || fail "egern subscription lacks hysteria2 node"
grep -q "  - trojan:" "$E2E/sub-egern.txt" || fail "egern subscription lacks trojan node"
# The vmess:// link must decode to the documented JSON shape.
python3 - "$E2E/sub-links.txt" <<'EOF'
import base64, json, sys
links = open(sys.argv[1]).read().splitlines()
vm = [l for l in links if l.startswith("vmess://")][0]
raw = base64.b64decode(vm[len("vmess://"):])
d = json.loads(raw)
assert d["v"] == "2" and d["aid"] == "0" and d["tls"] == "" and d["scy"] == "aes-128-gcm", d
assert isinstance(d["port"], str), d
print("vmess link decodes to the documented shape (string port, aid 0, tls empty)")
EOF
# No TUIC node anywhere: no TUIC inbound exists, so no renderer may emit one.
# (Shadowrocket is base64, checked decoded above; the other four new
# formats are plain text and join this grep.)
grep -qi "tuic" "$E2E/sub-clash.txt" "$E2E/sub-singbox.txt" "$E2E/sub-links.txt" "$E2E/sub-surge.txt" "$E2E/sub-loon.txt" \
  "$E2E/sub-stash.txt" "$E2E/sub-qx.txt" "$E2E/sub-surfboard.txt" "$E2E/sub-egern.txt" \
  && fail "subscriptions must not contain a tuic node (no tuic inbound exists)" || true
echo "subscriptions ok: clash + singbox + links + surge + loon + shadowrocket + stash + qx + surfboard + egern all render vmess / hysteria2 / trojan-tls; no tuic node"

step "16. 续期检查：新证书未到期，续期接口返回 not due（不真的重签）"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/cert/renew" \
  -H 'Content-Type: application/json' -d '{}' | python3 -c '
import sys,json
d=json.load(sys.stdin)
assert d["renewed"] is False, d
assert "not due" in d["reason"], d
print("renew check OK:", d["reason"])'
echo "(live forced renewal is not possible on a fresh cert — the re-issue path itself is covered by TestHandleCertChangedMarksTLSInboundPending)"

echo
echo "E2E-PROTO2 OK: VMess TCP/WS + Trojan+TLS 真实握手通过，Hysteria2 配置验证到 dial 边界（沙箱 UDP 被禁，握手未验证，见步骤 14），订阅十种格式全通过"
