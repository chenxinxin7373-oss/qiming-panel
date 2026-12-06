#!/usr/bin/env bash
# 启明 Qiming v0.2 — 传输扩展端到端实测（ADR-019；临时环境，用完清理）
# 链路：Pebble 签发面板域名证书（qiming.test）→ 简易创建 VLESS WS+TLS /
#      VLESS gRPC+REALITY / VLESS XHTTP+REALITY / VLESS XHTTP+TLS /
#      VMess TCP+TLS / Trojan gRPC+REALITY / SOCKS5 入站 → 自动下发
#      synced → 期望配置 xray -test → 面板生成的入站 JSON 原样拼成
#      测试服务端 → 真实 Xray 客户端对每种组合握手（各取回一次真实页面）
#      → 订阅十种格式都含新组合节点（SingBox 省略 XHTTP 节点，见下）
# 用法：./scripts/e2e-proto3.sh
# 临时端口：面板 HTTPS :443（ACME 模式无明文监听）/ ACME http-01 :80 / Pebble :14000
#          / 入站 24460 (vless ws+tls) + 24461 (vless grpc) + 24462 (vless xhttp+reality)
#          + 24463 (vless xhttp+tls) + 24464 (vmess tls) + 24465 (trojan grpc) + 24466 (socks5)
#          / 测试服务端 24470-24476 / egress socks 11086
#          / 客户端 socks 11110 (ws+tls) + 11111 (grpc) + 11112 (xhttp+reality) + 11113 (xhttp+tls)
#          + 11114 (vmess tls) + 11115 (trojan grpc) + 11116 (socks5)
#          / HTTP 目标 18086。临时数据目录 /tmp/qiming-e2e-proto3。
#
# 沙箱说明（与 e2e-proto.sh / e2e-proto2.sh 相同，ADR-014 附）：
# - Xray ≥26.5 的 freedom 出站默认 finalRules 会挡 127.0.0.1 这类保留
#   地址，且沙箱没有直连公网出口，所以测试服务端用 socks 出站指向一个
#   本地 egress Xray，egress 的 freedom 出站带 "finalRules":
#   [{"action": "allow"}]。这只是测试脚手架——产品配置必须保留默认拦截
#   （否则面板用户能打到 Master 的回环服务，是 SSRF 洞）。
# - TLS 入站的客户端不认 Pebble CA（不在系统信任库），且 Xray 26.11.9
#   已删 allowInsecure，改用 pinnedPeerCertSha256（把导出的 leaf 证书
#   指纹钉死）——见脚本内注释。
# - SingBox 上游没有 XHTTP 传输（ADR-019 §4），所以 SingBox 订阅里没有
#   XHTTP 节点：步骤 18 断言 SingBox 输出里完全没有 xhttp，而不是
#   断言它有——这是有意的省略，不是缺失。
# - SOCKS5 入站没有 per-user 流量标识（ADR-019 §5）：握手只验证账号能
#   登录并取回页面，不验证流量统计。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-proto3
BIN=$E2E/bin
DATA=$E2E/data
BASE=https://qiming.test
DOMAIN=qiming.test
VLESS_WS_TLS_PORT=24460
VLESS_GRPC_PORT=24461
VLESS_XHTTP_PORT=24462
VLESS_XHTTP_TLS_PORT=24463
VMESS_TLS_PORT=24464
TROJAN_GRPC_PORT=24465
SOCKS5_PORT=24466
TEST_WS_TLS_PORT=24470
TEST_GRPC_PORT=24471
TEST_XHTTP_PORT=24472
TEST_XHTTP_TLS_PORT=24473
TEST_VMESS_TLS_PORT=24474
TEST_TROJAN_GRPC_PORT=24475
TEST_SOCKS5_PORT=24476
EGRESS_PORT=11086
HTTP_PORT=18086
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
if [ -z "${E2E_PROTO3_IN_NS:-}" ]; then
  rm -rf "$E2E"; mkdir -p "$E2E"
  cp /etc/hosts "$E2E/hosts"
  printf '127.0.0.1 %s\n' "$DOMAIN" >> "$E2E/hosts"
  command -v unshare >/dev/null || fail "unshare not found (needed for the /etc/hosts bind mount)"
  E2E_PROTO3_IN_NS=1 exec unshare -m sh -c 'mount --bind "$0" /etc/hosts && exec "$@"' "$E2E/hosts" "$0" "$@"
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
trap 'kill ${MASTER_PID:-} 2>/dev/null || true; kill ${PEBBLE_PID:-} 2>/dev/null || true; kill ${HTTP_PID:-} 2>/dev/null || true; kill ${EGRESS_PID:-} 2>/dev/null || true; kill ${SERVER_PID:-} 2>/dev/null || true; kill ${WS_TLS_CLI_PID:-} 2>/dev/null || true; kill ${GRPC_CLI_PID:-} 2>/dev/null || true; kill ${XHTTP_CLI_PID:-} 2>/dev/null || true; kill ${XHTTP_TLS_CLI_PID:-} 2>/dev/null || true; kill ${VMESS_TLS_CLI_PID:-} 2>/dev/null || true; kill ${TROJAN_GRPC_CLI_PID:-} 2>/dev/null || true; kill ${SOCKS5_CLI_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e-proto3/data/xray" 2>/dev/null || true; true' EXIT

# wait_all_synced [timeout]: poll the inbound list until every row is synced.
wait_all_synced() {
  local timeout="${1:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print(",".join(x["sync_status"] for x in json.load(sys.stdin)))')
    case "$got" in
      synced,synced,synced,synced,synced,synced,synced) echo "sync_status=$got after ~${i}s"; return 0 ;;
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

# handshake <name> <client-socks-port> <client-pid-var> <client-config> <client-log>:
# pre-check (fetch fails without the client), start the client, fetch
# the real page, kill the client, post-check (fetch fails again).
handshake() {
  local name="$1" port="$2" pidvar="$3" cfg="$4" log="$5"
  if fetch_via "$port" 3 2>/dev/null; then fail "pre-check: fetch succeeded without the $name client running"; fi
  echo "pre-check ok: no $name client, fetch fails"
  "$XRAY" -config "$cfg" >"$log" 2>&1 &
  eval "$pidvar=$!"
  sleep 2
  local out
  OUT=$(fetch_via "$port" 20) || fail "$name handshake fetch failed (see $log, $E2E/server.log)"
  [ "$OUT" = "hello-from-local-http" ] || fail "$name fetch returned unexpected body: $OUT"
  echo "$name HANDSHAKE OK: $OUT"
  kill "$(eval echo "\$$pidvar")" 2>/dev/null || true
  sleep 1
  if fetch_via "$port" 3 2>/dev/null; then fail "post-check: fetch succeeded after killing the $name client"; fi
  echo "post-check ok: $name client killed, fetch fails"
  eval "unset $pidvar"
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

step "5. 简易创建七个入站：VLESS WS+TLS $VLESS_WS_TLS_PORT、VLESS gRPC+REALITY $VLESS_GRPC_PORT、VLESS XHTTP+REALITY $VLESS_XHTTP_PORT、VLESS XHTTP+TLS $VLESS_XHTTP_TLS_PORT、VMess TCP+TLS $VMESS_TLS_PORT、Trojan gRPC+REALITY $TROJAN_GRPC_PORT、SOCKS5 $SOCKS5_PORT"
# 创建顺序决定入站 ID：ws-tls=1、grpc=2、xhttp=3、xhttp-tls=4、vmess-tls=5、trojan-grpc=6、socks5=7，后面步骤按此编号。
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"vless\",\"port\":$VLESS_WS_TLS_PORT,\"transport\":\"ws\",\"security\":\"tls\",\"ws_path\":\"/vless\",\"ws_host\":\"cdn.example.com\"}" -o "$E2E/ws-tls.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"vless\",\"port\":$VLESS_GRPC_PORT,\"transport\":\"grpc\",\"dest\":\"www.microsoft.com\"}" -o "$E2E/grpc.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"vless\",\"port\":$VLESS_XHTTP_PORT,\"transport\":\"xhttp\",\"dest\":\"www.microsoft.com\",\"xhttp_mode\":\"stream-one\"}" -o "$E2E/xhttp.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"vless\",\"port\":$VLESS_XHTTP_TLS_PORT,\"transport\":\"xhttp\",\"security\":\"tls\"}" -o "$E2E/xhttp-tls.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"vmess\",\"port\":$VMESS_TLS_PORT,\"security\":\"tls\"}" -o "$E2E/vmess-tls.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"trojan\",\"port\":$TROJAN_GRPC_PORT,\"transport\":\"grpc\",\"dest\":\"www.microsoft.com\",\"grpc_service_name\":\"trojan-grpc\"}" -o "$E2E/trojan-grpc.json"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"socks5\",\"port\":$SOCKS5_PORT}" -o "$E2E/socks5.json"
python3 - "$E2E/ws-tls.json" "$E2E/grpc.json" "$E2E/xhttp.json" "$E2E/xhttp-tls.json" "$E2E/vmess-tls.json" "$E2E/trojan-grpc.json" "$E2E/socks5.json" <<'EOF'
import json, sys
w, g, x, xt, v, t, s = (json.load(open(p))["inbound"] for p in sys.argv[1:])
assert (w["protocol"], w["port"]) == ("vless", 24460), w
assert json.loads(w["stream_settings"]) == {"network": "ws", "security": "tls", "tlsSettings": {"serverName": ""}, "wsSettings": {"path": "/vless", "host": "cdn.example.com"}}, w["stream_settings"]
assert (g["protocol"], g["port"]) == ("vless", 24461), g
gs = json.loads(g["stream_settings"])
assert gs["network"] == "grpc" and gs["security"] == "reality" and gs["grpcSettings"] == {"serviceName": "grpc"}, gs
assert gs["realitySettings"]["dest"] == "www.microsoft.com:443", gs
assert (x["protocol"], x["port"]) == ("vless", 24462), x
xs = json.loads(x["stream_settings"])
assert xs["network"] == "xhttp" and xs["security"] == "reality" and xs["xhttpSettings"] == {"path": "/xhttp", "mode": "stream-one"}, xs
assert (xt["protocol"], xt["port"]) == ("vless", 24463), xt
xts = json.loads(xt["stream_settings"])
assert xts == {"network": "xhttp", "security": "tls", "tlsSettings": {"serverName": ""}, "xhttpSettings": {"path": "/xhttp", "mode": "auto"}}, xts
assert (v["protocol"], v["port"]) == ("vmess", 24464), v
assert json.loads(v["stream_settings"]) == {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": ""}}, v["stream_settings"]
assert (t["protocol"], t["port"]) == ("trojan", 24465), t
ts = json.loads(t["stream_settings"])
assert ts["network"] == "grpc" and ts["security"] == "reality" and ts["grpcSettings"] == {"serviceName": "trojan-grpc"}, ts
assert (s["protocol"], s["port"]) == ("socks5", 24466), s
assert json.loads(s["settings"]) == {"auth": "password", "accounts": []}, s["settings"]
assert json.loads(s["stream_settings"]) == {"network": "tcp"}, s["stream_settings"]
print("simple creates ok: 7 new combinations stored with the expected stream shapes (empty serverName = panel domain)")
EOF
# 反向：非法组合全部 400（合法 Xray 但不提供），VMess+TLS 自定义域名 400。
for pair in \
  'vless ws+reality|{"protocol":"vless","port":24467,"transport":"ws","security":"reality","dest":"www.microsoft.com"}' \
  'vless grpc+tls|{"protocol":"vless","port":24467,"transport":"grpc","security":"tls"}' \
  'vless xhttp bad mode|{"protocol":"vless","port":24467,"transport":"xhttp","dest":"www.microsoft.com","xhttp_mode":"chunked"}' \
  'trojan ws|{"protocol":"trojan","port":24467,"transport":"ws","security":"tls"}' \
  'trojan grpc+tls|{"protocol":"trojan","port":24467,"transport":"grpc","security":"tls"}' \
  'vmess ws+tls|{"protocol":"vmess","port":24467,"network":"ws","security":"tls"}' \
  ; do
  name="${pair%%|*}"; body="${pair#*|}"
  code=$(curl -ksS -o /dev/null -w '%{http_code}' -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
    -H 'Content-Type: application/json' -d "$body")
  [ "$code" = "400" ] || fail "$name simple create returned $code, want 400"
done
code=$(curl -ksS -o /dev/null -w '%{http_code}' -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' -d '{"server_id":1,"protocol":"vmess","port":24467,"settings":{"clients":[]},"stream_settings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"other.example.com"}}}')
[ "$code" = "400" ] || fail "vmess-tls custom domain returned $code, want 400"
echo "negative checks ok: 6 illegal simple combos 400, vmess-tls custom domain 400"

step "6. 给 alice 开通七个入站的 client"
for id in 1 2 3 4 5 6 7; do
  curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
    -H 'Content-Type: application/json' -d "{\"inbound_id\":$id}" -o "$E2E/client-$id.json"
done
python3 - "$E2E/client-1.json" "$E2E/client-5.json" "$E2E/client-6.json" "$E2E/client-7.json" <<'EOF'
import json, sys
w, v, t, s = (json.load(open(p)) for p in sys.argv[1:])
assert w["uuid"] and v["uuid"] and t["uuid"] and s["uuid"], (w, v, t, s)
assert len({w["uuid"], v["uuid"], t["uuid"], s["uuid"]}) == 4, "grants must have distinct uuids"
assert len(t["password"]) == 22 and len(s["password"]) == 22, (t, s)
print("grants ok: 7 clients, distinct uuids, trojan/socks5 22-char passwords")
EOF

step "7. 等待自动下发 synced，Xray 监听七个入站端口"
wait_all_synced 60 || fail "auto-apply did not reach synced"
for p in 24460 24461 24462 24463 24464 24465 24466; do
  ss -ltn | grep -q ":$p" || fail "xray not listening on $p"
done
echo "panel xray listening: tcp 24460-24466"

step "8. 期望配置：七个入站都 xray -test 通过；流字段与证书引用正确"
for id in 1 2 3 4 5 6 7; do
  curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/$id/desired-config" -o "$E2E/desired-$id.json"
done
python3 - "$E2E/desired-1.json" "$E2E/desired-2.json" "$E2E/desired-3.json" "$E2E/desired-4.json" "$E2E/desired-5.json" "$E2E/desired-6.json" "$E2E/desired-7.json" <<'EOF'
import json, sys
for i, path in enumerate(sys.argv[1:], 1):
    d = json.load(open(path))
    json.dump(d["config"], open(path.replace("desired-", "desired-raw-"), "w"))
print("desired configs extracted")
EOF
for f in "$E2E/desired-raw-"*.json; do
  "$XRAY" -test -config "$f" 2>&1 | tail -1
done
python3 - "$E2E/desired-raw-1.json" "$E2E/desired-raw-2.json" "$E2E/desired-raw-3.json" "$E2E/desired-raw-4.json" "$E2E/desired-raw-5.json" "$E2E/desired-raw-6.json" "$E2E/desired-raw-7.json" <<'EOF'
import json, sys
w, g, x, xt, v, t, s = (json.load(open(p))["inbounds"][0] for p in sys.argv[1:])
assert w["protocol"] == "vless" and w["streamSettings"]["network"] == "ws", w
assert w["streamSettings"]["security"] == "tls" and w["streamSettings"]["tlsSettings"]["serverName"] == "qiming.test", w
assert w["streamSettings"]["wsSettings"] == {"path": "/vless", "host": "cdn.example.com"}, w
assert "realitySettings" not in w["streamSettings"] and "flow" not in w["settings"]["clients"][0], "ws+tls must carry no reality and no flow"
assert g["streamSettings"]["network"] == "grpc" and g["streamSettings"]["grpcSettings"] == {"serviceName": "grpc"}, g
assert g["streamSettings"]["realitySettings"]["serverNames"] == ["www.microsoft.com"], g
assert "flow" not in g["settings"]["clients"][0], "grpc must carry no flow"
assert x["streamSettings"]["network"] == "xhttp" and x["streamSettings"]["xhttpSettings"] == {"path": "/xhttp", "mode": "stream-one"}, x
assert xt["streamSettings"]["network"] == "xhttp" and xt["streamSettings"]["xhttpSettings"] == {"path": "/xhttp", "mode": "auto"}, xt
assert xt["streamSettings"]["security"] == "tls" and xt["streamSettings"]["tlsSettings"]["serverName"] == "qiming.test", xt
assert v["protocol"] == "vmess" and v["streamSettings"]["security"] == "tls", v
assert v["streamSettings"]["tlsSettings"]["serverName"] == "qiming.test", v
assert v["settings"]["clients"][0]["security"] == "aes-128-gcm", v
assert t["protocol"] == "trojan" and t["streamSettings"]["network"] == "grpc", t
assert t["streamSettings"]["grpcSettings"] == {"serviceName": "trojan-grpc"}, t
assert s["protocol"] == "socks" and s["settings"]["auth"] == "password" and s["settings"]["udp"] is True, s
assert s["settings"]["accounts"] == [{"user": "alice", "pass": json.load(open("/tmp/qiming-e2e-proto3/client-7.json"))["password"]}], s
assert "streamSettings" not in s, "socks must have no streamSettings"
print("desired configs merge the granted credentials correctly (flows stripped off tcp+reality, socks account = alice)")
EOF
# 证书分发：导出的文件存在、CN 是面板域名、TLS 入站的期望配置引用绝对路径。
CRT="$DATA/xray/certs/qiming.test.crt"
KEY="$DATA/xray/certs/qiming.test.key"
[ -f "$CRT" ] && [ -f "$KEY" ] || fail "exported cert files missing under $DATA/xray/certs"
openssl x509 -in "$CRT" -noout -subject | grep -q "CN *= *qiming.test" || fail "exported cert CN is not qiming.test"
for id in 1 4 5; do
  grep -q "\"certificateFile\": \"$CRT\"" "$E2E/desired-raw-$id.json" || fail "desired-$id does not reference the exported cert by absolute path"
done
echo "cert distribution ok: exported files exist (CN=qiming.test), ws-tls/xhttp-tls/vmess-tls desired configs reference them absolutely"

step "9. 拼测试服务端：面板生成的七个入站 + socks 出口（经本地 egress）"
python3 - "$E2E/desired-raw-1.json" "$E2E/desired-raw-2.json" "$E2E/desired-raw-3.json" "$E2E/desired-raw-4.json" "$E2E/desired-raw-5.json" "$E2E/desired-raw-6.json" "$E2E/desired-raw-7.json" "$E2E/server.json" <<'EOF'
import json, sys
ins = [json.load(open(p))["inbounds"][0] for p in sys.argv[1:8]]
for inbound, port in zip(ins, range(24470, 24477)):
    inbound["port"] = port
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": ins,
    # TEST-ONLY: the socks egress lets the sandbox reach the local HTTP
    # target; product config keeps freedom's default finalRules block.
    "outbounds": [{"protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 11086}]}}],
}
json.dump(cfg, open(sys.argv[8], "w"), indent=2)
print("test server config: ws-tls:24470 + grpc:24471 + xhttp:24472 + xhttp-tls:24473 + vmess-tls:24474 + trojan-grpc:24475 + socks5:24476 -> socks egress:11086")
EOF
"$XRAY" -test -config "$E2E/server.json" 2>&1 | tail -1

step "10. 启动 egress + 本地 HTTP 目标 + 测试服务端"
cat > "$E2E/egress.json" <<'EOF'
{
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": 11086, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],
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
for p in 24470 24471 24472 24473 24474 24475 24476; do
  ss -ltn | grep -q ":$p" || fail "test server not listening on $p"
done
curl -fsS "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-local-http || fail "local http target not serving"
echo "egress + http + test server up"
# 客户端钉死 leaf 指纹（Xray 26.11.9 已删 allowInsecure；Pebble CA 不在系统信任库）。
FP=$(openssl x509 -in "$CRT" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr 'A-F' 'a-f')
echo "leaf sha256 fingerprint: $FP"

step "11. VLESS WS+TLS 真实握手：取回页面（前后检查）"
python3 - "$E2E/desired-raw-1.json" "$E2E/client-1.json" "$FP" "$E2E/ws-tls-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
c = json.load(open(sys.argv[2]))
fp = sys.argv[3]
ws = d["streamSettings"]["wsSettings"]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11110, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 24470, "users": [{"id": c["uuid"], "encryption": "none"}]}]},
        "streamSettings": {
            "network": "ws",
            "security": "tls",
            "tlsSettings": {"serverName": "qiming.test", "pinnedPeerCertSha256": fp},
            "wsSettings": ws,
        },
    }],
}
json.dump(cfg, open(sys.argv[4], "w"), indent=2)
print("vless ws+tls client config built (uuid from grant, leaf fingerprint pinned)")
EOF
handshake "VLESS WS+TLS" 11110 WS_TLS_CLI_PID "$E2E/ws-tls-client-xray.json" "$E2E/ws-tls-client.log"

step "12. VLESS gRPC+REALITY 真实握手：取回页面（前后检查）"
python3 - "$E2E/desired-raw-2.json" "$E2E/client-2.json" "$E2E/grpc-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
c = json.load(open(sys.argv[2]))
r = d["streamSettings"]["realitySettings"]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11111, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 24471, "users": [{"id": c["uuid"], "encryption": "none"}]}]},
        "streamSettings": {
            "network": "grpc",
            "security": "reality",
            "realitySettings": {
                "serverName": r["serverNames"][0], "fingerprint": r["fingerprint"],
                "publicKey": r["publicKey"], "shortId": r["shortIds"][0],
            },
            "grpcSettings": d["streamSettings"]["grpcSettings"],
        },
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("vless grpc+reality client config built (reality keys from desired config)")
EOF
handshake "VLESS gRPC+REALITY" 11111 GRPC_CLI_PID "$E2E/grpc-client-xray.json" "$E2E/grpc-client.log"

step "13. VLESS XHTTP+REALITY 真实握手：取回页面（前后检查）"
python3 - "$E2E/desired-raw-3.json" "$E2E/client-3.json" "$E2E/xhttp-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
c = json.load(open(sys.argv[2]))
r = d["streamSettings"]["realitySettings"]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11112, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 24472, "users": [{"id": c["uuid"], "encryption": "none"}]}]},
        "streamSettings": {
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "serverName": r["serverNames"][0], "fingerprint": r["fingerprint"],
                "publicKey": r["publicKey"], "shortId": r["shortIds"][0],
            },
            "xhttpSettings": d["streamSettings"]["xhttpSettings"],
        },
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("vless xhttp+reality client config built (reality keys + xhttp mode from desired config)")
EOF
handshake "VLESS XHTTP+REALITY" 11112 XHTTP_CLI_PID "$E2E/xhttp-client-xray.json" "$E2E/xhttp-client.log"

step "14. VLESS XHTTP+TLS 真实握手：取回页面（前后检查）"
python3 - "$E2E/desired-raw-4.json" "$E2E/client-4.json" "$FP" "$E2E/xhttp-tls-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
c = json.load(open(sys.argv[2]))
fp = sys.argv[3]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11113, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 24473, "users": [{"id": c["uuid"], "encryption": "none"}]}]},
        "streamSettings": {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {"serverName": "qiming.test", "pinnedPeerCertSha256": fp},
            "xhttpSettings": d["streamSettings"]["xhttpSettings"],
        },
    }],
}
json.dump(cfg, open(sys.argv[4], "w"), indent=2)
print("vless xhttp+tls client config built (uuid from grant, leaf fingerprint pinned)")
EOF
handshake "VLESS XHTTP+TLS" 11113 XHTTP_TLS_CLI_PID "$E2E/xhttp-tls-client-xray.json" "$E2E/xhttp-tls-client.log"

step "15. VMess TCP+TLS 真实握手：取回页面（前后检查）"
python3 - "$E2E/client-5.json" "$FP" "$E2E/vmess-tls-client-xray.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
fp = sys.argv[2]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11114, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "vmess",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 24474,
                                "users": [{"id": c["uuid"], "alterId": 0, "security": "aes-128-gcm"}]}]},
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"serverName": "qiming.test", "pinnedPeerCertSha256": fp},
        },
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("vmess tls client config built (uuid from grant, leaf fingerprint pinned)")
EOF
handshake "VMESS TCP+TLS" 11114 VMESS_TLS_CLI_PID "$E2E/vmess-tls-client-xray.json" "$E2E/vmess-tls-client.log"

step "16. Trojan gRPC+REALITY 真实握手：取回页面（前后检查）"
python3 - "$E2E/desired-raw-6.json" "$E2E/client-6.json" "$E2E/trojan-grpc-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
c = json.load(open(sys.argv[2]))
r = d["streamSettings"]["realitySettings"]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11115, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "trojan",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 24475, "password": c["password"]}]},
        "streamSettings": {
            "network": "grpc",
            "security": "reality",
            "realitySettings": {
                "serverName": r["serverNames"][0], "fingerprint": r["fingerprint"],
                "publicKey": r["publicKey"], "shortId": r["shortIds"][0],
            },
            "grpcSettings": d["streamSettings"]["grpcSettings"],
        },
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("trojan grpc+reality client config built (password from grant, reality keys from desired config)")
EOF
handshake "TROJAN gRPC+REALITY" 11115 TROJAN_GRPC_CLI_PID "$E2E/trojan-grpc-client-xray.json" "$E2E/trojan-grpc-client.log"

step "17. SOCKS5 真实握手：账号登录后取回页面（前后检查）"
python3 - "$E2E/client-7.json" "$E2E/socks5-client-xray.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11116, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "socks",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 24476,
                                  "users": [{"user": "alice", "pass": c["password"]}]}]},
    }],
}
json.dump(cfg, open(sys.argv[2], "w"), indent=2)
print("socks5 client config built (alice + granted password)")
EOF
handshake "SOCKS5" 11116 SOCKS5_CLI_PID "$E2E/socks5-client-xray.json" "$E2E/socks5-client.log"

step "18. 订阅十种格式都含新组合节点（SingBox 省略 XHTTP，见文件头）"
TOKEN=$(curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/subscriptions" \
  -H 'Content-Type: application/json' -d '{}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
for fmt in clash singbox links surge loon shadowrocket stash qx surfboard egern; do
  curl -kfsS "$BASE/sub/$TOKEN?client=$fmt" -o "$E2E/sub-$fmt.txt"
done
grep -q "network: ws" "$E2E/sub-clash.txt" || fail "clash subscription lacks the vless ws node"
grep -q "network: grpc" "$E2E/sub-clash.txt" || fail "clash subscription lacks a grpc node"
grep -q "network: xhttp" "$E2E/sub-clash.txt" || fail "clash subscription lacks an xhttp node"
grep -q "xhttp-opts:" "$E2E/sub-clash.txt" || fail "clash subscription lacks xhttp-opts"
grep -q "grpc-service-name: trojan-grpc" "$E2E/sub-clash.txt" || fail "clash subscription lacks the trojan grpc service name"
grep -q "type: socks5" "$E2E/sub-clash.txt" || fail "clash subscription lacks the socks5 node"
grep -q "type: vmess" "$E2E/sub-clash.txt" || fail "clash subscription lacks the vmess node"
grep -q "tls: true" "$E2E/sub-clash.txt" || fail "clash subscription lacks a tls node"
grep -q '"type": "socks"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks the socks outbound"
grep -q '"version": "5"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks the socks version 5"
grep -q '"service_name": "trojan-grpc"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks the trojan grpc transport"
grep -q '"type": "grpc"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks a grpc transport"
grep -q '"type": "ws"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks a ws transport"
# SingBox has no XHTTP transport upstream (ADR-019 §4): both XHTTP
# nodes must be absent — assert the omission, don't silently pass
# a subscription that dropped them for another reason.
grep -qi "xhttp" "$E2E/sub-singbox.txt" && fail "singbox subscription must not contain an xhttp node (upstream sing-box has no XHTTP transport)" || true
grep -q "type=ws" "$E2E/sub-links.txt" || fail "links subscription lacks a vless ws link"
grep -q "type=grpc" "$E2E/sub-links.txt" || fail "links subscription lacks a grpc link"
grep -q "type=xhttp" "$E2E/sub-links.txt" || fail "links subscription lacks an xhttp link"
grep -q "serviceName=trojan-grpc" "$E2E/sub-links.txt" || fail "links subscription lacks the trojan grpc serviceName"
grep -q "^socks://" "$E2E/sub-links.txt" || fail "links subscription lacks a socks:// link"
grep -q "ws=true" "$E2E/sub-surge.txt" || fail "surge subscription lacks a ws node"
grep -q "grpc=true" "$E2E/sub-surge.txt" || fail "surge subscription lacks a grpc node"
grep -q "xhttp=true" "$E2E/sub-surge.txt" || fail "surge subscription lacks an xhttp node"
grep -q "xhttp-mode=stream-one" "$E2E/sub-surge.txt" || fail "surge subscription lacks the xhttp mode"
grep -q "tls=true" "$E2E/sub-surge.txt" || fail "surge subscription lacks a tls node"
grep -q "socks5," "$E2E/sub-surge.txt" || fail "surge subscription lacks the socks5 node"
grep -q "(trojan): omitted" "$E2E/sub-surge.txt" || fail "surge subscription lacks the trojan-grpc omission comment"
grep -q "transport=ws" "$E2E/sub-loon.txt" || fail "loon subscription lacks a ws node"
grep -q "transport=grpc" "$E2E/sub-loon.txt" || fail "loon subscription lacks a grpc node"
grep -q "transport=xhttp" "$E2E/sub-loon.txt" || fail "loon subscription lacks an xhttp node"
grep -q 'grpc-service-name="trojan-grpc"' "$E2E/sub-loon.txt" || fail "loon subscription lacks the trojan grpc service name"
grep -q "over-tls=true" "$E2E/sub-loon.txt" || fail "loon subscription lacks a tls node"
grep -q "^启明-.* = socks5," "$E2E/sub-loon.txt" || fail "loon subscription lacks the socks5 node"
# New formats (ADR-020): Shadowrocket is the base64 link list
# (decode it first); Stash is full Mihomo YAML; QX renders only
# the WS+TLS VLESS node and SOCKS5 (REALITY/gRPC/XHTTP omitted);
# Surfboard renders all seven and omits Trojan+gRPC; Egern renders
# WS+TLS/gRPC/TLS and omits both XHTTP nodes and Trojan+gRPC.
python3 - "$E2E/sub-shadowrocket.txt" <<'EOF'
import base64, sys
links = base64.b64decode(open(sys.argv[1]).read()).decode()
for needle in ("type=ws", "type=grpc", "type=xhttp", "serviceName=trojan-grpc", "socks://"):
    assert needle in links, needle
print("shadowrocket subscription decodes to ws + grpc + xhttp + trojan-grpc + socks links")
EOF
grep -q "network: ws" "$E2E/sub-stash.txt" || fail "stash subscription lacks the vless ws node"
grep -q "network: grpc" "$E2E/sub-stash.txt" || fail "stash subscription lacks a grpc node"
grep -q "network: xhttp" "$E2E/sub-stash.txt" || fail "stash subscription lacks an xhttp node"
grep -q "grpc-service-name: trojan-grpc" "$E2E/sub-stash.txt" || fail "stash subscription lacks the trojan grpc service name"
grep -q "type: socks5" "$E2E/sub-stash.txt" || fail "stash subscription lacks the socks5 node"
grep -q "proxy-groups:" "$E2E/sub-stash.txt" || fail "stash subscription lacks proxy-groups"
grep -q "^vless=" "$E2E/sub-qx.txt" || fail "qx subscription lacks the vless ws-tls node"
grep -q "obfs=wss" "$E2E/sub-qx.txt" || fail "qx subscription lacks the wss transport"
grep -q "^socks5=" "$E2E/sub-qx.txt" || fail "qx subscription lacks the socks5 node"
grep -q "(vless): omitted" "$E2E/sub-qx.txt" || fail "qx subscription lacks the vless omission comment"
grep -q "(trojan): omitted" "$E2E/sub-qx.txt" || fail "qx subscription lacks the trojan omission comment"
grep -q "ws=true" "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks a ws node"
grep -q "grpc=true" "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks a grpc node"
grep -q "xhttp=true" "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks an xhttp node"
grep -q "xhttp-mode=stream-one" "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks the xhttp mode"
grep -q "socks5," "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks the socks5 node"
grep -q "(trojan): omitted" "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks the trojan-grpc omission comment"
grep -q "  - vless:" "$E2E/sub-egern.txt" || fail "egern subscription lacks vless nodes"
grep -q "wss:" "$E2E/sub-egern.txt" || fail "egern subscription lacks the wss transport"
grep -q "grpc:" "$E2E/sub-egern.txt" || fail "egern subscription lacks the grpc transport"
grep -q "  - socks5:" "$E2E/sub-egern.txt" || fail "egern subscription lacks the socks5 node"
grep -q "(vless): omitted" "$E2E/sub-egern.txt" || fail "egern subscription lacks the xhttp omission comment"
grep -q "(trojan): omitted" "$E2E/sub-egern.txt" || fail "egern subscription lacks the trojan-grpc omission comment"
# The vmess:// link must decode to the TLS shape (tls=tls, sni=panel domain).
python3 - "$E2E/sub-links.txt" <<'EOF'
import base64, json, sys
links = open(sys.argv[1]).read().splitlines()
vm = [l for l in links if l.startswith("vmess://")][0]
d = json.loads(base64.b64decode(vm[len("vmess://"):]))
assert d["tls"] == "tls" and d["sni"] == "qiming.test", d
assert d["net"] == "tcp" and d["scy"] == "aes-128-gcm", d
print("vmess link decodes to the TLS shape (tls=tls, sni=qiming.test)")
socks = [l for l in links if l.startswith("socks://")][0]
raw = base64.urlsafe_b64decode(socks[len("socks://"):].split("#")[0] + "==")
assert raw.startswith(b"alice:") and raw.endswith(b":24466"), raw
print("socks link decodes to alice + password @ <dial address>:24466")
EOF
echo "subscriptions ok: clash + singbox + links + surge + loon + shadowrocket + stash + qx + surfboard + egern all render the new combinations; singbox omits xhttp (pinned), surge omits trojan-grpc with a comment, qx omits reality/grpc/xhttp, egern omits xhttp + trojan-grpc"

step "19. 续期检查：新证书未到期，续期接口返回 not due（不真的重签）"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/cert/renew" \
  -H 'Content-Type: application/json' -d '{}' | python3 -c '
import sys,json
d=json.load(sys.stdin)
assert d["renewed"] is False, d
assert "not due" in d["reason"], d
print("renew check OK:", d["reason"])'
echo "(live forced renewal is not possible on a fresh cert — the re-issue path itself is covered by TestHandleCertChangedMarksTLSInboundPending)"

echo
echo "E2E-PROTO3 OK: VLESS WS+TLS / gRPC+REALITY / XHTTP+REALITY / XHTTP+TLS、VMess TCP+TLS、Trojan gRPC+REALITY、SOCKS5 七种组合真实握手全部通过，订阅十种格式全通过"
