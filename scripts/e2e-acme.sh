#!/usr/bin/env bash
# 启明 Qiming v0.2 — ACME 自动证书端到端实测（临时环境，用完清理）
# 链路：本地 Pebble ACME 服务器（:14000，http-01 用 :80、tls-alpn-01 用 :443）
#      → Master 以 QIMING_ACME_ENABLED=true 启动，域名 qiming.test（/etc/hosts 指 127.0.0.1）
#      → 首次 HTTPS 握手触发签发 → 面板走 https://qiming.test/，证书由 Pebble 签发
#      → /cert/status、手动续期检查（未到期）、域名热切换（qiming2.test 再签发）
#      → Agent 以 -master https://… -insecure-tls 连上（wss://），远程入站同步
#      → 回归步骤 12：面板 TLS 不在 :443 时（Xray 入站占了 443 的真机布局），
#        全新数据目录重新签发必须经 http-01 成功（见 ADR-006 “tryHTTP01” 一节）
#
# 用法：./scripts/e2e-acme.sh
# 要求：本机 root（要绑 :80/:443）、pebble 二进制在 PATH
#      或 ~/go/bin/pebble（`go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest`），
#      以及 openssl。临时目录 /tmp/qiming-e2e-acme，跑完删除。
#      /etc/hosts 在沙箱里是只读挂载：脚本用 `unshare -rm` 进一个挂载
#      命名空间，把加了 qiming.test 的副本 bind 到 /etc/hosts 上
#      （只影响命名空间内的进程，真实文件不动）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-acme
BIN=$E2E/bin
DATA=$E2E/data
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray
# Pebble MUST be v1.0.1: Pebble v2 (e.g. v2.10.3) changed FinalizeOrder
# to omit the Location header from the finalize response, and
# x/crypto/autocert's CreateOrderCert relies on it — it calls
# WaitOrder on the (empty) Location URL and fails with
# `Post "": unsupported protocol scheme ""` even though the CA issued
# the certificate. Real CAs (Let's Encrypt / Boulder) do send Location,
# so this is a test-server quirk, not a Qiming bug; v1.0.1 behaves like
# a real CA here.
PEBBLE=${PEBBLE:-$HOME/go/bin/pebble}
DOMAIN=qiming.test
DOMAIN2=qiming2.test
# NOTE: the base URL must use the domain, not 127.0.0.1 — the TLS SNI
# is what autocert issues for; 127.0.0.1 is not whitelisted and the
# handshake would fail before any HTTP is served.
BASE=https://qiming.test

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# /etc/hosts is bind-mounted read-only in this sandbox, and the ACME
# server resolves the test domains through it. Run everything inside
# a mount namespace with a bind-mounted copy that adds the two test
# domains — the real /etc/hosts is never touched, so there is nothing
# to clean up there on exit.
if [ -z "${E2E_ACME_IN_NS:-}" ]; then
  rm -rf "$E2E"; mkdir -p "$E2E"
  cp /etc/hosts "$E2E/hosts"
  printf '127.0.0.1 %s %s\n' "$DOMAIN" "$DOMAIN2" >> "$E2E/hosts"
  command -v unshare >/dev/null || fail "unshare not found (needed for the /etc/hosts bind mount)"
  # NOTE: plain -m, not -rm: -r would map us into a new user namespace
  # where we lose CAP_NET_BIND_SERVICE on the shared network namespace,
  # and binding :80/:443 would fail with "permission denied".
  E2E_ACME_IN_NS=1 exec unshare -m sh -c 'mount --bind "$0" /etc/hosts && exec "$@"' "$E2E/hosts" "$0" "$@"
fi

command -v openssl >/dev/null || fail "openssl not found"
[ -x "$PEBBLE" ] || fail "pebble not found at $PEBBLE (go install github.com/letsencrypt/pebble/cmd/pebble@v1.0.1 — v1 only, see the PEBBLE note above)"
GO_BIN=${GO_BIN:-$HOME/workspace/.tools/go/bin/go}
[ -x "$GO_BIN" ] || GO_BIN=$(command -v go || true)
[ -n "$GO_BIN" ] && "$GO_BIN" version -m "$PEBBLE" 2>/dev/null | grep -Eq "letsencrypt/pebble[[:space:]]+v1" || fail "pebble must be v1.0.1 (v2 omits Location on finalize; see the PEBBLE note above)"
[ "$(id -u)" = "0" ] || fail "run as root (needs :80/:443)"
# This sandbox sets an egress proxy (https_proxy); the test domains
# must bypass it or curl (and the Agent's default HTTP transport)
# would send the request to the proxy instead of the local Master.
export no_proxy="$no_proxy,$DOMAIN,$DOMAIN2"
export NO_PROXY="$NO_PROXY,$DOMAIN,$DOMAIN2"
"$XRAY" version

mkdir -p "$BIN" "$DATA"
cd "$ROOT"

trap 'kill ${MASTER_PID:-} 2>/dev/null || true; kill ${AGENT_PID:-} 2>/dev/null || true; kill ${PEBBLE_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e-acme" 2>/dev/null || true; true' EXIT

step "1. 编译 qiming / qiming-agent"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming-agent" ./cmd/agent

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

step "3. 启动 Master（ACME 开启，域名 $DOMAIN，staging=false，Pebble 目录）"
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
curl -kfsS "$BASE/api/v1/health" | python3 -m json.tool || fail "master did not come up over HTTPS"
grep -q "ACME" "$E2E/master.log" || fail "master log shows no ACME startup"
echo "master up over HTTPS (pid $MASTER_PID)"

step "4. 验签发出的证书：CN=$DOMAIN，颁发者是 Pebble"
echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates
echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" 2>/dev/null \
  | openssl x509 -noout -subject | grep -q "CN *= *$DOMAIN" || fail "leaf CN is not $DOMAIN"
echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" 2>/dev/null \
  | openssl x509 -noout -issuer | grep -qi "pebble" || fail "leaf issuer is not Pebble"
echo "leaf cert: CN=$DOMAIN, issuer Pebble"

step "5. 登录 → /cert/status"
curl -kfsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}' | python3 -m json.tool
curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/cert/status" | python3 -m json.tool
curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/cert/status" | python3 -c '
import sys,json
d=json.load(sys.stdin)
assert d["enabled"] is True, d
assert d["domain"]=="qiming.test", d
assert d["has_cert"] is True, d
assert "Pebble" in d["issuer"], d
assert d["days_left"]>0, d
assert d["auto_renew"] is True, d
print("cert status OK:", d["issuer"], "days_left:", d["days_left"])'

step "6. 手动续期检查：新证书未到期，应返回 not due（不真的重签）"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/cert/renew" \
  -H 'Content-Type: application/json' -d '{}' | python3 -m json.tool
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/cert/renew" \
  -H 'Content-Type: application/json' -d '{}' | python3 -c '
import sys,json
d=json.load(sys.stdin)
assert d["renewed"] is False, d
assert "not due" in d["reason"], d
print("renew check OK:", d["reason"])'

step "7. 域名校验：坏域名 400"
code=$(curl -ksS -o /dev/null -w '%{http_code}' -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/cert/domain" \
  -H 'Content-Type: application/json' -d '{"domain":"localhost"}')
[ "$code" = "400" ] || fail "bad domain returned $code, want 400"
echo "bad domain rejected (400)"

step "8. 域名热切换到 $DOMAIN2：下次握手即签发新证书"
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/cert/domain" \
  -H 'Content-Type: application/json' -d "{\"domain\":\"$DOMAIN2\",\"staging\":false}" | python3 -c '
import sys,json
d=json.load(sys.stdin)
assert d["domain"]=="qiming2.test", d
print("domain swapped live:", d["domain"])'
for i in $(seq 1 60); do
  curl -kfsS -o /dev/null "https://$DOMAIN2/api/v1/health" 2>/dev/null && break
  sleep 1
done
echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN2" 2>/dev/null \
  | openssl x509 -noout -subject | grep -q "CN *= *$DOMAIN2" || fail "leaf CN is not $DOMAIN2 after swap"
echo "live swap OK: new cert for $DOMAIN2 issued"
# 换回原域名，留给 Agent 用。
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/cert/domain" \
  -H 'Content-Type: application/json' -d "{\"domain\":\"$DOMAIN\",\"staging\":false}" >/dev/null
for i in $(seq 1 60); do
  curl -kfsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 1
done

step "9. Agent 走 wss:// 连上 Master（-insecure-tls，只因 Pebble CA 不在系统信任库）"
REG=$(curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers" \
  -H 'Content-Type: application/json' -d '{"name":"edge-tls","address":"127.0.0.1"}')
SERVER_ID=$(echo "$REG" | python3 -c 'import sys,json;print(json.load(sys.stdin)["server"]["id"])')
TOKEN=$(echo "$REG" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
[ "$SERVER_ID" = "2" ] || fail "remote server id = $SERVER_ID, want 2"
mkdir -p "$E2E/agent-xray"
"$BIN/qiming-agent" -master "https://$DOMAIN" -token "$TOKEN" \
  -config-dir "$E2E/agent-xray" -xray-bin "$XRAY" -insecure-tls >"$E2E/agent.log" 2>&1 &
AGENT_PID=$!
for i in $(seq 1 30); do
  got=$(curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers" 2>/dev/null \
    | python3 -c 'import sys,json;print([s for s in json.load(sys.stdin) if s["id"]==2][0]["status"])')
  [ "$got" = "online" ] && break
  sleep 1
done
[ "$got" = "online" ] || fail "agent did not come online over wss"
grep -q "websocket connected to wss://" "$E2E/agent.log" || fail "agent log shows no wss:// connection"
echo "agent online over wss:// (pid $AGENT_PID)"

step "10. 远程入站同步（空配置即可证明通道）"
KEYS=$("$XRAY" x25519)
PRIV=$(printf '%s' "$KEYS" | sed -n 's/^PrivateKey: //p')
PUB=$(printf '%s' "$KEYS" | sed -n 's/^Password (PublicKey): //p')
python3 - "$PRIV" "$PUB" "$SERVER_ID" > "$E2E/inbound.json" <<'EOF'
import json, sys
priv, pub, sid = sys.argv[1], sys.argv[2], int(sys.argv[3])
print(json.dumps({"server_id": sid, "protocol": "vless", "port": 24443, "name": "edge-tls-01",
  "settings": {"clients": []},
  "stream_settings": {"network": "tcp", "security": "reality",
    "realitySettings": {"dest": "www.microsoft.com:443", "serverNames": ["www.microsoft.com"],
      "privateKey": priv, "publicKey": pub, "shortId": "a1b2c3d4",
      "shortIds": ["a1b2c3d4"], "fingerprint": "chrome"}}}))
EOF
curl -kfsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' -d @"$E2E/inbound.json" | python3 -c '
import sys,json
d=json.load(sys.stdin)
assert d["inbound"]["server_id"]==2 and d["inbound"]["port"]==24443, d
print("inbound created: id", d["inbound"]["id"], "server", d["inbound"]["server_id"])'
# NOTE: the full create response is not printed — it echoes the
# REALITY keypair, which must not land in logs.
for i in $(seq 1 60); do
  got=$(curl -kfsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=2" 2>/dev/null \
    | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["sync_status"])')
  [ "$got" = "synced" ] && break
  sleep 1
done
[ "$got" = "synced" ] || fail "remote inbound sync_status stayed $got, want synced"
echo "remote inbound synced over wss://"

step "12. 回归：面板 TLS 不在 :443 时（入站占了 443 的真机布局），签发必须经 http-01 成功"
# 复现 2026-12-06 真机 staging 失败：autocert 只在 HTTPHandler 被调用过
# 时才尝试 http-01；:80 监听只在收到请求时才调它，首次签发前 tryHTTP01
# 为 false，于是只试 tls-alpn-01——而 LE 到 :443 验证时撞上的是 Xray
# 入站，验证失败后重试新订单，挑战类型索引已耗尽，报错
# "no viable challenge type found"，http-01 从没被试过。
# 修复是 NewManager 里先调一次 HTTPHandler 做 priming；这里用全新数据目录
# （缓存里没有证书，必须重新签发）验证 :8443 布局能走通。
kill ${MASTER_PID:-} 2>/dev/null || true
# 等旧 Master 彻底退出并释放 :80（新 Master 要绑 :80 做 http-01；
# 2026-12-06 首次跑步骤 12 失败就是因为 :80 被沙箱里一个残留的
# python3 -m http.server 占着，http-01 验证打到了它身上）。
OLD_PID=${MASTER_PID:-}
for i in $(seq 1 20); do
  [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null || break
  sleep 0.5
done
[ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null && fail "old master (pid $OLD_PID) did not exit"
for i in $(seq 1 20); do
  ss -tln 2>/dev/null | grep -q ':80 ' || break
  sleep 0.5
done
ss -tln 2>/dev/null | grep -q ':80 ' && fail "port 80 still in use by another process; http-01 cannot work"
DATA2=$E2E/data2
mkdir -p "$DATA2"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
QIMING_ACME_ENABLED=true QIMING_DOMAIN="$DOMAIN" QIMING_ACME_EMAIL="test@example.com" \
QIMING_ACME_STAGING=false QIMING_ACME_DIRECTORY_URL="https://127.0.0.1:14000/dir" \
QIMING_ACME_INSECURE_DIRECTORY=true QIMING_TLS_ADDR=":8443" QIMING_ACME_HTTP_ADDR=":80" \
"$BIN/qiming" -data-dir "$DATA2" >"$E2E/master2.log" 2>&1 &
MASTER_PID=$!
for i in $(seq 1 60); do
  curl -kfsS -o /dev/null "https://$DOMAIN:8443/api/v1/health" 2>/dev/null && break
  sleep 1
done
curl -kfsS "https://$DOMAIN:8443/api/v1/health" | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["tls"]=="acme",d;print("health over :8443, tls:",d["tls"])' || fail "master on :8443 did not come up over HTTPS (http-01 fallback failed?)"
echo | openssl s_client -connect 127.0.0.1:8443 -servername "$DOMAIN" 2>/dev/null \
  | openssl x509 -noout -subject | grep -q "CN *= *$DOMAIN" || fail "leaf CN is not $DOMAIN on :8443"
echo | openssl s_client -connect 127.0.0.1:8443 -servername "$DOMAIN" 2>/dev/null \
  | openssl x509 -noout -issuer | grep -qi "pebble" || fail "leaf issuer is not Pebble on :8443"
grep -q "no viable challenge" "$E2E/master2.log" && fail "master2 log contains the tryHTTP01 failure"
echo "non-:443 TLS issuance OK via http-01 fallback (CN=$DOMAIN, issuer Pebble)"

step "13. 收尾：证书已记录进 certificates 表"
# 注意：步骤 12 换了全新数据目录的新 Master，旧 session 已失效，先重新登录。
curl -kfsS -c "$E2E/cookies.txt" -X POST "https://$DOMAIN:8443/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}' >/dev/null
curl -kfsS -b "$E2E/cookies.txt" "https://$DOMAIN:8443/api/v1/admin/cert/status" | python3 -c '
import sys,json
d=json.load(sys.stdin)
assert d["has_cert"] and d["domain"]=="qiming.test", d
print("final status:", d["domain"], d["issuer"], "days_left:", d["days_left"])'
echo
echo "ALL GREEN: ACME issuance (Pebble) + HTTPS panel + wss:// Agent + live domain swap + non-:443 TLS via http-01"
