#!/usr/bin/env bash
# 启明 Qiming v0.2 — Trojan + Shadowsocks 协议扩展端到端实测（临时环境，用完清理）
# 链路：简易创建 Trojan+REALITY / Shadowsocks 入站 → 自动下发 synced
#      → 期望配置 xray -test → 面板生成的入站 JSON 原样拼成测试服务端
#      → 真实 Xray 客户端握手（Trojan 用 firefox 指纹、SS 明文）各取回一次真实页面
# 用法：./scripts/e2e-proto.sh
# 临时端口：面板 12998 / 入站 24446 (trojan) + 24447 (ss) / 测试服务端 24448 + 24449
#          / egress socks 11082 / 客户端 socks 11102 (trojan) + 11103 (ss) / HTTP 目标 18082。
# 临时数据目录 /tmp/qiming-e2e-proto。
#
# 沙箱说明（ADR-009 附）：Xray ≥26.5 的 freedom 出站默认 finalRules 会挡
# 127.0.0.1 这类保留地址，且沙箱没有直连公网出口，所以测试服务端用
# socks 出站指向一个本地 egress Xray，egress 的 freedom 出站带
# "finalRules": [{"action": "allow"}]。这只是测试脚手架——产品配置
# 必须保留默认拦截（否则面板用户能打到 Master 的回环服务，是 SSRF 洞）。
# 同理 Trojan 客户端用 firefox 指纹：沙箱里 chrome 指纹的首次 REALITY
# 握手要等服务端和回落域名完成一次 TLS 握手，慢约 5 秒；firefox 又快
# 又稳。产品默认指纹仍是 chrome（真机上回落握手约 3ms，手机 Clash
# 已验证通过）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-proto
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12998
TROJAN_PORT=24446
SS_PORT=24447
TEST_TROJAN_PORT=24448
TEST_SS_PORT=24449
EGRESS_PORT=11082
HTTP_PORT=18082
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_all_synced [timeout]: poll the inbound list until every row is synced.
wait_all_synced() {
  local timeout="${1:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print(",".join(x["sync_status"] for x in json.load(sys.stdin)))')
    case "$got" in
      synced,synced|synced) echo "sync_status=$got after ~${i}s"; return 0 ;;
      *failed*) echo "an inbound failed: $got" >&2; return 1 ;;
    esac
    sleep 1
  done
  echo "sync_status stayed $got" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds"
  return 1
}

# fetch_via <socks-port> <timeout>: must print hello-from-local-http.
fetch_via() {
  local port="$1" timeout="$2"
  env -u no_proxy -u NO_PROXY curl -sS --max-time "$timeout" \
    --socks5-hostname "127.0.0.1:$port" "http://127.0.0.1:$HTTP_PORT/index.html"
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA" "$E2E/www"
echo -n "hello-from-local-http" > "$E2E/www/index.html"
cd "$ROOT"

step "1. 编译 qiming"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 启动临时 qiming（端口 12998，临时数据目录）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
"$BIN/qiming" -addr :12998 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID 2>/dev/null || true; kill ${HTTP_PID:-} 2>/dev/null || true; kill ${EGRESS_PID:-} 2>/dev/null || true; kill ${SERVER_PID:-} 2>/dev/null || true; kill ${TROJAN_CLI_PID:-} 2>/dev/null || true; kill ${SS_CLI_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e-proto/data/xray" 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"

step "3. 登录 → 套餐 → 用户"
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}' | python3 -m json.tool

step "4. 简易创建 Trojan+REALITY 入站（端口 $TROJAN_PORT）"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"trojan\",\"port\":$TROJAN_PORT,\"dest\":\"www.microsoft.com\"}" -o "$E2E/trojan.json"
python3 - "$E2E/trojan.json" <<'EOF'
import json, re, sys
d = json.load(open(sys.argv[1]))
ib = d["inbound"]
assert ib["protocol"] == "trojan" and ib["port"] == 24446, ib
assert ib["settings"] == '{"clients":[]}', ib["settings"]
s = json.loads(ib["stream_settings"])["realitySettings"]
assert s["dest"] == "www.microsoft.com:443" and s["serverNames"] == ["www.microsoft.com"], s
assert re.fullmatch(r"[A-Za-z0-9_-]{43}", s["privateKey"]) and re.fullmatch(r"[A-Za-z0-9_-]{43}", s["publicKey"])
assert re.fullmatch(r"[0-9a-f]{8}", s["shortId"])
print("trojan simple create ok: keypair + shortId auto-generated, no TLS cert needed (REALITY)")
EOF

step "5. 简易创建 Shadowsocks 入站（端口 $SS_PORT，默认方法）"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"protocol\":\"shadowsocks\",\"port\":$SS_PORT}" -o "$E2E/ss.json"
python3 - "$E2E/ss.json" <<'EOF'
import base64, json, sys
d = json.load(open(sys.argv[1]))
ib = d["inbound"]
assert ib["protocol"] == "shadowsocks" and ib["port"] == 24447, ib
s = json.loads(ib["settings"])
assert s["method"] == "2022-blake3-aes-256-gcm", s
assert len(base64.b64decode(s["password"])) == 32, "SS2022 server key must be 32 bytes"
assert s["clients"] == [], s
st = json.loads(ib["stream_settings"])
assert st == {"network": "tcp"}, st
print("ss simple create ok: default method 2022-blake3-aes-256-gcm, 32-byte server key auto-generated")
EOF

step "6. 给 alice 开通两个入站的 client（Trojan 密码 / SS2022 用户密钥）"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}' -o "$E2E/trojan-client.json"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":2}' -o "$E2E/ss-client.json"
python3 - "$E2E/trojan-client.json" "$E2E/ss-client.json" <<'EOF'
import base64, json, sys
t = json.load(open(sys.argv[1]))
s = json.load(open(sys.argv[2]))
assert len(t["password"]) == 22, t
raw = base64.b64decode(s["password"])
assert len(raw) == 32, "SS2022 grant must be a 32-byte base64 key, not a 22-char password"
assert t["uuid"] != s["uuid"], "one user, two grants, distinct uuids"
print("grants ok: trojan 22-char password, ss 32-byte key")
EOF

step "7. 等待自动下发 synced，Xray 监听两个入站端口"
wait_all_synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$TROJAN_PORT" || fail "xray not listening on $TROJAN_PORT after auto-apply"
ss -ltn | grep -q ":$SS_PORT" || fail "xray not listening on $SS_PORT after auto-apply"
echo "panel xray listening on $TROJAN_PORT (trojan) and $SS_PORT (ss)"

step "8. 期望配置：两个入站都 xray -test 通过"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/trojan-desired.json"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/2/desired-config" -o "$E2E/ss-desired.json"
python3 - "$E2E/trojan-desired.json" "$E2E/ss-desired.json" <<'EOF'
import json, sys
for path in sys.argv[1:]:
    d = json.load(open(path))
    json.dump(d["config"], open(path.replace("desired.json", "desired-raw.json"), "w"))
print("desired configs extracted")
EOF
"$XRAY" -test -config "$E2E/trojan-desired-raw.json" 2>&1 | tail -1
"$XRAY" -test -config "$E2E/ss-desired-raw.json" 2>&1 | tail -1
python3 - "$E2E/trojan-desired-raw.json" "$E2E/ss-desired-raw.json" <<'EOF'
import json, sys
t = json.load(open(sys.argv[1]))["inbounds"][0]
s = json.load(open(sys.argv[2]))["inbounds"][0]
assert t["protocol"] == "trojan" and t["settings"]["clients"][0]["password"], t
assert "shortIds" in t["streamSettings"]["realitySettings"], "trojan reality needs shortIds"
assert s["protocol"] == "shadowsocks" and s["settings"]["method"] == "2022-blake3-aes-256-gcm", s
assert s["settings"]["clients"][0]["password"] and "method" not in s["settings"]["clients"][0], s
print("desired configs merge the granted credentials correctly")
EOF

step "9. 拼测试服务端：面板生成的两个入站 + socks 出口（经本地 egress）"
python3 - "$E2E/trojan-desired-raw.json" "$E2E/ss-desired-raw.json" "$E2E/server.json" <<'EOF'
import json, sys
t = json.load(open(sys.argv[1]))
s = json.load(open(sys.argv[2]))
tin, sin = t["inbounds"][0], s["inbounds"][0]
tin["port"] = 24448
sin["port"] = 24449
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [tin, sin],
    # TEST-ONLY: the socks egress lets the sandbox reach the local HTTP
    # target; product config keeps freedom's default finalRules block.
    "outbounds": [{"protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 11082}]}}],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("test server config: trojan:24448 + ss:24449 -> socks egress:11082")
EOF
"$XRAY" -test -config "$E2E/server.json" 2>&1 | tail -1

step "10. 启动 egress + 本地 HTTP 目标 + 测试服务端"
cat > "$E2E/egress.json" <<'EOF'
{
  "log": {"loglevel": "warning"},
  "inbounds": [{"port": 11082, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}}],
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
ss -ltn | grep -q ":$TEST_TROJAN_PORT" || fail "test server not listening on $TEST_TROJAN_PORT"
ss -ltn | grep -q ":$TEST_SS_PORT" || fail "test server not listening on $TEST_SS_PORT"
curl -fsS "http://127.0.0.1:$HTTP_PORT/index.html" | grep -q hello-from-local-http || fail "local http target not serving"
echo "egress + http + test server up"

step "11. Trojan 真实握手：firefox 指纹客户端取回页面（前后检查）"
python3 - "$E2E/trojan-desired-raw.json" "$E2E/trojan-client.json" "$E2E/trojan-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
c = json.load(open(sys.argv[2]))
r = d["streamSettings"]["realitySettings"]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11102, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "trojan",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 24448, "password": c["password"]}]},
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": r["serverNames"][0],
                "fingerprint": "firefox",
                "publicKey": r["publicKey"],
                "shortId": r["shortId"],
            },
        },
    }],
}
json.dump(cfg, open(sys.argv[3], "w"), indent=2)
print("trojan client config built (firefox fingerprint, password from grant)")
EOF
# Pre-check: nothing answers on the client socks port yet.
if fetch_via 11102 3 2>/dev/null; then fail "pre-check: fetch succeeded without the trojan client running"; fi
echo "pre-check ok: no trojan client, fetch fails"
"$XRAY" -config "$E2E/trojan-client-xray.json" >"$E2E/trojan-client.log" 2>&1 &
TROJAN_CLI_PID=$!
sleep 2
OUT=$(fetch_via 11102 20) || fail "trojan handshake fetch failed (see $E2E/trojan-client.log, $E2E/server.log)"
[ "$OUT" = "hello-from-local-http" ] || fail "trojan fetch returned unexpected body: $OUT"
echo "TROJAN HANDSHAKE OK: $OUT"
kill $TROJAN_CLI_PID 2>/dev/null || true
sleep 1
if fetch_via 11102 3 2>/dev/null; then fail "post-check: fetch succeeded after killing the trojan client"; fi
echo "post-check ok: trojan client killed, fetch fails"
unset TROJAN_CLI_PID

step "12. Shadowsocks 真实握手：SS2022 客户端取回页面（前后检查）"
python3 - "$E2E/ss-desired-raw.json" "$E2E/ss-client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["inbounds"][0]
s = d["settings"]
# SIP022 §3.1.4: a multi-user SS2022 client needs BOTH keys,
# colon-joined (server key first, user key last) — the EIH is built
# from the server key. The same combined form is what the
# subscription renders (step 13 checks they agree).
combined = s["password"] + ":" + s["clients"][0]["password"]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11103, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 24449,
                                  "method": s["method"],
                                  "password": combined}]},
    }],
}
json.dump(cfg, open(sys.argv[2], "w"), indent=2)
print("ss client config built (method + serverKey:userKey from desired config)")
EOF
if fetch_via 11103 3 2>/dev/null; then fail "pre-check: fetch succeeded without the ss client running"; fi
echo "pre-check ok: no ss client, fetch fails"
"$XRAY" -config "$E2E/ss-client-xray.json" >"$E2E/ss-client.log" 2>&1 &
SS_CLI_PID=$!
sleep 2
OUT=$(fetch_via 11103 10) || fail "ss handshake fetch failed (see $E2E/ss-client.log, $E2E/server.log)"
[ "$OUT" = "hello-from-local-http" ] || fail "ss fetch returned unexpected body: $OUT"
echo "SHADOWSOCKS HANDSHAKE OK: $OUT"
kill $SS_CLI_PID 2>/dev/null || true
sleep 1
if fetch_via 11103 3 2>/dev/null; then fail "post-check: fetch succeeded after killing the ss client"; fi
echo "post-check ok: ss client killed, fetch fails"
unset SS_CLI_PID

step "13. 订阅八种格式都含 Trojan 与 SS 节点"
TOKEN=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/subscriptions" \
  -H 'Content-Type: application/json' -d '{}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
for fmt in clash singbox links shadowrocket stash qx surfboard egern; do
  curl -fsS "$BASE/sub/$TOKEN?client=$fmt" -o "$E2E/sub-$fmt.txt"
done
grep -q "support-x25519mlkem768" "$E2E/sub-clash.txt" || fail "clash subscription lacks support-x25519mlkem768"
grep -q "type: trojan" "$E2E/sub-clash.txt" || fail "clash subscription lacks trojan node"
grep -q "type: ss" "$E2E/sub-clash.txt" || fail "clash subscription lacks ss node"
grep -q '"type": "trojan"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks trojan outbound"
grep -q '"type": "shadowsocks"' "$E2E/sub-singbox.txt" || fail "singbox subscription lacks shadowsocks outbound"
grep -q "^trojan://" "$E2E/sub-links.txt" || fail "links subscription lacks trojan:// link"
grep -q "^ss://" "$E2E/sub-links.txt" || fail "links subscription lacks ss:// link"
# New formats (ADR-020): Shadowrocket is the base64 link list
# (decode it first); Stash is full Mihomo YAML; QX omits
# Trojan+REALITY but renders SS; Surfboard omits Trojan+REALITY
# but renders SS; Egern renders both in its native YAML.
python3 - "$E2E/sub-shadowrocket.txt" <<'EOF'
import base64, sys
links = base64.b64decode(open(sys.argv[1]).read()).decode()
assert "trojan://" in links, links
assert "ss://" in links, links
print("shadowrocket subscription decodes to trojan:// + ss:// links")
EOF
grep -q "type: trojan" "$E2E/sub-stash.txt" || fail "stash subscription lacks trojan node"
grep -q "type: ss" "$E2E/sub-stash.txt" || fail "stash subscription lacks ss node"
grep -q "proxy-groups:" "$E2E/sub-stash.txt" || fail "stash subscription lacks proxy-groups"
grep -q "shadowsocks=" "$E2E/sub-qx.txt" || fail "qx subscription lacks the ss node"
grep -q "(trojan): omitted" "$E2E/sub-qx.txt" || fail "qx subscription lacks the trojan omission comment"
grep -q "static=Qiming," "$E2E/sub-qx.txt" || fail "qx subscription lacks the Qiming policy"
grep -q " = ss," "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks the ss node"
grep -q "(trojan): omitted" "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks the trojan omission comment"
grep -q "  - trojan:" "$E2E/sub-egern.txt" || fail "egern subscription lacks the trojan node"
grep -q "  - shadowsocks:" "$E2E/sub-egern.txt" || fail "egern subscription lacks the ss node"
grep -q "type: trojan" "$E2E/sub-stash.txt" || fail "stash subscription lacks trojan node"
grep -q "type: ss" "$E2E/sub-stash.txt" || fail "stash subscription lacks ss node"
grep -q "proxy-groups:" "$E2E/sub-stash.txt" || fail "stash subscription lacks proxy-groups"
grep -q "shadowsocks=" "$E2E/sub-qx.txt" || fail "qx subscription lacks the ss node"
grep -q "(trojan): omitted" "$E2E/sub-qx.txt" || fail "qx subscription lacks the trojan omission comment"
grep -q "static=Qiming," "$E2E/sub-qx.txt" || fail "qx subscription lacks the Qiming policy"
grep -q " = ss," "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks the ss node"
grep -q "(trojan): omitted" "$E2E/sub-surfboard.txt" || fail "surfboard subscription lacks the trojan omission comment"
grep -q "  - trojan:" "$E2E/sub-egern.txt" || fail "egern subscription lacks the trojan node"
grep -q "  - shadowsocks:" "$E2E/sub-egern.txt" || fail "egern subscription lacks the ss node"
# The ss:// link must carry the combined serverKey:userKey the
# handshake used — decode it and compare with the desired config.
python3 - "$E2E/sub-links.txt" "$E2E/ss-desired-raw.json" <<'EOF'
import base64, json, sys
links = open(sys.argv[1]).read().splitlines()
ss = [l for l in links if l.startswith("ss://")][0]
rest = ss[len("ss://"):].split("#")[0]
raw = base64.urlsafe_b64decode(rest + "=" * (-len(rest) % 4)).decode()
d = json.load(open(sys.argv[2]))["inbounds"][0]["settings"]
want = "%s:%s:%s@127.0.0.1:24447" % (d["method"], d["password"], d["clients"][0]["password"])
assert raw == want, (raw, want)
print("ss link password is serverKey:userKey, matching desired config")
EOF
echo "subscriptions ok: clash + singbox + links + shadowrocket + stash + qx + surfboard + egern all render trojan and ss (qx/surfboard omit trojan+reality with a comment)"

echo
echo "E2E-PROTO OK: Trojan+REALITY 与 Shadowsocks 简易创建→下发→真实握手→订阅全通过"
