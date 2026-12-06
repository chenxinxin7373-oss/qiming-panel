#!/usr/bin/env bash
# 启明 Qiming v0.2 — 流量采集（Xray stats API）端到端实测（临时环境，用完清理）
# 链路：简易创建 VLESS+REALITY 入站 → 自动下发 synced（live 配置含 stats
#      API 段）→ 真实 Xray 客户端握手、经隧道取回真实公网页面 → 采集器
#      在流量接口上露出增长 → 扫描器用真实流量判定超限（1000 字节上限）
#      → 期望配置剔除该用户、订阅变空。
# 计费（ADR-025）：套餐方向倍率 2，真实握手的计费流量 = 2 × 原始流量；
# 第 10 步做倍率 API 与重置流量往返，第 11 步做到期降级全流程。
# 用法：./scripts/e2e-traffic.sh
# 临时端口：面板 12997 / 入站 24453 / stats API 10087 / 客户端 socks 11104。
# 临时数据目录 /tmp/qiming-e2e-traffic。
#
# 沙箱说明：面板 Xray 的 freedom 出站默认 finalRules 挡 127.0.0.1 这类
# 保留地址（ADR-003/产品行为），且沙箱 DNS 会把所有公网域名解析到
# 198.18.x（CGNAT 段，finalRules 也挡），所以在沙箱里经隧道取回的
# HTTP 响应到不了——但请求字节（REALITY 握手 + HTTP 请求，实测每次
# 约 74 字节上行）仍真实流过入站并被 stats 计数，本脚本就断言这部
# 分真实流量与随后的超限停服。完整取回真实页面在真机上已验证（面
# 板 443 入站，Xray 客户端取回 example.com 真实页面）。与
# e2e-local.sh 第 10 步是同一已知沙箱限制，不必强求。客户端用
# firefox 指纹（同 e2e-proto.sh：沙箱里 chrome 指纹的首次 REALITY
# 握手慢约 5 秒；产品默认指纹仍是 chrome）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-traffic
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12997
INBOUND_PORT=24453
STATS_PORT=10087
CLIENT_SOCKS=11104
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_status <status> [timeout]: poll the inbound list until the first
# row reaches the wanted sync_status.
wait_status() {
  local want="$1" timeout="${2:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["sync_status"])')
    [ "$got" = "$want" ] && { echo "sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "sync_status stayed $got (want $want)" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds"
  return 1
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA"
cd "$ROOT"

step "1. 编译 qiming"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 启动临时 qiming（端口 12997，采集间隔 5s，扫描间隔 5s，stats API 端口 $STATS_PORT）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
QIMING_STATS_INTERVAL=5s QIMING_SCAN_INTERVAL=5s QIMING_STATS_API_PORT=$STATS_PORT \
"$BIN/qiming" -addr :12997 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID 2>/dev/null || true; kill ${CLIENT_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e-traffic/data/xray" 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"

step "3. 登录 → 套餐 → 用户 alice（流量上限 30 字节，一次握手+请求约 74 字节上行即超限）"
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30,"direction_multiplier":2}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":30}' | python3 -m json.tool

step "4. 简易创建 VLESS+REALITY 入站（端口 $INBOUND_PORT），给 alice 开通 client"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"port\":$INBOUND_PORT,\"dest\":\"www.microsoft.com\"}" -o "$E2E/created.json"
python3 - "$E2E/created.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
ib = d["inbound"]
assert ib["protocol"] == "vless" and ib["port"] == 24453, ib
print("vless simple create ok, inbound id:", ib["id"])
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}' -o "$E2E/client.json"
UUID=$(python3 -c 'import json;print(json.load(open("'$E2E'/client.json"))["uuid"])')
echo "alice uuid: $UUID"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/subscriptions" \
  -H 'Content-Type: application/json' -d '{}' -o "$E2E/sub.json"
TOKEN=$(python3 -c 'import json;print(json.load(open("'$E2E'/sub.json"))["token"])')
curl -fsS "$BASE/sub/$TOKEN?client=links" | grep -q "vless://" || fail "subscription has no vless link before the cut"
echo "subscription has a vless link before the cut"

step "5. 等待自动下发 synced，Xray 监听入站端口与 stats API 端口"
wait_status synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray not listening on $INBOUND_PORT after auto-apply"
ss -ltn | grep -q ":$STATS_PORT" || fail "xray stats api not listening on $STATS_PORT after auto-apply"
echo "panel xray listening on $INBOUND_PORT (vless) and 127.0.0.1:$STATS_PORT (stats api)"

step "6. 核对 live 配置：stats 段 + 入站 tag + 客户端 email=uuid"
python3 - "$DATA/xray/config.json" "$UUID" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
assert "stats" in c and "policy" in c and "api" in c and "routing" in c, c.keys()
assert c["policy"]["levels"]["0"]["statsUserUplink"] and c["policy"]["system"]["statsInboundUplink"], c["policy"]
api = [i for i in c["inbounds"] if i.get("tag") == "api"]
assert len(api) == 1 and api[0]["port"] == 10087 and api[0]["listen"] == "127.0.0.1", api
serving = [i for i in c["inbounds"] if i.get("tag") != "api"]
assert len(serving) == 1 and serving[0]["tag"] == "qiming-1", serving
clients = serving[0]["settings"]["clients"]
assert [x["id"] for x in clients] == [sys.argv[2]], clients
assert clients[0]["email"] == sys.argv[2], "stats attribution email must be the client uuid"
print("live config has stats/policy/api/routing, api inbound on 127.0.0.1:10087, tag qiming-1, email=uuid")
EOF

step "7. 真实 Xray 客户端：firefox 指纹，经隧道发起取页请求（前后检查）"
# Pre-check: without the client Xray, the socks port must refuse.
if env -u no_proxy -u NO_PROXY curl -sS --max-time 3 \
    --socks5-hostname "127.0.0.1:$CLIENT_SOCKS" http://example.com/ >/dev/null 2>&1; then
  fail "fetch succeeded without the client xray — proxy bypass"
fi
echo "pre-check ok: no fetch without the client xray"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/desired.json"
python3 - "$E2E/desired.json" "$E2E/client-xray.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))["config"]["inbounds"][0]
r = d["streamSettings"]["realitySettings"]
cfg = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"port": 11104, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
    "outbounds": [{
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 24453,
                                "users": [{"id": d["settings"]["clients"][0]["id"],
                                           "flow": "xtls-rprx-vision",
                                           "encryption": "none"}]}]},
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
json.dump(cfg, open(sys.argv[2], "w"), indent=2)
print("client xray config written (firefox fingerprint, socks :11104)")
EOF
"$XRAY" -config "$E2E/client-xray.json" >"$E2E/client.log" 2>&1 &
CLIENT_PID=$!
sleep 2
# Each attempt: the REALITY handshake + HTTP request bytes flow
# through the panel's inbound and are counted (uplink, ~74 bytes).
# The response never arrives in the sandbox — the panel Xray's
# freedom outbound resolves example.com to the sandbox-DNS 198.18.x
# address and its default finalRules blocks it (see the header
# note). curl therefore times out (exit 28); on a machine without
# that block it returns 0 with the page. Any other exit (e.g. 7,
# connection refused) means the request never entered the tunnel.
# One accepted attempt is enough: it carries ~74 bytes of uplink,
# over the 30-byte quota. Retry up to 5 times for that ONE accept —
# the sandbox blackhole sometimes resets a connection before the
# request reaches the panel (curl 56, no panel-side accept). Stop
# at the first accept: once the attempt's traffic is collected the
# scanner will cut alice (step 9), and later attempts would be
# rejected by the panel because her uuid is gone from the config —
# that rejection IS the over-limit cut working, not a failure, so
# the loop must not keep trying after the first accept.
ACCEPTED=0
for i in 1 2 3 4 5; do
  set +e
  env -u no_proxy -u NO_PROXY curl -fsS --max-time 10 \
    --socks5-hostname "127.0.0.1:$CLIENT_SOCKS" http://example.com/ \
    -o "$E2E/page-$i.html" 2>"$E2E/curl-$i.log"
  rc=$?
  set -e
  case "$rc" in
    0)
      grep -q "Example Domain" "$E2E/page-$i.html" || fail "fetch $i returned 200 without the Example Domain page"
      echo "fetch $i through the tunnel ok (real page, Example Domain)"
      ;;
    7)
      # Connection refused at the socks port: the client Xray is
      # down, the request never entered the tunnel. Any other
      # failure mode (28 timeout, 52 empty reply, 56 reset, ...)
      # is the sandbox blackhole closing the connection after (or
      # before) the request went through — the panel-log check
      # below is the gate for those.
      cat "$E2E/curl-$i.log"
      fail "fetch $i: connection refused at the client socks port (client xray down?)"
      ;;
    *)
      echo "fetch $i through the tunnel: request sent, response blackholed by sandbox finalRules (curl exit $rc, expected here)"
      ;;
  esac
  sleep 1
  # The attempt reached the panel's inbound with alice's email —
  # this is the proof the request (and its uplink bytes) went
  # through the tunnel, whatever curl reported.
  ACCEPTED=$(grep -c "accepted tcp:example.com:80 email: $UUID" "$DATA/xray/xray.log" || true)
  [ "$ACCEPTED" -ge 1 ] && break
done
[ "$ACCEPTED" -ge 1 ] || fail "panel xray log shows no accepted connection for alice after 5 attempts"
echo "panel xray accepted a connection for alice's uuid (uplink traffic generated)"

step "8. 采集器：流量接口露出增长（用户 + 入站 + 列表列）"
# The collector polls every 5s; the first poll only seeds baselines,
# so allow up to 60s for the delta to land.
for i in $(seq 1 60); do
  TOTAL=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/users/2/traffic" \
    | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["window_up_bytes"]+d["window_down_bytes"])')
  [ "$TOTAL" -gt 0 ] && break
  sleep 1
done
[ "$TOTAL" -gt 0 ] || fail "user traffic still 0 after 60s (collector did not record the handshake traffic)"
echo "user traffic window total: $TOTAL bytes after ~${i}s"
# Billing (ADR-025): the plan's direction rate is 2 and the node rate
# is 1, so the billed window total must be exactly 2x the raw total —
# folded once per recorded increment, at record time.
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/users/2/traffic" | python3 -c '
import sys, json
d = json.load(sys.stdin)
raw = d["window_up_bytes"] + d["window_down_bytes"]
billed = d["window_billed_bytes"]
today_billed = d["today_billed_bytes"]
assert billed == 2 * raw, (billed, raw)
assert today_billed == 2 * (d["today_up_bytes"] + d["today_down_bytes"]), d
print("billed traffic: window", billed, "bytes = 2x raw", raw, "(direction 2, node 1)")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/users" | python3 -c '
import sys, json
u = [x for x in json.load(sys.stdin) if x["username"] == "alice"][0]
assert u["traffic_30d_bytes"] > 0, u
print("user list 30d (billed):", u["traffic_30d_bytes"], "bytes")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/traffic" | python3 -c '
import sys, json
d = json.load(sys.stdin)
t = d["total_up_bytes"] + d["total_down_bytes"]
today = d["today_up_bytes"] + d["today_down_bytes"]
assert t > 0 and today > 0, d
assert d["total_days"] == 90, d
print(f"inbound traffic: today {today} bytes, total(90d) {t} bytes")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c '
import sys, json
d = json.load(sys.stdin)[0]
assert d["traffic_today_bytes"] > 0 and d["traffic_total_bytes"] > 0, d
print("inbound list column: today", d["traffic_today_bytes"], "bytes")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/users" | python3 -c '
import sys, json
u = [x for x in json.load(sys.stdin) if x["username"] == "alice"][0]
assert u["traffic_30d_bytes"] > 0, u
print("user list column: alice 30d", u["traffic_30d_bytes"], "bytes")'

step "9. 扫描器：真实流量触发超限 → 期望配置剔除用户、订阅变空"
# The scanner runs every 5s and re-applies on over-limit; allow 90s.
for i in $(seq 1 90); do
  OVER=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/users/2/traffic" \
    | python3 -c 'import sys,json;print(json.load(sys.stdin)["over_limit"])')
  [ "$OVER" = "True" ] && break
  sleep 1
done
[ "$OVER" = "True" ] || fail "over_limit still false after 90s (quota 30 bytes, traffic $TOTAL bytes)"
echo "over_limit=true after ~${i}s (quota 30 bytes, used $TOTAL bytes)"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/desired-after.json"
python3 - "$E2E/desired-after.json" "$UUID" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
# After the cut the desired config is the empty config (no inbounds
# at all — the over-limit user was the only client), or the inbound
# with zero clients. Either way the uuid must be gone.
ids = [x["id"] for i in c["inbounds"] for x in i["settings"]["clients"]]
assert sys.argv[2] not in ids, ids
print("desired config no longer contains the over-limit user")
EOF
curl -fsS "$BASE/sub/$TOKEN?client=links" | grep -q "vless://" && fail "subscription still has a vless link after the over-limit cut"
echo "subscription is empty after the over-limit cut"
grep -q "over_limit=1" "$E2E/master.log" || fail "no over_limit=1 scanner summary in master.log"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/audit-logs?action=user.over_limit" | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["total"] >= 1 and d["logs"][0]["action"] == "user.over_limit", d
print("audit: user.over_limit recorded for", d["logs"][0]["target"])'
echo "scanner summary + audit row confirm the over-limit cut"

step "10. 计费 API（ADR-025）：节点倍率 PATCH 不 bump 版本、非法方向倍率 400、重置流量清零计费"
# Node rate is billing metadata: changing it must not bump
# config_version or disturb the synced state.
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c '
import sys, json
d = json.load(sys.stdin)[0]
assert d["billing_multiplier"] == 1, d
assert d["config_version"] >= 1, d
print("inbound billing_multiplier before:", d["billing_multiplier"], "config_version:", d["config_version"])'
VER_BEFORE=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["config_version"])')
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/inbounds/1" \
  -H 'Content-Type: application/json' -d '{"billing_multiplier":2.5}' | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["billing_multiplier"] == 2.5, d
print("inbound billing_multiplier patched to 2.5")'
VER_AFTER=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["config_version"])')
[ "$VER_BEFORE" = "$VER_AFTER" ] || fail "billing PATCH bumped config_version ($VER_BEFORE -> $VER_AFTER)"
echo "billing PATCH did not bump config_version ($VER_AFTER)"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/plans/1" \
  -H 'Content-Type: application/json' -d '{"direction_multiplier":3}')
[ "$CODE" = "400" ] || fail "PATCH plan direction 3: HTTP $CODE, want 400"
echo "illegal direction_multiplier 3 rejected (400)"
# Reset traffic: alice's billed usage drops to 0, expiry untouched.
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/reset-traffic" \
  -H 'Content-Type: application/json' -d '{}' | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["deleted_rows"] >= 1, d
print("reset-traffic deleted", d["deleted_rows"], "rows")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/users/2/traffic" | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["window_billed_bytes"] == 0 and d["over_limit"] is False, d
print("after reset: window billed 0, over_limit false")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/audit-logs?action=user.traffic_reset" | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["total"] >= 1 and d["logs"][0]["action"] == "user.traffic_reset", d
print("audit: user.traffic_reset recorded for", d["logs"][0]["target"])'

step "11. 到期降级（ADR-025）：到期切降级套餐、宽限期内续费恢复原套餐"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"体验版","traffic_limit_bytes":1073741824,"duration_days":7}' -o "$E2E/plan2.json"
PLAN2=$(python3 -c 'import json;print(json.load(open("'$E2E'/plan2.json"))["id"])')
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"bob","password":"BobPass1234","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}' -o "$E2E/bob.json"
BOB=$(python3 -c 'import json;print(json.load(open("'$E2E'/bob.json"))["id"])')
echo "fallback plan id $PLAN2, bob id $BOB"
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/plans/1" \
  -H 'Content-Type: application/json' -d "{\"fallback_plan_id\":$PLAN2,\"grace_days\":7}" > /dev/null
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/users/$BOB" \
  -H 'Content-Type: application/json' -d '{"expires_at":"2020-01-01T00:00:00Z"}' > /dev/null
# The scanner runs every 5s: bob must downgrade, not expire.
DOWNGRADED=0
for i in $(seq 1 60); do
  DOWNGRADED=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/users" | python3 -c "
import sys, json
u = [x for x in json.load(sys.stdin) if x['username'] == 'bob'][0]
print(1 if (u['plan_id'] == $PLAN2 and u.get('original_plan_id') == 1 and u['status'] == 'active') else 0)")
  [ "$DOWNGRADED" = "1" ] && break
  sleep 1
done
[ "$DOWNGRADED" = "1" ] || fail "bob did not downgrade within 60s (scanner interval 5s)"
echo "bob downgraded to plan $PLAN2, original_plan_id=1, status active after ~${i}s"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/audit-logs?action=user.downgraded" | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["total"] >= 1 and d["logs"][0]["target"] == "bob", d
print("audit: user.downgraded recorded for bob")'
# Renewal inside the grace period restores the original plan.
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/users/$BOB" \
  -H 'Content-Type: application/json' -d '{"expires_at":"2031-01-01T00:00:00Z"}' | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["plan_id"] == 1 and d.get("original_plan_id") is None, d
assert d["traffic_limit_bytes"] == 107374182400, d
print("renewal restored bob to plan 1 with the original quota")'

echo
echo "ALL E2E-TRAFFIC CHECKS PASSED"
