#!/usr/bin/env bash
# 启明 Qiming v0.2 P2 — WARP 出站端到端实测（临时环境，用完清理）
# 链路：简易创建 VLESS+REALITY 入站 → 给用户开通 client → 自动下发 synced
#      → 向本地 mock WARP API 注册账号 → 出站行 kind=warp 生成
#      → 建域名规则指向 WARP 出站 → 等待下发 → live 配置含 wireguard 出站
#      → `xray -test` 通过 → 规则测试接口返回 WARP 出站 → 删规则删 WARP →
#      live 配置恢复无 wireguard。
# 用法：./scripts/e2e-warp.sh
# 临时端口：面板 12997 / 入站 24457 / mock WARP API 12998。
# 临时数据目录 /tmp/qiming-e2e-warp。
#
# 注意：mock 返回的 endpoint 是 127.0.0.1:2408（无监听），所以本脚本验证的是
# 注册 → 出站 → 路由 → 下发 → 配置合法的整条链，不是真实 Cloudflare 隧道。
# mock 默认返回对象形态 endpoint，第 11 步重启为字符串形态
# （真实 API 的形态，2026-12-06 修复）再注册一次作回归。
# 真实隧道需要在真机上注册（Cloudflare 客户端 API + UDP 到
# engage.cloudflareclient.com:2408），沙箱既无该出口也无稳定注册往返——
# 详见 docs/adr/ADR-018.md。探针只拨入站端口本身，与 e2e-local.sh 第 10 步
# 的沙箱 finalRules 限制无关。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-warp
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12997
MOCK_PORT=12998
INBOUND_PORT=24457
GO=$HOME/workspace/.tools/go/bin/go
# The e2e admin password is generated per run, so no credential
# literal lives in this script.
ADMIN_PW="e2e-warp-$(date +%s)"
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

step "1. 编译 qiming（含 WARP 卡片前端）"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
(cd web && npm run build >/dev/null) || fail "frontend build failed"
grep -q "注册 WARP" web/dist/assets/*.js || fail "warp card not in the built frontend bundle"
grep -q "Telegram" web/dist/assets/*.js || fail "telegram page not in the built frontend bundle"
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 启动 mock WARP API（端口 $MOCK_PORT）"
: > "$E2E/mock.log"
python3 "$ROOT/scripts/mock-warp-api.py" "$MOCK_PORT" "$E2E/mock.log" >"$E2E/mock.out" 2>&1 &
MOCK_PID=$!
sleep 1
curl -fsS -X POST "http://127.0.0.1:$MOCK_PORT/v0a123/reg" -H 'Content-Type: application/json' \
  -d '{"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","install_id":"00000000-0000-4000-8000-000000000000"}' \
  -o /dev/null || fail "mock warp api did not come up"
echo "mock warp api up (pid $MOCK_PID)"

step "3. 启动临时 qiming（端口 12997，WARP API 指向 mock）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD="$ADMIN_PW" \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
QIMING_WARP_API_BASE="http://127.0.0.1:$MOCK_PORT" \
"$BIN/qiming" -addr :12997 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID 2>/dev/null || true; kill $MOCK_PID 2>/dev/null || true; pkill -f "qiming-e2e-warp/data/xray" 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"

step "4. 登录 → 套餐 → 用户 alice"
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"'"$ADMIN_PW"'"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z"}' | python3 -m json.tool

step "5. 简易创建 VLESS+REALITY 入站（端口 $INBOUND_PORT），给 alice 开通 client"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"port\":$INBOUND_PORT,\"dest\":\"www.microsoft.com\"}" -o "$E2E/created.json"
python3 - "$E2E/created.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
ib = d["inbound"]
assert ib["protocol"] == "vless" and ib["port"] == 24457, (ib["protocol"], ib["port"])
print("vless simple create ok, inbound id:", ib["id"])
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}' -o "$E2E/client.json"
python3 -c 'import json;print("alice uuid:", json.load(open("'$E2E'/client.json"))["uuid"])'

step "6. 等待自动下发 synced，Xray 监听入站端口"
wait_status synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray not listening on $INBOUND_PORT after auto-apply"
echo "panel xray listening on $INBOUND_PORT"

step "7. 注册 WARP：账号 + kind=warp 出站行生成，私钥永不回显"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/warp/register" \
  -H 'Content-Type: application/json' -d '{}' -o "$E2E/warp.json"
python3 - "$E2E/warp.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
raw = open(sys.argv[1]).read()
assert "private_key" not in raw and "client_id" not in raw, "warp status leaks secrets"
assert d["account"]["endpoint"] == "127.0.0.1:2408", d["account"]
assert d["account"]["ipv4"] == "172.16.0.2", d["account"]
assert d["outbound_id"], d
print("warp registered, outbound id:", d["outbound_id"])
EOF
WARP_OUTBOUND=$(python3 -c 'import json;print(json.load(open("'$E2E'/warp.json"))["outbound_id"])')
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers/1/outbounds" -o "$E2E/outbounds.json"
python3 - "$E2E/outbounds.json" <<'EOF'
import json, sys
obs = json.load(open(sys.argv[1]))
assert len(obs) == 1 and obs[0]["kind"] == "warp" and obs[0]["name"] == "WARP", obs
s = json.loads(obs[0]["settings"])
assert s["endpoint"] == "127.0.0.1:2408" and s["mtu"] == 1280 and s["reserved"], s
print("warp outbound row ok:", obs[0]["id"])
EOF
# mock 收到了注册请求（key + install_id 齐全）。
python3 - "$E2E/mock.log" <<'EOF'
import json, sys
reqs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
regs = [r for r in reqs if r["path"].endswith("/reg")]
assert regs and regs[0]["body"].get("key") and regs[0]["body"].get("install_id"), reqs
print("mock saw registration:", regs[0]["path"])
EOF

step "8. 手动建 warp 出站 / 改 warp 设置 / 直删 warp 行 → 均被拒绝"
code=$(curl -sS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/outbounds" \
  -H 'Content-Type: application/json' -d '{"name":"manual","kind":"warp","settings":{}}' -o /dev/null -w "%{http_code}")
[ "$code" = "400" ] || fail "manual warp create returned $code, want 400"
code=$(curl -sS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/outbounds/$WARP_OUTBOUND" \
  -H 'Content-Type: application/json' -d '{"settings":{}}' -o /dev/null -w "%{http_code}")
[ "$code" = "400" ] || fail "patch warp settings returned $code, want 400"
code=$(curl -sS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/outbounds/$WARP_OUTBOUND" \
  -o /dev/null -w "%{http_code}")
[ "$code" = "409" ] || fail "delete warp row directly returned $code, want 409"
code=$(curl -sS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/warp/register" \
  -H 'Content-Type: application/json' -d '{}' -o /dev/null -w "%{http_code}")
[ "$code" = "409" ] || fail "second warp register returned $code, want 409"
echo "warp guards ok (400/400/409/409)"

step "9. 域名规则指向 WARP 出站 → 下发 → live 配置含 wireguard 出站"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/rules" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"via warp\",\"kind\":\"domain\",\"match_text\":\"example.org\",\"target_kind\":\"outbound\",\"target_outbound_id\":$WARP_OUTBOUND}" \
  -o "$E2E/rule.json"
RULE_ID=$(python3 -c 'import json;print(json.load(open("'$E2E'/rule.json"))["id"])')
wait_status synced 60 || fail "auto-apply after warp rule did not reach synced"
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
outs = {o.get("tag"): o for o in cfg["outbounds"]}
warp = [o for o in cfg["outbounds"] if o.get("protocol") == "wireguard"]
assert len(warp) == 1, cfg["outbounds"]
w = warp[0]
assert w["settings"]["peers"][0]["endpoint"] == "127.0.0.1:2408", w
assert w["settings"]["peers"][0]["allowedIPs"] == ["0.0.0.0/0", "::/0"], w
assert "workers" not in w["settings"], w
rules = cfg["routing"]["rules"]
assert any(r.get("outboundTag") == w["tag"] and "example.org" in str(r.get("domain")) for r in rules), rules
print("live config: wireguard outbound", w["tag"], "with warp rule")
EOF
"$XRAY" -test -config "$DATA/xray/config.json" || fail "xray -test failed on live config with warp"
echo "xray -test passed on live config"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/test" \
  -H 'Content-Type: application/json' -d '{"domain":"example.org"}' -o "$E2E/test.json"
python3 - "$E2E/test.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["source"] == "rule" and d["outbound_tag"].startswith("qm-out-"), d
print("route test ->", d["outbound_tag"], "(rule)")
EOF
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray stopped listening after warp apply"

step "10. 删 WARP（被引用时 409）→ 删规则 → 删 WARP → live 配置恢复"
code=$(curl -sS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/servers/1/warp" -o /dev/null -w "%{http_code}")
[ "$code" = "409" ] || fail "delete referenced warp returned $code, want 409"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/routing/rules/$RULE_ID" -o /dev/null -w "%{http_code}"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/servers/1/warp" -o /dev/null -w "%{http_code}"
code=$(curl -sS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers/1/warp" -o /dev/null -w "%{http_code}")
[ "$code" = "404" ] || fail "warp status after delete returned $code, want 404"
wait_status synced 60 || fail "auto-apply after warp delete did not reach synced"
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
assert not [o for o in cfg["outbounds"] if o.get("protocol") == "wireguard"], cfg["outbounds"]
print("live config: wireguard outbound gone")
EOF
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray stopped listening after warp cleanup"

step "11. 字符串 endpoint 形态（真实 Cloudflare 响应）回归：重启 mock 为 string 模式再注册"
kill $MOCK_PID 2>/dev/null || true
sleep 0.5
: > "$E2E/mock.log"
python3 "$ROOT/scripts/mock-warp-api.py" "$MOCK_PORT" "$E2E/mock.log" string >"$E2E/mock-string.out" 2>&1 &
MOCK_PID=$!
sleep 1
curl -fsS -X POST "http://127.0.0.1:$MOCK_PORT/v0a123/reg" -H 'Content-Type: application/json' \
  -d '{"key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","install_id":"00000000-0000-4000-8000-000000000000"}' \
  -o /dev/null || fail "string-mode mock warp api did not come up"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/warp/register" \
  -H 'Content-Type: application/json' -d '{}' -o "$E2E/warp-string.json"
python3 - "$E2E/warp-string.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["account"]["endpoint"] == "127.0.0.1:2408", d["account"]
assert d["outbound_id"], d
print("string-endpoint warp registered, outbound id:", d["outbound_id"])
EOF
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers/1/outbounds" -o "$E2E/outbounds-string.json"
python3 - "$E2E/outbounds-string.json" <<'EOF'
import json, sys
obs = json.load(open(sys.argv[1]))
assert len(obs) == 1 and obs[0]["kind"] == "warp", obs
s = json.loads(obs[0]["settings"])
assert s["endpoint"] == "127.0.0.1:2408", s
print("string-endpoint warp outbound row ok")
EOF
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/servers/1/warp" -o /dev/null -w "%{http_code}"
code=$(curl -sS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/servers/1/warp" -o /dev/null -w "%{http_code}")
[ "$code" = "404" ] || fail "warp status after string-mode delete returned $code, want 404"
wait_status synced 60 || fail "auto-apply after string-mode warp delete did not reach synced"
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
assert not [o for o in cfg["outbounds"] if o.get("protocol") == "wireguard"], cfg["outbounds"]
print("live config: wireguard outbound gone after string-mode cleanup")
EOF
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray stopped listening after string-mode warp cleanup"

echo
echo "ALL WARP E2E STEPS PASSED"
