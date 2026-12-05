#!/usr/bin/env bash
# 启明 Qiming v0.2 P2 — 路由 / 出站 / 转发链端到端实测（临时环境，用完清理）
# 链路：简易创建 VLESS+REALITY 入站 → 给用户开通 client → 自动下发 synced
#      → 建 Trojan 远端出站 → 建域名规则（黑名单）+ 域名规则（走出站）
#      → 等待下发 → live 配置含 routing.rules 与自定义出站 → 规则测试接口
#      返回预期出站 → desired-config 含规则 → 设转发链（链规则排第一、
#      测试接口报 chain）→ 删链删规则 → live 配置恢复无 routing、测试回
#      默认直连。
# 用法：./scripts/e2e-routing.sh
# 临时端口：面板 12999 / 入站 24455。
# 临时数据目录 /tmp/qiming-e2e-routing。
#
# 注意：出站指向的远端（203.0.113.10）是 TEST-NET 地址，Xray 只在
# `xray -test` 时校验结构、从不拨号，所以本脚本不需要真实远端；
# 规则测试接口同样是纯演算、不发流量。探针只拨入站端口本身，与
# e2e-local.sh 第 10 步的沙箱 finalRules 限制无关。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-routing
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12999
INBOUND_PORT=24455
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

step "1. 编译 qiming（含路由/出站页前端）"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
(cd web && npm run build >/dev/null) || fail "frontend build failed"
grep -q "路由规则" web/dist/assets/*.js || fail "routing page not in the built frontend bundle"
grep -q "出站管理" web/dist/assets/*.js || fail "outbounds page not in the built frontend bundle"
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 启动临时 qiming（端口 12999）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='test-only-e2e-routing' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
"$BIN/qiming" -addr :12999 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID 2>/dev/null || true; pkill -f "qiming-e2e-routing/data/xray" 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"

step "3. 登录 → 套餐 → 用户 alice"
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"test-only-e2e-routing"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z"}' | python3 -m json.tool

step "4. 简易创建 VLESS+REALITY 入站（端口 $INBOUND_PORT），给 alice 开通 client"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"port\":$INBOUND_PORT,\"dest\":\"www.microsoft.com\"}" -o "$E2E/created.json"
python3 - "$E2E/created.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
ib = d["inbound"]
assert ib["protocol"] == "vless" and ib["port"] == 24455, (ib["protocol"], ib["port"])
print("vless simple create ok, inbound id:", ib["id"])
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}' -o "$E2E/client.json"
python3 -c 'import json;print("alice uuid:", json.load(open("'$E2E'/client.json"))["uuid"])'

step "5. 等待自动下发 synced，Xray 监听入站端口"
wait_status synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray not listening on $INBOUND_PORT after auto-apply"
echo "panel xray listening on $INBOUND_PORT"

step "6. 建 Trojan 远端出站 + 两条域名规则（黑名单 / 走出站）"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/outbounds" \
  -H 'Content-Type: application/json' \
  -d '{"name":"relay-1","kind":"trojan","settings":{"address":"203.0.113.10","port":443,"password":"test-only-password","security":"tls","serverName":"example.com"}}' \
  -o "$E2E/outbound.json"
python3 - "$E2E/outbound.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["kind"] == "trojan" and d["name"] == "relay-1", d
print("outbound id:", d["id"])
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/rules" \
  -H 'Content-Type: application/json' \
  -d '{"name":"block ads","kind":"domain","match_text":"domain:ads.example.com","target_kind":"blackhole"}' -o "$E2E/rule1.json"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/rules" \
  -H 'Content-Type: application/json' \
  -d '{"name":"via relay","kind":"domain","match_text":"example.org","target_kind":"outbound","target_outbound_id":1}' -o "$E2E/rule2.json"
python3 - "$E2E/rule1.json" "$E2E/rule2.json" <<'EOF'
import json, sys
r1, r2 = (json.load(open(p)) for p in sys.argv[1:])
assert r1["sort"] == 1 and r2["sort"] == 2, (r1["sort"], r2["sort"])
assert r1["target_kind"] == "blackhole" and r2["target_outbound_id"] == 1, (r1, r2)
print("rules created:", r1["id"], r2["id"])
EOF

step "7. 规则改动触发重下发：等 synced，live 配置含规则与出站"
wait_status synced 60 || fail "auto-apply after rule create did not reach synced"
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
rules = cfg["routing"]["rules"]
tags = [o.get("tag") for o in cfg["outbounds"]]
assert tags[0] == "freedom", tags
assert "qm-out-1" in tags and "blackhole" in tags and "api" in tags, tags
assert rules[0]["domain"] == ["domain:ads.example.com"] and rules[0]["outboundTag"] == "blackhole", rules[0]
assert rules[1]["domain"] == ["example.org"] and rules[1]["outboundTag"] == "qm-out-1", rules[1]
assert rules[-1]["outboundTag"] == "api", rules[-1]
print("live config: freedom first, qm-out-1 + blackhole present, user rules first, stats rule last")
EOF
"$XRAY" -test -config "$DATA/xray/config.json" 2>&1 | tail -1

step "8. desired-config 含规则 + 规则测试接口返回预期出站"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/desired.json"
python3 - "$E2E/desired.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
rules = d["config"]["routing"]["rules"]
assert len(rules) == 2 and rules[0]["outboundTag"] == "blackhole", rules
print("desired-config carries", len(rules), "user rules")
EOF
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
test_route '{"domain":"mail.ads.example.com"}' blackhole rule
test_route '{"domain":"example.org"}' qm-out-1 rule
test_route '{"domain":"other.example"}' freedom default

step "9. 转发链：入站 1 → 出站 relay-1，链规则排第一，测试报 chain"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/1/chain" \
  -H 'Content-Type: application/json' \
  -d '{"target_kind":"outbound","target_outbound_id":1}' -o "$E2E/chain.json"
python3 - "$E2E/chain.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["inbound_id"] == 1 and d["target_kind"] == "outbound", d
print("chain set:", d)
EOF
wait_status synced 60 || fail "auto-apply after chain set did not reach synced"
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
rules = cfg["routing"]["rules"]
assert rules[0]["inboundTag"] == ["qiming-1"] and rules[0]["outboundTag"] == "qm-out-1", rules[0]
print("live config: chain rule first")
EOF
test_route '{"inbound_id":1,"domain":"anything.example"}' qm-out-1 chain

step "10. 删链删规则 → 恢复：live 配置无 routing、测试回默认直连"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/inbounds/1/chain" -o /dev/null -w "%{http_code}\n"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/routing/rules/1" -o /dev/null -w "%{http_code}\n"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/routing/rules/2" -o /dev/null -w "%{http_code}\n"
wait_status synced 60 || fail "auto-apply after rule delete did not reach synced"
python3 - "$DATA/xray/config.json" <<'EOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
assert "routing" not in cfg or all(
    r["outboundTag"] == "api" for r in cfg.get("routing", {}).get("rules", [])), cfg.get("routing")
assert [o.get("tag") for o in cfg["outbounds"]] == ["freedom", "api"] or \
    [o["protocol"] for o in cfg["outbounds"]] == ["freedom", "blackhole"], cfg["outbounds"]
print("live config: user routing gone, only freedom (+ stats api) left")
EOF
test_route '{"domain":"example.org"}' freedom default
test_route '{"domain":"mail.ads.example.com"}' freedom default
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray stopped listening on $INBOUND_PORT after cleanup"

step "11. 出站仍被规则引用时删出站 → 409（先删规则才能删出站）"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/servers/1/routing/rules" \
  -H 'Content-Type: application/json' \
  -d '{"kind":"domain","match_text":"example.org","target_kind":"outbound","target_outbound_id":1}' -o "$E2E/rule3.json"
code=$(curl -sS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/outbounds/1" -o /dev/null -w "%{http_code}")
[ "$code" = "409" ] || fail "delete referenced outbound returned $code, want 409"
echo "referenced outbound delete correctly refused (409)"
RULE3=$(python3 -c 'import json;print(json.load(open("'$E2E'/rule3.json"))["id"])')
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/routing/rules/$RULE3" -o /dev/null -w "%{http_code}\n"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/outbounds/1" -o /dev/null -w "%{http_code}\n"
wait_status synced 60 || fail "final auto-apply did not reach synced"

echo
echo "ALL ROUTING E2E STEPS PASSED"
