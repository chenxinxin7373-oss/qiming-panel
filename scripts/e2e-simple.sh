#!/usr/bin/env bash
# 启明 Qiming v0.2 — 简易模式入站端到端实测（临时环境，用完清理）
# 链路：密钥对接口 → 端口预检 → 简易创建（只给域名，不写 JSON、不跑命令）
#      → 自动下发 synced → 节点链接 → 延迟探测 → 简易编辑（换域名不换密钥）
# 用法：./scripts/e2e-simple.sh
# 临时端口 12999（面板）/ 24443（入站）/ 18081（探测目标），临时数据目录 /tmp/qiming-e2e-simple。
# 只验证到“下发 synced + 端口监听”，不做真实客户端握手——握手是
# e2e-local.sh 第 10 步的事，沙箱里因 finalRules 限制走不通（已知问题）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-simple
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12999
INBOUND_PORT=24443
GO=$HOME/workspace/.tools/go/bin/go
XRAY=$ROOT/.tools/xray/xray

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# wait_status <want> [timeout_seconds]: poll the inbound list until
# sync_status is <want>.
wait_status() {
  local want="$1" timeout="${2:-60}" i=0 got
  for i in $(seq 1 "$timeout"); do
    got=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" 2>/dev/null \
      | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["sync_status"])')
    [ "$got" = "$want" ] && { echo "sync_status=$got after ~${i}s"; return 0; }
    sleep 1
  done
  echo "sync_status stayed $got, want $want" >&2
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds"
  return 1
}

rm -rf "$E2E"; mkdir -p "$BIN" "$DATA"
cd "$ROOT"

step "1. 编译 qiming"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 启动临时 qiming（端口 12999，临时数据目录）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
"$BIN/qiming" -addr :12999 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID 2>/dev/null || true; kill ${HTTP_PID:-} 2>/dev/null || true; pkill -f "qiming-e2e-simple/data/xray" 2>/dev/null || true; true' EXIT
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

step "4. 密钥对接口：POST /reality/keypair 返回可用密钥 + shortId"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/reality/keypair" \
  -H 'Content-Type: application/json' -d '{}' -o "$E2E/keypair.json"
python3 - "$E2E/keypair.json" <<'EOF'
import json, re, sys
k = json.load(open(sys.argv[1]))
assert re.fullmatch(r"[A-Za-z0-9_-]{43}", k["private_key"]), k
assert re.fullmatch(r"[A-Za-z0-9_-]{43}", k["public_key"]), k
assert re.fullmatch(r"[0-9a-f]{8}", k["short_id"]), k
assert k["private_key"] != k["public_key"]
print("keypair ok: 43-char keys, 8-hex short_id")
EOF

step "5. 端口预检：$INBOUND_PORT 空闲"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/port-check?server_id=1&port=$INBOUND_PORT" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["in_use"] is False and d["suggested_port"]==24443, d;print("port-check:", d)'

step "6. 简易创建：只给域名和端口，不写 JSON、不跑命令"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"port\":$INBOUND_PORT,\"dest\":\"www.microsoft.com\"}" -o "$E2E/created.json"
python3 - "$E2E/created.json" <<'EOF'
import json, re, sys
d = json.load(open(sys.argv[1]))
ib = d["inbound"]
assert ib["port"] == 24443 and ib["protocol"] == "vless", ib
assert ib["settings"] == '{"clients":[],"decryption":"none"}', ib["settings"]
s = json.loads(ib["stream_settings"])["realitySettings"]
assert s["dest"] == "www.microsoft.com:443" and s["serverNames"] == ["www.microsoft.com"], s
assert re.fullmatch(r"[A-Za-z0-9_-]{43}", s["privateKey"]), "privateKey shape"
assert re.fullmatch(r"[A-Za-z0-9_-]{43}", s["publicKey"]), "publicKey shape"
assert re.fullmatch(r"[0-9a-f]{8}", s["shortId"]), "shortId shape"
assert s["fingerprint"] == "chrome", s
assert d["node"]["name"] == "启明-24443", d["node"]
print("simple create ok: keys + shortId auto-generated, dest normalized, fingerprint chrome")
EOF

step "7. 端口预检：$INBOUND_PORT 已占用，给出建议端口"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/port-check?server_id=1&port=$INBOUND_PORT" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["in_use"] is True and d["suggested_port"]>0 and d["suggested_port"]!=24443, d;print("port-check:", d)'

step "8. 开通 client → 节点链接、列表客户端数"
CLIENT=$(curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}')
UUID=$(echo "$CLIENT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["uuid"])')
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/link" -o "$E2E/link.json"
python3 - "$E2E/link.json" "$UUID" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["client_count"] == 1, d
assert d["link"].startswith("vless://" + sys.argv[2] + "@127.0.0.1:24443"), d["link"]
assert "sni=www.microsoft.com" in d["link"], d["link"]
print("link ok:", d["link"][:80] + "...")
EOF
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=1" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d[0]["client_count"]==1, d;print("list client_count=1")'

step "9. 延迟探测：本地监听目标可达"
python3 -m http.server 18081 --bind 127.0.0.1 --directory "$E2E" >/dev/null 2>&1 &
HTTP_PID=$!
sleep 1
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/reality/probe" \
  -H 'Content-Type: application/json' -d '{"hosts":["127.0.0.1:18081","127.0.0.1:18082"]}' \
  | python3 -c 'import sys,json;r=json.load(sys.stdin)["results"];assert r[0]["ok"] and r[0]["latency_ms"]>=0, r;assert not r[1]["ok"], r;print("probe:", r)'

step "10. 等待自动下发 synced，Xray 监听 $INBOUND_PORT，ping 正常"
wait_status synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray not listening on $INBOUND_PORT after auto-apply"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/1/ping" \
  -H 'Content-Type: application/json' -d '{}' \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);assert d["ok"] and d["latency_ms"]>=0, d;print("ping:", d)'

step "11. 期望配置 xray -test，核对 shortIds 与合并的 client"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/desired.json"
python3 - "$E2E/desired.json" "$E2E/desired-raw.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
json.dump(d["config"], open(sys.argv[2], "w"))
print("config_version:", d["config_version"])
EOF
"$XRAY" -test -config "$E2E/desired-raw.json" 2>&1 | tail -1
grep -q '"shortIds"' "$E2E/desired-raw.json" || fail "desired config lacks shortIds"
python3 - "$E2E/desired-raw.json" "$UUID" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
clients = c["inbounds"][0]["settings"]["clients"]
assert [x["id"] for x in clients] == [sys.argv[2]], clients
print("desired config has the granted client merged")
EOF

step "12. 简易编辑：换域名不换密钥（PATCH 同专家接口，服务端重校验）"
python3 - "$E2E/created.json" > "$E2E/patch.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
s = json.loads(d["inbound"]["stream_settings"])
r = s["realitySettings"]
r["dest"] = "dl.google.com:443"
r["serverNames"] = ["dl.google.com"]
print(json.dumps({"stream_settings": s, "settings": {"clients": [], "decryption": "none"}}))
EOF
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/inbounds/1" \
  -H 'Content-Type: application/json' -d @"$E2E/patch.json" | python3 -m json.tool
wait_status synced 60 || fail "re-apply after simple edit did not reach synced"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds/1/desired-config" -o "$E2E/desired2.json"
python3 - "$E2E/created.json" "$E2E/desired2.json" <<'EOF'
import json, sys
old = json.loads(json.load(open(sys.argv[1]))["inbound"]["stream_settings"])["realitySettings"]
new = json.load(open(sys.argv[2]))["config"]["inbounds"][0]["streamSettings"]["realitySettings"]
assert new["dest"] == "dl.google.com:443" and new["serverNames"] == ["dl.google.com"], new
assert new["privateKey"] == old["privateKey"] and new["publicKey"] == old["publicKey"], "keys changed on edit!"
assert new["shortId"] == old["shortId"], "shortId changed on edit!"
print("simple edit ok: dest changed, keypair + shortId preserved")
EOF

step "13. 专家模式回归：坏 JSON 仍 400 且不落库"
code=$(curl -sS -o /dev/null -w '%{http_code}' -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds" \
  -H 'Content-Type: application/json' \
  -d '{"server_id":1,"protocol":"vless","port":24444,"settings":{},"stream_settings":{"network":"tcp","security":"reality","realitySettings":{"dest":"www.example.com:443","serverNames":["www.example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"a1b2c3d4"}}}')
[ "$code" = "400" ] || fail "expert bad config: got $code, want 400"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?server_id=1" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);assert len(d)==1, d;print("expert regression ok: invalid inbound not persisted")'

echo
echo "E2E-SIMPLE OK: 简易模式全流程通过（创建→下发→链接→探测→编辑不换密钥）"
