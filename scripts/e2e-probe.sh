#!/usr/bin/env bash
# 启明 Qiming v0.2 — 探针页 + 节点分组端到端实测（临时环境，用完清理）
# 链路：简易创建 VLESS+REALITY 入站（分组 hk）→ 给用户开通 client →
#      自动下发 synced（Xray 监听入站端口）→ 探针页接口露出延迟与
#      在线状态 → 手动立即探测 → 探测历史 → 分组筛选 / 改分组
#      （改分组不 bump 版本、不触发下发）→ 停用入站后探针跳过它。
# ADR-022 覆盖：本机服务器行 xray_running 取 live 值（Xray 运行中
#      为 true）、服务器延迟是真实回环拨测（不再是 -1）、主机指标
#      （CPU/内存/磁盘）随心跳快照进历史。
# 用法：./scripts/e2e-probe.sh
# 临时端口：面板 12998 / 入站 24454。
# 临时数据目录 /tmp/qiming-e2e-probe。
#
# 注意：探针拨的是入站端口本身（TCP dial），不需要经隧道取页，
# 所以本脚本不受 e2e-local.sh 第 10 步的沙箱 finalRules 限制。
# 历史保留（24h / 每目标 100 条）由单元测试 TestProbeRetention
# 覆盖（需要写 25 小时前的旧行，API 测不到），这里只断言历史
# 接口返回行、且手动探测后行数增长。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
E2E=/tmp/qiming-e2e-probe
BIN=$E2E/bin
DATA=$E2E/data
BASE=http://127.0.0.1:12998
INBOUND_PORT=24454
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

step "1. 编译 qiming（含探针页前端）"
export PATH=$HOME/workspace/.tools/go/bin:$PATH
(cd web && npm run build >/dev/null) || fail "frontend build failed"
grep -q "探针监控" web/dist/assets/*.js || fail "probe page not in the built frontend bundle"
CGO_ENABLED=1 "$GO" build -o "$BIN/qiming" ./cmd/master
"$XRAY" version

step "2. 启动临时 qiming（端口 12998，探测间隔 5s）"
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='AdminPass123' \
QIMING_SERVER_ADDRESS=127.0.0.1 QIMING_XRAY_BIN="$XRAY" \
QIMING_PROBE_INTERVAL=5s \
"$BIN/qiming" -addr :12998 -data-dir "$DATA" >"$E2E/master.log" 2>&1 &
MASTER_PID=$!
# NOTE: every command here must end with `|| true` (see e2e-local.sh):
# under `set -e` a single failing `kill` aborts the rest of the trap.
trap 'kill $MASTER_PID 2>/dev/null || true; pkill -f "qiming-e2e-probe/data/xray" 2>/dev/null || true; true' EXIT
for i in $(seq 1 30); do
  curl -fsS -o /dev/null "$BASE/api/v1/health" 2>/dev/null && break
  sleep 0.5
done
curl -fsS "$BASE/api/v1/health" || fail "master did not come up"
echo "master up (pid $MASTER_PID)"

step "3. 登录 → 套餐 → 用户 alice"
curl -fsS -c "$E2E/cookies.txt" -X POST "$BASE/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/plans" \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}' | python3 -m json.tool
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z"}' | python3 -m json.tool

step "4. 简易创建 VLESS+REALITY 入站（端口 $INBOUND_PORT，分组 hk），给 alice 开通 client"
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/inbounds/simple" \
  -H 'Content-Type: application/json' \
  -d "{\"port\":$INBOUND_PORT,\"dest\":\"www.microsoft.com\",\"group\":\"hk\"}" -o "$E2E/created.json"
python3 - "$E2E/created.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
ib = d["inbound"]
assert ib["protocol"] == "vless" and ib["port"] == 24454, (ib["protocol"], ib["port"])
assert ib["group"] == "hk", ib["group"]
print("vless simple create ok, inbound id:", ib["id"], "group:", ib["group"])
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/users/2/clients" \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}' -o "$E2E/client.json"
python3 -c 'import json;print("alice uuid:", json.load(open("'$E2E'/client.json"))["uuid"])'

step "5. 等待自动下发 synced，Xray 监听入站端口"
wait_status synced 60 || fail "auto-apply did not reach synced"
ss -ltn | grep -q ":$INBOUND_PORT" || fail "xray not listening on $INBOUND_PORT after auto-apply"
echo "panel xray listening on $INBOUND_PORT"

step "6. 探针页接口：入站延迟 ok、服务器在线快照、探测配置"
# The background prober ticks every 5s; allow 15s for the first cycle.
for i in $(seq 1 15); do
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/probe" -o "$E2E/probe.json" 2>/dev/null || true
  OK=$(python3 -c 'import json;d=json.load(open("'$E2E'/probe.json"));print(d["inbounds"][0]["latest"]["ok"] if d["inbounds"][0].get("latest") else False)' 2>/dev/null || echo False)
  [ "$OK" = "True" ] && break
  sleep 1
done
[ "$OK" = "True" ] || fail "probe summary has no ok inbound sample after 15s"
python3 - "$E2E/probe.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
ib = d["inbounds"][0]
assert ib["group"] == "hk" and ib["protocol"] == "vless" and ib["port"] == 24454, ib
lat = ib["latest"]
assert lat["ok"] and lat["latency_ms"] >= 0, lat
assert lat["target_type"] == "inbound" and lat["target_id"] == 1, lat
sv = d["servers"][0]
# ADR-022: the local server row carries the LIVE xray state (not the
# stored false), a real loopback latency (not -1), and the live host
# snapshot. CPU is a delta: it may still be None on the very first
# sample (no baseline yet) — the poll below waits for it.
assert sv["is_local"] and sv["latest"]["ok"] and sv["latest"]["latency_ms"] >= 0, sv
assert sv["xray_running"] is True, sv
assert sv["rtt_ms"] is not None and sv["rtt_ms"] >= 0, sv
assert sv["mem_percent"] is not None and sv["disk_percent"] is not None, sv
assert 0 <= sv["mem_percent"] <= 100 and 0 <= sv["disk_percent"] <= 100, sv
assert d["prober"]["interval"] == "5s" and d["prober"]["retention_hours"] == 24 and d["prober"]["max_per_target"] == 100, d["prober"]
print(f"probe summary: inbound latency {lat['latency_ms']}ms, local server online, xray running, loopback {sv['rtt_ms']}ms, mem {sv['mem_percent']:.1f}% disk {sv['disk_percent']:.1f}%, prober 5s/24h/100")
EOF
# CPU needs two samples (a delta between /proc/stat reads): poll the
# summary until it appears (each GET advances the sampler, and the
# counters move every kernel tick, so this converges in ~2 polls).
for i in $(seq 1 10); do
  curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/probe" -o "$E2E/probe.json" 2>/dev/null || true
  CPU=$(python3 -c 'import json;d=json.load(open("'$E2E'/probe.json"));print(d["servers"][0].get("cpu_percent"))' 2>/dev/null || echo None)
  [ "$CPU" != "None" ] && break
  sleep 1
done
[ "$CPU" != "None" ] || fail "local server cpu_percent never appeared after 10s"
python3 -c 'import sys;v=float("'$CPU'");assert 0 <= v <= 100, v;print(f"local cpu {v:.1f}%")'

step "7. 手动立即探测：POST /probe/run，历史行数增长"
BEFORE=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/probe/history?target=inbound:1" | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["rows"]))')
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/probe/run" -H 'Content-Type: application/json' -d '{}' -o "$E2E/run.json"
python3 - "$E2E/run.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["inbounds"] == 1 and d["failed"] == 0 and d["servers"] == 1, d
print("manual probe run:", d)
EOF
AFTER=$(curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/probe/history?target=inbound:1" | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["rows"]))')
[ "$AFTER" -gt "$BEFORE" ] || fail "history rows did not grow after manual run ($BEFORE -> $AFTER)"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/probe/history?target=inbound:1&limit=1" | python3 -c '
import sys, json
rows = json.load(sys.stdin)["rows"]
assert len(rows) == 1 and rows[0]["ok"] and rows[0]["latency_ms"] >= 0, rows
print("history newest-first, limit=1:", rows[0]["latency_ms"], "ms")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/probe/history?target=server:1" | python3 -c '
import sys, json
rows = json.load(sys.stdin)["rows"]
assert len(rows) >= 1 and rows[0]["ok"] and rows[0]["latency_ms"] >= 0, rows
assert rows[0]["mem_percent"] is not None and rows[0]["disk_percent"] is not None, rows[0]
r = rows[0]
print("server history: online snapshot, loopback latency", r["latency_ms"], "ms, mem", round(r["mem_percent"], 1), "% disk", round(r["disk_percent"], 1), "%")'

step "8. 分组：筛选、改分组不 bump 版本、不触发下发"
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?group=hk" | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert len(d) == 1 and d[0]["group"] == "hk", d
print("list group=hk: 1 row")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?group=us" | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert len(d) == 0, d
print("list group=us: 0 rows")'
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d[0]["config_version"])' > "$E2E/before_ver.txt"
BEFORE_VER=$(cat "$E2E/before_ver.txt")
curl -fsS -b "$E2E/cookies.txt" -X PATCH "$BASE/api/v1/admin/inbounds/1" \
  -H 'Content-Type: application/json' -d '{"group":"us"}' -o "$E2E/patched.json"
python3 - "$E2E/patched.json" "$BEFORE_VER" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
before = int(sys.argv[2])
assert d["group"] == "us", d["group"]
assert d["config_version"] == before, (d["config_version"], before)
assert d["sync_status"] == "synced", d["sync_status"]
print(f"PATCH group hk->us: version still {before}, still synced (no re-apply)")
EOF
curl -fsS -b "$E2E/cookies.txt" "$BASE/api/v1/admin/inbounds?group=us" | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert len(d) == 1 and d[0]["group"] == "us", d
print("list group=us: 1 row after rename")'
# The group change must not have disturbed the probe: the inbound is
# still listening and the next manual run still passes.
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/probe/run" -H 'Content-Type: application/json' -d '{}' | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["inbounds"] == 1 and d["failed"] == 0, d
print("probe still ok after group change")'

step "9. 停用的入站不探测：停用 → 手动探测 inbounds=0"
curl -fsS -b "$E2E/cookies.txt" -X DELETE "$BASE/api/v1/admin/inbounds/1" -o "$E2E/disabled.json"
python3 - "$E2E/disabled.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["enabled"] is False, d
print("inbound disabled (soft-delete)")
EOF
curl -fsS -b "$E2E/cookies.txt" -X POST "$BASE/api/v1/admin/probe/run" -H 'Content-Type: application/json' -d '{}' | python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d["inbounds"] == 0, d
print("manual probe run after disable: 0 inbounds probed (skipped, not failed)")'

echo
echo "ALL E2E-PROBE CHECKS PASSED"
