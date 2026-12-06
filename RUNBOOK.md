# RUNBOOK — 如何本地跑起来

## 前置

- Go 1.23+（本机若无 Go，可用仓库自带的安装位置，见下）
- Node 20+ 与 npm（仅构建前端时需要；不构建也能用 `web/dist/index.html` 占位跑起来）
- gcc（CGO，mattn/go-sqlite3 需要；`go test` / `go build` 均需 `CGO_ENABLED=1`）
- Xray-core 二进制（真正下发/校验配置时需要；只跑面板与订阅渲染不需要）
  - 版本：**v26.11.9**（XTLS/Xray-core，2026-11-09，commit `676eaf6`）
  - 本地开发：`.tools/xray/install.sh`（下载官方 release 并校验 SHA-256，
    解压到 `.tools/xray/xray`）；已装好，可直接用
    `.tools/xray/xray version` 验证。不要装到系统目录、不要改 PATH。
  - Docker 镜像：构建时按同样方式下载校验（见 `Dockerfile`）。
  - 校验值见 `.tools/xray/README.md`：SHA-256
    `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82`

本环境示例：Go 装在 `~/workspace/.tools/go/bin/go`。

```bash
export PATH=$HOME/workspace/.tools/go/bin:$PATH
go version   # go1.23.0
```

## 方式 A：本地直接跑（开发）

```bash
cd ~/workspace/qiming-panel
export PATH=$HOME/workspace/.tools/go/bin:$PATH

# 依赖（首次）
go mod tidy

# 检查与测试
CGO_ENABLED=1 go vet ./...
CGO_ENABLED=1 go test ./...

# Master 的流量采集（ADR-012）默认开启：每 60 秒拉本机 Xray 的
# stats API（127.0.0.1:10085）。常用环境变量：
#   QIMING_STATS_INTERVAL=60s            采集间隔（默认 60s）
#   QIMING_STATS_API_PORT=10085          stats API 端口（默认 10085，只绑回环；进保留端口集合，不能建入站）
#   QIMING_TRAFFIC_RETENTION_DAYS=90     流量保留天数（默认 90）
#   QIMING_STATS_ENABLED=false           关闭采集（同时关闭剪枝）
#   QIMING_SCAN_INTERVAL=5m              扫描器间隔（默认 5m；超限判定用 30 天窗口的已采流量）
# Master 的探针（ADR-015，修复与主机指标 ADR-022）默认开启：每 5 分钟拨测已启用的入站端口、快照服务器在线状态，记进 probe_history。服务器快照带真实延迟（本机回环拨测面板端口，远端取 Agent 心跳上报的往返）与主机指标（CPU/内存/磁盘，Agent 心跳上报、本机由 Master 直接采集）；指标历史与探测记录同表、保留策略一致（24 小时 / 每目标 100 条）。常用环境变量：
#   QIMING_PROBE_ENABLED=false           关闭探测（同时关闭历史清理）
#   QIMING_PROBE_INTERVAL=5m             探测间隔（默认 5m）
#   QIMING_PROBE_RETENTION_HOURS=24      历史保留小时数（默认 24）
#   QIMING_PROBE_MAX_PER_TARGET=100      每目标（入站/服务器）保留条数（默认 100）
# 探针只观测、永不触发下发：探针失败（`probe: N/M inbounds unreachable`）不改 sync_status；入站页的「测延迟」与探针共用同一实现。
# 流量一直是 0 时排查：`ss -ltn | grep 10085`（Xray 的 API 入站是否在监听）、
# Master 日志里的 `traffic: collect failed`（只在可达→不可达切换时记一次）、
# 入站是否 synced（未下发的入站没有 live 配置，也就没有 stats）。

# 启动 Master（默认端口 12889）
go run ./cmd/master -addr :12889 -data-dir ./data
# 或先编译再跑：
#   make build-go && ./bin/qiming -addr :12889 -data-dir ./data
```

打开：

- 前端管理页：http://127.0.0.1:12889/ —— 用初始管理员登录后可见入站管理、用户与套餐、用户详情/订阅三个页面（登录、创建、开通、签发、吊销都在页面上完成，不用再敲 curl）
- 健康检查：`curl http://127.0.0.1:12889/api/v1/health`
- 版本：`curl http://127.0.0.1:12889/api/v1/version`

## 初始管理员创建方式

首次启动时，若数据库中尚无管理员，Master 会按以下优先级创建：

1. 环境变量 `QIMING_ADMIN_USER` / `QIMING_ADMIN_PASSWORD`（见 `.env.example`）
2. 否则生成随机密码并**只在首次启动日志里打印一次**，请立即登录后修改

示例：

```bash
QIMING_ADMIN_USER=admin QIMING_ADMIN_PASSWORD='请改成强密码' \
  go run ./cmd/master -addr :12889 -data-dir ./data
```

> 演示用的默认口令 `change-me-on-first-run` 仅作占位，生产部署必须改掉。

## 方式 B：Docker Compose（单机一体）

```bash
cd ~/workspace/qiming-panel
# 1. 改 docker-compose.yml 里的 QIMING_ADMIN_PASSWORD
#    （Xray-core v26.11.9 已由 Dockerfile 在构建时下载并校验，无需手动放二进制）
# 2. 入站端口：compose 里已映射 443（README 示例）。建了别的端口的入站，
#    在 docker-compose.yml 的 ports 里再加一行（例如 "24443:24443"），
#    再 `docker compose up -d`；或改用 network_mode: "host" 让所有端口直通。
# 3. 启动
docker compose up -d
docker compose logs -f qiming
curl http://127.0.0.1:12889/api/v1/health
```

## 多服务器部署（v0.2）

Master 一台，Agent 每台远端服务器一个。Agent 永远主动连 Master
（WebSocket 主通道 + HTTP 拉取兜底），Master 不向 Agent 发起连接。
设计与安全说明见 `docs/adr/ADR-005.md`，端到端验证见
`scripts/e2e-agent.sh`。

### 1. 在 Master 上注册服务器

面板「服务器」页 → 「注册新服务器」，或：

```bash
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/servers \
  -H 'Content-Type: application/json' \
  -d '{"name":"edge-1","address":"<Agent 服务器的公网 IP 或域名>"}'
# 响应：{"server": {..., "status": "offline", ...}, "token": "<64 位 hex>"}
```

`token` 明文**只在本次响应里出现一次**，库里只存 SHA-256 哈希——
请立即保存到 Agent 服务器的启动配置里（环境变量、systemd unit 或
密钥管理），不要写进仓库。丢了就吊销重签：

```bash
# 吊销并重签（旧 token 立即失效，响应里返回新 token，同样只显示一次）
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/servers/2/revoke \
  -H 'Content-Type: application/json' -d '{}'
# 删除（仅当该服务器上没有任何入站时可删；要切断一台 Agent，吊销即可）
curl -s -b cookies.txt -X DELETE $BASE/api/v1/admin/servers/2
```

### 2. 在 Agent 服务器上部署并启动

Agent 服务器需要：`qiming-agent` 二进制（与 Master 同版本）、Xray-core
v26.11.9（与 Master 同版本，SHA-256 校验见 `.tools/xray/README.md`）、
一个数据目录（存 live 配置、备份、已应用版本 `agent-state.json`）。

```bash
# 构建（在 Master 机器上或 CI 里）
make build   # 产物 ./bin/qiming-agent
# 把 ./bin/qiming-agent 与 Xray 二进制拷到 Agent 服务器，例如 /opt/qiming-panel/

# 启动（前台示例；生产用 systemd，见 deploy/ 下的 unit 模板思路）
/opt/qiming-panel/qiming-agent \
  -master http://<Master 地址>:12889 \
  -token <注册时返回的 token> \
  -config-dir /opt/qiming-panel/agent-xray \
  -xray-bin /opt/qiming-panel/xray
# Master 开了 ACME 后改用 https：-master https://panel.example.com
# （Agent 自动走 wss://；-insecure-tls 只用于本地自签测试，生产禁止）
# 可选参数：-heartbeat-interval 30s（默认 30s）、-pull-interval 30s（默认 30s）、
#   -disable-websocket（只走 HTTP 拉取，用于排障或纯 HTTP 环境）、
#   -stats-api-port 10085（默认 10085；与 Master 同机跑时必须改成别的端口，
#   否则撞 Master 的 stats API——Agent 在每次心跳前拉本地 stats 随心跳回传）
```

Agent 启动后立即连 Master：hello 上报已应用版本 → Master 下发落后的
入站（最终状态）→ Agent 合并成本机一份 live 配置 → `xray -test` →
备份 → 写入 → 重启 Xray → TCP 探活 → 回执 synced/failed。WebSocket
断开时自动切到 HTTP 拉取（`GET /api/v1/agent/pull`），恢复后切回；
断线期间入站只停留在 `pending`，Agent 上线后自动追上。

### 3. 在远端服务器上建入站

与本机流程完全一致，只是建入站时 `server_id` 填注册得到的服务器 id
（面板入站页有服务器选择器；curl 则在建入站 JSON 里写 `"server_id":2`）。
之后开通 client、签发订阅、改入站、停用用户都由 Agent 下发；本机自动
下发器永远不会碰远端入站。订阅里的节点地址取该服务器的 `address` 字段。

### 5. 跨节点克隆 / 移动入站（ADR-017）

面板入站列表每行有「跨节点克隆」「移动」按钮（有其他服务器时才显示），
或调 API：

```bash
# 克隆入站 1 到服务器 3（端口不指定时取目标服务器的空闲建议端口）
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/inbounds/1/clone \
  -H 'Content-Type: application/json' \
  -d '{"target_server_id":3}'
# 移动入站 1 到服务器 3（客户端跟随，源入站停用）
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/inbounds/1/move \
  -H 'Content-Type: application/json' \
  -d '{"target_server_id":3,"port":24454}'
```

跨节点时 REALITY 密钥对与 SS2022 服务端密钥在目标服务器重新生成，
私钥不跨服务器传输；其余字段（dest、指纹、加密方法）保留。克隆不复制
客户端，节点名 + `-副本`；移动时客户端跟随新入站（UUID/密码不变，
订阅自动指向新节点），源入站停用（软删除，流量历史保留）。入站中转链
与路由规则不随移动走。目标服务器必填且 ≠ 源服务器，源入站必须已启用。

### 6. Agent 一键升级（ADR-017）

```bash
# 1. 上传发布（版本 + 平台 + 二进制；单个文件上限 100MB）
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/agent/releases \
  -F version=v0.2.1 -F platform=linux/amd64 \
  -F binary=@./bin/qiming-agent
# 2. 触发某台服务器升级
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/servers/3/upgrade \
  -H 'Content-Type: application/json' -d '{"version":"v0.2.1"}'
# 3. 看状态：upgrade_status idle/pending/upgrading/failed/done
curl -s -b cookies.txt $BASE/api/v1/admin/servers | python3 -m json.tool
```

发布文件存在 `<data-dir>/agent-releases/<版本>/qiming-agent-<os>-<arch>`
（`-agent-releases-dir` / `QIMING_AGENT_RELEASES_DIR` 可改）。Agent 下载后
校验 SHA-256、预检新二进制（`<新二进制> -version` 必须退出 0 且打印目标
版本），再替换二进制并 `exec` 重启；失败则旧版本继续运行、配置不动，
状态记 `failed`（看 `upgrade_error`）。发布必须由管理员显式上传——
Master 不从任何远端仓库自动拉取二进制。本地服务器没有 Agent，升级拒绝。

### 7. 看状态与排障

```bash
# 服务器列表：在线/离线、Agent 版本、Xray 运行状态、最后心跳、入站数/待同步数
curl -s -b cookies.txt $BASE/api/v1/admin/servers | python3 -m json.tool
# 某台服务器的入站同步状态
curl -s -b cookies.txt "$BASE/api/v1/admin/inbounds?server_id=2" | python3 -m json.tool
# Agent 日志：连上 / 收到命令 / 应用结果 / 心跳与重连都在标准输出
tail -n 50 /opt/qiming-panel/agent.log
# Agent 的 Xray 日志与 live 配置
tail -n 20 /opt/qiming-panel/agent-xray/xray.log
cat /opt/qiming-panel/agent-xray/config.json
```

常见问题：

| 现象 | 排查 |
|---|---|
| 服务器一直 offline | Agent 没连上：检查 `-master` 地址、token 是否被吊销、Master 的 12889 是否可达、Agent 日志里的 `websocket connect failed` / `pull failed` |
| 入站一直 pending | Agent 在线但应用失败：看入站 `sync_detail`（失败原因）与 Agent 的 Xray 日志；端口被占、配置校验失败都会回滚并停在 failed |
| Agent 重启后重复下发 | 不应发生：已应用版本存在 `agent-state.json`；若该文件丢失，hello 报空版本，Master 会把最终状态重发一次（幂等，无害） |
| 入站/用户流量一直是 0 | 先看入站是否 synced（未下发的入站没有 stats API）；再看 `ss -ltn \| grep 10085`（Master 本机）或 Agent 的 `-stats-api-port` 端口是否在监听；Master 日志搜 `traffic: collect failed`（采集失败原因，切换时只记一次）；Agent 的流量随心跳回传，心跳间隔内才更新 |
| 计费流量与原始流量对不上 | 计费 =（上行 + 下行）× 套餐方向倍率 × 入站节点倍率（ADR-025），在落库时按当时倍率折算；倍率修改只影响后续增量，历史不重算。用户流量接口同时返回原始值与 `*_billed_bytes`，先对这两个数，再看套餐 `direction_multiplier` 与入站 `billing_multiplier` 当前值 |
| 用户到期没有降级 | 降级只在 `grace_days > 0` 且配了 `fallback_plan_id` 时触发（默认 0 = 到期直接停用）；已降级过的用户不再二次降级；扫描器 5 分钟一轮，刚到期最多等一轮。看审计 `user.downgraded` / `user.expired` |
| 续费后用户仍是降级套餐 | 宽限期内续费（PATCH `expires_at` 延到未来）才自动恢复原套餐；宽限期过后恢复不了，手动改 `plan_id`。续费只改到期不清零用量，重置流量是单独的 `POST /users/{id}/reset-traffic` |
| token 泄露 | 立即吊销重签；每台服务器的 token 独立，泄露一台不影响其他服务器 |

> **安全提醒**：ACME 未开启时 Master 是明文 HTTP，Agent token 以
> Bearer 头明文传输——只应在可信网络（内网/VPC）内使用，或放在反向
> 代理的 TLS 后面；不要把 Master 的 Agent 端口暴露到公网明文传输。
> 开启 ACME（下节）后 Agent 走 `https://` / `wss://`，token 不再明文。

## ACME 自动证书（v0.2）

Master 用 Let's Encrypt 自动证书后，面板走 HTTPS、Agent 走 wss://。
设计与验证见 `docs/adr/ADR-006.md`，端到端验证见
`scripts/e2e-acme.sh`（本地 Pebble v1.0.1）。

### 1. 前置要求

- 一个解析到 Master 公网 IP 的域名，例如 `panel.example.com`
  （DNS A 记录；不要用 IP——ACME 不给 IP 发证，域名校验也会拒绝）。
- Master 的 `80` 与 `443` 端口从公网可达：`80` 供 HTTP-01 挑战，
  `443` 供 TLS-ALPN-01 挑战与面板本身。两个挑战由 autocert 自动
  选择，有一个通即可签发。
- `443` 不能被 Xray 入站占用：入站若已在 443，先把它移到别的端口，
  或给面板换端口（`QIMING_TLS_ADDR=:8443`，但那样 Agent 也要连
  `https://panel.example.com:8443`）。

### 2. 开启

```bash
# 先用 staging 验证流程（staging 证书浏览器不信任，但签发流程与 production 一样）
QIMING_ACME_ENABLED=true \
QIMING_DOMAIN=panel.example.com \
QIMING_ACME_EMAIL=admin@example.com \
QIMING_ACME_STAGING=true \
./bin/qiming -data-dir ./data
# 日志应出现：ACME TLS listener on :443 与
#   panel: https://panel.example.com/ — Agent: qiming-agent -master https://panel.example.com -token ...
# 浏览器/ curl 打开 https://panel.example.com/ ：staging 证书会报不受信任，这是正常的。
# 确认健康检查：curl -k https://panel.example.com/api/v1/health
#   应返回 {"status":"ok", ..., "tls":"acme", "domain":"panel.example.com"}

# 确认无误后切 production：停掉 Master，改一个变量再启动
QIMING_ACME_STAGING=false ./bin/qiming -data-dir ./data
# 首次 TLS 握手时即签发 production 证书；之后浏览器不再报不受信任。
```

域名/邮箱/staging 也可以事后在面板「证书 / ACME」页修改（写进
数据库，热切换，下次握手按新域名签发，无需改启动参数；但数据库的
值会覆盖环境变量——改过一次后，再改环境变量就不生效了）。

### 3. 看状态与手动续期

（以下 `BASE=https://panel.example.com`，`cookies.txt` 为登录后保存的 cookie）

```bash
# 证书状态：域名、颁发者、过期时间、剩余天数、是否自动续期
curl -s -b cookies.txt $BASE/api/v1/admin/cert/status | python3 -m json.tool
# 手动续期检查：未到期返回 renewed:false（不真的重签）；到期窗口内强制重签
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/cert/renew \
  -H 'Content-Type: application/json' -d '{}'
# 换域名：
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/cert/domain \
  -H 'Content-Type: application/json' -d '{"domain":"panel2.example.com","staging":false}'
```

自动续期：过期前 30 天 autocert 自动续期，无需干预。证书与 ACME
账户密钥在 `<data-dir>/acme`——**不要删除该目录**（删了会重新注册
账户、重新签发，并计入限流）。

### 4. 排障

| 现象 | 排查 |
|---|---|
| 启动即退出，`ACME TLS listener on :443 failed` | 443 被占：最常见是 Xray 入站占了 443，移走入站或设 `QIMING_TLS_ADDR` 换面板端口 |
| `ACME HTTP-01 listener on :80 failed`（WARNING，能启动） | 80 被占：HTTP-01 不可用，TLS-ALPN-01 仍可签发；若签发失败，再处理 80 |
| 一直没签发证书、握手失败 | 域名是否解析到 Master 公网 IP（`dig panel.example.com`）；80/443 是否从公网可达（云厂商安全组/防火墙放行）；是否被 CDN/反代挡住（ACME 挑战要直达 Master） |
| production 限流（`too many certificates already issued`） | 每周同域名 5 张：调试一律用 staging；等窗口过去或换子域名 |
| Agent 连不上 https Master | Master 证书是否 production（staging 证书 Agent 会拒绝校验）；Agent 启动参数是否 `https://` 开头；不要用 `-insecure-tls` 绕过（仅本地测试用） |
| 换域名后还是旧证书 | 旧证书缓存在 `<data-dir>/acme`，按 SNI 现场签发：确认请求用的就是新域名（SNI），并看 `/cert/status` 的 domain 是否已变 |

## 写接口完整流程（curl）

全部写接口仅管理员可用，写操作落 `audit_logs`。完整顺序——登录 → 建套餐 → 建用户 → 建入站（自动同步节点）→ 开通 → 签发订阅 → 拉订阅：

```bash
BASE=http://127.0.0.1:12899   # 按实际启动端口改
curl -s -c cookies.txt -X POST $BASE/api/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"AdminPass123"}'

curl -s -b cookies.txt -X POST $BASE/api/v1/admin/plans \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}'

# 计费字段（ADR-025，都是可选）：direction_multiplier 1=单向 / 2=双向（默认 1）；
# fallback_plan_id + grace_days 配到期降级（先建降级套餐拿到 id，再 PATCH 月卡加上）。
# 例：先建 id=2 的“体验版”，再 PATCH 月卡 {"fallback_plan_id":2,"grace_days":7}。

curl -s -b cookies.txt -X POST $BASE/api/v1/admin/users \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}'

# 入站：v0.2 接受 vless / trojan / shadowsocks / vmess / hysteria2 / socks5（VLESS 有
# TCP+REALITY / WS+TLS / gRPC+REALITY / XHTTP+REALITY / XHTTP+TLS；Trojan 有 TCP+REALITY /
# TCP+TLS / gRPC+REALITY；VMess 是 TCP/WS 明文或 TCP+TLS；SOCKS5 是 TCP 无加密；TLS 类
# 组合与 Hysteria2 用面板域名 ACME 证书，须开启 ACME；SS 方法见 ADR-009；TUIC 暂不支持，
# 见 ADR-014 §5；组合表与渲染规则见 ADR-019）。
# 面板简易模式自动生成 REALITY 密钥对
# （`POST /api/v1/admin/inbounds/simple`，VLESS/Trojan+REALITY 只给端口和域名，
# VMess 只给端口和传输（WS 时给路径和 Host，TCP+TLS 只给端口），TLS 入站只给端口，
# SOCKS5 只给端口，SS 只给端口和方法）；专家模式的密钥对用 `xray x25519` 生成，下例的
# AAAA…/AbCd… 只是占位。shortId 必填（Xray 要求非空 shortIds）。
# 简易模式新建时端口默认取随机空闲端口（`GET /inbounds/suggest-port`，
# 10000–60000，可改回 443；专家模式仍默认 443）；VLESS/Trojan+REALITY 可选
# `spider_x`（留空不设置，填了须以 / 开头，见 ADR-023）。
# 创建后 sync_status=pending——只记录期望配置，下发见下节“下发到真实 Xray”。
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/inbounds \
  -H 'Content-Type: application/json' \
  -d '{"server_id":1,"protocol":"vless","port":443,"name":"启明-香港-01",
       "settings":{"clients":[],"decryption":"none"},
       "stream_settings":{"network":"tcp","security":"reality",
         "realitySettings":{"dest":"www.example.com:443","serverNames":["www.example.com"],
           "privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
           "publicKey":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
           "shortId":"a1b2c3d4","fingerprint":"chrome"}}}'

curl -s -b cookies.txt -X POST $BASE/api/v1/admin/users/2/clients \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}'

TOKEN=$(curl -s -b cookies.txt -X POST $BASE/api/v1/admin/users/2/subscriptions \
  -H 'Content-Type: application/json' -d '{}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s "$BASE/sub/$TOKEN?client=clash"   # 应看到节点 启明-香港-01
curl -s "$BASE/sub/$TOKEN?client=singbox" # SingBox JSON
curl -s "$BASE/sub/$TOKEN?client=surge"   # Surge 配置（VLESS 各传输、VMess、Hysteria2、TUIC、Trojan+TLS、SOCKS5、SS；Trojan+REALITY 省略）
curl -s "$BASE/sub/$TOKEN?client=loon"    # Loon 配置（VLESS 各传输、VMess、Hysteria2、Trojan、SOCKS5、SS；TUIC 省略）
curl -s "$BASE/sub/$TOKEN?client=shadowrocket" # Shadowrocket：base64 编码的通用链接列表（全部协议与传输都出）
curl -s "$BASE/sub/$TOKEN?client=stash"   # Stash：带 proxy-groups 的完整 Mihomo YAML（代理条目与 Clash 一致）
curl -s "$BASE/sub/$TOKEN?client=qx"      # Quantumult X 配置（只出 VLESS WS+TLS、Trojan+TLS、VMess、SS、SOCKS5；REALITY/gRPC/XHTTP、Hysteria2、TUIC 省略）
curl -s "$BASE/sub/$TOKEN?client=surfboard" # Surfboard 配置（VLESS 各传输、VMess、Hysteria2、TUIC、Trojan+TLS、SOCKS5、SS；Trojan+REALITY/gRPC 省略）
curl -s "$BASE/sub/$TOKEN?client=egern"   # Egern YAML（VLESS 各传输除 XHTTP、VMess、Hysteria2、TUIC、Trojan、SOCKS5、SS；XHTTP 与 Trojan+gRPC 省略）
curl -s "$BASE/sub/$TOKEN?client=links"   # 通用链接（vless://、vmess://、trojan://、hysteria2://、tuic://、ss://）
curl -s -A "Loon/3.5.2" "$BASE/sub/$TOKEN" # 不带 client：按 UA 自动识别（Surge/Loon/Shadowrocket/Stash/Quantumult X/Surfboard/Egern/Clash/SingBox，认不出返回通用链接）
# 临时订阅（示例：限 5 次）：用完 5 次后拉订阅返回 410，过期同样 410：
# curl -s -b cookies.txt -X POST $BASE/api/v1/admin/users/2/subscriptions \
#   -H 'Content-Type: application/json' -d '{"max_uses":5}'

# 吊销后订阅立即 404：
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/subscriptions/1/revoke \
  -H 'Content-Type: application/json' -d '{}'
curl -s -o /dev/null -w '%{http_code}\n' "$BASE/sub/$TOKEN?client=clash"  # 404
```

要点：

- 服务器的拨号地址是 `servers.address` 字段（migration 003）。启动时用
  `QIMING_SERVER_ADDRESS=example.com`（或兼容的 `QIMING_SERVER_NAME`）设成
  可拨号的域名/IP；`name` 只是展示名，不再当地址用。已有库在启动时会自动
  从环境变量回填空的 address。
- 入站创建/修改时先由 `xrayconf` 生成期望配置并结构校验，校验失败返回 400 且不落库；端口冲突 409；vless / trojan / shadowsocks / vmess / hysteria2 / socks5 以外的协议 400；缺 shortId 400；spiderX 不以 / 开头 400（见 ADR-023）；SS2022 用了 2022-blake3-chacha20-poly1305（Xray 多用户不支持）400；TLS 入站（VLESS WS/XHTTP+TLS、VMess+TLS、Trojan+TLS、Hysteria2）要求 ACME 已开启且 serverName 为空或等于面板域名，否则 400；非法传输组合 400（VLESS WS+REALITY、VLESS gRPC+TLS、VMess WS+TLS、Trojan WS 等，组合表见 ADR-019 §1）；Vision flow 只在 VLESS TCP+REALITY 上合法；VMess 的 network 只支持 tcp / ws，加密方式只支持 auto / none / zero / aes-128-gcm / chacha20-poly1305；SOCKS5 只支持 TCP、无加密，settings.auth 必须是 password。
- 订阅 token 明文只在签发响应里出现一次，库里只存 SHA-256 哈希；用户停用时其订阅 token 会被吊销、clients 被禁用（`audit_logs` 可查）。
- 节点没有创建接口：建入站时自动同步创建，改名/开关/排序走 `POST /admin/nodes/{id}/toggle` 与 `PATCH /admin/nodes/{id}`。入站本身的顺序走 `POST /admin/inbounds/reorder`（`{"server_id","ids"}`，ids 须是该服务器的全部入站；只改展示顺序，不 bump 版本、不触发下发；订阅节点排列与下发配置里的入站顺序都跟它走，见 ADR-023）。
- 路由 / 出站（v0.2 P2，ADR-016）：先建出站、再建规则或链引用它。示例——Trojan 远端出站 +
  域名走出站规则 + 域名拦截规则 + 测试 + 转发链（服务器 1、入站 1）：
  ```bash
  curl -s -b cookies.txt -X POST $BASE/api/v1/admin/servers/1/outbounds \
    -H 'Content-Type: application/json' \
    -d '{"name":"relay-1","kind":"trojan","settings":{"address":"203.0.113.10","port":443,"password":"<远端密码>","security":"tls","serverName":"example.com"}}'
  curl -s -b cookies.txt -X POST $BASE/api/v1/admin/servers/1/routing/rules \
    -H 'Content-Type: application/json' \
    -d '{"kind":"domain","match_text":"example.org","target_kind":"outbound","target_outbound_id":1}'
  curl -s -b cookies.txt -X POST $BASE/api/v1/admin/servers/1/routing/rules \
    -H 'Content-Type: application/json' \
    -d '{"kind":"domain","match_text":"domain:ads.example.com","target_kind":"blackhole"}'
  curl -s -b cookies.txt -X POST $BASE/api/v1/admin/servers/1/routing/test \
    -H 'Content-Type: application/json' -d '{"domain":"mail.ads.example.com"}'  # 应返回 blackhole
  curl -s -b cookies.txt -X POST $BASE/api/v1/admin/inbounds/1/chain \
    -H 'Content-Type: application/json' \
    -d '{"target_kind":"outbound","target_outbound_id":1}'
  ```
  改动后该服务器全部入站标 pending、约 1 秒后自动下发；live 配置
  `./data/xray/config.json` 里看 `routing.rules`（链规则在最前）与
  `outbounds`（freedom 第一、自定义出站 `qm-out-<id>`、被引用时才有
  blackhole）。排障：规则写错（非法 IP/端口/`geosite:`）在创建时 400；
  出站 settings 写错同样 400；被引用的出站删/停用 409（先删规则或链）；
  下发失败时看入站 `sync_detail` 与 `audit_logs`（`routing.rule.*` /
  `outbound.*` / `inbound.chain.*`）；测试接口只反映已保存状态，live
  落后时以入站 sync_status 为准。

## 下发到真实 Xray（端到端）

一键复现：`./scripts/e2e-local.sh`（临时端口 12999/24443/24501，临时数据目录
`/tmp/qiming-e2e`，密钥现场生成，跑完自清理；下面是手动步骤）。

> 环境限制：脚本里的真实客户端握手步骤（Xray 作客户端，经
> VLESS+REALITY 访问本地 HTTP）要求本机回环 TCP 不被拦截。Muse 沙箱
> 默认把直接 TCP（other_tcp）设为 Deny 时，客户端读到的第一个字节会
> 是沙箱的拒绝提示而不是 TLS 握手，握手步骤会失败——这是环境限制，
> 不是配置问题（`xray -test` 与端口监听仍可验证）。此时在 Muse 设置
> → Permissions → Direct network protocols 里把 other_tcp 从 Deny 改
> 为 Ask 后再跑。脚本步骤 10 有前置检查：客户端 Xray 未启动时请求
> 必须失败，防止 `no_proxy` 绕过 SOCKS 代理造成“握手成功”的假阳性。

### 0. 自动下发（默认，不用敲命令）

入站变 pending 后约 1 秒内 Master 自动下发到本机 Xray，全程不需要跑
`qiming-agent -apply`。正常流程就是：建入站 → 开通 → 签发订阅 → 等几秒，
入站页状态变成 `synced`，Xray 已在监听。下发的单位是一台服务器
（ADR-008）：一次下发把该服务器上的全部入站合并成一份 live 配置，删
一个入站不会停掉同服务器的其余入站。规则见 README.md「自动下发」：
防抖 1 秒合并、失败退避重试（初试 + 最多 3 次，间隔 2s/5s/10s）、重试耗尽
停在 `failed`、版本守卫防过期误标。

```bash
# 看状态（轮询直到 synced；失败会停在 failed 并带 sync_detail）
curl -s -b cookies.txt $BASE/api/v1/admin/inbounds | python3 -m json.tool
# 看 Master 日志确认下发真的发生了：
grep "auto-apply: inbound" ./data/../qiming.log   # 启动日志里，或 journald
# 健康接口：auto_apply=enabled；Xray 二进制缺失时会是 degraded + error:
curl -s $BASE/api/v1/health
```

开关：`QIMING_AUTO_APPLY=false` 关闭自动触发（只剩手动下发，见下节与
「立即下发」按钮）。关闭后已 pending 的入站不会自动下发，需手动点
「立即下发」或调 `POST /api/v1/admin/inbounds/{id}/apply`。

### 重启后恢复服务（ADR-004）

Master 重启（`docker restart` / 宿主重启）后，启动扫描会对所有入站做一
次 ensure：已 synced 的入站若 Xray 进程已死、或 live 配置与期望配置不
一致，会按当前 `config_version` 重新下发一次（不 bump 版本），约 3 秒后
Xray 重新监听；已在 sync 的入站跳过，不会无故重启 Xray。零 client / 已
停用的入站重启后仍停服（不会把已停用用户放回来）。验证见
`scripts/e2e-restart.sh`。

> **关闭自动下发时重启不自动恢复**：`QIMING_AUTO_APPLY=false` 时启动
> 扫描不做任何事，重启后 Xray 不会自动拉起。此时重启后需对每个服务器手动
> 下发一次（任选其一个入站，入站页「立即下发」或
> `POST /inbounds/{id}/apply`——一次手动下发覆盖整台服务器的合并配置），
> 否则面板显示 `synced` 但端口不通。`GET /api/v1/health` 会报 `degraded` +
> `xray: stopped`，不要忽略它。

### 1. 生成 REALITY 密钥对

```bash
.tools/xray/xray x25519
# 输出示例（每次运行都不同；下面是占位值，不是真实密钥）：
#   PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
#   Password (PublicKey): AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd
#   Hash32: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

私钥填入站 `realitySettings.privateKey`，公钥填 `publicKey`（订阅里 `pbk`
字段用公钥）。**绝不要自己用随机数造密钥对**，也不要把真实密钥写进文档
或提交到仓库；测试用的密钥只放临时数据目录，用完删除。

> 注意：v26.11.9 的 `xray -test` 要求 `realitySettings.shortIds` 非空数组。
> 启明生成的期望配置同时写 `shortId` 与 `shortIds: ["<shortId>"]`；建入站时
> `shortId` 必填（8 位十六进制，如 `a1b2c3d4`），缺失会 400。

### 2. 取期望配置并手动下发（备用 / 调试路径）

手动下发只在两种情况下用：`QIMING_AUTO_APPLY=false`，或自动下发失败后
想在终端里复现。日常不要走这条路——自动下发与它共用同一份 live 配置
与备份目录，混用不会冲突，但手动下发后仍需自己上报状态。

期望配置是唯一可信来源：`GET /api/v1/admin/inbounds/{id}/desired-config`
（管理员）。它由入站 + 该入站下**全部有效 clients**合并生成——只含
enabled、用户 active、未过期、未超限的 client；停用/过期/超限的会被排除。
有效 client 为零时返回空配置（`inbounds: []`，`"empty": true`，ADR-003），
不是 409——空配置本身就是期望的下发目标。每次开通/停用 client、改入站、
停用用户、改用户状态/到期/流量上限后，入站 `config_version` +1、
`sync_status` 回到 pending，期望配置随之变化。

```bash
# 拉期望配置（示例：入站 1）
curl -s -b cookies.txt $BASE/api/v1/admin/inbounds/1/desired-config \
  -o /tmp/desired-1.json
# 校验（不写入 live 配置）：
.tools/xray/xray -test -config /tmp/desired-1.json   # 输出 Configuration OK.

# 下发：Agent 校验 → 备份 → 写入 → 重启 Xray 进程 → TCP 探活入站端口
./bin/qiming-agent -apply /tmp/desired-1.json \
  -config-dir ./data/xray -xray-bin ./.tools/xray/xray
# 成功：退出 0，日志 "applied config (ports [...]); xray is serving"
# 失败：退出 1，live 配置已自动回滚，sync_status 保持 pending

# 下发成功后，把 sync_status 置为 synced（走审计日志，不要直接改库）：
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/inbounds/1/sync-status \
  -H 'Content-Type: application/json' -d '{"sync_status":"synced"}'
# 下发失败时同样可上报：{"sync_status":"failed"}
```

验证 Xray 真在跑：

```bash
ss -ltnp | grep <入站端口>          # 监听中
curl -s $BASE/sub/<token>?client=clash   # 节点 server/pbk/sid/SNI 与入站一致
tail -n 20 ./data/xray/xray.log          # Agent 管理的 Xray 进程日志
```

### 3. 回滚怎么工作

`Manager.Apply` 的 reload 回调就是重启托管进程；任何一步失败都会回滚：

| 失败点 | 行为 |
|---|---|
| `xray -test` 不通过 | live 配置原样不动，返回错误，Agent 不重启进程 |
| 进程重启失败（如端口被占） | 恢复上一份备份的 config.json，并重启旧配置上的进程 |
| 探活失败（端口未监听） | 同上：回滚 + 重启旧配置，返回错误 |
| 首次下发就失败（无备份） | 删除刚写入的未验证配置，不留未证明的 live 配置 |

回滚测试（单元测试 `TestApplyRollbackOnReloadFailure`、
`TestProcessManagerApplyProbeRollback` 覆盖；也可手动测）：

```bash
# 故意写坏一份配置：端口已被别的进程占用（xray -test 能通过，但启动会失败）
python3 -c "import socket; s=socket.socket(); s.bind(('127.0.0.1', 24501)); input('holding 24501, press Enter to release')"
# 另开终端对该端口的期望配置跑 qiming-agent -apply → 应退出 1，
# ./data/xray/config.json 仍是上一份，Xray 仍在旧端口上服务
```

### 故障排查

- `xray binary not found` / `exec: "xray": executable file not found`：
  用 `-xray-bin` 指到真实路径（`.tools/xray/xray`），或设 `QIMING_XRAY_BIN`。
  注意：二进制缺失时健康接口会报 `degraded`，自动下发不会静默堆积 pending。
- `empty "shortIds"`：入站 `realitySettings.shortId` 为空，重新建入站并填 shortId。
- `address already in use`：入站端口被别的进程占用，换端口或先释放。
- `probe timed out`：Xray 进程已启动但端口未监听，看 `data/xray/xray.log`。
- 探针页某入站一直失败：先确认它不是停用（停用的入站不探测）或远端 Hysteria2（UDP 远端暂不支持从 Master 探测，页面会注明）；再看该入站是否 synced 且有有效 client（零 client 时下发空配置、端口本来就不监听，探针失败是正确的读数）；最后看 Master 日志里的 `probe: N/M inbounds unreachable` 与 `probe_history` 表里该入站的 `error` 列。
- 探针页某服务器的主机指标一直是 —：远端行看 Agent 版本——旧版 Agent 不上报 `host`/`rtt_ms`，升级 Agent 后才有；刚连上的 Agent 第一批心跳里 CPU 可能为空（CPU 是增量，需要两次采样）；本机行看 Master 进程——非 Linux 主机没有 `/proc`，指标不可用是预期行为。`servers` 表的 `metrics_at` / `rtt_ms` 列能确认最后一次上报是什么时候。
- 入站状态 `failed`：先看入站页该行的失败原因（`sync_detail`），再看 Master
  启动日志里的 `auto-apply: inbound <id> ... failed ...` 与审计表
  `audit_logs`（`action` 为 `inbound.auto_apply` / `inbound.apply` 的行）。
  常见原因：端口被占（改端口或释放占用进程）、settings / stream_settings
  解析失败。**零有效 client 不再是失败**：停用最后一名用户后入站下发空
  配置，状态是 `synced` + `sync_detail` 以 `empty:` 开头，入站页显示
  「无有效用户，已停服」——这是正常停服，不是失败；重新开通/启用用户后
  自动恢复服务，不用手动下发。修正后点入站页「重试下发」，或调
  `POST /api/v1/admin/inbounds/{id}/apply`；该接口失败返回 409（期望配置
  无法构建）或 500（下发失败），不要当成成功处理。
- 入站长时间 `pending` 不动：先看 `GET /api/v1/health` 的 `auto_apply`——
  若是 `disabled`，说明启动时设了 `QIMING_AUTO_APPLY=false`，改回 true 重启
  或手动下发；若是 `error: xray binary ... not found`，修好 `QIMING_XRAY_BIN`
  再重启。Master 重启时会扫描所有入站并重新下发（ADR-004）。
- 重启后端口不通但面板显示 `synced`：先看 `GET /api/v1/health` 的
  `xray`——若是 `stopped`，说明启动 ensure 没能拉起 Xray，看 Master 启动
  日志里的 `auto-apply: inbound <id> ... failed ...` 与 `data/xray/xray.log`；
  常见原因同上（端口被占、配置解析失败）。临时恢复：入站页点「立即下发」
  或调 `POST /inbounds/{id}/apply`（synced 但漂移时手动下发会真正拉起，
  不是空操作）。若 `xray` 是 `running` 但端口仍不通，看 `ss -ltn` 与
  `data/xray/xray.log` 是否绑定了别的端口。
- 下发后订阅里没有新开通的 client：等 2 秒让自动下发跑完再拉订阅；若入站
  是 `failed`，按上一条排查。不要直接改库改 `sync_status`——状态只能由下发
  结果或 `POST /sync-status`（审计）写入。

## 前端管理页

```bash
cd web && npm install && npm run build   # 产物到 web/dist/，tsc + vite
cd .. && make build-go                    # Go embed 嵌进新产物
```

构建产物由 Go embed 进 `qiming` 二进制，`/` 返回的就是 React 管理页（不是占位页）。

页面与接口对照：

| 页面 | 主要接口 |
|---|---|
| 登录 | `POST /api/v1/login`（用户名/密码 + 可选动态码；401 不区分密码错还是码错，429 提示限流）；`POST /api/v1/logout`（服务端删会话） |
| 安全设置 | TOTP：`POST /api/v1/admin/totp/setup`（取 otpauth 地址与密钥，仅一次）、`POST /api/v1/admin/totp/enable`（验码开启，返回 10 个备用恢复码，仅一次）、`POST /api/v1/admin/totp/disable`（密码 + 码关闭）、`POST /api/v1/admin/totp/recovery-codes`（密码 + 码重生成）；会话：`GET /api/v1/admin/sessions`、`DELETE /api/v1/admin/sessions/{id}`、`POST /api/v1/admin/sessions/revoke-all`（保留当前会话）。会话默认 7 天（`QIMING_SESSION_TTL`），TOTP 密钥文件 `<data-dir>/totp.key` 随库备份（见 `docs/adr/ADR-021.md`） |
| 日志 | `GET /api/v1/admin/logs?server_id=&lines=&keyword=&level=`（本机读 xray.log，远端走 Agent WebSocket，Agent 离线时 503；最多 1000 行） |
| 入站管理 | `GET /api/v1/admin/inbounds`、`GET /api/v1/admin/inbounds/{id}/nodes`、`POST /api/v1/admin/inbounds`、`PATCH /api/v1/admin/inbounds/{id}`、`DELETE /api/v1/admin/inbounds/{id}`、`POST /api/v1/admin/inbounds/{id}/apply`（立即下发 / 重试）、`POST /api/v1/admin/inbounds/{id}/clone`（克隆，客户端不复制；带 `target_server_id` 为跨节点克隆）、`POST /api/v1/admin/inbounds/{id}/move`（跨节点移动，客户端跟随）、`POST /api/v1/admin/nodes/{id}/toggle` |
| 服务器与 Agent 升级 | `GET /api/v1/admin/servers`、`POST /api/v1/admin/servers`、`POST /api/v1/admin/servers/{id}/revoke`、`DELETE /api/v1/admin/servers/{id}`、`GET/POST /api/v1/admin/agent/releases`（上传/列出 Agent 发布）、`POST /api/v1/admin/servers/{id}/upgrade`（一键升级 Agent） |
| 用户与套餐 | `GET/POST /api/v1/admin/users`、`GET/POST /api/v1/admin/plans`、`GET/PATCH/DELETE /api/v1/admin/plans/{id}`、`PATCH /api/v1/admin/users/{id}`、`POST /api/v1/admin/users/{id}/password`、`DELETE /api/v1/admin/users/{id}` |
| 用户详情 / 订阅 | `GET /api/v1/users/{id}`、`GET /api/v1/admin/users/{id}/clients`、`GET /api/v1/admin/users/{id}/subscriptions`、`POST /api/v1/admin/users/{id}/clients`、`POST /api/v1/admin/users/{id}/subscriptions`、`POST /api/v1/admin/subscriptions/{id}/revoke` |
| 审计日志 | `GET /api/v1/admin/audit-logs`（`limit` / `offset` / `actor` / `action` / `resource_type` 筛选） |
| 路由规则 | `GET/POST /api/v1/admin/servers/{id}/routing/rules`、`PATCH/DELETE /api/v1/admin/routing/rules/{id}`、`POST /api/v1/admin/servers/{id}/routing/rules/reorder`、`POST /api/v1/admin/servers/{id}/routing/test`（纯演算）、`GET /api/v1/admin/servers/{id}/chains`、`POST/DELETE /api/v1/admin/inbounds/{id}/chain` |
| 出站管理 | `GET/POST /api/v1/admin/servers/{id}/outbounds`、`PATCH/DELETE /api/v1/admin/outbounds/{id}`（被引用时 409）；WARP：`POST /api/v1/admin/servers/{id}/warp/register`、`GET /api/v1/admin/servers/{id}/warp`、`DELETE /api/v1/admin/servers/{id}/warp`（见下节） |
| Telegram 机器人 | `GET /api/v1/admin/telegram/status`、`POST /api/v1/admin/telegram/settings`、`POST /api/v1/admin/telegram/test`、`POST /api/v1/admin/telegram/notify`（见下节） |
| 备份 / 恢复 | `POST /api/v1/admin/backup`（流式下载 SQLite）、`POST /api/v1/admin/restore`（multipart 字段 `file`，恢复后需重启 Master 生效） |

管理页使用流程与上面 curl 流程完全一致：登录 → 建套餐 → 建用户 → 建入站 → 开通 → 签发订阅 → 在详情页看到 Clash / SingBox / Surge / Loon / Shadowrocket / Stash / Quantumult X / Surfboard / Egern / 通用链接地址 → 吊销。订阅 token 明文只在签发当次的页面上显示一次，关闭或离开后无法再找回，只能吊销重签。详情页还能签发临时订阅（最大次数 / 过期时间，至少填一个），列表里看剩余次数与状态；临时订阅用完或过期后地址返回 410。

## 数据与备份

- SQLite 文件：`./data/qiming.db`（`QIMING_DB_DSN` 可改路径）
- TOTP 密钥文件：`./data/totp.key`（0600，首次启动自动生成；**随数据库一起备份**，丢了它就要重新绑定全部验证器）
- Xray 配置：`./data/xray/config.json`，备份保留最近 5 份于 `./data/xray/backups/`
- Agent 托管的 Xray 进程：`./data/xray/xray.pid`、`./data/xray/xray.log`
- 备份整库：打包 `./data/` 即可迁移；升级前先备份，migration 失败自动中止。

### 数据库备份 / 恢复（API）

```bash
# 备份：下载当前库（curl 带管理员会话 cookie；文件名含时间戳）
curl -fsS -b cookies.txt -o qiming-backup-YYYYMMDD-HHMMSS.db \
  http://127.0.0.1:12889/api/v1/admin/backup

# 恢复：上传 .db 文件（multipart 字段 file）。接口先校验 SQLite 文件头与
# schema_migrations 表，非法文件返回 400、原库不动；校验通过后把当前库备份
# 到 ./data/backups/ 再替换库文件。恢复本身不重启 Master——运行中的 Master
# 继续服务旧库，重启后新库才生效。
curl -fsS -b cookies.txt -F file=@qiming-backup-YYYYMMDD-HHMMSS.db \
  http://127.0.0.1:12889/api/v1/admin/restore
# => {"restored":true,"backup":"./data/backups/qiming-....db","restart_required":true}
# 然后重启 Master（docker restart / systemctl restart），再确认数据。
```

### 手动拷文件兜底（API 不可用时）

Master 停机状态下，数据库就是一个普通文件，直接拷：

```bash
# 备份（Master 必须先停，否则拷到的文件可能含未落盘的 WAL 内容）
docker stop qiming-master            # 或 systemctl stop qiming
cp ./data/qiming.db ./qiming.db.bak-YYYYMMDD
docker start qiming-master

# 恢复：停 Master → 把备份拷回原位 → 删掉同目录的 -wal / -shm（它们属于
# 旧库文件，残留会让 SQLite 在新库上重放旧帧）→ 启动 Master
docker stop qiming-master
cp ./qiming.db.bak-YYYYMMDD ./data/qiming.db
rm -f ./data/qiming.db-wal ./data/qiming.db-shm
docker start qiming-master
# 启动日志无 migration 报错、健康检查正常、登录后数据是你恢复的那份，即成功。
```

注意：恢复的库若来自旧版本，Master 启动时会自动跑 migration（与正常
升级一致）；若来自新版本（migration 已超前），启动会报错——此时只能用
同版本或更早版本的备份恢复。

### 定时扫描器

Master 每 5 分钟复核用户有效状态（`QIMING_SCAN_INTERVAL` 可配，如
`10m` / `30s`；启动时立即扫一次）。到期用户自动变 `expired` 并重新下发
相关入站；到期延长后自动恢复 `active`；超限开始 / 恢复时重新下发（状态
本身不写 `disabled`）。手动停用的用户扫描器不动；管理员账号不参与扫描。
`QIMING_AUTO_APPLY=false` 时扫描只记录（状态 + 审计日志），不下发。
扫描日志在启动日志里（`scanner: scanned N users, expired=…`，仅当有变化时
打印）与审计日志页（`user.expired` / `user.restored` / `user.over_limit` /
`user.under_limit`）。

## WARP 出站（ADR-018）

出站管理页的 WARP 卡片点「注册 WARP」即可：面板向 Cloudflare 注册一个
免费 WARP 账号（无需 Cloudflare 账号），生成 kind=warp 的出站行；之后在
路由规则或转发链里引用它，命中的流量经 WARP 出口离开。

- 前置：面板所在机器能访问 Cloudflare 客户端 API（注册是一次 HTTPS
  POST），且 Xray 所在机器能 UDP 到达 `engage.cloudflareclient.com:2408`
  （WireGuard 握手）。缺任一条件注册/隧道都会失败，面板会直接报错，
  不会静默走直连。
- 验证（真机）：注册后在路由规则里建一条域名规则指向 WARP 出站，等下发
  synced，确认 live 配置里有 wireguard 出站且 `xray -test` 通过；再经入站
  取一个页面（如 `https://cloudflare.com/cdn-cgi/trace`），确认返回的出口
  IP 属于 Cloudflare。删除 WARP 账号与出站：出站管理页的删除按钮（或
  `DELETE /api/v1/admin/servers/{id}/warp`）；被规则引用时先删规则。
- 排障：注册失败看 Master 日志与接口返回（502 = 上游/网络问题）；隧道
  不通时流量会失败而不是回落直连——先确认 UDP 2408 出口与注册状态
  （`GET /api/v1/admin/servers/{id}/warp`），再查 Xray 日志。

## Telegram 机器人（ADR-018）

1. 在 Telegram 里找 @BotFather，`/newbot` 建机器人，拿到 token
   （形如 `123456:ABC…`；token 是 secret，只贴在面板设置或环境变量里，
   不要写进文档、脚本或聊天记录）。
2. 配置 token：面板「Telegram」页填 token 保存，或启动 Master 时设
   `QIMING_TELEGRAM_BOT_TOKEN` 环境变量（面板保存的覆盖环境变量）。
3. 在 Telegram 里给机器人发 `/start`，机器人回复本会话的 chat id；
   把该 id 填进面板「管理员 chat_id」列表并保存（也可设
   `QIMING_TELEGRAM_ADMIN_CHAT_IDS` 环境变量）。
4. 验证：面板点「发送测试消息」（或 `POST /api/v1/admin/telegram/test`），
   Telegram 里应收到测试消息；在 Telegram 里发 `/status`，应收到面板总览
   （服务器/用户/入站/今日流量）。`/traffic` 看今日流量前 5 用户，
   `/nodes` 看节点状态。
5. 通知：扫描器在用户到期/超量状态变化时自动向管理员推一条汇总；面板
   「向管理员推送测试通知」可随时验证推送通路。

排障：状态页 `running=false` 先看 token 是否配好、是否启用；Master 启动
日志有 `telegram: bot @… polling` 或 `getMe failed`；token 错误时
`POST /telegram/test` 返回 502 并说明原因。机器人用长轮询，不需要给面板
开公网入站端口；换 token 后面板设置保存会原地重启轮询器。
