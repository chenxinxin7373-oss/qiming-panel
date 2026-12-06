# 启明 Qiming

**启明 Qiming** — an open-source Xray server management and subscription panel, built from scratch.

一个从零自研的开源 Xray 多服务器管理与订阅面板。Master-Agent 架构，Go + React，单二进制 + Docker 部署。v0.1 为单机一体（Master + 同机 Agent）；v0.2 起多服务器 Agent 正式可用（WebSocket 主通道 + HTTP 拉取兜底，见下节「多服务器 Agent」）。

> **Qiming** (启明, "morning star") is a from-scratch, open-source panel for managing Xray-core servers and generating client subscriptions (Clash / SingBox / Surge / Loon / Shadowrocket / Stash / Quantumult X / Surfboard / Egern / generic links). It is **not** a fork of any existing panel.

## v0.1 范围

- 单机一体部署：Master + 同机 Agent
- VLESS + REALITY（含 Vision）入站全生命周期：生成、校验、下发、回滚
- 用户 + 套餐 + 流量统计与超限停用
- 订阅：Clash YAML、SingBox JSON、Surge 配置、Loon 配置、Shadowrocket（base64 链接列表）、Stash YAML、Quantumult X 配置、Surfboard 配置、Egern YAML、通用链接（`?client=clash|singbox|surge|loon|shadowrocket|stash|qx|surfboard|egern|links`，不带参数时按 User-Agent 自动识别，认不出返回通用链接）；限次限时临时订阅（见 `docs/adr/ADR-013.md`）。新增五种格式的覆盖与省略规则见 `docs/adr/ADR-020.md`（QX 省略 REALITY/gRPC/XHTTP 与 Hysteria2/TUIC，Surfboard 省略 Trojan+REALITY/gRPC，Egern 省略 XHTTP 与 Trojan+gRPC；Shadowrocket 与 Stash 全量）。
- SQLite（默认）/ PostgreSQL（可选），Docker 一键部署

v0.2 已交付：多服务器 Agent 传输（WebSocket 主通道 + HTTP 拉取兜底、Agent token 鉴权、心跳与离线判定，见 `docs/adr/ADR-005.md`）；ACME 证书管理（见 `docs/adr/ADR-006.md`）；简易模式（见 `docs/adr/ADR-007.md`）；本地多入站合并下发（见 `docs/adr/ADR-008.md`）；**协议扩展 Trojan + Shadowsocks（见 `docs/adr/ADR-009.md`）**：入站协议新增 trojan（仅 + REALITY，不做 + TLS）与 shadowsocks（SS2022 默认 2022-blake3-aes-256-gcm，另支持 2022-blake3-aes-128-gcm 与 aes-128/256-gcm、chacha20-poly1305、xchacha20-poly1305）；简易模式可先选协议再建入站；订阅三种格式都出 trojan / ss 节点（SS2022 订阅密码是 `服务端密钥:用户密钥`，见 ADR-009 §3）。**订阅格式扩展 Surge / Loon 与临时订阅（见 `docs/adr/ADR-013.md`）**：订阅新增 `?client=surge|loon`（Surge 出 VLESS+REALITY 与 SS，Trojan+REALITY 因 Surge 不支持而省略并注释；Loon 三种协议都出），不带 `client` 参数时按 User-Agent 自动识别（认不出返回通用链接）；临时订阅支持 `max_uses` / `expires_at`，用完或过期返回 410，计数原子防超用。**协议扩展 VMess / Hysteria2 / Trojan+TLS（见 `docs/adr/ADR-014.md`）**：入站协议新增 vmess（TCP / WS，alterId 0，默认 aes-128-gcm）与 hysteria2（UDP + TLS，密码凭据），Trojan 新增 + TLS（面板域名 ACME 证书，证书分发见 ADR-014 §4：本地落盘 `<config-dir>/certs/<域名>.crt/.key`，远程随 Agent 命令下发，续期自动重下发）；TUIC 服务端被 Xray-core 阻塞（无 TUIC 入站），订阅渲染已就绪、待 sidecar。**传输扩展（见 `docs/adr/ADR-019.md`）**：VLESS 新增 WS+TLS / gRPC+REALITY / XHTTP+REALITY / XHTTP+TLS，VMess 新增 TCP+TLS（WS+TLS 不提供），Trojan 新增 gRPC+REALITY，入站协议新增 socks5（TCP，无加密、无 TLS，用户名 = 面板用户名、密码 = 每用户密码）；TLS 类组合只支持面板域名证书；SingBox 订阅省略 XHTTP 节点（上游 sing-box 无 XHTTP 传输），Surge 省略 Trojan+REALITY（REALITY 只支持 VLESS）。**订阅格式扩展 Shadowrocket / Stash / QX / Surfboard / Egern（见 `docs/adr/ADR-020.md`）**：订阅格式从 5 种扩到 10 种（`?client=shadowrocket|stash|qx|surfboard|egern`，无参数时按 User-Agent 自动识别，Stash 从 Clash 的 UA 映射中独立出来）；Shadowrocket 是 base64 编码的通用链接列表、Stash 是带 proxy-groups 的完整 Mihomo YAML（代理条目与 Clash 逐字节一致），QX 只出 WS+TLS 的 VLESS / +TLS 的 Trojan / VMess / SS / SOCKS5（REALITY、gRPC、XHTTP、Hysteria2、TUIC 省略并注释），Surfboard 按官方手册参数表出全部组合（Trojan+REALITY/gRPC 省略），Egern 按官方文档出原生 YAML（XHTTP 与 Trojan+gRPC 省略）；SS2022 组合密码在 QX / Surfboard / Egern 均未在真实客户端上验证。
**探针页与节点分组（见 `docs/adr/ADR-015.md`，探针修复与主机指标见 `docs/adr/ADR-022.md`）**：前端「探针监控」页展示每台服务器的在线状态（Agent 心跳）与每个入站的最近延迟（Master 拨测端口；Hysteria2 本机看 UDP 绑定表，远端暂不支持探测）；服务器行带真实延迟（本机回环拨测面板端口，远端取 Agent 心跳上报的往返）与主机指标（CPU / 内存 / 磁盘，Agent 心跳上报、本机由 Master 直接采集），本机 `xray_running` 取 live 值；后台探测器默认每 5 分钟跑一轮（`QIMING_PROBE_INTERVAL` 可配），结果写进 `probe_history`（保留最近 24 小时、每目标最多 100 条，指标历史同表同策略），探测只观测、永不触发下发；入站加自由文本分组（`group`），列表可按分组筛选，改分组不 bump 版本。**小白体验小项（见 `docs/adr/ADR-023.md`）**：简易模式新建入站默认取一个随机空闲端口（`GET /inbounds/suggest-port`，10000–60000，可改回 443；专家模式仍默认 443）；入站列表可拖动排序（`POST /inbounds/reorder`，顺序同时决定订阅节点排列与下发配置里的入站顺序，排序本身不 bump 版本）；VLESS / Trojan + REALITY 简易模式加可选 spiderX 路径（留空不设置；订阅里 Clash 与 vless:// / trojan:// 链接带 `spx`，SingBox 无对应字段故省略）。
**路由/出站可视化与中转组（见 `docs/adr/ADR-016.md`）**：路由规则、出站、DNS、嗅探的可视化编辑与转发链编排；Tunnel 入站与按用户路由出站（见 `docs/adr/ADR-024.md`）。
**跨节点克隆/移动与 Agent 一键升级（见 `docs/adr/ADR-017.md`）**：入站可克隆/移动到另一台服务器（REALITY 密钥对与 SS2022 服务端密钥在目标服务器重新生成、私钥不跨服务器传输；移动时客户端跟随、订阅自动指向新节点，源入站停用）；Master 托管 Agent 发布二进制（管理员上传），一键触发 Agent 升级（SHA-256 校验 + 预检，失败旧版本继续运行、配置不动）。
v0.2 待做：见 `docs/comparison-3x-ui-mmw.md`（P1 剩余：TUIC 服务端被 Xray-core 阻塞）。见 `docs/adr/ADR-001.md` 与架构文档。

## 快速开始

```bash
# 1. 构建（需要 Go 1.23+、Node 20+；CGO 需 gcc）
make build

# 2. 运行
./bin/qiming -addr :12889 -data-dir ./data
# 打开 http://127.0.0.1:12889/ ，健康检查：/api/v1/health
```

### 首次启动：初始管理员

首次启动时若尚无管理员，Master 会创建一个初始管理员：用户名默认为 `admin`，
密码为随机生成、**只在启动日志里打印一次**（`FIRST RUN: initial admin "admin" created with password ...`），
登录后请立即改密码（用户详情页或 `POST /api/v1/admin/users/{id}/password`）。
也可以在首次启动前用环境变量预设：`QIMING_ADMIN_USER` / `QIMING_ADMIN_PASSWORD`
（`docker-compose.yml` 与 `.env.example` 里的 `change-me-on-first-run` 只是占位，部署前务必改掉）。
面板默认监听 `12889` 端口；**不要把 12889 直接暴露到公网**，只放行自己的 IP 或走 SSH 隧道。

Docker：

```bash
# Xray-core v26.11.9 已由 Dockerfile 在构建时从官方 release 下载并校验 SHA-256
docker compose up -d
```

Xray-core 版本：**v26.11.9**（XTLS/Xray-core，2026-11-09），见 `.tools/xray/README.md`
（SHA-256 校验、下载地址）。本地开发取二进制：`.tools/xray/install.sh`。

详细步骤见 [RUNBOOK.md](RUNBOOK.md)。

## 前端管理页（v0.1）

打开 http://127.0.0.1:12889/ ，用初始管理员登录（首次启动见启动日志或 `QIMING_ADMIN_USER` / `QIMING_ADMIN_PASSWORD`），进入管理页：

- **登录页**：用户名 / 密码 + 可选动态码，`POST /api/v1/login`，会话是 HttpOnly cookie（`qiming_session`）；未登录访问管理页自动回登录页；退出调用 `POST /api/v1/logout`，服务端会话真正删除。已开启双因素认证的账号登录时还要填 6 位动态码（或备用恢复码），密码错、码错、没给码都返回同一个 401，不区分哪一步错。
- **安全设置**：双因素认证（TOTP）开启/关闭、备用恢复码（只显示一次，哈希存储、一次性）、登录会话列表与吊销（单吊销 / 吊销其他全部）。会话存在 SQLite 里，默认 7 天（`QIMING_SESSION_TTL` 可配），重启面板后仍然有效；TOTP 密钥 AES-256-GCM 加密存储，密钥文件在 `<data-dir>/totp.key`（`QIMING_TOTP_KEY` 可覆盖），见 `docs/adr/ADR-021.md`。
- **日志**：Xray 日志查看页，本机读 `<xray-config-dir>/xray.log`，远端服务器走 Agent 的 WebSocket 取（Agent 离线时明确报不可用，不显示过期日志）；行数/关键字/级别过滤，单次最多 1000 行。
- **入站管理**：列表（协议、端口、客户端数、config_version、sync_status——pending 显示“待下发到 Xray”，syncing 显示“下发中…”，failed 显示失败原因 + “重试下发”按钮；每行“复制链接”“测延迟”“克隆”）、新建默认**简易模式**（先选协议：VLESS（TCP/WS/gRPC/XHTTP）/ Trojan（TCP/gRPC）/ VMess（TCP/WS/TLS）/ Hysteria2（UDP + TLS）/ Shadowsocks / SOCKS5，传输与安全层只显示该协议的合法组合——非法组合根本选不出来；端口默认取一个随机空闲端口（可改回 443 或任意端口）；REALITY 入站可填可选的 SpiderX 路径（留空不设置，须以 / 开头）；再只填服务器、节点名、端口、REALITY 域名、指纹——SS 只选加密方法，默认 2022-blake3-aes-256-gcm；VMess 的 WS 只填路径和 Host；VLESS WS/XHTTP+TLS、VMess+TLS 与 Trojan+TLS 用面板域名的 ACME 证书，不用填域名和密钥；SOCKS5 只填端口；密钥对与 shortId 由服务器自动生成；端口提交前预检占用、域名可探测延迟选最优）、**专家模式**保留手写 settings / stream_settings JSON（协议下拉 vless / trojan / vmess / hysteria2 / shadowsocks / socks5）、编辑（简易模板建的入站用简易表单改，换域名不换密钥，SS 编辑不丢服务端密钥；保存后 version+1、自动下发）、停用、节点开关、每行“立即下发”按钮（手动触发一次下发）；列表可拖动排序（行首 ⋮⋮ 拖柄，全部分组时才可拖，顺序同时决定订阅节点排列与下发配置里的入站顺序）。入站是节点的唯一事实来源，没有单独创建节点的入口。入站变 pending 后约 1 秒内自动下发，列表每 2 秒静默刷新直到状态落定（synced/failed），无需手动轮询。
- **用户与套餐**：用户列表与创建（密码至少 8 位）、改状态/套餐/到期/流量、改密码、停用（级联禁用 clients、吊销订阅）；重新启用会恢复 grants（订阅 token 不恢复，需重新签发）。套餐列表与创建、编辑、删除（仍有用户引用时拒绝删除）。套餐有方向倍率（单向 ×1 / 双向 ×2）与到期降级（降级套餐 + 宽限期，见下「套餐计费」）；用户管理页有**续费视图**（每行 +30/+60/+90/+365 天续费与「重置流量」按钮，续费只改到期不清零用量）。列表里永远不出现 `password_hash`。
- **审计日志**：全部写操作与扫描器状态变更的列表，按操作者（用户 ID）/ 操作 / 对象类型筛选，分页查看；只追加、不删除。
- **路由规则**：按服务器的路由规则列表（域名 / IP / 端口 / 协议 / 入站分流，目标直连 / 拦截 / 自定义出站），新建、编辑、删除、启用/停用、上下移动改匹配顺序（第一条命中的规则生效）；规则可选手用户（留空 = 全部用户，选了只对该用户的流量生效——写进 Xray 路由规则的 `user` 字段，取该用户在入站上的 client UUID）；内置规则测试器（给域名/IP/端口/用户，算出会走哪个出站，不发真实流量）；转发链（每条入站选直连 / 拦截 / 指定出站，链优先于全部规则）。改动后该服务器入站标记待下发、自动重新下发。
- **Tunnel 入站**：入站页单独的 Tunnel 管理区（列表、添加、删除），dokodemo-door 把监听端口的流量转发到指定目标地址+端口，可选同时转发 UDP；Tunnel 入站不进节点列表、不产生订阅节点、不开通 client；改目标 = 删除重建；参与多入站合并下发，删除不影响其他入站。
- **出站管理**：按服务器的自定义远端出站列表（VLESS / Trojan / Shadowsocks / VMess，填远端地址、端口、凭据与传输安全），新建、编辑、启用/停用、删除；被规则或转发链引用的出站无法停用或删除。未被引用的出站不进 live 配置。
- **用户详情 / 订阅**：开通入站（生成 UUID，重复开通 409）、签发订阅（token 明文**只显示一次**，带复制按钮和 Clash / SingBox / Surge / Loon / Shadowrocket / Stash / Quantumult X / Surfboard / Egern / 通用链接十个地址）、签发临时订阅（限次 `max_uses` 和/或限时 `expires_at`，用完或过期后订阅地址返回 410）、吊销（吊销后订阅地址立即 404）。订阅列表含剩余次数 / 过期时间 / 状态，只含元数据，明文与哈希都不展示。

前端是 React 18 + Vite 5 + TypeScript，不用重型组件库（原生 CSS + system-ui），构建产物由 Go embed 进 `qiming` 二进制。

## 管理 API（写接口，v0.1）

全部写接口仅管理员可用（`RequireAdmin`），每次写操作都落 `audit_logs`。
先登录拿到会话 cookie（`qiming_session`），再按顺序调用：

```bash
BASE=http://127.0.0.1:12889
curl -s -c cookies.txt -X POST $BASE/api/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<初始管理员密码>"}'

# 1. 创建套餐
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/plans \
  -H 'Content-Type: application/json' \
  -d '{"name":"月卡","traffic_limit_bytes":107374182400,"duration_days":30}'

# 2. 创建用户（密码只传明文一次，存的是 bcrypt 哈希；响应里没有 password_hash）
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/users \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"AlicePass123","role":"user","plan_id":1,"expires_at":"2030-01-01T00:00:00Z","traffic_limit_bytes":107374182400}'

# 3. 创建入站：v0.2 接受 vless / trojan / shadowsocks / vmess / hysteria2 / socks5，其他协议 400
#    （VLESS 有 TCP+REALITY / WS+TLS / gRPC+REALITY / XHTTP+REALITY / XHTTP+TLS；Trojan 有
#     TCP+REALITY / TCP+TLS / gRPC+REALITY；VMess 是 TCP/WS 明文或 TCP+TLS；SOCKS5 是 TCP
#     无加密；TLS 类组合只用面板域名 ACME 证书，须开启 ACME；Hysteria2 同样用面板域名证书；
#     SS 方法见 ADR-009；TUIC 暂不支持）
#    面板里默认走简易模式：先选协议（VLESS / Trojan / VMess /
#    Hysteria2 / Shadowsocks / SOCKS5），传输与安全层只显示该协议的合法组合，再只填端口和
#    REALITY 域名（SS 只选加密方法，默认 2022-blake3-aes-256-gcm；VMess 的 WS 只填路径和 Host；
#    VLESS WS/XHTTP+TLS、VMess+TLS 与 Trojan+TLS 不用填域名和密钥；SOCKS5 只填端口），密钥对与
#    shortId 由服务器自动生成
#    （`POST /api/v1/admin/reality/keypair`，或简易创建时省略密钥字段
#    自动生成）。下面是专家模式的等价 curl：密钥对用
#    `xray x25519` 生成，下例的 AAAA…/AbCd… 只是占位；shortId 必填
#    （Xray 要求非空 shortIds）
#    创建后 config_version=1、sync_status=pending，并自动同步创建同名节点；
#    约 1 秒后 Master 自动下发到本机 Xray（见下节「自动下发」），无需再跑命令
#    简易模式等价调用：POST /api/v1/admin/inbounds/simple
#    -d '{"server_id":1,"port":443,"dest":"www.microsoft.com"}'
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/inbounds \
  -H 'Content-Type: application/json' \
  -d '{"server_id":1,"protocol":"vless","port":443,"name":"启明-香港-01",
       "settings":{"clients":[],"decryption":"none"},
       "stream_settings":{"network":"tcp","security":"reality",
         "realitySettings":{"dest":"www.example.com:443","serverNames":["www.example.com"],
           "privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
           "publicKey":"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
           "shortId":"a1b2c3d4","fingerprint":"chrome"}}}'

# 4. 给用户开通该入站（生成 UUID 凭据，重复开通 409）
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/users/2/clients \
  -H 'Content-Type: application/json' -d '{"inbound_id":1}'

# 5. 签发订阅 token：明文只在本次响应里返回一次，库里只存 SHA-256 哈希
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/users/2/subscriptions \
  -H 'Content-Type: application/json' -d '{}'
# 临时订阅（限次 5 次、7 天后过期；两个字段都可选，至少填一个才算临时）：
curl -s -b cookies.txt -X POST $BASE/api/v1/admin/users/2/subscriptions \
  -H 'Content-Type: application/json' -d '{"max_uses":5,"expires_at":"2026-12-13T00:00:00Z"}'
# 用返回的 token 拉订阅：
curl -s "$BASE/sub/<token>?client=clash"
curl -s "$BASE/sub/<token>?client=surge"   # Surge 配置（VLESS 各传输、VMess、Hysteria2、TUIC、Trojan+TLS、SOCKS5 与 SS；Trojan+REALITY 因 Surge 不支持而省略）
curl -s "$BASE/sub/<token>?client=loon"    # Loon 配置（VLESS 各传输、VMess、Hysteria2、Trojan、SOCKS5、SS；TUIC 因 Loon 不支持而省略）
curl -s "$BASE/sub/<token>?client=shadowrocket" # Shadowrocket：base64 编码的通用链接列表（全部协议与传输都出）
curl -s "$BASE/sub/<token>?client=stash"   # Stash：带 proxy-groups 的完整 Mihomo YAML（代理条目与 Clash 一致）
curl -s "$BASE/sub/<token>?client=qx"      # Quantumult X 配置（只出 VLESS WS+TLS、Trojan+TLS、VMess、SS、SOCKS5；REALITY/gRPC/XHTTP、Hysteria2、TUIC 省略）
curl -s "$BASE/sub/<token>?client=surfboard" # Surfboard 配置（VLESS 各传输、VMess、Hysteria2、TUIC、Trojan+TLS、SOCKS5 与 SS；Trojan+REALITY/gRPC 省略）
curl -s "$BASE/sub/<token>?client=egern"   # Egern YAML（VLESS 各传输除 XHTTP、VMess、Hysteria2、TUIC、Trojan、SOCKS5 与 SS；XHTTP 与 Trojan+gRPC 省略）
# 不带 client 参数时按 User-Agent 自动识别（Surge/Loon/Shadowrocket/Stash/Quantumult X/Surfboard/Egern/Clash/SingBox），认不出返回通用链接：
curl -s -A "Surge iOS/6.0.0" "$BASE/sub/<token>"

# 吊销订阅：POST /api/v1/admin/subscriptions/<id>/revoke
```

配套接口：`PATCH /api/v1/admin/users/{id}`（仅 status / plan_id / expires_at / traffic_limit_bytes）、
`POST /api/v1/admin/users/{id}/password`（改密码）、
`PATCH /api/v1/admin/inbounds/{id}`（改配置会重新校验，config_version+1、sync_status 回 pending）、
`POST /api/v1/admin/nodes/{id}/toggle` 与 `PATCH /api/v1/admin/nodes/{id}`（节点只改 enabled / sort / name，不提供直接创建节点的接口）、
`DELETE /api/v1/admin/users/{id}` 与 `DELETE /api/v1/admin/inbounds/{id}`（均为停用/禁用，不物理删除）。
下发相关：`GET /api/v1/admin/inbounds/{id}/desired-config`（期望配置，入站 + 全部有效
clients 合并生成）、`POST /api/v1/admin/inbounds/{id}/sync-status`（`synced`/`failed`，
走审计日志）、`POST /api/v1/admin/inbounds/{id}/apply`（手动一键下发，成功返回下发后
的入站，失败 500）。
简易模式配套接口（v0.2，ADR-007）：`POST /api/v1/admin/inbounds/simple`（只给
server_id / port / dest / fingerprint，密钥对与 shortId 省略即自动生成）、
`POST /api/v1/admin/reality/keypair`（现场生成一对 REALITY 密钥 + shortId，不落库）、
`GET /api/v1/admin/inbounds/port-check?server_id=&port=`（占用与否 + 建议端口）、
`GET /api/v1/admin/inbounds/suggest-port?server_id=`（一个随机空闲端口，简易模式新建默认，见 ADR-023）、
`POST /api/v1/admin/inbounds/reorder`（`{"server_id","ids"}`，拖动排序持久化；ids 须是该服务器的全部入站，不 bump 版本）、
`POST /api/v1/admin/reality/probe`（拨测候选域名延迟）、
`GET /api/v1/admin/inbounds/{id}/link`（第一个启用 client 的 vless:// 链接，无有效
client 时 404）、`POST /api/v1/admin/inbounds/{id}/ping`（拨入站端口测延迟）。
探针页接口（v0.2 P1，ADR-015；修复与主机指标 ADR-022）：`GET /api/v1/admin/probe`（服务器在线快照 + 入站最近延迟汇总；服务器行含 live 的 `xray_running`、`rtt_ms` 与 CPU/内存/磁盘）、
`POST /api/v1/admin/probe/run`（手动立即探测）、`GET /api/v1/admin/probe/history?target=inbound:<id>|server:<id>&limit=100`（探测历史；服务器行含指标快照）。
路由 / 出站 / 转发链（v0.2 P2，ADR-016）：出站 `GET /api/v1/admin/servers/{id}/outbounds`、
`POST /api/v1/admin/servers/{id}/outbounds`（settings 写时经 BuildOutbound 校验）、
`PATCH /api/v1/admin/outbounds/{id}`、`DELETE /api/v1/admin/outbounds/{id}`（被引用时 409）；
规则 `GET /api/v1/admin/servers/{id}/routing/rules`、`POST /api/v1/admin/servers/{id}/routing/rules`、
`PATCH /api/v1/admin/routing/rules/{id}`、`DELETE /api/v1/admin/routing/rules/{id}`、
`POST /api/v1/admin/servers/{id}/routing/rules/reorder`（`rule_ids` 须是该服务器全部规则、恰好一次）、
`POST /api/v1/admin/servers/{id}/routing/test`（纯匹配演算，不发流量，接受可选
`user_id` 按用户演算）；Tunnel 入站（v0.2，ADR-024）：复用 `POST /api/v1/admin/inbounds`
（`protocol:"tunnel"`，`settings:{"address","port","udp?"}`，`stream_settings` 须为空对象；
不建 node，返回 `node:null`）、`DELETE /api/v1/admin/inbounds/{id}`、`PATCH`；Tunnel
上开通 client 400；自环目标（回环地址 + 自身监听端口）400。按用户路由（v0.2，
ADR-024）：规则创建/PATCH 接受可选 `user_id`（`null` 清掉限定；用户须存在且在该
服务器至少一个入站上有已启用 client，否则 400）；下发时解析为该用户在该服务器
全部入站上的 client UUID，写进 Xray 路由规则的 `user` 字段；SOCKS5 入站的流量
没有 client email，按用户规则对其永不生效。
转发链 `GET /api/v1/admin/servers/{id}/chains`、`POST /api/v1/admin/inbounds/{id}/chain`
（`target_kind` 只接受 blackhole / outbound，链到 freedom 请 DELETE）、
`DELETE /api/v1/admin/inbounds/{id}/chain`。路由改动会把该服务器全部入站标 pending 并触发
自动下发（防抖合并一次）；只改名不触发。规则目标出站须是同服务器已启用的出站；
`geosite:` / `geoip:` 匹配值写时拒绝（面板不带 geo 数据文件）。
分组（v0.2 P1，ADR-015）：`POST /inbounds` 与 `POST /inbounds/simple` 接受 `group`（自由文本，空为未分组）；
`PATCH /inbounds/{id}` 接受 `group`（只改展示，不 bump `config_version`、不触发下发）；
`GET /inbounds?group=<标签>` 按分组筛选（空值 = 未分组）；克隆继承源入站的分组。
入站列表额外返回 `client_count`（启用 client 数）。期望配置无法构建时 409，下发失败 500，失败原因写进 `sync_detail`）。
零 client 不再 409（见下节「零有效 client 时下发空配置」）。开通/停用 client、
改入站、停用用户、改用户状态/到期/流量上限都会让入站 config_version+1、
sync_status 回 pending，并触发自动下发。

## 自动下发（v0.1，同机）

默认开启：入站因任何写操作变 pending 后（建入站、改入站、开通/停用 client、
停用用户、节点开关），Master 内自动下发器在约 1 秒后下发一次；1 秒内的连续多次
写操作防抖合并为一次（只下发最新版），不会每次写都重启一次 Xray。下发流程复用
既有能力：取期望配置 → `xray -test` 校验 → 备份 → 写入 → 优雅重启 Xray 进程 →
TCP 探活 → 成功置 `synced`，失败置 `failed` 并把原因写进 `sync_detail`（入站页
可见），live 配置自动回滚。失败带退避重试（初试 + 最多 3 次重试，间隔 2s/5s/10s），
重试耗尽停在 `failed` 等人工处理，不会无限重启。下发的单位是一台服务器
（ADR-008）：一次下发把该服务器上的全部入站合并成一份 live 配置——同一
服务器同一时间只允许一次下发；下发开始时记录每个入站的 `config_version`，
完成时只回写版本未变的入站的 `sync_status`——下发期间又有新写操作把版本
顶上去，本次成功也不会把新 pending 误标成 synced，新版本会重新触发一次
下发。下发失败时该服务器的全部入站都置 `failed` 并带原因，绝不出现“面板
显示 synced、Xray 实际没监听”的假状态。停用入站时它不再出现在合并配置里
（不贡献监听）；只有当服务器上全部入站都停用/零有效 client 时，live 配置
才是空配置（无监听）。

### 零有效 client 时下发空配置（ADR-003）

停用最后一名有效用户（或全部 client 过期/超限/被停用）后，期望配置不是
报错，而是空配置并正常下发：

```json
{"log": {"loglevel": "warning"}, "inbounds": [], "outbounds": [{"protocol": "freedom"}]}
```

下发后 Xray 不再监听该入站端口，已停用用户的握手失败——停用真正生效；
再次开通 client 后自动下发恢复正常配置并回到 `synced`。`desired-config`
对零 client 返回 200 + `"empty": true`，`/apply` 返回 200 `synced`，只有
真正无法构建配置时（settings / stream_settings 解析失败、不支持的协议）
才返回 409。成功下发空配置后 `sync_status` 仍是 `synced`，但 `sync_detail`
写 `empty: no active clients - inbound stopped (empty config applied)`，
入站页显示「无有效用户，已停服」而不是失败。重新启用用户时会恢复其
grants（与停用时禁用 grants 对称），但停用时已吊销的订阅 token 不恢复，
需要重新签发。

> **多入站合并下发（ADR-008）**：本机与远端 Agent 用同一份合并逻辑
> （`xrayconf.MergeConfigs`）：一台服务器的全部入站合并成一份 live 配置
> 下发。删掉一个入站时，其余入站不受影响——合并配置里仍有它们，Xray
> 继续监听。手动 `POST /inbounds/{id}/apply` 同样下发整台服务器的合并
> 配置。注意：新入站的端口若在 Docker 里跑，仍需在 compose 里手动加一
> 行端口映射再 `docker compose up -d`，否则外网连不上（见 RUNBOOK）。

- 开关：`QIMING_AUTO_APPLY=false` 关闭自动触发（手动下发仍可用）；默认开启。
  关闭后重启也不会自动恢复 Xray——重启后需对每个入站手动下发一次（见
  RUNBOOK「重启后恢复服务」），启动日志会明确警告。
- 启动时若 Xray 二进制缺失，启动日志会明确警告，`GET /api/v1/health` 返回
  `{"status":"degraded","auto_apply":"error: xray binary ... not found"}`，不会
  静默堆积 pending。

### 定时扫描器：过期 / 超限自动下发（v0.2，ADR-010）

过期与超限是时间型判定：没有写操作时，半夜到期的用户要到下一次写操作才
会被踢出 live 配置（ADR-003 §6 的已知缺口）。Master 内定时扫描器每 5
分钟复核全部非管理员用户的有效状态（`QIMING_SCAN_INTERVAL` 可配，如
`10m` / `30s`；启动时立即扫一次）：

- 到期：`active` → `expired`（状态落库），相关入站走正常自动下发流程
  （版本守卫 + 防抖 + 重试，与写操作触发的下发完全一致）；到期日被延长
  或清空后，扫描器把用户恢复为 `active` 并重新下发——停用与恢复对称。
- 超限：状态不写 `disabled`（那会和管理员手动停用混淆、无法恢复），只在
  超限开始 / 恢复（30 天流量窗口滑出）时重新下发相关入站；真正截断靠
  期望配置生成时的过滤（ADR-003）。
- 手动停用的用户扫描器不动（停用是粘性的，只能由管理员 PATCH 恢复）；
  管理员账号不参与扫描（管理员状态是登录门禁，定时器误伤会把操作员锁
  在面板外）。
- 每次扫描只在状态真的变化时写审计日志（`user.expired` / `user.restored` /
  `user.over_limit` / `user.under_limit`，操作者为空表示系统任务），无变化
  的扫描不写日志、不下发。
- `QIMING_AUTO_APPLY=false` 时扫描只记录（状态 + 审计），不下发——入站
  保持原状，直到管理员手动下发（与关闭自动触发时的其余行为一致）。

### 流量采集：Xray stats API（v0.2，ADR-012）

Master 每 60 秒拉一次本机 Xray 的 StatsService
（`QIMING_STATS_INTERVAL` 可配，如 `5s` / `2m`），按客户端 UUID
归属到用户、按入站标签归属到入站，写入 `traffic_stats` /
`inbound_traffic_stats`；查不到归属的 UUID 写入
`unattributed_traffic`（不丢弃、不算错账）。远端服务器的流量由
Agent 在每次心跳前采集，随心跳回传（WebSocket 与 HTTP 拉取模式
都一样），Master 按 `clients` 表解析。超限判定用的就是这份数据：
扫描器读 30 天窗口的用量，用户超限即重新下发相关入站（期望配置
里剔除该用户）、订阅变空、审计 `user.over_limit`。

- 入站列表显示每入站今日 / 90 天累计流量；用户列表显示 30 天**计费**用量；
  用户详情页显示今日、30 天用量与套餐进度条、超限标记与按天历史（原始
  与计费流量都显示，进度条按计费流量算）。
  接口：`GET /api/v1/admin/users/{id}/traffic`（今日、30 天窗口、
  限额、`over_limit`、按天历史，另有 `today_billed_bytes` /
  `window_billed_bytes` 与每行 `billed_bytes`）与 `GET
  /api/v1/admin/inbounds/{id}/traffic`（今日、90 天累计、按天历史）。
- 保留 90 天（`QIMING_TRAFFIC_RETENTION_DAYS`，默认 90）：每次成功
  采集后（最多每天一次）删除早于窗口的三张流量表行；套餐窗口仍
  是 30 天。`QIMING_STATS_ENABLED=false` 关闭采集。
- stats API 端口默认 10085（`QIMING_STATS_API_PORT`），只绑
  `127.0.0.1`，并进保留端口集合（ADR-011）：不能被建为入站端口。
  Agent 用 `-stats-api-port` 参数；与 Master 同机跑时必须改成别的
  端口（`scripts/e2e-agent.sh` 用 10086）。
- 验证见 `scripts/e2e-traffic.sh`（真实 Xray 客户端握手 → 流量接
  口露出增长 → 超限停服全流程；方向倍率 2 的真实流量计费 = 2 × 原始）。

### 套餐计费：节点倍率 + 方向倍率 + 到期降级 + 续费视图（v0.2，ADR-025）

计费流量 =（上行 + 下行）× 套餐方向倍率 × 入站节点倍率。方向倍率是套餐字段
（`direction_multiplier`：1 = 单向，2 = 双向，默认 1）；节点倍率是入站字段
（`billing_multiplier`：0.1–100，默认 1.0，入站表与创建/编辑表单可填，克隆/
移动继承源入站的倍率）。折算在每次采集增量落库时做一次，原始流量保留原值、
计费流量单独记一列；倍率修改只影响后续增量，**历史不重算**。用量与超限判定
（扫描器、期望配置过滤、订阅超限置空）全部用计费流量。

到期降级：套餐可配 `fallback_plan_id`（降级套餐）与 `grace_days`（宽限期天数，
默认 0 = 无宽限期，到期直接停用）。到期时扫描器自动切到降级套餐（配额与到期
按降级套餐重设，凭据与订阅不变，只重下发期望配置），宽限期内续费（PATCH
`expires_at` 延到未来）自动恢复原套餐，宽限期过后停用；降级套餐到期即停用，
不再二次降级。降级链成环时写接口 400；删除被别的套餐当降级目标、或被降级用户
当原套餐的套餐时 409。

续费视图：用户管理页「续费视图」切换，每行 +30/+60/+90/+365 天（只改到期
时间，**不清零用量**）与「重置流量」按钮（`POST
/api/v1/admin/users/{id}/reset-traffic`，管理员操作、记审计：清空该用户
`traffic_stats`，超限停服立即恢复，到期时间不动）。

### 路由 / 出站 / 转发链（v0.2 P2，ADR-016）

路由是服务器级状态：同一服务器上所有入站共享同一套规则与出站，嵌进每个入站的
期望配置、随合并下发一起生效。匹配顺序是转发链（入站级，排最前）→ 用户规则
（按 sort，第一条命中生效；规则可带 `user_id` 只对该用户生效，见下）→ 未命中走默认直连（freedom）。规则类型：域名
（普通精确、`domain:` 后缀、`keyword:` 子串、`regexp:` 正则）、IP（单个 IP 或
CIDR）、端口（`443`、`80,443`、`1000-2000`）、协议（http / tls / bittorrent）、
入站（按来源入站分流）；另可叠加 tcp/udp 网络过滤。目标出站：直连 freedom、
拦截 blackhole、自定义出站（VLESS / Trojan / Shadowsocks / VMess 远端出站，
出站管理页建，凭据只对管理员可见）。未被规则或链引用的出站不进 live 配置；
被引用的出站无法停用或删除。规则测试器是纯演算（不发流量），读已保存状态——
待下发的改动在测试里已生效、live 配置里要等下发完成。远端服务器同样生效：
Agent 收到的每条命令自带当前 spec，旧条目会被重写（restamp）后再合并，无需
改 Agent 协议。验证见 `scripts/e2e-routing.sh`。

### 按用户路由出站与 Tunnel 入站（v0.2，ADR-024）

**按用户路由**：规则的 `user_id` 限定只对该用户的流量生效（留空 = 全部用户）。
下发时解析为该用户在该服务器全部入站上的 client UUID，写进 Xray 路由规则的
`user` 字段；同一入站上多条不同用户的规则可并存，各自指向不同出站。带 `user`
的规则只匹配该用户的流量、且与其他匹配字段是 AND 关系；没有 user 的请求
（SOCKS5 入站的流量没有 client email）永远匹配不到带 user 的规则。写时校验：
用户不存在、或在该服务器没有任何已启用 client 时 400。测试器接受 `user_id`
按用户演算。

**Tunnel 入站**：`protocol:"tunnel"`（Xray dokodemo-door），监听端口的流量原样
转发到 `settings` 的目标地址+端口，可选 `udp:true` 同时转发 UDP。Tunnel 没有
client、不进节点列表、不产生订阅节点；启用即转发（零 client 空配置规则不适用）；
参与多入站合并下发，删除不影响其他入站。验证见 `scripts/e2e-tunnel-routing.sh`：
真实转发取回目标页面、bob 走 VLESS 远端出站而 alice 走默认的真实流量 A/B、
alice → blackhole 与 bob 互不干扰、删 Tunnel 后其余入站逐字节不变。

附带修掉的潜伏 bug：出站侧 REALITY 配置曾同时写 `serverName` 与 `serverNames`、
`shortId` 与 `shortIds`，Xray 26.11.9 在出站侧只认单数形式——此前没有任何规则
指过 REALITY 出站所以一直没爆出来；现在出站侧只写单数形式，入站侧不变。

### WARP 出站（v0.2 P2，ADR-018）

WARP 是 Cloudflare 的免费 WireGuard 服务，可作为一种出口：路由规则或转发链
指向它后，命中的流量经 WARP 出口离开（出口 IP 变为 Cloudflare）。出站管理页
的 WARP 卡片一键注册：面板向 Cloudflare 的客户端 API 匿名注册一台设备
（免费、无需 Cloudflare 账号），生成一个 kind=warp 的出站行（Xray
wireguard 出站：MTU 1280、reserved 取自账号 client_id、allowedIPs 全量）。
私钥由面板保管、永不展示；删除出站会同时删除账号（重新注册得新账号）。
注册需要面板所在机器能访问 Cloudflare 客户端 API，且隧道握手需要 UDP 到
`engage.cloudflareclient.com:2408`——沙箱里两者都不可用，所以真实注册与真实
隧道只在真机验证，见 ADR-018 与 `scripts/e2e-warp.sh`（mock 注册服务）。

### Telegram 机器人（v0.2 P2，ADR-018）

导航新增「Telegram」页。机器人是长轮询 Bot API 客户端（无需公网入站端口）：
Token 用环境变量 `QIMING_TELEGRAM_BOT_TOKEN` 或面板设置配置（面板保存的
覆盖环境变量；只写不读，永不回显）；管理员 chat id 列表配好后，`/status`
（面板总览）、`/traffic`（今日流量）、`/nodes`（节点状态）可在 Telegram 里
查询；给机器人发 `/start` 会回复本会话的 chat id，用于绑定。扫描器在用户
到期/超量状态变化时向管理员推送一条汇总。`POST /telegram/test` 校验 token
与投递，`POST /telegram/notify` 手动推送。没有真实 token（@BotFather 获取）
时机器人无法连接 Telegram——设置保存可验证，消息收发需真 token，见
`scripts/e2e-telegram.sh`（mock Bot API）与 RUNBOOK。

### 审计日志查看（v0.2，ADR-010）

`audit_logs` 自 v0.1 起只写不查；现补读接口与前端页：`GET /api/v1/admin/audit-logs?limit=&offset=&actor=&action=&resource_type=`
（默认 limit 50、上限 200，按 id 倒序，返回 `logs` + `total`）。`actor`
是用户 ID；`action` 精确匹配（如 `inbound.create`）；`resource_type` 是
操作的前缀（如 `inbound` 匹配 `inbound.create` / `inbound.auto_apply` /
`inbound.clone`）。审计行只追加、不删除、不修改。前端导航新增「审计日志」
页（列表 + 筛选 + 分页）。

### 数据库备份 / 恢复（v0.2，ADR-010）

- 备份：`POST /api/v1/admin/backup` 流式下载当前 SQLite 文件（`Content-Disposition: attachment`，
  文件名含时间戳）。快照用 `VACUUM INTO` 生成，与 live 库逻辑内容一致、可直接打开。
- 恢复：`POST /api/v1/admin/restore`（multipart 字段 `file`，上限 256 MiB）。
  先校验 SQLite 文件头与 `schema_migrations` 表存在（非法文件 400、不动
  原库），再把当前库备份到 `data/backups/`，然后替换库文件。**恢复本身不
  重启 Master**：运行中的 Master 继续服务旧库（打开的文件句柄），重启后
  新库才生效；响应里 `restart_required: true`，并记审计日志
  （`backup.restore`）。手动拷文件兜底见 RUNBOOK「数据与备份」。
- 入站克隆：`POST /api/v1/admin/inbounds/{id}/clone` 复制协议 / settings /
  stream_settings，节点名 + `-副本`，端口取端口预检的空闲建议端口；客户端
  不复制，新入站 `config_version=1`、`sync_status=pending`，走正常下发流程，
  审计为 `inbound.clone`。入站列表每行有「克隆」按钮。
  **跨节点克隆/移动（见 `docs/adr/ADR-017.md`）**：`POST /api/v1/admin/inbounds/{id}/clone`
  带 `{"target_server_id": N}` 时把入站克隆到另一台服务器；`POST /api/v1/admin/inbounds/{id}/move`
  带 `{"target_server_id": N}` 时把入站移到另一台服务器（等价于克隆 + 停用源入站，
  客户端跟随新入站、订阅自动指向新节点）。跨节点时 REALITY 密钥对与 SS2022
  服务端密钥在目标服务器重新生成，私钥不跨服务器传输；其余字段（dest、
  指纹、加密方法）保留。目标端口可显式指定（被占返回 409），不指定取目标
  服务器的空闲建议端口。入站列表每行有「跨节点克隆」「移动」按钮（有其他
  服务器时才显示）。
- 套餐补齐 CRUD：`GET /api/v1/admin/plans/{id}`、`PATCH /api/v1/admin/plans/{id}`
  （改名额 / 流量 / 时长 / 节点组 / 备注）、`DELETE /api/v1/admin/plans/{id}`
  （仍有用户引用时 409）。改套餐不影响已绑定的用户（配额与到期时间建用户
  时已写入用户行）。用户与套餐页的套餐表有编辑 / 删除按钮。

### 重启后恢复服务（ADR-004）

Master 重启时启动扫描会对**所有**入站做一次 ensure，而不只扫 pending：
已 synced 的入站若 Xray 进程已死、或 live 配置与期望配置不一致，会按当前
`config_version` 重新下发一次（不 bump 版本、不闪烁）；已在 sync（live
配置与期望配置逐字节一致且 Xray 正在运行）的入站跳过，不会无故重启 Xray。
零 client / 已停用的入站重启后仍停服（live 文件若残留旧配置会被纠正为空
配置）。`GET /api/v1/health` 新增 `xray` 字段（`running` / `stopped`）：
任一应服务的入站（已启用、已 synced、非空配置）存在而 Xray 未运行时，
`status` 为 `degraded`。验证见 `scripts/e2e-restart.sh`（杀 Master+Xray
后重启，约 3 秒恢复监听、版本不变、live 配置逐字节不变）。
- `syncing` 是瞬态内存状态（列表接口叠加显示），不落库；`sync_status` 落库的
  只有 pending/synced/failed，`sync_detail` 是最近一次下发失败的原因——
  成功下发空配置时例外，`sync_detail` 以 `empty:` 开头，含义是“已同步，
  但因无有效 client 而停服”（ADR-003），不是失败。
- 每次下发（自动/手动）都记审计日志（`inbound.auto_apply` / `inbound.apply`）
  与一条 Master 日志（`auto-apply: inbound <id> config_version=<v> <status>`）。
- 手动下发仍可用 `qiming-agent -apply`（见 RUNBOOK.md），两者共用同一份 live
  配置与备份目录。

> 注意：订阅里节点的 `server` 取自服务器的 `address` 字段（migration 003）。
> 启动时请用 `QIMING_SERVER_ADDRESS`（或兼容的 `QIMING_SERVER_NAME`）设成可拨号的
> 域名/IP（如 `example.com`）；`name` 只是展示名，不再当地址用。

## 多服务器 Agent（v0.2）

Master 与远端服务器上的 Agent 之间是正式传输层（设计见 `docs/adr/ADR-005.md`）：
Agent 永远主动连 Master，WebSocket（`/api/v1/agent/ws`）为主通道，
HTTP 拉取（`GET /api/v1/agent/pull`）为兜底；断线自动重连，恢复后靠
hello 差集对齐最终状态，不重放历史。下发是版本守卫的幂等操作：
重发、乱序、重复都不会把配置写坏；Agent 上线后自动追上落后的版本，
断线期间入站只停留在 `pending`，绝不谎报 synced。

### 注册与启动

1. 面板「服务器」页点「注册新服务器」，或调 `POST /api/v1/admin/servers`
   `{"name":"edge-1","address":"<Agent 服务器地址>"}`。响应里的 `token`
   明文**只显示一次**，库里只存 SHA-256 哈希——丢了就吊销重签。
2. 在 Agent 服务器上装好 `qiming-agent` 与 Xray-core（与 Master 同版本），启动：

```bash
./bin/qiming-agent -master http://<Master 地址>:12889 -token <注册时返回的 token> \
  -config-dir ./agent-xray -xray-bin /usr/local/bin/xray
# 可选：-heartbeat-interval 30s -pull-interval 30s -disable-websocket（只走 HTTP 拉取）
```

3. Agent 连上后在「服务器」页显示在线、Agent 版本、Xray 运行状态与最后心跳；
   超过 90 秒（3 个心跳周期）无心跳记为离线。建入站时选该服务器（`server_id`），
   之后开通/改入站/停用用户都由 Agent 下发，与本机流程完全一致。

管理接口：`GET /api/v1/admin/servers`（列表，含入站数/待同步数）、
`POST /api/v1/admin/servers/{id}/revoke`（吊销并重签 token，旧 token 立即失效）、
`DELETE /api/v1/admin/servers/{id}`（仅当该服务器上没有任何入站时可删；
要切断一台 Agent，吊销 token 即可）。本地服务器（`is_local`）不参与
Agent 流程，拒绝 Agent 连接与吊销/删除；单机模式行为不变。

### Agent 一键升级（ADR-017）

Master 托管 Agent 发布二进制，目录 `<data-dir>/agent-releases/<版本>/qiming-agent-<os>-<arch>`
（`-agent-releases-dir` / `QIMING_AGENT_RELEASES_DIR` 可改，默认
`<data-dir>/agent-releases`）。服务器页有「发布」卡片：上传新版本
（multipart，字段 `version`、`platform`、`binary`，单个文件上限 100MB；
版本名白名单，禁止路径穿越），再点某台服务器的「升级」选版本触发。
升级是 Master–Agent 协议里的 `upgrade` 命令（WS 推送 / 心跳应答 /
HTTP 拉取下发，与 apply-config 同通道）；Agent 下载后校验 SHA-256、
预检新二进制（`<新二进制> -version` 必须退出 0 且打印目标版本），
再把运行中的二进制换成 `.bak`、新二进制就位、`exec` 同参数重启；
新进程的 hello 带新版本，Master 把升级状态记为 `done`。预检前的任何
失败都不碰运行中的二进制并上报 `failed`，旧版本继续运行、配置不动。
服务器列表显示每台 Agent 的平台（`linux/amd64`）与升级状态
（`idle/pending/upgrading/failed/done`）。本地服务器没有 Agent，升级拒绝。
发布必须由管理员显式上传——Master 不从任何远端仓库自动拉取二进制
（供应链安全，见 ADR-017「不做」）。

验证：`scripts/e2e-crossnode.sh`（双 Agent 拓扑）：跨节点克隆 →
目标 live 配置含克隆入站 → 跨节点移动 → 真实握手 → 升级到新版本
（重连、新版本上报、仍在服务）→ 损坏发布升级失败（旧版继续运行）。

> **安全提醒**：ACME 未开启时 Master 是明文 HTTP，Agent token 以
> Bearer 头明文传输——只应在可信网络（内网/VPC）内使用，或放在反向
> 代理的 TLS 后面；不要把 Master 的 Agent 端口暴露到公网明文传输。
> 开启 ACME（下节）后 Agent 走 `https://` / `wss://`，token 不再明文。

验证：`scripts/e2e-agent.sh`（Master + Agent 双进程、临时端口）：注册 →
Agent 连上 → 下发 → Agent 侧 Xray 监听 → 改入站端口 → WS 重推同步 →
杀 Agent → 入站停留 pending → 纯拉取模式重启 → 停用/启用仍能同步 →
切回 WebSocket → 重连对齐、不重复下发。

## ACME 自动证书（v0.2）

Master 可自动向 Let's Encrypt 申请证书：面板走 HTTPS、Agent 走
`wss://`，不再明文传输 token 与登录 cookie。实现见
`internal/cert/cert.go`（`golang.org/x/crypto/acme/autocert`），
设计见 `docs/adr/ADR-006.md`。

### 开启

```bash
QIMING_ACME_ENABLED=true \
QIMING_DOMAIN=panel.example.com \
QIMING_ACME_EMAIL=admin@example.com \
QIMING_ACME_STAGING=false \
./bin/qiming -data-dir ./data
# 面板：https://panel.example.com/（:443）
# Agent：./bin/qiming-agent -master https://panel.example.com -token <token> ...
```

要求：域名已解析到 Master 的公网 IP；`80`（HTTP-01）与 `443`
（TLS-ALPN-01、面板）端口可达——两个挑战由 autocert 自动选择，
有一个通即可签发。`:443` 被占用时启动即失败退出（最常见是 443
已被 Xray 入站占用：把入站移到别的端口，或设 `QIMING_TLS_ADDR`
换面板端口）；`:80` 占不上只记 WARNING（仍可用 TLS-ALPN-01）。
开启 ACME 后不再监听明文 `:12889`，登录 cookie 带 `Secure` 标志。

### staging / production

默认 `QIMING_ACME_STAGING=true`（staging 证书不被公开信任，仅用于
验证流程，不触发 production 限流）。确认流程无误后设
`QIMING_ACME_STAGING=false` 重启，切到 production。域名与 staging
也可事后在面板「证书 / ACME」页修改（写进数据库，热切换，下次握手
按新域名签发）。

### 管理与排障

- 面板「证书 / ACME」页：当前域名、颁发者、过期时间、剩余天数、
  是否自动续期；可换域名、手动触发续期检查。
- 接口：`GET /api/v1/admin/cert/status`、
  `POST /api/v1/admin/cert/domain`、`POST /api/v1/admin/cert/renew`
  （未到期返回 `renewed:false`，不真的重签）；健康检查
  `GET /api/v1/health` 的 `tls` 字段为 `off` / `acme`。
- 证书自动续期：过期前 30 天 autocert 自动续期；缓存与 ACME 账户密钥
  在 `<data-dir>/acme`，不要删除该目录（删了会重新注册账户、重新签发）。
- 常见问题：`域名未解析`——检查 DNS A 记录指向 Master 公网 IP；
  `限流`——production 每周同域名 5 张，调试一律用 staging；
  `443 冲突`——见上；`证书一直没签发`——首次签发发生在第一个带该
  域名 SNI 的 TLS 握手时，确认有真实请求打到 `https://域名/`。

验证：`scripts/e2e-acme.sh`（本地 Pebble v1.0.1 ACME 服务器）：签发 →
HTTPS 面板 → 证书状态 → 续期检查 → 域名热切换 → Agent 走 wss://
上线并同步远程入站。真实域名签发尚未在真机上验证（见 ADR-006）。

## 合规提示

本项目定位为**自用与学习性质**的服务器管理工具。使用者应遵守所在地法律法规，维护者不对部署者的使用行为负责。**本项目不内置、不分发任何节点资源、不提供任何代理服务**，节点需由部署者自行拥有并配置。

This project is a self-hosted server-management tool for learning and personal use. Users must comply with local laws. It ships no proxy nodes and distributes no node resources.

## 架构

详见 `docs/adr/ADR-001.md`（架构决策）与各 ADR（`docs/adr/`）。

- `cmd/master` — 主控入口，产物 `qiming`，默认端口 `12889`
- `cmd/agent` — Agent 入口，产物 `qiming-agent`：同机模式 `-apply` 手动下发期望配置（管理 Xray 进程、探活、回滚；日常下发已由 Master 自动下发器接管）；v0.2 常驻远程模式 `-master <地址> -token <token>`（WebSocket 主通道 + HTTP 拉取兜底，心跳、重连、版本守卫、已应用版本持久化到 `agent-state.json`）
- `internal/api` — REST `/api/v1/` 与订阅 `/sub/`（鉴权分开）；`sync.go` 是同机自动下发器（防抖、重试、版本守卫、手动 `/apply` 端点）；`agent.go` 是 Master 侧 Agent hub（WebSocket/HTTP 端点、服务器注册/吊销/删除、心跳清理器）
- `internal/core` — 用户 / 套餐 / 节点 / 流量领域逻辑
- `internal/sub` — 订阅中间模型 + Clash / SingBox / Surge / Loon / Shadowrocket / Stash / QX / Surfboard / Egern / 通用链接 renderer + User-Agent 自动识别
- `internal/xrayconf` — VLESS+REALITY 期望配置生成（合并全部有效 clients）、`xray -test` 校验、备份（最近 5 份）、回滚、Xray 进程管理与 TCP 探活
- `.tools/xray/` — Xray-core v26.11.9 二进制（gitignored）+ `install.sh` / `README.md`（下载与 SHA-256 校验）
- `internal/agentproto` — Master-Agent 协议（信封、hello/command/commands/result/heartbeat、AppliedVersion、版本守卫、心跳与离线常量）
- `internal/store` — 仓储接口 + SQLite 实现 + 版本化 migration（10 张核心表；迁移 005 给 servers 表加 `is_local` / `xray_running`；迁移 006 新增 settings 键值表，供 ACME 配置用）
- `internal/cert` — ACME 自动证书（autocert 实现，见 ADR-006；v0.1 曾是占位）
- `internal/api/probe.go` — 探针页后端：后台探测器（默认 5 分钟一轮）、`probe_history` 读写、探针汇总/手动触发/历史接口（见 ADR-015）；探针修复与主机指标见 ADR-022（`liveServerState` 共享 live 判定、本机回环延迟、心跳 `host`/`rtt_ms`、`internal/hostmetrics` 标准库采集）。`internal/probe` 占位已随 ADR-022 删除（零引用、形状与真实设计不符）。
- `internal/hostmetrics` — 主机指标采集（CPU `/proc/stat` 增量、内存 `/proc/meminfo` MemAvailable、磁盘 `Statfs`），只用标准库、无外部依赖；Agent 与 Master 共用。
- `web/` — React + Vite + TypeScript，构建产物由 Go embed 嵌入

## 安全要点

- 所有按 ID 访问用户资源的接口强制归属校验（`internal/api/middleware.go`）
- 订阅 token 高熵随机、**只存哈希**，明文仅生成时展示一次
- 密码用 bcrypt 哈希（架构文档：argon2id / bcrypt）
- 配置下发先由 Xray 自身校验，失败不触碰现行配置；探活失败自动回滚
- 自动下发带退避重试（初试 + 最多 3 次）且版本守卫：重试耗尽停在 failed，不无限重启；下发期间的新写操作不会被旧下发误标 synced
- ACME 开启后面板只走 HTTPS、Agent 只走 wss://，登录 cookie 带 `Secure`；证书与 ACME 账户密钥只存在 `<data-dir>/acme`，不进代码、日志与 API 返回值

## 许可证

Apache License 2.0 — 见 [LICENSE](LICENSE)。
