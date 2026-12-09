# MiaomiaoWu X vs 启明 Qiming — 新鲜对比（2026-12-09）

> 对照基准：MMW X 稳定版 **v0.6.4**（2026-12-04）+ 预发布 **v0.6.5-beta.8**（2026-12-09，
> 无 beta.7；beta.8 与 beta.6 指向同一 commit `61c5c1e`）。
> Qiming 基准：HEAD `78f0809`（v0.2.0 已发，ADR-028 证书误报修复）。
>
> **2026-12-09 增补**：beta.8 的更新日志已由 Releases 页直读、逐项对照本地代码核实
> （见 §12）。注意：只读了更新日志，没拉 MMW X 的实现代码核对；beta 功能到稳定版
> 可能还会改。本轮选型因此新增 ADR-034–036（§10）。
>
> **证据等级说明**：`iluobei/miaomiaowuX` 是二进制分发仓，main 分支无后端源码
> （16 个文件：install.sh、docker-compose.yml、rule_templates/ 等；前端早已迁到未公开
> 的单独仓库，`mmw-agent` 仓库 404）。本对比的 MMW X 一侧证据链为：Release 正文
> （v0.6.4 全文 + beta.5/6/8）+ 官方文档仓 `mmwx-group/miaomiaowux-docs` +
> 内核 fork `iluobei/Xray-core-mmwx` 的目录结构 + 本地 clone（`~/workspace/mmwx-reference`，
> HEAD `61c5c1e`）。凡未读到源码实现处，均按 changelog/docs 级证据标注，不冒充源码级结论。
> Qiming 一侧全部读了本地代码。

## 结论先行

MMW X 的 beta.5–beta.8 集中在四个方向：**分流画板**（按实际生效路由显示、逐台下发
负载均衡出口）、**套餐独立计费**（开计费前兼容性预检、多用户切换自动补发凭据）、
**证书上传**（API Token / MCP）、**计费口径**（流量进制、自然日续期）。Qiming 在协议
覆盖、订阅格式数量、计费倍率上已接近，差距集中在“状态板/预检/生命周期管理”这类
运营层能力，而不是协议数量。

本轮落地（ADR-029–036）：路由生效画布、一致性预检 + 孤儿凭据回收、自然日续期 +
流量进制、证书上传入口（API Token）、V3 订阅模板（Clash）、路由对账 + 画布 stale
标记、重置 Telegram 通知、启动时修复残留套餐绑定；拖拽排序同类 bug 已核查无问题。
明确不做（见 §9）：AnyTLS/Miu/Snell/Mieru/WireGuard、MCP 全量、聚合订阅、负载均衡
执行层、隧道引用计数、一键更新、初始化向导、支付/工单/多租户。

## 1. 协议 / 传输

| 维度 | MMW X | Qiming | 结论 |
|---|---|---|---|
| 入站协议 | VLESS、Trojan、VMess、SS/SS2022、Hysteria2、AnyTLS、Miu、Snell、Mieru、WireGuard、SOCKS5、HTTP（向导 31 种组合） | VLESS、Trojan、SS/SS2022、VMess、Hysteria2、SOCKS5、Tunnel（dokodemo-door） | Qiming 缺的 5 个是对方的自研/fork 内核协议（AnyTLS cherry-pick 内核 PR、Miu 自研、Snell/Mieru/WireGuard 均需 fork 内核 `Xray-core-mmwx`），按既定红线不做 |
| TUIC | 也不存在（31 种组合无 TUIC；只作为外部导入节点类型名出现） | 不存在（订阅渲染有、创建 400） | 双方都没有服务端 TUIC；不是差距 |
| 传输 | VLESS TCP/WS/gRPC/XHTTP（含 XHTTP 分离上行 CDN + 下行 REALITY）、REALITY（含 Vision）、TLS（含 Vision）、VLESS Encryption | VLESS TCP/WS/gRPC/XHTTP + REALITY/TLS、VMess TCP/WS、Trojan TCP/gRPC + REALITY/TLS、SOCKS5 | 基本对齐；Qiming 无 VLESS Encryption、XHTTP 分离模式 |
| REALITY 细节 | 防盗（防偷 tunnel + serverNames 放行规则）、Miu 探测回落 | spiderX、shortId、dest 探测 | 对齐；REALITY 防盗可作后续小项 |

## 2. 订阅格式

| 维度 | MMW X | Qiming | 结论 |
|---|---|---|---|
| 输出格式 | Clash(Meta)/Surge/Loon/QX/Shadowrocket/SingBox/Stash/Surfboard/V2Ray/Egern 共 10 种 | 10 种（同上，含 links） | 数量对齐 |
| 解析/生成 | 共享模块 proxyparser v0.5.6（跟 Sub-Store 同步） | 各格式手写渲染器 + golden 测试 | Qiming 无订阅解析器——这是聚合订阅/外部导入的前提，见 §9 |
| V3 订阅模板 | 有（见 §3） | 无（本轮 ADR-033 做 Clash 版） | **本轮补** |
| 聚合订阅 | 有：只记标签，拉取时按标签实时取节点；多机场订阅可合成一份 | 无 | 不做（需订阅解析器 + 外部拉取子系统，见 §9） |
| 外部订阅导入 | 有：订阅导入、自动更新间隔、节点名过滤、掉线重同步、“下发给普通用户”开关 | 无 | 不做，同上 |
| MLKEM 参数 | beta.5 起 Clash/Mihomo 的 VLESS 节点默认下发 MLKEM 参数 | 2026-12-05 已修（`support-x25519mlkem768`） | 不构成差距 |

## 3. V3 订阅模板（MMW X 机制）

基于 mihomo 代理组语法的声明式模板（`rule_templates/*__v3.yaml`，仓库内可见实物）：
核心是节点自动引入/筛选——`include-all`（= `include-all-proxies` +
`include-all-providers`，新增节点自动同步）、`include-type`、`filter` /
`exclude-filter` / `exclude-type`，占位符 `__PROXY_NODES__` /
`__PROXY_PROVIDERS__` 在生成时展开；5 种组类型（select/url-test/fallback/
load-balance/relay），另有“区域代理组”开关（按节点名自动匹配地区建组）；
模板可绑定到套餐（分 Clash/Surge/Loon/QX 模板位）或单个订阅文件，可设系统默认
与用户可见性；另支持 sing-box `.json` 完整配置模板与 QX `.qx` 完整配置模板两种
“整份配置”形态。

Qiming 本轮（ADR-033）：Clash 模板，`__PROXY_NODES__` 占位展开 +
`include-all` 语义（新增节点自动进入），模板可设默认、可绑定到套餐；
`__PROXY_PROVIDERS__` 暂展开为空（Qiming 无 provider 概念），filter/区域组、
sing-box/QX 整份配置形态留作后续。

## 4. 路由与画板 / 负载均衡

| 维度 | MMW X | Qiming | 结论 |
|---|---|---|---|
| 画板 | 按 Xray first-match 实际生效结果渲染（非配置原文）；共用同一出口的规则合并显示人数，悬停看用户名；“独立模式”仅显示实际使用的出口；后台同步期间保存也可复用已下发的出站 | 表格版规则编辑器 + 规则测试器 + 中转链列表（RoutingPage），无画布 | **本轮补展示层（ADR-029）**：生效视图画布 + 逐出站聚合 + 重复规则遮蔽提示 |
| 逐台下发 | 均衡器出站按服务器逐台下发，每台回执单独展示；离线服务器缺的规则记待补发，上线后只推缺失的那台 | 无负载均衡器概念；跨节点 clone/move 靠手动，Agent 一键升级 | 执行层不做（见 §9）；展示层先做“按服务器分组的规则/出站视图” |
| 负载均衡执行 | 两层：① Xray 原生 balancer（路由规则指向 balancerTag，出站按 tag 前缀成组，random/roundRobin/leastPing/leastLoad，配 observatory 探测）；② 转发链组级策略 7 种（轮询/加权/最少连接/按剩余流量/按周期/最低延迟优先/主备），策略配在被分流的组、由上一跳执行；入口组靠入口域名 DNS 解析分流 | 无 balancer；路由规则指向 freedom/blackhole/单个出站；中转链是静态链 | 不做（需 Xray balancer + observatory 设计 + 组级策略引擎，v0.3+ 再议） |
| 路由出站（用户级分流） | 每用户在父 inbound 注册专属 client（email=`<username>__<short>__<label>`），routing 规则带 `user` 字段，tag=`routed:p<父节点id>:<label>`；套餐分配时把用户子账号 email 追加进规则 `user[]` | 有按用户路由出站（ADR-024）：规则可绑 user_id，出站可绑用户 | 机制对齐；MMW 的“子账号 email 追加”与 Qiming 的 user_id 绑定是同一思想的不同实现 |
| 落地传输开关 | beta.6 起默认关闭（落地入站“不处理/只认 TOA”两终态，永不采信 PROXY 头） | 无此开关 | 小项，可随画布后续再议 |

## 5. 套餐计费

| 维度 | MMW X | Qiming | 结论 |
|---|---|---|---|
| 倍率 | 计费增量 = (上行+下行) × 方向倍率（单向 1/双向 2）× 节点倍率；转发计费 = 转发组倍率（入口×出口）× 单/双向 × 套餐转发流量倍率（`forward_traffic_multiplier`，默认 1，0.1–100）× 载体节点倍率；倍率采集时计价、历史不重算 | 方向倍率 × 节点倍率（ADR-025），到期降级 + 宽限期 + 续费视图 | 基本对齐；Qiming 缺“套餐转发流量倍率”字段（转发组倍率已在路由/中转层） |
| 独立计费前预检 | beta.5：开“分流与落地独立计费”前扫描并列出不兼容节点与原因；管理员可先修正入站，或确认让出口暂用共享计费 | 无预检；套餐倍率直接生效 | **本轮补通用版（ADR-030）**：一致性预检（孤儿凭据、断链规则、无客户入站、无凭据用户）+ 修复入口 |
| 流量进制 | beta.6 新增设置（1000/1024 切换显示与计费口径；既有口径界面 GB 按 1024³） | 无设置；前端按 1024 格式化 | **本轮补（ADR-031）**：系统设置 `traffic_unit_base`（1000/1024），前后端统一口径 |
| 自然日续期 | beta.6 新增设置：续期/重置锚定自然日（本地 0 点），而非绑定时刻起算的 24h 滚动窗口；到期日默认按套餐周期天数预填；另有 `reset_day`/`is_reset`（月重置 + 指定重置日，短月夹到月末） | 续费 +30/+60/+90/+365 天（从当前时刻起算）；`TrafficResetDay`（月重置日）已有 | **本轮补（ADR-031）**：续期锚定自然日（本地 0 点起算），到期日按周期天数预填 |
| 超额执行 | 超额摘凭据 + 10 分钟宽限后涨超 20MB 记 `traffic_leak`；`blocked_clients` 整份名单随每次流量上报捎带回 agent（WS 断了也能摘）；流量报文按（xray 实例启动时间 + 入站合计）去重、基准落库防虚高 | 5 分钟扫描器摘超额/到期用户（ADR-010）；流量经 Xray StatsService 60s 轮询（ADR-012） | 可靠性设计值得后续抄：报文去重基线 + 停用名单随上报捎带；本轮不做（需 Agent 协议改动） |
| 多套餐实例 | 一个用户可绑多个套餐实例，各自独立凭据/周期/额度/到期 | 一用户一 plan_id | 数据模型级差距，v0.3+ 再议 |

## 6. 证书管理

| 维度 | MMW X | Qiming | 结论 |
|---|---|---|---|
| ACME | DNS-01（Cloudflare/阿里云/腾讯云/Namesilo），通配符 + 根域同张 SAN，自动续期/自动部署 | autocert HTTP-01/TLS-ALPN-01（ADR-006），自动续期 + 续签后重导出（ADR-014） | 各有侧重；DNS-01（通配符）可作后续小项 |
| 上传 | 面板粘贴 PEM 上传（CA 记 manual）；**HTTPS API Token 上传**：`POST /api/admin/certificates/upload`，`Authorization: Bearer <token>` 或 `MM-Authorization: <token>`（全局或管理员个人 API Token），Body `{domain, cert_pem, key_pem}`，PEM 裸文本与 base64 双兼容，同域名已存在则更新并触发自动部署，返回 `{success:true, certificate_id:N}`；MCP `cert_*` 同流程 | 无上传入口；只有 ACME 签发 + 导出到 `certs/<domain>.crt/.key` | **本轮补（ADR-032）**：上传入口（PEM/base64 双兼容、同域名更新即重新部署）+ API Token（全局，设置里生成/轮换/吊销） |
| 部署同步 | 部署写 Nginx 证书目录；托管证书下发指纹落库 `xray_cert_sync_state`（sha256(证书‖私钥)），重启后 agent 重连不重复下发未变证书、不重启 xray；Agent 拒绝写系统目录 | 续签时重导出 + TLS 入站重应用（ADR-014 §4）；Agent 收证书包 | 思路一致；指纹去重可作后续小项 |
| 误报 | — | ADR-028 已修（重启后首次握手不再记 renewed） | — |

## 7. Tunnel / 隧道生命周期

MMW X：反向隧道（WireGuard）是核心形态——NAT 后落地机主动拨入中转机，隧道
端口默认 UDP 51820 起自动挑空闲；两端各得隧道内网地址（入口 `198.18.x.y`、
目标 `198.19.x.y`）；目标每 25 秒保活，重启/换 IP 自动重连；**隧道随引用自动
建立和回收**（转发链/节点分流/服务器路由引用某落地时自动建隧道，引用消失时回收；
同一对服务器间只有一条隧道，可承载任意多条端口转发；引用计数展示，删端口转发
保留隧道，删隧道则两端拆除）；精简落地（只装 ~9MB `meow-probe` 的机器）经反向
隧道当中转出口，中转上自动生成 `land-<ID>-tcp`（SSH）与 `land-<ID>-udp`（SOCKS）
两个出站，任一步失败整体撤回。

Qiming：Tunnel 是 dokodemo-door 入站（ADR-024），跨节点 clone/move 是手动操作，
无隧道概念、无引用计数。架构不同（MMW 是 WireGuard 反向隧道 + 精简落地机，
Qiming 是 Xray 入站转发），**本轮不做**；只记录：若将来做跨节点中转，应照
“引用计数 + 自动建/收”设计，而非手动建删。

## 8. 多用户与凭据

MMW X：入站切多用户模式后自动补发相关用户凭据和中转路由（已绑定套餐的用户自动
在该入站获得各自子账号 client + 指向该入站的中转路由补齐），无需重新开关套餐；
凭据存 `user_subaccounts` 表（email→用户名反查做流量归因）；分流删除后残留子账号
凭据自动回收（孤儿凭据回收）；MCP 有凭据修复/全量重置订阅凭据工具；beta.8 起
重置凭据可选择邮件/Telegram 通知用户。

Qiming：clients 表 + password 列（ADR-009），禁用用户级联（ADR-003），跨节点
move 时 clients 跟随（ADR-017）。缺的是“模式切换自动补发”与“孤儿回收”——
**本轮 ADR-030 补后者**（预检列出孤儿凭据 + 一键回收）；前者（切多用户自动补发）
随 V3 模板/多套餐实例再议。

## 9. MCP、运维与其他

| 维度 | MMW X | Qiming | 结论 |
|---|---|---|---|
| MCP | 主控内置 MCP 服务挂 `/mcp`（Streamable HTTP），150+ 工具（用户/套餐/服务器/节点/转发链/订阅模板/流量/证书/隧道/日志/备份…），Bearer API Token 鉴权，高危写操作带 `confirm` 须用户确认 | 无 | 不做。MCP 是 v0.3+ 的独立判断；本轮 ADR-032 的 API Token 是其鉴权前提之一 |
| 一键更新 | 面板内检查更新（稳定/预发布通道），下载 + 签名校验后自动重启；Agent 单台/批量升级 | Agent 一键升级有（ADR-017）；面板自身无一键更新 | 不做。面板自更新需“容器内替换自身”的安全设计，v0.3+ 再议；本轮只加版本信息展示（已有 `/api/v1/version`） |
| 备份恢复 | 手动 ZIP 下载/上传恢复；自动备份定时打包 + WebDAV/S3/Google Drive，按份数保留；SQLite↔PostgreSQL 18 在线迁移 | DB 备份/恢复有（VACUUM INTO + 校验恢复，ADR-010）；无自动备份、无远端存储 | 自动备份到 WebDAV/S3 在 backlog，不做 |
| 探针/测速 | 内置 + 独立 probe（WS 5 秒推送、1h/6h/24h 历史、三网回程、延迟分桶）；测速走 mihomo 内核实测（下行 8 秒 + `generate_204` 延迟，单/多线程，出口 IP 回显） | 探针页 + 延迟历史 + host metrics（ADR-015/022）；无 mihomo 测速工作台 | 测速工作台在 backlog，不做 |
| 限速/连接数 | PRO、仅内嵌 Xray：套餐级 `speed_limit_mbps` 与 `device_limit`（并发连接数），主控经 WS 推 `WSLimiterConfigPayload` 给 Agent 内核层执行 | 无 | 不做（需内嵌 Xray 内核层，stock Xray 做不到） |
| 初始化向导 | 首次访问进向导，第一个账号即管理员；v0.6.4 起首次初始化必须填有效许可证（联网激活，不可跳过；无证时除登录/初始化外全部接口 403） | 首次启动建初始 admin，无向导 | 向导在 backlog，不做；许可证机制与 Qiming 开源方向冲突，不做 |
| 许可证 | 商业许可证（激活、24h 宽限、403 门禁） | 无（Apache-2.0 开源） | 不做 |

## 10. 本轮落地清单（ADR-029–036）

1. **ADR-029 路由生效画布**：`GET /servers/{id}/routing/canvas`（按序规则 + 目标解析 +
   逐出站规则/用户聚合 + 重复匹配遮蔽提示）+ RoutingPage SVG 画布（入站 → 规则 →
   出站），按实际生效顺序渲染。
2. **ADR-030 一致性预检 + 孤儿凭据回收**：`GET /admin/consistency`（孤儿 clients、
   断链路由规则、无客户入站、无凭据用户）+ `POST /admin/consistency/repair`
   （仅删无主凭据，余下列出不自动动）。
3. **ADR-031 自然日续期 + 流量进制**：设置 `traffic_unit_base`（1000/1024）+
   `renewal_natural_day`；续期到期日锚定本地 0 点；前后端统一流量口径。
4. **ADR-032 证书上传入口**：`POST /admin/certificates/upload`（PEM/base64 双兼容，
   同域名更新即重新部署）+ 全局 API Token（生成/轮换/吊销，仅显示一次）+
   CertPage 上传表单。
5. **ADR-033 V3 订阅模板（Clash）**：templates 表 + CRUD + 套餐绑定 + 默认模板；
   `__PROXY_NODES__` 占位展开、`include-all` 语义；`__PROXY_PROVIDERS__` 暂展空。
6. **ADR-034 路由对账 + 画布 stale 标记（beta.8 (a)）**：`GET /servers/{id}/routing/reconciliation`
   （逐用户 first-match 实际出口 + 独立计费的原始出站识别 + 未命中默认出口）；
   画布标记引用已停用/已删除入站·出站的旧规则与旧链（ADR-029 已有已删除目标标签与
   逐出站用户名聚合，本项补对账与 stale 两处缺口）。
7. **ADR-035 重置通知 Telegram（beta.8 (b)）**：重置密码/流量/节点凭据时可选 Telegram
   通知用户；用户绑定 Telegram（bot `/start <绑定码>`，需 `telegram_chat_id` 字段与
   绑定设计）；通知内容不含密码/token/UUID 等秘密，只写“重置了什么 + 时间”。
   邮件通知是新子系统，延后。
8. **ADR-036 启动时修复残留套餐绑定（beta.8 (c)）**：启动扫描 `plan_id` 指向已删套餐
   的用户，按原套餐 → 默认套餐 → 清空的顺序恢复并记审计；同时进一致性预检
   （ADR-030）作第五项。Qiming 删套餐时有引用返回 409，比 MMW“删了再清理”更保守，
   缺的只是启动时扫一遍备份恢复等场景产生的孤儿 `plan_id`。
9. **(d) 拖拽排序同类 bug 核查（已核查，无需改动）**：`UpdateInboundSorts` 只写
   `sort` + `updated_at`，且要求 ids 与该服务器入站集合完全一致（防缺失/重复/越界）；
   路由规则 reorder 同理只写 `sort`。Qiming 没有 MMW 修的那类“保存顺序顺带改了
   订阅信息节点设置”的问题。

## 11. 未做清单与原因

- AnyTLS/Miu/Snell/Mieru/WireGuard：红线（fork 内核协议），不做。
- MCP 全量（150+ 工具）：v0.3+ 独立判断；本轮只铺 API Token 鉴权。
- 聚合订阅 / 外部订阅导入：需订阅解析器 + 外部拉取子系统，本轮不做；V3 模板先行。
- 负载均衡执行层（balancer/observatory/组级策略）：设计量大，v0.3+ 再议；本轮只做画布展示层。
- 隧道引用计数 / 精简落地：架构不同（WireGuard 反向隧道 vs Xray 入站转发），不做。
- 一键更新 / 初始化向导 / 自动备份远端 / 测速工作台 / 限速：backlog 保留，本轮不做。
- 多套餐实例（一用户多 plan）：数据模型级改动，v0.3+ 再议。
- VLESS Encryption、XHTTP 分离模式、REALITY 防盗、DNS-01 通配符：传输层小项，留待后续。

## 12. beta.8 增补（2026-12-09，已核实）

> 来源：v0.6.5-beta.8 Release 正文直读（beta.6 之后直接跳到 beta.8，页面上没有
> beta.7）；每项都对照 Qiming 本地代码逐项核对过。只读了更新日志，没拉 MMW X 的
> 实现代码核对；beta 功能到稳定版可能还会改。以下 (a)–(d) 按既定顺序落地，
> “不跟的”列在末尾。

### (a) v0.3 主打：画板 + 路由对账

beta.8 的画板：共用同一出口的规则合并显示人数、悬停看真实用户名、标识旧路由子节点；
路由对账识别独立计费的原始出站。Qiming 有 RoutingPage 可视化路由 + 中转链，
ADR-029 已补画板层（逐出站聚合 + 真实用户名 + 已删除目标标签 + 遮蔽提示），
缺的只是两处：逐用户 first-match 实际出口的对账视图（独立计费要认“原始出站”，
才能把倍率算到对的节点上），以及引用已停用/已删入站·出站的旧规则/旧链的 stale
标记。见 §10 第 6 项（ADR-034）。

### (b) 小胜：重置时可选 Telegram 通知用户

beta.8 起重置凭据可选择邮件/Telegram 通知用户。Qiming 的重置接口目前只写审计、
不通知任何人；Telegram 客户端已存在（`internal/telegram/telegram.go`，
SendMessage + 管理员白名单），但 User 结构没有 telegram chat_id/email 字段，
bot 命令也只对管理员。先做 Telegram（需要用户绑定设计 + 可选勾选），邮件是新
子系统、延后。见 §10 第 7 项（ADR-035）。

### (c) 小胜：启动时修复残留的套餐绑定

MMW 删套餐后启动清理残留绑定。Qiming 删套餐时有用户引用会返回 409
（`internal/store/sqlite.go:584`、`internal/api/write.go:1122`，有测试覆盖），
比“删了再清理”更保守；缺的只是启动时扫一遍孤儿 `plan_id`（比如备份恢复后产生
的），恢复到原套餐/默认套餐或清空并记审计。见 §10 第 8 项（ADR-036）。

### (d) 便宜检查：保存节点顺序时误改订阅信息节点设置

这是 MMW 修的一个 bug。Qiming 有入站拖拽排序（ADR-023），已对照代码核查：
`UpdateInboundSorts` 只写 `sort` + `updated_at`，且要求 ids 与该服务器入站集合
完全一致；路由规则 reorder 同理只写 `sort`。没有同类问题，无需改动。

### 不跟的（beta.8）

- 精简落地自动选地址族、探针重连更新隧道端点、OpenRC、保留切换前 Xray 配置：
  Qiming 只有 Tunnel 入站，没有精简落地架构，不跟。
- 按计划自动检测解锁状态（#2005）：v0.3 候选，不进第一批。
- “偷自己”预览/切换、共享套餐菜单弹窗、App 扫码登录：Qiming 没有 App、没有
  “偷自己”，不跟。
- 主控下发停用 VLESS 凭据指纹：Qiming 没有该机制；`disableUser` 已禁用全部客户端
  并吊销订阅 token，凭据也会从 Xray 配置里移除，效果等价，不跟。
