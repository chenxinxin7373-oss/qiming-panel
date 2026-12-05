# 3x-UI 与 MiaomiaoWu X 对比分析及复刻路线图

> 日期：2026-12-06。方法：只读分析，未复制任何一方的代码、文案、截图、商标。
> 3x-UI 来源：MHSanaei/3x-ui master 快照（GPL-3.0，只读浏览）。
> MiaomiaoWu X 来源：官方文档站 miaomiaowux.com + 公开共享模块
> `github.com/mmwx-group/mmwX-plugins`（proxyparser 的 module 路径仍写作
> `github.com/MMWOrg/mmwX-plugins/proxyparser`；任务原给的 `MMWOrg` 地址返回 404）。
> Qiming 基线：本地 main `3264556`（v0.2，3 协议 × TCP+REALITY、3 种订阅格式、
> Master-Agent、ACME、简易模式、多入站合并）。

## 一、对比表

| 功能 | 3x-UI | MiaomiaoWu X | Qiming 现状 |
|---|---|---|---|
| 协议（入站） | 14 种：vmess/vless/trojan/ss/wireguard/hysteria2/http/mixed/tunnel/tun/mtproto/amneziawg/tuic/masque；TUIC、AmneziaWG 为面板内嵌实现 | 13 协议、31 种组合：VLESS/VMess/Trojan/SS/SS2022/SOCKS5/HTTP/Hysteria2/AnyTLS/Miu/Snell/Mieru/WireGuard；AnyTLS/Miu/Snell/Mieru/WireGuard 依赖其内嵌 Xray | 5 种：VLESS/Trojan（REALITY 与 TLS）+ SS + VMess（TCP/WS）+ Hysteria2；TUIC 订阅已就绪、服务端被 Xray-core 阻塞（见 ADR-014 §5） |
| 传输 | tcp/kcp/ws/grpc/httpupgrade/xhttp/hysteria/xdrive/masque | TCP/WS/gRPC/XHTTP（含上下行分离）/UDP | TCP / WS（VMess）/ UDP（Hysteria2） |
| 安全层 | TLS/REALITY/无；flow 含 xtls-rprx-vision | REALITY/TLS/Vision/ENC/无 | REALITY + TLS（面板域名 ACME 证书，证书分发见 ADR-014 §4） |
| 入站管理 UX | 单弹窗表单（非向导）；端口默认 10000–60000 随机；UUID 服务端生成；Trojan 密码自动生成；REALITY 目标扫描弹窗、shortId/spiderX 随机按钮；备注自动生成 | 两步向导（选服务器→配参数，协议/传输/安全层按钮）；简易模式端口/UUID/密码/REALITY 密钥对全自动生成；REALITY 域名池自动探测最低延迟；JSON 右侧实时预览 | 简易模式已对齐大半（自动密钥/shortId、端口预检、dest 探测）；无随机端口默认、无 spiderX、无目标扫描弹窗 |
| 入站列表信息 | 备注/协议/端口/客户端数与邮箱清单/上下行/总流量/实时速率/到期/在线状态/启用开关 | 标签/协议/端口/用户数、行内改名/路由/中转组/TCPing/查看 Clash 配置/复制 URI/临时订阅/删除、拖动排序 | 协议/端口/客户端数/同步状态/启用开关；无流量、延迟、在线状态列 |
| 入站行内操作 | 编辑、导出、订阅导出、查看信息、复制 JSON、重置流量、克隆、移动到其他节点、挂接/解挂客户端、加入分组、删除全部客户端 | 同上 + 生成临时订阅、创建中转组、节点路由 | 复制链接、ping、节点开关、软删除；无克隆、无移动、无重置流量 |
| 路由/出站可视化 | Xray 配置页 5 个 Tab（basics/routing/dns/outbounds/balancers）；路由规则卡片+表单+测试器；出站管理+探测；负载均衡+Observatory；DNS Tab 可浏览 geosite/geoip | 转发链（经典模式+画布编排，入口→中转→出口）；节点路由（整个节点/按用户路由出站）；Tunnel（dokodemo-door）；中转组 url-test | 无：仅 freedom 出站，无 routing 字段、无 DNS、无 sniffing |
| WARP/分流 | WARP 注册/换 IP 定时任务、PIA、NordVPN、出站代理链 | （未在文档中确认同等能力） | 无 |
| 用户与套餐 | 无独立 Plan 模型；客户端分组 + 单客户端配额/到期/重置周期（日/周/月/日历续期）；IP 数限制（Fail2ban）、HWID 限制 | 套餐：流量配额、有效期、节点范围、方向倍率×节点倍率、限速、连接数；一个用户可绑多个套餐实例；到期自动摘凭据、超额 1–2 分钟摘凭据、续费视图一键 +30/+60/+90 | 用户+套餐模型有；套餐无 PATCH/DELETE/单查；到期/超限按需判定、无定时扫描器；流量统计表存在但**生产者缺失**（RecordTraffic 无调用方，超限判定恒为 0）；无续费视图、无限速 |
| 流量统计 | 按入站/客户端/出站三级统计，周期重置定时任务 | 流量信息页：服务器/节点/用户三视图；计费公式（原始上下行×方向倍率×节点倍率）；服务器实时速率 | 只有表结构，无采集、无展示 |
| 订阅格式 | 原始 URI、JSON、Clash、Mihomo、Clash-Legacy、Loon、Shadowrocket、Happ、Incy、WireGuard 设备配置；按 User-Agent 自动识别；可配备注模板/规则/远程 DNS；自定义模板；订阅负载均衡 | 10–12+ 种：Clash/ClashMeta、Surge、Loon、QX、Shadowrocket、SingBox、Stash、Surfboard、V2Ray、Egern；订阅生成页（选节点→规则模板→预览→保存）；临时订阅（限次限时）；导入外部节点/订阅（定时同步）、聚合订阅 | 5 种：Clash / SingBox / 通用链接 / Surge / Loon（含 VMess、Hysteria2、TUIC、Trojan+TLS；Surge 省 Trojan+REALITY，Loon 省 TUIC）；临时订阅已做 |
| 节点监控与测速 | 服务器状态（CPU/内存/Swap/磁盘/IO/Xray 版本）、Xray 日志查看、节点心跳/流量同步、入站实时速率、出站探测、Balancer Observatory、隧道健康监控、REALITY 专项监控 | 节点行 TCPing、测速工作台（PRO，mihomo 实测下行+延迟，可回看历史）、家用测速端（反向 WSS）、外部节点每 5 分钟真连探测、流量信息页 KPI | 健康检查 + 入站 ping + dest 探测；探针页未做（probe.go 仅接口）；无延迟采集、无测速页 |
| 安全 | 会话+CSRF、登录限流、TOTP 2FA、API Token（SHA-256 存储、scope 分级）、节点 mTLS、Fail2ban、请求体上限、安全响应头 | 账号密码 + 2FA（TOTP）+ Cloudflare Turnstile、登录限流（60 分钟 5 次锁 60 分钟）、加密客户端通道（/api/secure/*）、三种令牌（会话/API/订阅）、安全日志 | bcrypt + 会话 cookie、登录限流、订阅/Agent token 哈希存储、审计日志**只写不查**（无查看接口与页面）；无 2FA、无 IP 白名单 |
| 多服务器 | 多节点：克隆/移动入站到其他节点、节点心跳/流量同步、节点间 mTLS、SQLite 或 PostgreSQL | Master-Agent：WS（推荐）/HTTP/Pull/Auto 四种连接模式；一键安装脚本、Agent 一键升级、内联/外置 Xray 两种模式、分享服务器 | Master-Agent：WS 主 + HTTP 拉取兜底；服务器注册/吊销/删除、在线/离线 90s 判定；跨节点克隆/移动入站与 Agent 一键升级已交付（ADR-017）；PostgreSQL 未做 |
| 部署 | 安装脚本 / Docker（面板端口 2053）、systemd、PostgreSQL 可选、多平台多架构 | Docker（host 网络，面板 12889）或二进制；SQLite 或 PostgreSQL 18；ACME 支持 4 家 DNS-01 提供商 + 通配符 | Docker / systemd / 直接运行；面板 12889 或 HTTPS :8443；ACME 仅 HTTP-01/TLS-ALPN-01；SQLite 单文件 |
| 备份恢复 | 备份 SQLite（文件名含主机名与时间戳）、导入恢复、Telegram 发送备份 | 备份 ZIP 下载/上传恢复、定时同步备份到 WebDAV/S3/Google Drive | 仅 Xray live 配置备份/回滚；**无数据库备份/恢复接口** |
| 其他亮点 | Telegram/Discord 机器人、微信通知、定时任务 40+、PWA、多语言 14 种、OpenAPI 文档、Hosts 页、外部订阅导入 | 拼车市场、兑换码、Telegram Bot 与 Mini App、内置 MCP 服务、探针页可伪装公开监控页、新手教程 12 步 | 6 个前端页面；无机器人、无 PWA、无 OpenAPI 文档 |

## 二、复刻路线图

### P0：小白体验与核心管理缺口（两家都有、Qiming 没有、成本低）

1. **定时扫描器（过期/超限自动下发）**：Master 内定时任务，每 N 分钟复核用户有效状态，变化的入站重新下发。补 ADR-003 的已知缺口。约 0.5–1 天。
2. **审计日志查看**：`audit_logs` 已落库，只缺读接口与前端页面：列表 + 按操作者/对象筛选。约 0.5 天。
3. **数据库备份/恢复**：管理接口导出 SQLite 文件下载 + 上传恢复（恢复后重启 Master 生效）；RUNBOOK 写清手动拷文件兜底。约 0.5–1 天。
4. **套餐 PATCH/DELETE + 单查**：补齐套餐 CRUD（删除时有用户引用则 409）。约 0.5 天。
5. **入站克隆**：复制入站（新端口自动取空闲建议端口，凭据与客户端不复制），专家/简易共用。约 0.5 天。

### P1：协议与订阅覆盖、监控探测、流量统计（中等成本）

6. **流量采集（Xray stats API）+ 展示**：接 Xray stats 接口做生产者，入站列表与用户详情展示流量；超限判定随之真正生效。约 2–3 天。
7. **订阅格式扩展**：Surge、Loon（再往后 QX/Shadowrocket/Stash）。每个格式一个渲染器 + golden 文件，约 1 天/个。
8. **临时订阅**：限次/限时订阅 token，用完或过期自动失效。约 1 天。
9. **协议扩展**：VMess、Hysteria2、Trojan+TLS 已交付（见 ADR-014）；TUIC 服务端被 Xray-core 阻塞（无 TUIC 入站），订阅渲染已就绪、待 sidecar 子系统。
10. **探针页**：节点延迟采集与展示已交付（见 ADR-015）：后台探测器每 5 分钟拨测入站端口（TCP dial；Hysteria2 本机看 UDP 绑定表，远端暂不支持）、快照服务器心跳在线状态，历史进 `probe_history`（24h / 每目标 100 条），前端探针页含延迟折线与手动探测；探测只观测、永不触发下发。主机指标（CPU/内存/磁盘）未做——需要 Agent 上报新字段，另立项。
11. **节点分组 UI**：已交付（见 ADR-015）：`inbounds.group_name` 自由文本标签（迁移 012），列表按分组筛选、创建/编辑可填分组、改分组不 bump 版本不触发下发。分组管理是标签制（无 groups 表）；订阅按分组过滤未做（需套餐模型配合）。

### P2：大工程

12. **路由/出站可视化管理**：路由规则、出站、DNS、负载均衡、嗅探的可视化编辑。约 1–2 周。
13. **转发链/中转组**：入口→中转→出口编排、按用户路由出站。约 1–2 周。
14. **WARP / 出站代理链**。约 1 周。
15. **多服务器高级能力**：克隆/移动入站到其他节点、Agent 一键升级——已交付（见 ADR-017）：跨节点克隆（REALITY 密钥对与 SS2022 服务端密钥在目标服务器重新生成，客户端不复制）、跨节点移动（客户端跟随、源入站停用）、Agent 一键升级（Master 托管发布、SHA-256 + 预检、失败旧版继续运行）；PostgreSQL 未做。
16. **Telegram 机器人 / 通知**。约 1 周。

### 明确不做

- **3x-UI 的 GPL-3.0 代码**：不能直接复制进 Apache-2.0 仓库，只参考行为与交互设计，全部从零实现。
- **MMW X 的 AnyTLS / Miu / Snell / Mieru / WireGuard**：依赖其内嵌 Xray，官方 Xray 没有；私有协议与商标不碰。
- **拼车市场、兑换码、MCP 服务**：商业层/远期功能，不在 v0.2 范围。
- **支付/工单/多租户**：商业层另立项目（ADR-001 已定）。
