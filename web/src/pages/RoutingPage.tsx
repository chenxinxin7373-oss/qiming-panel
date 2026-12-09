import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { api, AuthError } from '../api'
import type { Inbound, InboundChain, Outbound, RouteTestResult, RoutingRule, Server, User } from '../types'
import { ErrorBox, Loading, errText } from '../ui'

type RuleKind = RoutingRule['kind']
type TargetKind = RoutingRule['target_kind']

const KIND_LABEL: Record<RuleKind, string> = {
  domain: '域名',
  ip: 'IP',
  port: '端口',
  protocol: '协议',
  inbound: '入站',
}

const KIND_HELP: Record<RuleKind, string> = {
  domain:
    '多个用英文逗号分隔。普通域名精确匹配；domain:example.com 匹配该域名及子域名；keyword:xxx 子串匹配；regexp:... 正则匹配。不支持 geosite:（面板不带 geo 数据文件）。',
  ip: '多个用英文逗号分隔。单个 IP 精确匹配，或 CIDR（如 10.0.0.0/8）。不支持 geoip:。',
  port: 'Xray 端口写法：单个端口（443）、多个（80,443）、范围（1000-2000），可混用。',
  protocol: '多个用英文逗号分隔，取值为 Xray 可嗅探的协议名：http、tls、bittorrent。',
  inbound: '按流量来源的入站分流：选中一个入站，它的全部流量走目标出站（等价于一条转发链的单规则版）。',
}

function matchSummary(r: RoutingRule): string {
  if (r.kind === 'inbound') return `入站 #${r.inbound_id ?? '?'}` + (r.networks ? ` · ${r.networks}` : '')
  const base = r.match_text || '—'
  return r.networks ? `${base} · ${r.networks}` : base
}

function userLabel(r: RoutingRule, users: User[]): string {
  if (r.user_id == null) return '全部用户'
  const u = users.find((x) => x.id === r.user_id)
  return u ? `仅 ${u.username}` : `仅用户 #${r.user_id}`
}

function targetLabel(r: RoutingRule, outbounds: Outbound[]): string {
  if (r.target_kind === 'freedom') return '直连（freedom）'
  if (r.target_kind === 'blackhole') return '拦截（blackhole）'
  const o = outbounds.find((x) => x.id === r.target_outbound_id)
  return o ? `出站 ${o.name}` : `出站 #${r.target_outbound_id ?? '?'}（已删除？）`
}

// 目标出站徽章：直连中性、拦截红色、自定义出站蓝色。
function targetBadge(r: RoutingRule, outbounds: Outbound[]) {
  if (r.target_kind === 'freedom') return <span className="badge badge-neutral">直连（freedom）</span>
  if (r.target_kind === 'blackhole') return <span className="badge badge-bad">拦截（blackhole）</span>
  return <span className="badge badge-info">{targetLabel(r, outbounds)}</span>
}

// --- 路由生效画布（ADR-029）---
//
// 只做展示：读 GET /servers/{id}/routing/canvas，按 first-match
// 生效顺序画 入站 → 规则 → 出站。类型定义只活在这个文件里，
// 不动 web/src/types.ts。
interface CanvasRule extends RoutingRule {
  target_label: string
  user_label: string
  shadowed: boolean
  shadowed_by?: number | null
  stale: boolean
  stale_reason?: string
}

interface CanvasChain extends InboundChain {
  stale: boolean
  stale_reason?: string
}

interface CanvasOutbound {
  id?: number | null
  name: string
  kind: string
  target_kind: 'freedom' | 'blackhole' | 'outbound'
  rule_count: number
  user_count: number
  usernames: string[]
}

interface CanvasInbound {
  id: number
  name: string
  protocol: string
  port: number
  enabled: boolean
}

interface RoutingCanvasData {
  server_id: number
  rules: CanvasRule[]
  outbounds: CanvasOutbound[]
  inbounds: CanvasInbound[]
  chains: CanvasChain[]
}

const CANVAS_W = 920
const CANVAS_COL_X = [8, 320, 680]
const CANVAS_COL_W = [220, 280, 232]
const CANVAS_TOP = 30
const CANVAS_PITCH = 56
const CANVAS_NODE_H = 44

function truncate(s: string, n: number): string {
  return s.length > n ? s.slice(0, n - 1) + '…' : s
}

function RoutingCanvasSvg({ canvas }: { canvas: RoutingCanvasData }) {
  const rows = Math.max(canvas.inbounds.length, canvas.rules.length, canvas.outbounds.length, 1)
  const height = CANVAS_TOP + rows * CANVAS_PITCH + 12
  const cy = (i: number) => CANVAS_TOP + i * CANVAS_PITCH + CANVAS_NODE_H / 2
  const inboundRow = new Map(canvas.inbounds.map((ib, i) => [ib.id, i]))
  const outboundRow = new Map<string, number>()
  canvas.outbounds.forEach((o, i) => {
    outboundRow.set(o.target_kind === 'outbound' ? `outbound:${o.id}` : o.target_kind, i)
  })
  const edgePath = (x1: number, y1: number, x2: number, y2: number) =>
    `M ${x1} ${y1} C ${x1 + 60} ${y1}, ${x2 - 60} ${y2}, ${x2} ${y2}`
  const nodeFill = (shadowed: boolean) => (shadowed ? 'var(--warn-bg)' : 'var(--surface-muted)')

  return (
    <svg
      viewBox={`0 0 ${CANVAS_W} ${height}`}
      width="100%"
      role="img"
      aria-label="路由生效画布：入站、规则与出站的生效关系"
    >
      <text x={CANVAS_COL_X[0]} y={16} style={{ fill: 'var(--muted)', fontSize: 12 }}>
        入站
      </text>
      <text x={CANVAS_COL_X[1]} y={16} style={{ fill: 'var(--muted)', fontSize: 12 }}>
        规则（按匹配顺序）
      </text>
      <text x={CANVAS_COL_X[2]} y={16} style={{ fill: 'var(--muted)', fontSize: 12 }}>
        出站
      </text>

      {/* 规则的边：inbound 类规则从对应入站连到规则；所有规则连到目标出站。
          已遮蔽的规则画虚线——它永远不会有流量。已失效的规则画灰色虚线——
          它指向的东西已不在。目标出站已删除的规则没有边。 */}
      {canvas.rules.map((r, i) => {
        const edges: ReactNode[] = []
        const targetKey = r.target_kind === 'outbound' ? `outbound:${r.target_outbound_id}` : r.target_kind
        const tRow = outboundRow.get(targetKey)
        // 已失效的边是灰色虚线；已遮蔽的边是虚线（原有配色）；两者都
        // 有时按已失效算（灰色优先，仍是虚线）。
        const edgeDashed = r.shadowed || r.stale
        const edgeStroke = r.stale ? 'var(--muted)' : 'var(--border-strong)'
        const edgeOpacity = r.stale ? 0.6 : r.shadowed ? 0.45 : 0.9
        if (tRow != null) {
          edges.push(
            <path
              key={`r-o-${r.id}`}
              d={edgePath(CANVAS_COL_X[1] + CANVAS_COL_W[1], cy(i), CANVAS_COL_X[2], cy(tRow))}
              fill="none"
              style={{
                stroke: edgeStroke,
                strokeWidth: 1.5,
                strokeDasharray: edgeDashed ? '4 3' : undefined,
                opacity: edgeOpacity,
              }}
            />,
          )
        }
        if (r.kind === 'inbound' && r.inbound_id != null) {
          const sRow = inboundRow.get(r.inbound_id)
          if (sRow != null) {
            edges.push(
              <path
                key={`i-r-${r.id}`}
                d={edgePath(CANVAS_COL_X[0] + CANVAS_COL_W[0], cy(sRow), CANVAS_COL_X[1], cy(i))}
                fill="none"
                style={{
                  stroke: edgeStroke,
                  strokeWidth: 1.5,
                  strokeDasharray: edgeDashed ? '4 3' : undefined,
                  opacity: edgeOpacity,
                }}
              />,
            )
          }
        }
        return edges
      })}

      {/* 转发链的边：入站直通目标出站，跳过所有规则（链的优先级最高）。
          蓝色虚线，与规则边区分；已失效的链画灰色虚线。 */}
      {canvas.chains
        .filter((c) => c.enabled)
        .map((c) => {
          const sRow = inboundRow.get(c.inbound_id)
          const targetKey = c.target_kind === 'outbound' ? `outbound:${c.target_outbound_id}` : c.target_kind
          const tRow = outboundRow.get(targetKey)
          if (sRow == null || tRow == null) return null
          return (
            <path
              key={`chain-${c.id}`}
              d={edgePath(CANVAS_COL_X[0] + CANVAS_COL_W[0], cy(sRow), CANVAS_COL_X[2], cy(tRow))}
              fill="none"
              style={{
                stroke: c.stale ? 'var(--muted)' : 'var(--accent)',
                strokeWidth: 1.5,
                strokeDasharray: '6 4',
                opacity: c.stale ? 0.6 : 0.7,
              }}
            />
          )
        })}

      {canvas.inbounds.map((ib, i) => (
        <g key={`ib-${ib.id}`} opacity={ib.enabled ? 1 : 0.55}>
          <rect
            x={CANVAS_COL_X[0]}
            y={CANVAS_TOP + i * CANVAS_PITCH}
            width={CANVAS_COL_W[0]}
            height={CANVAS_NODE_H}
            rx={8}
            style={{ fill: 'var(--surface-muted)', stroke: 'var(--border)' }}
          />
          <text
            x={CANVAS_COL_X[0] + 10}
            y={CANVAS_TOP + i * CANVAS_PITCH + 18}
            style={{ fill: 'var(--text)', fontSize: 12, fontWeight: 600 }}
          >
            :{ib.port}（{ib.protocol}）
          </text>
          <text
            x={CANVAS_COL_X[0] + 10}
            y={CANVAS_TOP + i * CANVAS_PITCH + 36}
            style={{ fill: 'var(--muted)', fontSize: 11 }}
          >
            {truncate(ib.name, 24)}
          </text>
        </g>
      ))}

      {canvas.rules.map((r, i) => (
        <g key={`rule-${r.id}`} opacity={r.enabled ? 1 : 0.55}>
          <rect
            x={CANVAS_COL_X[1]}
            y={CANVAS_TOP + i * CANVAS_PITCH}
            width={CANVAS_COL_W[1]}
            height={CANVAS_NODE_H}
            rx={8}
            style={{ fill: nodeFill(r.shadowed), stroke: 'var(--border)' }}
          />
          <text
            x={CANVAS_COL_X[1] + 10}
            y={CANVAS_TOP + i * CANVAS_PITCH + 18}
            style={{ fill: 'var(--text)', fontSize: 12, fontWeight: 600 }}
          >
            #{i + 1} · {KIND_LABEL[r.kind]}
          </text>
          <text
            x={CANVAS_COL_X[1] + 10}
            y={CANVAS_TOP + i * CANVAS_PITCH + 36}
            style={{ fill: 'var(--muted)', fontSize: 11 }}
          >
            {truncate(matchSummary(r), 26)}
          </text>
          {/* 已失效与已遮蔽徽章并存：右对齐依次排开，悬停看失效原因。 */}
          {r.stale && (
            <g>
              <title>{r.stale_reason}</title>
              <rect
                x={CANVAS_COL_X[1] + CANVAS_COL_W[1] - 62 - (r.shadowed ? 56 : 0)}
                y={CANVAS_TOP + i * CANVAS_PITCH + 6}
                width={52}
                height={16}
                rx={8}
                style={{ fill: 'var(--warn-bg)' }}
              />
              <text
                x={CANVAS_COL_X[1] + CANVAS_COL_W[1] - 36 - (r.shadowed ? 56 : 0)}
                y={CANVAS_TOP + i * CANVAS_PITCH + 18}
                textAnchor="middle"
                style={{ fill: 'var(--warn-text)', fontSize: 10 }}
              >
                已失效
              </text>
            </g>
          )}
          {r.shadowed && (
            <g>
              <rect
                x={CANVAS_COL_X[1] + CANVAS_COL_W[1] - 62}
                y={CANVAS_TOP + i * CANVAS_PITCH + 6}
                width={52}
                height={16}
                rx={8}
                style={{ fill: 'var(--danger-bg)' }}
              />
              <text
                x={CANVAS_COL_X[1] + CANVAS_COL_W[1] - 36}
                y={CANVAS_TOP + i * CANVAS_PITCH + 18}
                textAnchor="middle"
                style={{ fill: 'var(--danger-text)', fontSize: 10 }}
              >
                已遮蔽
              </text>
            </g>
          )}
        </g>
      ))}

      {canvas.outbounds.map((o, i) => (
        <g key={`ob-${o.target_kind}-${o.id ?? 'v'}`}>
          <rect
            x={CANVAS_COL_X[2]}
            y={CANVAS_TOP + i * CANVAS_PITCH}
            width={CANVAS_COL_W[2]}
            height={CANVAS_NODE_H}
            rx={8}
            style={{
              fill: o.target_kind === 'blackhole' ? 'var(--danger-bg)' : 'var(--surface-muted)',
              stroke: 'var(--border)',
            }}
          />
          <text
            x={CANVAS_COL_X[2] + 10}
            y={CANVAS_TOP + i * CANVAS_PITCH + 18}
            style={{ fill: 'var(--text)', fontSize: 12, fontWeight: 600 }}
          >
            {truncate(o.name, 22)}
          </text>
          <text
            x={CANVAS_COL_X[2] + 10}
            y={CANVAS_TOP + i * CANVAS_PITCH + 36}
            style={{ fill: 'var(--muted)', fontSize: 11 }}
          >
            {o.rule_count === 0 ? '无规则' : `${o.rule_count} 条规则 · ${truncate(o.usernames.join('、'), 22)}`}
          </text>
        </g>
      ))}
    </svg>
  )
}

export default function RoutingPage({ onAuthError }: { onAuthError: () => void }) {
  const [servers, setServers] = useState<Server[]>([])
  const [serverId, setServerId] = useState<number>(1)
  const [rules, setRules] = useState<RoutingRule[]>([])
  const [outbounds, setOutbounds] = useState<Outbound[]>([])
  const [inbounds, setInbounds] = useState<Inbound[]>([])
  const [chains, setChains] = useState<InboundChain[]>([])
  const [users, setUsers] = useState<User[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  // 生效画布：默认展开；接口未接线或加载失败时只影响画布区。
  const [canvas, setCanvas] = useState<RoutingCanvasData | null>(null)
  const [canvasOpen, setCanvasOpen] = useState(true)

  // Rule form.
  const [editing, setEditing] = useState<RoutingRule | null>(null)
  const [creating, setCreating] = useState(false)
  // 规则列表工具栏：客户端搜索（名称 / 匹配值）+ 类型筛选。
  const [ruleSearch, setRuleSearch] = useState('')
  const [kindFilter, setKindFilter] = useState<'all' | RuleKind>('all')
  const [ruleName, setRuleName] = useState('')
  const [ruleKind, setRuleKind] = useState<RuleKind>('domain')
  const [matchText, setMatchText] = useState('')
  const [ruleInboundId, setRuleInboundId] = useState('')
  const [ruleUserId, setRuleUserId] = useState('')
  const [netTCP, setNetTCP] = useState(false)
  const [netUDP, setNetUDP] = useState(false)
  const [targetKind, setTargetKind] = useState<TargetKind>('freedom')
  const [targetOutboundId, setTargetOutboundId] = useState('')
  const [saving, setSaving] = useState(false)

  // Tester.
  const [testDomain, setTestDomain] = useState('')
  const [testIP, setTestIP] = useState('')
  const [testPort, setTestPort] = useState('')
  const [testNetwork, setTestNetwork] = useState('')
  const [testProtocol, setTestProtocol] = useState('')
  const [testInboundId, setTestInboundId] = useState('')
  const [testUserId, setTestUserId] = useState('')
  const [testResult, setTestResult] = useState<RouteTestResult | null>(null)
  const [testing, setTesting] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const [svs, rs, obs, ibs, chs, us] = await Promise.all([
        api.get<Server[]>('/api/v1/admin/servers'),
        api.get<RoutingRule[]>(`/api/v1/admin/servers/${serverId}/routing/rules`),
        api.get<Outbound[]>(`/api/v1/admin/servers/${serverId}/outbounds`),
        api.get<Inbound[]>(`/api/v1/admin/inbounds?server_id=${serverId}`),
        api.get<InboundChain[]>(`/api/v1/admin/servers/${serverId}/chains`),
        api.get<User[]>('/api/v1/admin/users'),
      ])
      setServers(svs)
      setRules(rs)
      setOutbounds(obs)
      setInbounds(ibs)
      setChains(chs)
      setUsers(us)
      try {
        const c = await api.get<RoutingCanvasData>(`/api/v1/admin/servers/${serverId}/routing/canvas`)
        setCanvas(c)
      } catch (e) {
        // 画布接口未接线（router.go 由父任务统一接线）或加载失败时，
        // 画布区显示提示，规则表与测试器不受影响。
        if (e instanceof AuthError) return onAuthError()
        setCanvas(null)
      }
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setLoading(false)
    }
  }, [onAuthError, serverId])

  useEffect(() => {
    void load()
  }, [load])

  function networksValue(): string {
    if (netTCP && netUDP) return 'tcp,udp'
    if (netTCP) return 'tcp'
    if (netUDP) return 'udp'
    return ''
  }

  function startCreate() {
    setEditing(null)
    setCreating(true)
    setRuleName('')
    setRuleKind('domain')
    setMatchText('')
    setRuleInboundId('')
    setRuleUserId('')
    setNetTCP(false)
    setNetUDP(false)
    setTargetKind('freedom')
    setTargetOutboundId('')
    setErr('')
  }

  function startEdit(r: RoutingRule) {
    setCreating(false)
    setEditing(r)
    setRuleName(r.name ?? '')
    setRuleKind(r.kind)
    setMatchText(r.match_text)
    setRuleInboundId(r.inbound_id != null ? String(r.inbound_id) : '')
    setRuleUserId(r.user_id != null ? String(r.user_id) : '')
    const nets = (r.networks ?? '').split(',').map((x) => x.trim())
    setNetTCP(nets.includes('tcp'))
    setNetUDP(nets.includes('udp'))
    setTargetKind(r.target_kind)
    setTargetOutboundId(r.target_outbound_id != null ? String(r.target_outbound_id) : '')
    setErr('')
  }

  function cancelForm() {
    setCreating(false)
    setEditing(null)
  }

  async function saveRule() {
    setSaving(true)
    setErr('')
    try {
      const body = {
        name: ruleName.trim(),
        kind: ruleKind,
        match_text: ruleKind === 'inbound' ? '' : matchText.trim(),
        inbound_id: ruleKind === 'inbound' && ruleInboundId ? Number(ruleInboundId) : null,
        networks: networksValue(),
        target_kind: targetKind,
        target_outbound_id: targetKind === 'outbound' && targetOutboundId ? Number(targetOutboundId) : null,
        user_id: ruleUserId ? Number(ruleUserId) : null,
      }
      if (creating) {
        await api.post<RoutingRule>(`/api/v1/admin/servers/${serverId}/routing/rules`, body)
        setNotice('路由规则已创建，该服务器的入站已标记待下发（自动下发会把新规则写进 live 配置）。')
      } else if (editing) {
        await api.patch<RoutingRule>(`/api/v1/admin/routing/rules/${editing.id}`, body)
        setNotice('路由规则已保存，该服务器的入站已标记待下发。')
      }
      cancelForm()
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setSaving(false)
    }
  }

  async function toggleRule(r: RoutingRule) {
    setErr('')
    try {
      await api.patch<RoutingRule>(`/api/v1/admin/routing/rules/${r.id}`, { enabled: !r.enabled })
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function removeRule(r: RoutingRule) {
    if (!window.confirm(`确定删除规则「${r.name || matchSummary(r)}」吗？`)) return
    setErr('')
    try {
      await api.del(`/api/v1/admin/routing/rules/${r.id}`)
      setNotice('路由规则已删除，该服务器的入站已标记待下发。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function moveRule(idx: number, dir: -1 | 1) {
    const next = [...rules]
    const j = idx + dir
    if (j < 0 || j >= next.length) return
    ;[next[idx], next[j]] = [next[j], next[idx]]
    setErr('')
    try {
      await api.post<RoutingRule[]>(`/api/v1/admin/servers/${serverId}/routing/rules/reorder`, {
        rule_ids: next.map((r) => r.id),
      })
      setNotice('匹配顺序已调整，该服务器的入站已标记待下发。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function runTest() {
    setTesting(true)
    setErr('')
    setTestResult(null)
    try {
      const res = await api.post<RouteTestResult>(`/api/v1/admin/servers/${serverId}/routing/test`, {
        domain: testDomain.trim() || undefined,
        ip: testIP.trim() || undefined,
        port: testPort ? Number(testPort) : undefined,
        network: testNetwork || undefined,
        protocol: testProtocol.trim() || undefined,
        inbound_id: testInboundId ? Number(testInboundId) : undefined,
        user_id: testUserId ? Number(testUserId) : undefined,
      })
      setTestResult(res)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setTesting(false)
    }
  }

  const chainByInbound = new Map(chains.map((c) => [c.inbound_id, c]))

  async function setChain(inboundId: number, value: string) {
    setErr('')
    try {
      if (value === 'freedom') {
        await api.del(`/api/v1/admin/inbounds/${inboundId}/chain`)
        setNotice('转发链已删除：该入站恢复直连。')
      } else if (value === 'blackhole') {
        await api.post(`/api/v1/admin/inbounds/${inboundId}/chain`, { target_kind: 'blackhole' })
        setNotice('转发链已设置：该入站的流量将被拦截。')
      } else {
        await api.post(`/api/v1/admin/inbounds/${inboundId}/chain`, {
          target_kind: 'outbound',
          target_outbound_id: Number(value),
        })
        setNotice('转发链已设置，该服务器的入站已标记待下发。')
      }
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  if (loading) return <Loading />

  const showForm = creating || editing !== null
  const enabledOutbounds = outbounds.filter((o) => o.enabled)
  // 客户端过滤后的规则（只影响展示；匹配顺序仍按 sort，不参与排序）。
  const rq = ruleSearch.trim().toLowerCase()
  const visibleRules = rules.filter((r) => {
    if (kindFilter !== 'all' && r.kind !== kindFilter) return false
    if (!rq) return true
    return (
      (r.name ?? '').toLowerCase().includes(rq) ||
      matchSummary(r).toLowerCase().includes(rq) ||
      targetLabel(r, outbounds).toLowerCase().includes(rq)
    )
  })

  return (
    <section>
      <div className="page-head">
        <h2>路由规则</h2>
        <button className="btn" onClick={startCreate}>
          新建规则
        </button>
      </div>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {notice && (
        <div className="ok">
          {notice}{' '}
          <button className="btn btn-ghost btn-sm" onClick={() => setNotice('')}>
            关闭
          </button>
        </div>
      )}
      <p className="muted">
        路由规则决定流量从哪个出站离开：按顺序逐条匹配，第一条命中的规则生效，未命中任何规则的走默认直连（freedom）。
        优先级是：转发链（入站级，最高）→ 用户规则（按下面列表的顺序）→ 默认直连。规则可以限定只对某一个用户生效（留空 = 全部用户）：
        同一入站上可以有多条不同用户的规则，各走各的出站。规则与转发链按服务器生效，当前服务器：
        <select
          value={serverId}
          onChange={(e) => setServerId(Number(e.target.value))}
          aria-label="服务器"
          style={{ marginLeft: 8 }}
        >
          {servers.map((sv) => (
            <option key={sv.id} value={sv.id}>
              {sv.name}
              {sv.is_local ? '（本机）' : ''}
            </option>
          ))}
        </select>
      </p>

      <div className="card">
        <h3>规则测试器</h3>
        <p className="muted">
          <small>
            只做规则匹配演算，不发真实流量。按当前已保存的规则（含转发链）计算：给定流量会命中哪个出站。
            测试读的是已保存的状态——待下发的改动在这里已生效，live 配置里要等下发完成。
          </small>
        </p>
        <div className="form-grid">
          <label className="field">
            <span>域名</span>
            <input value={testDomain} onChange={(e) => setTestDomain(e.target.value)} placeholder="www.example.com" />
          </label>
          <label className="field">
            <span>IP</span>
            <input value={testIP} onChange={(e) => setTestIP(e.target.value)} placeholder="203.0.113.10" />
          </label>
          <label className="field">
            <span>端口</span>
            <input
              value={testPort}
              onChange={(e) => setTestPort(e.target.value)}
              placeholder="443"
              inputMode="numeric"
            />
          </label>
          <label className="field">
            <span>网络</span>
            <select value={testNetwork} onChange={(e) => setTestNetwork(e.target.value)}>
              <option value="">（不限）</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </label>
          <label className="field">
            <span>嗅探协议</span>
            <input
              value={testProtocol}
              onChange={(e) => setTestProtocol(e.target.value)}
              placeholder="http / tls / bittorrent"
            />
          </label>
          <label className="field">
            <span>来源入站</span>
            <select value={testInboundId} onChange={(e) => setTestInboundId(e.target.value)}>
              <option value="">（不限）</option>
              {inbounds.map((ib) => (
                <option key={ib.id} value={ib.id}>
                  :{ib.port}（{ib.protocol}）
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>用户（按用户规则演算时必填）</span>
            <select value={testUserId} onChange={(e) => setTestUserId(e.target.value)}>
              <option value="">（不指定用户）</option>
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username}
                </option>
              ))}
            </select>
            <small>不指定用户时，按用户限定的规则永远不命中——和真实流量没有身份时一样。</small>
          </label>
        </div>
        <div className="row">
          <button className="btn" onClick={() => void runTest()} disabled={testing}>
            {testing ? '计算中…' : '测试匹配'}
          </button>
          {testResult && (
            <span>
              结果：
              {testResult.matched ? (
                <>
                  命中
                  {testResult.source === 'chain'
                    ? `转发链（入站 #${testResult.inbound_id}）`
                    : `规则 #${testResult.rule_id}`}
                  ，走出站 <code>{testResult.outbound_tag}</code>
                </>
              ) : (
                <>
                  未命中任何规则，走默认出站 <code>{testResult.outbound_tag}</code>
                </>
              )}
            </span>
          )}
        </div>
      </div>

      <div className="card">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <h3 style={{ margin: 0, flex: 1 }}>生效视图</h3>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setCanvasOpen((v) => !v)}
            aria-expanded={canvasOpen}
          >
            {canvasOpen ? '收起 ▾' : '展开 ▸'}
          </button>
        </div>
        {canvasOpen && (
          <>
            <p className="muted">
              <small>
                按 Xray first-match 的实际生效顺序画：左列入站 → 中列规则（数字 = 匹配顺序）→
                右列出站。实线边是规则的走向；蓝色虚线边是转发链（入站直通出站，跳过所有规则）；
                标「已遮蔽」的规则与更早的规则完全重复，永远不会命中；标「已失效」的规则引用了已停用或已删除的入站、出站或用户。
              </small>
            </p>
            {canvas == null ? (
              <div className="empty">生效视图加载失败，刷新页面重试。</div>
            ) : canvas.rules.length === 0 && canvas.inbounds.length === 0 ? (
              <div className="empty">这台服务器还没有入站和规则，全部流量默认直连。</div>
            ) : (
              <>
                <RoutingCanvasSvg canvas={canvas} />
                {canvas.rules.some((r) => r.shadowed) && (
                  <p className="muted">
                    <small>
                      有 {canvas.rules.filter((r) => r.shadowed).length}{' '}
                      条规则被遮蔽：与更早的规则 kind、匹配值、入站完全相同，first-match
                      下永远走不到。删掉或改掉它们可以减少误会。
                    </small>
                  </p>
                )}
                {canvas.rules.some((r) => r.stale) && (
                  <p className="muted">
                    <small>
                      有 {canvas.rules.filter((r) => r.stale).length}{' '}
                      条规则已失效：绑定的入站已停用或已删除、目标出站已删除，或限定的用户已删除。它们仍在匹配顺序里占位，但指向的东西已不在，改掉或删掉它们。
                      {canvas.chains.some((c) => c.stale) &&
                        `另有 ${canvas.chains.filter((c) => c.stale).length} 条转发链已失效。`}
                    </small>
                  </p>
                )}
              </>
            )}
          </>
        )}
      </div>

      <h3>路由规则（按匹配顺序）</h3>
      {rules.length === 0 ? (
        <div className="empty">这台服务器还没有路由规则，全部流量默认直连。点右上角「新建规则」添加第一条。</div>
      ) : (
        <>
          <div className="toolbar">
            <input
              className="toolbar-search"
              type="search"
              value={ruleSearch}
              onChange={(e) => setRuleSearch(e.target.value)}
              placeholder="搜索规则名称、匹配值或目标…"
              aria-label="搜索路由规则"
            />
            <div className="row" role="group" aria-label="规则类型筛选">
              {(['all', 'domain', 'ip', 'port', 'protocol', 'inbound'] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  className={kindFilter === k ? 'chip active' : 'chip'}
                  onClick={() => setKindFilter(k)}
                >
                  {k === 'all' ? '全部类型' : KIND_LABEL[k]}
                </button>
              ))}
            </div>
            <span className="muted">
              共 {rules.length} 条规则，筛选出 {visibleRules.length} 条
            </span>
          </div>
          {visibleRules.length === 0 ? (
            <div className="empty">没有匹配的规则，换个关键词或筛选条件试试。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>顺序</th>
                    <th>名称</th>
                    <th>类型</th>
                    <th>匹配</th>
                    <th>用户</th>
                    <th>目标出站</th>
                    <th>启用</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleRules.map((r) => {
                    const idx = rules.indexOf(r)
                    return (
                      <tr key={r.id}>
                        <td>{r.sort}</td>
                        <td>{r.name || <span className="muted">—</span>}</td>
                        <td>
                          <span className="badge badge-neutral">{KIND_LABEL[r.kind]}</span>
                        </td>
                        <td>
                          <code>{matchSummary(r)}</code>
                        </td>
                        <td>{userLabel(r, users)}</td>
                        <td>{targetBadge(r, outbounds)}</td>
                        <td>
                          {r.enabled ? (
                            <span className="badge badge-ok">启用</span>
                          ) : (
                            <span className="badge badge-bad">停用</span>
                          )}
                        </td>
                        <td>
                          <button
                            className="btn btn-ghost btn-sm"
                            onClick={() => void moveRule(idx, -1)}
                            disabled={idx === 0}
                            title="上移（更优先）"
                          >
                            ↑
                          </button>{' '}
                          <button
                            className="btn btn-ghost btn-sm"
                            onClick={() => void moveRule(idx, 1)}
                            disabled={idx === rules.length - 1}
                            title="下移"
                          >
                            ↓
                          </button>{' '}
                          <button className="btn btn-ghost btn-sm" onClick={() => startEdit(r)}>
                            编辑
                          </button>{' '}
                          <button className="btn btn-ghost btn-sm" onClick={() => void toggleRule(r)}>
                            {r.enabled ? '停用' : '启用'}
                          </button>{' '}
                          <button className="btn btn-ghost btn-sm" onClick={() => void removeRule(r)}>
                            删除
                          </button>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {showForm && (
        <div className="card">
          <h3>{creating ? '新建路由规则' : `编辑规则 #${editing?.id}`}</h3>
          <div className="form-grid">
            <label className="field">
              <span>名称（可选）</span>
              <input value={ruleName} onChange={(e) => setRuleName(e.target.value)} placeholder="如 屏蔽广告域名" />
            </label>
            <label className="field">
              <span>规则类型</span>
              <select value={ruleKind} onChange={(e) => setRuleKind(e.target.value as RuleKind)}>
                {(Object.keys(KIND_LABEL) as RuleKind[]).map((k) => (
                  <option key={k} value={k}>
                    {KIND_LABEL[k]}
                  </option>
                ))}
              </select>
              <small>{KIND_HELP[ruleKind]}</small>
            </label>
            {ruleKind === 'inbound' ? (
              <label className="field">
                <span>入站</span>
                <select value={ruleInboundId} onChange={(e) => setRuleInboundId(e.target.value)}>
                  <option value="">请选择入站…</option>
                  {inbounds.map((ib) => (
                    <option key={ib.id} value={ib.id}>
                      :{ib.port}（{ib.protocol}
                      {ib.enabled ? '' : ' · 已停用'}）
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <label className="field">
                <span>匹配值</span>
                <input
                  value={matchText}
                  onChange={(e) => setMatchText(e.target.value)}
                  placeholder={
                    ruleKind === 'domain'
                      ? 'domain:example.com,keyword:ads'
                      : ruleKind === 'ip'
                        ? '10.0.0.0/8,203.0.113.10'
                        : ruleKind === 'port'
                          ? '80,443,1000-2000'
                          : 'http,tls'
                  }
                />
                <small>{KIND_HELP[ruleKind]}</small>
              </label>
            )}
            <label className="field">
              <span>用户（可选，留空 = 全部用户）</span>
              <select value={ruleUserId} onChange={(e) => setRuleUserId(e.target.value)}>
                <option value="">全部用户</option>
                {users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.username}
                    {u.status !== 'active' ? '（非启用）' : ''}
                  </option>
                ))}
              </select>
              <small>
                选了用户后，这条规则只对该用户的流量生效（按该用户在入站上的客户端身份匹配）。用户须已在这台服务器的入站上开通，
                否则保存时会被拒绝。同一入站可以有多条不同用户的规则，各走各的出站。
              </small>
            </label>
            <label className="field">
              <span>网络（可空 = 不限）</span>
              <span className="row">
                <label className="field-check">
                  <span>
                    <input type="checkbox" checked={netTCP} onChange={(e) => setNetTCP(e.target.checked)} /> TCP
                  </span>
                </label>
                <label className="field-check">
                  <span>
                    <input type="checkbox" checked={netUDP} onChange={(e) => setNetUDP(e.target.checked)} /> UDP
                  </span>
                </label>
              </span>
            </label>
            <label className="field">
              <span>目标出站</span>
              <select value={targetKind} onChange={(e) => setTargetKind(e.target.value as TargetKind)}>
                <option value="freedom">直连（freedom）</option>
                <option value="blackhole">拦截（blackhole）</option>
                <option value="outbound">自定义出站…</option>
              </select>
            </label>
            {targetKind === 'outbound' && (
              <label className="field">
                <span>出站</span>
                <select value={targetOutboundId} onChange={(e) => setTargetOutboundId(e.target.value)}>
                  <option value="">请选择出站…</option>
                  {enabledOutbounds.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name}（{o.kind}）
                    </option>
                  ))}
                </select>
                {enabledOutbounds.length === 0 && <small>没有已启用的自定义出站，先去出站管理新建。</small>}
              </label>
            )}
          </div>
          <div className="row">
            <button className="btn" onClick={() => void saveRule()} disabled={saving}>
              {saving ? '保存中…' : '保存'}
            </button>
            <button className="btn btn-ghost" onClick={cancelForm}>
              取消
            </button>
          </div>
        </div>
      )}

      <h3>转发链（入站 → 出站）</h3>
      <p className="muted">
        <small>
          一条入站的全部流量经指定出站转发（中转）；不设链时走默认直连。转发链规则排在所有路由规则之前，
          所以一条已设链的入站不受路由规则影响。改动后该服务器的入站标记待下发。
        </small>
      </p>
      {inbounds.length === 0 ? (
        <div className="empty">这台服务器还没有入站。先去入站管理建一个入站，再回来设置转发链。</div>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>入站</th>
                <th>协议 / 端口</th>
                <th>转发到</th>
              </tr>
            </thead>
            <tbody>
              {inbounds.map((ib) => {
                const chain = chainByInbound.get(ib.id)
                const value =
                  !chain || !chain.enabled
                    ? 'freedom'
                    : chain.target_kind === 'blackhole'
                      ? 'blackhole'
                      : String(chain.target_outbound_id ?? 'freedom')
                return (
                  <tr key={ib.id}>
                    <td>
                      <strong>:{ib.port}</strong>
                      {ib.group ? <span className="muted"> · {ib.group}</span> : null}
                    </td>
                    <td>
                      {ib.protocol}
                      {!ib.enabled && <span className="badge badge-bad">已停用</span>}
                    </td>
                    <td>
                      <select
                        value={value}
                        onChange={(e) => void setChain(ib.id, e.target.value)}
                        aria-label={`入站 :${ib.port} 的转发目标`}
                      >
                        <option value="freedom">直连（freedom）</option>
                        <option value="blackhole">拦截（blackhole）</option>
                        {enabledOutbounds.map((o) => (
                          <option key={o.id} value={o.id}>
                            出站 {o.name}（{o.kind}）
                          </option>
                        ))}
                      </select>
                      {chain && !chain.enabled && <span className="muted"> （链已停用，实际直连）</span>}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
