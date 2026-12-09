import { useEffect, useState } from 'react'
import { api, ApiError } from '../api'
import type { OverviewResponse } from '../types'
import { ErrorBox, errText } from '../ui'
import { fmtBytes, fmtDate } from '../lib'

// Overview page (ADR-026): the landing page. Stat cards, an
// attention list, a 7-day traffic chart, recent audit activity and
// shortcuts — one GET /api/v1/admin/overview feeds all of it.
// Cards and attention rows navigate to the page that owns the item.
//
// Consistency pre-check (ADR-030): the attention list also shows
// GET /api/v1/admin/consistency error/warning groups, with a
// repair button for orphan clients. The types live here, not in
// types.ts — the pre-check is an overview-only concern.
export type OverviewTarget = 'inbounds' | 'users' | 'servers' | 'cert' | 'audit'

type ConsistencyIssue = {
  kind: 'orphan_clients' | 'broken_routing_rules' | 'empty_inbounds' | 'users_without_credentials'
  severity: 'error' | 'warning' | 'info'
  count: number
  items?: { id: number; label: string; detail: string }[]
}

type ConsistencyResponse = {
  issues: ConsistencyIssue[]
  checked_at: string
}

type ConsistencyRepairResponse = {
  deleted_client_ids: number[]
  deleted_count: number
  message: string
}

const consistencyKindLabels: Record<ConsistencyIssue['kind'], string> = {
  orphan_clients: '无主凭据',
  broken_routing_rules: '路由规则目标缺失',
  empty_inbounds: '空入站',
  users_without_credentials: '无凭据的有效用户',
}

export default function OverviewPage({
  onAuthError,
  onNavigate,
}: {
  onAuthError: () => void
  onNavigate: (view: OverviewTarget) => void
}) {
  const [data, setData] = useState<OverviewResponse | null>(null)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  // Consistency pre-check (ADR-030): loaded alongside the
  // overview, but its failure must not take the page down.
  const [consistency, setConsistency] = useState<ConsistencyResponse | null>(null)
  const [consistencyErr, setConsistencyErr] = useState('')
  const [repairing, setRepairing] = useState(false)
  const [repairMsg, setRepairMsg] = useState('')

  const loadConsistency = () => {
    api
      .get<ConsistencyResponse>('/api/v1/admin/consistency')
      .then((d) => {
        setConsistency(d)
        setConsistencyErr('')
      })
      .catch((e) => {
        if (e instanceof ApiError && e.status === 401) onAuthError()
        else setConsistencyErr(errText(e))
      })
  }

  const repairConsistency = () => {
    setRepairing(true)
    setRepairMsg('')
    api
      .post<ConsistencyRepairResponse>('/api/v1/admin/consistency/repair', {
        kinds: ['orphan_clients'],
      })
      .then((r) => {
        setRepairMsg(r.message || `已删除 ${r.deleted_count} 条无主凭据`)
        loadConsistency()
      })
      .catch((e) => {
        if (e instanceof ApiError && e.status === 401) onAuthError()
        else setRepairMsg(`修复失败：${errText(e)}`)
      })
      .finally(() => setRepairing(false))
  }

  useEffect(() => {
    let cancelled = false
    api
      .get<OverviewResponse>('/api/v1/admin/overview')
      .then((d) => {
        if (!cancelled) setData(d)
      })
      .catch((e) => {
        if (cancelled) return
        if (e instanceof ApiError && e.status === 401) onAuthError()
        else setErr(errText(e))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [onAuthError])

  useEffect(() => {
    loadConsistency()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  if (loading) {
    return (
      <section>
        <div className="page-head">
          <h2>总览</h2>
        </div>
        <div className="stat-grid">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <div className="stat-card" key={i}>
              <div className="skeleton" style={{ height: '2em', marginBottom: 8 }} />
              <div className="skeleton" style={{ height: '1em', width: '60%' }} />
            </div>
          ))}
        </div>
      </section>
    )
  }

  if (err) {
    return (
      <section>
        <div className="page-head">
          <h2>总览</h2>
        </div>
        <ErrorBox msg={err} />
      </section>
    )
  }

  if (!data) return null

  const cert = data.cert
  const certText = !cert.enabled
    ? cert.configured_domain
      ? `已配置 ${cert.configured_domain}，未启用`
      : '未启用'
    : !cert.has_cert
      ? '未颁发证书'
      : cert.days_left != null && cert.days_left <= 0
        ? '证书已过期'
        : `剩余 ${cert.days_left ?? '—'} 天`
  const certAttention =
    cert.enabled && cert.has_cert && cert.days_left != null && cert.days_left <= 30

  // Consistency pre-check (ADR-030): only error/warning groups
  // with items count toward "需要注意" — an info group (e.g.
  // every inbound empty on a fresh install) is not attention.
  const consistencyIssues = (consistency?.issues ?? []).filter(
    (i) => i.count > 0 && (i.severity === 'error' || i.severity === 'warning'),
  )
  const orphanCount =
    consistencyIssues.find((i) => i.kind === 'orphan_clients')?.count ?? 0

  const attentionCount =
    data.failed_inbounds.length +
    data.over_limit_users.length +
    data.expiring_users.length +
    (certAttention ? 1 : 0) +
    consistencyIssues.reduce((n, i) => n + i.count, 0)

  const maxDay = Math.max(1, ...data.daily.map((d) => d.up_bytes + d.down_bytes))
  const chartW = 560
  const chartH = 200
  const baseY = 168
  const barH = 148
  const groupW = chartW / 7

  return (
    <section>
      <div className="page-head">
        <h2>总览</h2>
        <div className="row">
          <button className="btn" onClick={() => onNavigate('inbounds')}>
            新建入站
          </button>
          <button className="btn btn-ghost" onClick={() => onNavigate('users')}>
            用户管理
          </button>
          <button className="btn btn-ghost" onClick={() => onNavigate('servers')}>
            服务器管理
          </button>
        </div>
      </div>

      <div className="stat-grid">
        <button className="stat-card" onClick={() => onNavigate('servers')}>
          <div className="stat-value">
            {data.servers_online}/{data.servers_total}
          </div>
          <div className="stat-label">在线服务器</div>
        </button>
        <button className="stat-card" onClick={() => onNavigate('inbounds')}>
          <div className="stat-value">{data.inbounds_total}</div>
          <div className="stat-label">入站数</div>
        </button>
        <button className="stat-card" onClick={() => onNavigate('users')}>
          <div className="stat-value">
            {data.users_active}/{data.users_total}
          </div>
          <div className="stat-label">活跃用户 / 用户总数</div>
        </button>
        <div className="stat-card">
          <div className="stat-value">{fmtBytes(data.traffic_today_bytes)}</div>
          <div className="stat-label">今日流量</div>
        </div>
        <div className="stat-card">
          <div className="stat-value">{fmtBytes(data.traffic_month_bytes)}</div>
          <div className="stat-label">本月流量</div>
        </div>
        <button className="stat-card" onClick={() => onNavigate('cert')}>
          <div className="stat-value">{certText}</div>
          <div className="stat-label">证书状态{cert.domain ? ` · ${cert.domain}` : ''}</div>
        </button>
      </div>

      <div className="card">
        <h3 style={{ margin: '0 0 8px' }}>需要注意{attentionCount > 0 ? `（${attentionCount}）` : ''}</h3>
        {attentionCount === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            暂无需要注意的事项。
          </p>
        ) : (
          <ul className="attention-list">
            {data.failed_inbounds.map((f) => (
              <li key={`failed-${f.inbound_id}`}>
                <button className="attention-item bad" onClick={() => onNavigate('inbounds')}>
                  <span>
                    入站同步失败：{f.protocol}:{f.port}（{f.server_name}）
                    {f.sync_detail ? ` — ${f.sync_detail}` : ''}
                  </span>
                </button>
              </li>
            ))}
            {data.over_limit_users.map((u) => (
              <li key={`over-${u.user_id}`}>
                <button className="attention-item bad" onClick={() => onNavigate('users')}>
                  <span>
                    用户 {u.username} 已超限：30 天计费流量 {fmtBytes(u.billed_30d_bytes)} / 上限{' '}
                    {fmtBytes(u.traffic_limit_bytes)}
                  </span>
                </button>
              </li>
            ))}
            {data.expiring_users.map((u) => (
              <li key={`exp-${u.user_id}`}>
                <button className="attention-item warn" onClick={() => onNavigate('users')}>
                  <span>
                    用户 {u.username} 将于 {fmtDate(u.expires_at)} 到期（{u.days_left} 天后）
                  </span>
                </button>
              </li>
            ))}
            {certAttention && (
              <li key="cert">
                <button className="attention-item warn" onClick={() => onNavigate('cert')}>
                  <span>
                    证书将于 {cert.not_after ? fmtDate(cert.not_after) : '近期'} 到期（{cert.days_left} 天后）
                  </span>
                </button>
              </li>
            )}
            {consistencyIssues.map((issue) => (
              <li key={`consistency-${issue.kind}`}>
                <div className={`attention-item ${issue.severity === 'error' ? 'bad' : 'warn'}`}>
                  <span>
                    一致性预检：{consistencyKindLabels[issue.kind]} {issue.count} 条
                    {issue.items?.[0] ? ` — ${issue.items[0].detail}` : ''}
                  </span>
                </div>
              </li>
            ))}
          </ul>
        )}
        {consistencyErr && (
          <p className="muted" style={{ margin: '8px 0 0' }}>
            一致性预检加载失败：{consistencyErr}
          </p>
        )}
        {(orphanCount > 0 || repairMsg) && (
          <div className="row" style={{ marginTop: 8 }}>
            {orphanCount > 0 && (
              <button className="btn btn-sm" disabled={repairing} onClick={repairConsistency}>
                {repairing ? '修复中…' : '去修复（删除无主凭据）'}
              </button>
            )}
            {repairMsg && (
              <span className="muted" style={{ alignSelf: 'center' }}>
                {repairMsg}
              </span>
            )}
          </div>
        )}
      </div>

      <div className="card">
        <h3 style={{ margin: '0 0 8px' }}>最近 7 天流量</h3>
        <div className="row" style={{ marginBottom: 8 }}>
          <span className="muted">
            <span
              style={{
                display: 'inline-block',
                width: 12,
                height: 12,
                background: 'var(--chart-up)',
                borderRadius: 2,
                marginRight: 4,
              }}
            />
            上行
          </span>
          <span className="muted">
            <span
              style={{
                display: 'inline-block',
                width: 12,
                height: 12,
                background: 'var(--chart-down)',
                borderRadius: 2,
                marginRight: 4,
              }}
            />
            下行
          </span>
          <span className="muted">（入站总流量，含未归属流量）</span>
        </div>
        <svg
          viewBox={`0 0 ${chartW} ${chartH}`}
          width="100%"
          role="img"
          aria-label="最近 7 天每日上行与下行流量柱状图"
        >
          <line x1="0" y1={baseY} x2={chartW} y2={baseY} className="chart-grid-line" />
          {data.daily.map((d, i) => {
            const x = i * groupW
            const upH = Math.max(d.up_bytes > 0 ? 2 : 0, (d.up_bytes / maxDay) * barH)
            const downH = Math.max(d.down_bytes > 0 ? 2 : 0, (d.down_bytes / maxDay) * barH)
            const label = d.date.slice(5)
            return (
              <g key={d.date}>
                <rect className="chart-bar" x={x + groupW * 0.22} y={baseY - upH} width={groupW * 0.22} height={upH}>
                  <title>
                    {d.date} 上行 {fmtBytes(d.up_bytes)}
                  </title>
                </rect>
                <rect
                  className="chart-bar down"
                  x={x + groupW * 0.52}
                  y={baseY - downH}
                  width={groupW * 0.22}
                  height={downH}
                >
                  <title>
                    {d.date} 下行 {fmtBytes(d.down_bytes)}
                  </title>
                </rect>
                <text x={x + groupW / 2} y={baseY + 18} textAnchor="middle" className="chart-label">
                  {label}
                </text>
              </g>
            )
          })}
        </svg>
      </div>

      <div className="card">
        <h3 style={{ margin: '0 0 8px' }}>最近动态</h3>
        {data.recent_audit.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            暂无审计记录。
          </p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>操作</th>
                  <th>对象</th>
                  <th>详情</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_audit.map((a) => (
                  <tr key={a.id}>
                    <td>{fmtDate(a.created_at)}</td>
                    <td>
                      <code>{a.action}</code>
                    </td>
                    <td>{a.target ?? '—'}</td>
                    <td>{a.detail ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="row">
          <button className="btn btn-ghost btn-sm" onClick={() => onNavigate('audit')}>
            查看全部审计日志
          </button>
        </div>
      </div>
    </section>
  )
}
