import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { api, AuthError } from '../api'
import { fmtDate, fmtHostMetrics } from '../lib'
import type { ProbeInboundItem, ProbeRecord, ProbeRunResult, ProbeServerItem, ProbeSummary } from '../types'
import { ErrorBox, Loading, errText } from '../ui'

type Target = { kind: 'inbound' | 'server'; id: number; label: string }

function pct(v?: number | null): string {
  if (v == null) return '—'
  return Number.isInteger(v) ? `${v}%` : `${v.toFixed(1)}%`
}

function latestCell(latest?: ProbeRecord | null, fallback?: string): ReactNode {
  if (!latest) return <span className="muted">{fallback ?? '暂无探测记录'}</span>
  if (!latest.ok) return <span className="badge badge-bad">失败</span>
  if (latest.latency_ms < 0) return <span className="badge badge-ok">正常</span>
  return (
    <>
      <span className="badge badge-ok">{latest.latency_ms}ms</span>
    </>
  )
}

/** A dependency-free latency sparkline: one polyline over the ok
 * samples (chronological), failures marked as gaps — a failed sample
 * has no latency to plot, so it breaks the line instead of faking a
 * zero. No chart library: 24h × 5min is at most ~288 points, and
 * the page only ever draws the last 100. */
function LatencySparkline({ rows }: { rows: ProbeRecord[] }) {
  const points = useMemo(() => {
    const ok = [...rows].reverse().filter((r) => r.ok && r.latency_ms >= 0)
    if (ok.length < 2) return null
    const max = Math.max(...ok.map((r) => r.latency_ms), 1)
    const w = 560
    const h = 64
    const step = w / Math.max(ok.length - 1, 1)
    const pts = ok
      .map((r, i) => `${(i * step).toFixed(1)},${(h - 4 - (r.latency_ms / max) * (h - 10)).toFixed(1)}`)
      .join(' ')
    const min = Math.min(...ok.map((r) => r.latency_ms))
    return { pts, w, h, max, min, count: ok.length }
  }, [rows])
  if (!points) return <p className="muted">有效延迟样本不足 2 个，画不出趋势（需要至少两次探测成功）。</p>
  return (
    <figure style={{ margin: '8px 0' }}>
      <svg viewBox={`0 0 ${points.w} ${points.h}`} style={{ width: '100%', height: 64, display: 'block' }} role="img" aria-label={`延迟趋势，共 ${points.count} 个成功样本`}>
        <polyline points={points.pts} fill="none" stroke="var(--hatch-widget-accent, #2563eb)" strokeWidth="2" />
      </svg>
      <figcaption className="muted">
        <small>
          最近 {points.count} 个成功样本 · 最低 {points.min}ms · 最高 {points.max}ms（失败的探测不画点，只在下方列表里出现）
        </small>
      </figcaption>
    </figure>
  )
}

export default function ProbePage({ onAuthError }: { onAuthError: () => void }) {
  const [summary, setSummary] = useState<ProbeSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [running, setRunning] = useState(false)
  const [selected, setSelected] = useState<Target | null>(null)
  const [history, setHistory] = useState<ProbeRecord[]>([])
  const [historyLoading, setHistoryLoading] = useState(false)
  // 列表工具栏：客户端搜索 + 状态筛选 + 延迟排序（只影响展示）。
  const [serverSearch, setServerSearch] = useState('')
  const [serverStatus, setServerStatus] = useState<'all' | 'online' | 'offline' | 'local'>('all')
  const [serverSort, setServerSort] = useState<'latency-asc' | 'latency-desc' | null>(null)
  const [inboundSearch, setInboundSearch] = useState('')
  const [inboundStatus, setInboundStatus] = useState<'all' | 'ok' | 'failed' | 'disabled'>('all')
  const [inboundSort, setInboundSort] = useState<'latency-asc' | 'latency-desc' | null>(null)

  // 可排序表头：点一下升序、再点降序、第三下取消排序。
  function sortTh(
    label: string,
    current: 'latency-asc' | 'latency-desc' | null,
    setSort: (v: 'latency-asc' | 'latency-desc' | null) => void,
  ) {
    const cls =
      current === 'latency-asc' ? 'th-sort asc' : current === 'latency-desc' ? 'th-sort desc' : 'th-sort'
    return (
      <th style={{ whiteSpace: 'nowrap' }}>
        <button
          type="button"
          className={cls}
          onClick={() => setSort(current === 'latency-asc' ? 'latency-desc' : current === 'latency-desc' ? null : 'latency-asc')}
          title="点击按延迟排序"
        >
          {label}
        </button>
      </th>
    )
  }

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      setSummary(await api.get<ProbeSummary>('/api/v1/admin/probe'))
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setLoading(false)
    }
  }, [onAuthError])

  useEffect(() => {
    void load()
  }, [load])

  // Silent refresh every 30s: the prober ticks every 5 minutes by
  // default, so a fast poll would only re-read the same rows — 30s
  // keeps the page fresh after a manual run without hammering the API.
  useEffect(() => {
    const t = setInterval(() => {
      void (async () => {
        try {
          setSummary(await api.get<ProbeSummary>('/api/v1/admin/probe'))
        } catch (e) {
          if (e instanceof AuthError) onAuthError()
        }
      })()
    }, 30000)
    return () => clearInterval(t)
  }, [onAuthError])

  async function runNow() {
    setRunning(true)
    setErr('')
    try {
      const res = await api.post<ProbeRunResult>('/api/v1/admin/probe/run', {})
      setNotice(`探测完成：${res.inbounds} 个入站，${res.failed} 个失败，${res.servers} 台服务器已记录快照；清理了 ${res.pruned} 条过期历史。`)
      await load()
      if (selected) void selectTarget(selected)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setRunning(false)
    }
  }

  async function selectTarget(t: Target) {
    setSelected(t)
    setHistoryLoading(true)
    try {
      const res = await api.get<{ rows: ProbeRecord[] }>(
        `/api/v1/admin/probe/history?target=${t.kind}:${t.id}&limit=100`,
      )
      setHistory(res.rows)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setHistoryLoading(false)
    }
  }

  if (loading) return <Loading />

  const servers: ProbeServerItem[] = summary?.servers ?? []
  const inbounds: ProbeInboundItem[] = summary?.inbounds ?? []
  const prober = summary?.prober

  // 客户端过滤 + 排序后的服务器（只影响展示；探测与心跳逻辑不变）。
  const sq = serverSearch.trim().toLowerCase()
  const visibleServers = servers
    .filter((sv) => {
      if (serverStatus === 'local' && !sv.is_local) return false
      if (serverStatus === 'online' && (sv.is_local || sv.status !== 'online')) return false
      if (serverStatus === 'offline' && (sv.is_local || sv.status !== 'offline')) return false
      if (!sq) return true
      return sv.name.toLowerCase().includes(sq) || (sv.address ?? '').toLowerCase().includes(sq)
    })
    .sort((a, b) => {
      if (!serverSort) return 0
      const av = a.rtt_ms ?? Number.POSITIVE_INFINITY
      const bv = b.rtt_ms ?? Number.POSITIVE_INFINITY
      return serverSort === 'latency-asc' ? av - bv : bv - av
    })

  // 客户端过滤 + 排序后的入站（只影响展示）。
  const iq = inboundSearch.trim().toLowerCase()
  const visibleInbounds = inbounds
    .filter((ib) => {
      if (inboundStatus === 'disabled' && ib.enabled) return false
      if (inboundStatus === 'ok' && (!ib.enabled || !ib.latest?.ok)) return false
      if (inboundStatus === 'failed' && (!ib.enabled || ib.latest?.ok !== false)) return false
      if (!iq) return true
      return (
        ib.name.toLowerCase().includes(iq) ||
        String(ib.port).includes(iq) ||
        ib.protocol.toLowerCase().includes(iq) ||
        (ib.group ?? '').toLowerCase().includes(iq)
      )
    })
    .sort((a, b) => {
      if (!inboundSort) return 0
      const av = a.latest?.latency_ms != null && a.latest.latency_ms >= 0 ? a.latest.latency_ms : Number.POSITIVE_INFINITY
      const bv = b.latest?.latency_ms != null && b.latest.latency_ms >= 0 ? b.latest.latency_ms : Number.POSITIVE_INFINITY
      return inboundSort === 'latency-asc' ? av - bv : bv - av
    })

  return (
    <section>
      <div className="page-head">
        <h2>探针监控</h2>
        <button className="btn" onClick={() => void runNow()} disabled={running}>
          {running ? '探测中…' : '立即探测'}
        </button>
      </div>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {notice && (
        <div className="ok">
          {notice} <button className="btn btn-ghost btn-sm" onClick={() => setNotice('')}>关闭</button>
        </div>
      )}
      <p className="muted">
        探针只做观测，不下发：每 {prober?.interval ?? '5m0s'} 自动探测一次已启用的入站和全部服务器，
        失败只记一条历史，不改入站的同步状态、不触发下发。入站延迟是 Master 拨测端口得到的
        （本机拨 127.0.0.1，远端拨服务器地址）；Hysteria2 是 UDP，本机看内核绑定表，
        远端因 Agent 不上报端口状态而无法从 Master 探测。服务器在线状态来自 Agent 心跳，
        不是拨测；服务器延迟是到 Master 的往返——本机回环拨测面板端口，远端是 Agent 心跳里带的上报
        （旧版 Agent 没有该字段时显示 —）。主机指标（CPU / 内存 / 磁盘）同样来自 Agent 心跳，
        本机由 Master 直接采集；指标历史与探测记录一样，只保留最近 {prober?.retention_hours ?? 24} 小时、
        每目标最多 {prober?.max_per_target ?? 100} 条。
      </p>

      <h3>服务器</h3>
      {servers.length === 0 ? (
        <div className="empty">还没有服务器。先去服务器管理注册一台。</div>
      ) : (
        <>
          <div className="toolbar">
            <input
              className="toolbar-search"
              type="search"
              value={serverSearch}
              onChange={(e) => setServerSearch(e.target.value)}
              placeholder="搜索服务器名称或地址…"
              aria-label="搜索服务器"
            />
            <div className="row" role="group" aria-label="服务器状态筛选">
              {(
                [
                  ['all', '全部'],
                  ['online', '在线'],
                  ['offline', '离线'],
                  ['local', '本机'],
                ] as const
              ).map(([v, label]) => (
                <button
                  key={v}
                  type="button"
                  className={serverStatus === v ? 'chip active' : 'chip'}
                  onClick={() => setServerStatus(v)}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="muted">
              共 {servers.length} 台服务器，筛选出 {visibleServers.length} 台
            </span>
          </div>
          {visibleServers.length === 0 ? (
            <div className="empty">没有匹配的服务器，换个关键词或筛选条件试试。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>服务器</th>
                    <th>状态</th>
                    <th>Xray</th>
                    {sortTh('延迟', serverSort, setServerSort)}
                    <th>主机</th>
                    <th>最后心跳</th>
                    <th>最近探测</th>
                    <th>探测时间</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleServers.map((sv) => (
                    <tr key={sv.id}>
                      <td>
                        <strong>{sv.name}</strong>
                        <br />
                        <span className="muted">{sv.address || '—'}</span>
                      </td>
                      <td>
                        {sv.is_local ? (
                          <span className="badge badge-ok">本机</span>
                        ) : sv.status === 'online' ? (
                          <span className="badge badge-ok">在线</span>
                        ) : (
                          <span className="badge badge-bad">离线</span>
                        )}
                      </td>
                      <td>
                        {sv.xray_running ? (
                          <span className="badge badge-ok">运行中</span>
                        ) : (
                          <span className="badge badge-bad">已停止</span>
                        )}
                      </td>
                      <td>
                        {sv.rtt_ms != null ? (
                          <>
                            {sv.rtt_ms}ms{sv.is_local ? <span className="muted">（本地回环）</span> : null}
                          </>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td title={sv.metrics_at ? `采集于 ${fmtDate(sv.metrics_at)}` : undefined}>
                        {fmtHostMetrics(sv.cpu_percent, sv.mem_percent, sv.disk_percent)}
                      </td>
                      <td>{sv.is_local ? '—' : sv.last_seen_at ? fmtDate(sv.last_seen_at) : '从未上报'}</td>
                      <td>
                        {latestCell(sv.latest, '暂无快照')}
                        {sv.latest && !sv.latest.ok && sv.latest.error && (
                          <div className="muted">
                            <small>{sv.latest.error}</small>
                          </div>
                        )}
                      </td>
                      <td>{sv.latest ? fmtDate(sv.latest.created_at) : '—'}</td>
                      <td>
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={() => void selectTarget({ kind: 'server', id: sv.id, label: `服务器 ${sv.name}` })}
                        >
                          看历史
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      <h3>入站</h3>
      {inbounds.length === 0 ? (
        <div className="empty">还没有入站。先去入站管理建一个。</div>
      ) : (
        <>
          <div className="toolbar">
            <input
              className="toolbar-search"
              type="search"
              value={inboundSearch}
              onChange={(e) => setInboundSearch(e.target.value)}
              placeholder="搜索节点名、端口、协议或分组…"
              aria-label="搜索入站"
            />
            <div className="row" role="group" aria-label="入站探测状态筛选">
              {(
                [
                  ['all', '全部'],
                  ['ok', '探测正常'],
                  ['failed', '探测失败'],
                  ['disabled', '已停用'],
                ] as const
              ).map(([v, label]) => (
                <button
                  key={v}
                  type="button"
                  className={inboundStatus === v ? 'chip active' : 'chip'}
                  onClick={() => setInboundStatus(v)}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="muted">
              共 {inbounds.length} 个入站，筛选出 {visibleInbounds.length} 个
            </span>
          </div>
          {visibleInbounds.length === 0 ? (
            <div className="empty">没有匹配的入站，换个关键词或筛选条件试试。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>节点 / 端口</th>
                    <th>协议</th>
                    <th>分组</th>
                    <th>同步状态</th>
                    {sortTh('最近延迟', inboundSort, setInboundSort)}
                    <th>探测时间</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleInbounds.map((ib) => (
                    <tr key={ib.id}>
                      <td>
                        <strong>{ib.name}</strong>
                        <br />
                        <span className="muted">:{ib.port}</span>
                      </td>
                      <td>{ib.protocol}</td>
                      <td>{ib.group || <span className="muted">未分组</span>}</td>
                      <td>
                        {ib.sync_status === 'synced' ? (
                          <span className="badge badge-ok">已同步</span>
                        ) : ib.sync_status === 'failed' ? (
                          <span className="badge badge-bad">下发失败</span>
                        ) : (
                          <span className="badge badge-warn">{ib.sync_status === 'pending' ? '待下发' : '下发中'}</span>
                        )}
                      </td>
                      <td>
                        {!ib.enabled ? (
                          <span className="badge badge-neutral">已停用，不探测</span>
                        ) : ib.protocol === 'hysteria2' && !ib.server_is_local && !ib.latest ? (
                          <span className="muted">远端 UDP，暂不支持探测</span>
                        ) : (
                          <>
                            {latestCell(ib.latest, ib.enabled ? '暂无探测记录' : undefined)}
                            {ib.latest && !ib.latest.ok && ib.latest.error && (
                              <div className="muted">
                                <small>{ib.latest.error}</small>
                              </div>
                            )}
                          </>
                        )}
                      </td>
                      <td>{ib.latest ? fmtDate(ib.latest.created_at) : '—'}</td>
                      <td>
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={() => void selectTarget({ kind: 'inbound', id: ib.id, label: `${ib.name} :${ib.port}` })}
                        >
                          看历史
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {selected && (
        <div className="card">
          <h3>探测历史：{selected.label}</h3>
          {historyLoading ? (
            <Loading text="正在加载历史…" />
          ) : history.length === 0 ? (
            <div className="empty">这条目标还没有探测记录（停用的入站和远端 UDP 入站不产生记录）。</div>
          ) : (
            <>
              {selected.kind === 'inbound' && <LatencySparkline rows={history} />}
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>时间</th>
                      <th>结果</th>
                      <th>延迟</th>
                      {selected.kind === 'server' && (
                        <>
                          <th>CPU</th>
                          <th>内存</th>
                          <th>磁盘</th>
                        </>
                      )}
                      <th>原因</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map((r) => (
                      <tr key={r.id}>
                        <td>{fmtDate(r.created_at)}</td>
                        <td>{r.ok ? <span className="badge badge-ok">成功</span> : <span className="badge badge-bad">失败</span>}</td>
                        <td>{r.latency_ms >= 0 ? `${r.latency_ms}ms` : '—'}</td>
                        {selected.kind === 'server' && (
                          <>
                            <td>{pct(r.cpu_percent)}</td>
                            <td>{pct(r.mem_percent)}</td>
                            <td>{pct(r.disk_percent)}</td>
                          </>
                        )}
                        <td>{r.error ? <small className="muted">{r.error}</small> : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="muted">
                <small>最多显示最近 100 条；更早的按保留策略清理（最近 {prober?.retention_hours ?? 24} 小时内、每目标 100 条）。</small>
              </p>
            </>
          )}
          <button className="btn btn-ghost btn-sm" onClick={() => setSelected(null)}>
            关闭历史
          </button>
        </div>
      )}
    </section>
  )
}
