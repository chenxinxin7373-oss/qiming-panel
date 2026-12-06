import { useCallback, useEffect, useState } from 'react'
import { api, AuthError } from '../api'
import type { Server, XrayLog } from '../types'
import { ErrorBox, Loading, errText } from '../ui'

// LogsPage: Xray log viewer (v0.2, ADR-021). Local logs come from
// the Master's own xray.log; remote logs are fetched over the
// Agent's live WebSocket — an offline Agent's logs are reported
// unavailable (503), never shown stale. Reads are capped
// server-side (at most 1000 lines out of the newest 1 MiB).
export default function LogsPage({ onAuthError }: { onAuthError: () => void }) {
  const [servers, setServers] = useState<Server[]>([])
  const [serverId, setServerId] = useState<number>(1)
  const [lines, setLines] = useState(200)
  const [keyword, setKeyword] = useState('')
  const [level, setLevel] = useState('')
  const [log, setLog] = useState<XrayLog | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [err, setErr] = useState('')

  const fetchLog = useCallback(
    async (sid: number, n: number, kw: string, lv: string) => {
      const q = new URLSearchParams({
        server_id: String(sid),
        lines: String(n),
        keyword: kw,
        level: lv,
      })
      return api.get<XrayLog>(`/api/v1/admin/logs?${q.toString()}`)
    },
    [],
  )

  const load = useCallback(
    async (sid: number, n: number, kw: string, lv: string) => {
      setErr('')
      setRefreshing(true)
      try {
        const l = await fetchLog(sid, n, kw, lv)
        setLog(l)
      } catch (e) {
        if (e instanceof AuthError) onAuthError()
        else setErr(errText(e))
      } finally {
        setRefreshing(false)
        setLoading(false)
      }
    },
    [fetchLog, onAuthError],
  )

  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const ss = await api.get<Server[]>('/api/v1/admin/servers')
        if (cancelled) return
        setServers(ss)
        const local = ss.find((s) => s.is_local)
        const sid = local ? local.id : ss[0]?.id ?? 1
        setServerId(sid)
        await load(sid, lines, keyword, level)
      } catch (e) {
        if (e instanceof AuthError) onAuthError()
        else setErr(errText(e))
        setLoading(false)
      }
    })()
    return () => {
      cancelled = true
    }
    // Load once on mount; later changes go through the refresh button.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  if (loading) return <Loading text="正在加载日志…" />

  const server = servers.find((s) => s.id === serverId)

  return (
    <div>
      <div className="page-head">
        <h2>Xray 日志</h2>
      </div>
      <ErrorBox msg={err} />
      <section className="card">
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'end' }}>
          <label className="field" style={{ minWidth: 180 }}>
            <span>服务器</span>
            <select
              value={serverId}
              onChange={(e) => {
                const sid = Number(e.target.value)
                setServerId(sid)
                void load(sid, lines, keyword, level)
              }}
            >
              {servers.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                  {s.is_local ? '（本机）' : s.status === 'offline' ? '（离线）' : ''}
                </option>
              ))}
            </select>
          </label>
          <label className="field" style={{ minWidth: 120 }}>
            <span>行数（最多 1000）</span>
            <input
              type="number"
              min={1}
              max={1000}
              value={lines}
              onChange={(e) => setLines(Number(e.target.value) || 200)}
            />
          </label>
          <label className="field" style={{ minWidth: 160 }}>
            <span>关键字过滤</span>
            <input value={keyword} onChange={(e) => setKeyword(e.target.value)} placeholder="如 failed、443" />
          </label>
          <label className="field" style={{ minWidth: 140 }}>
            <span>级别</span>
            <select value={level} onChange={(e) => setLevel(e.target.value)}>
              <option value="">全部</option>
              <option value="debug">Debug</option>
              <option value="info">Info</option>
              <option value="warning">Warning</option>
              <option value="error">Error</option>
            </select>
          </label>
          <button className="btn" onClick={() => void load(serverId, lines, keyword, level)} disabled={refreshing}>
            {refreshing ? '刷新中…' : '刷新'}
          </button>
        </div>
        {server && !server.is_local && server.status === 'offline' && (
          <p className="muted">该 Agent 当前离线：远端日志需要 Agent 在线时的 WebSocket 通道，离线时无法读取（不会显示过期日志）。</p>
        )}
        {log && (
          <p className="muted">
            来源：
            <span className="badge badge-neutral">{log.source === 'local' ? '本机' : '远端 Agent'}</span>
            {' '}· 匹配 {log.matched} 行
            {log.truncated && '（只显示最新部分，请缩小范围或加关键字）'}
            {log.window_truncated && '（日志文件很大，只读了最新 1 MiB）'}
            {!log.exists && (
              <>
                {' '}<span className="badge badge-warn">日志文件尚不存在：Xray 还没启动过</span>
              </>
            )}
          </p>
        )}
        <pre
          style={{
            maxHeight: 560,
            overflow: 'auto',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-all',
            background: 'var(--hatch-widget-surface-muted, #f6f6f6)',
            padding: 12,
            borderRadius: 8,
          }}
        >
          {log && log.lines.length > 0 ? log.lines.join('\n') : '（无匹配的日志行）'}
        </pre>
      </section>
    </div>
  )
}
