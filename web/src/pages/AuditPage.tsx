import { useCallback, useEffect, useState } from 'react'
import { api, AuthError } from '../api'
import type { AuditListResponse } from '../types'
import { fmtDate } from '../lib'
import { ErrorBox, Loading, errText } from '../ui'

// Resource types for the filter: the action's prefix before the first
// '.' (e.g. "inbound" matches inbound.create / inbound.auto_apply /
// inbound.clone). "login" is an action without a prefix.
const RESOURCE_TYPES = ['', 'user', 'plan', 'inbound', 'node', 'client', 'subscription', 'server', 'cert', 'backup', 'login']

const PAGE_SIZE = 50

export default function AuditPage({ onAuthError }: { onAuthError: () => void }) {
  const [logs, setLogs] = useState<AuditListResponse['logs']>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  // Filter inputs (what the user typed) vs applied filters (what the
  // last request used): typing does not refetch until 查询 is hit.
  const [actor, setActor] = useState('')
  const [action, setAction] = useState('')
  const [resourceType, setResourceType] = useState('')
  const [offset, setOffset] = useState(0)
  const [applied, setApplied] = useState({ actor: '', action: '', resourceType: '' })

  const load = useCallback(
    async (off: number, f: { actor: string; action: string; resourceType: string }) => {
      setLoading(true)
      setErr('')
      try {
        const params = new URLSearchParams({
          limit: String(PAGE_SIZE),
          offset: String(off),
        })
        if (f.actor.trim()) params.set('actor', f.actor.trim())
        if (f.action.trim()) params.set('action', f.action.trim())
        if (f.resourceType) params.set('resource_type', f.resourceType)
        const res = await api.get<AuditListResponse>(`/api/v1/admin/audit-logs?${params}`)
        setLogs(res.logs)
        setTotal(res.total)
      } catch (e) {
        if (e instanceof AuthError) return onAuthError()
        setErr(errText(e))
      } finally {
        setLoading(false)
      }
    },
    [onAuthError],
  )

  useEffect(() => {
    void load(0, { actor: '', action: '', resourceType: '' })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  function applyFilters(e: React.FormEvent) {
    e.preventDefault()
    const f = { actor, action, resourceType }
    setApplied(f)
    setOffset(0)
    void load(0, f)
  }

  function page(delta: number) {
    const off = Math.max(0, offset + delta)
    setOffset(off)
    void load(off, applied)
  }

  if (loading && logs.length === 0) return <Loading />

  return (
    <section>
      <div className="page-head">
        <h2>审计日志</h2>
      </div>
      <p className="muted">
        全部写操作与定时扫描器的状态变更都记在这里（只追加、不删除、不修改）。
        扫描器只在状态真的变化时记一条（user.expired / user.restored / user.over_limit / user.under_limit），
        无变化的扫描不写日志，避免刷屏。操作者为空表示系统定时任务。
      </p>
      <form className="card" onSubmit={applyFilters}>
        <div className="form-grid">
          <label className="field">
            <span>操作者（用户 ID）</span>
            <input value={actor} onChange={(e) => setActor(e.target.value)} placeholder="留空 = 全部" inputMode="numeric" />
          </label>
          <label className="field">
            <span>操作（精确匹配，如 inbound.create）</span>
            <input value={action} onChange={(e) => setAction(e.target.value)} placeholder="留空 = 全部" />
          </label>
          <label className="field">
            <span>对象类型</span>
            <select value={resourceType} onChange={(e) => setResourceType(e.target.value)}>
              {RESOURCE_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t === '' ? '全部' : t}
                </option>
              ))}
            </select>
          </label>
        </div>
        <button className="btn" type="submit">
          查询
        </button>
      </form>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {loading && <Loading text="加载中…" />}
      {logs.length === 0 && !loading ? (
        <div className="empty">没有符合条件的审计记录。换个筛选条件，或等有写操作后再来看。</div>
      ) : (
        <>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>操作者</th>
                  <th>操作</th>
                  <th>对象</th>
                  <th>详情</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td>{fmtDate(l.created_at)}</td>
                    <td>
                      {l.actor_user_id == null ? (
                        <span className="badge badge-neutral">系统</span>
                      ) : (
                        `#${l.actor_user_id}`
                      )}
                    </td>
                    <td>
                      <code>{l.action}</code>
                    </td>
                    <td>{l.target ?? '—'}</td>
                    <td className="muted">{l.detail ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="row">
            <button className="btn btn-ghost btn-sm" onClick={() => page(-PAGE_SIZE)} disabled={offset === 0}>
              上一页
            </button>
            <button className="btn btn-ghost btn-sm" onClick={() => page(PAGE_SIZE)} disabled={offset + logs.length >= total}>
              下一页
            </button>
            <span className="muted">
              共 {total} 条，当前第 {total === 0 ? 0 : offset + 1}–{offset + logs.length} 条
            </span>
          </div>
        </>
      )}
    </section>
  )
}
