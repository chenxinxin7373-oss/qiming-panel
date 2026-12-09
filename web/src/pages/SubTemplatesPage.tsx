import { useCallback, useEffect, useState } from 'react'
import { api, AuthError } from '../api'
import { fmtDate } from '../lib'
import { ErrorBox, Loading, errText } from '../ui'

// V3 subscription templates (ADR-033): declarative Clash templates.
// A template is bound to a plan (in the plan form on the users page)
// or set as the system default; Clash subscriptions render through
// it, with __PROXY_NODES__ expanding to the node names and
// __PROXY_PROVIDERS__ expanding empty. The type lives in this file
// only — no other page reads templates.
export interface SubTemplate {
  id: number
  name: string
  format: string
  content: string
  is_default: boolean
  created_at: string
  updated_at: string
}

// 示例模板（本页自写，非对照文件内容）：手动选择 + 自动测速两组，
// 节点名由 __PROXY_NODES__ 展开，proxies: null 处注入节点定义。
const EXAMPLE_TEMPLATE = `proxies: null
proxy-groups:
  - name: 手动选择
    type: select
    proxies:
      - 自动选择
      - __PROXY_PROVIDERS__
      - __PROXY_NODES__
  - name: 自动选择
    type: url-test
    url: https://cp.cloudflare.com/generate_204
    interval: 300
    proxies:
      - __PROXY_PROVIDERS__
      - __PROXY_NODES__
rules:
  - MATCH,手动选择
`

export default function SubTemplatesPage({ onAuthError }: { onAuthError: () => void }) {
  const [templates, setTemplates] = useState<SubTemplate[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({ name: '', content: '' })
  const [formErr, setFormErr] = useState('')
  const [editing, setEditing] = useState<SubTemplate | null>(null)
  const [busyId, setBusyId] = useState<number | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      setTemplates(await api.get<SubTemplate[]>('/api/v1/admin/sub-templates'))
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

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!form.name.trim()) return setFormErr('模板名称必填')
    if (!form.content.trim()) return setFormErr('模板内容必填')
    try {
      if (editing) {
        await api.patch<SubTemplate>(`/api/v1/admin/sub-templates/${editing.id}`, {
          name: form.name.trim(),
          content: form.content,
        })
        setNotice('模板已更新。')
      } else {
        await api.post<SubTemplate>('/api/v1/admin/sub-templates', {
          name: form.name.trim(),
          content: form.content,
        })
        setNotice('模板已创建。')
      }
      setShowForm(false)
      setEditing(null)
      setForm({ name: '', content: '' })
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setFormErr(errText(err))
    }
  }

  function startEdit(t: SubTemplate) {
    setEditing(t)
    setForm({ name: t.name, content: t.content })
    setFormErr('')
    setShowForm(true)
  }

  async function remove(t: SubTemplate) {
    if (!window.confirm(`删除模板 ${t.name}？仍有套餐绑定该模板时会被拒绝。`)) return
    try {
      await api.del(`/api/v1/admin/sub-templates/${t.id}`)
      setNotice('模板已删除。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function setDefault(t: SubTemplate) {
    setBusyId(t.id)
    try {
      await api.post<SubTemplate>(`/api/v1/admin/sub-templates/${t.id}/set-default`, {})
      setNotice(`已将 ${t.name} 设为默认模板。`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setBusyId(null)
    }
  }

  if (loading) return <Loading />
  return (
    <div>
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <h2>订阅模板</h2>
        <button
          className="btn"
          type="button"
          onClick={() => {
            setEditing(null)
            setForm({ name: '', content: '' })
            setFormErr('')
            setShowForm((v) => !v)
          }}
        >
          {showForm ? '收起' : '新建模板'}
        </button>
      </div>
      <p className="muted">
        Clash 订阅模板：套餐绑定的模板优先，其次是默认模板，都没有时用内置渲染。
        <code>__PROXY_NODES__</code> 展开为节点名列表，<code>__PROXY_PROVIDERS__</code> 展空，
        <code>proxies: null</code> 处注入节点定义；新增节点自动同步，无需改模板。
      </p>
      {notice && <div className="notice">{notice}</div>}
      <ErrorBox msg={err} />

      {showForm && (
        <form className="card" onSubmit={submit}>
          <h3>{editing ? `编辑模板 ${editing.name}` : '新建模板'}</h3>
          <div className="form-grid">
            <label className="field">
              <span>模板名称 *</span>
              <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
            </label>
          </div>
          <label className="field">
            <span>模板内容 *</span>
            <textarea
              value={form.content}
              onChange={(e) => setForm({ ...form, content: e.target.value })}
              rows={18}
              spellCheck={false}
              style={{ fontFamily: 'monospace', width: '100%' }}
              placeholder={'proxies: null\nproxy-groups:\n  - name: 手动选择\n    type: select\n    proxies:\n      - __PROXY_NODES__'}
            />
            <small>
              占位符：<code>__PROXY_NODES__</code> 展开为节点名（如 <code>[节点A, 节点B]</code>），
              <code>__PROXY_PROVIDERS__</code> 展空为 <code>[]</code>；
              <code>proxies: null</code> 处注入节点定义；模板里没有 <code>proxies:</code> 时自动前置注入；
              已有内联节点条目时只展开占位符，不动节点段。
            </small>
          </label>
          <ErrorBox msg={formErr} />
          <div className="row">
            <button className="btn" type="submit">
              {editing ? '保存修改' : '创建模板'}
            </button>
            <button
              className="btn btn-ghost"
              type="button"
              onClick={() => setForm((f) => ({ ...f, content: EXAMPLE_TEMPLATE }))}
            >
              填入示例模板
            </button>
            {editing && (
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => {
                  setEditing(null)
                  setShowForm(false)
                }}
              >
                取消
              </button>
            )}
          </div>
        </form>
      )}

      <h3>模板</h3>
      {templates.length === 0 ? (
        <div className="empty">还没有模板。新建一个模板，再设为默认或绑定到套餐，Clash 订阅就会按模板渲染。</div>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>名称</th>
                <th>格式</th>
                <th>默认</th>
                <th>更新时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {templates.map((t) => (
                <tr key={t.id}>
                  <td>{t.name}</td>
                  <td>{t.format}</td>
                  <td>
                    {t.is_default ? <span className="badge badge-ok">默认</span> : <span className="badge badge-neutral">—</span>}
                  </td>
                  <td>{fmtDate(t.updated_at)}</td>
                  <td>
                    <div className="row">
                      <button className="btn btn-ghost btn-sm" type="button" onClick={() => startEdit(t)}>
                        编辑
                      </button>
                      {!t.is_default && (
                        <button
                          className="btn btn-ghost btn-sm"
                          type="button"
                          disabled={busyId === t.id}
                          onClick={() => void setDefault(t)}
                        >
                          设为默认
                        </button>
                      )}
                      <button className="btn btn-danger btn-sm" type="button" onClick={() => void remove(t)}>
                        删除
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
