import { useCallback, useEffect, useState } from 'react'
import { api, ApiError, AuthError } from '../api'
import type { Inbound, Node, Server } from '../types'
import { ErrorBox, Loading, errText } from '../ui'

const DEFAULT_SETTINGS = `{
  "clients": [],
  "decryption": "none"
}`

const DEFAULT_STREAM = `{
  "network": "tcp",
  "security": "reality",
  "realitySettings": {
    "dest": "www.example.com:443",
    "serverNames": ["www.example.com"],
    "privateKey": "请填入 xray x25519 生成的私钥",
    "publicKey": "请填入对应的公钥",
    "shortId": "",
    "fingerprint": "chrome"
  }
}`

interface InboundForm {
  port: string
  name: string
  settings: string
  stream: string
}

const emptyForm: InboundForm = { port: '443', name: '', settings: DEFAULT_SETTINGS, stream: DEFAULT_STREAM }

function syncBadge(s: Inbound['sync_status'], detail?: string) {
  if (s === 'pending') return <span className="badge badge-warn">待下发到 Xray</span>
  if (s === 'syncing') return <span className="badge badge-warn">下发中…</span>
  // Synced with the empty config (ADR-003): the apply worked, but the
  // inbound is stopped because it has no active clients. Show it as
  // "已停服", never as a failure — the port is intentionally not
  // listening, and re-granting a user restores service automatically.
  if (s === 'synced' && detail?.startsWith('empty:')) {
    return <span className="badge badge-warn">无有效用户，已停服</span>
  }
  if (s === 'synced') return <span className="badge badge-ok">已同步</span>
  return <span className="badge badge-bad">下发失败</span>
}

/** True when the inbound is synced on the empty config (ADR-003):
 * no active clients, Xray is not listening on its port. */
function isEmptyStopped(ib: Inbound) {
  return ib.sync_status === 'synced' && (ib.sync_detail?.startsWith('empty:') ?? false)
}

/** Validate the two JSON blobs the way the backend does (write.go
 * validateVLESSInbound), so the user gets the reason before submitting. */
function validateForm(f: InboundForm): string | null {
  const port = Number(f.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return '端口必须是 1–65535 的整数'
  let settings: unknown
  try {
    settings = JSON.parse(f.settings)
  } catch {
    return 'settings 不是合法 JSON'
  }
  if (typeof settings !== 'object' || settings === null || Array.isArray(settings)) {
    return 'settings 必须是 JSON 对象'
  }
  let stream: {
    security?: string
    realitySettings?: {
      dest?: string
      serverNames?: string[]
      privateKey?: string
      publicKey?: string
      shortId?: string
    }
  }
  try {
    stream = JSON.parse(f.stream)
  } catch {
    return 'stream_settings 不是合法 JSON'
  }
  if (typeof stream !== 'object' || stream === null || Array.isArray(stream)) {
    return 'stream_settings 必须是 JSON 对象'
  }
  if (stream.security !== 'reality') return 'v0.1 只支持 reality（stream_settings.security 必须是 "reality"）'
  const r = stream.realitySettings
  if (!r) return 'stream_settings.realitySettings 必填'
  if (!r.dest) return 'realitySettings.dest 必填（回落目标，如 www.example.com:443）'
  if (!r.serverNames?.[0]) return 'realitySettings.serverNames 至少填一个 SNI'
  if (!r.privateKey || r.privateKey.includes('请填入')) return 'realitySettings.privateKey 必填，请用 `xray x25519` 生成密钥对'
  if (!r.publicKey || r.publicKey.includes('请填入')) return 'realitySettings.publicKey 必填，请用 `xray x25519` 生成密钥对'
  if (!r.shortId) return 'realitySettings.shortId 必填（Xray 要求非空 shortIds，如 \"a1b2c3d4\"，8 位十六进制）'
  return null
}

export default function InboundsPage({ onAuthError }: { onAuthError: () => void }) {
  const [inbounds, setInbounds] = useState<Inbound[]>([])
  const [nodes, setNodes] = useState<Record<number, Node[]>>({})
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [showCreate, setShowCreate] = useState(false)
  const [form, setForm] = useState<InboundForm>(emptyForm)
  const [formErr, setFormErr] = useState('')
  const [saving, setSaving] = useState(false)
  const [editing, setEditing] = useState<Inbound | null>(null)
  const [editForm, setEditForm] = useState<InboundForm>(emptyForm)
  const [editErr, setEditErr] = useState('')
  const [notice, setNotice] = useState('')
  // The inbound a manual apply is currently running for (per-row
  // button spinner). Auto-apply needs no button: the list refreshes
  // itself while any inbound is pending/syncing (see below).
  const [applyingId, setApplyingId] = useState<number | null>(null)
  // Servers for the filter + create form. serverId is null until the
  // list arrives; the local server is the default filter.
  const [servers, setServers] = useState<Server[]>([])
  const [serverId, setServerId] = useState<number | null>(null)
  const [formServerId, setFormServerId] = useState<number | null>(null)

  const loadServers = useCallback(async () => {
    try {
      const list = await api.get<Server[]>('/api/v1/admin/servers')
      setServers(list)
      setServerId((cur) => {
        if (cur !== null && list.some((s) => s.id === cur)) return cur
        return list.find((s) => s.is_local)?.id ?? list[0]?.id ?? null
      })
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }, [onAuthError])

  const load = useCallback(async () => {
    if (serverId === null) return
    setLoading(true)
    setErr('')
    try {
      const list = await api.get<Inbound[]>(`/api/v1/admin/inbounds?server_id=${serverId}`)
      setInbounds(list)
      const byInbound: Record<number, Node[]> = {}
      await Promise.all(
        list.map(async (ib) => {
          try {
            byInbound[ib.id] = await api.get<Node[]>(`/api/v1/admin/inbounds/${ib.id}/nodes`)
          } catch {
            byInbound[ib.id] = []
          }
        }),
      )
      setNodes(byInbound)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setLoading(false)
    }
  }, [onAuthError, serverId])

  useEffect(() => {
    void loadServers()
  }, [loadServers])

  useEffect(() => {
    void load()
  }, [load])

  // Silent refresh while anything is unsettled: after a write the
  // Master auto-applies within ~1s, so poll the list every 2s until
  // every inbound is synced or failed — no long polling, and it stops
  // by itself once the states settle.
  useEffect(() => {
    if (serverId === null) return
    if (!inbounds.some((ib) => ib.sync_status === 'pending' || ib.sync_status === 'syncing')) return
    const t = setInterval(() => {
      void (async () => {
        try {
          setInbounds(await api.get<Inbound[]>(`/api/v1/admin/inbounds?server_id=${serverId}`))
        } catch (e) {
          if (e instanceof AuthError) onAuthError()
        }
      })()
    }, 2000)
    return () => clearInterval(t)
  }, [inbounds, onAuthError, serverId])

  // Manual one-click apply (POST /api/v1/admin/inbounds/{id}/apply).
  // Also the retry for a failed inbound. The endpoint returns 409 only
  // when no desired config can be built (unparseable settings) and 500
  // when the apply failed after retries — never a fake 200 — so the
  // error text is shown as-is. A zero-client inbound applies the empty
  // config and returns 200 synced (ADR-003), not a 409.
  async function applyInbound(ib: Inbound) {
    setApplyingId(ib.id)
    setErr('')
    try {
      const updated = await api.post<Inbound>(`/api/v1/admin/inbounds/${ib.id}/apply`, {})
      setNotice(`已下发：config_version=${updated.config_version}，sync_status=${updated.sync_status}。`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
      await load()
    } finally {
      setApplyingId(null)
    }
  }

  async function submitCreate(e: React.FormEvent) {
    e.preventDefault()
    const v = validateForm(form)
    if (v) return setFormErr(v)
    if (formServerId === null) return setFormErr('请先选择服务器')
    setSaving(true)
    setFormErr('')
    try {
      await api.post<{ inbound: Inbound }>('/api/v1/admin/inbounds', {
        server_id: formServerId,
        protocol: 'vless',
        port: Number(form.port),
        name: form.name.trim() || undefined,
        settings: JSON.parse(form.settings),
        stream_settings: JSON.parse(form.stream),
      })
      setShowCreate(false)
      setForm(emptyForm)
      setNotice('入站已创建，正在自动下发（本机约 1 秒内，远端由 Agent 下发），状态会自动刷新，无需手动跑命令。')
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setFormErr(errText(err))
    } finally {
      setSaving(false)
    }
  }

  function startEdit(ib: Inbound) {
    setEditing(ib)
    setEditForm({
      port: String(ib.port),
      name: nodes[ib.id]?.[0]?.name ?? '',
      settings: JSON.stringify(JSON.parse(ib.settings), null, 2),
      stream: JSON.stringify(JSON.parse(ib.stream_settings), null, 2),
    })
    setEditErr('')
  }

  async function submitEdit(e: React.FormEvent) {
    e.preventDefault()
    if (!editing) return
    const v = validateForm(editForm)
    if (v) return setEditErr(v)
    setSaving(true)
    setEditErr('')
    try {
      const updated = await api.patch<Inbound>(`/api/v1/admin/inbounds/${editing.id}`, {
        port: Number(editForm.port),
        name: editForm.name.trim(),
        settings: JSON.parse(editForm.settings),
        stream_settings: JSON.parse(editForm.stream),
      })
      setEditing(null)
      setNotice(`入站已更新：config_version=${updated.config_version}，正在自动下发到 Xray，状态会自动刷新。`)
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setEditErr(errText(err))
    } finally {
      setSaving(false)
    }
  }

  async function disableInbound(ib: Inbound) {
    if (!window.confirm(`停用入站 :${ib.port}？停用后它不再出现在订阅里，其节点同步禁用（软删除，可再启用）。`)) return
    try {
      await api.del(`/api/v1/admin/inbounds/${ib.id}`)
      setNotice('入站已停用。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function enableInbound(ib: Inbound) {
    try {
      await api.patch(`/api/v1/admin/inbounds/${ib.id}`, { enabled: true })
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function toggleNode(n: Node) {
    try {
      await api.post(`/api/v1/admin/nodes/${n.id}/toggle`, {})
      setNotice(n.enabled ? '节点已关闭，订阅里将不再出现它。' : '节点已开启。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  const formFields = (f: InboundForm, setF: (v: InboundForm) => void) => (
    <>
      <label className="field">
        <span>协议</span>
        <input value="VLESS + REALITY（v0.1 唯一支持）" disabled />
        <small>v0.1 只支持 VLESS + REALITY，Trojan / Shadowsocks 等 v0.2 再加。</small>
      </label>
      <label className="field">
        <span>端口 *</span>
        <input type="number" min={1} max={65535} value={f.port} onChange={(e) => setF({ ...f, port: e.target.value })} required />
      </label>
      <label className="field">
        <span>节点展示名</span>
        <input
          value={f.name}
          onChange={(e) => setF({ ...f, name: e.target.value })}
          placeholder="留空则自动生成，如 启明-443"
        />
      </label>
      <label className="field">
        <span>settings（JSON）*</span>
        <textarea rows={4} value={f.settings} onChange={(e) => setF({ ...f, settings: e.target.value })} spellCheck={false} />
      </label>
      <label className="field">
        <span>stream_settings（JSON）*</span>
        <textarea rows={12} value={f.stream} onChange={(e) => setF({ ...f, stream: e.target.value })} spellCheck={false} />
        <small>REALITY 密钥对必须用 `xray x25519` 生成，不能用随机数冒充。</small>
      </label>
    </>
  )

  if (loading) return <Loading />

  return (
    <section>
      <div className="page-head">
        <h2>入站管理</h2>
        <button
          className="btn"
          onClick={() => {
            setFormServerId(serverId)
            setShowCreate((v) => !v)
          }}
        >
          {showCreate ? '收起创建表单' : '新建入站'}
        </button>
      </div>
      <label className="field">
        <span>服务器</span>
        <select value={serverId ?? ''} onChange={(e) => setServerId(Number(e.target.value))}>
          {servers.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}（{s.address}）{s.is_local ? ' · 本机' : s.status === 'online' ? ' · 在线' : ' · 离线'}
            </option>
          ))}
        </select>
        {serverId !== null && !servers.find((s) => s.id === serverId)?.is_local && (
          <small>远端服务器：下发走 Agent（WebSocket 为主、HTTP 拉取兜底），Agent 离线时入站停留在 pending。</small>
        )}
      </label>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {notice && (
        <div className="ok">
          {notice} <button className="btn btn-ghost btn-sm" onClick={() => setNotice('')}>关闭</button>
        </div>
      )}
      <p className="muted">
        入站是节点的唯一事实来源：建入站时自动同步创建同名节点，没有单独创建节点的入口。
        新建 / 修改 / 开通用户后自动下发到 Xray（1 秒内防抖合并），无需手动跑命令；
        下发失败时状态显示「下发失败」并给出原因，可点「重试下发」手动再试一次。
        入站没有有效用户时下发空配置，状态显示「无有效用户，已停服」——这是正常停服，
        不是失败；重新开通用户后自动恢复服务。
      </p>

      {showCreate && (
        <form className="card" onSubmit={submitCreate}>
          <h3>新建入站</h3>
          <label className="field">
            <span>服务器 *</span>
            <select value={formServerId ?? ''} onChange={(e) => setFormServerId(Number(e.target.value))} required>
              {servers.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}（{s.address}）{s.is_local ? ' · 本机' : s.status === 'online' ? ' · 在线' : ' · 离线'}
                </option>
              ))}
            </select>
            <small>入站归属于这台服务器；本机由 Master 直接下发，远端由该服务器的 Agent 下发。</small>
          </label>
          {formFields(form, setForm)}
          <ErrorBox msg={formErr} />
          <button className="btn" type="submit" disabled={saving}>
            {saving ? '提交中…' : '创建入站'}
          </button>
        </form>
      )}

      {editing && (
        <form className="card" onSubmit={submitEdit}>
          <h3>编辑入站 :{editing.port}</h3>
          {formFields(editForm, setEditForm)}
          <ErrorBox msg={editErr} />
          <div className="row">
            <button className="btn" type="submit" disabled={saving}>
              {saving ? '保存中…' : '保存修改'}
            </button>
            <button className="btn btn-ghost" type="button" onClick={() => setEditing(null)}>
              取消
            </button>
          </div>
          <p className="muted">保存后 config_version +1，自动下发到 Xray。</p>
        </form>
      )}

      {inbounds.length === 0 ? (
        <p className="muted">这台服务器上还没有入站。点右上角「新建入站」，先建一个 VLESS + REALITY 入站。</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>节点 / 端口</th>
              <th>协议</th>
              <th>版本</th>
              <th>同步状态</th>
              <th>入站</th>
              <th>节点</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {inbounds.map((ib) => {
              const ns = nodes[ib.id] ?? []
              const n = ns[0]
              return (
                <tr key={ib.id}>
                  <td>
                    <strong>{n?.name ?? `启明-${ib.port}`}</strong>
                    <br />
                    <span className="muted">:{ib.port}</span>
                  </td>
                  <td>{ib.protocol}</td>
                  <td>v{ib.config_version}</td>
                  <td>
                    {syncBadge(ib.sync_status, ib.sync_detail)}
                    {ib.sync_status === 'failed' && ib.sync_detail && (
                      <div className="muted">
                        <small>{ib.sync_detail}</small>
                      </div>
                    )}
                    {isEmptyStopped(ib) && (
                      <div className="muted">
                        <small>无有效用户，Xray 已停止服务该入站；重新开通用户后自动恢复，无需手动下发。</small>
                      </div>
                    )}
                  </td>
                  <td>{ib.enabled ? '启用' : '停用'}</td>
                  <td>
                    {n ? (
                      <>
                        {n.enabled ? '启用' : '关闭'}
                        <button className="btn btn-ghost btn-sm" onClick={() => toggleNode(n)}>
                          {n.enabled ? '关闭节点' : '开启节点'}
                        </button>
                      </>
                    ) : (
                      '—'
                    )}
                  </td>
                  <td className="row">
                    <button
                      className="btn btn-sm"
                      onClick={() => applyInbound(ib)}
                      disabled={applyingId === ib.id || ib.sync_status === 'syncing'}
                    >
                      {applyingId === ib.id || ib.sync_status === 'syncing'
                        ? '下发中…'
                        : ib.sync_status === 'failed'
                          ? '重试下发'
                          : '立即下发'}
                    </button>
                    <button className="btn btn-ghost btn-sm" onClick={() => startEdit(ib)}>
                      编辑
                    </button>
                    {ib.enabled ? (
                      <button className="btn btn-danger btn-sm" onClick={() => disableInbound(ib)}>
                        停用
                      </button>
                    ) : (
                      <button className="btn btn-sm" onClick={() => enableInbound(ib)}>
                        启用
                      </button>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
    </section>
  )
}
