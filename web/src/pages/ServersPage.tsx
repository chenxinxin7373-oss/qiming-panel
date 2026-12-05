import { useCallback, useEffect, useState } from 'react'
import { api, AuthError } from '../api'
import type { RegisteredServer, Server } from '../types'
import { ErrorBox, Loading, errText } from '../ui'
import { copyText, fmtDate } from '../lib'

function statusBadge(sv: Server) {
  if (sv.is_local) return <span className="badge badge-ok">本机</span>
  if (sv.status === 'online') return <span className="badge badge-ok">在线</span>
  return <span className="badge badge-bad">离线</span>
}

export default function ServersPage({ onAuthError }: { onAuthError: () => void }) {
  const [servers, setServers] = useState<Server[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [address, setAddress] = useState('')
  const [formErr, setFormErr] = useState('')
  const [saving, setSaving] = useState(false)
  // The plaintext Agent token, shown exactly once after register or
  // revoke. It lives only in component state (never localStorage):
  // dismissing the box or leaving the page loses it for good, and the
  // only recovery is revoke-and-reissue.
  const [onceToken, setOnceToken] = useState<{ serverName: string; token: string } | null>(null)
  const [copied, setCopied] = useState('')
  const [busyId, setBusyId] = useState<number | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      setServers(await api.get<Server[]>('/api/v1/admin/servers'))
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

  // Silent refresh: online/offline and pending counts change on their
  // own (heartbeats, Agent applies), so poll every 5s. No 2s poll like
  // InboundsPage — server status moves on a 30s heartbeat, not on a
  // 1s auto-apply.
  useEffect(() => {
    const t = setInterval(() => {
      void (async () => {
        try {
          setServers(await api.get<Server[]>('/api/v1/admin/servers'))
        } catch (e) {
          if (e instanceof AuthError) onAuthError()
        }
      })()
    }, 5000)
    return () => clearInterval(t)
  }, [onAuthError])

  async function copy(text: string, label: string) {
    const ok = await copyText(text)
    setCopied(ok ? `${label} 已复制` : '复制失败，请手动选中复制')
  }

  async function submitCreate(e: React.FormEvent) {
    e.preventDefault()
    if (!name.trim()) return setFormErr('服务器名必填')
    if (!address.trim()) return setFormErr('地址必填：Agent 服务器的域名或 IP，订阅里的节点地址就用它')
    setSaving(true)
    setFormErr('')
    try {
      const res = await api.post<RegisteredServer>('/api/v1/admin/servers', {
        name: name.trim(),
        address: address.trim(),
      })
      setOnceToken({ serverName: res.server.name, token: res.token })
      setCopied('')
      setShowCreate(false)
      setName('')
      setAddress('')
      setNotice(`服务器「${res.server.name}」已注册，Agent token 只显示一次，请立即复制保存。`)
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setFormErr(errText(err))
    } finally {
      setSaving(false)
    }
  }

  async function revoke(sv: Server) {
    if (!window.confirm(`吊销服务器「${sv.name}」的 Agent token？旧 token 立即失效，正在运行的 Agent 会断连，必须用新 token 重启。`)) return
    setBusyId(sv.id)
    setErr('')
    try {
      const res = await api.post<RegisteredServer>(`/api/v1/admin/servers/${sv.id}/revoke`, {})
      setOnceToken({ serverName: sv.name, token: res.token })
      setCopied('')
      setNotice(`服务器「${sv.name}」已吊销旧 token 并签发新 token（只显示一次，请立即复制保存）。`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setBusyId(null)
    }
  }

  async function remove(sv: Server) {
    if (!window.confirm(`删除服务器「${sv.name}」？只有没有任何入站的服务器才能删除；要切断一台 Agent，吊销 token 就够了。`)) return
    setBusyId(sv.id)
    setErr('')
    try {
      await api.del(`/api/v1/admin/servers/${sv.id}`)
      setNotice(`服务器「${sv.name}」已删除。`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      // 409: the server still has inbounds (even disabled ones) — the
      // backend refuses because inbound rows are never physically
      // deleted and the FK pins the server.
      setErr(errText(e))
    } finally {
      setBusyId(null)
    }
  }

  if (loading) return <Loading />

  return (
    <section>
      <div className="page-head">
        <h2>服务器 / Agent</h2>
        <button className="btn" onClick={() => setShowCreate((v) => !v)}>
          {showCreate ? '收起注册表单' : '注册新服务器'}
        </button>
      </div>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {notice && (
        <div className="ok">
          {notice} <button className="btn btn-ghost btn-sm" onClick={() => setNotice('')}>关闭</button>
        </div>
      )}
      <p className="muted">
        本机服务器由 Master 直接管理；远端服务器跑一个常驻 Agent 进程，主动连 Master
        （WebSocket 为主、HTTP 拉取兜底），Master 下发期望配置，Agent 在本机应用。
        Agent 超过 90 秒（3 个心跳周期）无心跳记为离线；离线期间入站只停留在 pending，
        Agent 上线后自动追上。建入站时选服务器，入站就归那台服务器管。
      </p>

      {onceToken && (
        <div className="card">
          <h3>Agent token（只显示一次）</h3>
          <p>
            服务器「{onceToken.serverName}」的 token：
            <br />
            <code>{onceToken.token}</code>
          </p>
          <p>明文 token 只在本次页面展示，复制后请立即保存。关闭本框或离开本页后就再也看不到了，只能吊销重签。</p>
          <div className="row">
            <button className="btn" onClick={() => copy(onceToken.token, 'Token')}>
              复制 token
            </button>
            <button className="btn btn-ghost" onClick={() => setOnceToken(null)}>
              我已复制并保存
            </button>
          </div>
          {copied && <p className="muted">{copied}</p>}
          <p className="muted">
            Agent 启动示例：
            <br />
            <code>
              qiming-agent -master http://&lt;Master 地址&gt;:12889 -token &lt;上面这个 token&gt;
              -config-dir ./agent-xray -xray-bin /usr/local/bin/xray
            </code>
          </p>
        </div>
      )}

      {showCreate && (
        <form className="card" onSubmit={submitCreate}>
          <h3>注册新服务器</h3>
          <label className="field">
            <span>服务器名 *</span>
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="如 edge-1" required />
          </label>
          <label className="field">
            <span>地址 *</span>
            <input
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="Agent 服务器的域名或 IP，如 203.0.113.10"
              required
            />
            <small>订阅里的节点地址就用这个字段；只是展示用的名字不能当地址。</small>
          </label>
          <ErrorBox msg={formErr} />
          <button className="btn" type="submit" disabled={saving}>
            {saving ? '注册中…' : '注册并签发 Agent token'}
          </button>
          <p className="muted">注册后立即显示 token（只显示一次），Agent 凭它连 Master。</p>
        </form>
      )}

      {servers.length === 0 ? (
        <p className="muted">还没有服务器。</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>服务器</th>
              <th>状态</th>
              <th>Agent 版本</th>
              <th>Xray</th>
              <th>最后心跳</th>
              <th>入站 / 待同步</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {servers.map((sv) => (
              <tr key={sv.id}>
                <td>
                  <strong>{sv.name}</strong>
                  <br />
                  <span className="muted">{sv.address}</span>
                  {sv.is_local && (
                    <>
                      <br />
                      <span className="muted">本机服务器（Master 直接管理，无 Agent）</span>
                    </>
                  )}
                </td>
                <td>{statusBadge(sv)}</td>
                <td>{sv.is_local ? '—' : sv.agent_version || '—'}</td>
                <td>{sv.xray_running ? '运行中' : '未运行'}</td>
                <td>{sv.is_local ? '—' : sv.last_seen_at ? fmtDate(sv.last_seen_at) : '从未上报'}</td>
                <td>
                  {sv.inbound_count} / {sv.pending_count}
                </td>
                <td className="row">
                  {sv.is_local ? (
                    <span className="muted">本地服务器不可吊销、删除</span>
                  ) : (
                    <>
                      <button
                        className="btn btn-sm"
                        onClick={() => revoke(sv)}
                        disabled={busyId === sv.id}
                      >
                        {busyId === sv.id ? '处理中…' : '吊销并重签 token'}
                      </button>
                      <button
                        className="btn btn-danger btn-sm"
                        onClick={() => remove(sv)}
                        disabled={busyId === sv.id}
                      >
                        删除
                      </button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
