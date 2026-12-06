import { useCallback, useEffect, useState } from 'react'
import { api, ApiError, AuthError } from '../api'
import { fmtDate } from '../lib'
import type { SessionView, TotpEnabled, TotpSetup, TotpStatus } from '../types'
import { ErrorBox, Loading, errText } from '../ui'

// SecurityPage: TOTP two-factor enrolment + persistent-session
// management (v0.2, ADR-021).
//
// The secret and the recovery codes are shown exactly once — the
// server stores the secret encrypted and the codes hashed, so
// leaving this page loses them for good (regenerate to get new
// ones). The page never sends the secret anywhere except the
// enable call's one code, and never displays a token or hash.
export default function SecurityPage({ onAuthError }: { onAuthError: () => void }) {
  const [status, setStatus] = useState<TotpStatus | null>(null)
  const [sessions, setSessions] = useState<SessionView[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [setup, setSetup] = useState<TotpSetup | null>(null)
  const [enableCode, setEnableCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [disablePassword, setDisablePassword] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [regenPassword, setRegenPassword] = useState('')
  const [regenCode, setRegenCode] = useState('')
  const [busy, setBusy] = useState(false)
  // 会话列表的客户端过滤（按用户或客户端标识模糊匹配）。
  const [sessionSearch, setSessionSearch] = useState('')

  const load = useCallback(async () => {
    try {
      const [st, ss] = await Promise.all([
        api.get<TotpStatus>('/api/v1/admin/totp/status'),
        api.get<SessionView[]>('/api/v1/admin/sessions'),
      ])
      setStatus(st)
      setSessions(ss)
      setErr('')
    } catch (e) {
      if (e instanceof AuthError) onAuthError()
      else setErr(errText(e))
    } finally {
      setLoading(false)
    }
  }, [onAuthError])

  useEffect(() => {
    void load()
  }, [load])

  async function startSetup() {
    setErr('')
    setNotice('')
    setBusy(true)
    try {
      const s = await api.post<TotpSetup>('/api/v1/admin/totp/setup', {})
      setSetup(s)
      setRecoveryCodes(null)
      await load()
    } catch (e) {
      if (e instanceof AuthError) onAuthError()
      else setErr(errText(e))
    } finally {
      setBusy(false)
    }
  }

  async function enableTotp(e: React.FormEvent) {
    e.preventDefault()
    setErr('')
    setNotice('')
    setBusy(true)
    try {
      const r = await api.post<TotpEnabled>('/api/v1/admin/totp/enable', { code: enableCode })
      setRecoveryCodes(r.recovery_codes)
      setSetup(null)
      setEnableCode('')
      setNotice('双因素认证已开启。请立即保存下方的备用恢复码，离开本页后无法再查看。')
      await load()
    } catch (err) {
      if (err instanceof AuthError) setNotice('')
      if (err instanceof ApiError && err.status === 401) setErr('动态码不正确，请核对验证器 App 后重试')
      else if (err instanceof ApiError && err.status === 429) setErr('尝试过于频繁，请稍后再试')
      else setErr(err instanceof Error ? err.message : '开启失败')
    } finally {
      setBusy(false)
    }
  }

  async function disableTotp(e: React.FormEvent) {
    e.preventDefault()
    setErr('')
    setNotice('')
    setBusy(true)
    try {
      await api.post('/api/v1/admin/totp/disable', { password: disablePassword, code: disableCode })
      setDisablePassword('')
      setDisableCode('')
      setRecoveryCodes(null)
      setNotice('双因素认证已关闭。')
      await load()
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setErr('密码或动态码不正确')
      else if (err instanceof ApiError && err.status === 429) setErr('尝试过于频繁，请稍后再试')
      else setErr(err instanceof Error ? err.message : '关闭失败')
    } finally {
      setBusy(false)
    }
  }

  async function regenerateCodes(e: React.FormEvent) {
    e.preventDefault()
    setErr('')
    setNotice('')
    setBusy(true)
    try {
      const r = await api.post<{ recovery_codes: string[] }>('/api/v1/admin/totp/recovery-codes', {
        password: regenPassword,
        code: regenCode,
      })
      setRecoveryCodes(r.recovery_codes)
      setRegenPassword('')
      setRegenCode('')
      setNotice('已生成新的备用恢复码，旧码全部失效。请立即保存。')
      await load()
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setErr('密码或动态码不正确')
      else if (err instanceof ApiError && err.status === 429) setErr('尝试过于频繁，请稍后再试')
      else setErr(err instanceof Error ? err.message : '生成失败')
    } finally {
      setBusy(false)
    }
  }

  async function revokeSession(id: number, current: boolean) {
    if (current && !window.confirm('这是当前会话，吊销后会立即退出登录。确定吗？')) return
    setErr('')
    try {
      await api.del(`/api/v1/admin/sessions/${id}`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) onAuthError()
      else setErr(errText(e))
    }
  }

  async function revokeAll() {
    if (!window.confirm('将吊销除当前会话外的全部登录会话（所有账号）。确定吗？')) return
    setErr('')
    try {
      const r = await api.post<{ revoked: number }>('/api/v1/admin/sessions/revoke-all', {})
      setNotice(`已吊销 ${r.revoked} 个会话（当前会话保留）。`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) onAuthError()
      else setErr(errText(e))
    }
  }

  if (loading) return <Loading text="正在加载安全设置…" />

  // 客户端过滤后的会话（只影响展示，不影响吊销操作）。
  const q = sessionSearch.trim().toLowerCase()
  const visibleSessions = q
    ? sessions.filter(
        (s) =>
          (s.username ?? '').toLowerCase().includes(q) ||
          String(s.user_id).includes(q) ||
          (s.user_agent ?? '').toLowerCase().includes(q),
      )
    : sessions

  return (
    <div>
      <div className="page-head">
        <h2>安全设置</h2>
      </div>
      <ErrorBox msg={err} />
      {notice && <p className="ok">{notice}</p>}

      <section className="card">
        <h3>双因素认证（TOTP）</h3>
        {status && (
          <p>
            状态：
            {status.totp_enabled ? (
              <>
                <span className="badge badge-ok">已开启</span>
                {status.totp_enabled_at && <span className="muted"> · 开启于 {fmtDate(status.totp_enabled_at)}</span>}
                <span className="muted"> · 剩余备用恢复码 {status.recovery_codes_remaining} 个</span>
              </>
            ) : (
              <span className="badge badge-bad">未开启</span>
            )}
          </p>
        )}
        {!status?.totp_enabled && (
          <>
            <p className="muted">
              开启后，登录需要密码 + 验证器 App 的 6 位动态码。密钥只以加密形式存进数据库，面板不会明文保存它。
            </p>
            <button className="btn" onClick={startSetup} disabled={busy}>
              {setup ? '重新生成密钥' : '开始开启双因素认证'}
            </button>
            {setup && (
              <form onSubmit={enableTotp} style={{ marginTop: 12 }}>
                <p>
                  用验证器 App（如 Google Authenticator / Microsoft Authenticator / 1Password）扫描下方地址，或手动输入密钥：
                </p>
                <label className="field">
                  <span>otpauth 地址（复制到验证器 App）</span>
                  <input value={setup.otpauth_uri} readOnly onFocus={(e) => e.target.select()} />
                </label>
                <label className="field">
                  <span>密钥（手动输入）</span>
                  <input value={setup.secret} readOnly onFocus={(e) => e.target.select()} />
                </label>
                <label className="field">
                  <span>验证器 App 显示的 6 位动态码</span>
                  <input
                    value={enableCode}
                    onChange={(e) => setEnableCode(e.target.value)}
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="123456"
                    required
                  />
                </label>
                <button className="btn" type="submit" disabled={busy}>
                  验证并开启
                </button>
              </form>
            )}
          </>
        )}
        {recoveryCodes && (
          <div style={{ marginTop: 12 }}>
            <h4>备用恢复码（只显示一次）</h4>
            <p className="muted">
              手机丢失时用其中任意一个代替动态码登录，每个码只能用一次。用完请重新生成。
            </p>
            <pre>{recoveryCodes.join('\n')}</pre>
          </div>
        )}
        {status?.totp_enabled && (
          <>
            <form onSubmit={disableTotp} style={{ marginTop: 12 }}>
              <h4>关闭双因素认证</h4>
              <p className="muted">需要当前密码 + 一次有效动态码（手机已丢失时可用备用恢复码代替）。</p>
              <label className="field">
                <span>当前密码</span>
                <input
                  type="password"
                  value={disablePassword}
                  onChange={(e) => setDisablePassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </label>
              <label className="field">
                <span>动态码或备用恢复码</span>
                <input
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value)}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  required
                />
              </label>
              <button className="btn btn-danger" type="submit" disabled={busy}>
                关闭双因素认证
              </button>
            </form>
            <form onSubmit={regenerateCodes} style={{ marginTop: 12 }}>
              <h4>重新生成备用恢复码</h4>
              <p className="muted">旧码全部失效，需要当前密码 + 一次有效动态码。</p>
              <label className="field">
                <span>当前密码</span>
                <input
                  type="password"
                  value={regenPassword}
                  onChange={(e) => setRegenPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </label>
              <label className="field">
                <span>动态码或备用恢复码</span>
                <input
                  value={regenCode}
                  onChange={(e) => setRegenCode(e.target.value)}
                  autoComplete="one-time-code"
                  required
                />
              </label>
              <button className="btn" type="submit" disabled={busy}>
                重新生成恢复码
              </button>
            </form>
          </>
        )}
      </section>

      <section className="card">
        <h3>登录会话</h3>
        <p className="muted">
          会话存在数据库里，重启面板后仍然有效。看到不认识的会话请立即吊销；怀疑凭据泄露时用“吊销其他全部会话”。
        </p>
        <div className="toolbar">
          <input
            className="toolbar-search"
            type="search"
            value={sessionSearch}
            onChange={(e) => setSessionSearch(e.target.value)}
            placeholder="搜索用户或客户端…"
            aria-label="搜索会话"
          />
          <span className="muted">
            共 {sessions.length} 个会话，筛选出 {visibleSessions.length} 个
          </span>
        </div>
        <button className="btn btn-danger" onClick={revokeAll}>
          吊销其他全部会话
        </button>
        {visibleSessions.length === 0 ? (
          <div className="empty">
            {sessions.length === 0 ? '暂无会话。' : '没有匹配的会话，换个关键词试试。'}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>用户</th>
                  <th>客户端</th>
                  <th>创建时间</th>
                  <th>最后活跃</th>
                  <th>过期时间</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {visibleSessions.map((s) => (
                  <tr key={s.id}>
                    <td>
                      {s.username ?? s.user_id}
                      {s.current && <span className="badge badge-ok">当前会话</span>}
                    </td>
                    <td className="muted">{s.user_agent || '—'}</td>
                    <td>{fmtDate(s.created_at)}</td>
                    <td>{fmtDate(s.last_seen_at)}</td>
                    <td>{fmtDate(s.expires_at)}</td>
                    <td>
                      <button className="btn btn-ghost" onClick={() => void revokeSession(s.id, s.current)}>
                        吊销
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
