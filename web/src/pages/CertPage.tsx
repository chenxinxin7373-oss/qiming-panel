import { useCallback, useEffect, useState } from 'react'
import { api, AuthError } from '../api'
import type { CertStatus } from '../types'
import { ErrorBox, Loading, errText } from '../ui'
import { fmtDate } from '../lib'

// Certificate / ACME page (v0.2, ADR-006). Shows the Master certificate
// state, lets an admin set/change the ACME domain, and triggers a
// manual renewal check. Enabling ACME itself needs a restart — the
// HTTPS listener is built at startup — so the page says so instead of
// pretending a button can do it.
export default function CertPage({ onAuthError }: { onAuthError: () => void }) {
  const [status, setStatus] = useState<CertStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [domain, setDomain] = useState('')
  const [email, setEmail] = useState('')
  const [staging, setStaging] = useState(true)
  const [formErr, setFormErr] = useState('')
  const [saving, setSaving] = useState(false)
  const [renewing, setRenewing] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const st = await api.get<CertStatus>('/api/v1/admin/cert/status')
      setStatus(st)
      setDomain(st.domain || st.configured_domain || '')
      setStaging(st.staging)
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

  async function submitDomain(e: React.FormEvent) {
    e.preventDefault()
    if (!domain.trim()) return setFormErr('域名必填，例如 panel.example.com')
    setSaving(true)
    setFormErr('')
    setNotice('')
    try {
      const st = await api.post<CertStatus>('/api/v1/admin/cert/domain', {
        domain: domain.trim(),
        email: email.trim() || undefined,
        staging,
      })
      setStatus(st)
      setNotice(
        st.enabled
          ? '域名已更新，运行中的证书管理器已切换到新域名，下次握手即生效。'
          : '域名已保存，ACME 当前未启用：重启 Master 并设置 QIMING_ACME_ENABLED=true 后生效。',
      )
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setFormErr(errText(e))
    } finally {
      setSaving(false)
    }
  }

  async function renew() {
    setRenewing(true)
    setNotice('')
    setErr('')
    try {
      const r = await api.post<{ renewed: boolean; reason?: string; days_left?: number }>(
        '/api/v1/admin/cert/renew',
        {},
      )
      setNotice(
        r.renewed
          ? '已重新签发证书。'
          : r.reason ?? `续期未到期（还剩 ${r.days_left ?? '?'} 天），无需操作。`,
      )
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setRenewing(false)
    }
  }

  if (loading) return <Loading text="正在加载证书状态…" />

  return (
    <div>
      <div className="page-head">
        <h2>证书与 ACME</h2>
      </div>
      <ErrorBox msg={err} />
      {notice && <div className="ok" role="status">{notice}</div>}
      <section className="card">
        <h2>证书状态</h2>
        {status && (
          <dl className="kv">
            <div>
              <dt>ACME</dt>
              <dd>
                {status.enabled ? (
                  <span className="badge badge-ok">已启用</span>
                ) : (
                  <span className="badge badge-neutral">未启用</span>
                )}
              </dd>
            </div>
            <div><dt>域名</dt><dd>{status.domain || status.configured_domain || '未设置'}</dd></div>
            <div>
              <dt>环境</dt>
              <dd>
                {status.staging ? (
                  <span className="badge badge-warn">Staging（测试，不被浏览器信任）</span>
                ) : (
                  <span className="badge badge-ok">Production</span>
                )}
              </dd>
            </div>
            <div>
              <dt>证书</dt>
              <dd>
                {status.has_cert ? (
                  <span className="badge badge-ok">已签发（{status.issuer || '未知颁发者'}）</span>
                ) : (
                  <span className="badge badge-warn">尚未签发</span>
                )}
              </dd>
            </div>
            {status.has_cert && status.not_after && (
              <div>
                <dt>过期时间</dt>
                <dd>
                  {fmtDate(status.not_after)}（还剩 {status.days_left ?? '?'} 天
                  {status.renewal_due ? (
                    <>
                      ，<span className="badge badge-warn">已进入续期窗口</span>
                    </>
                  ) : (
                    ''
                  )}
                  ）
                </dd>
              </div>
            )}
            <div>
              <dt>自动续期</dt>
              <dd>
                {status.auto_renew ? (
                  <span className="badge badge-ok">开启（到期前约 30 天自动续）</span>
                ) : (
                  <span className="badge badge-neutral">关闭</span>
                )}
              </dd>
            </div>
            {status.cache_dir && (
              <div><dt>证书缓存</dt><dd>{status.cache_dir}</dd></div>
            )}
          </dl>
        )}
        {!status?.enabled && (
          <p className="muted">
            开启 ACME 需要重启 Master：设置域名解析到本机、放行 80 与 443 端口，然后以
            QIMING_ACME_ENABLED=true QIMING_DOMAIN=你的域名 启动。面板将只走 HTTPS，
            Agent 改用 https:// / wss:// 连接。
          </p>
        )}
        {status?.enabled && status.has_cert && (
          <button className="btn" onClick={renew} disabled={renewing}>
            {renewing ? '检查中…' : '手动触发续期检查'}
          </button>
        )}
      </section>

      <section className="card">
        <h2>设置域名</h2>
        <form onSubmit={submitDomain}>
          <label className="field">
            <span>域名</span>
            <input
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="panel.example.com"
              required
            />
          </label>
          <label className="field">
            <span>ACME 邮箱（可选，用于过期提醒）</span>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@example.com"
            />
          </label>
          <label className="field field-check">
            <input
              type="checkbox"
              checked={staging}
              onChange={(e) => setStaging(e.target.checked)}
            />
            <span>Staging 环境（测试用，不被浏览器信任；生产请取消勾选）</span>
          </label>
          <ErrorBox msg={formErr} />
          <button className="btn" type="submit" disabled={saving}>
            {saving ? '保存中…' : '保存域名'}
          </button>
          <p className="muted">
            保存后立即生效：运行中的证书管理器切换到新域名；ACME 未启用时只保存，
            下次启用时生效。域名必须已解析到本机公网 IP，否则签发会失败。
          </p>
        </form>
      </section>
    </div>
  )
}
