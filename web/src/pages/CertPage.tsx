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
//
// v0.3 (ADR-032) adds two sections: manual certificate upload (PEM
// or base64 PEM, e.g. from a Certimate webhook) with revert-to-ACME,
// and the global API Token that authenticates the upload without a
// browser session. The token plaintext is shown exactly once.

// Uploaded / distributed certificate, as returned by
// GET /api/v1/admin/certificates/{domain} and the upload response.
interface UploadedCertInfo {
  domain: string
  source: string
  fingerprint: string
  expires_at: string
}

interface UploadResponse extends UploadedCertInfo {
  warning?: string
}

interface APITokenStatus {
  exists: boolean
  created_at: string | null
  last_used_at: string | null
}

interface APITokenCreated {
  token: string
  created_at: string
}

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
  // Certificate upload (ADR-032).
  const [uploadDomain, setUploadDomain] = useState('')
  const [uploadCert, setUploadCert] = useState('')
  const [uploadKey, setUploadKey] = useState('')
  const [uploadErr, setUploadErr] = useState('')
  const [uploading, setUploading] = useState(false)
  const [certInfo, setCertInfo] = useState<UploadedCertInfo | null>(null)
  const [reverting, setReverting] = useState(false)
  // Global API Token (ADR-032).
  const [tokenStatus, setTokenStatus] = useState<APITokenStatus | null>(null)
  const [tokenPlain, setTokenPlain] = useState('')
  const [tokenErr, setTokenErr] = useState('')
  const [tokenBusy, setTokenBusy] = useState(false)
  const [copied, setCopied] = useState(false)

  // The distributed certificate for a domain (source / fingerprint /
  // expiry). 404 means nothing has been distributed yet — that is a
  // normal state, not a page error.
  async function loadCertInfo(d: string) {
    if (!d) return setCertInfo(null)
    try {
      const info = await api.get<UploadedCertInfo>(
        `/api/v1/admin/certificates/${encodeURIComponent(d)}`,
      )
      setCertInfo(info)
    } catch {
      setCertInfo(null)
    }
  }

  async function loadTokenStatus() {
    try {
      setTokenStatus(await api.get<APITokenStatus>('/api/v1/admin/api-token'))
    } catch {
      setTokenStatus(null)
    }
  }

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const st = await api.get<CertStatus>('/api/v1/admin/cert/status')
      setStatus(st)
      setDomain(st.domain || st.configured_domain || '')
      setStaging(st.staging)
      setUploadDomain((prev) => prev || st.domain || st.configured_domain || '')
      await loadCertInfo(st.domain || st.configured_domain || '')
      await loadTokenStatus()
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

  async function submitUpload(e: React.FormEvent) {
    e.preventDefault()
    const d = uploadDomain.trim()
    if (!d) return setUploadErr('域名必填，例如 panel.example.com')
    if (!uploadCert.trim() || !uploadKey.trim()) {
      return setUploadErr('证书与私钥均为必填，粘贴 PEM 或 base64 编码的 PEM')
    }
    setUploading(true)
    setUploadErr('')
    setNotice('')
    try {
      const r = await api.post<UploadResponse>('/api/v1/admin/certificates/upload', {
        domain: d,
        cert_pem: uploadCert,
        key_pem: uploadKey,
      })
      setUploadKey('')
      setNotice(
        r.warning
          ? `证书已上传，TLS 入站将重新下发。${r.warning}`
          : '证书已上传，TLS 入站将重新下发。',
      )
      await loadCertInfo(d)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setUploadErr(errText(e))
    } finally {
      setUploading(false)
    }
  }

  async function revertToAcme() {
    const d = certInfo?.domain
    if (!d) return
    if (
      !window.confirm(
        `确定恢复 ACME 证书吗？当前上传的证书将被 ACME 证书替换，TLS 入站将重新下发。`,
      )
    )
      return
    setReverting(true)
    setNotice('')
    setErr('')
    try {
      await api.post(`/api/v1/admin/certificates/${encodeURIComponent(d)}/revert-to-acme`, {})
      setNotice('已恢复 ACME 证书，TLS 入站将重新下发。')
      await loadCertInfo(d)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setReverting(false)
    }
  }

  async function createToken() {
    setTokenBusy(true)
    setTokenErr('')
    setTokenPlain('')
    try {
      const r = await api.post<APITokenCreated>('/api/v1/admin/api-token', {})
      setTokenPlain(r.token)
      await loadTokenStatus()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setTokenErr(errText(e))
    } finally {
      setTokenBusy(false)
    }
  }

  async function rotateToken() {
    if (
      !window.confirm('轮换后旧 Token 立即失效，使用旧 Token 的调用方需要更新。确定轮换吗？')
    )
      return
    setTokenBusy(true)
    setTokenErr('')
    setTokenPlain('')
    try {
      const r = await api.post<APITokenCreated>('/api/v1/admin/api-token/rotate', {})
      setTokenPlain(r.token)
      await loadTokenStatus()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setTokenErr(errText(e))
    } finally {
      setTokenBusy(false)
    }
  }

  async function revokeToken() {
    if (!window.confirm('撤销后该 Token 立即失效，证书上传接口将不再接受它。确定撤销吗？')) return
    setTokenBusy(true)
    setTokenErr('')
    setTokenPlain('')
    try {
      await api.del('/api/v1/admin/api-token')
      setNotice('API Token 已撤销。')
      await loadTokenStatus()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setTokenErr(errText(e))
    } finally {
      setTokenBusy(false)
    }
  }

  async function copyToken() {
    if (!tokenPlain) return
    try {
      await navigator.clipboard.writeText(tokenPlain)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch {
      setTokenErr('复制失败，请手动选择复制')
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

      <section className="card">
        <h2>上传证书</h2>
        <p className="muted">
          手动上传证书与私钥（PEM 或 base64 编码的 PEM，例如 Certimate 回调）。
          {status?.enabled
            ? `ACME 已启用时仅支持上传面板域名 ${status.domain} 的证书；上传后 ACME 续期不再覆盖它，直到恢复 ACME 证书。`
            : 'ACME 未启用时可上传任意合法域名的证书；启用 ACME 后仅面板域名可用。'}
          上传后 TLS 入站自动重新下发，无需重启。
        </p>
        <form onSubmit={submitUpload}>
          <label className="field">
            <span>域名</span>
            <input
              value={uploadDomain}
              onChange={(e) => setUploadDomain(e.target.value)}
              placeholder="panel.example.com"
              required
            />
          </label>
          <label className="field">
            <span>证书（PEM 或 base64）</span>
            <textarea
              rows={6}
              value={uploadCert}
              onChange={(e) => setUploadCert(e.target.value)}
              spellCheck={false}
              placeholder={'-----BEGIN CERTIFICATE-----'}
            />
          </label>
          <label className="field">
            <span>私钥（PEM 或 base64）</span>
            <textarea
              rows={6}
              value={uploadKey}
              onChange={(e) => setUploadKey(e.target.value)}
              spellCheck={false}
              placeholder={'-----BEGIN PRIVATE KEY-----'}
            />
          </label>
          <ErrorBox msg={uploadErr} />
          <button className="btn" type="submit" disabled={uploading}>
            {uploading ? '上传中…' : '上传证书'}
          </button>
        </form>
        {certInfo && (
          <dl className="kv">
            <div>
              <dt>已分发证书</dt>
              <dd>{certInfo.domain}</dd>
            </div>
            <div>
              <dt>来源</dt>
              <dd>
                {certInfo.source === 'upload' ? (
                  <span className="badge badge-warn">手动上传</span>
                ) : (
                  <span className="badge badge-ok">ACME</span>
                )}
              </dd>
            </div>
            <div>
              <dt>指纹（SHA-256）</dt>
              <dd><code>{certInfo.fingerprint}</code></dd>
            </div>
            <div>
              <dt>过期时间</dt>
              <dd>{fmtDate(certInfo.expires_at)}</dd>
            </div>
          </dl>
        )}
        {certInfo?.source === 'upload' && (
          <button className="btn" onClick={revertToAcme} disabled={reverting}>
            {reverting ? '恢复中…' : '恢复 ACME 证书'}
          </button>
        )}
      </section>

      <section className="card">
        <h2>API Token</h2>
        <p className="muted">
          全局 API Token：无需浏览器会话即可调用证书上传接口（Authorization: Bearer
          或 MM-Authorization 头），供 Certimate 等外部回调使用。服务端只存 Token 的
          SHA-256 哈希，明文只在生成 / 轮换时显示一次。
        </p>
        {tokenStatus && (
          <dl className="kv">
            <div>
              <dt>状态</dt>
              <dd>
                {tokenStatus.exists ? (
                  <span className="badge badge-ok">已生成</span>
                ) : (
                  <span className="badge badge-neutral">未生成</span>
                )}
              </dd>
            </div>
            {tokenStatus.created_at && (
              <div>
                <dt>创建时间</dt>
                <dd>{fmtDate(tokenStatus.created_at)}</dd>
              </div>
            )}
            {tokenStatus.last_used_at && (
              <div>
                <dt>最近使用</dt>
                <dd>{fmtDate(tokenStatus.last_used_at)}</dd>
              </div>
            )}
          </dl>
        )}
        {tokenPlain && (
          <div>
            <label className="field">
              <span>Token 明文（只显示一次）</span>
              <input
                value={tokenPlain}
                readOnly
                spellCheck={false}
                onFocus={(e) => e.target.select()}
              />
            </label>
            <button className="btn" type="button" onClick={copyToken}>
              {copied ? '已复制' : '复制'}
            </button>{' '}
            <button className="btn" type="button" onClick={() => setTokenPlain('')}>
              我已保存，隐藏
            </button>
            <p className="muted">请立即保存：关闭或刷新页面后无法再查看，丢失只能轮换生成新 Token。</p>
          </div>
        )}
        <ErrorBox msg={tokenErr} />
        {!tokenStatus?.exists && (
          <button className="btn" onClick={createToken} disabled={tokenBusy}>
            {tokenBusy ? '生成中…' : '生成 Token'}
          </button>
        )}
        {tokenStatus?.exists && (
          <>
            <button className="btn" onClick={rotateToken} disabled={tokenBusy}>
              {tokenBusy ? '处理中…' : '轮换 Token'}
            </button>{' '}
            <button className="btn" onClick={revokeToken} disabled={tokenBusy}>
              撤销 Token
            </button>
          </>
        )}
      </section>
    </div>
  )
}
