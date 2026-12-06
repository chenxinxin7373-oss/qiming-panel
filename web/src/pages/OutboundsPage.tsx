import { useCallback, useEffect, useState } from 'react'
import { api, ApiError, AuthError } from '../api'
import type { Outbound, Server, WarpStatus } from '../types'
import { ErrorBox, Loading, errText } from '../ui'

type Kind = Outbound['kind']

// CreatableKinds are the kinds the manual form offers. "warp" is
// not here: a WARP outbound is rendered from a registered account
// (the WARP card below), never hand-written (ADR-018).
type CreatableKind = Exclude<Kind, 'warp'>
const CREATABLE_KINDS: CreatableKind[] = ['vless', 'trojan', 'shadowsocks', 'vmess']

const KIND_LABEL: Record<Kind, string> = {
  vless: 'VLESS',
  trojan: 'Trojan',
  shadowsocks: 'Shadowsocks',
  vmess: 'VMess',
  warp: 'WARP',
}

// SettingsForm is the per-kind outbound form state. It is the only
// place the settings JSON is assembled: the list shows the name /
// kind / address, the form owns the credential fields, and the
// server validates the assembled JSON again (BuildOutbound) before
// saving.
interface SettingsForm {
  address: string
  port: string
  uuid: string
  password: string
  method: string
  flow: string
  security: string
  serverName: string
  publicKey: string
  shortId: string
  fingerprint: string
  allowInsecure: boolean
  alterId: string
  cipher: string
  network: string
  wsPath: string
  wsHost: string
}

const EMPTY_FORM: SettingsForm = {
  address: '',
  port: '443',
  uuid: '',
  password: '',
  method: 'aes-256-gcm',
  flow: '',
  security: 'tls',
  serverName: '',
  publicKey: '',
  shortId: '',
  fingerprint: 'chrome',
  allowInsecure: false,
  alterId: '0',
  cipher: 'aes-128-gcm',
  network: 'tcp',
  wsPath: '/vmess',
  wsHost: '',
}

function parseSettings(kind: Kind, raw: string): SettingsForm {
  const f = { ...EMPTY_FORM }
  let s: Record<string, unknown> = {}
  try {
    s = JSON.parse(raw) as Record<string, unknown>
  } catch {
    return f
  }
  const str = (k: string, dflt = ''): string => (typeof s[k] === 'string' ? (s[k] as string) : dflt)
  const num = (k: string, dflt = ''): string =>
    typeof s[k] === 'number' ? String(s[k]) : dflt
  f.address = str('address')
  f.port = num('port', '443')
  f.security = str('security', kind === 'trojan' ? 'tls' : 'tls')
  f.serverName = str('serverName')
  f.publicKey = str('publicKey')
  f.shortId = str('shortId')
  f.fingerprint = str('fingerprint', 'chrome')
  f.allowInsecure = s['allowInsecure'] === true
  if (kind === 'vless' || kind === 'vmess') f.uuid = str('uuid')
  if (kind === 'trojan' || kind === 'shadowsocks') f.password = str('password')
  if (kind === 'vless') f.flow = str('flow')
  if (kind === 'shadowsocks') f.method = str('method', 'aes-256-gcm')
  if (kind === 'vmess') {
    f.alterId = num('alterId', '0')
    f.cipher = str('cipher', 'aes-128-gcm')
    f.network = str('network', 'tcp')
    f.wsPath = str('wsPath', '/vmess')
    f.wsHost = str('wsHost')
  }
  return f
}

function buildSettings(kind: Kind, f: SettingsForm): Record<string, unknown> {
  const base: Record<string, unknown> = {
    address: f.address.trim(),
    port: Number(f.port),
  }
  switch (kind) {
    case 'vless':
      return {
        ...base,
        uuid: f.uuid.trim(),
        flow: f.flow || undefined,
        security: f.security,
        serverName: f.serverName.trim() || undefined,
        publicKey: f.security === 'reality' ? f.publicKey.trim() : undefined,
        shortId: f.security === 'reality' ? f.shortId.trim() : undefined,
        fingerprint: f.security === 'reality' ? f.fingerprint.trim() || 'chrome' : undefined,
        allowInsecure: f.security === 'tls' && f.allowInsecure ? true : undefined,
      }
    case 'trojan':
      return {
        ...base,
        password: f.password,
        security: f.security,
        serverName: f.serverName.trim() || undefined,
        publicKey: f.security === 'reality' ? f.publicKey.trim() : undefined,
        shortId: f.security === 'reality' ? f.shortId.trim() : undefined,
        fingerprint: f.security === 'reality' ? f.fingerprint.trim() || 'chrome' : undefined,
        allowInsecure: f.security === 'tls' && f.allowInsecure ? true : undefined,
      }
    case 'shadowsocks':
      return { ...base, method: f.method, password: f.password }
    case 'vmess':
      return {
        ...base,
        uuid: f.uuid.trim(),
        alterId: Number(f.alterId) || 0,
        cipher: f.cipher,
        network: f.network,
        wsPath: f.network === 'ws' ? f.wsPath.trim() || '/vmess' : undefined,
        wsHost: f.network === 'ws' ? f.wsHost.trim() || undefined : undefined,
        security: f.security,
        serverName: f.security === 'tls' ? f.serverName.trim() || undefined : undefined,
        allowInsecure: f.security === 'tls' && f.allowInsecure ? true : undefined,
      }
    case 'warp':
      // Unreachable: the form never offers warp (CREATABLE_KINDS),
      // and warp rows cannot be edited. Throw rather than emit a
      // half-built settings object.
      throw new Error('WARP 出站配置由注册管理，不可手改')
  }
}

function settingsSummary(o: Outbound): string {
  try {
    const s = JSON.parse(o.settings) as Record<string, unknown>
    if (o.kind === 'warp') {
      const endpoint = typeof s['endpoint'] === 'string' ? s['endpoint'] : ''
      return `WARP · ${endpoint}`
    }
    const addr = typeof s['address'] === 'string' ? s['address'] : ''
    const port = typeof s['port'] === 'number' ? s['port'] : ''
    const sec = typeof s['security'] === 'string' ? ` · ${s['security']}` : ''
    const method = typeof s['method'] === 'string' ? ` · ${s['method']}` : ''
    return `${addr}:${port}${sec}${method}`
  } catch {
    return '—'
  }
}

export default function OutboundsPage({ onAuthError }: { onAuthError: () => void }) {
  const [servers, setServers] = useState<Server[]>([])
  const [serverId, setServerId] = useState<number>(1)
  const [outbounds, setOutbounds] = useState<Outbound[]>([])
  const [warp, setWarp] = useState<WarpStatus | null>(null)
  const [warpBusy, setWarpBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [editing, setEditing] = useState<Outbound | null>(null)
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [kind, setKind] = useState<Kind>('vless')
  const [form, setForm] = useState<SettingsForm>(EMPTY_FORM)
  const [saving, setSaving] = useState(false)
  // 列表工具栏：客户端搜索（名称 / 远端地址）+ 协议筛选 + 启用筛选。
  const [search, setSearch] = useState('')
  const [kindFilter, setKindFilter] = useState<'all' | Kind>('all')
  const [enabledFilter, setEnabledFilter] = useState<'all' | 'enabled' | 'disabled'>('all')

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const [svs, obs] = await Promise.all([
        api.get<Server[]>('/api/v1/admin/servers'),
        api.get<Outbound[]>(`/api/v1/admin/servers/${serverId}/outbounds`),
      ])
      setServers(svs)
      setOutbounds(obs)
      try {
        const w = await api.get<WarpStatus>(`/api/v1/admin/servers/${serverId}/warp`)
        setWarp(w)
      } catch (e) {
        // 404 = never registered: not an error, just no WARP.
        if (e instanceof AuthError) return onAuthError()
        if (e instanceof ApiError && e.status === 404) setWarp(null)
        else setErr(errText(e))
      }
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setLoading(false)
    }
  }, [onAuthError, serverId])

  useEffect(() => {
    void load()
  }, [load])

  function startCreate() {
    setEditing(null)
    setCreating(true)
    setName('')
    setKind('vless')
    setForm({ ...EMPTY_FORM, security: 'tls' })
    setErr('')
  }

  function startEdit(o: Outbound) {
    setCreating(false)
    setEditing(o)
    setName(o.name)
    setKind(o.kind)
    setForm(parseSettings(o.kind, o.settings))
    setErr('')
  }

  function cancelForm() {
    setCreating(false)
    setEditing(null)
  }

  async function save() {
    setSaving(true)
    setErr('')
    try {
      const settings = buildSettings(kind, form)
      if (creating) {
        await api.post<Outbound>(`/api/v1/admin/servers/${serverId}/outbounds`, {
          name: name.trim(),
          kind,
          settings,
        })
        setNotice(`出站 ${name.trim()} 已创建。新建出站本身不改变任何 live 配置——要让它生效，需在路由规则或转发链里引用它。`)
      } else if (editing) {
        await api.patch<Outbound>(`/api/v1/admin/outbounds/${editing.id}`, {
          name: name.trim(),
          kind,
          settings,
        })
        setNotice(`出站 ${name.trim()} 已保存。${'被规则或转发链引用的出站会触发该服务器重新下发。'}`)
      }
      cancelForm()
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setSaving(false)
    }
  }

  async function toggleEnabled(o: Outbound) {
    setErr('')
    try {
      await api.patch<Outbound>(`/api/v1/admin/outbounds/${o.id}`, { enabled: !o.enabled })
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function remove(o: Outbound) {
    if (o.kind === 'warp') {
      if (
        !window.confirm(
          '确定删除 WARP 出站吗？这会同时删除该服务器的 WARP 账号（私钥一并删除），已引用它的规则或转发链需先去掉。',
        )
      )
        return
      setWarpBusy(true)
      setErr('')
      try {
        await api.del(`/api/v1/admin/servers/${serverId}/warp`)
        setNotice('WARP 账号与出站已删除。曾走 WARP 的流量在下次下发后恢复直连。')
        await load()
      } catch (e) {
        if (e instanceof AuthError) return onAuthError()
        setErr(errText(e))
      } finally {
        setWarpBusy(false)
      }
      return
    }
    if (!window.confirm(`确定删除出站 ${o.name} 吗？被规则或转发链引用的出站无法删除。`)) return
    setErr('')
    try {
      await api.del(`/api/v1/admin/outbounds/${o.id}`)
      setNotice(`出站 ${o.name} 已删除。`)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  // registerWarp registers a free Cloudflare WARP account for this
  // server and renders its outbound row. The panel needs network
  // access to Cloudflare's client API for this one call.
  async function registerWarp() {
    setWarpBusy(true)
    setErr('')
    try {
      await api.post<WarpStatus>(`/api/v1/admin/servers/${serverId}/warp/register`, {})
      setNotice('WARP 已注册。出站本身不改变 live 配置——要让流量走 WARP，需在路由规则或转发链里引用它。')
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setWarpBusy(false)
    }
  }

  function genUUID() {
    if (typeof crypto !== 'undefined' && 'randomUUID' in crypto) {
      setForm((f) => ({ ...f, uuid: crypto.randomUUID() }))
    }
  }

  if (loading) return <Loading />

  const showForm = creating || editing !== null
  // 客户端过滤后的出站（只影响展示，不影响表单与引用关系）。
  const q = search.trim().toLowerCase()
  const visibleOutbounds = outbounds.filter((o) => {
    if (kindFilter !== 'all' && o.kind !== kindFilter) return false
    if (enabledFilter === 'enabled' && !o.enabled) return false
    if (enabledFilter === 'disabled' && o.enabled) return false
    if (!q) return true
    return o.name.toLowerCase().includes(q) || settingsSummary(o).toLowerCase().includes(q)
  })
  const securityOptions =
    kind === 'vless'
      ? [
          { v: 'reality', label: 'REALITY' },
          { v: 'tls', label: 'TLS' },
          { v: 'none', label: '明文（不加密）' },
        ]
      : kind === 'trojan'
        ? [
            { v: 'tls', label: 'TLS' },
            { v: 'reality', label: 'REALITY' },
          ]
        : [
            { v: 'tls', label: 'TLS' },
            { v: 'none', label: '明文（不加密）' },
          ]

  return (
    <section>
      <div className="page-head">
        <h2>出站管理</h2>
        <button className="btn" onClick={startCreate}>
          新建出站
        </button>
      </div>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {notice && (
        <div className="ok">
          {notice}{' '}
          <button className="btn btn-ghost btn-sm" onClick={() => setNotice('')}>
            关闭
          </button>
        </div>
      )}
      <p className="muted">
        出站是流量离开本机的方式：除默认的直连（freedom）与拦截（blackhole）外，
        可以在这里建远端出站（VLESS / Trojan / Shadowsocks / VMess），再由路由规则或转发链引用。
        出站只在被引用时才进入 live 配置；未被引用的出站不参与下发。服务器：
        <select
          value={serverId}
          onChange={(e) => setServerId(Number(e.target.value))}
          aria-label="服务器"
          style={{ marginLeft: 8 }}
        >
          {servers.map((sv) => (
            <option key={sv.id} value={sv.id}>
              {sv.name}
              {sv.is_local ? '（本机）' : ''}
            </option>
          ))}
        </select>
      </p>

      <div className="card" style={{ marginTop: 12 }}>
        <h3>WARP（Cloudflare）</h3>
        {warp ? (
          <>
            <p>
              已注册：出口 <code>{warp.account.endpoint}</code>
              {warp.account.ipv4 ? (
                <>
                  {' '}
                  · 地址 <code>{warp.account.ipv4}</code>
                  {warp.account.ipv6 ? <code> / {warp.account.ipv6}</code> : null}
                </>
              ) : null}
              {warp.outbound_id ? (
                <>
                  {' '}
                  · 出站标签 <code>qm-out-{warp.outbound_id}</code>
                </>
              ) : null}
            </p>
            <p className="muted">
              <small>
                WARP 是 Cloudflare 的免费 WireGuard 服务：路由规则或转发链引用该出站后，
                命中的流量经 WARP 出口离开，出口 IP 变为 Cloudflare。私钥由面板保管、永不展示。
                删除出站会同时删除账号；重新注册会得到新账号与新出口地址。
              </small>
            </p>
            <button
              className="btn btn-ghost"
              disabled={warpBusy}
              onClick={() => {
                const row = outbounds.find((o) => o.kind === 'warp')
                if (row) void remove(row)
              }}
            >
              {warpBusy ? '处理中…' : '删除 WARP 账号与出站'}
            </button>
          </>
        ) : (
          <>
            <p className="muted">
              未注册。注册会向 Cloudflare 申请一个免费 WARP 账号（无需 Cloudflare 账号、无需付款），
              并在本服务器上生成一个 WARP 出站；之后用路由规则或转发链引用它即可分流。
              注册需要面板所在机器能访问 Cloudflare 的客户端 API。
            </p>
            <button className="btn" disabled={warpBusy} onClick={() => void registerWarp()}>
              {warpBusy ? '注册中…' : '注册 WARP'}
            </button>
          </>
        )}
      </div>

      {outbounds.length === 0 ? (
        <div className="empty">这台服务器还没有自定义出站。流量默认全部直连（freedom）。点右上角「新建出站」添加一个远端出站。</div>
      ) : (
        <>
          <div className="toolbar">
            <input
              className="toolbar-search"
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索出站名称或远端地址…"
              aria-label="搜索出站"
            />
            <div className="row" role="group" aria-label="协议筛选">
              {(['all', 'vless', 'trojan', 'shadowsocks', 'vmess', 'warp'] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  className={kindFilter === k ? 'chip active' : 'chip'}
                  onClick={() => setKindFilter(k)}
                >
                  {k === 'all' ? '全部协议' : KIND_LABEL[k]}
                </button>
              ))}
            </div>
            <div className="row" role="group" aria-label="启用筛选">
              {(
                [
                  ['all', '全部'],
                  ['enabled', '已启用'],
                  ['disabled', '已停用'],
                ] as const
              ).map(([v, label]) => (
                <button
                  key={v}
                  type="button"
                  className={enabledFilter === v ? 'chip active' : 'chip'}
                  onClick={() => setEnabledFilter(v)}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="muted">
              共 {outbounds.length} 个出站，筛选出 {visibleOutbounds.length} 个
            </span>
          </div>
          {visibleOutbounds.length === 0 ? (
            <div className="empty">没有匹配的出站，换个关键词或筛选条件试试。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>名称</th>
                    <th>协议</th>
                    <th>远端</th>
                    <th>标签</th>
                    <th>启用</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleOutbounds.map((o) => (
                    <tr key={o.id}>
                      <td>
                        <strong>{o.name}</strong>
                      </td>
                      <td>
                        <span className="badge badge-neutral">{KIND_LABEL[o.kind]}</span>
                      </td>
                      <td>{settingsSummary(o)}</td>
                      <td>
                        <code>qm-out-{o.id}</code>
                      </td>
                      <td>
                        {o.enabled ? (
                          <span className="badge badge-ok">启用</span>
                        ) : (
                          <span className="badge badge-bad">停用</span>
                        )}
                      </td>
                      <td>
                        {o.kind === 'warp' ? (
                          <span className="muted">注册管理（配置不可手改）</span>
                        ) : (
                          <button className="btn btn-ghost btn-sm" onClick={() => startEdit(o)}>
                            编辑
                          </button>
                        )}{' '}
                        <button className="btn btn-ghost btn-sm" onClick={() => void toggleEnabled(o)}>
                          {o.enabled ? '停用' : '启用'}
                        </button>{' '}
                        <button className="btn btn-ghost btn-sm" onClick={() => void remove(o)}>
                          删除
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
      <p className="muted">
        <small>
          内置出站：freedom（直连，默认出口；无规则命中时走它）、blackhole（丢弃流量）。
          被规则或转发链引用的出站无法停用或删除——先去掉引用。
        </small>
      </p>

      {showForm && (
        <div className="card">
          <h3>{creating ? '新建出站' : `编辑出站 ${editing?.name}`}</h3>
          <div className="form-grid">
            <label className="field">
              <span>名称</span>
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder="如 hk-relay" />
            </label>
            <label className="field">
              <span>协议</span>
              <select value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
                {CREATABLE_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {KIND_LABEL[k]}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>远端地址</span>
              <input
                value={form.address}
                onChange={(e) => setForm((f) => ({ ...f, address: e.target.value }))}
                placeholder="203.0.113.10 或 example.com"
              />
            </label>
            <label className="field">
              <span>远端端口</span>
              <input
                value={form.port}
                onChange={(e) => setForm((f) => ({ ...f, port: e.target.value }))}
                inputMode="numeric"
              />
            </label>
            {(kind === 'vless' || kind === 'vmess') && (
              <label className="field">
                <span>UUID</span>
                <span className="row">
                  <input
                    value={form.uuid}
                    onChange={(e) => setForm((f) => ({ ...f, uuid: e.target.value }))}
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    style={{ flex: 1 }}
                  />
                  <button type="button" className="btn btn-ghost btn-sm" onClick={genUUID}>
                    生成
                  </button>
                </span>
              </label>
            )}
            {(kind === 'trojan' || kind === 'shadowsocks') && (
              <label className="field">
                <span>密码</span>
                <input
                  type="password"
                  value={form.password}
                  onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                  placeholder={kind === 'shadowsocks' ? 'SS2022 方法请填 base64 密钥' : '远端 Trojan 密码'}
                  autoComplete="off"
                />
              </label>
            )}
            {kind === 'shadowsocks' && (
              <label className="field">
                <span>加密方法</span>
                <select value={form.method} onChange={(e) => setForm((f) => ({ ...f, method: e.target.value }))}>
                  {[
                    '2022-blake3-aes-128-gcm',
                    '2022-blake3-aes-256-gcm',
                    'aes-128-gcm',
                    'aes-256-gcm',
                    'chacha20-poly1305',
                    'xchacha20-poly1305',
                  ].map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {kind === 'vless' && (
              <label className="field">
                <span>Flow</span>
                <select value={form.flow} onChange={(e) => setForm((f) => ({ ...f, flow: e.target.value }))}>
                  <option value="">（REALITY 时默认 xtls-rprx-vision）</option>
                  <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                </select>
              </label>
            )}
            {kind !== 'shadowsocks' && (
              <label className="field">
                <span>传输安全</span>
                <select value={form.security} onChange={(e) => setForm((f) => ({ ...f, security: e.target.value }))}>
                  {securityOptions.map((o) => (
                    <option key={o.v} value={o.v}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {kind !== 'shadowsocks' && form.security !== 'none' && (
              <label className="field">
                <span>SNI（serverName）</span>
                <input
                  value={form.serverName}
                  onChange={(e) => setForm((f) => ({ ...f, serverName: e.target.value }))}
                  placeholder="www.microsoft.com"
                />
              </label>
            )}
            {kind !== 'shadowsocks' && form.security === 'reality' && (
              <>
                <label className="field">
                  <span>远端 REALITY 公钥</span>
                  <input
                    value={form.publicKey}
                    onChange={(e) => setForm((f) => ({ ...f, publicKey: e.target.value }))}
                    placeholder="远端入站的 REALITY 公钥"
                    autoComplete="off"
                  />
                </label>
                <label className="field">
                  <span>Short ID</span>
                  <input
                    value={form.shortId}
                    onChange={(e) => setForm((f) => ({ ...f, shortId: e.target.value }))}
                    placeholder="如 a1b2c3d4"
                  />
                </label>
                <label className="field">
                  <span>指纹</span>
                  <select
                    value={form.fingerprint}
                    onChange={(e) => setForm((f) => ({ ...f, fingerprint: e.target.value }))}
                  >
                    {['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized'].map(
                      (fp) => (
                        <option key={fp} value={fp}>
                          {fp}
                        </option>
                      ),
                    )}
                  </select>
                </label>
              </>
            )}
            {kind !== 'shadowsocks' && form.security === 'tls' && (
              <label className="field field-check">
                <span>
                  <input
                    type="checkbox"
                    checked={form.allowInsecure}
                    onChange={(e) => setForm((f) => ({ ...f, allowInsecure: e.target.checked }))}
                  />{' '}
                  跳过证书校验（allowInsecure，仅自签证书时用）
                </span>
              </label>
            )}
            {kind === 'vmess' && (
              <>
                <label className="field">
                  <span>AlterId（0 = AEAD）</span>
                  <input
                    value={form.alterId}
                    onChange={(e) => setForm((f) => ({ ...f, alterId: e.target.value }))}
                    inputMode="numeric"
                  />
                </label>
                <label className="field">
                  <span>加密方式</span>
                  <select value={form.cipher} onChange={(e) => setForm((f) => ({ ...f, cipher: e.target.value }))}>
                    {['auto', 'none', 'zero', 'aes-128-gcm', 'chacha20-poly1305'].map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field">
                  <span>传输方式</span>
                  <select value={form.network} onChange={(e) => setForm((f) => ({ ...f, network: e.target.value }))}>
                    <option value="tcp">TCP</option>
                    <option value="ws">WebSocket</option>
                  </select>
                </label>
                {form.network === 'ws' && (
                  <>
                    <label className="field">
                      <span>WS 路径</span>
                      <input
                        value={form.wsPath}
                        onChange={(e) => setForm((f) => ({ ...f, wsPath: e.target.value }))}
                      />
                    </label>
                    <label className="field">
                      <span>WS Host 头（可空）</span>
                      <input
                        value={form.wsHost}
                        onChange={(e) => setForm((f) => ({ ...f, wsHost: e.target.value }))}
                      />
                    </label>
                  </>
                )}
              </>
            )}
          </div>
          <p className="muted">
            <small>
              凭据（UUID / 密码）只保存在面板数据库里、只对管理员可见，不会出现在任何订阅里。
              出站配置下发后由 Xray 拨向远端——远端不可达时，经过它的流量会失败，但不影响直连流量。
            </small>
          </p>
          <div className="row">
            <button className="btn" onClick={() => void save()} disabled={saving}>
              {saving ? '保存中…' : '保存'}
            </button>
            <button className="btn btn-ghost" onClick={cancelForm}>
              取消
            </button>
          </div>
        </div>
      )}
    </section>
  )
}
