import { useCallback, useEffect, useState } from 'react'
import { api, AuthError } from '../api'
import type { Client, Inbound, IssuedSubscription, Subscription, User, UserTraffic } from '../types'
import { fmtBytes, fmtDate, fmtGB, copyText } from '../lib'
import { ErrorBox, Loading, errText } from '../ui'

// Telegram 绑定（v0.3，ADR-035）：类型只写在本文件（types.ts 不动）。
// 绑定码明文只在生成接口返回一次，之后只能重新生成。
type TelegramBindingStatus = { bound: boolean; chat_id: number | null }
type TelegramBindCode = {
  bind_code: string
  expires_at: string
  bot_username?: string
  deep_link?: string
}

export default function UserDetailPage({
  userId,
  onBack,
  onAuthError,
}: {
  userId: number
  onBack: () => void
  onAuthError: () => void
}) {
  const [user, setUser] = useState<User | null>(null)
  const [clients, setClients] = useState<Client[]>([])
  const [subs, setSubs] = useState<Subscription[]>([])
  const [inbounds, setInbounds] = useState<Inbound[]>([])
  const [traffic, setTraffic] = useState<UserTraffic | null>(null)
  const [nodeNames, setNodeNames] = useState<Record<number, string>>({})
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [grantInbound, setGrantInbound] = useState('')
  const [grantErr, setGrantErr] = useState('')
  const [granting, setGranting] = useState(false)
  const [onceToken, setOnceToken] = useState<IssuedSubscription | null>(null)
  const [copied, setCopied] = useState('')
  // Temporary subscription form (v0.2 P1, ADR-013): at least one limit
  // is required — a max use count, an expiry, or both.
  const [tempMaxUses, setTempMaxUses] = useState('')
  const [tempExpires, setTempExpires] = useState('')
  const [tempErr, setTempErr] = useState('')
  const [issuingTemp, setIssuingTemp] = useState(false)
  // 客户端 / 订阅列表的客户端过滤（只影响展示）。
  const [clientSearch, setClientSearch] = useState('')
  const [clientStatus, setClientStatus] = useState<'all' | 'enabled' | 'disabled'>('all')
  const [subStatusFilter, setSubStatusFilter] = useState<'all' | 'active' | 'expired' | 'exhausted'>('all')
  // Telegram 绑定（v0.3，ADR-035）：绑定状态、刚生成的绑定码（只显示
  // 一次）、吊销时是否同时通知用户。
  const [tgStatus, setTgStatus] = useState<TelegramBindingStatus | null>(null)
  const [tgCode, setTgCode] = useState<TelegramBindCode | null>(null)
  const [tgErr, setTgErr] = useState('')
  const [tgBusy, setTgBusy] = useState(false)
  const [revokeNotify, setRevokeNotify] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const [u, c, s, ib] = await Promise.all([
        api.get<User>(`/api/v1/users/${userId}`),
        api.get<Client[]>(`/api/v1/admin/users/${userId}/clients`),
        api.get<Subscription[]>(`/api/v1/admin/users/${userId}/subscriptions`),
        api.get<Inbound[]>('/api/v1/admin/inbounds'),
      ])
      setUser(u)
      setClients(c)
      setSubs(s)
      setInbounds(ib)
      // Traffic (ADR-012): today + the 30-day quota window + the
      // daily history. A failure here must not hide the rest of the
      // page — the section just shows "暂无流量数据".
      try {
        setTraffic(await api.get<UserTraffic>(`/api/v1/admin/users/${userId}/traffic`))
      } catch {
        setTraffic(null)
      }
      // Telegram 绑定状态（ADR-035）：失败不影响页面其余部分——
      // 接口未接线时这里只显示“加载失败”。
      try {
        setTgStatus(await api.get<TelegramBindingStatus>(`/api/v1/admin/users/${userId}/telegram`))
      } catch {
        setTgStatus(null)
      }
      // Display names live on nodes (the inbound is the source of truth,
      // the node carries the subscription-facing name — doc §4).
      const names: Record<number, string> = {}
      await Promise.all(
        ib.map(async (x) => {
          try {
            const ns = await api.get<{ name: string }[]>(`/api/v1/admin/inbounds/${x.id}/nodes`)
            if (ns[0]) names[x.id] = ns[0].name
          } catch {
            // A missing node list is non-fatal; fall back to the port.
          }
        }),
      )
      setNodeNames(names)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setLoading(false)
    }
  }, [userId, onAuthError])

  useEffect(() => {
    void load()
  }, [load])

  const inboundName = (id: number) => {
    const ib = inbounds.find((i) => i.id === id)
    if (!ib) return `入站 #${id}`
    return nodeNames[id] ?? `启明-${ib.port}`
  }
  const grantedIds = new Set(clients.map((c) => c.inbound_id))
  const grantable = inbounds.filter((i) => i.enabled && !grantedIds.has(i.id))

  async function grant(e: React.FormEvent) {
    e.preventDefault()
    if (!grantInbound) return setGrantErr('请先选择一个入站')
    setGranting(true)
    setGrantErr('')
    try {
      const c = await api.post<Client>(`/api/v1/admin/users/${userId}/clients`, {
        inbound_id: Number(grantInbound),
      })
      setGrantInbound('')
      setNotice(`已开通入站 ${inboundName(c.inbound_id)}，UUID：${c.uuid}`)
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setGrantErr(errText(err))
    } finally {
      setGranting(false)
    }
  }

  async function issue() {
    setErr('')
    try {
      const s = await api.post<IssuedSubscription>(`/api/v1/admin/users/${userId}/subscriptions`, {})
      // The plaintext token lives only in this component's state. It is
      // never written to localStorage and disappears when this panel is
      // dismissed or the page is left.
      setOnceToken(s)
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  async function issueTemp(e: React.FormEvent) {
    e.preventDefault()
    setErr('')
    setTempErr('')
    const body: Record<string, unknown> = {}
    if (tempMaxUses.trim() !== '') {
      const n = Number(tempMaxUses)
      if (!Number.isInteger(n) || n < 1) return setTempErr('最大使用次数必须是 ≥ 1 的整数')
      body.max_uses = n
    }
    if (tempExpires.trim() !== '') {
      const d = new Date(tempExpires)
      if (Number.isNaN(d.getTime())) return setTempErr('过期时间格式不对')
      if (d.getTime() <= Date.now()) return setTempErr('过期时间必须在未来')
      body.expires_at = d.toISOString()
    }
    if (Object.keys(body).length === 0) return setTempErr('临时订阅至少要填一个限制：最大次数或过期时间')
    setIssuingTemp(true)
    try {
      const s = await api.post<IssuedSubscription>(`/api/v1/admin/users/${userId}/subscriptions`, body)
      setOnceToken(s)
      setTempMaxUses('')
      setTempExpires('')
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setTempErr(errText(err))
    } finally {
      setIssuingTemp(false)
    }
  }

  async function revoke(id: number) {
    if (!window.confirm('吊销这个订阅 token？吊销后用它拉订阅会立即返回 404，无法恢复，只能重新签发。')) return
    try {
      const res = await api.post<{ telegram_notified?: boolean }>(
        `/api/v1/admin/subscriptions/${id}/revoke`,
        { notify_telegram: revokeNotify },
      )
      setNotice(
        `已吊销：该订阅地址立即返回 404。${res.telegram_notified ? '已通过 Telegram 通知用户。' : ''}`,
      )
      await load()
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    }
  }

  // Telegram 绑定（ADR-035）：生成绑定码（明文只显示一次）、解绑。
  async function genBindCode() {
    setTgErr('')
    setTgBusy(true)
    try {
      const r = await api.post<TelegramBindCode>(
        `/api/v1/admin/users/${userId}/telegram/bind-code`,
        {},
      )
      setTgCode(r)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setTgErr(errText(e))
    } finally {
      setTgBusy(false)
    }
  }

  async function unbindTelegram() {
    if (!window.confirm('解除该用户的 Telegram 绑定？解绑后重置通知将不再发送到该会话。')) return
    setTgErr('')
    setTgBusy(true)
    try {
      await api.del(`/api/v1/admin/users/${userId}/telegram`)
      setTgCode(null)
      setTgStatus({ bound: false, chat_id: null })
      setNotice('已解除 Telegram 绑定。')
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setTgErr(errText(e))
    } finally {
      setTgBusy(false)
    }
  }

  async function copy(text: string, label: string) {
    const ok = await copyText(text)
    setCopied(ok ? `${label} 已复制` : '复制失败，请手动选中复制')
    window.setTimeout(() => setCopied(''), 2000)
  }

  if (loading) return <Loading />
  if (!user) {
    return (
      <section>
        <ErrorBox msg={err || '用户不存在'} />
        <button className="btn btn-ghost" onClick={onBack}>
          ← 返回用户列表
        </button>
      </section>
    )
  }

  const origin = window.location.origin
  const subLinks = onceToken
    ? ([
        ['Clash', `${origin}/sub/${onceToken.token}?client=clash`],
        ['SingBox', `${origin}/sub/${onceToken.token}?client=singbox`],
        ['Surge', `${origin}/sub/${onceToken.token}?client=surge`],
        ['Loon', `${origin}/sub/${onceToken.token}?client=loon`],
        ['Shadowrocket', `${origin}/sub/${onceToken.token}?client=shadowrocket`],
        ['Stash', `${origin}/sub/${onceToken.token}?client=stash`],
        ['Quantumult X', `${origin}/sub/${onceToken.token}?client=qx`],
        ['Surfboard', `${origin}/sub/${onceToken.token}?client=surfboard`],
        ['Egern', `${origin}/sub/${onceToken.token}?client=egern`],
        ['通用链接', `${origin}/sub/${onceToken.token}?client=links`],
      ] as const)
    : []

  // Temporary subscription display (ADR-013): remaining uses and status
  // come from the backend, derived at read time.
  const subStatus = (s: Subscription) =>
    s.status === 'expired' ? 'expired' : s.status === 'exhausted' ? 'exhausted' : 'active'
  const subStatusBadge = (s: Subscription) => {
    const st = subStatus(s)
    if (st === 'expired') return <span className="badge badge-warn">已过期</span>
    if (st === 'exhausted') return <span className="badge badge-bad">已用完</span>
    return <span className="badge badge-ok">有效</span>
  }
  const subRemaining = (s: Subscription) =>
    s.max_uses == null
      ? '不限'
      : `${s.remaining_uses ?? Math.max(0, s.max_uses - s.use_count)}/${s.max_uses}`

  // 客户端过滤后的客户端 / 订阅（只影响展示）。
  const cq = clientSearch.trim().toLowerCase()
  const visibleClients = clients.filter((c) => {
    if (clientStatus === 'enabled' && !c.enabled) return false
    if (clientStatus === 'disabled' && c.enabled) return false
    if (!cq) return true
    return (
      inboundName(c.inbound_id).toLowerCase().includes(cq) ||
      c.uuid.toLowerCase().includes(cq)
    )
  })
  const visibleSubs = subs.filter(
    (s) => subStatusFilter === 'all' || subStatus(s) === subStatusFilter,
  )

  return (
    <section>
      <div className="page-head">
        <h2>
          用户详情：{user.username}
        </h2>
        <button className="btn btn-ghost" onClick={onBack}>
          ← 返回用户列表
        </button>
      </div>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {notice && (
        <div className="ok">
          {notice} <button className="btn btn-ghost btn-sm" onClick={() => setNotice('')}>关闭</button>
        </div>
      )}
      <p className="muted">
        角色 {user.role} · 状态{' '}
        {user.status === 'active' ? (
          <span className="badge badge-ok">启用</span>
        ) : user.status === 'expired' ? (
          <span className="badge badge-warn">已到期</span>
        ) : (
          <span className="badge badge-bad">已停用</span>
        )}
        {' '}· 到期 {fmtDate(user.expires_at)} · 流量上限{' '}
        {user.traffic_limit_bytes > 0 ? fmtGB(user.traffic_limit_bytes) : '不限量'}
      </p>

      <h3>Telegram 绑定</h3>
      {tgStatus === null ? (
        <p className="muted">绑定状态加载失败：接口可能尚未接线，刷新页面重试。</p>
      ) : tgStatus.bound ? (
        <p className="muted">
          已绑定，chat_id：<code>{tgStatus.chat_id}</code>。重置密码、流量或吊销订阅时可勾选 Telegram 通知用户。{' '}
          <button className="btn btn-ghost btn-sm" onClick={() => void unbindTelegram()} disabled={tgBusy}>
            解绑
          </button>
        </p>
      ) : (
        <>
          <p className="muted">
            未绑定。生成绑定码后发给用户，让他在 Telegram 里打开链接或给机器人发送 /start 绑定码，15 分钟内有效。
          </p>
          <div className="row">
            <button className="btn" onClick={() => void genBindCode()} disabled={tgBusy}>
              {tgBusy ? '生成中…' : '生成绑定码'}
            </button>
            <button className="btn btn-ghost" onClick={() => void load()}>
              刷新状态
            </button>
          </div>
        </>
      )}
      {tgCode && (
        <div className="warn" role="alert">
          <strong>⚠ 绑定码只显示一次！</strong>
          <p>把绑定码或链接发给用户，15 分钟内有效，过期需重新生成。关闭本框或离开本页后就再也看不到了。</p>
          <label className="field">
            <span>绑定码</span>
            <input readOnly value={tgCode.bind_code} onFocus={(e) => e.target.select()} />
          </label>
          <div className="row">
            <button className="btn" onClick={() => copy(tgCode.bind_code, '绑定码')}>
              复制绑定码
            </button>
            {tgCode.deep_link && (
              <a className="btn btn-ghost" href={tgCode.deep_link} target="_blank" rel="noreferrer">
                打开 Telegram 绑定链接
              </a>
            )}
            <button className="btn btn-ghost" onClick={() => setTgCode(null)}>
              我已发送
            </button>
          </div>
          {copied && <p className="muted">{copied}</p>}
        </div>
      )}
      <ErrorBox msg={tgErr} onClose={() => setTgErr('')} />

      <h3>流量（30 天套餐窗口）</h3>
      {traffic === null ? (
        <p className="muted">暂无流量数据：Xray 统计采集中，或该用户尚未产生流量。</p>
      ) : (
        <>
          <p className="muted">
            今日 {fmtBytes(traffic.today_up_bytes + traffic.today_down_bytes)}（上行{' '}
            {fmtBytes(traffic.today_up_bytes)} / 下行 {fmtBytes(traffic.today_down_bytes)}，计费{' '}
            {fmtBytes(traffic.today_billed_bytes ?? 0)}）· 30 天内计费{' '}
            {fmtBytes(traffic.window_billed_bytes ?? 0)}（原始{' '}
            {fmtBytes(traffic.window_up_bytes + traffic.window_down_bytes)}）/ 上限{' '}
            {traffic.limit_bytes > 0 ? fmtGB(traffic.limit_bytes) : '不限量'}
            {traffic.over_limit && (
              <>
                {' '}
                <span className="badge badge-bad">已超限，已停服</span>
              </>
            )}
          </p>
          {traffic.limit_bytes > 0 && (
            <div
              aria-label="套餐用量进度"
              style={{ height: 10, background: '#e5e7eb', borderRadius: 5, overflow: 'hidden', marginBottom: 8 }}
            >
              <div
                style={{
                  height: '100%',
                  width: `${Math.min(100, ((traffic.window_billed_bytes ?? 0) / traffic.limit_bytes) * 100).toFixed(1)}%`,
                  background: traffic.over_limit ? '#dc2626' : '#16a34a',
                }}
              />
            </div>
          )}
          {traffic.daily.length === 0 ? (
            <div className="empty">30 天内没有流量记录。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>日期</th>
                    <th>上行</th>
                    <th>下行</th>
                    <th>合计</th>
                  </tr>
                </thead>
                <tbody>
                  {[...traffic.daily].reverse().map((d) => (
                    <tr key={d.date}>
                      <td>{d.date}</td>
                      <td>{fmtBytes(d.up_bytes)}</td>
                      <td>{fmtBytes(d.down_bytes)}</td>
                      <td>{fmtBytes(d.up_bytes + d.down_bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      <h3>开通入站（clients）</h3>
      {clients.length === 0 ? (
        <div className="empty">该用户还没有开通任何入站。用下方表单开通一个。</div>
      ) : (
        <>
          <div className="toolbar">
            <input
              className="toolbar-search"
              type="search"
              value={clientSearch}
              onChange={(e) => setClientSearch(e.target.value)}
              placeholder="搜索入站名或 UUID…"
              aria-label="搜索客户端"
            />
            <div className="row" role="group" aria-label="客户端状态筛选">
              {(
                [
                  ['all', '全部'],
                  ['enabled', '已启用'],
                  ['disabled', '已禁用'],
                ] as const
              ).map(([v, label]) => (
                <button
                  key={v}
                  type="button"
                  className={clientStatus === v ? 'chip active' : 'chip'}
                  onClick={() => setClientStatus(v)}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="muted">
              共 {clients.length} 个客户端，筛选出 {visibleClients.length} 个
            </span>
          </div>
          {visibleClients.length === 0 ? (
            <div className="empty">没有匹配的客户端，换个关键词或筛选条件试试。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>入站</th>
                    <th>UUID</th>
                    <th>状态</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleClients.map((c) => (
                    <tr key={c.id}>
                      <td>{inboundName(c.inbound_id)}</td>
                      <td>
                        <code>{c.uuid}</code>
                      </td>
                      <td>
                        {c.enabled ? (
                          <span className="badge badge-ok">启用</span>
                        ) : (
                          <span className="badge badge-bad">禁用</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
      <form className="card" onSubmit={grant}>
        <h3>开通新入站</h3>
        {grantable.length === 0 ? (
          <p className="muted">没有可开通的入站：所有启用的入站都已开通，或暂无启用入站。</p>
        ) : (
          <>
            <label className="field">
              <span>选择入站</span>
              <select value={grantInbound} onChange={(e) => setGrantInbound(e.target.value)}>
                <option value="">— 请选择 —</option>
                {grantable.map((i) => (
                  <option key={i.id} value={i.id}>
                    {inboundName(i.id)}（:{i.port}，{i.protocol}）
                  </option>
                ))}
              </select>
            </label>
            <ErrorBox msg={grantErr} />
            <button className="btn" type="submit" disabled={granting}>
              {granting ? '开通中…' : '开通（生成 UUID）'}
            </button>
          </>
        )}
      </form>

      <h3>订阅</h3>
      {onceToken && (
        <div className="warn" role="alert">
          <strong>⚠ 订阅 token 只显示一次！</strong>
          <p>明文 token 只在本次页面展示，复制后请立即保存。关闭本框或离开本页后就再也看不到了，只能吊销重签。</p>
          <label className="field">
            <span>订阅 token（明文）</span>
            <input readOnly value={onceToken.token} onFocus={(e) => e.target.select()} />
          </label>
          <div className="row">
            <button className="btn" onClick={() => copy(onceToken.token, 'Token')}>
              复制 token
            </button>
            <button className="btn btn-ghost" onClick={() => setOnceToken(null)}>
              我已复制并保存
            </button>
          </div>
          {copied && <p className="muted">{copied}</p>}
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>客户端</th>
                  <th>订阅地址</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {subLinks.map(([label, url]) => (
                  <tr key={label}>
                    <td>{label}</td>
                    <td>
                      <code className="break">{url}</code>
                    </td>
                    <td className="row">
                      <button className="btn btn-ghost btn-sm" onClick={() => copy(url, `${label} 地址`)}>
                        复制
                      </button>
                      <a className="btn btn-ghost btn-sm" href={url} target="_blank" rel="noreferrer">
                        打开
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      <button className="btn" onClick={issue}>
        签发新订阅
      </button>
      <form className="card" onSubmit={issueTemp}>
        <h3>签发临时订阅</h3>
        <p className="muted">限次和/或限时，至少填一个：用完次数或到了过期时间，订阅地址返回 410，无法恢复，只能重新签发。</p>
        <label className="field">
          <span>最大使用次数（留空 = 不限次）</span>
          <input
            type="number"
            min={1}
            step={1}
            value={tempMaxUses}
            onChange={(e) => setTempMaxUses(e.target.value)}
            placeholder="例如 5"
          />
        </label>
        <label className="field">
          <span>过期时间（留空 = 永不过期）</span>
          <input type="datetime-local" value={tempExpires} onChange={(e) => setTempExpires(e.target.value)} />
        </label>
        <ErrorBox msg={tempErr} />
        <button className="btn" type="submit" disabled={issuingTemp}>
          {issuingTemp ? '签发中…' : '签发临时订阅'}
        </button>
      </form>
      {subs.length === 0 ? (
        <div className="empty">该用户还没有订阅 token。签发后 token 明文只显示一次。</div>
      ) : (
        <>
          <div className="toolbar">
            <div className="row" role="group" aria-label="订阅状态筛选">
              {(
                [
                  ['all', '全部'],
                  ['active', '有效'],
                  ['expired', '已过期'],
                  ['exhausted', '已用完'],
                ] as const
              ).map(([v, label]) => (
                <button
                  key={v}
                  type="button"
                  className={subStatusFilter === v ? 'chip active' : 'chip'}
                  onClick={() => setSubStatusFilter(v)}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="muted">
              共 {subs.length} 个订阅，筛选出 {visibleSubs.length} 个
            </span>
            <label className="muted">
              <input
                type="checkbox"
                checked={revokeNotify}
                onChange={(e) => setRevokeNotify(e.target.checked)}
              />{' '}
              吊销时同时 Telegram 通知用户
            </label>
          </div>
          {visibleSubs.length === 0 ? (
            <div className="empty">没有匹配的订阅，换个筛选条件试试。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>签发时间</th>
                    <th>最后访问</th>
                    <th>最后访问 UA</th>
                    <th>剩余次数</th>
                    <th>过期时间</th>
                    <th>状态</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleSubs.map((s) => (
                    <tr key={s.id}>
                      <td>{s.id}</td>
                      <td>{fmtDate(s.created_at)}</td>
                      <td>{fmtDate(s.last_access_at)}</td>
                      <td className="muted">{s.last_user_agent ?? '—'}</td>
                      <td>{subRemaining(s)}</td>
                      <td>{fmtDate(s.expires_at)}</td>
                      <td>{subStatusBadge(s)}</td>
                      <td>
                        <button className="btn btn-danger btn-sm" onClick={() => revoke(s.id)}>
                          吊销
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
      <p className="muted">列表里不展示 token 明文与哈希——明文只在签发当次出现，哈希永远不展示。吊销后该订阅地址立即返回 404；临时订阅用完或过期后返回 410。</p>
    </section>
  )
}
