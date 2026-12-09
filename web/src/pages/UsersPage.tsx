import { useCallback, useEffect, useState } from 'react'
import { api, AuthError } from '../api'
import type { Plan, User } from '../types'
import { bytesPerGB, fmtBytes, fmtDate, fmtGB, fromDatetimeLocal, setTrafficUnitBase, toDatetimeLocal } from '../lib'
import { ErrorBox, Loading, errText } from '../ui'

export default function UsersPage({
  onAuthError,
  onSelectUser,
}: {
  onAuthError: () => void
  onSelectUser: (id: number) => void
}) {
  const [users, setUsers] = useState<User[]>([])
  const [plans, setPlans] = useState<Plan[]>([])
  // V3 subscription templates (ADR-033): only id / name / default
  // are needed for the plan form's dropdown; the full template
  // type lives in SubTemplatesPage.
  const [templates, setTemplates] = useState<{ id: number; name: string; is_default: boolean }[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [showUserForm, setShowUserForm] = useState(false)
  const [showPlanForm, setShowPlanForm] = useState(false)
  const [userForm, setUserForm] = useState({ username: '', password: '', role: 'user', planId: '', expires: '', trafficGB: '100' })
  const [userFormErr, setUserFormErr] = useState('')
  const [planForm, setPlanForm] = useState({ name: '', trafficGB: '100', durationDays: '30', nodeGroupId: '', directionMultiplier: '1', fallbackPlanId: '', graceDays: '0', templateId: '' })
  // Renewal view (ADR-025): per-row +30/+60/+90/+365d renewal and a
  // traffic-reset button. Renewal only moves expires_at (usage is
  // NOT cleared); reset is a separate explicit action.
  const [renewView, setRenewView] = useState(false)
  const [renewBusy, setRenewBusy] = useState<number | null>(null)
  // Billing settings (ADR-031): traffic unit base + natural-day
  // renewal, fetched with the page and edited in the renewal view.
  const [billing, setBilling] = useState<{ traffic_unit_base: number; renewal_natural_day: boolean } | null>(null)
  const [planFormErr, setPlanFormErr] = useState('')
  const [editingPlan, setEditingPlan] = useState<Plan | null>(null)
  const [editing, setEditing] = useState<User | null>(null)
  const [editForm, setEditForm] = useState({ status: 'active', planId: '', expires: '', trafficGB: '100' })
  const [editErr, setEditErr] = useState('')
  const [pwUser, setPwUser] = useState<User | null>(null)
  const [pw, setPw] = useState('')
  const [pwErr, setPwErr] = useState('')
  // 重置通知（v0.3, ADR-035）：改密码与重置流量的 Telegram 通知勾选，
  // 默认关；与 UserDetailPage 的吊销勾选同一模式。
  const [notifyPw, setNotifyPw] = useState(false)
  const [notifyTraffic, setNotifyTraffic] = useState(false)
  // 用户列表工具栏：客户端搜索（用户名 / 套餐）+ 状态筛选 + 排序。
  const [userSearch, setUserSearch] = useState('')
  const [userStatus, setUserStatus] = useState<'all' | 'normal' | 'over' | 'expiring' | 'disabled'>('all')
  const [userSort, setUserSort] = useState<{ key: 'username' | 'expires' | 'traffic'; dir: 'asc' | 'desc' } | null>(null)

  // 用户状态判定（展示用，与扫描器的停服逻辑一致的方向）：
  // 停用 > 超限 > 即将到期（7 天内，含已过期但未停用的）> 正常。
  function userState(u: User): 'normal' | 'over' | 'expiring' | 'disabled' {
    if (u.status !== 'active') return 'disabled'
    if (u.traffic_limit_bytes > 0 && (u.traffic_30d_bytes ?? 0) >= u.traffic_limit_bytes) return 'over'
    if (u.expires_at && new Date(u.expires_at).getTime() <= Date.now() + 7 * 24 * 60 * 60 * 1000) return 'expiring'
    return 'normal'
  }

  function userStatusBadge(u: User) {
    const st = userState(u)
    if (st === 'disabled')
      return <span className="badge badge-bad">{u.status === 'expired' ? '已到期' : '已停用'}</span>
    if (st === 'over') return <span className="badge badge-bad">已超限</span>
    if (st === 'expiring') return <span className="badge badge-warn">即将到期</span>
    return <span className="badge badge-ok">正常</span>
  }

  // 可排序表头：点一下升序、再点降序、第三下取消排序。
  function sortTh(
    label: string,
    key: 'username' | 'expires' | 'traffic',
  ) {
    const active = userSort?.key === key
    const cls = active ? (userSort?.dir === 'asc' ? 'th-sort asc' : 'th-sort desc') : 'th-sort'
    return (
      <th style={{ whiteSpace: 'nowrap' }}>
        <button
          type="button"
          className={cls}
          onClick={() =>
            setUserSort((prev) =>
              prev?.key !== key
                ? { key, dir: 'asc' }
                : prev.dir === 'asc'
                  ? { key, dir: 'desc' }
                  : null,
            )
          }
          title="点击排序"
        >
          {label}
        </button>
      </th>
    )
  }

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const [u, p, bs] = await Promise.all([
        api.get<User[]>('/api/v1/admin/users'),
        api.get<Plan[]>('/api/v1/admin/plans'),
        api.get<{ traffic_unit_base: number; renewal_natural_day: boolean }>('/api/v1/admin/billing/settings'),
      ])
      setUsers(u)
      setPlans(p)
      setBilling(bs)
      // Templates are fetched separately and failure-tolerated: the
      // dropdown just stays empty when the route is not wired yet
      // (ADR-033 §5) — a template endpoint failure must not blank
      // the whole users page.
      try {
        setTemplates(await api.get<{ id: number; name: string; is_default: boolean }[]>('/api/v1/admin/sub-templates'))
      } catch {
        setTemplates([])
      }
      setTrafficUnitBase(bs.traffic_unit_base)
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

  const planName = (id?: number | null) => plans.find((p) => p.id === id)?.name ?? '—'

  // renewUser: server-side renewal (ADR-031) — POST /users/{id}/renew
  // computes the new expiry: from the current expiry when it is still
  // in the future, otherwise from now; with natural-day renewal on
  // (the default) the expiry snaps to the end of the natural day.
  // Usage is NOT cleared — the renewal view's reset button is the
  // separate action for that. A downgraded user renewed inside the
  // grace period is restored to its original plan by the backend
  // (ADR-025).
  async function renewUser(u: User, days: number) {
    setRenewBusy(u.id)
    setErr('')
    try {
      const next = await api.post<User>(`/api/v1/admin/users/${u.id}/renew`, { days })
      setNotice(`用户 ${u.username} 已续费 ${days} 天（到期 ${fmtDate(next.expires_at)}，用量未清零）。`)
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setErr(errText(err))
    } finally {
      setRenewBusy(null)
    }
  }

  async function saveBilling(patch: { traffic_unit_base?: number; renewal_natural_day?: boolean }) {
    try {
      const bs = await api.post<{ traffic_unit_base: number; renewal_natural_day: boolean }>(
        '/api/v1/admin/billing/settings',
        patch,
      )
      setBilling(bs)
      setTrafficUnitBase(bs.traffic_unit_base)
      setNotice('计费设置已保存。')
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setErr(errText(err))
    }
  }

  async function resetUserTraffic(u: User) {
    if (!window.confirm(`重置用户 ${u.username} 的流量用量？30 天计费流量清零（入站总流量与未归属流量不受影响），超限停服会立即恢复。到期时间不变。`)) return
    setRenewBusy(u.id)
    setErr('')
    try {
      const res = await api.post<{ deleted_rows: number; telegram_notified?: boolean }>(
        `/api/v1/admin/users/${u.id}/reset-traffic`,
        { notify_telegram: notifyTraffic },
      )
      setNotice(
        `用户 ${u.username} 的流量已重置（清掉 ${res.deleted_rows} 行用量记录）。${res.telegram_notified ? '已通过 Telegram 通知用户。' : ''}`,
      )
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setErr(errText(err))
    } finally {
      setRenewBusy(null)
    }
  }

  async function submitUser(e: React.FormEvent) {
    e.preventDefault()
    if (userForm.password.length < 8) return setUserFormErr('密码至少 8 位')
    if (!userForm.username.trim()) return setUserFormErr('用户名必填')
    try {
      await api.post<User>('/api/v1/admin/users', {
        username: userForm.username.trim(),
        password: userForm.password,
        role: userForm.role,
        plan_id: userForm.planId ? Number(userForm.planId) : undefined,
        expires_at: fromDatetimeLocal(userForm.expires),
        traffic_limit_bytes: Math.round(Number(userForm.trafficGB || 0) * bytesPerGB()),
      })
      setShowUserForm(false)
      setUserForm({ username: '', password: '', role: 'user', planId: '', expires: '', trafficGB: '100' })
      setNotice('用户已创建。')
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setUserFormErr(errText(err))
    }
  }

  async function submitPlan(e: React.FormEvent) {
    e.preventDefault()
    if (!planForm.name.trim()) return setPlanFormErr('套餐名必填')
    const body = {
      name: planForm.name.trim(),
      traffic_limit_bytes: Math.round(Number(planForm.trafficGB || 0) * bytesPerGB()),
      duration_days: Number(planForm.durationDays || 30),
      node_group_id: planForm.nodeGroupId ? Number(planForm.nodeGroupId) : null,
      direction_multiplier: Number(planForm.directionMultiplier || 1),
      fallback_plan_id: planForm.fallbackPlanId ? Number(planForm.fallbackPlanId) : null,
      grace_days: Number(planForm.graceDays || 0),
      template_id: planForm.templateId ? Number(planForm.templateId) : null,
    }
    try {
      if (editingPlan) {
        await api.patch<Plan>(`/api/v1/admin/plans/${editingPlan.id}`, body)
        setNotice('套餐已更新。已绑定该套餐的用户不受影响（配额与到期时间建用户时已写入用户行）。')
      } else {
        await api.post<Plan>('/api/v1/admin/plans', body)
        setNotice('套餐已创建。')
      }
      setShowPlanForm(false)
      setEditingPlan(null)
      setPlanForm({ name: '', trafficGB: '100', durationDays: '30', nodeGroupId: '', directionMultiplier: '1', fallbackPlanId: '', graceDays: '0', templateId: '' })
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setPlanFormErr(errText(err))
    }
  }

  function startEditPlan(p: Plan) {
    setEditingPlan(p)
    setPlanForm({
      name: p.name,
      trafficGB: String(Math.round((p.traffic_limit_bytes / bytesPerGB()) * 10) / 10),
      durationDays: String(p.duration_days),
      nodeGroupId: p.node_group_id ? String(p.node_group_id) : '',
      directionMultiplier: String(p.direction_multiplier ?? 1),
      fallbackPlanId: p.fallback_plan_id ? String(p.fallback_plan_id) : '',
      graceDays: String(p.grace_days ?? 0),
      templateId: p.template_id ? String(p.template_id) : '',
    })
    setPlanFormErr('')
    setShowPlanForm(true)
  }

  async function deletePlan(p: Plan) {
    if (!window.confirm(`删除套餐 ${p.name}？仍有用户绑定该套餐时会被拒绝（需先把用户换到别的套餐或解绑）。`)) return
    try {
      await api.del(`/api/v1/admin/plans/${p.id}`)
      setNotice('套餐已删除。')
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setErr(errText(err))
    }
  }

  function startEdit(u: User) {
    setEditing(u)
    setEditForm({
      status: u.status,
      planId: u.plan_id ? String(u.plan_id) : '',
      expires: toDatetimeLocal(u.expires_at),
      trafficGB: String(Math.round((u.traffic_limit_bytes / bytesPerGB()) * 10) / 10),
    })
    setEditErr('')
  }

  async function submitEdit(e: React.FormEvent) {
    e.preventDefault()
    if (!editing) return
    try {
      await api.patch<User>(`/api/v1/admin/users/${editing.id}`, {
        status: editForm.status,
        plan_id: editForm.planId ? Number(editForm.planId) : null,
        expires_at: fromDatetimeLocal(editForm.expires),
        traffic_limit_bytes: Math.round(Number(editForm.trafficGB || 0) * bytesPerGB()),
      })
      setEditing(null)
      setNotice('用户已更新。')
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setEditErr(errText(err))
    }
  }

  async function submitPassword(e: React.FormEvent) {
    e.preventDefault()
    if (!pwUser) return
    if (pw.length < 8) return setPwErr('新密码至少 8 位')
    try {
      const res = await api.post<{ telegram_notified?: boolean }>(`/api/v1/admin/users/${pwUser.id}/password`, {
        password: pw,
        notify_telegram: notifyPw,
      })
      setPwUser(null)
      setPw('')
      setNotifyPw(false)
      setNotice(`用户 ${pwUser.username} 的密码已修改。${res.telegram_notified ? '已通过 Telegram 通知用户。' : ''}`)
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setPwErr(errText(err))
    }
  }

  async function disableUser(u: User) {
    if (
      !window.confirm(
        `停用用户 ${u.username}？停用后其 clients 会被禁用、订阅 token 会被吊销（级联），流量统计保留以备对账。`,
      )
    )
      return
    try {
      await api.del(`/api/v1/admin/users/${u.id}`)
      setNotice('用户已停用。')
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setErr(errText(err))
    }
  }

  async function enableUser(u: User) {
    try {
      await api.patch(`/api/v1/admin/users/${u.id}`, { status: 'active' })
      await load()
    } catch (err) {
      if (err instanceof AuthError) return onAuthError()
      setErr(errText(err))
    }
  }

  if (loading) return <Loading />

  // 客户端过滤 + 排序后的用户（只影响展示；续费 / 停用等操作不变）。
  const uq = userSearch.trim().toLowerCase()
  const visibleUsers = users
    .filter((u) => {
      if (userStatus !== 'all' && userState(u) !== userStatus) return false
      if (!uq) return true
      return (
        u.username.toLowerCase().includes(uq) ||
        planName(u.plan_id).toLowerCase().includes(uq)
      )
    })
    .sort((a, b) => {
      if (!userSort) return 0
      const dir = userSort.dir === 'asc' ? 1 : -1
      if (userSort.key === 'username') return a.username.localeCompare(b.username) * dir
      if (userSort.key === 'expires') {
        const av = a.expires_at ? new Date(a.expires_at).getTime() : Number.POSITIVE_INFINITY
        const bv = b.expires_at ? new Date(b.expires_at).getTime() : Number.POSITIVE_INFINITY
        return (av - bv) * dir
      }
      return ((a.traffic_30d_bytes ?? 0) - (b.traffic_30d_bytes ?? 0)) * dir
    })

  return (
    <section>
      <div className="page-head">
        <h2>用户与套餐</h2>
        <div className="row">
          <button className="btn" onClick={() => setShowUserForm((v) => !v)}>
            {showUserForm ? '收起' : '新建用户'}
          </button>
          <button className="btn" onClick={() => setRenewView((v) => !v)}>
            {renewView ? '退出续费视图' : '续费视图'}
          </button>
          <button
            className="btn"
            onClick={() => {
              setEditingPlan(null)
              setPlanForm({ name: '', trafficGB: '100', durationDays: '30', nodeGroupId: '', directionMultiplier: '1', fallbackPlanId: '', graceDays: '0', templateId: '' })
              setShowPlanForm((v) => !v)
            }}
          >
            {showPlanForm ? '收起' : '新建套餐'}
          </button>
        </div>
      </div>
      <ErrorBox msg={err} onClose={() => setErr('')} />
      {notice && (
        <div className="ok">
          {notice} <button className="btn btn-ghost btn-sm" onClick={() => setNotice('')}>关闭</button>
        </div>
      )}

      {renewView && billing && (
        <div className="card">
          <h3>计费设置</h3>
          <div className="row">
            <label className="field">
              <span>流量进制（1 GB = ? 字节，前后端统一口径）</span>
              <select
                value={String(billing.traffic_unit_base)}
                onChange={(e) => void saveBilling({ traffic_unit_base: Number(e.target.value) })}
              >
                <option value="1024">1024（1 GB = 1024³ 字节）</option>
                <option value="1000">1000（1 GB = 1000³ 字节）</option>
              </select>
            </label>
            <label className="field">
              <span>续期方式</span>
              <select
                value={billing.renewal_natural_day ? 'natural' : 'rolling'}
                onChange={(e) => void saveBilling({ renewal_natural_day: e.target.value === 'natural' })}
              >
                <option value="natural">自然日（到期日为当天 23:59:59）</option>
                <option value="rolling">滚动（到期时刻 + 天数 × 24 小时）</option>
              </select>
            </label>
          </div>
          <small>续期从当前到期日（已过期则从现在）起算；自然日续期永不缩短剩余有效期。</small>
        </div>
      )}

      {showUserForm && (
        <form className="card" onSubmit={submitUser}>
          <h3>新建用户</h3>
          <label className="field">
            <span>用户名 *</span>
            <input value={userForm.username} onChange={(e) => setUserForm({ ...userForm, username: e.target.value })} required />
          </label>
          <label className="field">
            <span>密码 *（至少 8 位，只传一次，存的是 bcrypt 哈希）</span>
            <input
              type="password"
              value={userForm.password}
              onChange={(e) => setUserForm({ ...userForm, password: e.target.value })}
              required
            />
          </label>
          <div className="form-grid">
            <label className="field">
              <span>角色</span>
              <select value={userForm.role} onChange={(e) => setUserForm({ ...userForm, role: e.target.value })}>
                <option value="user">user</option>
                <option value="admin">admin</option>
              </select>
            </label>
            <label className="field">
              <span>套餐</span>
              <select value={userForm.planId} onChange={(e) => setUserForm({ ...userForm, planId: e.target.value })}>
                <option value="">不绑定套餐</option>
                {plans.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>到期时间</span>
              <input
                type="datetime-local"
                value={userForm.expires}
                onChange={(e) => setUserForm({ ...userForm, expires: e.target.value })}
              />
            </label>
            <label className="field">
              <span>流量上限（GB）</span>
              <input
                type="number"
                min={0}
                step="any"
                value={userForm.trafficGB}
                onChange={(e) => setUserForm({ ...userForm, trafficGB: e.target.value })}
              />
            </label>
          </div>
          <ErrorBox msg={userFormErr} />
          <button className="btn" type="submit">创建用户</button>
        </form>
      )}

      {showPlanForm && (
        <form className="card" onSubmit={submitPlan}>
          <h3>{editingPlan ? `编辑套餐 ${editingPlan.name}` : '新建套餐'}</h3>
          <div className="form-grid">
            <label className="field">
              <span>套餐名 *</span>
              <input value={planForm.name} onChange={(e) => setPlanForm({ ...planForm, name: e.target.value })} required />
            </label>
            <label className="field">
              <span>流量上限（GB）</span>
              <input
                type="number"
                min={0}
                step="any"
                value={planForm.trafficGB}
                onChange={(e) => setPlanForm({ ...planForm, trafficGB: e.target.value })}
              />
            </label>
            <label className="field">
              <span>时长（天）</span>
              <input
                type="number"
                min={0}
                value={planForm.durationDays}
                onChange={(e) => setPlanForm({ ...planForm, durationDays: e.target.value })}
              />
            </label>
            <label className="field">
              <span>节点组 ID（可选）</span>
              <input
                type="number"
                min={0}
                value={planForm.nodeGroupId}
                onChange={(e) => setPlanForm({ ...planForm, nodeGroupId: e.target.value })}
              />
            </label>
            <label className="field">
              <span>方向倍率</span>
              <select
                value={planForm.directionMultiplier}
                onChange={(e) => setPlanForm({ ...planForm, directionMultiplier: e.target.value })}
              >
                <option value="1">1 — 单向（上行 + 下行）×1</option>
                <option value="2">2 — 双向（上行 + 下行）×2</option>
              </select>
              <small>计费流量 =（上行 + 下行）× 方向倍率 × 节点倍率。</small>
            </label>
            <label className="field">
              <span>到期降级套餐（可选）</span>
              <select
                value={planForm.fallbackPlanId}
                onChange={(e) => setPlanForm({ ...planForm, fallbackPlanId: e.target.value })}
              >
                <option value="">不降级（到期停用）</option>
                {plans
                  .filter((p) => !editingPlan || p.id !== editingPlan.id)
                  .map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
              </select>
              <small>到期时自动切到该套餐（宽限期内续费恢复原套餐）。</small>
            </label>
            <label className="field">
              <span>宽限期（天）</span>
              <input
                type="number"
                min={0}
                value={planForm.graceDays}
                onChange={(e) => setPlanForm({ ...planForm, graceDays: e.target.value })}
              />
              <small>0 = 无宽限期，到期直接停用，不触发降级。</small>
            </label>
            <label className="field">
              <span>订阅模板（Clash，可选）</span>
              <select
                value={planForm.templateId}
                onChange={(e) => setPlanForm({ ...planForm, templateId: e.target.value })}
              >
                <option value="">不使用模板（用默认模板或内置渲染）</option>
                {templates.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                    {t.is_default ? '（默认）' : ''}
                  </option>
                ))}
              </select>
              <small>绑定后该套餐用户的 Clash 订阅按此模板渲染；不绑定时用默认模板或内置渲染。</small>
            </label>
          </div>
          <ErrorBox msg={planFormErr} />
          <div className="row">
            <button className="btn" type="submit">
              {editingPlan ? '保存修改' : '创建套餐'}
            </button>
            {editingPlan && (
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => {
                  setEditingPlan(null)
                  setShowPlanForm(false)
                }}
              >
                取消
              </button>
            )}
          </div>
        </form>
      )}

      <h3>套餐</h3>
      {plans.length === 0 ? (
        <div className="empty">还没有套餐，先新建一个套餐，再建用户时绑定。</div>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>名称</th>
                <th>流量上限</th>
                <th>时长</th>
                <th>方向倍率</th>
                <th>降级套餐</th>
                <th>宽限期</th>
                <th>节点组</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {plans.map((p) => (
                <tr key={p.id}>
                  <td>{p.name}</td>
                  <td>{fmtGB(p.traffic_limit_bytes)}</td>
                  <td>{p.duration_days} 天</td>
                  <td>×{p.direction_multiplier ?? 1}{p.direction_multiplier === 2 ? '（双向）' : '（单向）'}</td>
                  <td>{p.fallback_plan_id ? planName(p.fallback_plan_id) : '—'}</td>
                  <td>{p.grace_days ? `${p.grace_days} 天` : '—'}</td>
                  <td>{p.node_group_id ?? '—'}</td>
                  <td className="row">
                    <button className="btn btn-ghost btn-sm" onClick={() => startEditPlan(p)}>
                      编辑
                    </button>
                    <button className="btn btn-danger btn-sm" onClick={() => deletePlan(p)}>
                      删除
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h3>用户</h3>
      {users.length === 0 ? (
        <div className="empty">还没有用户（除初始管理员外）。点右上角「新建用户」。</div>
      ) : (
        <>
          <div className="toolbar">
            <input
              className="toolbar-search"
              type="search"
              value={userSearch}
              onChange={(e) => setUserSearch(e.target.value)}
              placeholder="搜索用户名或套餐…"
              aria-label="搜索用户"
            />
            <div className="row" role="group" aria-label="用户状态筛选">
              {(
                [
                  ['all', '全部'],
                  ['normal', '正常'],
                  ['over', '超限'],
                  ['expiring', '即将到期'],
                  ['disabled', '已停用'],
                ] as const
              ).map(([v, label]) => (
                <button
                  key={v}
                  type="button"
                  className={userStatus === v ? 'chip active' : 'chip'}
                  onClick={() => setUserStatus(v)}
                >
                  {label}
                </button>
              ))}
            </div>
            <span className="muted">
              共 {users.length} 个用户，筛选出 {visibleUsers.length} 个
            </span>
          </div>
          {visibleUsers.length === 0 ? (
            <div className="empty">没有匹配的用户，换个关键词或筛选条件试试。</div>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    {sortTh('用户名', 'username')}
                    <th>角色</th>
                    <th>状态</th>
                    <th>套餐</th>
                    {sortTh('到期', 'expires')}
                    <th>流量上限</th>
                    {sortTh('30 天计费流量', 'traffic')}
                    {renewView && <th>续费</th>}
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleUsers.map((u) => (
                    <tr key={u.id}>
                      <td>
                        <button className="link" onClick={() => onSelectUser(u.id)}>
                          {u.username}
                        </button>
                      </td>
                      <td>{u.role}</td>
                      <td>{userStatusBadge(u)}</td>
                      <td>
                        {planName(u.plan_id)}
                        {u.original_plan_id && (
                          <span className="badge badge-warn" title={`原套餐 ${planName(u.original_plan_id)}，宽限期至 ${fmtDate(u.grace_expires_at)}`}>
                            已降级
                          </span>
                        )}
                      </td>
                      <td>{fmtDate(u.expires_at)}</td>
                      <td>{fmtGB(u.traffic_limit_bytes)}</td>
                      {/* 30-day usage (ADR-012/025): folded (billable)
                          bytes in the same window the scanner's quota
                          check uses — not the raw byte count. */}
                      <td>
                        {fmtBytes(u.traffic_30d_bytes ?? 0)}
                        {userState(u) === 'over' && (
                          <>
                            {' '}
                            <span className="badge badge-bad">已超限</span>
                          </>
                        )}
                      </td>
                      {renewView && (
                        <td className="row">
                          {[30, 60, 90, 365].map((d) => (
                            <button
                              key={d}
                              className="btn btn-ghost btn-sm"
                              disabled={renewBusy === u.id}
                              onClick={() => void renewUser(u, d)}
                            >
                              +{d} 天
                            </button>
                          ))}
                          <button
                            className="btn btn-ghost btn-sm"
                            disabled={renewBusy === u.id}
                            onClick={() => void resetUserTraffic(u)}
                          >
                            重置流量
                          </button>
                          <label className="muted">
                            <input
                              type="checkbox"
                              checked={notifyTraffic}
                              onChange={(e) => setNotifyTraffic(e.target.checked)}
                            />{' '}
                            同时 Telegram 通知
                          </label>
                        </td>
                      )}
                      <td className="row">
                        <button className="btn btn-ghost btn-sm" onClick={() => onSelectUser(u.id)}>
                          详情 / 订阅
                        </button>
                        <button className="btn btn-ghost btn-sm" onClick={() => startEdit(u)}>
                          编辑
                        </button>
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={() => {
                            setPwUser(u)
                            setPw('')
                            setPwErr('')
                            setNotifyPw(false)
                          }}
                        >
                          改密码
                        </button>
                        {u.status === 'disabled' ? (
                          <button className="btn btn-sm" onClick={() => enableUser(u)}>
                            启用
                          </button>
                        ) : (
                          <button className="btn btn-danger btn-sm" onClick={() => disableUser(u)}>
                            停用
                          </button>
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

      {editing && (
        <form className="card" onSubmit={submitEdit}>
          <h3>编辑用户 {editing.username}</h3>
          <div className="form-grid">
            <label className="field">
              <span>状态</span>
              <select value={editForm.status} onChange={(e) => setEditForm({ ...editForm, status: e.target.value })}>
                <option value="active">active（启用）</option>
                <option value="disabled">disabled（停用）</option>
                <option value="expired">expired（到期）</option>
              </select>
              <small>改成 disabled 会级联禁用其 clients、吊销其订阅 token。</small>
            </label>
            <label className="field">
              <span>套餐</span>
              <select value={editForm.planId} onChange={(e) => setEditForm({ ...editForm, planId: e.target.value })}>
                <option value="">不绑定套餐</option>
                {plans.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>到期时间</span>
              <input
                type="datetime-local"
                value={editForm.expires}
                onChange={(e) => setEditForm({ ...editForm, expires: e.target.value })}
              />
            </label>
            <label className="field">
              <span>流量上限（GB）</span>
              <input
                type="number"
                min={0}
                step="any"
                value={editForm.trafficGB}
                onChange={(e) => setEditForm({ ...editForm, trafficGB: e.target.value })}
              />
            </label>
          </div>
          <ErrorBox msg={editErr} />
          <div className="row">
            <button className="btn" type="submit">保存</button>
            <button className="btn btn-ghost" type="button" onClick={() => setEditing(null)}>
              取消
            </button>
          </div>
        </form>
      )}

      {pwUser && (
        <form className="card" onSubmit={submitPassword}>
          <h3>改密码：{pwUser.username}</h3>
          <label className="field">
            <span>新密码（至少 8 位）</span>
            <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} required />
          </label>
          <label className="muted">
            <input type="checkbox" checked={notifyPw} onChange={(e) => setNotifyPw(e.target.checked)} />{' '}
            同时 Telegram 通知用户
          </label>
          <ErrorBox msg={pwErr} />
          <div className="row">
            <button className="btn" type="submit">修改密码</button>
            <button className="btn btn-ghost" type="button" onClick={() => setPwUser(null)}>
              取消
            </button>
          </div>
        </form>
      )}
    </section>
  )
}
