import { useCallback, useEffect, useState } from 'react'
import { api, ApiError, AuthError } from './api'
import type { Me } from './types'
import { setTrafficUnitBase } from './lib'
import { ErrorBox, Loading } from './ui'
import OverviewPage from './pages/OverviewPage'
import InboundsPage from './pages/InboundsPage'
import ProbePage from './pages/ProbePage'
import RoutingPage from './pages/RoutingPage'
import OutboundsPage from './pages/OutboundsPage'
import ServersPage from './pages/ServersPage'
import UsersPage from './pages/UsersPage'
import SubTemplatesPage from './pages/SubTemplatesPage'
import UserDetailPage from './pages/UserDetailPage'
import CertPage from './pages/CertPage'
import AuditPage from './pages/AuditPage'
import TelegramPage from './pages/TelegramPage'
import SecurityPage from './pages/SecurityPage'
import LogsPage from './pages/LogsPage'

type View =
  | 'overview'
  | 'inbounds'
  | 'routing'
  | 'outbounds'
  | 'probe'
  | 'servers'
  | 'users'
  | 'sub-templates'
  | 'userDetail'
  | 'cert'
  | 'audit'
  | 'telegram'
  | 'security'
  | 'logs'

// Sidebar groups (ADR-026 §1): the same pages as the old horizontal
// nav, grouped by area instead of one long wrapping row.
const NAV_GROUPS: { title: string; items: { view: View; label: string }[] }[] = [
  { title: '总览', items: [{ view: 'overview', label: '总览' }] },
  {
    title: '服务器与节点',
    items: [
      { view: 'servers', label: '服务器' },
      { view: 'inbounds', label: '入站' },
      { view: 'routing', label: '路由' },
      { view: 'outbounds', label: '出站' },
    ],
  },
  {
    title: '用户与订阅',
    items: [
      { view: 'users', label: '用户与套餐' },
      { view: 'sub-templates', label: '订阅模板' },
    ],
  },
  {
    title: '监控',
    items: [
      { view: 'probe', label: '探针' },
      { view: 'logs', label: '日志' },
    ],
  },
  {
    title: '系统',
    items: [
      { view: 'cert', label: '证书' },
      { view: 'audit', label: '审计' },
      { view: 'telegram', label: 'Telegram' },
      { view: 'security', label: '安全设置' },
    ],
  },
]

type Theme = 'light' | 'dark'

const THEME_KEY = 'qiming-theme'

// The theme the shell starts with: main.tsx already applied the
// stored / system theme to <html> before first paint, so reading
// the attribute here keeps the toggle in sync with what is shown.
function initialTheme(): Theme {
  const attr = document.documentElement.dataset.theme
  if (attr === 'light' || attr === 'dark') return attr
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export default function App() {
  const [health, setHealth] = useState('检查中…')
  const [version, setVersion] = useState('')
  const [me, setMe] = useState<Me | null>(null)
  const [authState, setAuthState] = useState<'checking' | 'login' | 'authed' | 'forbidden'>('checking')
  const [view, setView] = useState<View>('overview')
  const [selectedUser, setSelectedUser] = useState<number | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  // Optional second factor (ADR-021): shown always, filled only
  // when the account has TOTP on. The server answers every login
  // failure with the same 401, so the field is never shown or
  // hidden based on the server's answer — the admin just fills it
  // when their account needs it (a recovery code goes here too).
  const [totpCode, setTotpCode] = useState('')
  const [loginErr, setLoginErr] = useState('')
  const [loggingIn, setLoggingIn] = useState(false)
  const [theme, setTheme] = useState<Theme>(initialTheme)
  const [drawerOpen, setDrawerOpen] = useState(false)

  // Theme: one attribute on <html> drives every variable in
  // index.css; the choice persists in localStorage. main.tsx
  // applies it before first paint so there is no light flash.
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try {
      localStorage.setItem(THEME_KEY, theme)
    } catch {
      // Private mode / blocked storage: the theme still applies
      // for this session, it just is not remembered.
    }
  }, [theme])

  // Close the mobile drawer with Escape.
  useEffect(() => {
    if (!drawerOpen) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDrawerOpen(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [drawerOpen])

  const probe = useCallback(async () => {
    try {
      const h = await api.get<{ status: string }>('/api/v1/health')
      setHealth(h.status === 'ok' ? '正常' : JSON.stringify(h))
    } catch {
      setHealth('无法连接 Master')
    }
    try {
      const v = await api.get<{ version: string }>('/api/v1/version')
      setVersion(v.version ?? '')
    } catch {
      // version is public; a failure here just leaves it blank.
    }
    try {
      // Any admin call proves the session: 200 = admin, 403 = logged in
      // but not an admin, 401 = not logged in.
      await api.get('/api/v1/admin/users')
      setAuthState('authed')
      // Billing settings drive the traffic unit base used by every
      // fmtBytes/fmtGB call (ADR-031); a failure just leaves the
      // 1024 default in place.
      try {
        const bs = await api.get<{ traffic_unit_base: number }>('/api/v1/admin/billing/settings')
        setTrafficUnitBase(bs.traffic_unit_base)
      } catch {
        // Keep the default; the Users page can still change it.
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setAuthState('forbidden')
      } else {
        setAuthState('login')
      }
    }
  }, [])

  useEffect(() => {
    void probe()
  }, [probe])

  // After a successful login the /login response already carries the
  // identity; the probe then confirms admin rights.
  async function login(e: React.FormEvent) {
    e.preventDefault()
    setLoginErr('')
    setLoggingIn(true)
    try {
      const m = await api.post<Me>('/api/v1/login', { username, password, totp_code: totpCode || undefined })
      setMe(m)
      setPassword('')
      setTotpCode('')
      await probe()
    } catch (err) {
      if (err instanceof AuthError) setLoginErr('用户名、密码或动态码错误（已开启双因素认证时请填写动态码或备用恢复码）')
      else if (err instanceof ApiError && err.status === 429) setLoginErr('登录过于频繁，请稍后再试')
      else setLoginErr(err instanceof Error ? err.message : '登录失败')
    } finally {
      setLoggingIn(false)
    }
  }

  const handleAuthError = useCallback(() => {
    setMe(null)
    setAuthState('login')
  }, [])

  async function logout() {
    try {
      await api.post('/api/v1/logout', {})
    } catch {
      // The server-side session may already be gone; the local state is
      // cleared either way and the user is sent back to login.
    }
    setMe(null)
    setAuthState('login')
    setView('overview')
    setSelectedUser(null)
  }

  const navigate = useCallback((v: View) => {
    setView(v)
    setSelectedUser(null)
    setDrawerOpen(false)
  }, [])

  if (authState === 'checking') {
    return (
      <main className="shell">
        <Loading text="正在检查登录状态…" />
      </main>
    )
  }

  if (authState === 'login') {
    return (
      <main className="shell shell-narrow">
        <h1>启明 Qiming</h1>
        <p className="muted">从零自研的开源 Xray 管理与订阅面板{version ? ` · 版本 ${version}` : ''}</p>
        <form className="card" onSubmit={login}>
          <h2>登录</h2>
          <label className="field">
            <span>用户名</span>
            <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
          </label>
          <label className="field">
            <span>密码</span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </label>
          <label className="field">
            <span>动态码（仅已开启双因素认证的账号需要；手机丢失时填备用恢复码）</span>
            <input
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              autoComplete="one-time-code"
              inputMode="numeric"
              placeholder="6 位动态码或备用恢复码"
            />
          </label>
          <ErrorBox msg={loginErr} />
          <button className="btn" type="submit" disabled={loggingIn}>
            {loggingIn ? '登录中…' : '登录'}
          </button>
          <p className="muted">登录失败 10 次 / 分钟会被限流。首次启动的初始管理员见启动日志或环境变量。</p>
        </form>
      </main>
    )
  }

  if (authState === 'forbidden') {
    return (
      <main className="shell shell-narrow">
        <h1>启明 Qiming</h1>
        <div className="err" role="alert">
          当前账号不是管理员，管理页不可用。请用管理员账号重新登录。
        </div>
        <button className="btn" onClick={logout}>
          退出并重新登录
        </button>
      </main>
    )
  }

  const isActive = (v: View) => view === v || (v === 'users' && view === 'userDetail')

  return (
    <div className="app-shell">
      {drawerOpen && (
        <button className="drawer-overlay" aria-label="关闭导航" onClick={() => setDrawerOpen(false)} />
      )}
      <aside className={drawerOpen ? 'sidebar open' : 'sidebar'} aria-label="管理导航">
        <div className="sidebar-brand">
          <h1>启明 Qiming</h1>
          <p className="muted">{version ? `版本 ${version}` : '开源 Xray 管理面板'}</p>
        </div>
        <nav>
          {NAV_GROUPS.map((g) => (
            <div className="nav-group" key={g.title}>
              <div className="nav-group-title">{g.title}</div>
              {g.items.map((item) => (
                <button
                  key={item.view}
                  className={isActive(item.view) ? 'nav-item active' : 'nav-item'}
                  aria-current={isActive(item.view) ? 'page' : undefined}
                  onClick={() => navigate(item.view)}
                >
                  {item.label}
                </button>
              ))}
            </div>
          ))}
        </nav>
      </aside>
      <div className="app-main">
        <header className="topbar">
          <div className="topbar-status">
            <button className="btn btn-ghost btn-sm menu-btn" aria-label="打开导航" onClick={() => setDrawerOpen(true)}>
              ☰ 菜单
            </button>
            <p className="muted">
              Master 健康状态：<strong>{health}</strong>
              {me && (
                <span className="hide-mobile">
                  {' · '}已登录：{me.username}
                </span>
              )}
            </p>
          </div>
          <div className="topbar-actions">
            <button
              className="btn btn-ghost btn-sm"
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              aria-pressed={theme === 'dark'}
              title={theme === 'dark' ? '切换到浅色主题' : '切换到深色主题'}
            >
              {theme === 'dark' ? '☀ 浅色' : '☾ 深色'}
            </button>
            <button className="btn btn-ghost btn-sm" onClick={logout}>
              退出
            </button>
          </div>
        </header>
        <main className="app-content">
          {view === 'overview' && <OverviewPage onAuthError={handleAuthError} onNavigate={navigate} />}
          {view === 'inbounds' && <InboundsPage onAuthError={handleAuthError} />}
          {view === 'security' && <SecurityPage onAuthError={handleAuthError} />}
          {view === 'logs' && <LogsPage onAuthError={handleAuthError} />}
          {view === 'routing' && <RoutingPage onAuthError={handleAuthError} />}
          {view === 'outbounds' && <OutboundsPage onAuthError={handleAuthError} />}
          {view === 'probe' && <ProbePage onAuthError={handleAuthError} />}
          {view === 'telegram' && <TelegramPage onAuthError={handleAuthError} />}
          {view === 'servers' && <ServersPage onAuthError={handleAuthError} />}
          {view === 'cert' && <CertPage onAuthError={handleAuthError} />}
          {view === 'audit' && <AuditPage onAuthError={handleAuthError} />}
          {view === 'sub-templates' && <SubTemplatesPage onAuthError={handleAuthError} />}
          {view === 'users' && (
            <UsersPage
              onAuthError={handleAuthError}
              onSelectUser={(id) => {
                setSelectedUser(id)
                setView('userDetail')
              }}
            />
          )}
          {view === 'userDetail' && selectedUser !== null && (
            <UserDetailPage
              userId={selectedUser}
              onBack={() => {
                setSelectedUser(null)
                setView('users')
              }}
              onAuthError={handleAuthError}
            />
          )}
        </main>
      </div>
    </div>
  )
}
