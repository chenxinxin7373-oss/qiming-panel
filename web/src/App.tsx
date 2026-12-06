import { useCallback, useEffect, useState } from 'react'
import { api, ApiError, AuthError } from './api'
import type { Me } from './types'
import { ErrorBox, Loading } from './ui'
import InboundsPage from './pages/InboundsPage'
import ProbePage from './pages/ProbePage'
import RoutingPage from './pages/RoutingPage'
import OutboundsPage from './pages/OutboundsPage'
import ServersPage from './pages/ServersPage'
import UsersPage from './pages/UsersPage'
import UserDetailPage from './pages/UserDetailPage'
import CertPage from './pages/CertPage'
import AuditPage from './pages/AuditPage'
import TelegramPage from './pages/TelegramPage'
import SecurityPage from './pages/SecurityPage'
import LogsPage from './pages/LogsPage'

type View = 'inbounds' | 'routing' | 'outbounds' | 'probe' | 'servers' | 'users' | 'userDetail' | 'cert' | 'audit' | 'telegram' | 'security' | 'logs'

export default function App() {
  const [health, setHealth] = useState('检查中…')
  const [version, setVersion] = useState('')
  const [me, setMe] = useState<Me | null>(null)
  const [authState, setAuthState] = useState<'checking' | 'login' | 'authed' | 'forbidden'>('checking')
  const [view, setView] = useState<View>('inbounds')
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
    setView('inbounds')
    setSelectedUser(null)
  }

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

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <h1>启明 Qiming</h1>
          <p className="muted">
            {version && <span>版本 {version} · </span>}Master 健康状态：<strong>{health}</strong>
            {me && <span> · 已登录：{me.username}</span>}
          </p>
        </div>
        <button className="btn btn-ghost" onClick={logout}>
          退出
        </button>
      </header>
      <nav className="nav" aria-label="管理导航">
        <button
          className={view === 'inbounds' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('inbounds')
            setSelectedUser(null)
          }}
        >
          入站管理
        </button>
        <button
          className={view === 'routing' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('routing')
            setSelectedUser(null)
          }}
        >
          路由规则
        </button>
        <button
          className={view === 'outbounds' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('outbounds')
            setSelectedUser(null)
          }}
        >
          出站管理
        </button>
        <button
          className={view === 'servers' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('servers')
            setSelectedUser(null)
          }}
        >
          服务器 / Agent
        </button>
        <button
          className={view === 'probe' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('probe')
            setSelectedUser(null)
          }}
        >
          探针监控
        </button>
        <button
          className={view === 'users' || view === 'userDetail' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('users')
            setSelectedUser(null)
          }}
        >
          用户与套餐
        </button>
        <button
          className={view === 'cert' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('cert')
            setSelectedUser(null)
          }}
        >
          证书 / ACME
        </button>
        <button
          className={view === 'audit' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('audit')
            setSelectedUser(null)
          }}
        >
          审计日志
        </button>
        <button
          className={view === 'telegram' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('telegram')
            setSelectedUser(null)
          }}
        >
          Telegram
        </button>
        <button
          className={view === 'security' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('security')
            setSelectedUser(null)
          }}
        >
          安全设置
        </button>
        <button
          className={view === 'logs' ? 'nav-btn active' : 'nav-btn'}
          onClick={() => {
            setView('logs')
            setSelectedUser(null)
          }}
        >
          日志
        </button>
      </nav>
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
  )
}
