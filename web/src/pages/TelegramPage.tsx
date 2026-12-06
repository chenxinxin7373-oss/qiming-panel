import { useCallback, useEffect, useState } from 'react'
import { api, AuthError } from '../api'
import type { TelegramStatus } from '../types'
import { ErrorBox, Loading, errText } from '../ui'

// TelegramPage is the bot settings page (v0.2 P2, ADR-018): the
// bot token (write-only — the API never returns it), the bound
// admin chat ids, the enabled flag, and test / notify buttons.
// The token comes from @BotFather; /start in the bot chat reveals
// the chat id to bind.
export default function TelegramPage({ onAuthError }: { onAuthError: () => void }) {
  const [status, setStatus] = useState<TelegramStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [notice, setNotice] = useState('')
  const [token, setToken] = useState('')
  const [adminChats, setAdminChats] = useState('')
  const [enabled, setEnabled] = useState(false)
  const [busy, setBusy] = useState(false)
  const [testChat, setTestChat] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const s = await api.get<TelegramStatus>('/api/v1/admin/telegram/status')
      setStatus(s)
      setAdminChats(s.admin_chat_ids.join(', '))
      setEnabled(s.enabled)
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

  async function save() {
    setBusy(true)
    setErr('')
    try {
      const body: Record<string, unknown> = { admin_chat_ids: adminChats, enabled }
      // Only send the token when the field is non-empty: leaving it
      // blank keeps the stored token (clearing is a deliberate
      // empty-string save — the placeholder explains that).
      if (token.trim() !== '') body['bot_token'] = token.trim()
      const s = await api.post<TelegramStatus>('/api/v1/admin/telegram/settings', body)
      setStatus(s)
      setToken('')
      setNotice('Telegram 设置已保存，机器人已按新配置重启。')
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setBusy(false)
    }
  }

  async function clearToken() {
    if (!window.confirm('确定清除机器人 token 吗？机器人将停止工作，直到重新配置 token。')) return
    setBusy(true)
    setErr('')
    try {
      const s = await api.post<TelegramStatus>('/api/v1/admin/telegram/settings', { bot_token: '' })
      setStatus(s)
      setToken('')
      setNotice('Token 已清除，机器人已停止。')
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setBusy(false)
    }
  }

  async function test() {
    setBusy(true)
    setErr('')
    try {
      const body: Record<string, unknown> = {}
      if (testChat.trim() !== '') body['chat_id'] = Number(testChat.trim())
      const r = await api.post<{ username: string; chat_id: number }>('/api/v1/admin/telegram/test', body)
      setNotice(`测试消息已发送给 @${r.username}（chat ${r.chat_id}）。请在 Telegram 里确认收到。`)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setBusy(false)
    }
  }

  async function notify() {
    setBusy(true)
    setErr('')
    try {
      const r = await api.post<{ sent_to: number }>('/api/v1/admin/telegram/notify', {
        text: 'Qiming 测试通知：机器人推送工作正常。',
      })
      setNotice(`通知已发送给 ${r.sent_to} 个管理员会话。`)
    } catch (e) {
      if (e instanceof AuthError) return onAuthError()
      setErr(errText(e))
    } finally {
      setBusy(false)
    }
  }

  if (loading) return <Loading />

  return (
    <section>
      <div className="page-head">
        <h2>Telegram 机器人</h2>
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
      <div className="card">
        <h3>状态</h3>
        {status && (
          <p className="row">
            Token：
            {status.configured ? (
              <span className="badge badge-ok">已配置</span>
            ) : (
              <span className="badge badge-warn">未配置</span>
            )}
            启用：
            {status.enabled ? (
              <span className="badge badge-ok">已启用</span>
            ) : (
              <span className="badge badge-neutral">未启用</span>
            )}
            运行中：
            {status.running ? (
              <span className="badge badge-ok">运行中</span>
            ) : (
              <span className="badge badge-bad">未运行</span>
            )}
            {status.username ? (
              <>
                {' '}
                · 机器人：<code>@{status.username}</code>
              </>
            ) : null}
          </p>
        )}
        <p className="muted">
          <small>
            机器人用长轮询读取 Telegram 消息（无需公网入站端口）。命令：/start（查看本会话 chat_id 并绑定）、
            /status（面板总览）、/traffic（今日流量）、/nodes（节点状态）。只有管理员列表里的会话能用命令；
            扫描器在用户到期/超量状态变化时会向管理员推送一条汇总。
          </small>
        </p>
      </div>
      <div className="card">
        <h3>设置</h3>
        <div className="form-grid">
          <label className="field">
            <span>Bot Token（写后不回显）</span>
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder={status?.configured ? '已配置，留空保持不变' : '从 @BotFather 获取，如 123456:ABC…'}
              autoComplete="off"
            />
          </label>
          <label className="field">
            <span>管理员 chat_id（逗号分隔）</span>
            <input
              value={adminChats}
              onChange={(e) => setAdminChats(e.target.value)}
              placeholder="如 111111, 222222"
              inputMode="numeric"
            />
          </label>
          <label className="field">
            <span>启用机器人</span>
            <span className="row">
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              <span className="muted">关闭后轮询停止，但 token 与管理员列表保留</span>
            </span>
          </label>
        </div>
        <div className="row" style={{ marginTop: 12 }}>
          <button className="btn" disabled={busy} onClick={() => void save()}>
            {busy ? '保存中…' : '保存设置'}
          </button>{' '}
          <button className="btn btn-ghost" disabled={busy || !status?.configured} onClick={() => void clearToken()}>
            清除 Token
          </button>
        </div>
        <p className="muted">
          <small>
            Token 也可以用环境变量 QIMING_TELEGRAM_BOT_TOKEN 配置；面板里保存的 token 会覆盖环境变量。
            管理员列表也可以用 QIMING_TELEGRAM_ADMIN_CHAT_IDS 配置。Token 永不显示、永不写入审计明细。
          </small>
        </p>
      </div>
      <div className="card">
        <h3>验证</h3>
        <div className="form-grid">
          <label className="field">
            <span>测试目标 chat_id（留空发给第一个管理员）</span>
            <input
              value={testChat}
              onChange={(e) => setTestChat(e.target.value)}
              placeholder="如 111111"
              inputMode="numeric"
            />
          </label>
        </div>
        <div className="row" style={{ marginTop: 12 }}>
          <button className="btn" disabled={busy || !status?.configured} onClick={() => void test()}>
            {busy ? '发送中…' : '发送测试消息'}
          </button>{' '}
          <button className="btn btn-ghost" disabled={busy || !status?.running} onClick={() => void notify()}>
            向管理员推送测试通知
          </button>
        </div>
        <p className="muted">
          <small>
            先在 Telegram 里给机器人发 /start，机器人会回复本会话的 chat_id；把该 ID 填进管理员列表并保存，
            之后 /status、/traffic、/nodes 即可在 Telegram 里查询。没有真实 token 时机器人无法连接 Telegram——
            此时只能验证设置保存，不能验证消息收发。
          </small>
        </p>
      </div>
    </section>
  )
}
