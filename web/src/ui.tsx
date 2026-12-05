import { ApiError } from './api'

/** Human-readable text for an API failure. 401 is handled by the app
 * shell (redirect to login); everything else is shown inline. */
export function errText(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 403) return '无权限：当前账号不是管理员'
    if (e.status === 429) return '请求过于频繁，请稍后再试'
    return e.message
  }
  return e instanceof Error ? e.message : '请求失败'
}

export function ErrorBox({ msg, onClose }: { msg: string; onClose?: () => void }) {
  if (!msg) return null
  return (
    <div className="err" role="alert">
      <span>{msg}</span>
      {onClose && (
        <button className="btn btn-ghost btn-sm" onClick={onClose}>
          关闭
        </button>
      )}
    </div>
  )
}

export function Loading({ text = '加载中…' }: { text?: string }) {
  return <p className="muted">{text}</p>
}
