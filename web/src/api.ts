// Minimal fetch wrapper for the Qiming API.
// Every request sends credentials:'include' because auth is an HttpOnly
// session cookie (qiming_session) — the cookie is never readable from JS.
// 401 always means "not logged in / session expired" and the caller must
// send the user back to the login page.
export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export class AuthError extends ApiError {
  constructor() {
    super(401, '未登录或会话已过期，请重新登录')
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, {
    credentials: 'include',
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
  })
  if (r.status === 401) throw new AuthError()
  if (!r.ok) {
    const text = (await r.text()).trim()
    throw new ApiError(r.status, text || `请求失败（${r.status}）`)
  }
  const text = await r.text()
  return (text ? JSON.parse(text) : undefined) as T
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'POST', body: body === undefined ? '{}' : JSON.stringify(body) }),
  patch: <T>(path: string, body: unknown) =>
    request<T>(path, { method: 'PATCH', body: JSON.stringify(body) }),
  del: <T>(path: string) => request<T>(path, { method: 'DELETE' }),
  // Multipart upload (Agent release binary): the browser sets the
  // multipart boundary itself, so no Content-Type header here — the
  // JSON default in request() would break the form parsing.
  upload: async <T>(path: string, form: FormData): Promise<T> => {
    const r = await fetch(path, { method: 'POST', credentials: 'include', body: form })
    if (r.status === 401) throw new AuthError()
    if (!r.ok) {
      const text = (await r.text()).trim()
      throw new ApiError(r.status, text || `请求失败（${r.status}）`)
    }
    const text = await r.text()
    return (text ? JSON.parse(text) : undefined) as T
  },
}
