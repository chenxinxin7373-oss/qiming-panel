// Small formatting helpers shared by the pages.
// 流量进制（ADR-031）：1000 或 1024，默认 1024。App 在登录后从计费
// 设置（GET /api/v1/admin/billing/settings）读取并调用
// setTrafficUnitBase；fmtBytes/fmtGB 按该进制换算，所以一个 GB 在
// 每个页面都表示同一个字节数。
let trafficUnitBase = 1024
export function setTrafficUnitBase(base: number) {
  trafficUnitBase = base === 1000 ? 1000 : 1024
}
export function getTrafficUnitBase() {
  return trafficUnitBase
}

/** Bytes in one "GB" at the current traffic unit base (ADR-031):
 * 1024³ by default, 1000³ when the admin switches the base. Form
 * inputs that take GB use this so a typed GB always means the same
 * bytes the tables display. */
export function bytesPerGB() {
  return Math.pow(trafficUnitBase, 3)
}

export function fmtGB(bytes: number): string {
  if (!bytes) return '0 GB'
  const gb = bytes / Math.pow(trafficUnitBase, 3)
  return Number.isInteger(gb) ? `${gb} GB` : `${gb.toFixed(1)} GB`
}

/** Human-readable byte count for traffic figures: B / KB / MB / GB,
 * one decimal at most, so a 88-byte handshake does not read as
 * "0.0 GB" and a 150 GB month does not read as a raw integer. The
 * unit base comes from setTrafficUnitBase (ADR-031). */
export function fmtBytes(bytes: number): string {
  if (!bytes) return '0 B'
  const k = trafficUnitBase
  if (bytes < k) return `${bytes} B`
  if (bytes < k * k) return `${(bytes / k).toFixed(1)} KB`
  if (bytes < k * k * k) return `${(bytes / (k * k)).toFixed(1)} MB`
  const gb = bytes / (k * k * k)
  return Number.isInteger(gb) ? `${gb} GB` : `${gb.toFixed(1)} GB`
}

export function fmtDate(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('zh-CN', { hour12: false })
}

/** One-line host snapshot (ADR-022): "CPU 12% · 内存 45% · 磁盘 60%".
 * A missing value is skipped, not faked as 0; all missing reads "—"
 * (old Agent, non-Linux host, or not yet collected). One decimal at
 * most, so the cell stays readable in a wide table. */
export function fmtHostMetrics(
  cpu?: number | null,
  mem?: number | null,
  disk?: number | null,
): string {
  const parts: string[] = []
  const pct = (v: number) => (Number.isInteger(v) ? `${v}%` : `${v.toFixed(1)}%`)
  if (cpu != null) parts.push(`CPU ${pct(cpu)}`)
  if (mem != null) parts.push(`内存 ${pct(mem)}`)
  if (disk != null) parts.push(`磁盘 ${pct(disk)}`)
  return parts.length > 0 ? parts.join(' · ') : '—'
}

/** "2030-01-01T00:00:00Z" -> "2030-01-01T00:00" for datetime-local inputs. */
export function toDatetimeLocal(iso?: string | null): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** "2030-01-01T00:00" (local) -> RFC3339, or null when empty. */
export function fromDatetimeLocal(v: string): string | null {
  if (!v.trim()) return null
  return new Date(v).toISOString()
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    // Fallback for non-secure contexts.
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    let ok = false
    try {
      ok = document.execCommand('copy')
    } catch {
      ok = false
    }
    document.body.removeChild(ta)
    return ok
  }
}
