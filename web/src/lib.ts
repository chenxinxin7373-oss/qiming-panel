// Small formatting helpers shared by the pages.
export const GB = 1024 * 1024 * 1024

export function fmtGB(bytes: number): string {
  if (!bytes) return '0 GB'
  const gb = bytes / GB
  return Number.isInteger(gb) ? `${gb} GB` : `${gb.toFixed(1)} GB`
}

/** Human-readable byte count for traffic figures: B / KB / MB / GB,
 * one decimal at most, so a 88-byte handshake does not read as
 * "0.0 GB" and a 150 GB month does not read as a raw integer. */
export function fmtBytes(bytes: number): string {
  if (!bytes) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < GB) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  const gb = bytes / GB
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
