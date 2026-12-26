const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 })
const plain = new Intl.NumberFormat('en')

/** 1,284 below 10K, then 12.9K / 4.2M. */
export function formatCount(n: number): string {
  return n < 10_000 ? plain.format(n) : compact.format(n)
}

export function formatPct(v: number): string {
  return `${Math.round(v * 100)}%`
}

/** "now", "12m", "3h", "2d". */
export function timeAgo(iso: string, now = Date.now()): string {
  const s = Math.max(0, (now - Date.parse(iso)) / 1000)
  if (s < 45) return 'now'
  if (s < 3600) return `${Math.round(s / 60)}m`
  if (s < 86_400) return `${Math.round(s / 3600)}h`
  return `${Math.round(s / 86_400)}d`
}

/** Local "14:03:22". */
export function clockTime(iso: string): string {
  return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
}

/** "22 Oct, 14:03". */
export function shortDateTime(iso: string): string {
  const d = new Date(iso)
  return `${d.toLocaleDateString([], { day: 'numeric', month: 'short' })}, ${d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })}`
}

/**
 * "+37s", "+4m 12s", "+2h 5m" from one ISO time to another, never negative. Counted between the whole
 * seconds `clockTime` shows, so it is exactly the difference of the two clock times on screen.
 */
export function elapsed(fromIso: string, toIso: string): string {
  const s = Math.max(0, Math.floor(Date.parse(toIso) / 1000) - Math.floor(Date.parse(fromIso) / 1000))
  if (s < 60) return `+${s}s`
  if (s < 3600) return `+${Math.floor(s / 60)}m ${s % 60}s`
  return `+${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
}

/** A 0-1 score cut (not rounded) to 3 decimals: 0.7996 reads 0.799, never as having reached 0.800. */
export function formatScore(v: number): string {
  return (Math.floor(Math.round(v * 10_000) / 10) / 1000).toFixed(3)
}

/** Local "14:00". */
export function hourLabel(iso: string): string {
  return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false })
}
