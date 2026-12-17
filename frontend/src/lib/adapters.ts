// The live API already speaks the UI's types (src/types mirrors backend/app/schemas); this file only
// fills gaps and checks WebSocket frames.
import type { Alert, LiveEvent, Log } from '@/types'

/** AlertOut has no incident id until Phase 7 item 2; until then a live alert links nowhere. */
export function withIncident(a: Omit<Alert, 'incident_id'> & { incident_id?: string | null }): Alert {
  return { ...a, incident_id: a.incident_id ?? null }
}

/**
 * One WebSocket frame -> a LiveEvent, or null for anything the UI does not use. Only `log` and `alert`
 * come from the real socket for now; the other kinds still come from the mock emitter (lib/live.ts).
 */
export function fromApiMessage(raw: unknown): LiveEvent | null {
  if (typeof raw !== 'object' || raw === null) return null
  const m = raw as { type?: unknown; data?: unknown }
  if (typeof m.data !== 'object' || m.data === null) return null
  if (m.type === 'log') return { type: 'log', data: m.data as Log }
  if (m.type === 'alert') return { type: 'alert', data: withIncident(m.data as Alert) }
  return null
}
