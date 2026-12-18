// The live API already speaks the UI's types (src/types mirrors backend/app/schemas); this file only
// fills gaps and checks WebSocket frames.
import type { Alert, Incident, LiveEvent, Log, StageChange } from '@/types'

/** Older backends send AlertOut without an incident id: such an alert links nowhere. */
export function withIncident(a: Omit<Alert, 'incident_id'> & { incident_id?: string | null }): Alert {
  return { ...a, incident_id: a.incident_id ?? null }
}

/** One WebSocket frame -> a LiveEvent, or null for anything the UI does not use. */
export function fromApiMessage(raw: unknown): LiveEvent | null {
  if (typeof raw !== 'object' || raw === null) return null
  const m = raw as { type?: unknown; data?: unknown }
  if (typeof m.data !== 'object' || m.data === null) return null
  switch (m.type) {
    case 'log':
      return { type: 'log', data: m.data as Log }
    case 'alert':
      return { type: 'alert', data: withIncident(m.data as Alert) }
    case 'stage_change':
      return { type: 'stage_change', data: m.data as StageChange }
    case 'approval_needed':
    case 'incident_closed':
      return { type: m.type, data: m.data as Incident }
    default:
      return null
  }
}
