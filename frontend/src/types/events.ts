// Live events on /api/v1/ws/events: {type, data}. The mock emitter produces the same shapes.
import type { Alert, Incident, Log, Stage } from './domain'

/** schemas.incident.StageChange. `from` is null when the incident opens; `closed` is the end. */
export interface StageChange {
  incident_id: string
  from: Stage | null
  to: Stage
  at: string
  incident: Incident
}

export type LiveEvent =
  | { type: 'log'; data: Log }
  | { type: 'alert'; data: Alert }
  | { type: 'stage_change'; data: StageChange }
  | { type: 'approval_needed'; data: Incident }
  | { type: 'incident_closed'; data: Incident }

export type LiveEventType = LiveEvent['type']
