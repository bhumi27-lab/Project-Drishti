// In-memory backend (request/response half). Only lib/api.ts should import this.
import type {
  Action, Alert, AlertQuery, ApprovalRequest, Incident, IncidentDetail, IncidentQuery, Log, LogQuery, Page, ReplayRun, ReplayScenario, ReplayStatus,
  ScenarioId, Settings, Stage, Stats,
} from '@/types'
import { ApiError } from '@/lib/errors'
import { db } from './db'
import { emit, inject } from './emitter'
import { resolve, toSummary } from './pipeline'
import { SCENARIO_IDS, scenarioData } from './sysmon'

const HOUR = 3_600_000

const byNewest = <T extends { created_at: string }>(a: T, b: T) => b.created_at.localeCompare(a.created_at)

export function listLogs({ q, host, event_id, scenario, alert_id, limit = 200 }: LogQuery = {}): Page<Log> {
  const needle = q?.trim().toLowerCase()
  const items = db.logs.filter(
    (l) =>
      (!host || l.host.toLowerCase().includes(host.toLowerCase())) &&
      (event_id === undefined || l.event_id === event_id) &&
      (!scenario || l.scenario === scenario) &&
      (!alert_id || l.alert_id === alert_id) &&
      (!needle || l.message.toLowerCase().includes(needle) || (l.command_line ?? '').toLowerCase().includes(needle)),
  )
  return { items: items.slice(0, limit), total: items.length }
}

export function listAlerts({ severity, status, host }: AlertQuery = {}): Alert[] {
  return db.alerts
    .filter((a) => (!severity?.length || severity.includes(a.severity)) && (!status || a.status === status) && (!host || a.host.includes(host.trim().toLowerCase())))
    .sort(byNewest)
}

export function listIncidents({ status }: IncidentQuery = {}): Incident[] {
  return db.incidents.filter((i) => !status || i.status === status).sort(byNewest).map(toSummary)
}

export function getIncident(id: string): IncidentDetail {
  const inc = db.incidents.find((i) => i.id === id)
  if (!inc) throw new ApiError(404, 'incident not found')
  return inc
}

/** GET /approvals: waiting for a person, oldest first (they have waited longest). */
export function listApprovals(): Incident[] {
  return db.incidents.filter((i) => i.stage === 'human' && i.status === 'open').sort((a, b) => -byNewest(a, b)).map(toSummary)
}

export function decide(id: string, { decision, comment, analyst }: ApprovalRequest): Incident {
  const inc = getIncident(id)
  if (inc.stage !== 'human' || inc.status !== 'open') {
    throw new ApiError(409, 'this incident is not waiting for a decision (already decided, or still running)')
  }
  const outcome = ({ approve: 'approved', reject: 'rejected', escalate: 'escalated' } as const)[decision]
  resolve(db, inc, outcome, analyst ?? 'analyst', comment ?? null, Date.now())
  // Announced as the backend does: an approval passes the Bouncer on its way to closed.
  const now = new Date().toISOString()
  const hops: [Stage, Stage][] = outcome === 'approved' ? [['human', 'bouncer'], ['bouncer', 'closed']] : [['human', 'closed']]
  for (const [from, to] of hops) emit({ type: 'stage_change', data: { incident_id: inc.id, from, to, at: now, incident: toSummary(inc) } })
  emit({ type: 'incident_closed', data: toSummary(inc) })
  return toSummary(inc)
}

export function listActions(): Action[] {
  return db.incidents.flatMap((i) => i.actions).sort(byNewest)
}

export function getStats(now = Date.now()): Stats {
  // "Last 24 h" = the 24 local-hour buckets of the chart, so tiles and chart always agree.
  const hourStart = new Date(now).setMinutes(0, 0, 0)
  const since = hourStart - 23 * HOUR
  const recent = db.incidents.filter((i) => Date.parse(i.created_at) >= since)
  const active = (stage: Incident['stage']) => db.incidents.filter((i) => i.stage === stage && i.status === 'open').length

  return {
    logs_processed: db.logs.filter((l) => Date.parse(l.timestamp) >= since).length,
    threats_detected: recent.filter((i) => i.status !== 'dismissed').length,
    auto_blocked: recent.filter((i) => i.decision === 'auto').length,
    awaiting_approval: active('human'),
    pipeline: {
      watcher: { processed: db.alerts.filter((a) => Date.parse(a.created_at) >= since).length, active: active('watcher') },
      detective: { processed: recent.filter((i) => i.verdict).length, active: active('detective') },
      gate: { processed: recent.filter((i) => i.decision).length, active: active('gate') },
      bouncer: { processed: recent.reduce((n, i) => n + i.actions.length, 0), active: active('bouncer') },
      human: { processed: recent.filter((i) => i.decision === 'human').length, active: active('human') },
    },
    threats_24h: Array.from({ length: 24 }, (_, k) => {
      const start = hourStart - (23 - k) * HOUR
      const count = recent.filter((i) => {
        const t = Date.parse(i.created_at)
        return i.status !== 'dismissed' && t >= start && t < start + HOUR
      }).length
      return { hour: new Date(start).toISOString(), count }
    }),
  }
}

export function getSettings(): Settings {
  return db.settings
}

export function updateSettings(patch: Partial<Settings>): Settings {
  db.settings = { ...db.settings, ...patch }
  return db.settings
}

export function listScenarios(): ReplayScenario[] {
  return SCENARIO_IDS.map((scenario) => {
    const d = scenarioData(scenario)
    return {
      scenario,
      name: d.name,
      events: d.events.length + d.other.length,
      host: d.alert.host,
      anchor: d.alert.detection,
      expected_route: d.expected_route,
    }
  })
}

/** POST /replay/scenario: play one recorded attack through the pipeline now. */
export function runScenario(scenario: ScenarioId): ReplayRun {
  return inject(scenario)
}

/** GET /replay/status: the mock streams background traffic the whole time. */
export function replayStatus(): ReplayStatus {
  return {
    running: true,
    state: 'running',
    speed: 10,
    attack_every_slices: 3,
    scenarios: SCENARIO_IDS,
    started_at: null,
    slices_played: 0,
    attacks_played: db.incidents.length,
    events_played: db.logs.length,
    events_dropped: 0,
    current: 'background',
    last_attack: null,
    error: null,
    single_runs_active: 0,
  }
}
