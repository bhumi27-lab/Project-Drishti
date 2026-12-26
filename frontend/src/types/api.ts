// Request/response shapes for /api/v1 (docs/PROJECT_PLAN.md 7.5). Mirror backend/app/schemas.
import type { AlertStatus, ApprovalDecision, IncidentStatus, MitigationMode, Severity } from './domain'

export interface Page<T> {
  items: T[]
  total: number
}

export interface LogQuery {
  q?: string
  host?: string
  event_id?: number
  scenario?: string
  alert_id?: string
  limit?: number
}

export interface AlertQuery {
  severity?: Severity[]
  status?: AlertStatus
  host?: string
}

export interface IncidentQuery {
  status?: IncidentStatus
}

export interface ApprovalRequest {
  decision: ApprovalDecision
  comment?: string
  analyst?: string
}

/** POST /demo/reset (schemas.demo.ResetOut): how many rows were deleted. */
export interface ResetCounts {
  logs: number
  alerts: number
  investigations: number
  actions: number
  approvals: number
  containment: number // blocked IPs, isolated hosts, killed processes
}

export interface StageCount {
  processed: number // last 24 h
  active: number // right now
}

export interface Stats {
  logs_processed: number
  threats_detected: number
  auto_blocked: number
  awaiting_approval: number
  pipeline: Record<'watcher' | 'detective' | 'gate' | 'bouncer' | 'human', StageCount>
  threats_24h: { hour: string; count: number }[] // 24 buckets, oldest first
}

/** The 6 recorded attacks (docs/PROJECT_PLAN.md section 8). */
export type ScenarioId = 'T1003.001' | 'T1021.002' | 'T1033' | 'T1053.005' | 'T1055' | 'T1059'

/** GET/PUT /settings (schemas.settings.SettingsOut). PUT takes SettingsUpdate: only what changes. */
export interface Settings {
  confidence_threshold: number // 0-1
  mitigation_mode: MitigationMode
  real_allowed: boolean // the server runs with MITIGATION_MODE=real, so "real" may be chosen
}

export type SettingsUpdate = Partial<Pick<Settings, 'confidence_threshold' | 'mitigation_mode'>>

/** POST /replay/start (schemas.replay.ReplayStartRequest), the fields the UI sends. */
export interface ReplayStart {
  speed?: number // 1 = real time (~2 background events/s)
}

/** GET /replay/scenarios (schemas.replay.ScenarioInfo). */
export interface ReplayScenario {
  scenario: ScenarioId
  name: string
  events: number
  host: string
  anchor: 'sigma' | 'fallback'
  expected_route: 'auto' | 'human' | 'dismiss' // proposed in section 8, not measured
}

/** POST /replay/scenario (schemas.replay.ReplayRunOut). */
export interface ReplayRun {
  run_id: string
  scenario: string
  name: string
  host: string
  events: number
  speed: number
  duration_seconds: number
  status: 'running' | 'done' | 'failed' | 'cancelled'
  played: number
  dropped: number // stopped by a simulated block (blocked IP, isolated host, killed process)
}

/** GET /replay/status (schemas.replay.ReplayStatusOut): the background loop. */
export interface ReplayStatus {
  running: boolean
  state: 'idle' | 'running' | 'stopped' | 'done' | 'failed'
  speed: number | null
  attack_every_slices: number | null
  scenarios: string[]
  started_at: string | null
  slices_played: number
  attacks_played: number
  events_played: number
  events_dropped: number
  current: string | null
  last_attack: string | null
  error: string | null
  single_runs_active: number
}
