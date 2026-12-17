// Request/response shapes for /api/v1 (docs/PROJECT_PLAN.md 7.5).
import type { AlertStatus, ApprovalDecision, IncidentStatus, LogSource, MitigationMode, Severity } from './domain'

export interface Page<T> {
  items: T[]
  total: number
}

export interface LogQuery {
  q?: string
  source?: LogSource
  alert_id?: string
  limit?: number
}

export interface AlertQuery {
  severity?: Severity[]
  status?: AlertStatus
  ip?: string
}

export interface IncidentQuery {
  status?: IncidentStatus
}

export interface ApprovalRequest {
  decision: ApprovalDecision
  comment?: string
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

export type ScenarioId = 'ssh_bruteforce' | 'port_scan' | 'sql_injection' | 'odd_login' | 'unknown' | 'normal'

export interface Settings {
  confidence_threshold: number // 0-1
  mitigation_mode: MitigationMode
  simulator: { running: boolean; scenario: ScenarioId | 'mixed' }
}

// Raw shapes of the live backend (backend/app/schemas). lib/adapters.ts turns them into Log / Alert.

export interface ApiLog {
  id: string
  timestamp: string
  host: string
  event_id: number
  process: string | null
  parent_process: string | null
  command_line: string | null
  user: string | null
  src_ip: string | null
  dst_ip: string | null
  parsed: Record<string, string>
  scenario: string | null
  alert_id: string | null
  message: string
}

export interface ApiAlert {
  id: string
  created_at: string
  host: string
  correlation_key: string // hits merge on (host, this): parent technique or "rule:<file>"
  rule_title: string
  rule_file: string | null
  technique_id: string | null
  technique_name: string | null
  severity: Severity
  detection: 'sigma' | 'fallback'
  anomaly_score: number | null
  status: AlertStatus
  first_seen: string
  last_seen: string
  event_ids: string[]
  hit_count: number
  scenario: string | null
  rule_hits: ApiRuleHit[] // every rule that fed the alert
  mitre_hints: string[] // technique ids those rules point at
}

export interface ApiRuleHit {
  rule_id: string | null
  rule_file: string | null
  title: string
  level: string
  status: string | null // the Sigma rule's status, e.g. "deprecated"
  detection: 'sigma' | 'fallback'
  techniques: string[]
  tactics: string[]
  hits: number
}

export interface ReplayScenario {
  scenario: string // technique id, e.g. T1003.001
  name: string
  events: number
  host: string
  anchor: 'sigma' | 'fallback'
  expected_route: 'auto' | 'human' | 'dismiss'
}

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
