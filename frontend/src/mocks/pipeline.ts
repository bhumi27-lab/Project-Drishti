// The mock pipeline, one function per graph node. The seed runs them back-to-back to build history;
// the live emitter runs the same steps on timers. Audit entries use the real event names and the
// summaries of backend/app/services/audit_service.py.
import type { Action, Actor, Alert, Approval, Incident, IncidentDetail, Log, ScenarioId, Settings, Verdict } from '@/types'
import { score as gateScore } from './gate'
import type { ScenarioRun } from './scenarios'
import type { LogDraft } from './sysmon'

export interface MockDb {
  logs: Log[] // newest first
  alerts: Alert[]
  incidents: IncidentDetail[]
  scenarioOf: Map<string, ScenarioId>
  settings: Settings
  seq: Record<string, number>
}

export type Resolution = 'approved' | 'confirmed' | 'rejected' | 'escalated' // confirmed = approve, no action

const ID_BASE: Record<string, number> = { LOG: 50000, ALR: 2200, INC: 1040, ACT: 700, APR: 300, AUD: 9000, CTX: 400 }
const iso = (ms: number) => new Date(ms).toISOString()
const num = (v: number | null | undefined) => (v === null || v === undefined ? 'n/a' : v.toFixed(2))

export function nextId(db: MockDb, prefix: keyof typeof ID_BASE): string {
  db.seq[prefix] = (db.seq[prefix] ?? ID_BASE[prefix]) + 1
  return `${prefix}-${db.seq[prefix]}`
}

function audit(db: MockDb, inc: IncidentDetail, at: number, actor: Actor, event: string, input_summary: string | null, result: string | null, details: Record<string, unknown> = {}) {
  db.seq.AUD = (db.seq.AUD ?? ID_BASE.AUD) + 1
  inc.audit.push({ id: db.seq.AUD, incident_id: inc.id, seq: inc.audit.length, actor, event, input_summary, result, details, created_at: iso(at) })
}

/** The list shape of an incident (no evidence trail). */
export function toSummary(d: IncidentDetail): Incident {
  const { id, alert_id, host, summary, severity, stage, technique_id, technique_name, confidence, decision, status, proposed_action, created_at, closed_at, reason } = d
  return { id, alert_id, host, summary, severity, stage, technique_id, technique_name, confidence, decision, status, proposed_action, created_at, closed_at, reason }
}

/** Give drafts ids and file them, keeping db.logs newest first. */
export function storeLogs(db: MockDb, drafts: LogDraft[], alertId: string | null = null, sort = true): Log[] {
  const logs = drafts.map((d) => ({ ...d, id: nextId(db, 'LOG'), alert_id: alertId }))
  db.logs.push(...logs)
  if (sort) db.logs.sort((a, b) => b.timestamp.localeCompare(a.timestamp))
  return logs
}

/** Watcher: the events cross a rule, an alert and an investigation appear; the parent chains are loaded. */
export function raiseAlert(db: MockDb, run: ScenarioRun, logs: Log[], t: number): IncidentDetail {
  const alertId = nextId(db, 'ALR')
  const incId = nextId(db, 'INC')
  for (const l of logs) l.alert_id = alertId
  const f = run.alertFields
  const alert: Alert = {
    id: alertId,
    created_at: iso(t),
    ...f,
    anomaly_score: run.anomaly_score,
    status: 'investigating',
    first_seen: logs[0].timestamp,
    last_seen: logs[logs.length - 1].timestamp,
    event_ids: logs.map((l) => l.id),
    hit_count: logs.length,
    scenario: run.scenario,
    incident_id: incId,
  }
  const inc: IncidentDetail = {
    id: incId,
    alert_id: alertId,
    host: f.host,
    summary: run.summary,
    severity: f.severity,
    stage: 'watcher',
    technique_id: f.technique_id,
    technique_name: f.technique_name,
    confidence: null,
    decision: null,
    status: 'open',
    proposed_action: null,
    created_at: iso(t),
    closed_at: null,
    reason: null,
    alert,
    verdict: null,
    mitre_matches: [],
    confidence_breakdown: null,
    context_requests: [],
    related_events: run.related,
    actions: [],
    approvals: [],
    audit: [],
  }
  audit(db, inc, t, 'watcher', 'alert_opened',
    `alert ${alertId} on ${f.host}: ${f.rule_title} (${f.severity}, ${logs.length} hits)`, `${logs.length} events and ${run.related.length} process chains loaded`)
  db.alerts.push(alert)
  db.incidents.push(inc)
  db.scenarioOf.set(incId, run.scenario)
  return inc
}

/** Detective: MITRE ATT&CK techniques for the evidence (hinted ones first). */
export function retrieve(db: MockDb, inc: IncidentDetail, run: ScenarioRun, t: number) {
  inc.stage = 'detective'
  inc.mitre_matches = run.matches
  const list = (src: (s: string) => boolean) => run.matches.filter((m) => src(m.source)).map((m) => `${m.technique_id} ${num(m.similarity)}`).join(', ') || 'none'
  audit(db, inc, t, 'detective', 'mitre_retrieved', 'the alert’s events', `hinted ${list((s) => s !== 'semantic')}; semantic ${list((s) => s !== 'hint')}`)
}

/** Detective → Watcher → Detective: one context request. */
export function fetchContext(db: MockDb, inc: IncidentDetail, c: NonNullable<ScenarioRun['context']>, t: number) {
  inc.stage = 'watcher'
  const query = { ...c.query, host: inc.host }
  inc.context_requests.push({ id: nextId(db, 'CTX'), incident_id: inc.id, requested_by: 'detective', query, result_summary: c.result, created_at: iso(t) })
  audit(db, inc, t, 'watcher', 'context_fetched', JSON.stringify(query), c.result, { query })
}

/** Detective: the LLM's verdict. */
export function conclude(db: MockDb, inc: IncidentDetail, run: ScenarioRun, t: number, attempts = 1) {
  inc.stage = 'detective'
  const v = run.verdict
  const verdict: Verdict = { ...v, route: 'gate', reason: null, provider: 'ollama', model: 'llama3.2:3b', attempts, latency_ms: 3400 + attempts * 900, errors: [] }
  inc.verdict = verdict
  if (v.technique_id) {
    inc.technique_id = v.technique_id
    inc.technique_name = v.technique_name
  }
  audit(db, inc, t, 'detective', 'verdict', `ollama/llama3.2:3b, attempt ${attempts}`,
    `${v.technique_id ?? 'no technique'}, ${v.is_malicious ? 'malicious' : 'benign'}, confidence ${num(v.confidence)} -> gate`)
}

/** Confidence Gate: weigh the evidence, plan the action. */
export function decide(db: MockDb, inc: IncidentDetail, run: ScenarioRun, t: number) {
  inc.stage = 'gate'
  const best = [...run.matches].sort((a, b) => b.similarity - a.similarity)[0] ?? null
  const host = db.incidents.filter((i) => i.host === inc.host && i.id !== inc.id && i.approvals.length > 0)
  const b = gateScore({
    alert: inc.alert,
    mitreBest: best,
    verdict: { is_malicious: run.verdict.is_malicious, confidence: run.verdict.confidence },
    history: { confirmed: host.filter((i) => i.status === 'approved').length, cleared: host.filter((i) => i.status === 'rejected').length },
    threshold: db.settings.confidence_threshold,
  })
  inc.confidence_breakdown = b
  inc.confidence = b.confidence
  inc.decision = b.decision
  inc.proposed_action = run.proposed
  const inputs = (Object.entries(b.signals) as [string, { value: number | null }][]).map(([n, s]) => `${n} ${num(s.value)}`).join(', ')
  audit(db, inc, t, 'gate', 'gate_decision', `${inputs}; profile ${b.profile}`, `${num(b.confidence)} -> ${b.decision}: ${b.reason}`, { ...b })
  if (run.proposed) audit(db, inc, t, 'gate', 'action_planned', `suggested ${run.proposed.type}`, `target ${run.proposed.target} (from the evidence)`)
  else audit(db, inc, t, 'gate', 'no_action_planned', null, run.verdict.is_malicious ? `no target for ${run.verdict.suggested_action} in the evidence` : 'benign: nothing to do')
}

/** Send the incident where the gate decided: Bouncer, an analyst, or closed. */
export function route(db: MockDb, inc: IncidentDetail, t: number) {
  if (inc.decision === 'auto') {
    inc.stage = 'bouncer'
  } else if (inc.decision === 'dismiss') {
    audit(db, inc, t, 'gate', 'dismissed', `confidence ${num(inc.confidence)}`, inc.confidence_breakdown?.reason ?? null)
    close(inc, 'dismissed', t)
  } else {
    inc.stage = 'human'
    inc.alert.status = 'awaiting_approval'
    inc.reason = inc.confidence_breakdown?.reason ?? 'the gate does not decide alone'
    audit(db, inc, t, 'orchestrator', 'awaiting_review', inc.reason, 'waiting for an analyst')
  }
}

function close(inc: IncidentDetail, status: Incident['status'], at: number) {
  inc.status = status
  inc.stage = 'closed'
  inc.reason = null
  inc.alert.status = 'closed'
  inc.closed_at = iso(at)
}

function execute(db: MockDb, inc: IncidentDetail, at: number, by: Action['executed_by']) {
  const p = inc.proposed_action
  if (!p) {
    audit(db, inc, at, 'bouncer', 'no_action', null, 'nothing to execute: the evidence names no target')
    return
  }
  const detail = `simulated: ${p.type === 'block_ip' ? `${p.target} is blocked` : p.type === 'isolate_host' ? `${p.target} is isolated` : `${p.target.split(' ')[1] ?? p.target} is killed, with its children`}; nothing real was touched`
  inc.actions.push({ id: nextId(db, 'ACT'), incident_id: inc.id, ...p, mode: 'simulated', executed_by: by, success: true, detail, created_at: iso(at) })
  audit(db, inc, at, 'bouncer', 'action_executed', `${p.type} ${p.target} (simulated, by ${by})`, detail)
}

/** Bouncer: execute (always simulated in the mocks) and close. */
export function act(db: MockDb, inc: IncidentDetail, t: number) {
  execute(db, inc, t, 'bouncer')
  close(inc, 'blocked', t)
}

/** Analyst decides a waiting incident. Shared by the seed and the Approvals page. */
export function resolve(db: MockDb, inc: IncidentDetail, outcome: Resolution, analyst: string, comment: string | null, at: number): Approval {
  const decision = ({ approved: 'approve', confirmed: 'confirm', rejected: 'reject', escalated: 'escalate' } as const)[outcome]
  const approval: Approval = { id: nextId(db, 'APR'), incident_id: inc.id, analyst, decision, comment, created_at: iso(at) }
  inc.approvals.push(approval)
  const none = `verdict confirmed, no action taken${comment ? `: ${comment}` : ''}`
  audit(db, inc, at, analyst, 'reviewed', decision === 'confirm' ? 'approve, no action' : decision, decision === 'confirm' ? none : comment)
  if (outcome === 'approved') {
    inc.stage = 'bouncer'
    execute(db, inc, at + 800, 'analyst')
  }
  close(inc, outcome === 'confirmed' ? 'approved' : outcome, at + 800)
  return approval
}
