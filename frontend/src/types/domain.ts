// Domain records. Mirror backend/app/schemas and the investigation state (docs/PROJECT_PLAN.md 7.1, 7.3, 7.6).

export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type AgentId = 'watcher' | 'detective' | 'gate' | 'bouncer'
/** Where an incident is in the pipeline. `human` = waiting for an analyst, `closed` = done. */
export type Stage = AgentId | 'human' | 'closed'
export type Decision = 'auto' | 'human' | 'dismiss'
export type IncidentStatus = 'open' | 'blocked' | 'approved' | 'rejected' | 'escalated' | 'dismissed'
/** awaiting_approval = its investigation is waiting for a person. */
export type AlertStatus = 'new' | 'investigating' | 'awaiting_approval' | 'closed'
export type ActionType = 'block_ip' | 'kill_process' | 'isolate_host'
export type SuggestedAction = ActionType | 'none'
export type MitigationMode = 'simulated' | 'real'
/** sigma = a vetted Sigma rule; fallback = a stand-in check from the replay manifest. */
export type Detection = 'sigma' | 'fallback'
/** watcher, detective, gate, bouncer, orchestrator, operator, or the analyst's name. */
export type Actor = string

/** One stored Sysmon event (schemas.log.LogOut). The raw XML stays on the server. */
export interface Log {
  id: string
  timestamp: string // ISO 8601, replay time
  host: string
  event_id: number // Sysmon EventID: 1 process create, 3 network, 10 process access, 11 file, 13 registry, ...
  process: string | null
  parent_process: string | null
  command_line: string | null
  user: string | null
  src_ip: string | null
  dst_ip: string | null
  parsed: Record<string, string> // Sysmon field names
  scenario: string | null // "T1003.001" ..., "background", null for live ingest
  alert_id: string | null
  message: string // one line, e.g. "win-dc-807  Process access: procdump.exe → lsass.exe  access 0x1fffff"
}

/** One rule (Sigma or fallback check) that fed an alert (schemas.alert.RuleHitOut). */
export interface RuleHit {
  rule_id: string | null
  rule_file: string | null
  title: string
  level: string
  status: string | null // the Sigma rule's status, e.g. "test" or "deprecated"
  detection: Detection
  techniques: string[]
  tactics: string[]
  hits: number
}

/** A Watcher alert: hits merged per host + technique (schemas.alert.AlertOut). */
export interface Alert {
  id: string
  created_at: string
  host: string
  correlation_key: string
  rule_title: string
  rule_file: string | null
  technique_id: string | null
  technique_name: string | null
  severity: Severity
  detection: Detection
  anomaly_score: number | null // Isolation Forest, 0-1
  status: AlertStatus
  first_seen: string
  last_seen: string
  event_ids: string[]
  hit_count: number
  scenario: string | null
  rule_hits: RuleHit[]
  mitre_hints: string[] // technique ids the rules point at: a hint, not a verdict
  /** Its investigation, once there is one. Not on AlertOut yet: the live API adds it in Phase 7 item 2. */
  incident_id: string | null
}

/** A technique retrieved from ChromaDB (rag.retriever.MitreMatch). */
export interface MitreMatch {
  technique_id: string
  name: string
  full_name: string
  tactics: string[]
  tactic_names: string[]
  platforms: string[]
  url: string | null
  similarity: number // cosine similarity to the evidence, 0-1
  source: 'hint' | 'semantic' | 'both'
  excerpt: string
}

/** What the LLM must return (schemas.verdict.DetectiveVerdict). */
export interface VerdictFields {
  technique_id: string | null
  technique_name: string | null
  is_malicious: boolean
  confidence: number
  reasoning: string
  suggested_action: SuggestedAction
  needs_more_context: boolean
  context_query: Record<string, unknown> | null
  agrees_with_hint: boolean
}

/** IncidentState.llm_verdict: the verdict (absent when the LLM could not give one) plus how it went. */
export type Verdict = Partial<VerdictFields> & {
  route: 'gate' | 'human' | 'context'
  reason: string | null
  provider: string
  model: string
  attempts: number
  latency_ms: number
  errors: string[]
}

export type SignalName = 'anomaly' | 'mitre' | 'llm' | 'history'
export type GateProfile = 'default' | 'sigma_precise' | 'iforest_only'

export interface GateSignal {
  value: number | null // null = not available for this incident
  weight: number // the weight actually used (the others share an unavailable signal's weight)
  contribution: number // weight × value
  detail: string
}

/** The Confidence Gate's full breakdown (schemas.gate.GateBreakdown): enough to replay the decision by hand. */
export interface GateBreakdown {
  signals: Record<SignalName, GateSignal>
  profile: GateProfile
  profile_weights: Record<SignalName, number>
  disagreement: { high: SignalName; low: SignalName; gap: number; limit: number; flagged: boolean } | null
  missing_core: SignalName[]
  confidence: number
  threshold: number
  dismiss_threshold: number
  is_malicious: boolean | null
  decision: Decision
  reason: string
}

/** An event the Watcher fetched for context (schemas.context.ContextEvent). */
export interface ContextEvent {
  kind: 'event'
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
  process_guid: string | null
  target: string | null
  alert_id: string | null
}

export interface ChainLink {
  process_guid: string | null
  process_id: string | null
  image: string | null
  command_line: string | null
  user: string | null
  timestamp: string | null // null when the process was only seen as someone's parent
  log_id: string | null
  source: 'process_create' | 'parent_fields' | 'event'
}

/** A process and its parent, grandparent, ... (schemas.context.ProcessChain). */
export interface ProcessChain {
  kind: 'process_chain'
  process_guid: string
  links: ChainLink[]
  truncated: boolean
}

export type RelatedEvent = ContextEvent | ProcessChain

/** One Detective → Watcher request (table context_requests). */
export interface ContextRequest {
  id: string
  incident_id: string
  requested_by: 'detective'
  query: Record<string, unknown> // schemas.context.ContextQuery
  result_summary: string
  created_at: string
}

export interface ProposedAction {
  type: ActionType
  target: string // IP, host, or host + ProcessGuid
  image?: string | null // kill_process: the process, and its PID from the events
  process_id?: string | null
}

/** What the Bouncer did (schemas.action.ActionOut). Always simulated unless MITIGATION_MODE=real. */
export interface Action extends ProposedAction {
  id: string
  incident_id: string
  mode: MitigationMode
  executed_by: 'bouncer' | 'analyst'
  success: boolean // false = refused (e.g. allowlisted target)
  detail: string | null
  created_at: string
}

/** confirm = "Approve, no action": the verdict is right, nothing is to be done. */
export type ApprovalDecision = 'approve' | 'confirm' | 'reject' | 'escalate'

export interface Approval {
  id: string
  incident_id: string
  analyst: string
  decision: ApprovalDecision
  comment: string | null
  created_at: string
}

/** One audit_log row: who, what, when, input summary, result. */
export interface AuditEntry {
  id: number
  incident_id: string | null
  seq: number | null
  actor: Actor
  event: string
  input_summary: string | null
  result: string | null
  details: Record<string, unknown>
  created_at: string
}

/** An investigation as listed (schemas.incident.IncidentOut). The detail view adds the evidence trail. */
export interface Incident {
  id: string
  alert_id: string
  host: string
  summary: string
  severity: Severity
  stage: Stage
  technique_id: string | null
  technique_name: string | null
  confidence: number | null
  decision: Decision | null
  status: IncidentStatus
  proposed_action: ProposedAction | null
  created_at: string
  closed_at: string | null
  reason: string | null // while it waits for a person: why
}

/** GET /incidents/{id} (Phase 7 item 2): the incident with everything the agents saw and did. */
export interface IncidentDetail extends Incident {
  alert: Alert
  verdict: Verdict | null
  mitre_matches: MitreMatch[]
  confidence_breakdown: GateBreakdown | null
  context_requests: ContextRequest[]
  related_events: RelatedEvent[]
  actions: Action[]
  approvals: Approval[]
  audit: AuditEntry[]
}
