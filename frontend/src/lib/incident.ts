import { Ban, OctagonX, Unplug, type LucideIcon } from 'lucide-react'
import type { GlyphAgent } from '@/components/agents/AgentGlyph'
import type { ActionType, Actor, AuditEntry, Decision, Incident, ProposedAction, RelatedEvent, SignalName } from '@/types'
import { EVENT_NAME, baseName, shortHost } from './sysmon'

/** The character currently holding the incident, or the one that closed it. */
export function handlerOf(i: Pick<Incident, 'stage' | 'decision' | 'status'>): GlyphAgent {
  if (i.stage === 'human') return 'analyst'
  if (i.stage !== 'closed') return i.stage
  if (i.status === 'blocked') return 'bouncer'
  if (i.decision === 'human') return 'analyst'
  return 'gate'
}

export const HANDLER_LABEL: Record<GlyphAgent, string> = {
  watcher: 'Watcher',
  detective: 'Detective',
  gate: 'Confidence Gate',
  bouncer: 'Bouncer',
  analyst: 'Analyst',
}

export function techniqueLabel(i: Pick<Incident, 'technique_name'>): string {
  return i.technique_name ?? 'Unclassified'
}

export const ACTION: Record<ActionType, { label: string; icon: LucideIcon }> = {
  block_ip: { label: 'Block IP', icon: Ban },
  kill_process: { label: 'Kill process', icon: OctagonX },
  isolate_host: { label: 'Isolate host', icon: Unplug },
}

/** What an action is aimed at, as a person reads it. `title` keeps the full identifier for a tooltip. */
export function actionTarget(a: ProposedAction): { label: string; title: string } {
  const [host, guid] = a.target.split(' ')
  if (a.type !== 'kill_process' || !guid) return { label: a.target, title: a.target }
  const process = [baseName(a.image), a.process_id && `PID ${a.process_id}`].filter(Boolean).join(' · ')
  return { label: `${process || 'unnamed process'} · ${shortHost(host)}`, title: `ProcessGuid ${guid} on ${host}` }
}

/** The gate's decision as a colour: green = Bouncer acted, amber = a human decides. */
export const DECISION_COLOR: Record<Decision, string> = {
  auto: 'var(--success)',
  human: 'var(--warning)',
  dismiss: 'var(--text-muted)',
}

export const SIGNAL_LABEL: Record<SignalName, string> = {
  anomaly: 'Anomaly',
  mitre: 'MITRE match',
  llm: 'LLM verdict',
  history: 'History',
}

const AGENTS = new Set(['watcher', 'detective', 'gate', 'bouncer'])

/** Agents draw as themselves; the orchestrator as the gate; everyone else is a person. */
export const actorGlyph = (a: Actor): GlyphAgent => (AGENTS.has(a) ? (a as GlyphAgent) : a === 'orchestrator' ? 'gate' : 'analyst')

const EVENT_LABEL: Record<string, string> = {
  queued: 'Queued',
  alert_opened: 'Opened the alert',
  mitre_retrieved: 'Matched MITRE ATT&CK',
  retrieval_failed: 'MITRE lookup failed',
  retrieval_skipped: 'Skipped MITRE lookup',
  verdict: 'Gave a verdict',
  invalid_output: 'Unusable LLM reply',
  llm_unavailable: 'LLM unavailable',
  llm_failed: 'LLM failed',
  routed_to_human: 'Handed to a person',
  context_fetched: 'Fetched context',
  context_invalid: 'Invalid context request',
  context_refused: 'Refused context request',
  gate_decision: 'Scored confidence',
  action_planned: 'Planned an action',
  no_action_planned: 'No action to plan',
  action_executed: 'Executed action',
  action_refused: 'Refused action',
  no_action: 'Nothing to execute',
  dismissed: 'Dismissed',
  awaiting_review: 'Asked an analyst',
  reviewed: 'Reviewed',
  run_failed: 'Run failed',
}

/** One readable line per audit entry: the event, then its result (or input). */
export function describeAudit(e: AuditEntry): { title: string; detail?: string } {
  const title = e.event === 'reviewed' ? `${e.actor}: ${e.input_summary ?? 'reviewed'}` : (EVENT_LABEL[e.event] ?? e.event)
  return { title, detail: (e.result ?? e.input_summary) || undefined }
}

/** One line for a related event or a process chain. */
export function describeRelated(r: RelatedEvent): string {
  if (r.kind === 'process_chain') return r.links.map((l) => baseName(l.image) || '?').join(' ← ') + (r.truncated ? ' ← …' : '')
  const what = [baseName(r.process), r.target && `→ ${baseName(r.target)}`].filter(Boolean).join(' ')
  return `${EVENT_NAME[r.event_id] ?? `Event ${r.event_id}`}: ${what}`
}
