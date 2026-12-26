// The Confidence Gate's score(), as backend/app/agents/confidence_gate.py does it, with the default
// config (backend/app/core/config.py). Mocks only: the real gate runs on the server.
import type { Alert, Decision, GateBreakdown, GateProfile, GateSignal, SignalName } from '@/types'

const SIGNALS: SignalName[] = ['anomaly', 'mitre', 'llm', 'history']
const CORE: SignalName[] = ['anomaly', 'mitre', 'llm']
const WEIGHTS: Record<GateProfile, Record<SignalName, number>> = {
  default: { anomaly: 0.3, mitre: 0.3, llm: 0.3, history: 0.1 },
  sigma_precise: { anomaly: 0.2, mitre: 0.4, llm: 0.3, history: 0.1 },
  iforest_only: { anomaly: 0.35, mitre: 0.15, llm: 0.4, history: 0.1 },
}
const SIGMA_LEVEL: Record<string, number> = { low: 0.4, medium: 0.6, high: 0.85, critical: 0.95 }
const DISMISS_THRESHOLD = 0.4
const MAX_DISAGREEMENT = 0.5

type Reading = [value: number | null, detail: string]

export interface GateInput {
  alert: Pick<Alert, 'rule_hits' | 'anomaly_score'>
  mitreBest: { technique_id: string; similarity: number } | null
  verdict: { is_malicious: boolean; confidence: number } | null
  history: { confirmed: number; cleared: number } // analyst-reviewed incidents on this host, last 30 days
  threshold: number
}

const round4 = (n: number) => Math.round(n * 10_000) / 10_000
const pct = (n: number) => n.toFixed(2)

function anomaly(alert: GateInput['alert']): Reading {
  const rules = alert.rule_hits.filter((h) => h.level in SIGMA_LEVEL).sort((a, b) => SIGMA_LEVEL[b.level] - SIGMA_LEVEL[a.level])
  const rule = rules[0] ? SIGMA_LEVEL[rules[0].level] : null
  const forest = alert.anomaly_score
  if (rule === null && forest === null) return [null, 'no rule level and no Isolation Forest score']
  const rulePart = rules[0] ? `${rules[0].detection} rule, level ${rules[0].level} = ${pct(SIGMA_LEVEL[rules[0].level])}` : 'no rule level'
  return [Math.max(rule ?? 0, forest ?? 0), `${rulePart}; ${forest === null ? 'no IF score' : `IF score = ${pct(forest)}`}`]
}

function profileOf(alert: GateInput['alert']): GateProfile {
  if (alert.rule_hits.some((h) => h.detection === 'sigma' && (h.level === 'high' || h.level === 'critical') && h.status && !['deprecated', 'unsupported'].includes(h.status))) {
    return 'sigma_precise'
  }
  if (alert.rule_hits.length === 0 && alert.anomaly_score !== null) return 'iforest_only'
  return 'default'
}

function route(confidence: number | null, malicious: boolean | null, gap: GateBreakdown['disagreement'], missing: SignalName[], high: number): [Decision, string] {
  if (malicious === null) return ['human', 'the Detective gave no verdict']
  if (missing.length) return ['human', `core evidence is missing (${missing.join(', ')}), so the gate does not decide alone`]
  if (confidence === null) return ['human', 'no available signal carries any weight']
  if (gap?.flagged) {
    return ['human', `the signals disagree: ${gap.high} is ${pct(gap.gap)} above ${gap.low} (limit ${pct(gap.limit)}), so the ${pct(confidence)} is not trusted`]
  }
  if (confidence >= high) {
    return malicious ? ['auto', `malicious and ${pct(confidence)} reaches the ${pct(high)} threshold`] : ['human', `${pct(confidence)} reaches the ${pct(high)} threshold but the Detective says benign`]
  }
  if (confidence < DISMISS_THRESHOLD) {
    return malicious ? ['human', `${pct(confidence)} is below ${pct(DISMISS_THRESHOLD)} but the Detective says malicious`] : ['dismiss', `benign and ${pct(confidence)} is below ${pct(DISMISS_THRESHOLD)}`]
  }
  return ['human', `${pct(confidence)} is between ${pct(DISMISS_THRESHOLD)} and ${pct(high)}`]
}

export function score(input: GateInput): GateBreakdown {
  const { alert, mitreBest, verdict, history, threshold } = input
  const n = history.confirmed + history.cleared
  const readings: Record<SignalName, Reading> = {
    anomaly: anomaly(alert),
    mitre: mitreBest ? [mitreBest.similarity, `best match ${mitreBest.technique_id}`] : [null, 'no MITRE matches'],
    llm: verdict
      ? [verdict.is_malicious ? verdict.confidence : 1 - verdict.confidence, `${verdict.is_malicious ? 'malicious' : 'benign'}, confidence ${pct(verdict.confidence)}`]
      : [null, 'no verdict'],
    history: n ? [(history.confirmed + 1) / (n + 2), `${history.confirmed} confirmed, ${history.cleared} cleared by analysts`] : [null, 'no reviewed incident on this host yet'],
  }
  const available = SIGNALS.filter((s) => readings[s][0] !== null)
  const profile = profileOf(alert)
  const weights = WEIGHTS[profile]
  const total = available.reduce((sum, s) => sum + weights[s], 0)
  const used = Object.fromEntries(SIGNALS.map((s) => [s, available.includes(s) && total > 0 ? weights[s] / total : 0])) as Record<SignalName, number>

  let disagreement: GateBreakdown['disagreement'] = null
  if (available.length >= 2) {
    const value = (s: SignalName) => readings[s][0] as number
    const hi = available.reduce((a, b) => (value(b) > value(a) ? b : a))
    const lo = available.reduce((a, b) => (value(b) < value(a) ? b : a))
    const gap = round4(value(hi) - value(lo))
    disagreement = { high: hi, low: lo, gap, limit: MAX_DISAGREEMENT, flagged: gap > MAX_DISAGREEMENT }
  }
  const missing = CORE.filter((s) => !available.includes(s))
  const signals = Object.fromEntries(
    SIGNALS.map((s): [SignalName, GateSignal] => {
      const [value, detail] = readings[s]
      return [s, { value: value === null ? null : round4(value), weight: round4(used[s]), contribution: round4(used[s] * (value ?? 0)), detail }]
    }),
  ) as Record<SignalName, GateSignal>
  const confidence = round4(Math.min(1, available.reduce((sum, s) => sum + used[s] * (readings[s][0] as number), 0)))
  const anyWeight = available.some((s) => used[s] > 0)
  const [decision, reason] = route(anyWeight ? confidence : null, verdict?.is_malicious ?? null, disagreement, missing, threshold)
  return {
    signals,
    profile,
    profile_weights: weights,
    disagreement,
    missing_core: missing,
    confidence,
    threshold,
    dismiss_threshold: DISMISS_THRESHOLD,
    is_malicious: verdict?.is_malicious ?? null,
    decision,
    reason,
  }
}
