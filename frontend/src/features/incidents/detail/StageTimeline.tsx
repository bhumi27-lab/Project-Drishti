import { RotateCcw } from 'lucide-react'
import { Fragment } from 'react'
import { AgentGlyph, type GlyphAgent } from '@/components/agents/AgentGlyph'
import { clockTime, elapsed, formatPct } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { IncidentDetail } from '@/types'

type StepState = 'done' | 'current' | 'upcoming' | 'skipped'
interface Step {
  agent: GlyphAgent
  label: string
  state: StepState
  from?: string // when it started and finished, both as the audit trail records them
  to?: string
  note?: string
}

/** Each agent starts when the one before it finished; it finishes at its last audit entry. */
function stepsOf(i: IncidentDetail): Step[] {
  const last = (actor: string) => i.audit.findLast((a) => a.actor === actor)?.created_at
  const scored = i.confidence_breakdown !== null
  const watched = i.audit.find((a) => a.actor === 'watcher' && a.event === 'alert_opened')?.created_at
  const detected = i.stage === 'watcher' || i.stage === 'detective' ? undefined : last('detective')
  const gated = i.decision ? (last('gate') ?? detected) : undefined

  const steps: Step[] = [
    { agent: 'watcher', label: 'Watcher', state: 'done', from: i.alert.first_seen, to: watched },
    { agent: 'detective', label: 'Detective', state: detected ? 'done' : 'current', from: watched, to: detected },
    {
      agent: 'gate',
      label: 'Gate',
      state: scored ? 'done' : i.decision ? 'skipped' : 'upcoming', // no verdict: it went to a person unscored
      from: scored ? detected : undefined,
      to: scored ? gated : undefined,
      note: i.confidence !== null ? formatPct(i.confidence) : undefined,
    },
  ]

  let ready = gated // when the Bouncer could start
  if (i.decision === 'human') {
    const review = i.audit.findLast((a) => a.event === 'reviewed')
    const a = i.approvals.at(-1)
    const waiting = i.stage === 'human' && i.status === 'open'
    ready = waiting ? undefined : review?.created_at
    steps.push({
      agent: 'analyst',
      label: 'Analyst',
      state: waiting ? 'current' : 'done',
      from: i.audit.find((e) => e.event === 'awaiting_review')?.created_at,
      to: ready,
      note: waiting ? 'waiting' : a && `${a.analyst} · ${a.decision === 'confirm' ? 'approve, no action' : a.decision}`,
    })
  }
  if (i.decision === 'dismiss') {
    steps[2].note = `${steps[2].note} · dismissed`
  } else {
    const acted = i.actions.some((a) => a.success)
    const closedWithout = i.stage === 'closed' && !acted
    steps.push({
      agent: 'bouncer',
      label: 'Bouncer',
      state: acted ? 'done' : closedWithout ? 'skipped' : i.stage === 'bouncer' ? 'current' : 'upcoming',
      from: acted ? ready : undefined,
      to: acted ? last('bouncer') : undefined,
    })
  }
  return steps
}

/** "+2s → +37s" after the alert's first event, with the two clock times on hover. */
function Span({ step: s, base }: { step: Step; base: string }) {
  if (!s.from) return <span className="text-[11px] text-text-muted">{s.state === 'skipped' ? 'skipped' : '·'}</span>
  return (
    <span className="text-[11px] whitespace-nowrap text-text-muted tabular-nums" title={`${clockTime(s.from)} → ${s.to ? clockTime(s.to) : 'now'}`}>
      {elapsed(base, s.from)} → {s.to ? elapsed(base, s.to) : '…'}
    </span>
  )
}

/** Watcher → Detective → Gate → (Analyst) → Bouncer: when each started and finished, from the alert's first event. */
export function StageTimeline({ incident }: { incident: IncidentDetail }) {
  const steps = stepsOf(incident)
  const base = incident.alert.first_seen
  const loops = incident.context_requests.length

  return (
    <section aria-label="Stages" className="overflow-x-auto rounded-2xl border border-border/70 bg-card/40 px-5 py-5">
      <ol className="flex min-w-max items-start">
        {steps.map((s, k) => (
          <Fragment key={s.agent}>
            {k > 0 && (
              <li aria-hidden className="relative mt-6 h-px w-4 flex-1 bg-border sm:w-16">
                {s.agent === 'detective' && loops > 0 && (
                  <span
                    className="absolute -top-7 left-1/2 inline-flex -translate-x-1/2 items-center gap-1 text-[11px] whitespace-nowrap text-primary"
                    title="Detective asked Watcher for more context"
                  >
                    <RotateCcw className="size-3" /> {loops}
                  </span>
                )}
              </li>
            )}
            <li className={cn('flex w-24 flex-col items-center text-center sm:w-28', s.state === 'skipped' && 'opacity-35')}>
              <span
                className={cn(
                  'relative grid size-12 place-items-center rounded-2xl bg-surface ring-1',
                  s.state === 'current' ? 'ring-warning/60' : s.state === 'done' ? 'ring-primary/50' : 'ring-border',
                )}
              >
                {s.state === 'current' && <span className="absolute inset-0 animate-ping rounded-2xl ring-1 ring-warning/40 motion-reduce:hidden" />}
                <AgentGlyph agent={s.agent} active={s.state === 'current'} className={cn('size-7', s.state === 'upcoming' && 'opacity-40')} />
              </span>
              <span className="mt-2 text-xs text-text">{s.label}</span>
              <Span step={s} base={base} />
              {s.note && <span className="mt-0.5 text-[11px] text-text-muted">{s.note}</span>}
            </li>
          </Fragment>
        ))}
      </ol>
      <p className="mt-3 text-[11px] text-text-muted">Start → finish, from the alert’s first event.</p>
    </section>
  )
}
