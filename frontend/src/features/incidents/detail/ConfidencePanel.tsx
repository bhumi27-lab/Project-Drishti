import { Info } from 'lucide-react'
import { Meter } from '@/components/common/Meter'
import { Panel } from '@/components/common/Panel'
import { formatPct, formatScore } from '@/lib/format'
import { SIGNAL_LABEL } from '@/lib/incident'
import { cn } from '@/lib/utils'
import type { GateBreakdown, SignalName } from '@/types'

const SIGNALS: SignalName[] = ['anomaly', 'mitre', 'llm', 'history']

const ANOMALY_HELP = 'The higher of the Sigma rule level score and the Isolation Forest (IF) score.'

/** Which evidence moved the gate, by how much (weight actually used × value), and why it decided as it did. */
export function ConfidencePanel({ breakdown: b }: { breakdown: GateBreakdown }) {
  // Colour and mark by the gate's decision and threshold at the time, not by today's setting.
  const tone = b.decision === 'auto' ? 'text-success' : b.decision === 'dismiss' ? 'text-text-muted' : 'text-warning'
  return (
    <Panel title="Confidence" agent="gate" aside={`threshold ${formatPct(b.threshold)}`}>
      <ul className="space-y-3">
        {SIGNALS.map((n) => {
          const s = b.signals[n]
          const off = s.value === null
          return (
            <li key={n} className={cn('grid grid-cols-[1fr_auto] gap-x-3 gap-y-1.5 text-sm', off && 'opacity-45')} title={s.detail}>
              <span className="text-text">
                {SIGNAL_LABEL[n]}{' '}
                {n === 'anomaly' && (
                  <span tabIndex={0} role="img" aria-label={`${ANOMALY_HELP} Here: ${s.detail}.`} title={`${ANOMALY_HELP}\nHere: ${s.detail}`} className="cursor-help">
                    <Info aria-hidden className="mr-1 inline size-3 text-text-muted" />
                  </span>
                )}
                <span className="text-xs text-text-muted tabular-nums">
                  {s.value !== null && `${s.value.toFixed(2)} `}×{s.weight.toFixed(2)}
                </span>
              </span>
              <span className="text-xs text-text-muted tabular-nums">{off ? 'n/a' : `+${s.contribution.toFixed(2)}`}</span>
              <Meter value={s.value ?? 0} className="col-span-2" />
            </li>
          )
        })}
      </ul>
      <div className="mt-5 border-t border-border/60 pt-4">
        <div className="mb-2 flex items-baseline justify-between text-sm">
          <span className="text-text">Total</span>
          <span className={cn('font-medium tabular-nums', tone)}>
            {formatScore(b.confidence)} · {formatPct(b.confidence)}
          </span>
        </div>
        <Meter value={b.confidence} mark={b.threshold} />
        <p className="mt-3 text-xs text-text-muted">{b.reason}</p>
      </div>
    </Panel>
  )
}
