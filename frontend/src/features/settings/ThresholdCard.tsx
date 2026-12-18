import { useState } from 'react'
import { AgentGlyph } from '@/components/agents/AgentGlyph'
import { ConfidenceRing } from '@/components/agents/ConfidenceRing'
import { Panel } from '@/components/common/Panel'
import { Slider } from '@/components/ui/slider'
import { saveError, useUpdateSettings } from './hooks'

const first = (v: number | readonly number[]) => (typeof v === 'number' ? v : v[0])

/**
 * Where the gate splits "Bouncer acts" from "ask a human". Saved when the thumb is released; the server's
 * value shows otherwise (so a failed save springs back). Lasts until the server restarts (.env is the default).
 */
export function ThresholdCard({ value }: { value: number }) {
  const update = useUpdateSettings()
  const [dragging, setDragging] = useState<number | null>(null)
  const draft = dragging ?? Math.round(value * 100)

  return (
    <Panel title="Confidence threshold" agent="gate" aside="applies to new incidents" className="self-start">
      <div className="flex items-center gap-5">
        <ConfidenceRing value={draft / 100} threshold={draft / 100} showValue={false} className="size-16" />
        <div className="min-w-0 flex-1">
          <p className="text-3xl font-semibold tracking-tight text-text">{draft}%</p>
          <Slider
            min={50}
            max={95}
            step={1}
            value={[draft]}
            onValueChange={(v) => setDragging(first(v))}
            onValueCommitted={(v) => {
              update.mutate({ confidence_threshold: first(v) / 100 })
              setDragging(null)
            }}
            aria-label="Confidence threshold"
            className="mt-3"
          />
        </div>
      </div>
      <div className="mt-4 flex flex-wrap justify-between gap-2 text-xs text-text-muted">
        <span className="inline-flex items-center gap-1.5">
          <AgentGlyph agent="analyst" className="size-4" /> below: you decide
        </span>
        <span className="inline-flex items-center gap-1.5">
          above: Bouncer acts <AgentGlyph agent="bouncer" className="size-4" />
        </span>
      </div>
      {update.isError && <p className="mt-3 text-xs text-warning">{saveError(update.error)}</p>}
    </Panel>
  )
}
