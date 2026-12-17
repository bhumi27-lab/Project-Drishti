import { useState } from 'react'
import { Panel } from '@/components/common/Panel'
import { clockTime } from '@/lib/format'
import { describeRelated } from '@/lib/incident'
import type { Log, RelatedEvent } from '@/types'
import { useAlertLogs } from '../hooks'

function Lines({ logs }: { logs: Log[] }) {
  return (
    <ul className="space-y-1 font-mono text-[11px] leading-relaxed">
      {logs.map((l) => (
        <li key={l.id} className="grid grid-cols-[auto_1fr] gap-3">
          <span className="text-text-muted tabular-nums">{clockTime(l.timestamp)}</span>
          <span className="truncate text-text/85" title={l.command_line ?? l.message}>
            {l.message}
          </span>
        </li>
      ))}
    </ul>
  )
}

const PREVIEW = 6

/** The events that raised the alert, plus the process chains and context the Watcher pulled. */
export function EvidencePanel({ alertId, related }: { alertId: string; related: RelatedEvent[] }) {
  const { data } = useAlertLogs(alertId)
  const [all, setAll] = useState(false)
  const trigger = [...(data?.items ?? [])].sort((a, b) => a.timestamp.localeCompare(b.timestamp))
  const shown = all ? trigger : trigger.slice(0, PREVIEW)

  return (
    <Panel title="Evidence" agent="watcher" aside={data && `${data.total} events`}>
      {data ? <Lines logs={shown} /> : <div className="h-24 animate-pulse rounded-lg bg-card/60" />}
      {trigger.length > PREVIEW && (
        <button type="button" onClick={() => setAll((v) => !v)} className="mt-2 text-xs text-primary hover:underline">
          {all ? 'Show less' : `Show all ${trigger.length}`}
        </button>
      )}
      {related.length > 0 && (
        <div className="mt-5 border-t border-border/60 pt-4">
          <p className="mb-2 text-xs text-text-muted">Context</p>
          <ul className="space-y-1 font-mono text-[11px] leading-relaxed text-text/85">
            {related.map((r) => (
              <li key={r.kind === 'process_chain' ? `chain-${r.process_guid}` : r.id} className="truncate">
                {describeRelated(r)}
              </li>
            ))}
          </ul>
        </div>
      )}
    </Panel>
  )
}
