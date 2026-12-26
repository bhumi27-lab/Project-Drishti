import { useState } from 'react'
import { AgentGlyph } from '@/components/agents/AgentGlyph'
import { Panel } from '@/components/common/Panel'
import { clockTime, elapsed } from '@/lib/format'
import { actorGlyph, describeAudit } from '@/lib/incident'
import { cn } from '@/lib/utils'
import type { AuditEntry } from '@/types'

/** One line of detail: the whole text on hover, or click to open it. */
function Detail({ text }: { text: string }) {
  const [open, setOpen] = useState(false)
  return (
    <button
      type="button"
      aria-expanded={open}
      title={text}
      onClick={() => setOpen(!open)}
      className={cn('block w-full cursor-pointer text-left text-xs text-text-muted hover:text-text', open ? 'break-words' : 'truncate')}
    >
      {text}
    </button>
  )
}

/** Every decision, in order, by whom. `since` is the alert's first event, the timeline's zero. */
export function AuditTrail({ entries, since }: { entries: AuditEntry[]; since: string }) {
  return (
    <Panel title="Audit trail" aside={entries.length}>
      <ol className="relative space-y-3 before:absolute before:top-2 before:bottom-2 before:left-[9px] before:w-px before:bg-border">
        {entries.map((e) => {
          const { title, detail } = describeAudit(e)
          return (
            <li key={e.id} className="relative grid grid-cols-[20px_1fr_auto] items-start gap-3">
              <span className="grid size-5 place-items-center rounded-full bg-card ring-1 ring-border">
                <AgentGlyph agent={actorGlyph(e.actor)} className="size-3.5" />
              </span>
              <div className="min-w-0">
                <p className="text-sm text-text">{title}</p>
                {detail && <Detail text={detail} />}
              </div>
              <time dateTime={e.created_at} title={`${elapsed(since, e.created_at)} after the alert’s first event`} className="font-mono text-[11px] text-text-muted tabular-nums">
                {clockTime(e.created_at)}
              </time>
            </li>
          )
        })}
      </ol>
    </Panel>
  )
}
