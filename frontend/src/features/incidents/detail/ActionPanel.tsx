import { AgentGlyph } from '@/components/agents/AgentGlyph'
import { Panel } from '@/components/common/Panel'
import { shortDateTime } from '@/lib/format'
import { ACTION, actionTarget } from '@/lib/incident'
import { cn } from '@/lib/utils'
import type { IncidentDetail } from '@/types'

/** What the Bouncer did (or refused), or what it wants to do. */
export function ActionPanel({ incident: i }: { incident: IncidentDetail }) {
  const done = i.actions[i.actions.length - 1]
  const shown = done ?? i.proposed_action
  if (!shown) {
    return (
      <Panel title="Action" agent="bouncer">
        <p className="text-sm text-text-muted">None needed.</p>
      </Panel>
    )
  }
  const { label, icon: Icon } = ACTION[shown.type]
  const refused = done && !done.success
  // The record of a done action has no image or PID: the proposal it came from does.
  const p = i.proposed_action
  const target = actionTarget(p && p.type === shown.type && p.target === shown.target ? p : shown)
  const aside = done ? (refused ? 'refused' : done.mode) : i.status === 'open' ? 'suggested' : 'not taken'

  return (
    <Panel title="Action" agent="bouncer" aside={aside}>
      <div className="flex items-center gap-3">
        <span className={cn('grid size-10 place-items-center rounded-xl', done && !refused ? 'bg-threat/10 text-threat' : 'bg-surface text-text-muted')}>
          <Icon className="size-5" />
        </span>
        <div className="min-w-0">
          <p className="text-sm text-text">{label}</p>
          <p className="truncate font-mono text-xs text-text-muted" title={target.title}>
            {target.label}
          </p>
        </div>
      </div>
      {done && (
        <p className="mt-4 flex items-center gap-2 text-xs text-text-muted">
          <AgentGlyph agent={done.executed_by === 'analyst' ? 'analyst' : 'bouncer'} className="size-4" />
          {refused ? done.detail : done.executed_by === 'analyst' ? 'After analyst approval' : 'Autonomous'} · {shortDateTime(done.created_at)}
        </p>
      )}
    </Panel>
  )
}
