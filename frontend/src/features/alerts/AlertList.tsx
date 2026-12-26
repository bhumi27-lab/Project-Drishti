import { ArrowRight } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { Meter } from '@/components/common/Meter'
import { SeverityDot } from '@/components/common/SeverityDot'
import { timeAgo } from '@/lib/format'
import { shortHost } from '@/lib/sysmon'
import { cn } from '@/lib/utils'
import type { Alert, AlertStatus } from '@/types'

const STATUS: Record<AlertStatus, { label: string; tone: string }> = {
  new: { label: 'new', tone: 'text-primary' },
  investigating: { label: 'investigating', tone: 'text-text' },
  awaiting_approval: { label: 'awaiting approval', tone: 'text-warning' },
  closed: { label: 'closed', tone: 'text-text-muted' },
}

const shortId = (id: string) => (id.length > 12 ? id.slice(0, 8) : id)

/** Watcher alerts. A table from md up, stacked rows below. Each row opens its incident. */
export function AlertList({ alerts, now }: { alerts: Alert[]; now: number }) {
  const navigate = useNavigate()
  const open = (a: Alert) => a.incident_id && navigate(`/investigations/${a.incident_id}`)

  return (
    <div className="overflow-hidden rounded-2xl border border-border/70 bg-card/40">
      <table className="w-full text-sm">
        <thead className="hidden border-b border-border/60 text-left text-xs text-text-muted md:table-header-group">
          <tr>
            <th className="py-3 pr-3 pl-5 font-normal">Host</th>
            <th className="px-3 font-normal">Rules</th>
            <th className="w-36 px-3 font-normal" title="Isolation Forest score. The gate’s anomaly signal also counts the Sigma rule level.">
              IF score
            </th>
            <th className="px-3 font-normal">Status</th>
            <th className="pr-5 pl-3 text-right font-normal">Time</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {alerts.map((a) => (
            <tr
              key={a.id}
              onClick={() => open(a)}
              onKeyDown={(e) => e.key === 'Enter' && open(a)}
              tabIndex={0}
              className={cn('grid grid-cols-[auto_1fr_auto] items-center gap-x-3 gap-y-1 px-5 py-3 transition-colors outline-none hover:bg-card/70 focus-visible:bg-card/70 md:table-row md:p-0', a.incident_id && 'cursor-pointer')}
            >
              <td className="md:py-3 md:pr-3 md:pl-5">
                <span className="flex items-center gap-3">
                  <SeverityDot severity={a.severity} />
                  <span className="hidden md:block">
                    <span className="block font-mono text-xs text-text" title={a.host}>{shortHost(a.host)}</span>
                    <span className="block text-[11px] text-text-muted">
                      {a.technique_id ?? a.correlation_key} · {shortId(a.id)}
                    </span>
                  </span>
                </span>
              </td>
              <td className="min-w-0 md:px-3">
                <span className="block font-mono text-xs text-text md:hidden">{shortHost(a.host)}</span>
                <span className="block truncate text-xs text-text-muted md:text-sm md:text-text">
                  {(a.rule_hits.length ? a.rule_hits.map((h) => h.title) : [a.rule_title]).join(' · ')}
                  {a.detection === 'fallback' && (
                    <span className="ml-2 rounded-full border border-border px-1.5 py-px align-middle text-[10px] text-text-muted">fallback</span>
                  )}
                </span>
              </td>
              <td className="hidden md:table-cell md:px-3">
                {a.anomaly_score === null ? (
                  <span className="text-xs text-text-muted">–</span>
                ) : (
                  <span className="flex items-center gap-2">
                    <Meter value={a.anomaly_score} />
                    <span className="w-8 text-right text-xs text-text-muted tabular-nums">{a.anomaly_score.toFixed(2)}</span>
                  </span>
                )}
              </td>
              <td className={cn('hidden text-xs whitespace-nowrap md:table-cell md:px-3', STATUS[a.status].tone)}>{STATUS[a.status].label}</td>
              <td className="text-right text-xs text-text-muted md:pr-5 md:pl-3">
                <span className="inline-flex items-center gap-2 tabular-nums">
                  {timeAgo(a.created_at, now)}
                  <ArrowRight className="hidden size-3.5 md:block" />
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
