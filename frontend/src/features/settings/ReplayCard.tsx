import { useMutation, useQuery } from '@tanstack/react-query'
import { Play } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Panel } from '@/components/common/Panel'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { api } from '@/lib/api'
import { qk } from '@/lib/queryKeys'
import type { ScenarioId } from '@/types'

/** Replay a recorded attack (the mocks play the same events offline). Events stream into Logs and Alerts. */
export function ReplayCard() {
  const { data: scenarios, isError } = useQuery({ queryKey: qk.replayScenarios, queryFn: () => api.replayScenarios() })
  const [picked, setPicked] = useState<ScenarioId | null>(null)
  const run = useMutation({ mutationFn: (s: ScenarioId) => api.runScenario(s) })

  const scenario = picked ?? scenarios?.[0]?.scenario ?? null
  const items = Object.fromEntries((scenarios ?? []).map((s) => [s.scenario, `${s.scenario} · ${s.name}`]))

  return (
    <Panel title="Replay" agent="watcher">
      <p className="mb-1.5 text-xs text-text-muted">Scenario</p>
      <div className="flex gap-2">
        <Select items={items} value={scenario} onValueChange={(v) => v && setPicked(v as ScenarioId)}>
          <SelectTrigger className="h-9 min-w-0 flex-1">
            <SelectValue />
          </SelectTrigger>
          <SelectContent className="border border-border bg-surface">
            {(scenarios ?? []).map((s) => (
              <SelectItem key={s.scenario} value={s.scenario}>
                {items[s.scenario]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button variant="outline" className="h-9 px-3" disabled={!scenario || run.isPending} onClick={() => scenario && run.mutate(scenario)}>
          <Play data-icon="inline-start" /> Run scenario
        </Button>
      </div>
      <p className="mt-3 text-xs text-text-muted">
        {isError || run.isError ? (
          "Can't reach the API."
        ) : run.data ? (
          <>
            Replaying {run.data.events} events on {run.data.host} for about {Math.round(run.data.duration_seconds)} s. Watch{' '}
            <Link to="/logs" className="text-primary hover:underline">
              Logs
            </Link>{' '}
            and{' '}
            <Link to="/alerts" className="text-primary hover:underline">
              Alerts
            </Link>
            .
          </>
        ) : (
          'Replays a recorded attack through the Watcher.'
        )}
      </p>
    </Panel>
  )
}
