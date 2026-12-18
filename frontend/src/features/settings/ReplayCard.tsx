import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Play, Square } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Panel } from '@/components/common/Panel'
import { Segmented } from '@/components/common/Segmented'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { api } from '@/lib/api'
import { qk } from '@/lib/queryKeys'
import { formatCount } from '@/lib/format'
import type { ReplayStatus, ScenarioId } from '@/types'
import { saveError } from './hooks'

type Speed = '1' | '10'

function loopLine(s: ReplayStatus | undefined): string {
  if (!s) return '…'
  if (s.state === 'failed') return `Stopped: ${s.error ?? 'failed'}.`
  if (!s.running) return 'Stopped.'
  return `Running at ${s.speed ?? 1}× · ${formatCount(s.events_played)} events · ${s.attacks_played} attacks`
}

/** The background loop (normal activity with attacks mixed in): start / stop at a speed (POST /replay/start, /replay/stop). */
function LoopControls() {
  const qc = useQueryClient()
  const status = useQuery({
    queryKey: qk.replayStatus,
    queryFn: () => api.replayStatus(),
    refetchInterval: (q) => (q.state.data?.running ? 3000 : false),
  })
  const [speed, setSpeed] = useState<Speed>('1')
  const toggle = useMutation({
    mutationFn: (start: boolean) => (start ? api.replayStart({ speed: Number(speed) }) : api.replayStop()),
    onSuccess: (s) => qc.setQueryData(qk.replayStatus, s),
    onSettled: () => void qc.invalidateQueries({ queryKey: qk.replayStatus }),
  })
  const running = status.data?.running ?? false

  return (
    <div className="mb-5 border-b border-border/60 pb-5">
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs text-text-muted">Background</p>
        <div className="flex items-center gap-2">
          {!running && (
            <Segmented<Speed>
              label="Replay speed"
              value={speed}
              onChange={setSpeed}
              options={[
                { value: '1', label: '1×' },
                { value: '10', label: '10×' },
              ]}
            />
          )}
          <Button variant="outline" className="h-9 px-3" disabled={!status.data || toggle.isPending} onClick={() => toggle.mutate(!running)}>
            {running ? <Square data-icon="inline-start" /> : <Play data-icon="inline-start" />}
            {running ? 'Stop' : 'Start'}
          </Button>
        </div>
      </div>
      <p className="mt-2 text-xs text-text-muted tabular-nums">
        {status.isError ? "Can't reach the API." : toggle.isError ? saveError(toggle.error) : loopLine(status.data)}
      </p>
    </div>
  )
}

/** Replay a recorded attack (the mocks play the same events offline). Events stream into Logs and Alerts. */
export function ReplayCard() {
  const { data: scenarios, isError } = useQuery({ queryKey: qk.replayScenarios, queryFn: () => api.replayScenarios() })
  const [picked, setPicked] = useState<ScenarioId | null>(null)
  const run = useMutation({ mutationFn: (s: ScenarioId) => api.runScenario(s) })

  const scenario = picked ?? scenarios?.[0]?.scenario ?? null
  const items = Object.fromEntries((scenarios ?? []).map((s) => [s.scenario, `${s.scenario} · ${s.name}`]))

  return (
    <Panel title="Replay" agent="watcher">
      <LoopControls />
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
