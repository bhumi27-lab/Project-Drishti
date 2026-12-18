import { useEffect, useRef, useState } from 'react'
import { useLiveEvent } from '@/lib/live'
import type { AgentId, Stage } from '@/types'

/** How long an agent stays lit after an incident reaches it, so even an instant step is seen. */
export const LINGER_MS = 1500

/** The strip has four agents; a person's review shows under the gate, and `closed` lights nothing. */
export const AGENT_OF: Record<Stage, AgentId | null> = {
  watcher: 'watcher',
  detective: 'detective',
  gate: 'gate',
  bouncer: 'bouncer',
  human: 'gate',
  closed: null,
}

/**
 * Agents an incident reached in the last LINGER_MS, from live `stage_change` events. Stats say who
 * holds an incident when they were fetched; this covers the steps that finish before a refetch does.
 */
export function useStageFlash(): ReadonlySet<AgentId> {
  const [lit, setLit] = useState<ReadonlySet<AgentId>>(() => new Set())
  const timers = useRef(new Map<AgentId, number>())

  useEffect(() => {
    const pending = timers.current
    return () => {
      for (const t of pending.values()) clearTimeout(t)
    }
  }, [])

  useLiveEvent((e) => {
    if (e.type !== 'stage_change') return
    const agent = AGENT_OF[e.data.to]
    if (!agent) return
    clearTimeout(timers.current.get(agent))
    timers.current.set(
      agent,
      window.setTimeout(() => {
        timers.current.delete(agent)
        setLit((s) => {
          const next = new Set(s)
          next.delete(agent)
          return next
        })
      }, LINGER_MS),
    )
    setLit((s) => (s.has(agent) ? s : new Set(s).add(agent)))
  })

  return lit
}
