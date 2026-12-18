import { useQueryClient, type QueryKey } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { useLiveEvent } from '@/lib/live'
import { qk } from '@/lib/queryKeys'
import type { Incident, Stats } from '@/types'

/** Stats are refetched at most this often while events stream in (a burst would keep cancelling the fetch). */
export const STATS_REFRESH_MS = 400

const upsert = (list: Incident[], inc: Incident) =>
  list.some((i) => i.id === inc.id) ? list.map((i) => (i.id === inc.id ? inc : i)) : [inc, ...list]

/**
 * Keeps the TanStack Query cache in step with live events: the incident list is patched in place
 * (so the feed moves at once), everything derived is refetched.
 */
export function useLiveCache() {
  const qc = useQueryClient()
  const refresh = (...keys: QueryKey[]) => {
    for (const queryKey of keys) void qc.invalidateQueries({ queryKey })
  }
  const statsTimer = useRef(0)
  const refreshStats = () => {
    if (statsTimer.current) return // one refetch is already due: it will see this change too
    statsTimer.current = window.setTimeout(() => {
      statsTimer.current = 0
      refresh(qk.stats)
    }, STATS_REFRESH_MS)
  }
  useEffect(() => () => clearTimeout(statsTimer.current), [])

  useLiveEvent((e) => {
    switch (e.type) {
      case 'log':
        qc.setQueryData<Stats>(qk.stats, (s) => s && { ...s, logs_processed: s.logs_processed + 1 })
        break
      case 'alert':
        refresh(['alerts'])
        refreshStats() // the Watcher's count
        break
      case 'stage_change':
        qc.setQueryData<Incident[]>(qk.incidents(), (list) => list && upsert(list, e.data.incident))
        refreshStats()
        refresh(qk.incident(e.data.incident.id))
        if (e.data.from === null) refresh(['alerts']) // the alert now links to its investigation
        break
      case 'approval_needed':
      case 'incident_closed':
        qc.setQueryData<Incident[]>(qk.incidents(), (list) => list && upsert(list, e.data))
        refreshStats()
        refresh(qk.incident(e.data.id), qk.approvals, qk.actions, ['alerts'])
        break
    }
  })
}
