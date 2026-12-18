import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { statusOf } from '@/lib/errors'
import { qk } from '@/lib/queryKeys'
import type { Settings, SettingsUpdate } from '@/types'

export function useSettings() {
  return useQuery({ queryKey: qk.settings, queryFn: () => api.settings() })
}

/** Optimistic: the UI (and the Topbar chips) change at once, and roll back if the save fails. */
export function useUpdateSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (patch: SettingsUpdate) => api.updateSettings(patch),
    onMutate: async (patch) => {
      await qc.cancelQueries({ queryKey: qk.settings })
      const prev = qc.getQueryData<Settings>(qk.settings)
      if (prev) qc.setQueryData<Settings>(qk.settings, { ...prev, ...patch })
      return { prev }
    },
    onError: (_err, _patch, ctx) => {
      if (ctx?.prev) qc.setQueryData(qk.settings, ctx.prev)
    },
    onSuccess: (saved) => qc.setQueryData(qk.settings, saved),
  })
}

/** One short line for a failed save. */
export function saveError(err: unknown): string {
  return statusOf(err) === 0 ? "Can't reach the backend." : `Not saved: ${err instanceof Error ? err.message : 'unknown error'}.`
}
