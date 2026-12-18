import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { qk } from '@/lib/queryKeys'
import type { ApprovalDecision, Incident } from '@/types'

export function useApprovals() {
  return useQuery({ queryKey: qk.approvals, queryFn: () => api.approvals() })
}

/** Still in the queue: paused for a person. After an approval that means the Bouncer refused the action. */
export const isWaiting = (i: Incident) => i.stage === 'human' && i.status === 'open'

/**
 * Approve / reject / escalate. The server resumes the paused graph before it answers, and the answer is
 * the incident afterwards: closed and gone from the queue, or still waiting with the Bouncer's reason.
 * Nothing is removed before that answer, so a failure is shown on the card that caused it.
 */
export function useDecide() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: ApprovalDecision }) => api.decide(id, { decision }),
    onSuccess: (inc) => {
      qc.setQueryData<Incident[]>(qk.approvals, (list) =>
        list && (isWaiting(inc) ? list.map((i) => (i.id === inc.id ? inc : i)) : list.filter((i) => i.id !== inc.id)),
      )
      qc.setQueryData<Incident[]>(qk.incidents(), (list) => list?.map((i) => (i.id === inc.id ? inc : i)))
    },
    onSettled: (_data, _err, { id }) => {
      for (const key of [qk.approvals, qk.stats, qk.incident(id), ['incidents'], ['alerts'], qk.actions]) {
        void qc.invalidateQueries({ queryKey: key })
      }
    },
  })
}
