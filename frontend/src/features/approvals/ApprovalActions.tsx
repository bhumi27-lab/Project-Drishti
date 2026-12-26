import { ArrowUpRight, Check, CheckCheck, Loader2, X, type LucideIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { statusOf } from '@/lib/errors'
import { cn } from '@/lib/utils'
import type { ApprovalDecision } from '@/types'
import { isWaiting, useDecide } from './hooks'

const BUTTONS: { decision: ApprovalDecision; label: string; icon: LucideIcon; variant: 'default' | 'outline' | 'ghost'; className?: string }[] = [
  { decision: 'approve', label: 'Approve', icon: Check, variant: 'default' },
  { decision: 'confirm', label: 'Approve, no action', icon: CheckCheck, variant: 'outline' },
  { decision: 'reject', label: 'Reject', icon: X, variant: 'outline' },
  { decision: 'escalate', label: 'Escalate', icon: ArrowUpRight, variant: 'ghost', className: 'text-text-muted' },
]

function failure(err: unknown): string {
  switch (statusOf(err)) {
    case 409:
      return 'Already handled, or still running.'
    case 404:
      return 'This incident no longer exists.'
    case 0:
      return "Can't reach the backend."
    default:
      return "Couldn't save. Try again."
  }
}

/**
 * Approve / Reject / Escalate for one pending incident. Used on Approvals and on the Investigation page.
 * "Approve, no action" is offered when there is an action to leave out: without one, Approve does nothing either.
 */
export function ApprovalActions({ incidentId, hasAction, className }: { incidentId: string; hasAction: boolean; className?: string }) {
  const decide = useDecide()
  const chosen = decide.isPending ? decide.variables.decision : null
  const refused = decide.isSuccess && isWaiting(decide.data)
  const note = decide.isError ? failure(decide.error) : refused ? 'The Bouncer refused the action.' : null

  return (
    <div className={cn('flex flex-wrap gap-2', className)}>
      {BUTTONS.filter((b) => hasAction || b.decision !== 'confirm').map(({ decision, label, icon: Icon, variant, className: extra }) => (
        <Button
          key={decision}
          variant={variant}
          onClick={() => decide.mutate({ id: incidentId, decision })}
          disabled={decide.isPending}
          className={cn('h-9 px-3', extra)}
        >
          {chosen === decision ? (
            <Loader2 data-icon="inline-start" className="animate-spin motion-reduce:animate-none" />
          ) : (
            <Icon data-icon="inline-start" />
          )}
          {label}
        </Button>
      ))}
      {note && (
        <p role="status" className="w-full text-xs text-warning">
          {note}
        </p>
      )}
    </div>
  )
}
