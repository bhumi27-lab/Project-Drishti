import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2, RotateCcw, TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import { Panel } from '@/components/common/Panel'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { api } from '@/lib/api'
import { statusOf } from '@/lib/errors'
import { formatCount } from '@/lib/format'
import { qk } from '@/lib/queryKeys'

function failure(err: unknown): string {
  if (statusOf(err) === 0) return "Can't reach the backend."
  return `Nothing deleted: ${err instanceof Error ? err.message : 'unknown error'}.`
}

/** Start a demo from an empty pipeline. Only while mitigation is simulated; the server checks that too. */
export function DemoDataCard({ simulated }: { simulated: boolean }) {
  const qc = useQueryClient()
  const [confirming, setConfirming] = useState(false)
  const reset = useMutation({
    mutationFn: () => api.resetDemo(),
    // Everything but the settings now shows data that is gone: drop it, then fetch again.
    onSuccess: () => qc.resetQueries({ predicate: (q) => q.queryKey[0] !== qk.settings[0] }),
  })

  return (
    <Panel title="Demo data">
      <p className="text-xs text-text-muted">Clears logs, alerts, incidents and blocks. The audit log is kept.</p>
      <Button variant="outline" className="mt-3 h-9 px-3" disabled={!simulated || reset.isPending} onClick={() => setConfirming(true)}>
        {reset.isPending ? (
          <Loader2 data-icon="inline-start" className="animate-spin motion-reduce:animate-none" />
        ) : (
          <RotateCcw data-icon="inline-start" />
        )}
        Reset demo data
      </Button>
      {!simulated && <p className="mt-2 text-xs text-text-muted">Only in simulated mode.</p>}
      {reset.isError && <p className="mt-2 text-xs text-warning">{failure(reset.error)}</p>}
      {reset.isSuccess && (
        <p role="status" className="mt-2 text-xs text-text-muted">
          Cleared {formatCount(reset.data.logs)} logs, {reset.data.alerts} alerts, {reset.data.investigations} incidents.
        </p>
      )}

      <Dialog open={confirming} onOpenChange={setConfirming}>
        <DialogContent className="border border-border bg-surface">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <TriangleAlert className="size-4 text-warning" /> Reset demo data?
            </DialogTitle>
            <DialogDescription>
              Deletes every log, alert, incident, action, approval and block, and stops the replay. This cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="border-border bg-card/50">
            <Button variant="outline" onClick={() => setConfirming(false)}>
              Cancel
            </Button>
            <Button
              className="bg-warning text-bg hover:bg-warning/85"
              onClick={() => {
                reset.mutate()
                setConfirming(false)
              }}
            >
              Delete it all
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Panel>
  )
}
