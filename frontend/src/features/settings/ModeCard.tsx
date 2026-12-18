import { TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import { Panel } from '@/components/common/Panel'
import { Segmented } from '@/components/common/Segmented'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import type { MitigationMode } from '@/types'
import { saveError, useUpdateSettings } from './hooks'

/**
 * Simulated by default. "Real" needs MITIGATION_MODE=real on the server (`realAllowed`) and an explicit
 * confirmation (CLAUDE.md safety rule). No real firewall adapter is wired in yet, so in real mode the
 * Bouncer refuses every action and a person decides; the text says so.
 */
export function ModeCard({ mode, realAllowed }: { mode: MitigationMode; realAllowed: boolean }) {
  const update = useUpdateSettings()
  const [confirming, setConfirming] = useState(false)

  return (
    <Panel title="Mitigation" agent="bouncer">
      <Segmented<MitigationMode>
        label="Mitigation mode"
        value={mode}
        onChange={(m) => (m === mode ? undefined : m === 'real' ? setConfirming(true) : update.mutate({ mitigation_mode: 'simulated' }))}
        options={[
          { value: 'simulated', label: 'Simulated' },
          { value: 'real', label: 'Real', disabled: !realAllowed && mode !== 'real', title: realAllowed ? undefined : 'Needs MITIGATION_MODE=real on the server' },
        ]}
      />
      <p className={mode === 'real' ? 'mt-3 flex items-center gap-1.5 text-xs text-warning' : 'mt-3 text-xs text-text-muted'}>
        {mode === 'real' && <TriangleAlert className="size-3.5" />}
        {mode === 'real'
          ? 'No firewall adapter yet: every action goes to you.'
          : realAllowed
            ? 'Blocks are recorded. Nothing real is touched.'
            : 'Blocks are recorded. Real mode is off on the server.'}
      </p>
      {update.isError && <p className="mt-2 text-xs text-warning">{saveError(update.error)}</p>}

      <Dialog open={confirming} onOpenChange={setConfirming}>
        <DialogContent className="border border-border bg-surface">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <TriangleAlert className="size-4 text-warning" /> Leave simulated mode?
            </DialogTitle>
            <DialogDescription>
              No real firewall adapter is wired in yet, so the Bouncer will refuse every action and send it to you. Allowlisted
              hosts and IPs are never touched.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="border-border bg-card/50">
            <Button variant="outline" onClick={() => setConfirming(false)}>
              Stay simulated
            </Button>
            <Button
              className="bg-warning text-bg hover:bg-warning/85"
              onClick={() => {
                update.mutate({ mitigation_mode: 'real' })
                setConfirming(false)
              }}
            >
              Switch to real
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Panel>
  )
}
