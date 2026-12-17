import type { AgentId } from '@/types'

/** The gate's defaults (backend/app/core/config.py); the live value comes from Settings. */
export const CONFIDENCE_THRESHOLD = 0.8
/** Below this, a benign verdict is dismissed instead of sent to a human. */
export const DISMISS_BELOW = 0.4

export const STAGES: { id: AgentId; label: string; verb: string }[] = [
  { id: 'watcher', label: 'Watcher', verb: 'SEE' },
  { id: 'detective', label: 'Detective', verb: 'UNDERSTAND' },
  { id: 'gate', label: 'Confidence Gate', verb: 'DECIDE' },
  { id: 'bouncer', label: 'Bouncer', verb: 'DEFEND' },
]

export const API_BASE = import.meta.env.VITE_API_URL ?? 'http://localhost:8000'
/**
 * Default true: everything runs on mocks. Set VITE_USE_MOCKS=false and ONLY Logs, Alerts and the
 * Settings replay use the real API and WebSocket; every other page stays on mocks for now.
 */
export const USE_MOCKS = import.meta.env.VITE_USE_MOCKS !== 'false'
