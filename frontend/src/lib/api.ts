// The only data entry point for the UI. Mock store by default; with VITE_USE_MOCKS=false logs, alerts
// and the replay calls go to the real /api/v1. Everything else stays on mocks until Phase 7 item 2.
import type {
  Alert, AlertQuery, ApprovalRequest, IncidentQuery, Log, LogQuery, Page, ReplayRun, ReplayScenario, ReplayStatus, ScenarioId, Settings,
} from '@/types'
import { withIncident } from './adapters'
import { API_BASE, USE_MOCKS } from './constants'

type Store = typeof import('@/mocks/store')

async function http<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}/api/v1${path}`, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...init?.headers },
  })
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`)
  return res.json() as Promise<T>
}

function qs(params: object): string {
  const sp = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === '') continue
    for (const item of Array.isArray(v) ? v : [v]) sp.append(k, String(item))
  }
  const s = sp.toString()
  return s ? `?${s}` : ''
}

/** Mock call: lazy-loads the store (kept out of the real bundle path), adds latency, returns a copy. */
async function mock<T>(fn: (store: Store) => T): Promise<T> {
  const store = await import('@/mocks/store')
  await new Promise((r) => setTimeout(r, 120 + Math.random() * 180))
  return structuredClone(fn(store))
}

const post = (body: unknown, method = 'POST'): RequestInit => ({ method, body: JSON.stringify(body) })

export const api = {
  // Live when VITE_USE_MOCKS=false:
  logs: (q: LogQuery = {}) => (USE_MOCKS ? mock((s) => s.listLogs(q)) : http<Page<Log>>(`/logs${qs(q)}`)),
  alerts: (q: AlertQuery = {}) =>
    USE_MOCKS ? mock((s) => s.listAlerts(q)) : http<Alert[]>(`/alerts${qs(q)}`).then((rows) => rows.map(withIncident)),
  replayScenarios: () => (USE_MOCKS ? mock((s) => s.listScenarios()) : http<ReplayScenario[]>('/replay/scenarios')),
  runScenario: (scenario: ScenarioId) => (USE_MOCKS ? mock((s) => s.runScenario(scenario)) : http<ReplayRun>('/replay/scenario', post({ scenario }))),
  replayStatus: () => (USE_MOCKS ? mock((s) => s.replayStatus()) : http<ReplayStatus>('/replay/status')),

  // Always mocks for now (Phase 7 item 2 moves them to the backend):
  incidents: (q: IncidentQuery = {}) => mock((s) => s.listIncidents(q)),
  incident: (id: string) => mock((s) => s.getIncident(id)),
  approvals: () => mock((s) => s.listApprovals()),
  decide: (id: string, body: ApprovalRequest) => mock((s) => s.decide(id, body)),
  actions: () => mock((s) => s.listActions()),
  stats: () => mock((s) => s.getStats()),
  settings: () => mock((s) => s.getSettings()),
  updateSettings: (patch: Partial<Settings>) => mock((s) => s.updateSettings(patch)),
}
