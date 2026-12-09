// The only data entry point for the UI. Mock store by default; with VITE_USE_MOCKS=false only
// logs, alerts and the replay calls go to the real /api/v1. Everything else stays on mocks.
import type {
  Alert, AlertQuery, ApiAlert, ApiLog, ApprovalRequest, IncidentQuery, Log, LogQuery, Page, ReplayRun, ReplayScenario, ScenarioId, Settings,
} from '@/types'
import { fromApiAlert, fromApiLog } from './adapters'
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

/** Live logs. Sysmon events are all source "system", so any other source filter matches nothing. */
async function liveLogs(q: LogQuery): Promise<Page<Log>> {
  if (q.source && q.source !== 'system') return { items: [], total: 0 }
  const page = await http<Page<ApiLog>>(`/logs${qs({ q: q.q, alert_id: q.alert_id, limit: q.limit })}`)
  return { items: page.items.map(fromApiLog), total: page.total }
}

/** Live alerts. The page's "ip" filter is a host name here. */
async function liveAlerts(q: AlertQuery): Promise<Alert[]> {
  const rows = await http<ApiAlert[]>(`/alerts${qs({ severity: q.severity, status: q.status, host: q.ip })}`)
  return rows.map(fromApiAlert)
}

export const api = {
  // Live when VITE_USE_MOCKS=false:
  logs: (q: LogQuery = {}) => (USE_MOCKS ? mock((s) => s.listLogs(q)) : liveLogs(q)),
  alerts: (q: AlertQuery = {}) => (USE_MOCKS ? mock((s) => s.listAlerts(q)) : liveAlerts(q)),
  replayScenarios: () => http<ReplayScenario[]>('/replay/scenarios'),
  runScenario: (scenario: string) => http<ReplayRun>('/replay/scenario', post({ scenario })),

  // Always mocks for now (Phase 4+ moves them to the backend one by one):
  incidents: (q: IncidentQuery = {}) => mock((s) => s.listIncidents(q)),
  incident: (id: string) => mock((s) => s.getIncident(id)),
  approvals: () => mock((s) => s.listApprovals()),
  decide: (id: string, body: ApprovalRequest) => mock((s) => s.decide(id, body)),
  actions: () => mock((s) => s.listActions()),
  stats: () => mock((s) => s.getStats()),
  settings: () => mock((s) => s.getSettings()),
  updateSettings: (patch: Partial<Settings>) => mock((s) => s.updateSettings(patch)),
  injectScenario: (scenario: ScenarioId | 'mixed') => mock((s) => s.injectScenario(scenario)),
}
