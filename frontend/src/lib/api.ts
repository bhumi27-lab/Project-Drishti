// The only data entry point for the UI. Mock store by default (offline demos); with VITE_USE_MOCKS=false
// every call goes to the real /api/v1.
import type {
  Action, Alert, AlertQuery, ApprovalRequest, Incident, IncidentDetail, IncidentQuery, Log, LogQuery, Page, ReplayRun, ReplayScenario,
  ReplayStart, ReplayStatus, ResetCounts, ScenarioId, Settings, SettingsUpdate, Stats,
} from '@/types'
import { withIncident } from './adapters'
import { API_BASE, USE_MOCKS } from './constants'
import { ApiError } from './errors'

type Store = typeof import('@/mocks/store')

async function http<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response
  try {
    res = await fetch(`${API_BASE}/api/v1${path}`, {
      ...init,
      headers: { 'Content-Type': 'application/json', ...init?.headers },
    })
  } catch {
    throw new ApiError(0, 'the backend could not be reached')
  }
  if (!res.ok) {
    const body = (await res.json().catch(() => null)) as { detail?: unknown } | null
    throw new ApiError(res.status, typeof body?.detail === 'string' ? body.detail : res.statusText)
  }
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
  logs: (q: LogQuery = {}) => (USE_MOCKS ? mock((s) => s.listLogs(q)) : http<Page<Log>>(`/logs${qs(q)}`)),
  alerts: (q: AlertQuery = {}) =>
    USE_MOCKS ? mock((s) => s.listAlerts(q)) : http<Alert[]>(`/alerts${qs(q)}`).then((rows) => rows.map(withIncident)),
  incidents: (q: IncidentQuery = {}) => (USE_MOCKS ? mock((s) => s.listIncidents(q)) : http<Incident[]>(`/incidents${qs(q)}`)),
  incident: (id: string) => (USE_MOCKS ? mock((s) => s.getIncident(id)) : http<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`)),
  approvals: () => (USE_MOCKS ? mock((s) => s.listApprovals()) : http<Incident[]>('/approvals')),
  decide: (id: string, body: ApprovalRequest) =>
    USE_MOCKS ? mock((s) => s.decide(id, body)) : http<Incident>(`/approvals/${encodeURIComponent(id)}`, post(body)),
  actions: () => (USE_MOCKS ? mock((s) => s.listActions()) : http<Action[]>('/actions')),
  stats: () => (USE_MOCKS ? mock((s) => s.getStats()) : http<Stats>(`/stats${qs({ tz_offset_minutes: new Date().getTimezoneOffset() })}`)),
  settings: () => (USE_MOCKS ? mock((s) => s.getSettings()) : http<Settings>('/settings')),
  updateSettings: (patch: SettingsUpdate) => (USE_MOCKS ? mock((s) => s.updateSettings(patch)) : http<Settings>('/settings', post(patch, 'PUT'))),
  replayScenarios: () => (USE_MOCKS ? mock((s) => s.listScenarios()) : http<ReplayScenario[]>('/replay/scenarios')),
  runScenario: (scenario: ScenarioId) => (USE_MOCKS ? mock((s) => s.runScenario(scenario)) : http<ReplayRun>('/replay/scenario', post({ scenario }))),
  replayStatus: () => (USE_MOCKS ? mock((s) => s.replayStatus()) : http<ReplayStatus>('/replay/status')),
  replayStart: (body: ReplayStart = {}) => (USE_MOCKS ? mock((s) => s.replayStart(body)) : http<ReplayStatus>('/replay/start', post(body))),
  replayStop: () => (USE_MOCKS ? mock((s) => s.replayStop()) : http<ReplayStatus>('/replay/stop', post({}))),
  resetDemo: () => (USE_MOCKS ? mock((s) => s.resetDemo()) : http<ResetCounts>('/demo/reset', post({ confirm: true }))),
}
