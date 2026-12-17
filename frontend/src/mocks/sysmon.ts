// Real Sysmon events from the replay slices (data/sysmon.json, written by scripts/export_mock_events.py),
// re-stamped to "now" so the offline demo shows the same events the backend replays.
import type { Alert, ChainLink, Log, ProcessChain, ScenarioId } from '@/types'
import data from './data/sysmon.json'
import type { Rng } from './random'

export interface MockEvent {
  offset_ms: number // from the slice's first event
  host: string
  event_id: number
  process: string | null
  parent_process: string | null
  command_line: string | null
  user: string | null
  src_ip: string | null
  dst_ip: string | null
  parsed: Record<string, string>
  message: string
}

interface MockChain {
  process_guid: string
  links: (Omit<ChainLink, 'timestamp' | 'log_id'> & { offset_ms: number | null })[]
  truncated: boolean
}

export interface ScenarioData {
  name: string
  expected_route: 'auto' | 'human' | 'dismiss'
  alert: Pick<Alert, 'host' | 'correlation_key' | 'rule_title' | 'rule_file' | 'technique_id' | 'technique_name' | 'severity' | 'detection' | 'rule_hits' | 'mitre_hints'>
  events: MockEvent[] // the events behind the alert
  other: MockEvent[] // a sample of the rest of the slice
  chain: MockChain | null // the acting process and its ancestors
}

const fixture = data as unknown as { scenarios: Record<ScenarioId, ScenarioData>; background: MockEvent[] }

export const SCENARIO_IDS = Object.keys(fixture.scenarios) as ScenarioId[]
export const scenarioData = (id: ScenarioId): ScenarioData => fixture.scenarios[id]

export type LogDraft = Omit<Log, 'id' | 'alert_id'>

/** The event as it is stored, at `at` (ms). */
export function draft(e: MockEvent, at: number, scenario: string | null): LogDraft {
  const { host, event_id, process, parent_process, command_line, user, src_ip, dst_ip, parsed, message } = e
  return { timestamp: new Date(at).toISOString(), host, event_id, process, parent_process, command_line, user, src_ip, dst_ip, parsed: { ...parsed }, message, scenario }
}

/** A background event from one of the recorded hosts. */
export function backgroundLog(rng: Rng, at: number): LogDraft {
  return draft(rng.pick(fixture.background), at, 'background')
}

/** The parent chain with real times, relative to the slice start `t0`. */
export function chainAt(c: MockChain | null, t0: number): ProcessChain | null {
  if (!c) return null
  return {
    kind: 'process_chain',
    process_guid: c.process_guid,
    truncated: c.truncated,
    links: c.links.map(({ offset_ms, ...l }) => ({ ...l, timestamp: offset_ms === null ? null : new Date(t0 + offset_ms).toISOString(), log_id: null })),
  }
}

