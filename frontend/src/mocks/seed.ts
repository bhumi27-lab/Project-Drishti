// About 24 h of history from the 6 recorded scenarios and the recorded background traffic.
// Deterministic content, timestamps relative to "now" so the dashboard always looks current.
import type { ScenarioId } from '@/types'
import { act, conclude, decide, fetchContext, nextId, raiseAlert, resolve, retrieve, route, storeLogs, type MockDb, type Resolution } from './pipeline'
import { createRng, type Rng } from './random'
import { runScenario } from './scenarios'
import { backgroundLog } from './sysmon'

export type Outcome = Resolution | 'pending'

const MIN = 60_000
const HOUR = 60 * MIN
const ANALYSTS = ['Bhumi', 'Vedang', 'Lakshyaveer']
const COMMENTS: Partial<Record<ScenarioId, Partial<Record<Resolution, string>>>> = {
  'T1021.002': { rejected: 'Admin maintenance, confirmed.' },
  'T1053.005': { approved: 'Not ours. Kill it.' },
  T1055: { escalated: 'Needs forensics on win-dc-177.' },
}

/** One scenario through every stage at once (history). */
export function buildIncident(db: MockDb, rng: Rng, scenario: ScenarioId, at: number, outcome: Outcome = 'approved') {
  const run = runScenario(scenario, at)
  storeLogs(db, run.other, null, false)
  const logs = storeLogs(db, run.logs, null, false)
  let t = at + rng.int(8, 14) * 1000 // the queue waits for the alert to go quiet

  const inc = raiseAlert(db, run, logs, t)
  retrieve(db, inc, run, (t += 1200))
  if (run.context) fetchContext(db, inc, run.context, (t += 2600))
  conclude(db, inc, run, (t += rng.int(3500, 7000)))
  decide(db, inc, run, (t += 300))
  route(db, inc, (t += 200))
  if (inc.decision === 'auto') act(db, inc, t + 800)
  else if (inc.decision === 'human' && outcome !== 'pending') {
    resolve(db, inc, outcome, rng.pick(ANALYSTS), COMMENTS[scenario]?.[outcome] ?? null, t + rng.int(4, 40) * MIN)
  }
}

export function seed(now: number): MockDb {
  const rng = createRng(2027)
  const db: MockDb = {
    logs: [],
    alerts: [],
    incidents: [],
    scenarioOf: new Map(),
    settings: { confidence_threshold: 0.8, mitigation_mode: 'simulated', real_allowed: false }, // as a default server
    seq: {},
  }

  type Entry = [at: number, scenario: ScenarioId, outcome?: Outcome]
  const ago = (h: number) => now - h * HOUR
  const plan: Entry[] = [
    [ago(23.1), 'T1059', 'approved'],
    [ago(21.4), 'T1003.001'],
    [ago(19.6), 'T1033'],
    [ago(17.2), 'T1021.002', 'rejected'],
    [ago(14.8), 'T1053.005', 'approved'],
    [ago(11.5), 'T1055', 'escalated'],
    [ago(9.3), 'T1003.001'],
    [ago(7.7), 'T1033'],
    [ago(5.2), 'T1059', 'approved'],
    [ago(3.6), 'T1033'],
    [ago(2.1), 'T1053.005', 'pending'],
    [ago(0.9), 'T1021.002', 'pending'],
    [ago(0.3), 'T1059', 'pending'],
  ]
  for (const [at, scenario, outcome] of plan) buildIncident(db, rng, scenario, at, outcome)

  // Recorded background traffic, busier during the day.
  let made = 0
  while (made < 2400) {
    const at = now - rng.float(0, 24 * HOUR)
    const h = new Date(at).getHours()
    if (!rng.chance(h >= 8 && h <= 22 ? 1 : 0.35)) continue
    db.logs.push({ ...backgroundLog(rng, at), id: nextId(db, 'LOG'), alert_id: null })
    made++
  }

  db.logs.sort((a, b) => b.timestamp.localeCompare(a.timestamp))
  return db
}
