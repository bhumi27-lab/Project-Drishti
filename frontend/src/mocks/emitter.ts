// Mock of /api/v1/ws/events. Streams recorded background traffic and walks replayed scenarios through
// the same pipeline steps as the seed, pausing between stages so the UI can be watched.
import type { IncidentDetail, LiveEvent, ReplayRun, ScenarioId, Stage } from '@/types'
import { db } from './db'
import { act, conclude, decide, fetchContext, raiseAlert, retrieve, route, storeLogs, toSummary } from './pipeline'
import { createRng } from './random'
import { runScenario } from './scenarios'
import { SCENARIO_IDS, backgroundLog } from './sysmon'

type Listener = (e: LiveEvent) => void

const listeners = new Set<Listener>()
const rng = createRng(Date.now() >>> 0)
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** The background loop (POST /replay/start, /replay/stop). Single scenario runs play either way. */
export const loop = { running: true, speed: 10, startedAt: new Date().toISOString(), played: 0 }

let trafficTimer = 0
let incidentTimer = 0
let inFlight = 0
let runSeq = 0
let epoch = 0 // bumped by a reset: a run started before it raises nothing

/** The demo data is gone: stop the background loop and drop what was about to arrive. */
export function forget() {
  epoch++
  Object.assign(loop, { running: false, played: 0 })
}

export function emit(e: LiveEvent) {
  for (const l of listeners) l(structuredClone(e))
}

export function subscribe(fn: Listener): () => void {
  listeners.add(fn)
  if (listeners.size === 1) start()
  return () => {
    listeners.delete(fn)
    if (listeners.size === 0) stop()
  }
}

/** POST /replay/scenario: play one recorded attack now. */
export function inject(scenario: ScenarioId): ReplayRun {
  const run = runScenario(scenario, Date.now())
  void runIncident(scenario)
  return {
    run_id: `run-${++runSeq}`,
    scenario,
    name: run.name,
    host: run.alertFields.host,
    events: run.logs.length + run.other.length,
    speed: 10,
    duration_seconds: 4,
    status: 'running',
    played: 0,
    dropped: 0,
  }
}

function start() {
  scheduleTraffic()
  incidentTimer = window.setTimeout(nextIncident, 6000) // something to watch soon after opening
}

function stop() {
  clearTimeout(trafficTimer)
  clearTimeout(incidentTimer)
}

function scheduleTraffic() {
  trafficTimer = window.setTimeout(() => {
    if (loop.running) {
      const [log] = storeLogs(db, [backgroundLog(rng, Date.now())])
      emit({ type: 'log', data: log })
      loop.played++
    }
    scheduleTraffic()
  }, rng.int(700, 1800) * (10 / loop.speed))
}

function nextIncident() {
  if (loop.running && inFlight === 0) void runIncident(rng.pick(SCENARIO_IDS))
  incidentTimer = window.setTimeout(nextIncident, rng.int(18_000, 30_000))
}

function moved(inc: IncidentDetail, from: Stage | null) {
  emit({ type: 'stage_change', data: { incident_id: inc.id, from, to: inc.stage, at: new Date().toISOString(), incident: toSummary(inc) } })
}

async function runIncident(scenario: ScenarioId) {
  inFlight++
  const started = epoch
  try {
    // The attack plays now (compressed); the Watcher merges its hits into one alert.
    const run = runScenario(scenario, Date.now())
    const all = [...run.other, ...run.logs].sort((a, b) => a.timestamp.localeCompare(b.timestamp))
    const stored = storeLogs(db, all)
    for (const l of stored) {
      emit({ type: 'log', data: l })
      await sleep(60)
    }
    const logs = stored.filter((l) => run.logs.some((d) => d.timestamp === l.timestamp && d.message === l.message))

    await sleep(1500) // the queue waits for the alert to go quiet
    if (epoch !== started) return
    const inc = raiseAlert(db, run, logs, Date.now())
    for (const l of logs) emit({ type: 'log', data: l }) // now carrying the alert id
    emit({ type: 'alert', data: inc.alert })
    moved(inc, null)

    await sleep(1600)
    retrieve(db, inc, run, Date.now())
    moved(inc, 'watcher')

    if (run.context) {
      await sleep(1300)
      fetchContext(db, inc, run.context, Date.now())
      moved(inc, 'detective')
      await sleep(1300)
      inc.stage = 'detective'
      moved(inc, 'watcher')
    }

    await sleep(2400)
    conclude(db, inc, run, Date.now())
    await sleep(500)
    decide(db, inc, run, Date.now())
    moved(inc, 'detective')

    await sleep(1300)
    route(db, inc, Date.now())
    moved(inc, 'gate')
    if (inc.decision === 'human') emit({ type: 'approval_needed', data: toSummary(inc) })
    if (inc.decision === 'dismiss') emit({ type: 'incident_closed', data: toSummary(inc) })
    if (inc.decision === 'auto') {
      await sleep(1100)
      act(db, inc, Date.now())
      moved(inc, 'bouncer')
      emit({ type: 'incident_closed', data: toSummary(inc) })
    }
  } finally {
    inFlight--
  }
}
