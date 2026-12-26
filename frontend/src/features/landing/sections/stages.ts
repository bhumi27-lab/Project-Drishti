// The four agents as shown on the landing page's How it works cards.
import type { AgentId } from '@/types'

export type Route = 'auto' | 'human'

export type Tone = 'threat' | 'success' | 'warning'
type Example = { text: string; tone?: Tone }[]

export interface Stage {
  id: AgentId
  verb: string
  name: string
  line: string
  example: Record<Route, Example>
  /** Scene time (timeline.ts) when the railway reaches this stage. */
  at: Record<Route, number>
}

const same = (e: Example): Record<Route, Example> => ({ auto: e, human: e })

export const STAGES: Stage[] = [
  {
    id: 'watcher',
    verb: 'SEE',
    name: 'Watcher',
    line: 'Reads every Sysmon event, checks it against Sigma rules and an anomaly model, and groups the hits into one alert.',
    example: same([{ text: 'win-dc-807', tone: 'threat' }, { text: ' · procdump reads LSASS memory' }]),
    at: { auto: 1.5, human: 1.5 },
  },
  {
    id: 'detective',
    verb: 'UNDERSTAND',
    name: 'Detective',
    line: 'Matches the alert to MITRE ATT&CK and reasons with an LLM. Asks for more context if unsure.',
    example: same([{ text: 'T1003.001', tone: 'threat' }, { text: ' · LSASS Memory' }]),
    at: { auto: 2.2, human: 2.2 },
  },
  {
    id: 'gate',
    verb: 'DECIDE',
    name: 'Confidence Gate',
    line: 'Turns the evidence into one score. From 80% it acts alone; below, it asks an analyst.',
    example: {
      auto: [{ text: 'Confidence ' }, { text: '80%', tone: 'success' }, { text: ' · auto' }],
      human: [{ text: 'Confidence ' }, { text: '66%', tone: 'warning' }, { text: ' · asks analyst' }],
    },
    at: { auto: 4.2, human: 4.2 },
  },
  {
    id: 'bouncer',
    verb: 'DEFEND',
    name: 'Bouncer',
    line: 'Isolates the host or stops the process, simulated by default, and writes every step to the audit trail.',
    example: {
      auto: [{ text: 'Host isolated', tone: 'threat' }, { text: ' · simulated' }],
      human: [{ text: 'Approved', tone: 'success' }, { text: ' · ' }, { text: 'Host isolated', tone: 'threat' }, { text: ' · simulated' }],
    },
    at: { auto: 6.8, human: 9.2 },
  },
]
