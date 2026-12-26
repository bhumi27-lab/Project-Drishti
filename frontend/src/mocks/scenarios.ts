// The 6 section 8 scenarios: real events (sysmon.ts) plus what the agents make of them.
//
// The numbers are the Phase 6 measurements (backend/tests/test_scenarios_e2e.py): Isolation Forest
// scores from the live Watcher, MITRE matches from the real ChromaDB store, and the scenario
// analyst's verdicts. Two verdicts are surer than in that test, so the offline demo shows every
// route: T1003.001 at 0.95 (auto; 0.93 gives 0.79 → human) and T1033 benign at 0.90 (dismiss; 0.70
// gives 0.46 → human). The others route as measured: to a person.
import type { MitreMatch, ProcessChain, ProposedAction, ScenarioId, VerdictFields } from '@/types'
import { type LogDraft, type MockEvent, chainAt, draft, scenarioData } from './sysmon'

type Technique = Pick<MitreMatch, 'name' | 'full_name' | 'tactics' | 'tactic_names'>

// Official ATT&CK v20.1 entries (as stored in ChromaDB).
const T = (name: string, full_name: string, tactics: string): Technique => ({
  name,
  full_name,
  tactics: tactics.split(',').map((t) => t.trim().toLowerCase().replaceAll(' ', '-')),
  tactic_names: tactics.split(',').map((t) => t.trim()),
})
const ESC = 'Privilege Escalation, Stealth'
const TECHNIQUES: Record<string, Technique> = {
  'T1003.001': T('LSASS Memory', 'OS Credential Dumping: LSASS Memory', 'Credential Access'),
  'T1021.002': T('SMB/Windows Admin Shares', 'Remote Services: SMB/Windows Admin Shares', 'Lateral Movement'),
  T1033: T('System Owner/User Discovery', 'System Owner/User Discovery', 'Discovery'),
  'T1053.002': T('At', 'Scheduled Task/Job: At', 'Execution, Persistence, Privilege Escalation'),
  'T1053.005': T('Scheduled Task', 'Scheduled Task/Job: Scheduled Task', 'Execution, Persistence, Privilege Escalation'),
  T1055: T('Process Injection', 'Process Injection', ESC),
  'T1055.002': T('Portable Executable Injection', 'Process Injection: Portable Executable Injection', ESC),
  'T1055.003': T('Thread Execution Hijacking', 'Process Injection: Thread Execution Hijacking', ESC),
  'T1055.009': T('Proc Memory', 'Process Injection: Proc Memory', ESC),
  'T1055.012': T('Process Hollowing', 'Process Injection: Process Hollowing', ESC),
  T1059: T('Command and Scripting Interpreter', 'Command and Scripting Interpreter', 'Execution'),
  'T1059.001': T('PowerShell', 'Command and Scripting Interpreter: PowerShell', 'Execution'),
  'T1059.003': T('Windows Command Shell', 'Command and Scripting Interpreter: Windows Command Shell', 'Execution'),
  'T1134.002': T('Create Process with Token', 'Access Token Manipulation: Create Process with Token', ESC),
  'T1134.004': T('Parent PID Spoofing', 'Access Token Manipulation: Parent PID Spoofing', ESC),
  'T1218.003': T('CMSTP', 'System Binary Proxy Execution: CMSTP', 'Stealth'),
  'T1546.007': T('Netsh Helper DLL', 'Event Triggered Execution: Netsh Helper DLL', 'Persistence, Privilege Escalation'),
  'T1546.013': T('PowerShell Profile', 'Event Triggered Execution: PowerShell Profile', 'Persistence, Privilege Escalation'),
  'T1547.001': T('Registry Run Keys / Startup Folder', 'Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder', 'Persistence, Privilege Escalation'),
  'T1569.002': T('Service Execution', 'System Services: Service Execution', 'Execution'),
}

function match(technique_id: string, source: MitreMatch['source'], similarity: number): MitreMatch {
  const t = TECHNIQUES[technique_id]
  return {
    technique_id,
    ...t,
    platforms: ['Windows'],
    url: `https://attack.mitre.org/techniques/${technique_id.replace('.', '/')}`,
    similarity,
    source,
    excerpt: `${technique_id} ${t.full_name}`,
  }
}

interface Analysis {
  anomaly_score: number // Isolation Forest, measured on the live replay
  matches: MitreMatch[]
  verdict: VerdictFields
  /** What the Bouncer would do, from the evidence (as mitigation/planner.py works it out). */
  action: (lead: MockEvent) => ProposedAction | null
  /** The Detective asks the Watcher once before it decides. */
  context?: { query: Record<string, unknown>; result: string }
}

const guidOf = (e: MockEvent) => e.parsed.ProcessGuid ?? e.parsed.SourceProcessGuid ?? e.parsed.SourceProcessGUID ?? ''
const host = (e: MockEvent) => e.host.toLowerCase()
const killOf = (e: MockEvent): ProposedAction => ({
  type: 'kill_process',
  target: `${host(e)} ${guidOf(e)}`,
  image: e.process,
  process_id: e.parsed.ProcessId ?? e.parsed.SourceProcessId ?? null,
})

const ANALYSIS: Record<ScenarioId, Analysis> = {
  'T1003.001': {
    anomaly_score: 0.5986,
    matches: [match('T1003.001', 'both', 0.6656), match('T1055.009', 'semantic', 0.5714), match('T1055.002', 'semantic', 0.531)],
    verdict: {
      technique_id: 'T1003.001',
      technique_name: 'OS Credential Dumping: LSASS Memory',
      is_malicious: true,
      confidence: 0.95,
      reasoning: 'procdump, procdump64, rundll32 (comsvcs.dll) and Outflank-Dumpert all open lsass.exe within 4 seconds. Several dumping tools on one domain controller is credential theft.',
      suggested_action: 'isolate_host',
      needs_more_context: false,
      context_query: null,
      agrees_with_hint: true,
    },
    action: (e) => ({ type: 'isolate_host', target: host(e) }),
  },
  'T1021.002': {
    anomaly_score: 0.6306,
    matches: [match('T1021.002', 'hint', 0.2378), match('T1569.002', 'semantic', 0.5153), match('T1218.003', 'semantic', 0.473), match('T1546.007', 'semantic', 0.4612)],
    verdict: {
      technique_id: 'T1021.002',
      technique_name: 'Remote Services: SMB/Windows Admin Shares',
      is_malicious: true,
      confidence: 0.55,
      reasoning: 'PsExec runs as SYSTEM to save the LSA secrets hive, then starts cmd.exe on \\\\localhost. Admins use PsExec too, and no network event shows the other side.',
      suggested_action: 'block_ip',
      needs_more_context: false,
      context_query: null,
      agrees_with_hint: true,
    },
    action: () => null, // block_ip, but the slice has no network event: there is no IP to block
    context: { query: { process: 'psexec.exe' }, result: '2 events and 1 process chain: PsExec.exe ← cmd.exe ← powershell.exe' },
  },
  T1033: {
    anomaly_score: 0.5882,
    matches: [match('T1033', 'hint', 0.3322), match('T1059.003', 'semantic', 0.4841), match('T1134.002', 'semantic', 0.4809), match('T1134.004', 'semantic', 0.4616)],
    verdict: {
      technique_id: 'T1033',
      technique_name: 'System Owner/User Discovery',
      is_malicious: false,
      confidence: 0.9,
      reasoning: 'whoami runs twice, from PowerShell and from cmd. A common admin habit; nothing else suspicious around it.',
      suggested_action: 'none',
      needs_more_context: false,
      context_query: null,
      agrees_with_hint: true,
    },
    action: () => null,
  },
  'T1053.005': {
    anomaly_score: 0.5907,
    matches: [match('T1053.005', 'both', 0.545), match('T1547.001', 'semantic', 0.5088), match('T1053.002', 'semantic', 0.4951)],
    verdict: {
      technique_id: 'T1053.005',
      technique_name: 'Scheduled Task/Job: Scheduled Task',
      is_malicious: true,
      confidence: 0.6,
      reasoning: 'Four scheduled tasks from cmd.exe: at logon, at startup as SYSTEM, once and daily, all running cmd.exe or calc.exe. Persistence, but tasks are routine.',
      suggested_action: 'kill_process',
      needs_more_context: false,
      context_query: null,
      agrees_with_hint: true,
    },
    action: (e) => killOf(e),
  },
  T1055: {
    anomaly_score: 0.6554,
    matches: [match('T1055', 'hint', 0.3544), match('T1055.003', 'semantic', 0.5036), match('T1055.012', 'semantic', 0.4757), match('T1134.004', 'semantic', 0.4558)],
    verdict: {
      technique_id: 'T1055',
      technique_name: 'Process Injection',
      is_malicious: true,
      confidence: 0.86,
      reasoning: 'artifact_trickbot_ryuk.exe starts remote threads in gpupdate.exe, which then starts one in lsass.exe. Injection that reaches LSASS.',
      suggested_action: 'isolate_host',
      needs_more_context: false,
      context_query: null,
      agrees_with_hint: true,
    },
    action: (e) => ({ type: 'isolate_host', target: host(e) }),
    context: { query: { process: 'artifact_trickbot_ryuk.exe' }, result: '20 events, no process chain: started before logging began' },
  },
  T1059: {
    anomaly_score: 0.6254,
    matches: [match('T1059', 'hint', 0.1768), match('T1546.013', 'semantic', 0.4597), match('T1059.001', 'semantic', 0.4445), match('T1546.007', 'semantic', 0.4216)],
    verdict: {
      technique_id: 'T1059.001',
      technique_name: 'Command and Scripting Interpreter: PowerShell',
      is_malicious: true,
      confidence: 0.88,
      reasoning: 'PowerShell starts PowerShell 13 times with an encoded command, the flag spelt differently each time. Each payload only prints a GUID, but this is how payloads hide.',
      suggested_action: 'kill_process',
      needs_more_context: false,
      context_query: null,
      agrees_with_hint: true,
    },
    action: (e) => killOf(e),
  },
}

/** One run of a scenario: its events, the alert, and the agents' evidence. */
export interface ScenarioRun extends Omit<Analysis, 'action'> {
  scenario: ScenarioId
  name: string
  alertFields: ScenarioData['alert']
  logs: LogDraft[] // the events behind the alert
  other: LogDraft[] // the rest of the slice that was shown
  related: ProcessChain[]
  proposed: ProposedAction | null
  summary: string
}

type ScenarioData = ReturnType<typeof scenarioData>

/** Re-stamp the slice so its last alert event happens at `endAt`. */
export function runScenario(scenario: ScenarioId, endAt: number): ScenarioRun {
  const d = scenarioData(scenario)
  const a = ANALYSIS[scenario]
  const t0 = endAt - d.events[d.events.length - 1].offset_ms
  const chain = chainAt(d.chain, t0)
  return {
    scenario,
    name: d.name,
    alertFields: d.alert,
    logs: d.events.map((e) => draft(e, t0 + e.offset_ms, scenario)),
    other: d.other.map((e) => draft(e, t0 + e.offset_ms, scenario)),
    related: chain ? [chain] : [],
    anomaly_score: a.anomaly_score,
    matches: a.matches,
    verdict: a.verdict,
    context: a.context,
    proposed: a.action(d.events[0]),
    summary: `${d.alert.rule_title} on ${d.alert.host}`,
  }
}
