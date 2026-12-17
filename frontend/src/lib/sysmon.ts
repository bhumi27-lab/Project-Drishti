// Sysmon vocabulary for the UI. Names match backend/app/ingest/describe.py.

export const EVENT_NAME: Record<number, string> = {
  1: 'Process create',
  2: 'File time changed',
  3: 'Network connection',
  4: 'Sysmon state',
  5: 'Process terminated',
  6: 'Driver loaded',
  7: 'Image loaded',
  8: 'Remote thread',
  9: 'Raw disk access',
  10: 'Process access',
  11: 'File created',
  12: 'Registry object',
  13: 'Registry value set',
  14: 'Registry rename',
  15: 'File stream',
  16: 'Sysmon config change',
  17: 'Pipe created',
  18: 'Pipe connected',
  19: 'WMI filter',
  20: 'WMI consumer',
  21: 'WMI binding',
  22: 'DNS query',
  23: 'File deleted',
  24: 'Clipboard change',
  25: 'Process tampering',
  26: 'File delete logged',
}

/** The kinds the Logs page filters by (one Sysmon EventID each). */
export const EVENT_FILTERS: { id: number; label: string }[] = [
  { id: 1, label: 'Process' },
  { id: 3, label: 'Network' },
  { id: 10, label: 'Access' },
  { id: 11, label: 'File' },
]

/** Four-letter tag for a log line. */
export function eventTag(id: number): string {
  if (id === 1 || id === 5) return 'PROC'
  if (id === 3 || id === 22) return 'NET'
  if (id === 8 || id === 10 || id === 25) return 'ACC'
  if (id >= 12 && id <= 14) return 'REG'
  if (id === 17 || id === 18) return 'PIPE'
  if ([2, 11, 15, 23, 26].includes(id)) return 'FILE'
  return 'SYS'
}

/** "C:\Windows\System32\cmd.exe" -> "cmd.exe". */
export const baseName = (path: string | null | undefined): string => (path ? (path.split(/[\\/]/).pop() ?? path) : '')

/** "win-dc-807.attackrange.local" -> "win-dc-807". */
export const shortHost = (host: string): string => host.split('.')[0]
