// Backend shapes -> the Log / Alert the UI already renders (docs/PROJECT_PLAN.md 7.5).
// Used only for the resources that go live when VITE_USE_MOCKS=false (logs, alerts).
import type { Alert, ApiAlert, ApiLog, Log, LiveEvent } from '@/types'

/** Sysmon events carry no SSH/web/firewall source, so they all show as "system". */
export function fromApiLog(l: ApiLog): Log {
  return {
    id: l.id,
    timestamp: l.timestamp,
    source: 'system',
    src_ip: l.src_ip ?? '–',
    dst_ip: l.dst_ip,
    user: l.user,
    event_type: `sysmon ${l.event_id}`,
    raw: l.message,
    parsed: { host: l.host, ...l.parsed },
    alert_id: l.alert_id,
  }
}

/** `src_ip` carries the host (the Alerts page labels it "Host" when live); no incident exists yet. */
export function fromApiAlert(a: ApiAlert): Alert {
  return {
    id: a.id,
    created_at: a.created_at,
    log_ids: a.event_ids,
    anomaly_score: a.anomaly_score,
    rule_hits: a.rule_hits.length ? a.rule_hits.map((h) => h.title) : [a.rule_title],
    severity: a.severity,
    status: a.status,
    src_ip: a.host,
    source: 'system',
    incident_id: null,
    technique_id: a.technique_id,
    hit_count: a.hit_count,
    detection: a.detection,
  }
}

/** One WebSocket frame -> a LiveEvent, or null for anything the UI does not use. */
export function fromApiMessage(raw: unknown): LiveEvent | null {
  if (typeof raw !== 'object' || raw === null) return null
  const m = raw as { type?: unknown; data?: unknown }
  if (m.type === 'log') return { type: 'log', data: fromApiLog(m.data as ApiLog) }
  if (m.type === 'alert') return { type: 'alert', data: fromApiAlert(m.data as ApiAlert) }
  return null
}
