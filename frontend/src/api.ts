// Typed client for the FastAPI backend (see PLAN.md for the contract).

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type AlertStatus = 'open' | 'investigating' | 'closed'
export type SourceType = 'web' | 'linux_auth' | 'windows'

export interface Alert {
  id: number
  rule_id: string
  rule_title: string
  severity: Severity
  mitre_id: string | null
  mitre_name?: string | null
  status: AlertStatus
  source_ip: string | null
  username: string | null
  hostname: string | null
  first_seen: string
  last_seen: string
  event_count: number
  summary: string | null
  event_ids?: number[]
  mitre_url?: string | null
}

export interface SiemEvent {
  id: number
  timestamp: string
  source_type: SourceType
  event_type: string
  severity: Severity
  source_ip: string | null
  is_external_ip: number | boolean | null
  username: string | null
  hostname: string | null
  message: string | null
  raw_log?: string | null
  process?: string | null
  command_line?: string | null
  event_code?: string | null
  extra?: Record<string, unknown> | null
  [key: string]: unknown
}

export interface AlertDetail extends Alert {
  events: SiemEvent[]
}

export interface MitreRef {
  id: string
  name?: string
}

export interface Rule {
  id: string
  name: string
  severity: Severity
  type?: string
  log_source?: string
  description?: string
  mitre?: MitreRef[]
  mitre_id?: string
  logic_summary?: string
  enabled: boolean
  alert_count?: number
}

export interface TimelineItem {
  hour: string
  date?: string
  all?: number
  failed_or_errors?: number
  info?: number
  low?: number
  medium?: number
  high?: number
  critical?: number
}

export interface Overview {
  kpis: {
    events_24h?: number
    events_stored?: number
    open_alerts?: number
    critical_open?: number
    high_open?: number
    log_sources?: number
    [key: string]: number | undefined
  }
  timeline_24h?: TimelineItem[]
  log_sources_24h?: { source: string; count: number }[]
  top_suspicious_ips?: { ip: string; is_external?: boolean | number }[]
  mitre_grid?: { mitre_id: string; name?: string; alerts: number }[]
  newest_event?: { id: number; timestamp: string } | null
  last_event_at?: string | null
  streaming?: boolean
}

export interface WinlogStatus {
  enabled: boolean
  supported: boolean
  running: boolean
  lines_ingested?: number
  last_poll_at?: string | null
  channels?: Record<string, { last_record_id: string | null; error: string | null }>
}

export interface Status {
  ok: boolean
  events?: number
  alerts?: number
  streaming?: boolean
  live_events_sent?: number
  read_only?: boolean
  rules_loaded?: number
  seeded_at?: string | null
  tailer?: { running: boolean; lines_ingested: number; inbox: string; last_poll_at: string | null }
  winlog?: WinlogStatus
}

export interface Indicator {
  indicator: string
  label: string
  severity: Severity
}

export interface ThreatIntel {
  feed: string
  feed_present: boolean
  indicators: Indicator[]
  matched_alerts: { id: number; source_ip: string; severity: Severity; event_count: number; last_seen: string }[]
}

export interface TiLookup {
  ip: string
  matched: boolean
  matches: Indicator[]
  alert: { id: number; severity: Severity; status: AlertStatus } | null
}

export interface LiveAlert extends Alert {
  detect_latency_s: number | null
  created_at?: string | null
}

export interface LiveEvent extends SiemEvent {
  ingested_at?: string | null
}

export interface Live {
  events: LiveEvent[]
  alerts: LiveAlert[]
  last_id: number
  last_alert_id: number
  server_time: string
  events_last_minute: number
}

export interface Page<T> {
  items: T[]
  total: number
  limit?: number
  offset?: number
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v))
  }
  return p.toString()
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
  })
  if (!res.ok) {
    let detail = res.statusText
    try {
      const body = await res.json()
      detail = typeof body?.detail === 'string' ? body.detail : JSON.stringify(body?.detail ?? body)
    } catch {
      /* not JSON */
    }
    throw new Error(`${res.status} ${detail}`)
  }
  return res.json() as Promise<T>
}

export const api = {
  overview: () => req<Overview>('/api/overview'),
  status: () => req<Status>('/api/status'),
  alerts: (p: { status?: string; severity?: string; limit?: number; offset?: number }) =>
    req<Page<Alert>>(`/api/alerts?${qs(p)}`),
  alert: (id: number) => req<AlertDetail>(`/api/alerts/${id}`),
  setAlertStatus: (id: number, status: AlertStatus) =>
    req<AlertDetail>(`/api/alerts/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
  events: (p: { q?: string; source?: string; from?: string; to?: string; limit?: number; offset?: number }) =>
    req<Page<SiemEvent>>(`/api/events?${qs(p)}`),
  event: (id: number) => req<SiemEvent>(`/api/events/${id}`),
  rules: async (): Promise<Rule[]> => {
    const data = await req<Rule[] | { items: Rule[] }>('/api/rules')
    const items = Array.isArray(data) ? data : data.items
    // Accept either "id" or "rule_id" from the backend.
    return items.map((r) => ({ ...r, id: r.id ?? (r as unknown as { rule_id: string }).rule_id }))
  },
  setRuleEnabled: (id: string, enabled: boolean) =>
    req<Rule>(`/api/rules/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),
  live: (afterId?: number | null, afterAlertId?: number | null) =>
    req<Live>(`/api/live?${qs({ after_id: afterId, after_alert_id: afterAlertId })}`),
  threatIntel: () => req<ThreatIntel>('/api/threat-intel'),
  tiLookup: (ip: string) => req<TiLookup>(`/api/threat-intel/lookup?${qs({ ip })}`),
  stream: (enabled: boolean) =>
    req<{ streaming: boolean }>('/api/simulator/stream', { method: 'POST', body: JSON.stringify({ enabled }) }),
}
