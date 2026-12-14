import type { Alert, Indicator, MitreRef, Rule, Severity, ThreatIntel } from './api'

/** Looks up an IP in the threat-intel feed: exact IPs and IPv4 CIDR ranges. */
export type TiMatch = (ip: string | null | undefined) => Indicator | null

function ipv4ToInt(ip: string): number | null {
  const p = ip.split('.')
  if (p.length !== 4) return null
  let n = 0
  for (const part of p) {
    const v = Number(part)
    if (!/^\d{1,3}$/.test(part) || v > 255) return null
    n = n * 256 + v
  }
  return n
}

export function buildTiMatch(ti: ThreatIntel | null): TiMatch {
  const exact = new Map<string, Indicator>()
  const ranges: { base: number; mask: number; ind: Indicator }[] = []
  for (const ind of ti?.indicators ?? []) {
    const [addr, bits] = ind.indicator.split('/')
    const base = ipv4ToInt(addr)
    if (bits !== undefined && base !== null) {
      const b = Number(bits)
      const mask = b === 0 ? 0 : (0xffffffff << (32 - b)) >>> 0
      ranges.push({ base: (base & mask) >>> 0, mask, ind })
    } else {
      exact.set(addr.toLowerCase(), ind)
    }
  }
  // IPs the backend already matched (covers IPv6 ranges the client does not parse).
  const matched = new Set((ti?.matched_alerts ?? []).map((a) => a.source_ip))
  return (ip) => {
    if (!ip) return null
    const hit = exact.get(ip.toLowerCase())
    if (hit) return hit
    const n = ipv4ToInt(ip)
    if (n !== null) {
      for (const r of ranges) if (((n & r.mask) >>> 0) === r.base) return r.ind
    }
    if (matched.has(ip)) return { indicator: ip, label: 'Listed threat indicator', severity: 'high' }
    return null
  }
}

export const noTi: TiMatch = () => null

/** Public reputation pages an analyst would open next (links only, nothing is sent automatically). */
export function pivotLinks(ip: string): { label: string; url: string }[] {
  const e = encodeURIComponent(ip)
  return [
    { label: 'AbuseIPDB', url: `https://www.abuseipdb.com/check/${e}` },
    { label: 'VirusTotal', url: `https://www.virustotal.com/gui/ip-address/${e}` },
    { label: 'Shodan', url: `https://www.shodan.io/host/${e}` },
  ]
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']

export const READ_ONLY_HINT = 'Read-only demo: run the project locally to triage alerts and toggle rules'

export const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }

export const SEV_COLOR: Record<string, string> = {
  critical: '#f43f5e',
  high: '#f59e0b',
  medium: '#eab308',
  low: '#22c55e',
  info: '#64748b',
}

export const SOURCE_LABEL: Record<string, string> = {
  web: 'Web server',
  linux_auth: 'Linux auth',
  windows: 'Windows',
}

export const SOURCE_COLOR: Record<string, string> = {
  web: '#3b82f6',
  linux_auth: '#a855f7',
  windows: '#06b6d4',
}

export function cap(s: string | null | undefined): string {
  if (!s) return ''
  return s.charAt(0).toUpperCase() + s.slice(1)
}

export function worst(a: string | undefined, b: string | undefined): string | undefined {
  if (!a) return b
  if (!b) return a
  return (SEV_RANK[a] ?? 0) >= (SEV_RANK[b] ?? 0) ? a : b
}

function toDate(ts: string | null | undefined): Date | null {
  if (!ts) return null
  // Backend stores UTC ISO strings like 2026-12-14T09:30:00Z. Treat a missing zone as UTC.
  const iso = /[zZ]|[+-]\d\d:?\d\d$/.test(ts) ? ts : ts.replace(' ', 'T') + 'Z'
  const d = new Date(iso)
  return isNaN(d.getTime()) ? null : d
}

const pad = (n: number) => String(n).padStart(2, '0')

/** Local time, "MM-DD HH:MM". */
export function fmtShort(ts: string | null | undefined): string {
  const d = toDate(ts)
  if (!d) return '-'
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** Local time, "MM-DD HH:MM:SS". */
export function fmtTime(ts: string | null | undefined): string {
  const d = toDate(ts)
  if (!d) return '-'
  return `${fmtShort(ts)}:${pad(d.getSeconds())}`
}

/** Local hour label "HH:00" for a UTC hour bucket "YYYY-MM-DDTHH". */
export function localHourLabel(date: string | undefined, fallback: string): string {
  if (!date) return fallback
  const d = toDate(`${date}:00:00Z`)
  return d ? `${pad(d.getHours())}:00` : fallback
}

export function mitreUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.trim().replace('.', '/')}/`
}

/** Fallback for the "external" pill when the backend does not say. */
export function isExternalIp(ip: string | null | undefined): boolean {
  if (!ip) return false
  if (ip.includes(':')) return !(ip === '::1' || /^f[cd]/i.test(ip) || /^fe80/i.test(ip))
  const p = ip.split('.').map(Number)
  if (p.length !== 4 || p.some(isNaN)) return false
  if (p[0] === 10 || p[0] === 127 || p[0] === 0) return false
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return false
  if (p[0] === 192 && p[1] === 168) return false
  if (p[0] === 169 && p[1] === 254) return false
  return true
}

/** All MITRE techniques an alert maps to: the rule's list, or the alert's own id. */
export function techniquesFor(alert: Alert, rules: Map<string, Rule>): MitreRef[] {
  const rule = rules.get(alert.rule_id)
  if (rule?.mitre?.length) return rule.mitre
  if (alert.mitre_id) {
    return alert.mitre_id.split(',').map((id) => ({ id: id.trim(), name: alert.mitre_name ?? undefined }))
  }
  return []
}

export function ruleMitreId(rule: Rule): string {
  return rule.mitre_id ?? rule.mitre?.[0]?.id ?? ''
}

/** "Open" = not yet triaged. Investigating and closed alerts leave the open queue. */
export function isOpen(a: Alert): boolean {
  return a.status === 'open'
}

export function userHost(user: string | null | undefined, host: string | null | undefined): string {
  return [user, host].filter(Boolean).join(' @ ') || '-'
}
