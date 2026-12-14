import { useMemo } from 'react'
import { ArrowRight } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { Shared } from '../App'
import type { MitreRef } from '../api'
import { Card, Empty, ExternalPill, IpCell, MitreLink, Mono, SevBadge, Th, TiPill } from '../components/ui'
import {
  SEVERITIES,
  SEV_COLOR,
  SEV_RANK,
  SOURCE_COLOR,
  SOURCE_LABEL,
  cap,
  fmtShort,
  isExternalIp,
  isOpen,
  localHourLabel,
  techniquesFor,
  userHost,
  worst,
} from '../lib'

const nf = new Intl.NumberFormat('en-US')

export default function OverviewView({
  overview,
  alerts,
  rulesById,
  status,
  openAlert,
  ti,
  goAlerts,
}: Shared & { goAlerts: () => void }) {
  const open = useMemo(() => alerts.filter(isOpen), [alerts])

  const kpis = overview?.kpis ?? {}
  const sourceRows = useMemo(() => {
    const counts = new Map((overview?.log_sources_24h ?? []).map((r) => [r.source, r.count]))
    return Object.keys(SOURCE_LABEL).map((s) => ({ source: s, count: counts.get(s) ?? 0 }))
  }, [overview])
  const activeSources = kpis.log_sources ?? sourceRows.filter((r) => r.count > 0).length

  const cards = [
    { label: 'Events stored', value: kpis.events_stored ?? status?.events ?? kpis.events_24h, color: '#3b82f6' },
    { label: 'Open alerts', value: open.length, color: '#a855f7' },
    { label: 'Critical', value: open.filter((a) => a.severity === 'critical').length, color: SEV_COLOR.critical },
    { label: 'High', value: open.filter((a) => a.severity === 'high').length, color: SEV_COLOR.high },
    { label: 'Log sources', value: activeSources, color: '#22c55e' },
  ]

  const timeline = useMemo(
    () =>
      (overview?.timeline_24h ?? []).map((t) => {
        const all = t.all ?? (t.info ?? 0) + (t.low ?? 0) + (t.medium ?? 0) + (t.high ?? 0) + (t.critical ?? 0)
        const bad = Math.min(all, t.failed_or_errors ?? all - (t.info ?? 0))
        return { hour: localHourLabel(t.date, t.hour), all, bad, rest: all - bad }
      }),
    [overview],
  )

  const bySeverity = SEVERITIES.map((s) => ({ s, n: open.filter((a) => a.severity === s).length }))
  const maxSev = Math.max(1, ...bySeverity.map((r) => r.n))
  const maxSrc = Math.max(1, ...sourceRows.map((r) => r.count))

  const latest = useMemo(
    () => [...alerts].sort((a, b) => b.last_seen.localeCompare(a.last_seen) || b.id - a.id).slice(0, 6),
    [alerts],
  )

  const topIps = useMemo(() => {
    const ext = new Map((overview?.top_suspicious_ips ?? []).map((r) => [r.ip, r.is_external]))
    const m = new Map<string, { ip: string; alerts: number; worst?: string }>()
    for (const a of alerts) {
      if (!a.source_ip) continue
      const row = m.get(a.source_ip) ?? { ip: a.source_ip, alerts: 0 }
      row.alerts += 1
      row.worst = worst(row.worst, a.severity)
      m.set(a.source_ip, row)
    }
    return [...m.values()]
      .map((r) => ({ ...r, external: ext.has(r.ip) ? Boolean(ext.get(r.ip)) : isExternalIp(r.ip) }))
      .sort((a, b) => (SEV_RANK[b.worst ?? ''] ?? 0) - (SEV_RANK[a.worst ?? ''] ?? 0) || b.alerts - a.alerts)
      .slice(0, 6)
  }, [alerts, overview])

  const mitre = useMemo(() => {
    const m = new Map<string, MitreRef & { count: number; worst?: string }>()
    for (const a of alerts) {
      for (const t of techniquesFor(a, rulesById)) {
        const row = m.get(t.id) ?? { id: t.id, name: t.name, count: 0 }
        row.count += 1
        row.name = row.name || t.name
        row.worst = worst(row.worst, a.severity)
        m.set(t.id, row)
      }
    }
    const names = new Map((overview?.mitre_grid ?? []).map((g) => [g.mitre_id, g.name]))
    return [...m.values()]
      .map((r) => ({ ...r, name: r.name || names.get(r.id) || '' }))
      .sort((a, b) => (SEV_RANK[b.worst ?? ''] ?? 0) - (SEV_RANK[a.worst ?? ''] ?? 0) || b.count - a.count)
  }, [alerts, rulesById, overview])

  return (
    <div className="space-y-4">
      {/* KPI cards */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
        {cards.map((c) => (
          <div key={c.label} className="rounded-lg border border-line bg-card px-4 pb-4 pt-3.5" style={{ borderTop: `3px solid ${c.color}` }}>
            <div className="label">{c.label}</div>
            <div className="mt-2 font-mono text-[28px] font-semibold leading-none text-white">
              {c.value === undefined ? '-' : nf.format(c.value)}
            </div>
          </div>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card
          title="Event timeline (last 24h)"
          className="xl:col-span-2"
          right={
            <div className="flex items-center gap-4 text-xs text-slate-400">
              <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-accent" />All events</span>
              <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-crit" />Failed logins + HTTP errors</span>
            </div>
          }
        >
          {timeline.length === 0 ? (
            <Empty>No events yet.</Empty>
          ) : (
            <div className="h-[370px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={timeline} margin={{ top: 4, right: 8, left: -14, bottom: 0 }} barCategoryGap="18%">
                  <CartesianGrid vertical={false} strokeDasharray="3 3" />
                  <XAxis dataKey="hour" tick={{ fill: '#64748b', fontSize: 11 }} tickLine={false} axisLine={{ stroke: '#1f2937' }} interval="preserveStartEnd" minTickGap={18} />
                  <YAxis tick={{ fill: '#64748b', fontSize: 11 }} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip content={<TimelineTip />} />
                  <Bar dataKey="bad" stackId="a" fill="#f43f5e" name="Failed logins + HTTP errors" />
                  <Bar dataKey="rest" stackId="a" fill="#3b82f6" name="All events" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Card>

        <div className="grid gap-4">
          <Card title="Open alerts by severity">
            <div className="space-y-3">
              {bySeverity.map(({ s, n }) => (
                <BarRow key={s} label={cap(s)} value={n} max={maxSev} color={SEV_COLOR[s]} />
              ))}
            </div>
          </Card>
          <Card title="Log sources (24h)">
            <div className="space-y-3">
              {sourceRows.map((r) => (
                <BarRow key={r.source} label={SOURCE_LABEL[r.source]} value={r.count} max={maxSrc} color={SOURCE_COLOR[r.source]} />
              ))}
            </div>
          </Card>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card
          title="Latest alerts"
          className="xl:col-span-2"
          bodyClass=""
          right={
            <button onClick={goAlerts} className="flex items-center gap-1 text-xs font-medium text-accent hover:text-blue-300">
              View all <ArrowRight size={13} />
            </button>
          }
        >
          {latest.length === 0 ? (
            <Empty>No alerts yet.</Empty>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="border-b border-line">
                  <tr>
                    <Th>Severity</Th>
                    <Th>Rule</Th>
                    <Th>Source IP</Th>
                    <Th>User / Host</Th>
                    <Th>Last seen</Th>
                  </tr>
                </thead>
                <tbody>
                  {latest.map((a) => (
                    <tr key={a.id} onClick={() => openAlert(a.id)} className="cursor-pointer border-b border-line/60 last:border-0 hover:bg-white/[0.03]">
                      <td className="px-4 py-2.5"><SevBadge severity={a.severity} /></td>
                      <td className="px-4 py-2.5 text-slate-100">{a.rule_title}</td>
                      <td className="px-4 py-2.5"><IpCell ip={a.source_ip} ti={ti} /></td>
                      <td className="px-4 py-2.5 text-slate-300">{userHost(a.username, a.hostname)}</td>
                      <td className="px-4 py-2.5"><Mono className="text-slate-400">{fmtShort(a.last_seen)}</Mono></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Top suspicious IPs" bodyClass="">
          {topIps.length === 0 ? (
            <Empty>No suspicious IPs.</Empty>
          ) : (
            <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-line">
                <tr>
                  <Th>IP</Th>
                  <Th className="text-right">Alerts</Th>
                  <Th className="text-right">Worst</Th>
                </tr>
              </thead>
              <tbody>
                {topIps.map((r) => (
                  <tr key={r.ip} className="border-b border-line/60 last:border-0">
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <Mono className="text-slate-200">{r.ip}</Mono>
                        {r.external && <ExternalPill />}
                        <TiPill ind={ti(r.ip)} />
                      </div>
                    </td>
                    <td className="px-4 py-2.5 text-right"><Mono>{r.alerts}</Mono></td>
                    <td className="px-4 py-2.5 text-right">{r.worst && <SevBadge severity={r.worst} />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          )}
        </Card>
      </div>

      <Card title="MITRE ATT&CK techniques detected">
        {mitre.length === 0 ? (
          <Empty>No techniques detected yet.</Empty>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
            {mitre.map((t) => (
              <div
                key={t.id}
                className="flex min-w-0 items-center justify-between gap-3 rounded-md border border-line bg-bg/60 py-2.5 pl-3 pr-3.5"
                style={{ borderLeft: `4px solid ${SEV_COLOR[t.worst ?? 'info']}` }}
              >
                <div className="min-w-0">
                  <MitreLink id={t.id} withIcon />
                  <div className="truncate text-[13px] text-slate-300" title={t.name}>{t.name || 'Technique'}</div>
                </div>
                <div className="text-right">
                  <div className="font-mono text-lg font-semibold text-white">{t.count}</div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">{t.count === 1 ? 'alert' : 'alerts'}</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  )
}

function BarRow({ label, value, max, color }: { label: string; value: number; max: number; color: string }) {
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-[13px]">
        <span className="text-slate-300">{label}</span>
        <span className="font-mono text-slate-200">{nf.format(value)}</span>
      </div>
      <div className="h-2 overflow-hidden rounded-full bg-line">
        <div className="h-full rounded-full transition-all duration-500" style={{ width: `${(value / max) * 100}%`, background: color }} />
      </div>
    </div>
  )
}

function TimelineTip({ active, payload, label }: { active?: boolean; payload?: { payload: { all: number; bad: number } }[]; label?: string }) {
  if (!active || !payload?.length) return null
  const d = payload[0].payload
  return (
    <div className="rounded-md border border-line bg-[#0f1523] px-3 py-2 text-xs shadow-xl">
      <div className="mb-1 font-mono text-slate-400">{label}</div>
      <div className="flex items-center gap-2 text-slate-200">
        <span className="h-2 w-2 rounded-full bg-accent" /> All events <span className="ml-auto pl-4 font-mono">{d.all}</span>
      </div>
      <div className="flex items-center gap-2 text-slate-200">
        <span className="h-2 w-2 rounded-full bg-crit" /> Failed logins + HTTP errors <span className="ml-auto pl-4 font-mono">{d.bad}</span>
      </div>
    </div>
  )
}
