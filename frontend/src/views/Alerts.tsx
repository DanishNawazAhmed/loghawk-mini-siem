import { useEffect, useState } from 'react'
import type { Shared } from '../App'
import { api } from '../api'
import type { Alert } from '../api'
import { Card, Empty, MitreLink, Mono, SevBadge, StatusPill, Th } from '../components/ui'
import { SEVERITIES, cap, fmtShort, techniquesFor, userHost } from '../lib'

const STATUS_OPTS = ['open', 'investigating', 'closed', 'all'] as const
const SEV_OPTS = ['all', ...SEVERITIES] as const

export default function AlertsView({ rulesById, version, openAlert }: Shared) {
  const [status, setStatus] = useState<(typeof STATUS_OPTS)[number]>('open')
  const [severity, setSeverity] = useState<(typeof SEV_OPTS)[number]>('all')
  const [items, setItems] = useState<Alert[]>([])
  const [total, setTotal] = useState(0)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let live = true
    api
      .alerts({
        status: status === 'all' ? undefined : status,
        severity: severity === 'all' ? undefined : severity,
        limit: 500,
      })
      .then((r) => {
        if (!live) return
        setItems(r.items)
        setTotal(r.total)
        setError(null)
        setLoaded(true)
      })
      .catch((e: Error) => live && setError(e.message))
    return () => {
      live = false
    }
  }, [status, severity, version])

  return (
    <Card
      bodyClass=""
      title={
        <span>
          Alerts <span className="ml-2 font-mono normal-case tracking-normal text-slate-300">{total} matching</span>
        </span>
      }
      right={
        <div className="flex flex-wrap items-center gap-4">
          <Segmented label="Status" options={STATUS_OPTS} value={status} onChange={setStatus} />
          <Segmented label="Severity" options={SEV_OPTS} value={severity} onChange={setSeverity} />
        </div>
      }
    >
      {error && <div className="border-b border-line px-4 py-2 text-sm text-rose-300">Could not load alerts: {error}</div>}
      {loaded && items.length === 0 ? (
        <Empty>No alerts match these filters.</Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-line">
              <tr>
                <Th>Severity</Th>
                <Th>Rule</Th>
                <Th>MITRE</Th>
                <Th>Source IP</Th>
                <Th>User / Host</Th>
                <Th>Status</Th>
                <Th>Last seen</Th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.id} onClick={() => openAlert(a.id)} className="cursor-pointer border-b border-line/60 last:border-0 hover:bg-white/[0.03]">
                  <td className="px-4 py-3 align-top"><SevBadge severity={a.severity} /></td>
                  <td className="px-4 py-3 align-top">
                    <div className="text-slate-100">{a.rule_title}</div>
                    <Mono className="text-[11.5px] text-slate-500">{a.rule_id}</Mono>
                  </td>
                  <td className="px-4 py-3 align-top">
                    <div className="flex flex-col gap-0.5">
                      {techniquesFor(a, rulesById).map((t) => <MitreLink key={t.id} id={t.id} />)}
                    </div>
                  </td>
                  <td className="px-4 py-3 align-top"><Mono className="text-slate-300">{a.source_ip ?? '-'}</Mono></td>
                  <td className="px-4 py-3 align-top text-slate-300">{userHost(a.username, a.hostname)}</td>
                  <td className="px-4 py-3 align-top"><StatusPill status={a.status} /></td>
                  <td className="px-4 py-3 align-top"><Mono className="text-slate-400">{fmtShort(a.last_seen)}</Mono></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

function Segmented<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string
  options: readonly T[]
  value: T
  onChange: (v: T) => void
}) {
  return (
    <div className="flex items-center gap-2">
      <span className="text-xs text-slate-500">{label}</span>
      <div className="flex overflow-hidden rounded-md border border-line">
        {options.map((o) => (
          <button
            key={o}
            onClick={() => onChange(o)}
            className={`px-2.5 py-1 text-xs font-medium transition-colors ${
              value === o ? 'bg-accent text-white' : 'bg-bg text-slate-400 hover:text-slate-200'
            }`}
          >
            {cap(o)}
          </button>
        ))}
      </div>
    </div>
  )
}
