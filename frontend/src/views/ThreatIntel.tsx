import { useState } from 'react'
import type { FormEvent } from 'react'
import { CheckCircle2, Crosshair, ExternalLink, Search as SearchIcon } from 'lucide-react'
import type { Shared } from '../App'
import { api } from '../api'
import type { TiLookup } from '../api'
import { Card, Empty, Mono, SevBadge, StatusPill, Th } from '../components/ui'
import { fmtShort, pivotLinks } from '../lib'

export default function ThreatIntelView({ threatIntel, openAlert }: Shared) {
  const [ip, setIp] = useState('')
  const [result, setResult] = useState<TiLookup | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const lookup = async (value: string) => {
    const v = value.trim()
    if (!v) return
    setBusy(true)
    setError(null)
    try {
      setResult(await api.tiLookup(v))
    } catch (err) {
      setResult(null)
      setError((err as Error).message.startsWith('400') ? 'Enter an IPv4 or IPv6 address.' : (err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    lookup(ip)
  }

  const indicators = threatIntel?.indicators ?? []
  const matched = threatIntel?.matched_alerts ?? []

  return (
    <div className="space-y-4">
      <div className="flex gap-3 rounded-lg border border-fuchsia-500/30 bg-fuchsia-500/[0.06] px-4 py-3 text-sm text-slate-300">
        <Crosshair size={18} className="mt-0.5 shrink-0 text-fuchsia-300" />
        <div>
          LogHawk checks every stored source IP against a local list of known-bad indicators (single IPs or CIDR ranges).
          Each match raises a <Mono className="text-fuchsia-200">TI-001</Mono> alert, and the IP gets a{' '}
          <span className="font-semibold text-fuchsia-300">TI</span> tag across the dashboard. The list is a plain CSV file
          (<Mono>threat_intel/{threatIntel?.feed ?? 'indicators.csv'}</Mono>) that you can extend. Lookups stay on this server.
          The demo entries use documentation IP ranges.
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="Indicators loaded" value={threatIntel ? indicators.length : '-'} />
        <Stat label="IPs seen in logs that match" value={threatIntel ? matched.length : '-'} />
        <Stat label="Feed file" value={threatIntel ? (threatIntel.feed_present ? 'Loaded' : 'Missing') : '-'} />
      </div>

      <Card title="Look up an IP">
        <form onSubmit={onSubmit} className="flex flex-col gap-2 sm:flex-row">
          <input
            value={ip}
            onChange={(e) => setIp(e.target.value)}
            placeholder="e.g. 203.0.113.66"
            className="min-w-0 flex-1 rounded-md border border-line bg-bg px-3 py-2 font-mono text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-accent"
          />
          <button
            type="submit"
            disabled={busy || !ip.trim()}
            className="flex items-center justify-center gap-1.5 rounded-md bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          >
            <SearchIcon size={14} /> Check
          </button>
        </form>
        <div className="mt-2 flex flex-wrap gap-2 text-xs text-slate-500">
          Try:
          {['203.0.113.66', '198.51.100.23', '8.8.8.8'].map((x) => (
            <button
              key={x}
              onClick={() => {
                setIp(x)
                lookup(x)
              }}
              className="font-mono text-accent hover:underline"
            >
              {x}
            </button>
          ))}
        </div>

        {error && <div className="mt-3 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">{error}</div>}

        {result && (
          <div
            className={`mt-3 rounded-lg border p-4 ${
              result.matched ? 'border-fuchsia-500/40 bg-fuchsia-500/[0.07]' : 'border-emerald-500/30 bg-emerald-500/[0.05]'
            }`}
          >
            <div className="flex flex-wrap items-center gap-2">
              {result.matched ? <Crosshair size={16} className="text-fuchsia-300" /> : <CheckCircle2 size={16} className="text-emerald-300" />}
              <Mono className="text-slate-100">{result.ip}</Mono>
              <span className={result.matched ? 'font-semibold text-fuchsia-200' : 'text-emerald-200'}>
                {result.matched ? 'is on the indicator list' : 'is not on the local indicator list'}
              </span>
            </div>
            {result.matches.map((m) => (
              <div key={m.indicator} className="mt-2 flex flex-wrap items-center gap-2 text-sm text-slate-300">
                <SevBadge severity={m.severity} />
                <span>{m.label}</span>
                <Mono className="text-slate-500">({m.indicator})</Mono>
              </div>
            ))}
            {result.alert && (
              <button onClick={() => openAlert(result.alert!.id)} className="mt-2 flex items-center gap-2 text-sm text-accent hover:underline">
                Open alert #{result.alert.id} <StatusPill status={result.alert.status} />
              </button>
            )}
            <div className="mt-3 flex flex-wrap gap-2">
              {pivotLinks(result.ip).map((l) => (
                <a
                  key={l.label}
                  href={l.url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 rounded-md border border-line bg-bg px-2.5 py-1 text-xs text-slate-300 hover:border-slate-500 hover:text-white"
                >
                  {l.label} <ExternalLink size={11} />
                </a>
              ))}
            </div>
          </div>
        )}
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Matched IPs (TI-001 alerts)" bodyClass="overflow-x-auto">
          {matched.length === 0 ? (
            <Empty>No source IP in the logs matches the list.</Empty>
          ) : (
            <table className="w-full text-[13px]">
              <thead className="border-b border-line">
                <tr>
                  <Th>IP</Th>
                  <Th>Severity</Th>
                  <Th>Events</Th>
                  <Th>Last seen</Th>
                </tr>
              </thead>
              <tbody>
                {matched.map((a) => (
                  <tr key={a.id} onClick={() => openAlert(a.id)} className="cursor-pointer border-b border-line/60 last:border-0 hover:bg-white/[0.03]">
                    <td className="px-4 py-2.5"><Mono className="text-slate-200">{a.source_ip}</Mono></td>
                    <td className="px-4 py-2.5"><SevBadge severity={a.severity} /></td>
                    <td className="px-4 py-2.5"><Mono className="text-slate-300">{a.event_count}</Mono></td>
                    <td className="whitespace-nowrap px-4 py-2.5"><Mono className="text-[12px] text-slate-400">{fmtShort(a.last_seen)}</Mono></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title="Indicator list" bodyClass="overflow-x-auto">
          {indicators.length === 0 ? (
            <Empty>{threatIntel?.feed_present === false ? 'Feed file not found.' : 'No indicators loaded.'}</Empty>
          ) : (
            <table className="w-full text-[13px]">
              <thead className="border-b border-line">
                <tr>
                  <Th>Indicator</Th>
                  <Th>Label</Th>
                  <Th>Severity</Th>
                </tr>
              </thead>
              <tbody>
                {indicators.map((i) => (
                  <tr key={i.indicator} className="border-b border-line/60 last:border-0">
                    <td className="px-4 py-2.5"><Mono className="text-slate-200">{i.indicator}</Mono></td>
                    <td className="px-4 py-2.5 text-slate-300">{i.label}</td>
                    <td className="px-4 py-2.5"><SevBadge severity={i.severity} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </div>
  )
}

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-lg border border-line bg-card px-4 py-3">
      <div className="label !text-[10.5px]">{label}</div>
      <div className="mt-1 font-mono text-xl font-semibold text-white">{value}</div>
    </div>
  )
}
