import { Fragment, useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { ChevronLeft, ChevronRight, Search as SearchIcon } from 'lucide-react'
import { api } from '../api'
import type { SiemEvent } from '../api'
import { Card, Empty, IpCell, Mono, SevBadge, Th } from '../components/ui'
import { SOURCE_COLOR, SOURCE_LABEL, fmtTime } from '../lib'
import type { TiMatch } from '../lib'

const PAGE = 50
const RANGES = [
  { id: '1h', label: 'Last 1 hour', ms: 3600e3 },
  { id: '6h', label: 'Last 6 hours', ms: 6 * 3600e3 },
  { id: '24h', label: 'Last 24 hours', ms: 24 * 3600e3 },
  { id: '7d', label: 'Last 7 days', ms: 7 * 24 * 3600e3 },
  { id: 'all', label: 'All time', ms: 0 },
]
const SOURCES = ['', 'web', 'linux_auth', 'windows']
const EXAMPLES = ['ip:203.0.113.66', 'user:j.smith', 'source:windows', 'type:auth_failure', 'sqlmap']

const isoNoMs = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, 'Z')

export default function SearchView({ ti }: { ti: TiMatch }) {
  const [input, setInput] = useState('')
  const [query, setQuery] = useState('')
  const [range, setRange] = useState('24h')
  const [source, setSource] = useState('')
  const [offset, setOffset] = useState(0)
  const [items, setItems] = useState<SiemEvent[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [openId, setOpenId] = useState<number | null>(null)
  const [detail, setDetail] = useState<SiemEvent | null>(null)

  const run = useCallback(async () => {
    setLoading(true)
    const r = RANGES.find((x) => x.id === range)!
    try {
      const res = await api.events({
        q: query,
        source: source || undefined,
        from: r.ms ? isoNoMs(new Date(Date.now() - r.ms)) : undefined,
        limit: PAGE,
        offset,
      })
      setItems(res.items)
      setTotal(res.total)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [query, range, source, offset])

  useEffect(() => {
    run()
  }, [run])

  useEffect(() => {
    if (openId === null) return setDetail(null)
    let live = true
    api.event(openId).then((e) => live && setDetail(e)).catch(() => live && setDetail(null))
    return () => {
      live = false
    }
  }, [openId])

  const submit = (e?: FormEvent) => {
    e?.preventDefault()
    setOffset(0)
    setOpenId(null)
    setQuery(input.trim())
  }

  const addExample = (ex: string) => {
    const next = input.trim() ? `${input.trim()} ${ex}` : ex
    setInput(next)
    setOffset(0)
    setQuery(next)
  }

  const page = Math.floor(offset / PAGE) + 1
  const pages = Math.max(1, Math.ceil(total / PAGE))

  return (
    <div className="space-y-4">
      <Card>
        <form onSubmit={submit} className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-[280px] flex-1">
            <SearchIcon size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
            <input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="ip:203.0.113.66 user:j.smith source:web type:auth_failure  or free text"
              className="w-full rounded-md border border-line bg-bg py-2 pl-9 pr-3 font-mono text-[13px] text-slate-100 placeholder:text-slate-600 focus:border-accent focus:outline-none"
            />
          </div>
          <select
            value={range}
            onChange={(e) => {
              setRange(e.target.value)
              setOffset(0)
            }}
            className="rounded-md border border-line bg-bg px-3 py-2 text-sm text-slate-200 focus:border-accent focus:outline-none"
          >
            {RANGES.map((r) => (
              <option key={r.id} value={r.id}>{r.label}</option>
            ))}
          </select>
          <button type="submit" className="rounded-md bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-blue-500">
            Search
          </button>
        </form>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          {SOURCES.map((s) => (
            <button
              key={s || 'all'}
              onClick={() => {
                setSource(s)
                setOffset(0)
              }}
              className={`flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
                source === s ? 'border-accent bg-accent/15 text-blue-200' : 'border-line text-slate-400 hover:text-slate-200'
              }`}
            >
              {s && <span className="h-2 w-2 rounded-full" style={{ background: SOURCE_COLOR[s] }} />}
              {s ? SOURCE_LABEL[s] : 'All sources'}
            </button>
          ))}
          <span className="mx-2 h-4 w-px bg-line" />
          <span className="text-xs text-slate-500">Try:</span>
          {EXAMPLES.map((ex) => (
            <button key={ex} onClick={() => addExample(ex)} className="rounded border border-line bg-bg px-2 py-0.5 font-mono text-[11.5px] text-slate-400 hover:text-slate-200">
              {ex}
            </button>
          ))}
        </div>
      </Card>

      <Card
        bodyClass=""
        title={
          <span>
            Events <span className="ml-2 font-mono normal-case tracking-normal text-slate-300">{total.toLocaleString()} found</span>
            {loading && <span className="ml-2 normal-case tracking-normal text-slate-500">loading...</span>}
          </span>
        }
        right={
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span className="font-mono">
              {total ? `${offset + 1}-${Math.min(offset + PAGE, total)}` : '0'} of {total.toLocaleString()}
            </span>
            <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))} className="rounded border border-line p-1 hover:text-white disabled:opacity-40" aria-label="Previous page">
              <ChevronLeft size={14} />
            </button>
            <span>Page {page} / {pages}</span>
            <button disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)} className="rounded border border-line p-1 hover:text-white disabled:opacity-40" aria-label="Next page">
              <ChevronRight size={14} />
            </button>
          </div>
        }
      >
        {error && <div className="border-b border-line px-4 py-2 text-sm text-rose-300">Search failed: {error}</div>}
        {!loading && items.length === 0 ? (
          <Empty>No events match. Try a wider time range or fewer filters.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-[13px]">
              <thead className="border-b border-line">
                <tr>
                  <Th>Time</Th>
                  <Th>Source</Th>
                  <Th>Type</Th>
                  <Th>Severity</Th>
                  <Th>Source IP</Th>
                  <Th>User</Th>
                  <Th>Host</Th>
                  <Th>Message</Th>
                </tr>
              </thead>
              <tbody>
                {items.map((e) => (
                  <Fragment key={e.id}>
                    <tr
                      onClick={() => setOpenId(openId === e.id ? null : e.id)}
                      className={`cursor-pointer border-b border-line/60 hover:bg-white/[0.03] ${openId === e.id ? 'bg-white/[0.04]' : ''}`}
                    >
                      <td className="whitespace-nowrap px-4 py-2"><Mono className="text-[12px] text-slate-400">{fmtTime(e.timestamp)}</Mono></td>
                      <td className="whitespace-nowrap px-4 py-2">
                        <span className="flex items-center gap-1.5 text-slate-300">
                          <span className="h-2 w-2 rounded-full" style={{ background: SOURCE_COLOR[e.source_type] }} />
                          {SOURCE_LABEL[e.source_type] ?? e.source_type}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2"><Mono className="text-[12px] text-slate-200">{e.event_type}</Mono></td>
                      <td className="px-4 py-2"><SevBadge severity={e.severity} /></td>
                      <td className="whitespace-nowrap px-4 py-2"><IpCell ip={e.source_ip} ti={ti} className="text-[12px] text-slate-300" /></td>
                      <td className="px-4 py-2 text-slate-300">{e.username ?? '-'}</td>
                      <td className="px-4 py-2 text-slate-300">{e.hostname ?? '-'}</td>
                      <td className="max-w-[420px] truncate px-4 py-2 text-slate-400" title={e.message ?? ''}>{e.message}</td>
                    </tr>
                    {openId === e.id && (
                      <tr className="border-b border-line/60 bg-bg">
                        <td colSpan={8} className="px-4 py-3">
                          <EventDetail event={detail ?? e} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

function EventDetail({ event }: { event: SiemEvent }) {
  const { raw_log, ...normalized } = event
  return (
    <div className="grid gap-3 lg:grid-cols-2">
      <div className="min-w-0">
        <div className="mb-1 text-[11px] uppercase tracking-wider text-slate-500">Normalized event (JSON)</div>
        <pre className="max-h-[360px] overflow-auto rounded border border-line bg-black/40 p-3 font-mono text-[12px] leading-relaxed text-sky-200">
          {JSON.stringify(normalized, null, 2)}
        </pre>
      </div>
      <div className="min-w-0">
        <div className="mb-1 text-[11px] uppercase tracking-wider text-slate-500">Raw log</div>
        <pre className="whitespace-pre-wrap break-all rounded border border-line bg-black/40 p-3 font-mono text-[12px] leading-relaxed text-emerald-200">
          {raw_log ?? '(raw log not available)'}
        </pre>
      </div>
    </div>
  )
}
