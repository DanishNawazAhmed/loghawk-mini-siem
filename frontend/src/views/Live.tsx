import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Activity, FolderInput, Info, Monitor, Pause, Play, Radio, Crosshair, Timer } from 'lucide-react'
import type { Shared } from '../App'
import { api } from '../api'
import type { LiveAlert, LiveEvent } from '../api'
import { Card, Empty, IpCell, Mono, SevBadge, Th } from '../components/ui'
import { SOURCE_COLOR, SOURCE_LABEL, fmtTime } from '../lib'

const LIVE_POLL_MS = 2000
const KEEP_EVENTS = 150
const KEEP_ALERTS = 30

function fmtLatency(s: number | null | undefined): string {
  // Negative = the alert was raised earlier and later grew with new evidence; no single latency applies.
  if (s === null || s === undefined || s < 0) return '-'
  if (s < 1) return `${Math.round(s * 1000)} ms`
  return `${s.toFixed(2)} s`
}

export default function LiveView({ status, threatIntel, readOnly, openAlert, ti }: Shared) {
  const [events, setEvents] = useState<LiveEvent[]>([])
  const [alerts, setAlerts] = useState<LiveAlert[]>([])
  const [perMinute, setPerMinute] = useState<number | null>(null)
  const [serverTime, setServerTime] = useState<string | null>(null)
  const [paused, setPaused] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [freshIds, setFreshIds] = useState<Set<number>>(new Set())
  const [freshAlertIds, setFreshAlertIds] = useState<Set<number>>(new Set())
  const cursor = useRef<{ ev: number | null; al: number | null }>({ ev: null, al: null })
  const busy = useRef(false)

  const poll = useCallback(async () => {
    if (busy.current) return
    busy.current = true
    try {
      const first = cursor.current.ev === null
      const r = await api.live(cursor.current.ev, cursor.current.al)
      cursor.current = { ev: r.last_id, al: r.last_alert_id }
      setPerMinute(r.events_last_minute)
      setServerTime(r.server_time)
      setError(null)
      if (r.events.length) {
        const incoming = [...r.events].reverse()
        setEvents((prev) => [...incoming, ...prev].slice(0, KEEP_EVENTS))
        setFreshIds(first ? new Set() : new Set(r.events.map((e) => e.id)))
      } else {
        setFreshIds(new Set())
      }
      if (r.alerts.length) {
        const incoming = [...r.alerts].reverse()
        setAlerts((prev) => [...incoming, ...prev].slice(0, KEEP_ALERTS))
        setFreshAlertIds(first ? new Set() : new Set(r.alerts.map((a) => a.id)))
      } else {
        setFreshAlertIds(new Set())
      }
    } catch (e) {
      setError((e as Error).message)
    } finally {
      busy.current = false
    }
  }, [])

  useEffect(() => {
    if (paused) return
    poll()
    const t = window.setInterval(poll, LIVE_POLL_MS)
    return () => window.clearInterval(t)
  }, [poll, paused])

  const latencies = alerts.map((a) => a.detect_latency_s).filter((x): x is number => typeof x === 'number' && x >= 0)
  const lastLatency = latencies.length ? latencies[0] : null
  const tailer = status?.tailer
  const winlog = status?.winlog
  const winChannels = Object.entries(winlog?.channels ?? {})
  const winErrors = winChannels.filter(([, c]) => c.error)

  return (
    <div className="space-y-4">
      {readOnly && (
        <div className="flex gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-100">
          <Info size={18} className="mt-0.5 shrink-0 text-amber-300" />
          <div>
            <span className="font-semibold text-amber-200">Public demo: no live sources are connected.</span> This page polls
            the server every 2 seconds, but the hosted demo is read-only, so the feed below shows the stored{' '}
            <span className="font-semibold">simulated</span> data and stays still. Run LogHawk on your own PC to watch
            events arrive: start it with <Mono>start.bat</Mono>, then press <span className="font-semibold">Stream</span> or run{' '}
            <Mono>python backend/demo_live.py</Mono>, which times each step.
          </div>
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Kpi icon={<Activity size={14} />} label="Events in last minute" value={perMinute ?? '-'} />
        <Kpi
          icon={<Timer size={14} />}
          label="Last detection latency"
          value={fmtLatency(lastLatency)}
          hint="Time from the newest evidence event being stored to the alert being raised"
        />
        <Kpi icon={<Radio size={14} />} label="Polling" value={paused ? 'Paused' : 'Every 2 s'} />
        <Kpi icon={<Timer size={14} />} label="Server time" value={serverTime ? fmtTime(serverTime) : '-'} />
      </div>

      <Card title="Collection pipeline" bodyClass="grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-4">
        <Source
          icon={<FolderInput size={15} />}
          name="Log folder watcher"
          state={readOnly ? 'off' : tailer?.running ? 'on' : 'off'}
          detail={
            readOnly
              ? 'Off in the hosted demo'
              : tailer
                ? `${tailer.lines_ingested} lines read · last check ${fmtTime(tailer.last_poll_at)}`
                : 'No status yet'
          }
          note="Reads new lines dropped into sample_logs/inbox/ (web, linux_auth, windows)"
        />
        <Source
          icon={<Monitor size={15} />}
          name="Windows Event Log"
          state={winlog?.running ? (winErrors.length ? 'warn' : 'on') : 'off'}
          detail={
            !winlog
              ? 'No status yet'
              : winlog.running
                ? `${winlog.lines_ingested ?? 0} events read · last check ${fmtTime(winlog.last_poll_at)}`
                : readOnly
                  ? 'Off in the hosted demo (it reads the Windows PC LogHawk runs on)'
                  : !winlog.supported
                    ? 'Needs Windows (this server is not on Windows)'
                    : "Off: set SIEM_WINLOG=1 to read this PC's event logs"
          }
          note={
            winErrors.length
              ? winErrors.map(([ch, c]) => `${ch}: ${c.error}`).join(' · ')
              : winChannels.length
                ? `Channels: ${winChannels.map(([ch]) => ch.replace('Microsoft-Windows-', '')).join(', ')}`
                : 'Security (4624, 4625, 4688, 4720, 1102...), System (7045), PowerShell (4104)'
          }
        />
        <Source
          icon={<Play size={15} />}
          name="Attack simulator"
          state={status?.streaming ? 'on' : 'off'}
          detail={status?.streaming ? `${status.live_events_sent ?? 0} simulated events sent` : 'Stopped'}
          note="Generates simulated events. Use the Stream button at the top."
        />
        <Source
          icon={<Crosshair size={15} />}
          name="Threat intel feed"
          state={threatIntel?.feed_present ? 'on' : 'off'}
          detail={
            threatIntel
              ? `${threatIntel.indicators.length} indicators · ${threatIntel.matched_alerts.length} matched IPs`
              : 'No status yet'
          }
          note={`Local list: threat_intel/${threatIntel?.feed ?? 'indicators.csv'}`}
        />
      </Card>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">Live poll failed: {error}</div>
      )}

      <div className="grid gap-4 xl:grid-cols-[1fr_420px]">
        <Card
          title="Event stream (newest first)"
          bodyClass="overflow-x-auto"
          right={
            <button
              onClick={() => setPaused((p) => !p)}
              className="flex items-center gap-1.5 rounded-md border border-line bg-bg px-2.5 py-1 text-xs text-slate-300 hover:border-slate-500"
            >
              {paused ? <Play size={12} /> : <Pause size={12} />}
              {paused ? 'Resume' : 'Pause'}
            </button>
          }
        >
          {events.length === 0 ? (
            <Empty>No events yet.</Empty>
          ) : (
            <table className="w-full text-[13px]">
              <thead className="border-b border-line">
                <tr>
                  <Th>Time</Th>
                  <Th>Source</Th>
                  <Th>Type</Th>
                  <Th>Severity</Th>
                  <Th>Source IP</Th>
                  <Th>Details</Th>
                </tr>
              </thead>
              <tbody>
                {events.map((e) => (
                  <tr key={e.id} className={`border-b border-line/60 last:border-0 ${freshIds.has(e.id) ? 'row-new' : ''}`}>
                    <td className="whitespace-nowrap px-4 py-2"><Mono className="text-[12px] text-slate-400">{fmtTime(e.timestamp)}</Mono></td>
                    <td className="whitespace-nowrap px-4 py-2">
                      <span className="inline-flex items-center gap-1.5 text-slate-300">
                        <span className="h-2 w-2 rounded-full" style={{ background: SOURCE_COLOR[e.source_type] ?? '#64748b' }} />
                        {SOURCE_LABEL[e.source_type] ?? e.source_type}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-2"><Mono className="text-[12px] text-slate-200">{e.event_type}</Mono></td>
                    <td className="px-4 py-2"><SevBadge severity={e.severity} /></td>
                    <td className="whitespace-nowrap px-4 py-2"><IpCell ip={e.source_ip} ti={ti} className="text-[12px] text-slate-300" /></td>
                    <td className="max-w-[320px] truncate px-4 py-2 text-slate-400" title={e.message ?? ''}>{e.message ?? '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title="New alerts" bodyClass="divide-y divide-line/60">
          {alerts.length === 0 ? (
            <Empty>No alerts yet.</Empty>
          ) : (
            alerts.map((a) => (
              <button
                key={a.id}
                onClick={() => openAlert(a.id)}
                className={`block w-full px-4 py-3 text-left hover:bg-white/[0.03] ${freshAlertIds.has(a.id) ? 'row-new' : ''}`}
              >
                <div className="flex items-center gap-2">
                  <SevBadge severity={a.severity} />
                  <span className="min-w-0 flex-1 truncate text-sm font-medium text-slate-100">{a.rule_title}</span>
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                  <Mono className="text-[11.5px]">{a.rule_id}</Mono>
                  <IpCell ip={a.source_ip} ti={ti} className="text-[11.5px] text-slate-400" />
                  <span>{fmtTime(a.created_at ?? a.last_seen)}</span>
                  <span className="ml-auto inline-flex items-center gap-1 text-slate-300" title="Detection latency">
                    <Timer size={11} /> {fmtLatency(a.detect_latency_s)}
                  </span>
                </div>
              </button>
            ))
          )}
        </Card>
      </div>
    </div>
  )
}

function Kpi({ icon, label, value, hint }: { icon: ReactNode; label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="rounded-lg border border-line bg-card px-4 py-3" title={hint}>
      <div className="label flex items-center gap-1.5 !text-[10.5px]">{icon}{label}</div>
      <div className="mt-1 font-mono text-xl font-semibold text-white">{value}</div>
    </div>
  )
}

const STATE_STYLE = {
  on: { dot: 'bg-low', text: 'text-emerald-300', label: 'Running' },
  warn: { dot: 'bg-high', text: 'text-amber-300', label: 'Partly running' },
  off: { dot: 'bg-slate-600', text: 'text-slate-400', label: 'Off' },
}

function Source({ icon, name, state, detail, note }: { icon: ReactNode; name: string; state: 'on' | 'warn' | 'off'; detail: string; note: string }) {
  const st = STATE_STYLE[state]
  return (
    <div className="rounded-lg border border-line bg-bg/50 p-3">
      <div className="flex items-center gap-2">
        <span className="text-slate-400">{icon}</span>
        <span className="flex-1 text-sm font-semibold text-slate-100">{name}</span>
        <span className={`flex items-center gap-1.5 text-[11px] font-semibold ${st.text}`}>
          <span className={`h-2 w-2 rounded-full ${st.dot}`} />
          {st.label}
        </span>
      </div>
      <div className="mt-1.5 text-[12.5px] text-slate-300">{detail}</div>
      <div className="mt-1 text-[11.5px] leading-snug text-slate-500">{note}</div>
    </div>
  )
}
