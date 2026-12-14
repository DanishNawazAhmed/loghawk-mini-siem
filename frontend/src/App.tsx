import { useCallback, useEffect, useMemo, useState } from 'react'
import { Activity, Bell, Crosshair, LayoutDashboard, ListChecks, Lock, Play, Search as SearchIcon, ShieldAlert, Square } from 'lucide-react'
import { api } from './api'
import type { Alert, Overview, Rule, Status, ThreatIntel } from './api'
import { READ_ONLY_HINT, buildTiMatch, fmtShort, isOpen } from './lib'
import type { TiMatch } from './lib'
import OverviewView from './views/Overview'
import AlertsView from './views/Alerts'
import SearchView from './views/Search'
import RulesView from './views/Rules'
import LiveView from './views/Live'
import ThreatIntelView from './views/ThreatIntel'
import AlertDrawer from './components/AlertDrawer'

type Tab = 'overview' | 'live' | 'alerts' | 'search' | 'intel' | 'rules'
const TABS: Tab[] = ['overview', 'live', 'alerts', 'search', 'intel', 'rules']
const POLL_MS = 5000

export interface Shared {
  overview: Overview | null
  alerts: Alert[]
  rules: Rule[]
  rulesById: Map<string, Rule>
  status: Status | null
  version: number
  readOnly: boolean
  threatIntel: ThreatIntel | null
  ti: TiMatch
  refresh: () => Promise<void>
  openAlert: (id: number) => void
}

export default function App() {
  const [tab, setTab] = useState<Tab>(() => {
    const h = window.location.hash.replace('#', '')
    return (TABS.includes(h as Tab) ? h : 'overview') as Tab
  })
  const [overview, setOverview] = useState<Overview | null>(null)
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [rules, setRules] = useState<Rule[]>([])
  const [status, setStatus] = useState<Status | null>(null)
  const [threatIntel, setThreatIntel] = useState<ThreatIntel | null>(null)
  const [online, setOnline] = useState(true)
  const [version, setVersion] = useState(0)
  const [drawerId, setDrawerId] = useState<number | null>(null)
  const [streamBusy, setStreamBusy] = useState(false)

  const refresh = useCallback(async () => {
    const [ov, al, ru, st, ti] = await Promise.allSettled([
      api.overview(),
      api.alerts({ limit: 500 }),
      api.rules(),
      api.status(),
      api.threatIntel(),
    ])
    if (ov.status === 'fulfilled') setOverview(ov.value)
    if (al.status === 'fulfilled') setAlerts(al.value.items)
    if (ru.status === 'fulfilled') setRules(ru.value)
    if (st.status === 'fulfilled') setStatus(st.value)
    if (ti.status === 'fulfilled') setThreatIntel(ti.value)
    setOnline(ov.status === 'fulfilled' || st.status === 'fulfilled')
    setVersion((v) => v + 1)
  }, [])

  useEffect(() => {
    refresh()
    const t = window.setInterval(refresh, POLL_MS)
    return () => window.clearInterval(t)
  }, [refresh])

  useEffect(() => {
    if (window.location.hash !== `#${tab}`) window.history.replaceState(null, '', `#${tab}`)
  }, [tab])

  useEffect(() => {
    const onHash = () => {
      const h = window.location.hash.replace('#', '')
      if (TABS.includes(h as Tab)) setTab(h as Tab)
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const tiMatch = useMemo(() => buildTiMatch(threatIntel), [threatIntel])
  const rulesById = useMemo(() => new Map(rules.map((r) => [r.id, r])), [rules])
  const openCount = alerts.filter(isOpen).length
  const newest = overview?.last_event_at ?? overview?.newest_event?.timestamp ?? null
  const streaming = Boolean(status?.streaming ?? overview?.streaming)
  const readOnly = Boolean(status?.read_only)

  const toggleStream = async () => {
    setStreamBusy(true)
    try {
      await api.stream(!streaming)
      await refresh()
    } finally {
      setStreamBusy(false)
    }
  }

  const shared: Shared = {
    overview,
    alerts,
    rules,
    rulesById,
    status,
    version,
    readOnly,
    threatIntel,
    ti: tiMatch,
    refresh,
    openAlert: setDrawerId,
  }

  const tabs: { id: Tab; label: string; icon: typeof Bell }[] = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'live', label: 'Live', icon: Activity },
    { id: 'alerts', label: 'Alerts', icon: Bell },
    { id: 'search', label: 'Search', icon: SearchIcon },
    { id: 'intel', label: 'Threat Intel', icon: Crosshair },
    { id: 'rules', label: 'Rules', icon: ListChecks },
  ]

  return (
    <div className="min-h-screen bg-bg">
      <nav className="sticky top-0 z-30 border-b border-line bg-bg/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1500px] flex-wrap items-center gap-x-6 px-4 pt-2 lg:h-14 lg:flex-nowrap lg:px-5 lg:pt-0">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="text-accent" size={22} />
            <span className="text-[17px] font-bold tracking-tight text-white">LogHawk</span>
            <span className="rounded-full border border-accent/40 bg-accent/10 px-2 py-px text-[10.5px] font-semibold uppercase tracking-wider text-blue-300">
              mini SIEM
            </span>
          </div>

          <div className="order-last -mx-1 flex h-11 w-full items-stretch gap-0.5 overflow-x-auto [scrollbar-width:none] sm:gap-1 lg:order-none lg:mx-0 lg:h-full lg:w-auto lg:overflow-visible">
            {tabs.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                onClick={() => setTab(id)}
                className={`relative flex shrink-0 items-center gap-1.5 px-2.5 text-sm sm:gap-2 sm:px-3 font-medium transition-colors ${
                  tab === id ? 'text-white' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon size={15} className="hidden sm:block" />
                {label}
                {id === 'alerts' && openCount > 0 && (
                  <span className="rounded-full bg-crit px-1.5 py-px font-mono text-[10.5px] font-bold text-white">
                    {openCount}
                  </span>
                )}
                {tab === id && <span className="absolute inset-x-2 -bottom-px h-0.5 rounded bg-accent" />}
              </button>
            ))}
          </div>

          <div className="ml-auto flex items-center gap-3 lg:gap-4">
            {readOnly ? (
              <span
                title={READ_ONLY_HINT}
                className="flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-300"
              >
                <Lock size={12} />
                Read-only demo
              </span>
            ) : (
            <button
              onClick={toggleStream}
              disabled={streamBusy || !online}
              title="Simulator: send a new realistic event every few seconds"
              className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-50 ${
                streaming
                  ? 'border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20'
                  : 'border-line bg-card text-slate-300 hover:border-slate-600'
              }`}
            >
              {streaming ? <Square size={12} /> : <Play size={12} />}
              {streaming ? 'Stop' : 'Stream'}
              <span className="-ml-0.5 hidden sm:inline">{streaming ? 'live stream' : 'live events'}</span>
            </button>
            )}
            <div className="flex items-center gap-2 text-xs text-slate-400">
              {online ? (
                <>
                  <span className="relative flex h-2.5 w-2.5">
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-low opacity-60" />
                    <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-low" />
                  </span>
                  <span>
                    Live<span className="hidden sm:inline"> · newest event <span className="font-mono text-slate-200">{fmtShort(newest)}</span></span>
                  </span>
                </>
              ) : (
                <>
                  <span className="inline-flex h-2.5 w-2.5 rounded-full bg-crit" />
                  <span className="text-rose-300">
                    {readOnly ? 'Backend waking up or offline' : 'Backend offline (start it with start.bat)'}
                  </span>
                </>
              )}
            </div>
          </div>
        </div>
      </nav>

      <main className="mx-auto max-w-[1500px] px-3 py-4 sm:px-5 sm:py-5">
        {tab === 'overview' && <OverviewView {...shared} goAlerts={() => setTab('alerts')} />}
        {tab === 'alerts' && <AlertsView {...shared} />}
        {tab === 'live' && <LiveView {...shared} />}
        {tab === 'search' && <SearchView ti={tiMatch} />}
        {tab === 'intel' && <ThreatIntelView {...shared} />}
        {tab === 'rules' && <RulesView {...shared} />}
      </main>

      {drawerId !== null && (
        <AlertDrawer
          alertId={drawerId}
          version={version}
          rulesById={rulesById}
          readOnly={readOnly}
          ti={tiMatch}
          onClose={() => setDrawerId(null)}
          onChanged={refresh}
        />
      )}
    </div>
  )
}
