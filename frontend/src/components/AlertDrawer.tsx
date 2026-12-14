import { Fragment, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { Crosshair, ExternalLink, Lightbulb, X } from 'lucide-react'
import { api } from '../api'
import type { AlertDetail, AlertStatus, Rule } from '../api'
import { READ_ONLY_HINT, SOURCE_LABEL, cap, fmtTime, isExternalIp, noTi, pivotLinks, techniquesFor } from '../lib'
import type { TiMatch } from '../lib'
import { IpCell, MitreLink, Mono, SevBadge, StatusPill, Th } from './ui'

const STATUSES: AlertStatus[] = ['open', 'investigating', 'closed']

export default function AlertDrawer({
  alertId,
  version,
  rulesById,
  readOnly = false,
  ti = noTi,
  onClose,
  onChanged,
}: {
  alertId: number
  version: number
  rulesById: Map<string, Rule>
  readOnly?: boolean
  ti?: TiMatch
  onClose: () => void
  onChanged: () => Promise<void>
}) {
  const [alert, setAlert] = useState<AlertDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [expanded, setExpanded] = useState<number | null>(null)

  useEffect(() => {
    setAlert(null)
    setExpanded(null)
  }, [alertId])

  useEffect(() => {
    let live = true
    api
      .alert(alertId)
      .then((a) => live && (setAlert(a), setError(null)))
      .catch((e: Error) => live && setError(e.message))
    return () => {
      live = false
    }
  }, [alertId, version])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const setStatus = async (s: AlertStatus) => {
    if (!alert || s === alert.status) return
    setSaving(true)
    try {
      setAlert({ ...alert, ...(await api.setAlertStatus(alert.id, s)) })
      await onChanged()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const rule = alert ? rulesById.get(alert.rule_id) : undefined
  const techniques = alert ? techniquesFor(alert, rulesById) : []
  const tiHit = alert ? ti(alert.source_ip) : null

  return (
    <div className="fixed inset-0 z-40 flex justify-end">
      <div className="drawer-backdrop absolute inset-0 bg-black/55" onClick={onClose} />
      <aside className="drawer-panel relative flex h-full w-full max-w-[760px] flex-col border-l border-line bg-card shadow-2xl">
        <header className="flex items-start gap-3 border-b border-line px-5 py-4">
          {alert && <SevBadge severity={alert.severity} className="mt-1" />}
          <div className="min-w-0 flex-1">
            <h2 className="text-lg font-semibold leading-snug text-white">{alert?.rule_title ?? 'Loading alert...'}</h2>
            {alert && <Mono className="text-xs text-slate-500">Alert #{alert.id} · {alert.rule_id}</Mono>}
          </div>
          <button onClick={onClose} className="rounded-md p-1.5 text-slate-400 hover:bg-white/5 hover:text-white" aria-label="Close">
            <X size={18} />
          </button>
        </header>

        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5">
          {error && <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">{error}</div>}
          {alert && (
            <>
              <div className="rounded-lg border border-accent/30 bg-accent/[0.07] p-4">
                <div className="mb-1.5 flex items-center gap-2 label !text-blue-300">
                  <Lightbulb size={14} /> What happened
                </div>
                <p className="text-[14px] leading-relaxed text-slate-200">{alert.summary || rule?.description || alert.rule_title}</p>
              </div>

              <dl className="grid grid-cols-2 gap-x-6 gap-y-4 text-sm">
                <Meta label="Rule" wide>
                  <Mono className="text-slate-200">{alert.rule_id}</Mono>
                  {rule?.description && <p className="mt-0.5 text-slate-400">{rule.description}</p>}
                </Meta>
                <Meta label="MITRE ATT&CK">
                  <div className="flex flex-col gap-0.5">
                    {techniques.length
                      ? techniques.map((t) => (
                          <span key={t.id} className="flex items-baseline gap-2">
                            <MitreLink id={t.id} withIcon />
                            {t.name && <span className="text-slate-400">{t.name}</span>}
                          </span>
                        ))
                      : '-'}
                  </div>
                </Meta>
                <Meta label="Status"><StatusPill status={alert.status} /></Meta>
                <Meta label="Source IP"><IpCell ip={alert.source_ip} ti={ti} className="text-slate-200" /></Meta>
                <Meta label="User"><span className="text-slate-200">{alert.username ?? '-'}</span></Meta>
                <Meta label="Host"><span className="text-slate-200">{alert.hostname ?? '-'}</span></Meta>
                <Meta label="Event count"><Mono className="text-slate-200">{alert.event_count}</Mono></Meta>
                <Meta label="First seen"><Mono className="text-slate-200">{fmtTime(alert.first_seen)}</Mono></Meta>
                <Meta label="Last seen"><Mono className="text-slate-200">{fmtTime(alert.last_seen)}</Mono></Meta>
              </dl>

              {alert.source_ip && (tiHit || isExternalIp(alert.source_ip)) && (
                <div className={`rounded-lg border p-4 ${tiHit ? 'border-fuchsia-500/40 bg-fuchsia-500/[0.07]' : 'border-line bg-bg/40'}`}>
                  <div className={`mb-1.5 flex items-center gap-2 label ${tiHit ? '!text-fuchsia-300' : ''}`}>
                    <Crosshair size={14} /> Threat intel
                  </div>
                  <p className="text-[13.5px] text-slate-300">
                    {tiHit ? (
                      <>
                        <Mono className="text-slate-100">{alert.source_ip}</Mono> is on the local indicator list as{' '}
                        <span className="font-semibold text-fuchsia-200">{tiHit.label}</span> ({tiHit.indicator}, {tiHit.severity}).
                      </>
                    ) : (
                      <>
                        <Mono className="text-slate-100">{alert.source_ip}</Mono> is not on the local indicator list. Check its reputation:
                      </>
                    )}
                  </p>
                  <div className="mt-2.5 flex flex-wrap gap-2">
                    {pivotLinks(alert.source_ip).map((l) => (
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

              <div>
                <div className="label mb-2">Set status{readOnly && ' (locked in the read-only demo)'}</div>
                <div className="flex gap-2">
                  {STATUSES.map((s) => (
                    <button
                      key={s}
                      disabled={saving || readOnly}
                      title={readOnly ? READ_ONLY_HINT : undefined}
                      onClick={() => setStatus(s)}
                      className={`rounded-md border px-3.5 py-1.5 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${
                        alert.status === s
                          ? 'border-accent bg-accent text-white'
                          : 'border-line bg-bg text-slate-300 hover:border-slate-500'
                      }`}
                    >
                      {cap(s)}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div className="label mb-2">
                  Evidence ({alert.events.length} {alert.events.length === 1 ? 'event' : 'events'}) - click a row for the raw log
                </div>
                <div className="overflow-hidden rounded-lg border border-line">
                  <table className="w-full text-[13px]">
                    <thead className="border-b border-line bg-bg/60">
                      <tr>
                        <Th className="!px-3">Time</Th>
                        <Th className="!px-3">Type</Th>
                        <Th className="!px-3">User</Th>
                        <Th className="!px-3">Source IP</Th>
                        <Th className="!px-3">Details</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {alert.events.map((e) => (
                        <Fragment key={e.id}>
                          <tr
                            onClick={() => setExpanded(expanded === e.id ? null : e.id)}
                            className={`cursor-pointer border-b border-line/60 hover:bg-white/[0.03] ${expanded === e.id ? 'bg-white/[0.04]' : ''}`}
                          >
                            <td className="whitespace-nowrap px-3 py-2 align-top"><Mono className="text-[12px] text-slate-400">{fmtTime(e.timestamp)}</Mono></td>
                            <td className="whitespace-nowrap px-3 py-2 align-top">
                              <Mono className="text-[12px] text-slate-200">{e.event_type}</Mono>
                              {e.event_code && <span className="ml-1 text-[11px] text-slate-500">({e.event_code})</span>}
                            </td>
                            <td className="px-3 py-2 align-top text-slate-300">{e.username ?? '-'}</td>
                            <td className="whitespace-nowrap px-3 py-2 align-top"><IpCell ip={e.source_ip} ti={ti} className="text-[12px] text-slate-300" /></td>
                            <td className="max-w-[260px] truncate px-3 py-2 align-top text-slate-400" title={e.message ?? ''}>{e.message ?? '-'}</td>
                          </tr>
                          {expanded === e.id && (
                            <tr className="border-b border-line/60 bg-bg">
                              <td colSpan={5} className="px-3 py-3">
                                <div className="mb-1 text-[11px] uppercase tracking-wider text-slate-500">
                                  Raw log · {SOURCE_LABEL[e.source_type] ?? e.source_type} · {e.hostname ?? ''}
                                </div>
                                <pre className="whitespace-pre-wrap break-all rounded border border-line bg-black/40 p-3 font-mono text-[12px] leading-relaxed text-emerald-200">
                                  {e.raw_log ?? '(raw log not available)'}
                                </pre>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      </aside>
    </div>
  )
}

function Meta({ label, children, wide = false }: { label: string; children: ReactNode; wide?: boolean }) {
  return (
    <div className={wide ? 'col-span-2' : ''}>
      <dt className="label mb-1 !text-[10.5px]">{label}</dt>
      <dd>{children}</dd>
    </div>
  )
}
