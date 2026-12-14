import { useState } from 'react'
import type { Shared } from '../App'
import { api } from '../api'
import type { Rule } from '../api'
import { Card, Empty, MitreLink, Mono, SevBadge, Th } from '../components/ui'
import { READ_ONLY_HINT, SOURCE_LABEL, cap } from '../lib'

export default function RulesView({ rules, refresh, readOnly }: Shared) {
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [optimistic, setOptimistic] = useState<Record<string, boolean>>({})

  const toggle = async (r: Rule) => {
    const next = !(optimistic[r.id] ?? r.enabled)
    setBusy(r.id)
    setOptimistic((o) => ({ ...o, [r.id]: next }))
    try {
      await api.setRuleEnabled(r.id, next)
      await refresh()
      setError(null)
    } catch (e) {
      setError(`${r.id}: ${(e as Error).message}`)
    } finally {
      setOptimistic((o) => {
        const { [r.id]: _, ...rest } = o
        return rest
      })
      setBusy(null)
    }
  }

  const enabledCount = rules.filter((r) => r.enabled).length

  return (
    <Card
      bodyClass=""
      title={
        <span>
          Detection rules{' '}
          <span className="ml-2 font-mono normal-case tracking-normal text-slate-300">
            {enabledCount} of {rules.length} enabled
          </span>
        </span>
      }
      right={
        <span className="text-xs text-slate-500">
          {readOnly
            ? 'Read-only demo: run the project locally to switch rules on or off.'
            : 'Edit rules/detection_rules.yaml to change logic. Changes load automatically.'}
        </span>
      }
    >
      {error && <div className="border-b border-line px-4 py-2 text-sm text-rose-300">Could not update {error}</div>}
      {rules.length === 0 ? (
        <Empty>No rules loaded. Check rules/detection_rules.yaml.</Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-line">
              <tr>
                <Th>Rule ID</Th>
                <Th>Name</Th>
                <Th>Severity</Th>
                <Th>MITRE ID</Th>
                <Th>Log source</Th>
                <Th>Logic / threshold</Th>
                <Th className="text-right">Alerts</Th>
                <Th className="text-right">Enabled</Th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => {
                const on = optimistic[r.id] ?? r.enabled
                const mitre = r.mitre?.length ? r.mitre : r.mitre_id ? [{ id: r.mitre_id }] : []
                return (
                  <tr key={r.id} className={`border-b border-line/60 last:border-0 ${on ? '' : 'opacity-50'}`}>
                    <td className="whitespace-nowrap px-4 py-3 align-top"><Mono className="text-slate-300">{r.id}</Mono></td>
                    <td className="px-4 py-3 align-top">
                      <div className="text-slate-100">{r.name}</div>
                      {r.type && <div className="text-[11px] uppercase tracking-wider text-slate-500">{r.type}</div>}
                    </td>
                    <td className="px-4 py-3 align-top"><SevBadge severity={r.severity} /></td>
                    <td className="px-4 py-3 align-top">
                      <div className="flex flex-col gap-0.5">
                        {mitre.map((m) => <MitreLink key={m.id} id={m.id} />)}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 align-top text-slate-300">{SOURCE_LABEL[r.log_source ?? ''] ?? cap(r.log_source)}</td>
                    <td className="max-w-[440px] px-4 py-3 align-top text-[13px] leading-snug text-slate-400">{r.logic_summary || r.description}</td>
                    <td className="px-4 py-3 text-right align-top"><Mono>{r.alert_count ?? 0}</Mono></td>
                    <td className="px-4 py-3 text-right align-top">
                      <button
                        role="switch"
                        aria-checked={on}
                        aria-label={`${on ? 'Disable' : 'Enable'} ${r.id}`}
                        disabled={readOnly || busy === r.id}
                        title={readOnly ? READ_ONLY_HINT : undefined}
                        onClick={() => toggle(r)}
                        className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${on ? 'bg-low' : 'bg-slate-600'}`}
                      >
                        <span className={`inline-block h-4 w-4 rounded-full bg-white shadow transition-transform ${on ? 'translate-x-[18px]' : 'translate-x-0.5'}`} />
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}
