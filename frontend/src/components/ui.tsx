import type { ReactNode } from 'react'
import { Crosshair, ExternalLink } from 'lucide-react'
import type { Indicator } from '../api'
import { SEV_COLOR, cap, mitreUrl } from '../lib'
import type { TiMatch } from '../lib'

export function Card({
  title,
  right,
  children,
  className = '',
  bodyClass = 'p-4',
}: {
  title?: ReactNode
  right?: ReactNode
  children: ReactNode
  className?: string
  bodyClass?: string
}) {
  return (
    <section className={`bg-card border border-line rounded-lg min-w-0 ${className}`}>
      {title && (
        <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-4 py-3 border-b border-line">
          <h2 className="label">{title}</h2>
          {right}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  )
}

export function SevBadge({ severity, className = '' }: { severity: string; className?: string }) {
  const c = SEV_COLOR[severity] ?? SEV_COLOR.info
  return (
    <span
      className={`inline-flex items-center rounded px-2 py-0.5 text-[10.5px] font-bold uppercase tracking-wider border whitespace-nowrap ${className}`}
      style={{ color: c, background: `${c}1a`, borderColor: `${c}55` }}
    >
      {severity}
    </span>
  )
}

const STATUS_STYLE: Record<string, string> = {
  open: 'text-rose-300 bg-rose-500/10 border-rose-500/40',
  investigating: 'text-sky-300 bg-sky-500/10 border-sky-500/40',
  closed: 'text-slate-400 bg-slate-500/10 border-slate-500/40',
}

export function StatusPill({ status }: { status: string }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-semibold border ${
        STATUS_STYLE[status] ?? STATUS_STYLE.closed
      }`}
    >
      {cap(status)}
    </span>
  )
}

export function ExternalPill() {
  return (
    <span className="rounded-full border border-rose-500/40 bg-rose-500/10 px-2 py-px text-[10px] font-semibold uppercase tracking-wide text-rose-300">
      external
    </span>
  )
}

export function TiPill({ ind }: { ind: Indicator | null }) {
  if (!ind) return null
  return (
    <span
      title={`Threat intel: ${ind.label} (${ind.indicator}, ${ind.severity})`}
      className="inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-fuchsia-500/50 bg-fuchsia-500/15 px-2 py-px text-[10px] font-bold uppercase tracking-wide text-fuchsia-300"
    >
      <Crosshair size={10} />
      TI
    </span>
  )
}

/** IP address with optional threat-intel pill. */
export function IpCell({ ip, ti, className = 'text-slate-300' }: { ip: string | null | undefined; ti: TiMatch; className?: string }) {
  if (!ip) return <Mono className={className}>-</Mono>
  return (
    <span className="inline-flex items-center gap-1.5">
      <Mono className={className}>{ip}</Mono>
      <TiPill ind={ti(ip)} />
    </span>
  )
}

export function MitreLink({ id, withIcon = false }: { id: string; withIcon?: boolean }) {
  return (
    <a
      href={mitreUrl(id)}
      target="_blank"
      rel="noreferrer"
      onClick={(e) => e.stopPropagation()}
      className="inline-flex items-center gap-1 font-mono text-[12px] text-accent hover:text-blue-300 hover:underline"
      title={`Open ${id} on attack.mitre.org`}
    >
      {id}
      {withIcon && <ExternalLink size={11} />}
    </a>
  )
}

export function Mono({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <span className={`font-mono text-[12.5px] ${className}`}>{children}</span>
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="py-8 text-center text-sm text-slate-500">{children}</div>
}

export function Th({ children, className = '' }: { children?: ReactNode; className?: string }) {
  return (
    <th className={`px-4 py-2.5 text-left label !text-[10.5px] font-semibold whitespace-nowrap ${className}`}>
      {children}
    </th>
  )
}
