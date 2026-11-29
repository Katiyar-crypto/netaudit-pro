import type { ReactNode } from 'react';
import { SEVERITIES } from '../types';

export function Sev({ s, count }: { s: string; count?: number }) {
  return <span className={`sev sev-${s.toLowerCase()}`}><i aria-hidden="true" />{s}{count !== undefined && <b>{count}</b>}</span>;
}

const statusTone: Record<string, string> = {
  Open: 'neutral', 'In Progress': 'info', 'Accepted Risk': 'warn', 'False Positive': 'muted', Closed: 'good',
  Pass: 'good', Fail: 'bad', 'Manual Review': 'warn', 'Not Assessed': 'muted', 'Not Applicable': 'muted', 'Manual review': 'warn', 'Not assessed': 'muted', 'Not applicable': 'muted', Error: 'bad', Mitigated: 'good',
};
export function Status({ s }: { s: string }) { return <span className={`status tone-${statusTone[s] || 'neutral'}`}>{s}</span>; }

export function Kpis({ items }: { items: { value: ReactNode; label: string; onClick?: () => void }[] }) {
  return <dl className="kpis">{items.map(k => (
    <div key={k.label} className={k.onClick ? 'clickable' : ''} onClick={k.onClick} role={k.onClick ? 'button' : undefined}
      tabIndex={k.onClick ? 0 : undefined} onKeyDown={e => { if (k.onClick && (e.key === 'Enter' || e.key === ' ')) k.onClick(); }}>
      <dd>{k.value}</dd><dt>{k.label}</dt></div>))}</dl>;
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return <div className="empty"><h3>{title}</h3>{children && <p>{children}</p>}{action}</div>;
}

export function PageHead({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return <header className="page-head"><div><h1>{title}</h1>{sub && <p>{sub}</p>}</div>{actions && <div className="actions">{actions}</div>}</header>;
}

export function SevFilter({ counts, active, toggle }: { counts: Record<string, number>; active: Set<string>; toggle: (s: string) => void }) {
  return <div className="sev-filter" role="group" aria-label="Filter by severity">
    {SEVERITIES.map(s => <button key={s} type="button" aria-pressed={active.has(s)} className={active.has(s) ? 'on' : ''} onClick={() => toggle(s)}>
      <Sev s={s} count={counts[s] || 0} /></button>)}
  </div>;
}
