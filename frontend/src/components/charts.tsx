import { useState, type ReactNode } from 'react';
import { SEVERITIES, type FindingRow } from '../types';

/** Shared hover tooltip: follows the pointer inside the chart's own box. */
function useTip() {
  const [tip, setTip] = useState<{ x: number; y: number; body: ReactNode } | null>(null);
  const show = (e: React.MouseEvent, body: ReactNode) => {
    const box = (e.currentTarget as HTMLElement).closest('.chart')!.getBoundingClientRect();
    setTip({ x: e.clientX - box.left, y: e.clientY - box.top, body });
  };
  const node = tip ? <div className="tip" style={{ left: tip.x, top: tip.y }} role="tooltip">{tip.body}</div> : null;
  return { show, hide: () => setTip(null), node };
}

/** Signature element: one mark per open finding, most severe first. */
export function PostureStrip({ findings, onPick }: { findings: FindingRow[]; onPick?: (f: FindingRow) => void }) {
  const t = useTip();
  if (!findings.length) return <div className="strip empty-strip">No open findings</div>;
  return <div className="chart strip-wrap">
    <div className="strip" aria-label={`${findings.length} open findings, most severe first`}>
      {findings.map(f => <button key={f.finding_id} type="button" className={`tick sev-bg-${f.severity.toLowerCase()}`}
        aria-label={`${f.severity}: ${f.title} on ${f.device}`} onClick={() => onPick?.(f)}
        onMouseMove={e => t.show(e, <><b>{f.title}</b><span>{f.severity} on {f.device}</span></>)} onMouseLeave={t.hide} />)}
    </div>{t.node}
  </div>;
}

export function SevLegend({ counts }: { counts: Record<string, number> }) {
  return <ul className="legend">{SEVERITIES.map(s => <li key={s}><i className={`sev-bg-${s.toLowerCase()}`} />{s}<b>{counts[s] || 0}</b></li>)}</ul>;
}

/** Horizontal stacked bars: one row per category, segments per series, 2px gaps, legend above. */
export function StackedBars({ rows, series, colourClass, onPick }: {
  rows: { label: string; values: Record<string, number> }[]; series: string[]; colourClass: (s: string) => string;
  onPick?: (label: string) => void;
}) {
  const t = useTip();
  const max = Math.max(1, ...rows.map(r => series.reduce((n, s) => n + (r.values[s] || 0), 0)));
  return <div className="chart bars">
    <ul className="legend">{series.map(s => <li key={s}><i className={colourClass(s)} />{s}</li>)}</ul>
    {rows.map(r => {
      const total = series.reduce((n, s) => n + (r.values[s] || 0), 0);
      return <div className="bar-row" key={r.label}>
        <button type="button" className="bar-label" onClick={() => onPick?.(r.label)} disabled={!onPick}>{r.label}</button>
        <div className="bar-track">
          <div className="bar-fill" style={{ width: `${(total / max) * 100}%` }}>
            {series.filter(s => r.values[s]).map(s => <span key={s} className={`seg ${colourClass(s)}`} style={{ flex: r.values[s] }}
              onMouseMove={e => t.show(e, <><b>{r.label}</b><span>{s}: {r.values[s]}</span></>)} onMouseLeave={t.hide} />)}
          </div>
        </div>
        <span className="bar-total">{total}</span>
      </div>;
    })}
    {t.node}
  </div>;
}

/** Single-series line with crosshair tooltip. */
export function TrendLine({ points }: { points: { label: string; value: number; sub?: string }[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 640, H = 180, P = { l: 34, r: 12, t: 12, b: 24 };
  if (points.length < 2) return <p className="muted">The trend appears after two or more audits in this project.</p>;
  const x = (i: number) => P.l + (i / (points.length - 1)) * (W - P.l - P.r);
  const y = (v: number) => P.t + (1 - v / 100) * (H - P.t - P.b);
  const path = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.value).toFixed(1)}`).join(' ');
  const h = hover !== null ? points[hover] : null;
  return <div className="chart trend">
    <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Risk score over time"
      onMouseMove={e => { const r = (e.currentTarget as SVGSVGElement).getBoundingClientRect(); const fx = ((e.clientX - r.left) / r.width) * W;
        setHover(Math.max(0, Math.min(points.length - 1, Math.round(((fx - P.l) / (W - P.l - P.r)) * (points.length - 1))))); }}
      onMouseLeave={() => setHover(null)}>
      {[0, 50, 100].map(v => <g key={v}><line x1={P.l} x2={W - P.r} y1={y(v)} y2={y(v)} className="grid" /><text x={P.l - 6} y={y(v) + 4} className="axis" textAnchor="end">{v}</text></g>)}
      <path d={path} className="line" />
      {points.length <= 40 && points.map((p, i) => <circle key={i} cx={x(i)} cy={y(p.value)} r={3} className="pt" />)}
      {h && <><line x1={x(hover!)} x2={x(hover!)} y1={P.t} y2={H - P.b} className="cross" /><circle cx={x(hover!)} cy={y(h.value)} r={4.5} className="dot" /></>}
    </svg>
    {h && <div className="tip" style={{ left: `${(x(hover!) / W) * 100}%`, top: 8 }}><b>{h.value} of 100</b><span>{h.label}{h.sub ? `, ${h.sub}` : ''}</span></div>}
  </div>;
}
