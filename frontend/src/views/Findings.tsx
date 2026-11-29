import { useEffect, useMemo, useRef, useState } from 'react';
import { Search, Download, X } from 'lucide-react';
import { api, download, json } from '../api';
import { useStore } from '../store';
import { SEVERITIES, VERIFICATION, WORKFLOW, fmtDate, isOpen, rows, sevRank, type FindingRow } from '../types';
import { Empty, PageHead, Sev, SevFilter, Status } from '../components/ui';

const SORTS: Record<string, (a: FindingRow, b: FindingRow) => number> = {
  severity: (a, b) => sevRank(a.severity) - sevRank(b.severity) || a.rule_id.localeCompare(b.rule_id) || a.device.localeCompare(b.device),
  device: (a, b) => a.device.localeCompare(b.device) || sevRank(a.severity) - sevRank(b.severity),
  domain: (a, b) => a.category.localeCompare(b.category) || sevRank(a.severity) - sevRank(b.severity),
  rule: (a, b) => a.rule_id.localeCompare(b.rule_id, undefined, { numeric: true }),
  priority: (a, b) => (b.priority_score || 0) - (a.priority_score || 0) || sevRank(a.severity) - sevRank(b.severity),
};

export default function Findings() {
  const { audit, params, go, user, notify, reloadAudit } = useStore();
  const all = useMemo(() => rows(audit), [audit]);
  const canEdit = !user || ['Admin', 'Auditor', 'Reviewer'].includes(user.role);

  const [q, setQ] = useState(params.q || '');
  const [sev, setSev] = useState<Set<string>>(() => new Set(params.sev ? params.sev.split(',') : SEVERITIES));
  const [status, setStatus] = useState(params.status || 'all');
  const [device, setDevice] = useState(params.device || 'all');
  const [category, setCategory] = useState(params.category || 'all');
  const [sort, setSort] = useState('severity');
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);

  // Deep links from Overview (chart bars, KPIs, posture marks) set filters.
  useEffect(() => {
    if (params.sev) setSev(new Set(params.sev.split(',')));
    if (params.status) setStatus(params.status);
    if (params.device) setDevice(params.device);
    if (params.category) setCategory(params.category);
    if (params.q !== undefined) setQ(params.q);
  }, [params.sev, params.status, params.device, params.category, params.q]);

  const devices = [...new Set(all.map(f => f.device))].sort();
  const categories = [...new Set(all.map(f => f.category))].sort();
  const base = all.filter(f => (device === 'all' || f.device === device) && (category === 'all' || f.category === category)
    && (status === 'all' || (status === 'open' ? isOpen(f) : f.status === status))
    && (!q || `${f.title} ${f.rule_id} ${f.category} ${f.device} ${f.section || ''} ${f.evidence.join(' ')}`.toLowerCase().includes(q.toLowerCase())));
  const sevCounts: Record<string, number> = {}; base.forEach(f => { sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1; });
  const visible = base.filter(f => sev.has(f.severity)).sort(SORTS[sort]);
  const selectedId = params.id && visible.some(f => f.finding_id === params.id) ? params.id : visible[0]?.finding_id;
  const selected = all.find(f => f.finding_id === selectedId) || null;

  const select = (id: string) => go('findings', { ...stripEmpty({ sev: sev.size === SEVERITIES.length ? '' : [...sev].join(','), status: status === 'all' ? '' : status,
    device: device === 'all' ? '' : device, category: category === 'all' ? '' : category, q }), id });

  useEffect(() => {
    const el = listRef.current?.querySelector<HTMLElement>(`[data-id="${selectedId}"]`);
    el?.scrollIntoView({ block: 'nearest' });
  }, [selectedId]);

  function onKey(e: React.KeyboardEvent) {
    if (!['ArrowDown', 'ArrowUp', 'j', 'k'].includes(e.key) || (e.target as HTMLElement).tagName === 'INPUT') return;
    e.preventDefault();
    const i = visible.findIndex(f => f.finding_id === selectedId);
    const next = visible[Math.max(0, Math.min(visible.length - 1, i + (e.key === 'ArrowDown' || e.key === 'j' ? 1 : -1)))];
    if (next) select(next.finding_id);
  }

  async function bulk(newStatus: string) {
    if (!audit || !checked.size) return;
    setBulkBusy(true);
    let done = 0;
    try {
      for (const id of checked) { await api(`/audits/${audit.audit_id}/findings/${encodeURIComponent(id)}`, json('PATCH', { status: newStatus })); done++; }
      notify(`${done} finding${done === 1 ? '' : 's'} set to ${newStatus}. Risk score recalculated.`);
      setChecked(new Set());
    } catch (e: any) { notify(`${done} updated, then: ${e.message}`, 'error'); }
    finally { await reloadAudit(); setBulkBusy(false); }
  }

  if (!audit) return <><PageHead title="Findings" /><Empty title="No assessment open" action={<button className="btn primary" onClick={() => go('audit')}>Start an audit</button>}>
    Run an audit or open one from Audit history to review its findings.</Empty></>;

  const allChecked = visible.length > 0 && visible.every(f => checked.has(f.finding_id));
  const ext = (p: string) => p === 'report' ? 'html' : p;
  return <>
    <PageHead title="Findings" sub={`${visible.length} of ${all.length} findings shown. Use the arrow keys to move through the list.`}
      actions={<div className="btn-group">{['csv', 'xlsx', 'pdf', 'report'].map(p => <button key={p} className="btn" onClick={() =>
        download(`/audits/${audit.audit_id}/${p}`, `netaudit-${audit.audit_id.slice(0, 8)}.${ext(p)}`).catch(e => notify(e.message, 'error'))}>
        <Download size={15} />{{ csv: 'CSV', xlsx: 'Excel', pdf: 'PDF', report: 'HTML' }[p]}</button>)}</div>} />

    <div className="toolbar">
      <label className="search"><Search size={16} aria-hidden="true" /><input type="search" placeholder="Search title, rule, interface or evidence" value={q}
        onChange={e => setQ(e.target.value)} aria-label="Search findings" />{q && <button type="button" onClick={() => setQ('')} aria-label="Clear search"><X size={14} /></button>}</label>
      <select value={status} onChange={e => setStatus(e.target.value)} aria-label="Status">
        <option value="all">Any status</option><option value="open">Open and in progress</option>{WORKFLOW.map(s => <option key={s}>{s}</option>)}</select>
      <select value={device} onChange={e => setDevice(e.target.value)} aria-label="Device"><option value="all">All devices</option>{devices.map(d => <option key={d}>{d}</option>)}</select>
      <select value={category} onChange={e => setCategory(e.target.value)} aria-label="Domain"><option value="all">All domains</option>{categories.map(c => <option key={c}>{c}</option>)}</select>
      <select value={sort} onChange={e => setSort(e.target.value)} aria-label="Sort"><option value="severity">Sort by severity</option><option value="device">Sort by device</option>
        <option value="domain">Sort by domain</option><option value="rule">Sort by rule ID</option><option value="priority">Sort by priority</option></select>
    </div>
    <SevFilter counts={sevCounts} active={sev} toggle={s => setSev(prev => { const n = new Set(prev); n.has(s) ? n.delete(s) : n.add(s); return n.size ? n : new Set(SEVERITIES); })} />

    {checked.size > 0 && canEdit && <div className="bulkbar" role="region" aria-label="Bulk actions">
      <b>{checked.size} selected</b><span>Set status to</span>
      {WORKFLOW.map(s => <button key={s} className="btn small" disabled={bulkBusy} onClick={() => bulk(s)}>{s}</button>)}
      <button className="btn small ghost" onClick={() => setChecked(new Set())}>Clear selection</button>
    </div>}

    <div className="master-detail" onKeyDown={onKey}>
      <div className="master" ref={listRef} tabIndex={0} aria-label="Finding list">
        <div className="master-head">
          {canEdit && <input type="checkbox" checked={allChecked} aria-label="Select all shown findings"
            onChange={() => setChecked(allChecked ? new Set() : new Set(visible.map(f => f.finding_id)))} />}
          <span>Finding</span><span>Status</span>
        </div>
        {visible.map((f, i) => <div key={f.finding_id} style={{ display: 'contents' }}>
          {sort === 'severity' && (i === 0 || visible[i - 1].severity !== f.severity) &&
            <div className="group-head"><Sev s={f.severity} count={visible.filter(x => x.severity === f.severity).length} /></div>}
          <div data-id={f.finding_id} className={`row ${f.finding_id === selectedId ? 'active' : ''} ${isOpen(f) ? '' : 'closed'}`}>
          {canEdit && <input type="checkbox" checked={checked.has(f.finding_id)} aria-label={`Select ${f.title}`}
            onChange={() => setChecked(prev => { const n = new Set(prev); n.has(f.finding_id) ? n.delete(f.finding_id) : n.add(f.finding_id); return n; })} />}
          <button type="button" onClick={() => select(f.finding_id)} aria-current={f.finding_id === selectedId}>
            <i className={`mark sev-bg-${f.severity.toLowerCase()}`} aria-hidden="true" />
            <span className="row-main"><span className="row-title">{f.title}</span>
              <span className="row-meta"><span className={sort === 'severity' ? 'sr-only' : ''}>{f.severity}, </span>{f.device}{f.section ? <> in <code>{f.section}</code></> : null}</span></span>
            <span className="row-status">{f.status !== 'Open' && <Status s={f.status} />}</span>
          </button>
        </div></div>)}
        {!visible.length && <Empty title="No findings match these filters">Clear the search or widen the severity filter.</Empty>}
      </div>
      <div className="detail">{selected ? <Detail key={selected.finding_id} f={selected} canEdit={canEdit} /> : <Empty title="Select a finding" />}</div>
    </div>
  </>;
}

function stripEmpty(o: Record<string, string>) { return Object.fromEntries(Object.entries(o).filter(([, v]) => v)); }

function Detail({ f, canEdit }: { f: FindingRow; canEdit: boolean }) {
  const { audit, notify, reloadAudit } = useStore();
  const initial = { status: f.status || 'Open', assigned_to: f.assigned_to || '', analyst_note: f.analyst_note || '',
    verification_status: f.verification_status || 'Pending', verification_evidence: f.verification_evidence || '', due_date: f.due_date || '' };
  const [source, setSource] = useState<number | null>(null);
  const [suppress, setSuppress] = useState(false);
  const [draft, setDraft] = useState(initial);
  const [busy, setBusy] = useState(false);
  const dirty = JSON.stringify(draft) !== JSON.stringify(initial);
  const set = (k: keyof typeof draft) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) => setDraft(d => ({ ...d, [k]: e.target.value }));

  async function save() {
    if (!audit) return; setBusy(true);
    try { await api(`/audits/${audit.audit_id}/findings/${encodeURIComponent(f.finding_id)}`, json('PATCH', draft)); await reloadAudit(); notify('Workflow saved. Risk score recalculated.'); }
    catch (e: any) { notify(e.message, 'error'); } finally { setBusy(false); }
  }
  const refs = Object.entries(f.compliance_refs || {}).filter(([, v]) => v?.length);

  return <article className="finding">
    <header>
      <div className="finding-kicker"><Sev s={f.severity} /><code>{f.rule_id}</code><span>{f.category}</span></div>
      <h2>{f.title}</h2>
      <dl className="facts-inline">
        <div><dt>Device</dt><dd>{f.device}</dd></div>
        <div><dt>Section</dt><dd><code>{f.section || 'global'}</code></dd></div>
        <div><dt>Finding ID</dt><dd><code>{f.finding_id}</code></dd></div>
        {f.priority_band && <div><dt>Priority</dt><dd title={(f.priority_factors || []).map(x => `${x.name}: ${x.value} (×${x.weight})`).join('\n')}>
          <b>{f.priority_band}</b> <span className="muted">{f.priority_score}</span></dd></div>}
        {f.first_seen && <div><dt>First seen</dt><dd>{fmtDate(f.first_seen)}</dd></div>}
      </dl>
      {f.suppression_id && <p className="notice small">Status set by a suppression rule. Remove the rule under Remediation to report this again in later audits.</p>}
    </header>
    <section><h3>What we found</h3><p>{f.description}</p></section>
    <section><h3>Why it matters</h3><p>{f.impact}</p></section>
    <section><h3>Configuration evidence</h3>
      {f.evidence.length ? <div className="evidence numbered" role="list">{f.evidence.map((line, i) => {
        const n = f.evidence_lines?.[i];
        return <div role="listitem" key={i} className="ev-line">
          {n ? <button type="button" className="ln" title="Show this line in the configuration" onClick={() => setSource(n)}>{n}</button> : <span className="ln" aria-hidden="true" />}
          <code>{line}</code></div>;
      })}</div> : <pre className="evidence">No configuration lines. The finding is based on an absent setting.</pre>}
      <div className="form-actions">
        <button className="btn small ghost" onClick={() => navigator.clipboard?.writeText(f.evidence.join('\n')).then(() => notify('Evidence copied.'))}>Copy evidence</button>
        {f.evidence_lines?.some(Boolean) && <span className="muted small">Line numbers refer to the uploaded file. Select one to see it in context.</span>}
      </div>
      {source !== null && audit && <SourceViewer auditId={audit.audit_id} filename={f.file} line={source} close={() => setSource(null)} />}
    </section>
    <section className="recommend"><h3>Recommended action</h3><p>{f.recommendation}</p></section>
    {f.remediation?.commands?.length ? <section><h3>Suggested commands</h3>
      <pre className="evidence">{f.remediation.commands.join('\n')}</pre>
      <p className={`small ${f.remediation.lockout_risk ? 'notice' : 'muted'}`}>Not validated on a device. Replace the &lt;placeholders&gt; and test in a change window.
        {f.remediation.lockout_risk ? ' These commands can lock administrators out: keep console access.' : ''}{f.remediation.caution ? ` ${f.remediation.caution}` : ''}</p>
      <button className="btn small ghost" onClick={() => navigator.clipboard?.writeText(f.remediation!.commands!.join('\n')).then(() => notify('Commands copied.'))}>Copy commands</button>
    </section> : null}
    <section className="workflow"><h3>Remediation workflow</h3>
      <fieldset disabled={!canEdit || busy}>
        <div className="form-grid">
          <label>Status<select value={draft.status} onChange={set('status')}>{WORKFLOW.map(s => <option key={s}>{s}</option>)}</select></label>
          <label>Owner<input value={draft.assigned_to} onChange={set('assigned_to')} placeholder="Person or team" maxLength={120} /></label>
          <label className="wide">Analyst note<textarea value={draft.analyst_note} onChange={set('analyst_note')} rows={3} maxLength={2000}
            placeholder="Context, compensating controls or reason for accepting the risk" /></label>
          <label>Verification<select value={draft.verification_status} onChange={set('verification_status')}>{VERIFICATION.map(s => <option key={s}>{s}</option>)}</select></label>
          <label>Ticket or verification evidence<input value={draft.verification_evidence} onChange={set('verification_evidence')} maxLength={3000} placeholder="Change ticket, re-test reference" /></label>
          <label>Due date<input type="date" value={draft.due_date} onChange={set('due_date')} /></label>
        </div>
        <div className="form-actions">
          <button className="btn primary" onClick={save} disabled={!dirty}>{busy ? 'Saving…' : 'Save workflow'}</button>
          {dirty && <button className="btn ghost" onClick={() => setDraft(initial)}>Discard changes</button>}
          {!canEdit && <span className="muted small">Your role can view findings but not change their workflow.</span>}
          {canEdit && f.status === 'Open' && <button className="btn ghost" type="button" onClick={() => setSuppress(true)}>Suppress in future audits…</button>}
        </div>
      </fieldset>
      {suppress && <SuppressForm f={f} close={() => setSuppress(false)} />}
    </section>
    {refs.length > 0 && <section><h3>Framework references</h3>
      <p className="muted small">Indicative crosswalks for audit planning, not evidence of compliance.</p>
      <dl className="refs">{refs.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v.join(', ')}</dd></div>)}</dl></section>}
  </article>;
}


export function SourceViewer({ auditId, filename, line, close }: { auditId: string; filename: string; line: number; close: () => void }) {
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState('');
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    api(`/audits/${auditId}/source/${encodeURIComponent(filename)}?start=${Math.max(1, line - 25)}&end=${line + 25}`).then(setData).catch(e => setErr(e.message));
  }, [auditId, filename, line]);
  useEffect(() => { ref.current?.querySelector('.hit')?.scrollIntoView({ block: 'center' }); }, [data]);
  return <div className="source-view">
    <div className="panel-head"><h3>{filename}, lines {data ? `${data.start}–${data.end} of ${data.total_lines}` : '…'}</h3>
      <button className="btn small ghost" onClick={close}>Close</button></div>
    {err ? <p className="muted small">{err}</p> : <div className="evidence numbered source" ref={ref}>
      {(data?.lines || []).map((l: any) => <div key={l.n} className={`ev-line ${l.n === line ? 'hit' : ''}`}><span className="ln">{l.n}</span><code>{l.text || ' '}</code></div>)}
    </div>}
    <p className="muted small">Stored copy with secrets masked. The original file is not kept.</p>
  </div>;
}

function SuppressForm({ f, close }: { f: FindingRow; close: () => void }) {
  const { audit, notify, reloadAudit } = useStore();
  const [form, setForm] = useState({ status: 'Accepted Risk', scope: 'asset', reason: '', expires_at: '' });
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try {
      const r = await api('/suppressions', json('POST', { audit_id: audit!.audit_id, finding_id: f.finding_id, ...form }));
      notify(r.pending_approval ? 'Suppression created. It applies once a reviewer approves it.' : 'Suppression created and applied.');
      await reloadAudit(); close();
    } catch (err: any) { notify(err.message, 'error'); }
  }
  return <form className="inline-form form-grid" onSubmit={submit}>
    <label>Mark as<select value={form.status} onChange={e => setForm({ ...form, status: e.target.value })}><option>Accepted Risk</option><option>False Positive</option></select></label>
    <label>Applies to<select value={form.scope} onChange={e => setForm({ ...form, scope: e.target.value })}>
      <option value="instance">This section on this device</option><option value="asset">This check on this device</option><option value="rule">This check on every device in the project</option></select></label>
    <label>Expires (optional)<input type="date" value={form.expires_at} onChange={e => setForm({ ...form, expires_at: e.target.value })} /></label>
    <label className="wide">Reason<textarea required maxLength={1000} rows={2} value={form.reason} onChange={e => setForm({ ...form, reason: e.target.value })}
      placeholder="Why this is accepted or not a real issue; the reason appears in reports" /></label>
    <div className="form-actions"><button className="btn primary">Create suppression</button><button type="button" className="btn ghost" onClick={close}>Cancel</button></div>
  </form>;
}
