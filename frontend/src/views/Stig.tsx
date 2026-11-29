import { Fragment, useEffect, useMemo, useState } from "react";
import { Download, Upload } from 'lucide-react';
import { api, download, json } from '../api';
import { useStore } from '../store';
import { Empty, Kpis } from '../components/ui';

const TONE: Record<string, string> = { 'Open': 'bad', 'Not a Finding': 'good', 'Not Applicable': 'muted', 'Not Reviewed': 'warn' };

export default function Stig() {
  const { audit, notify, user } = useStore();
  const [benches, setBenches] = useState<any[]>([]);
  const [bid, setBid] = useState('');
  const [data, setData] = useState<any>(null);
  const [file, setFile] = useState('');
  const [status, setStatus] = useState('all');
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const [catalog, setCatalog] = useState<any>(null);
  const canImport = !user || ['Admin', 'Auditor'].includes(user.role);
  const canReview = !user || ['Admin', 'Reviewer'].includes(user.role);
  const loadBenches = () => api('/stig').then(j => { setBenches(j.benchmarks || []); if (!bid && j.benchmarks?.[0]) setBid(j.benchmarks[0].benchmark_id); });
  const loadData = () => bid && audit ? Promise.all([api(`/audits/${audit.audit_id}/stig/${bid}`), api(`/stig/${bid}/controls`)])
    .then(([d, c]) => { setData(d); setCatalog(c); if (!file || !d.devices.some((x: any) => x.filename === file)) setFile(d.devices[0]?.filename || ''); }) : Promise.resolve();
  useEffect(() => { loadBenches().catch(() => {}); }, []);
  useEffect(() => { loadData()?.catch((e: any) => notify(e.message, 'error')); }, [bid, audit]);

  async function importStig(f: File | null) {
    if (!f) return;
    const fd = new FormData(); fd.append('file', f);
    try { const r = await api('/stig', { method: 'POST', body: fd }); notify(`Imported ${r.title} (${r.controls} rules${r.built_in_checks ? `, ${r.built_in_checks} checked automatically by NetAudit` : ''}${r.bindings_carried ? `, ${r.bindings_carried} bindings carried over` : ''}). Re-run older audits to evaluate them.`); setBid(r.benchmark_id); await loadBenches(); }
    catch (e: any) { notify(e.message, 'error'); }
  }
  const device = data?.devices.find((d: any) => d.filename === file);
  const results = useMemo(() => (device?.results || []).filter((r: any) => (status === 'all' || r.status === status)
    && (!q || `${r.stig_id} ${r.group_id} ${r.title}`.toLowerCase().includes(q.toLowerCase()))), [device, status, q]);

  return <section>
    <p className="muted">Import a DISA STIG (the ZIP or XCCDF file from DISA). Every STIG rule starts as Not Reviewed. Bind NetAudit checks to a STIG rule to evaluate it automatically, or record a reviewed result with a justification. NetAudit does not ship STIG content or claim official STIG compliance.</p>
    <div className="toolbar">
      {benches.length > 0 && <select value={bid} onChange={e => setBid(e.target.value)} aria-label="STIG">{benches.map(b => <option key={b.benchmark_id} value={b.benchmark_id}>{b.title} ({b.version})</option>)}</select>}
      {canImport && <label className="btn"><Upload size={15} />Import STIG<input type="file" hidden accept=".zip,.xml" onChange={e => { importStig(e.target.files?.[0] || null); e.target.value = ''; }} /></label>}
      {data && <button className="btn" onClick={() => download(`/audits/${audit!.audit_id}/stig/${bid}/export.csv`, 'stig-checklist.csv')}><Download size={15} />Checklist CSV</button>}
    </div>
    {!benches.length ? <Empty title="No STIG imported">Download the STIG for your platform from DISA (for example the Cisco IOS XE Router NDM STIG) and import it here.</Empty> : device && <>
      <div className="toolbar">
        <select value={file} onChange={e => setFile(e.target.value)} aria-label="Device">{data.devices.map((d: any) => <option key={d.filename} value={d.filename}>{d.device}</option>)}</select>
        <select value={status} onChange={e => setStatus(e.target.value)} aria-label="Status"><option value="all">Every status</option>{Object.keys(TONE).map(s => <option key={s}>{s}</option>)}</select>
        <input type="search" placeholder="Search STIG ID or title" value={q} onChange={e => setQ(e.target.value)} style={{ maxWidth: 280 }} />
        <button className="btn" onClick={() => download(`/audits/${audit!.audit_id}/stig/${bid}/checklist/${encodeURIComponent(file)}`, `${device.device}.ckl`)}><Download size={15} />STIG Viewer checklist (.ckl)</button>
      </div>
      <Kpis items={[{ value: device.summary.Open, label: `open (${Object.entries(device.summary.open_by_category).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'})` },
        { value: device.summary['Not a Finding'], label: 'not a finding' }, { value: device.summary['Not Reviewed'], label: 'not reviewed' },
        { value: `${device.summary.automated} / ${device.summary.manual}`, label: 'decided automatically / by review' }]} />
      <table className="table compact"><thead><tr><th>STIG ID</th><th>Title</th><th>Cat</th><th>Status</th><th>Basis</th><th /></tr></thead>
        <tbody>{results.map((r: any) => <Fragment key={r.control_id}>
          <tr key={r.control_id} className="clickable" onClick={() => setOpen(open === r.control_id ? null : r.control_id)}>
            <td><code>{r.stig_id}</code><div className="muted small">{r.group_id}</div></td><td>{r.title}</td><td>{r.category}</td>
            <td><span className={`status tone-${TONE[r.status]}`}>{r.status}</span></td><td className="small">{r.basis === 'none' ? '—' : r.basis}</td>
            <td className="num"><button className="btn small ghost">{open === r.control_id ? 'Close' : 'Details'}</button></td></tr>
          {open === r.control_id && <tr key={r.control_id + '-d'}><td colSpan={6}><ControlDetail r={r} control={catalog?.controls.find((c: any) => c.control_id === r.control_id)}
            rules={catalog?.rules || []} bid={bid} filename={file} canBind={canImport} canReview={canReview} reload={loadData} /></td></tr>}
        </Fragment>)}</tbody></table>
    </>}
  </section>;
}

function ControlDetail({ r, control, rules, bid, filename, canBind, canReview, reload }: any) {
  const { audit, notify } = useStore();
  const [bind, setBind] = useState((r.bindings || []).join(' '));
  const [review, setReview] = useState({ result: 'PASS', justification: '' });
  const act = (p: Promise<any>, msg: string) => p.then(() => { notify(msg); reload(); }).catch((e: any) => notify(e.message, 'error'));
  return <div className="control-detail">
    <p><b>Result basis.</b> {r.reason}{r.reviewer && ` (${r.reviewer})`}</p>
    {control && <><h4>Check</h4><pre className="evidence wrap">{control.check_text}</pre><h4>Fix</h4><pre className="evidence wrap">{control.fix_text}</pre></>}
    <div className="split">
      {canBind && <form onSubmit={e => { e.preventDefault(); act(api(`/stig/${bid}/controls/${r.control_id}/bindings`, json('PUT', { rule_ids: bind.split(/[\s,]+/).filter(Boolean) })), 'Binding saved for this STIG.'); }}>
        <h4>NetAudit checks bound to this rule</h4>
        <label>Rule IDs, separated by spaces<input list="netaudit-rules" value={bind} onChange={e => setBind(e.target.value)} placeholder="e.g. CISCO-001 CISCO-055" /></label>
        <datalist id="netaudit-rules">{rules.map((x: string) => <option key={x} value={x} />)}</datalist>
        <p className="muted small">The STIG rule becomes Open if any bound check fails, and Not a Finding only if every bound check passes. Bindings apply to every audit and carry over to the next STIG release by STIG ID.</p>
        <button className="btn small">Save binding</button></form>}
      {canReview && <form onSubmit={e => { e.preventDefault(); act(api(`/audits/${audit!.audit_id}/stig/${bid}/reviews`, json('PUT', { filename, control_id: r.control_id, ...review })), 'Review recorded.'); }}>
        <h4>Record a reviewed result for this device</h4>
        <label>Result<select value={review.result} onChange={e => setReview({ ...review, result: e.target.value })}><option value="PASS">Not a Finding</option><option value="FAIL">Open</option><option value="NOT_APPLICABLE">Not Applicable</option></select></label>
        <label>Justification<textarea required rows={3} maxLength={3000} value={review.justification} onChange={e => setReview({ ...review, justification: e.target.value })} placeholder="What you checked and where the evidence is" /></label>
        <div className="form-actions"><button className="btn small primary">Save review</button>
          {r.basis === 'manual' && <button type="button" className="btn small ghost" onClick={() => act(api(`/audits/${audit!.audit_id}/stig/${bid}/reviews?filename=${encodeURIComponent(filename)}&control_id=${encodeURIComponent(r.control_id)}`, { method: 'DELETE' }), 'Review removed.')}>Remove review</button>}</div>
      </form>}
    </div>
  </div>;
}
