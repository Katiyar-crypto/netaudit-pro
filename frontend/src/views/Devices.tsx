import { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { api, json } from '../api';
import { useStore } from '../store';
import { fmtDate } from '../types';
import { TrendLine } from '../components/charts';
import { Empty, PageHead } from '../components/ui';

type Inv = { device_key: string; vendor: string; hostname: string | null; filename: string; device_facts: Record<string, any>; risk_score: number;
  risk_level: string; findings: number; audit_id: string; observed_at: string; owner: string; location: string; business_criticality: string;
  exposure?: string; organization_id?: string };
const CRIT = ['Unassigned', 'Low', 'Medium', 'High', 'Critical'];
const EXPOSURE: [string, string][] = [['unknown', 'Unknown'], ['internet_facing', 'Internet-facing'], ['management', 'Management network'], ['internal', 'Internal'], ['isolated', 'Isolated or lab']];

export default function Devices() {
  const { notify } = useStore();
  const [items, setItems] = useState<Inv[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [q, setQ] = useState('');
  const [sel, setSel] = useState<string | null>(null);
  const load = () => api('/inventory').then(j => { setItems(j.devices || []); setLoaded(true); }).catch(e => notify(e.message, 'error'));
  useEffect(() => { load(); }, []);
  const shown = items.filter(d => `${d.hostname} ${d.filename} ${d.vendor} ${d.owner} ${d.location} ${d.device_facts?.model || ''}`.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => b.risk_score - a.risk_score);
  const current = items.find(d => d.device_key === sel) || null;

  return <>
    <PageHead title="Devices" sub="The latest snapshot of every device ever audited, kept in the local database. Raw configurations are not stored." />
    {loaded && !items.length ? <Empty title="No devices yet">Run an audit and its devices appear here with their history.</Empty> : <>
      <div className="toolbar"><label className="search"><Search size={16} aria-hidden="true" /><input type="search" value={q} onChange={e => setQ(e.target.value)}
        placeholder="Search hostname, model, owner or location" aria-label="Search devices" /></label><span className="muted small">{shown.length} devices</span></div>
      <div className={current ? 'master-detail devices-split' : ''}>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>Device</th><th>Platform</th><th>Owner and location</th><th>Criticality</th><th className="num">Findings</th><th className="num">Risk</th><th>Last audited</th></tr></thead>
          <tbody>{shown.map(d => <tr key={d.device_key} className={`clickable ${sel === d.device_key ? 'active' : ''}`} tabIndex={0}
            onClick={() => setSel(d.device_key)} onKeyDown={e => { if (e.key === 'Enter') setSel(d.device_key); }}>
            <td><b>{d.hostname || d.filename}</b><div className="muted small">{d.device_facts?.serial_number ? `Serial ${d.device_facts.serial_number}` : d.filename}</div></td>
            <td>{d.vendor}<div className="muted small">{d.device_facts?.model || 'Model not identified'}</div></td>
            <td>{d.owner || <span className="muted">Unassigned</span>}<div className="muted small">{d.location || 'No location'}</div></td>
            <td>{d.business_criticality}</td><td className="num">{d.findings}</td>
            <td className="num"><b>{d.risk_score}</b> <span className="muted small">{d.risk_level}</span></td><td className="small">{fmtDate(d.observed_at)}</td>
          </tr>)}</tbody>
        </table></div>
        {current && <DevicePanel key={current.device_key} d={current} close={() => setSel(null)} saved={load} />}
      </div>
    </>}
  </>;
}

function DevicePanel({ d, close, saved }: { d: Inv; close: () => void; saved: () => void }) {
  const { notify, openAudit, go, user } = useStore();
  const [meta, setMeta] = useState({ owner: d.owner, location: d.location, business_criticality: d.business_criticality, exposure: d.exposure || 'unknown', organization_id: d.organization_id });
  const [trend, setTrend] = useState<any[]>([]);
  const canEdit = !user || ['Admin', 'Auditor'].includes(user.role);
  useEffect(() => { api(`/inventory/${encodeURIComponent(d.device_key)}/trend`).then(j => setTrend(j.trend || [])).catch(() => setTrend([])); }, [d.device_key]);
  async function save() {
    try { await api(`/inventory/${encodeURIComponent(d.device_key)}`, json('PATCH', meta)); notify('Device details saved.'); saved(); }
    catch (e: any) { notify(e.message, 'error'); }
  }
  const facts = d.device_facts || {};
  return <aside className="detail panel">
    <header className="panel-head"><h2>{d.hostname || d.filename}</h2><button className="btn small ghost" onClick={close}>Close</button></header>
    <dl className="facts">
      {[['Platform', [facts.os_name || d.vendor, facts.os_build || facts.os_version].filter(Boolean).join(' ')], ['Model', facts.model], ['Serial', facts.serial_number],
        ['Configuration file', d.filename]].map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v || <span className="muted">Not identified</span>}</dd></div>)}
    </dl>
    <h3>Risk across audits</h3>
    <TrendLine points={trend.map(t => ({ label: fmtDate(t.observed_at), value: t.risk_score, sub: `${t.findings} findings` }))} />
    <h3>Ownership</h3>
    <fieldset disabled={!canEdit}><div className="form-grid">
      <label>Owner<input value={meta.owner} onChange={e => setMeta(m => ({ ...m, owner: e.target.value }))} maxLength={120} /></label>
      <label>Location<input value={meta.location} onChange={e => setMeta(m => ({ ...m, location: e.target.value }))} maxLength={160} /></label>
      <label>Business criticality<select value={meta.business_criticality} onChange={e => setMeta(m => ({ ...m, business_criticality: e.target.value }))}>{CRIT.map(c => <option key={c}>{c}</option>)}</select></label>
      <label>Exposure<select value={meta.exposure} onChange={e => setMeta(m => ({ ...m, exposure: e.target.value }))}>{EXPOSURE.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
        <small>Exposure and criticality raise or lower the priority of this device's findings in the next audit.</small></label>
    </div>
      {canEdit && <div className="form-actions"><button className="btn primary" onClick={save}>Save details</button></div>}
    </fieldset>
    <button className="btn" style={{ marginTop: 10 }} type="button" onClick={() => openAudit(d.audit_id).then(() => go('findings', { device: d.hostname || d.filename })).catch(e => notify(e.message, 'error'))}>Open latest audit for this device</button>
  </aside>;
}
