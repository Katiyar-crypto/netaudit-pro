import { useEffect, useState } from 'react';
import { Download } from 'lucide-react';
import { api, download } from '../api';
import { useStore } from '../store';
import { deviceName, fmtDate, isOpen } from '../types';
import { Empty, Kpis, PageHead, Sev, Status } from '../components/ui';

export default function Remediation() {
  const { audit, go, notify, user } = useStore();
  const [tab, setTab] = useState<'scripts' | 'retest' | 'suppressions'>('scripts');
  if (!audit) return <><PageHead title="Remediation" /><Empty title="No assessment open" action={<button className="btn primary" onClick={() => go('audit')}>Start an audit</button>} /></>;
  return <>
    <PageHead title="Remediation" sub="Fix scripts per device, re-test comparisons and accepted-risk rules." />
    <div className="tabs" role="tablist">{([['scripts', 'Fix scripts'], ['retest', 'Re-test comparison'], ['suppressions', 'Suppression rules']] as const).map(([k, l]) =>
      <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>{l}</button>)}</div>
    {tab === 'scripts' && <section>
      <p className="muted">One script per device with the suggested commands for its open findings. Commands are <b>not validated on a device</b>: replace the &lt;placeholders&gt;, review every line and apply in a change window. Commands that can lock you out (VTY, AAA, enable secret, management access) are disabled with a REVIEW comment and placed last.</p>
      <table className="table"><thead><tr><th>Device</th><th className="num">Open findings</th><th className="num">With suggested commands</th><th /></tr></thead>
        <tbody>{audit.files.map(d => { const open = d.findings.filter(isOpen); return <tr key={d.filename}>
          <td><b>{deviceName(d)}</b><div className="muted small">{d.vendor}</div></td><td className="num">{open.length}</td>
          <td className="num">{open.filter(f => f.remediation?.commands?.length).length}</td>
          <td className="num"><button className="btn small" onClick={() => download(`/audits/${audit.audit_id}/remediation/${encodeURIComponent(d.filename)}`, `remediation-${deviceName(d)}.txt`).catch(e => notify(e.message, 'error'))}><Download size={14} />Script</button></td></tr>; })}</tbody></table>
    </section>}
    {tab === 'retest' && <Retest />}
    {tab === 'suppressions' && <Suppressions canApprove={!user || ['Admin', 'Reviewer'].includes(user.role)} />}
  </>;
}

function Retest() {
  const { audit, notify } = useStore();
  const [audits, setAudits] = useState<any[]>([]);
  const [baseline, setBaseline] = useState('');
  const [delta, setDelta] = useState<any>(null);
  useEffect(() => {
    api(`/audits?project_id=${encodeURIComponent(audit!.project_id || 'default')}&limit=100`).then(j => {
      const older = (j.audits || []).filter((a: any) => a.audit_id !== audit!.audit_id && a.created_at < audit!.created_at);
      setAudits(older); if (older[0]) setBaseline(older[0].audit_id);
    }).catch(() => setAudits([]));
  }, [audit]);
  useEffect(() => { if (baseline) api(`/audits/${audit!.audit_id}/delta?baseline=${baseline}`).then(setDelta).catch(e => notify(e.message, 'error')); }, [baseline, audit]);
  if (!audits.length) return <Empty title="No earlier audit in this project">Run the same devices again after fixes, then compare here to see what was fixed, what is still open and what is new.</Empty>;
  const list = (rows: any[], showStatus = true) => rows.length ? <table className="table compact"><tbody>{rows.map(r => <tr key={r.fingerprint + r.finding_id}>
    <td><Sev s={r.severity} /></td><td>{r.title}<div className="muted small"><code>{r.rule_id}</code> {r.device} <code>{r.section}</code></div></td><td>{showStatus && <Status s={r.status} />}</td></tr>)}</tbody></table> : <p className="muted">None.</p>;
  return <section>
    <div className="toolbar"><label>Compare this audit with<select value={baseline} onChange={e => setBaseline(e.target.value)}>
      {audits.map(a => <option key={a.audit_id} value={a.audit_id}>{fmtDate(a.created_at)}, {a.findings} findings, risk {a.risk_score}</option>)}</select></label>
      {delta && <button className="btn small" onClick={() => download(`/audits/${audit!.audit_id}/delta.csv?baseline=${baseline}`, 'retest.csv')}><Download size={14} />CSV</button>}</div>
    {delta && <>
      <Kpis items={[{ value: delta.counts.fixed, label: 'fixed since the earlier audit' }, { value: delta.counts.still_open, label: 'still open' },
        { value: delta.counts.new, label: 'new' }, { value: `${delta.baseline.risk_score} → ${delta.current.risk_score}`, label: 'risk score' }]} />
      <p className="muted small">Findings are matched by fingerprint (device, check, section and evidence), so renamed backup files still match.</p>
      <div className="split"><section><h2>Fixed</h2>{list(delta.fixed, false)}</section><section><h2>New</h2>{list(delta.new)}</section></div>
      <section><h2>Still open</h2>{list(delta.still_open)}</section>
    </>}
  </section>;
}

function Suppressions({ canApprove }: { canApprove: boolean }) {
  const { audit, notify, user } = useStore();
  const [items, setItems] = useState<any[]>([]);
  const load = () => api(`/suppressions?project_id=${encodeURIComponent(audit!.project_id || 'default')}`).then(j => setItems(j.suppressions || [])).catch(e => notify(e.message, 'error'));
  useEffect(() => { load(); }, [audit]);
  const act = (p: Promise<any>, msg: string) => p.then(() => { notify(msg); load(); }).catch(e => notify(e.message, 'error'));
  return <section>
    <p className="muted">Rules that mark matching findings as accepted risk or false positive in this project's later audits. Create them from a finding. Past audits are never rewritten.</p>
    {items.length ? <table className="table"><thead><tr><th>Check</th><th>Applies to</th><th>Marks as</th><th>Reason</th><th>Expires</th><th>State</th><th /></tr></thead>
      <tbody>{items.map(s => <tr key={s.suppression_id} className={s.active ? '' : 'closed'}>
        <td><code>{s.rule_id}</code></td><td className="small">{s.asset_key ? s.asset_key : 'Every device'}{s.section && <div><code>{s.section}</code></div>}</td>
        <td>{s.status}</td><td className="small">{s.reason}<div className="muted">by {s.created_by}, {fmtDate(s.created_at)}</div></td><td className="small">{s.expires_at || 'Never'}</td>
        <td className="small">{!s.active ? 'Removed' : s.approved_by ? `Approved by ${s.approved_by}` : 'Active'}</td>
        <td className="num row-actions">
          {s.active && canApprove && !s.approved_by && s.created_by !== user?.username && <button className="btn small ghost" onClick={() => act(api(`/suppressions/${s.suppression_id}/approve`, { method: 'POST' }), 'Approved.')}>Approve</button>}
          {s.active ? <button className="btn small ghost" onClick={() => act(api(`/suppressions/${s.suppression_id}`, { method: 'DELETE' }), 'Removed. Later audits report these findings again.')}>Remove</button> : null}</td>
      </tr>)}</tbody></table> : <p className="muted">No suppression rules in this project.</p>}
  </section>;
}
