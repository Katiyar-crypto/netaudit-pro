import { useState } from 'react';
import { api } from '../api';
import { useStore } from '../store';
import { Kpis, PageHead } from '../components/ui';
import { CONFIG_ACCEPT } from './NewAudit';

export default function Compare() {
  const { notify, user } = useStore();
  const [base, setBase] = useState<File | null>(null);
  const [curr, setCurr] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<any>(null);
  const canRun = !user || ['Admin', 'Auditor'].includes(user.role);

  async function run() {
    if (!base || !curr) return; setBusy(true);
    try { const fd = new FormData(); fd.append('baseline', base); fd.append('current', curr); setRes(await api('/compare', { method: 'POST', body: fd })); }
    catch (e: any) { notify(e.message, 'error'); } finally { setBusy(false); }
  }
  const name = (x: any) => x.hostname || x.filename;

  return <>
    <PageHead title="Compare configurations" sub="Compare two backups of the same device to see which lines changed and which findings appeared or were fixed. Secret-like values are redacted in the diff." />
    <div className="form-grid compare-pick">
      <label className="file-pick">Older backup (baseline)<input type="file" accept={CONFIG_ACCEPT} onChange={e => setBase(e.target.files?.[0] || null)} /><span>{base?.name || 'Choose a file'}</span></label>
      <label className="file-pick">Newer backup (current)<input type="file" accept={CONFIG_ACCEPT} onChange={e => setCurr(e.target.files?.[0] || null)} /><span>{curr?.name || 'Choose a file'}</span></label>
      <div className="form-actions"><button className="btn primary" disabled={!base || !curr || busy || !canRun} onClick={run}>{busy ? 'Comparing…' : 'Compare backups'}</button></div>
    </div>
    {res && <>
      <p className="lead">{res.vendor}: <b>{name(res.baseline)}</b> compared with <b>{name(res.current)}</b></p>
      <Kpis items={[{ value: res.lines_added, label: 'lines added' }, { value: res.lines_removed, label: 'lines removed' },
        { value: res.new_finding_rule_ids.length, label: 'new finding types' }, { value: res.resolved_finding_rule_ids.length, label: 'finding types resolved' }]} />
      <div className="split">
        <section><h2>New findings</h2>{res.new_finding_rule_ids.length ? <ul className="chips">{res.new_finding_rule_ids.map((r: string) => <li key={r}><code>{r}</code></li>)}</ul> : <p className="muted">None.</p>}</section>
        <section><h2>Resolved findings</h2>{res.resolved_finding_rule_ids.length ? <ul className="chips">{res.resolved_finding_rule_ids.map((r: string) => <li key={r}><code>{r}</code></li>)}</ul> : <p className="muted">None.</p>}</section>
      </div>
      <section><h2>Line changes</h2>
        <pre className="evidence diff">{res.unified_diff.length ? res.unified_diff.map((l: string, i: number) =>
          <span key={i} className={l.startsWith('+') && !l.startsWith('+++') ? 'add' : l.startsWith('-') && !l.startsWith('---') ? 'del' : l.startsWith('@@') ? 'hunk' : ''}>{l}{'\n'}</span>) : 'No line differences.'}</pre>
        <p className="muted small">{res.note}{res.truncated ? ' The output was truncated.' : ''}</p></section>
    </>}
  </>;
}
