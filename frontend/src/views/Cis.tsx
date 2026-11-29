import { Fragment, useEffect, useMemo, useState } from 'react';
import { Download, Upload } from 'lucide-react';
import { api, download } from '../api';
import { useStore } from '../store';
import { Empty, Kpis } from '../components/ui';

const LABEL: Record<string, string> = { PASS: 'Pass', FAIL: 'Fail', MANUAL: 'Manual review', NOT_APPLICABLE: 'Not applicable' };
const TONE: Record<string, string> = { PASS: 'good', FAIL: 'bad', MANUAL: 'warn', NOT_APPLICABLE: 'muted' };

export default function Cis() {
  const { audit, notify, user } = useStore();
  const [catalog, setCatalog] = useState<any>(null);
  const [data, setData] = useState<any>(null);
  const [file, setFile] = useState('');
  const [status, setStatus] = useState('attention');
  const [level, setLevel] = useState('all');
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const canImport = !user || ['Admin', 'Auditor'].includes(user.role);

  const loadCatalog = () => api('/cis').then(setCatalog);
  const loadData = () => audit ? api(`/audits/${audit.audit_id}/cis`).then(d => {
    setData(d);
    if (!file || !d.devices.some((x: any) => x.filename === file)) setFile(d.devices[0]?.filename || '');
  }) : Promise.resolve();
  useEffect(() => { loadCatalog().catch(() => {}); }, []);
  useEffect(() => { loadData().catch((e: any) => notify(e.message, 'error')); }, [audit]);

  async function importPdf(f: File | null) {
    if (!f) return;
    const fd = new FormData(); fd.append('file', f);
    try {
      const r = await api('/cis/import', { method: 'POST', body: fd });
      notify(`Imported ${r.titles} recommendation titles from ${r.name} v${r.version}.`);
      await Promise.all([loadCatalog(), loadData()]);
    } catch (e: any) { notify(e.message, 'error'); }
  }

  const device = data?.devices.find((d: any) => d.filename === file);
  const results = useMemo(() => (device?.results || []).filter((r: any) =>
    (status === 'all' || (status === 'attention' ? ['FAIL', 'MANUAL'].includes(r.status) : r.status === status))
    && (level === 'all' || String(r.level) === level)
    && (!q || `${r.id} ${r.title} ${r.reason}`.toLowerCase().includes(q.toLowerCase()))), [device, status, level, q]);
  const score = (k: string) => device?.summary[k]?.score == null ? 'n/a' : `${device.summary[k].score}%`;

  return <section>
    <p className="muted">Each device is checked against the CIS Benchmark for its platform and software release. The score is passed ÷ (passed + failed) automated recommendations; manual-review and not-applicable items are left out. NetAudit ships only recommendation numbers and levels. Import your copy of the benchmark PDF from CIS WorkBench to show the titles.</p>
    <div className="toolbar">
      {canImport && <label className="btn"><Upload size={15} />Import CIS Benchmark PDF<input type="file" hidden accept=".pdf" onChange={e => { importPdf(e.target.files?.[0] || null); e.target.value = ''; }} /></label>}
      {data?.devices.length > 0 && <button className="btn" onClick={() => download(`/audits/${audit!.audit_id}/cis.csv`, 'cis-benchmark.csv')}><Download size={15} />CIS results CSV</button>}
    </div>
    {!audit ? null : !data?.devices.length ? <Empty title="No CIS Benchmark for these devices">
      CIS Benchmarks are evaluated for Cisco IOS XE 16 and 17, Cisco ASA 9, Cisco NX-OS, Juniper Junos, Palo Alto PAN-OS 10 and 11, Arista EOS and FortiGate 7.0 and 7.4. Classic IOS 15 and other platforms have no matching benchmark.</Empty> : device && <>
      <div className="toolbar">
        <select value={file} onChange={e => setFile(e.target.value)} aria-label="Device">{data.devices.map((d: any) => <option key={d.filename} value={d.filename}>{d.hostname || d.filename}</option>)}</select>
        <select value={status} onChange={e => setStatus(e.target.value)} aria-label="Result">
          <option value="attention">Fail and manual review</option><option value="all">Every result</option>
          {Object.entries(LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <select value={level} onChange={e => setLevel(e.target.value)} aria-label="Profile level"><option value="all">Level 1 and 2</option><option value="1">Level 1</option><option value="2">Level 2</option></select>
        <input type="search" placeholder="Search number, title or reason" value={q} onChange={e => setQ(e.target.value)} style={{ maxWidth: 280 }} />
      </div>
      <p><b>{device.name}</b> v{device.version}{!device.titles_imported && <span className="muted"> · titles not imported yet</span>}</p>
      <Kpis items={[{ value: score('level1'), label: 'level 1 score' }, { value: score('level2'), label: 'level 1 + 2 score' },
        { value: device.summary.all.fail, label: 'fail', onClick: () => setStatus('FAIL') }, { value: device.summary.all.manual, label: 'manual review', onClick: () => setStatus('MANUAL') },
        { value: device.summary.all.pass, label: 'pass', onClick: () => setStatus('PASS') }]} />
      {!results.length ? <p className="muted">No recommendation matches these filters.</p> :
        <table className="table compact"><thead><tr><th>Recommendation</th><th>Title</th><th>Level</th><th>Result</th><th>Why</th></tr></thead>
          <tbody>{results.map((r: any) => <Fragment key={r.id}>
            <tr className="clickable" onClick={() => setOpen(open === r.id ? null : r.id)}>
              <td><code>{r.id}</code><div className="muted small">{r.assessment}</div></td>
              <td>{r.title || <span className="muted">—</span>}</td><td>{r.level}</td>
              <td><span className={`status tone-${TONE[r.status]}`}>{LABEL[r.status]}</span></td><td className="small">{r.reason}</td></tr>
            {open === r.id && <tr><td colSpan={5}>
              {r.evidence?.length ? <><h4>Configuration evidence{r.lines?.length ? ` (line ${r.lines.slice(0, 5).join(', ')})` : ''}</h4><pre className="evidence wrap">{r.evidence.join('\n')}</pre></>
                : <p className="muted small">No configuration line is cited for this result.</p>}
              {r.status === 'MANUAL' && <p className="small">Check this item on the device or in your records, following the audit procedure in the benchmark.</p>}
            </td></tr>}
          </Fragment>)}</tbody></table>}
    </>}
    {catalog && <details className="register" style={{ marginTop: 24 }}>
      <summary>Supported benchmarks ({catalog.benchmarks.length})</summary>
      <table className="table compact"><thead><tr><th>Benchmark</th><th>Version</th><th className="num">Recommendations</th><th>Titles</th></tr></thead>
        <tbody>{catalog.benchmarks.map((b: any) => <tr key={b.key}><td>{b.name}</td><td>{b.version}</td><td className="num">{b.recommendations}</td>
          <td>{b.titles_imported ? `Imported ${b.import?.imported_at?.slice(0, 10) || ''}` : <span className="muted">Not imported</span>}</td></tr>)}</tbody></table>
      <p className="muted small">{catalog.attribution}</p>
    </details>}
  </section>;
}
