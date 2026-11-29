import { useMemo, useState } from 'react';
import { useStore } from '../store';
import { COVERAGE_STATUSES, OUTCOMES, deviceName, outcomeLabel } from '../types';
import Stig from './Stig';
import Cis from './Cis';
import { StackedBars } from '../components/charts';
import { Empty, Kpis, PageHead, Status } from '../components/ui';

const covClass = (s: string) => `cov-${s.toLowerCase().replace(/\s+/g, '-')}`;

export default function Coverage() {
  const { audit, go } = useStore();
  const [tab, setTab] = useState<'checked' | 'controls' | 'cis' | 'stig' | 'benchmarks' | 'frameworks'>('checked');
  const [outcome, setOutcome] = useState('attention');
  const [status, setStatus] = useState('attention');
  const [deviceFile, setDeviceFile] = useState('');
  const cov = audit?.coverage_summary;
  const device = audit?.files.find(d => d.filename === deviceFile) || audit?.files[0];
  const controls = useMemo(() => (device?.coverage || []).filter(c => status === 'all' || (status === 'attention' ? ['Fail', 'Manual Review'].includes(c.status) : c.status === status)), [device, status]);

  if (!audit) return <><PageHead title="Coverage and compliance" /><Empty title="No assessment open">Open an audit to see which controls were checked.</Empty></>;
  const domainRows = Object.entries(cov?.domains || {}).map(([label, values]) => ({ label, values }))
    .sort((a, b) => (b.values.Fail || 0) - (a.values.Fail || 0) || a.label.localeCompare(b.label));

  return <>
    <PageHead title="Coverage and compliance" sub="What the assessment checked, what it could not decide automatically, and how findings map to frameworks." />
    <div className="tabs" role="tablist">
      {([['checked', 'What was checked'], ['controls', 'Control coverage'], ['cis', 'CIS Benchmark'], ['stig', 'DISA STIG'], ['benchmarks', 'Baseline profiles'], ['frameworks', 'Framework mapping']] as const).map(([k, l]) =>
        <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>{l}</button>)}
    </div>

    {tab === 'checked' && <section>
      <p className="muted">Every check for each device's platform records a result. Pass means the check is complete for that feature and found nothing; checks that could not decide are listed as manual review, not assessed or error, never as pass.</p>
      <div className="toolbar">
        <select value={device?.filename} onChange={e => setDeviceFile(e.target.value)} aria-label="Device">{audit.files.map(d => <option key={d.filename} value={d.filename}>{deviceName(d)}</option>)}</select>
        <select value={outcome} onChange={e => setOutcome(e.target.value)} aria-label="Result"><option value="attention">Fail, error or needs review</option><option value="all">Every result</option>
          {OUTCOMES.map(o => <option key={o} value={o}>{outcomeLabel(o)}</option>)}</select>
      </div>
      {audit.errors?.length ? <div className="notice">{audit.errors.join(' ')}</div> : null}
      <Kpis items={OUTCOMES.map(o => ({ value: (device?.rule_results || []).filter(r => r.outcome === o).length, label: outcomeLabel(o).toLowerCase(), onClick: () => setOutcome(o) }))} />
      {(device?.rule_results || []).length ? <table className="table compact"><thead><tr><th>Check</th><th>Result</th><th className="num">Findings</th><th>Why</th></tr></thead>
        <tbody>{(device?.rule_results || []).filter(r => outcome === 'all' || (outcome === 'attention' ? ['FAIL', 'ERROR', 'MANUAL_REVIEW', 'NOT_ASSESSED'].includes(r.outcome) : r.outcome === outcome))
          .map(r => <tr key={r.rule_id}><td><button className="link" onClick={() => go('findings', { q: r.rule_id })}>{r.rule_id}</button></td>
            <td><Status s={outcomeLabel(r.outcome)} /></td><td className="num">{r.findings || ''}</td><td className="small">{r.reason}</td></tr>)}</tbody></table>
        : <p className="muted">No per-check results for this device (unsupported platform, or the audit predates 2.0).</p>}
    </section>}
    {tab === 'stig' && <Stig />}
    {tab === 'cis' && <Cis />}
    {tab === 'controls' && <>
      {cov ? <>
        <Kpis items={[
          { value: `${Math.round(cov.coverage_percent)}%`, label: `of ${cov.applicable_controls} applicable controls checked automatically` },
          { value: cov.counts.Fail || 0, label: 'controls failed' },
          { value: cov.counts['Manual Review'] || 0, label: 'need manual review', onClick: () => setStatus('Manual Review') },
          { value: cov.counts['Not Assessed'] || 0, label: 'not assessed automatically', onClick: () => setStatus('Not Assessed') },
        ]} />
        <section><h2>Control status by domain</h2>
          <StackedBars rows={domainRows} series={COVERAGE_STATUSES} colourClass={s => `${covClass(s)}`} />
          <p className="muted small">{cov.disclaimer}</p></section>
      </> : <div className="notice">This audit was stored before control coverage existed. Run it again to generate coverage.</div>}

      <section><h2>Control register</h2>
        <div className="toolbar">
          <select value={device?.filename} onChange={e => setDeviceFile(e.target.value)} aria-label="Device">
            {audit.files.map(d => <option key={d.filename} value={d.filename}>{deviceName(d)} ({d.vendor})</option>)}</select>
          <select value={status} onChange={e => setStatus(e.target.value)} aria-label="Control status">
            <option value="attention">Failed or needs manual review</option><option value="all">Every status</option>{COVERAGE_STATUSES.map(s => <option key={s}>{s}</option>)}</select>
          <span className="muted small">{controls.length} of {device?.coverage?.length || 0} controls</span>
        </div>
        <table className="table">
          <thead><tr><th>Control</th><th>Domain</th><th>Status</th><th>Basis</th></tr></thead>
          <tbody>{controls.map(c => <tr key={c.control_id}>
            <td><b>{c.title}</b><div className="muted small"><code>{c.control_id}</code>{c.rule_id && <> checked by <button className="link" onClick={() => go('findings', { q: c.rule_id! })}>{c.rule_id}</button></>}</div></td>
            <td>{c.domain}</td><td><Status s={c.status} /></td><td className="small">{c.reason}</td></tr>)}</tbody>
        </table>
      </section>
    </>}

    {tab === 'benchmarks' && <section>
      <p className="muted">NetAudit-authored baseline checks with indicative CIS alignment. This is not official CIS Benchmark content or a certification. A control passes only when it applies and its automated check passes; Not Applicable and Manual Review never count as passes.</p>
      {Object.entries(audit.benchmark_summary || {}).map(([file, p]: [string, any]) => <div className="bench" key={file}>
        <header><div><h2>{p.name}</h2><p className="muted small">{file}, {p.version_scope || 'no matching vendor profile'}</p></div>
          {p.score != null && <div className="bench-score"><b>{p.score}%</b><span>{p.passed} passed, {p.failed} failed{p.manual_review ? `, ${p.manual_review} manual` : ''}{p.not_applicable ? `, ${p.not_applicable} not applicable` : ''}</span></div>}</header>
        {p.score != null ? <table className="table compact"><tbody>{(p.controls || []).map((c: any) => <tr key={c.id}><td><code>{c.id}</code></td><td>{c.title}</td><td><Status s={c.status} /></td></tr>)}</tbody></table>
          : <p className="muted">No baseline profile exists for this platform yet.</p>}
      </div>)}
    </section>}

    {tab === 'frameworks' && <section>
      <p className="muted">How many findings carry a reference to each framework. These are indicative control crosswalks to help plan an audit, not proof of compliance or certification.</p>
      <table className="table"><thead><tr><th>Framework</th><th className="num">Findings with a reference</th></tr></thead>
        <tbody>{Object.entries(audit.compliance_summary || {}).sort((a, b) => b[1] - a[1]).map(([k, v]) => <tr key={k}><td>{k}</td><td className="num">{v}</td></tr>)}</tbody></table>
    </section>}
  </>;
}
