import { useMemo, useState } from 'react';
import { RefreshCw, ExternalLink } from 'lucide-react';
import { api, json } from '../api';
import { useStore } from '../store';
import { deviceName, fmtDate, type VulnMatch } from '../types';
import { Empty, Kpis, PageHead } from '../components/ui';

const STATUS_ORDER = ['affected', 'potentially_affected', 'manual_review', 'not_affected'];
const STATUS_TONE: Record<string, string> = { affected: 'bad', potentially_affected: 'warn', manual_review: 'warn', not_affected: 'muted' };
const CLASS_ORDER = ['Critical', 'High', 'Monitor', 'Defer', ''];
const CLASS_TONE: Record<string, string> = { Critical: 'bad', High: 'warn', Monitor: 'muted', Defer: 'muted' };
const EXPLOIT_NAME: Record<string, string> = { metasploit: 'Metasploit', nuclei: 'Nuclei', 'exploit-db': 'Exploit-DB', 'poc-github': 'PoC on GitHub' };
const armed = (v: VulnMatch) => (v.exploits || []).some(x => x === 'metasploit' || x === 'nuclei');
const pct = (p?: number | null) => p == null ? '' : `${Math.round(p * 100)}th percentile`;
const WORKFLOW = ['Open', 'In Progress', 'Mitigated', 'Accepted Risk', 'False Positive', 'Closed'];

export default function Vulnerabilities() {
  const { audit, go, notify, reloadAudit, user } = useStore();
  const [status, setStatus] = useState('relevant');
  const [kevOnly, setKevOnly] = useState(false);
  const [xclass, setXclass] = useState('any');
  const [armedOnly, setArmedOnly] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const canRun = !user || ['Admin', 'Auditor'].includes(user.role);
  const rows = useMemo(() => (audit?.files || []).flatMap(d => (d.vulnerabilities || []).map(v => ({ ...v, device: deviceName(d) })))
    .filter(v => (status === 'all' || (status === 'relevant' ? v.status !== 'not_affected' : v.status === status)) && (!kevOnly || v.kev)
      && (xclass === 'any' || (xclass === 'urgent' ? ['Critical', 'High'].includes(v.exploit_class || '') : v.exploit_class === xclass))
      && (!armedOnly || armed(v)))
    .sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) || CLASS_ORDER.indexOf(a.exploit_class || '') - CLASS_ORDER.indexOf(b.exploit_class || '')
      || Number(b.kev) - Number(a.kev) || (b.epss || 0) - (a.epss || 0) || (b.cvss_score || 0) - (a.cvss_score || 0)), [audit, status, kevOnly, xclass, armedOnly]);
  if (!audit) return <><PageHead title="Vulnerabilities" /><Empty title="No assessment open" action={<button className="btn primary" onClick={() => go('audit')}>Start an audit</button>} /></>;
  const vs = audit.vulnerability_summary || {};
  const current = rows.find(r => r.match_id === sel) || rows[0];

  async function rematch() {
    setBusy(true);
    try { const r = await api(`/audits/${audit!.audit_id}/vulnerabilities/rematch`, { method: 'POST' }); await reloadAudit(); notify(`Matched ${r.matched} advisories against bundle ${r.bundle_version}.`); }
    catch (e: any) { notify(e.message, 'error'); } finally { setBusy(false); }
  }

  return <>
    <PageHead title="Vulnerabilities" sub={vs.evaluated ? <>Matched against intelligence bundle {vs.bundle_version}{vs.bundle_created ? ` (built ${fmtDate(vs.bundle_created)})` : ''}. Matching is offline and never guesses a version.</>
      : 'No intelligence bundle was active when this audit ran.'}
      actions={canRun && <button className="btn" disabled={busy} onClick={rematch}><RefreshCw size={15} />{busy ? 'Matching…' : 'Match with the active bundle'}</button>} />
    {!vs.evaluated && <div className="notice">Import a signed vulnerability bundle under Settings, then select "Match with the active bundle". Bundles are built on a connected computer with <code>python -m app.intel_builder</code> (see the README).</div>}
    {(vs.notes || []).map(n => <div className="notice small" key={n}>{n}</div>)}
    <Kpis items={[{ value: vs.matched ?? 0, label: 'advisories match the versions found' }, { value: vs.kev ?? 0, label: 'known exploited (CISA KEV)', onClick: () => setKevOnly(true) },
      { value: (vs.by_exploit_class?.Critical ?? 0) + (vs.by_exploit_class?.High ?? 0), label: 'fix first: exploited or likely, and severe', onClick: () => setXclass('urgent') },
      { value: vs.by_status?.affected ?? 0, label: 'confirmed by feature checks' }]} />
    {vs.evaluated && !vs.epss_scored && (vs.matched ?? 0) > 0 && <div className="notice small">This bundle has no EPSS scores, so the exploit class uses CISA KEV only. Build bundles with <code>--epss-file</code> to add exploit prediction.</div>}
    <div className="toolbar">
      <select value={status} onChange={e => setStatus(e.target.value)} aria-label="Status">
        <option value="relevant">Affected, potentially affected or needs review</option><option value="affected">Affected</option>
        <option value="potentially_affected">Version affected, feature use not verified</option><option value="manual_review">Manual review</option>
        <option value="not_affected">Not affected (feature not configured)</option><option value="all">All</option></select>
      <select value={xclass} onChange={e => setXclass(e.target.value)} aria-label="Exploit class">
        <option value="any">Any exploit class</option><option value="urgent">Critical or High</option><option value="Critical">Critical: known exploited and severe</option>
        <option value="High">High: likely exploited (EPSS) and severe</option><option value="Monitor">Monitor: exploited or likely, lower severity</option><option value="Defer">Defer</option></select>
      <label className="check"><input type="checkbox" checked={kevOnly} onChange={e => setKevOnly(e.target.checked)} />Known exploited only</label>
      <label className="check"><input type="checkbox" checked={armedOnly} onChange={e => setArmedOnly(e.target.checked)} />Attack module exists</label>
      <span className="muted small">{rows.length} shown</span>
    </div>
    {rows.length ? <div className="master-detail">
      <div className="master">{rows.map(v => <div key={v.match_id + v.device} className={`row ${current?.match_id === v.match_id ? 'active' : ''}`}>
        <button type="button" onClick={() => setSel(v.match_id)}>
          <i className={`mark tone-bg-${STATUS_TONE[v.status]}`} aria-hidden="true" />
          <span className="row-main"><span className="row-title">{v.vuln_id}{v.kev ? <span className="kev">KEV</span> : v.vulncheck_kev ? <span className="kev" title="VulnCheck KEV">VC KEV</span> : null}{armed(v) && <span className="kev armed" title="Metasploit or Nuclei module">Exploit</span>}</span>
            <span className="row-meta">{v.status_label}, {v.device} {v.version}{v.epss != null ? `, EPSS ${v.epss.toFixed(3)}` : ''}</span></span>
          <span className="row-status">{v.exploit_class && <span className={`xclass tone-${CLASS_TONE[v.exploit_class]}`}>{v.exploit_class}</span>}<b>{v.cvss_score ?? '–'}</b></span>
        </button></div>)}</div>
      <div className="detail">{current && <VulnDetail v={current} key={current.match_id} />}</div>
    </div> : <Empty title={vs.evaluated ? 'No matching advisories' : 'Nothing to show yet'}>{vs.evaluated ? 'No advisory in the bundle lists these software versions.' : ''}</Empty>}
  </>;
}

function VulnDetail({ v }: { v: VulnMatch & { device: string } }) {
  const { audit, notify, reloadAudit, user } = useStore();
  const [draft, setDraft] = useState({ workflow_status: v.workflow_status || 'Open', analyst_note: v.analyst_note || '' });
  const canEdit = !user || ['Admin', 'Auditor', 'Reviewer'].includes(user.role);
  async function save() {
    try { await api(`/audits/${audit!.audit_id}/vulnerabilities/${v.match_id}`, json('PATCH', draft)); await reloadAudit(); notify('Saved.'); }
    catch (e: any) { notify(e.message, 'error'); }
  }
  return <article className="finding">
    <header>
      <div className="finding-kicker"><span className={`status tone-${STATUS_TONE[v.status]}`}>{v.status_label}</span>{v.kev && <span className="kev">Known exploited{v.kev_added ? ` since ${v.kev_added}` : ''}</span>}<code>{v.source}</code></div>
      <h2>{v.vuln_id}</h2>
      <dl className="facts-inline">
        <div><dt>Device</dt><dd>{v.device}</dd></div><div><dt>Version</dt><dd><code>{v.version}</code></dd></div>
        <div><dt>CVSS</dt><dd>{v.cvss_score ?? 'not given'}</dd></div>
        <div><dt>EPSS</dt><dd>{v.epss != null ? <>{v.epss.toFixed(3)} <span className="muted">{pct(v.epss_percentile)}</span></> : 'not in bundle'}</dd></div>
        {v.priority_band && <div><dt>Priority</dt><dd><b>{v.priority_band}</b></dd></div>}
        {v.published && <div><dt>Published</dt><dd>{fmtDate(v.published)}</dd></div>}
      </dl>
    </header>
    {v.exploit_class && <section><h3>Exploit priority: {v.exploit_class}</h3><p>{v.exploit_class_reason}.</p>
      {(v.vulncheck_kev || (v.exploits || []).length > 0) && <p className="small">Exploitation evidence: {[v.kev && 'CISA KEV', v.vulncheck_kev && 'VulnCheck KEV', ...(v.exploits || []).map(x => EXPLOIT_NAME[x] || x)].filter(Boolean).join(', ')}.</p>}
      <p className="muted small">Critical: known exploited (CISA or VulnCheck KEV) and CVSS 7.0 or higher. High: EPSS (chance of exploitation in the next 30 days) at least 0.088, or a Metasploit or Nuclei module exists, and CVSS 7.0 or higher. Monitor: exploited or likely but lower severity. Defer: neither signal. Critical and High set a floor of P1 and P2 on the priority.</p></section>}
    <section><h3>{v.title}</h3><p>{v.summary}</p>{v.cves.length > 0 && <p className="small">CVE: {v.cves.join(', ')}</p>}</section>
    <section><h3>Why it matched</h3><p>{v.reason}.</p>
      {v.prerequisites.length > 0 && <ul className="prereq">{v.prerequisites.map(p => <li key={p.id}>
        <span className={`status tone-${p.result === true ? 'bad' : p.result === false ? 'good' : 'warn'}`}>{p.result === true ? 'Configured' : p.result === false ? 'Not configured' : 'Could not check'}</span> {p.label}</li>)}</ul>}
      {v.status === 'potentially_affected' && <p className="muted small">The advisory does not list machine-checkable feature prerequisites. Read it to confirm whether the affected feature is in use.</p>}
    </section>
    {v.fixed_versions.length > 0 && <section><h3>Fixed in</h3><p><code>{v.fixed_versions.join(', ')}</code></p></section>}
    {v.references.length > 0 && <section><h3>References</h3><ul className="refs-list">{v.references.map(r => <li key={r}><a href={r} target="_blank" rel="noreferrer noopener">{r}<ExternalLink size={12} /></a></li>)}</ul></section>}
    <section className="workflow"><h3>Workflow</h3><fieldset disabled={!canEdit}><div className="form-grid">
      <label>Status<select value={draft.workflow_status} onChange={e => setDraft({ ...draft, workflow_status: e.target.value })}>{WORKFLOW.map(s => <option key={s}>{s}</option>)}</select></label>
      <label className="wide">Analyst note<textarea rows={2} maxLength={2000} value={draft.analyst_note} onChange={e => setDraft({ ...draft, analyst_note: e.target.value })} placeholder="Upgrade plan, mitigation, or why it does not apply" /></label>
    </div><div className="form-actions"><button className="btn primary" onClick={save}>Save</button></div></fieldset></section>
  </article>;
}
