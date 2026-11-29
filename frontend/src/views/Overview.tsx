import { useEffect, useMemo, useState } from 'react';
import { FileUp, Paperclip, Download } from 'lucide-react';
import { api, download } from '../api';
import { useStore } from '../store';
import { SEVERITIES, deviceName, fmtDate, isOpen, rows, sevRank } from '../types';
import { PostureStrip, SevLegend, StackedBars, TrendLine } from '../components/charts';
import { Empty, Kpis, PageHead, Sev } from '../components/ui';

const DOMAIN_PRIORITY = ['Network Filtering', 'Firewall Policy', 'Management Access', 'Authentication', 'Privilege Management', 'Routing Security', 'SNMP'];

export default function Overview() {
  const { audit, go, project, notify } = useStore();
  const [summary, setSummary] = useState<any>(null);
  const [evidence, setEvidence] = useState<any[]>([]);
  const all = useMemo(() => rows(audit), [audit]);
  const open = useMemo(() => all.filter(isOpen).sort((a, b) => sevRank(a.severity) - sevRank(b.severity)
    || DOMAIN_PRIORITY.indexOf(a.category) - DOMAIN_PRIORITY.indexOf(b.category)), [all]);

  useEffect(() => { api(`/executive/summary?project_id=${encodeURIComponent(project)}`).then(setSummary).catch(() => setSummary(null)); }, [project, audit]);
  useEffect(() => { if (audit) api(`/audits/${audit.audit_id}/evidence`).then(j => setEvidence(j.evidence || [])).catch(() => setEvidence([])); }, [audit]);

  if (!audit) return <>
    <PageHead title="Overview" sub="Security posture of the selected assessment." />
    <Empty title="No assessment open" action={<button className="btn primary" onClick={() => go('audit')}><FileUp size={16} />Start an audit</button>}>
      Upload Cisco IOS/IOS XE, ASA, NX-OS, Juniper, Palo Alto, Arista or FortiGate configuration backups to assess them offline. Nothing is sent to the devices.
    </Empty>
    {summary?.audit_count > 0 && <p className="muted">This project already has {summary.audit_count} saved audit(s). Open one from <a href="#/history">Audit history</a>.</p>}
  </>;

  const counts: Record<string, number> = {}; open.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
  const top: typeof open = []; const seen = new Set<string>();
  for (const f of open) { if (f.severity !== 'Informational' && !seen.has(f.rule_id)) { top.push(f); seen.add(f.rule_id); } if (top.length === 6) break; }
  const domains: Record<string, Record<string, number>> = {};
  open.forEach(f => { (domains[f.category] ||= {})[f.severity] = (domains[f.category]?.[f.severity] || 0) + 1; });
  const domainRows = Object.entries(domains).map(([label, values]) => ({ label, values }))
    .sort((a, b) => SEVERITIES.reduce((acc, s) => acc || (b.values[s] || 0) - (a.values[s] || 0), 0)).slice(0, 10);
  const cov = audit.coverage_summary;
  const pick = (id: string) => go('findings', { id });

  return <>
    <PageHead title="Overview" sub={<>Assessment of {audit.files.map(deviceName).join(', ')}, {fmtDate(audit.created_at)}, {audit.profile_name} profile</>}
      actions={<>
        <button className="btn" onClick={() => download(`/audits/${audit.audit_id}/pdf`, `netaudit-${audit.audit_id.slice(0, 8)}.pdf`).catch(e => notify(e.message, 'error'))}><Download size={16} />PDF report</button>
        <button className="btn" onClick={() => download(`/audits/${audit.audit_id}/report`, `netaudit-${audit.audit_id.slice(0, 8)}.html`).catch(e => notify(e.message, 'error'))}><Download size={16} />HTML report</button>
      </>} />

    <section className="posture">
      <div className="rating">
        <strong className={`band band-${audit.risk_level.toLowerCase()}`}>{audit.risk_level}</strong>
        <span><b>{audit.risk_score}</b> of 100 risk score</span>
      </div>
      <PostureStrip findings={open} onPick={f => pick(f.finding_id)} />
      <SevLegend counts={counts} />
      <p className="muted small">Each mark is one open finding, most severe first. Select a mark to open it.</p>
    </section>

    <Kpis items={[
      { value: open.length, label: 'open findings', onClick: () => go('findings', { status: 'open' }) },
      { value: (counts.Critical || 0) + (counts.High || 0), label: 'critical or high', onClick: () => go('findings', { sev: 'Critical,High' }) },
      { value: cov ? `${Math.round(cov.coverage_percent)}%` : 'n/a', label: 'of applicable controls checked automatically', onClick: () => go('coverage') },
      { value: audit.vulnerability_summary?.evaluated ? (audit.vulnerability_summary?.matched ?? 0) : 'n/a', label: audit.vulnerability_summary?.kev ? `matched advisories, ${audit.vulnerability_summary.kev} known exploited` : 'matched software advisories', onClick: () => go('vulnerabilities') },
      { value: all.length - open.length, label: 'closed, accepted or false positive' },
    ]} />
    {audit.errors?.length ? <div className="notice">Some checks could not complete and are reported as errors, not passes: {audit.errors.join(' ')}</div> : null}

    <div className="split">
      <section>
        <h2>Most significant issues</h2>
        {top.length ? <ol className="issue-list">{top.map(f => <li key={f.finding_id}>
          <button type="button" onClick={() => pick(f.finding_id)}>
            <Sev s={f.severity} /><span className="issue-title">{f.title}</span>
            <span className="issue-meta">{f.device}<code>{f.section || 'global'}</code></span>
          </button></li>)}</ol> : <p className="muted">No open issues above informational severity.</p>}
      </section>
      <section>
        <h2>Open findings by domain</h2>
        <StackedBars rows={domainRows} series={SEVERITIES} colourClass={s => `sev-bg-${s.toLowerCase()}`}
          onPick={label => go('findings', { category: label })} />
      </section>
    </div>

    <div className="split">
      <section>
        <h2>Risk over time in this project</h2>
        <TrendLine points={(summary?.risk_trend || []).map((p: any) => ({ label: fmtDate(p.created_at), value: p.risk_score, sub: p.risk_level }))} />
      </section>
      <section>
        <h2>Devices</h2>
        <table className="table compact"><thead><tr><th>Device</th><th>Platform</th><th className="num">Open</th><th className="num">Risk</th></tr></thead>
          <tbody>{audit.files.map(d => <tr key={d.filename} className="clickable" onClick={() => go('findings', { device: deviceName(d) })}>
            <td><b>{deviceName(d)}</b><div className="muted small">{d.filename}</div></td>
            <td>{[d.device_facts?.os_name || d.vendor, d.device_facts?.os_build || d.device_facts?.os_version].filter(Boolean).join(' ')}
              <div className="muted small">{d.device_facts?.model || 'Model not identified'}</div></td>
            <td className="num">{d.findings.filter(isOpen).length}</td><td className="num"><b>{d.risk_score}</b> <span className="muted small">{d.risk_level}</span></td>
          </tr>)}</tbody></table>
      </section>
    </div>

    <EvidencePanel auditId={audit.audit_id} evidence={evidence} reload={() => api(`/audits/${audit.audit_id}/evidence`).then(j => setEvidence(j.evidence || []))} />
  </>;
}

function EvidencePanel({ auditId, evidence, reload }: { auditId: string; evidence: any[]; reload: () => Promise<void> }) {
  const { notify } = useStore();
  const [busy, setBusy] = useState(false);
  async function upload(file: File | null) {
    if (!file) return; setBusy(true);
    try { const fd = new FormData(); fd.append('file', file); await api(`/audits/${auditId}/evidence`, { method: 'POST', body: fd }); await reload(); notify('Evidence attached.'); }
    catch (e: any) { notify(e.message, 'error'); } finally { setBusy(false); }
  }
  return <section>
    <h2>Evidence attachments</h2>
    <p className="muted">Screenshots, PDFs or text logs that support remediation. Each file is stored with its SHA-256 and checked on download.</p>
    <label className="btn"><Paperclip size={16} />{busy ? 'Attaching…' : 'Attach a file'}
      <input type="file" hidden accept=".png,.jpg,.jpeg,.pdf,.txt,.log" disabled={busy} onChange={e => { upload(e.target.files?.[0] || null); e.target.value = ''; }} /></label>
    {evidence.length > 0 && <table className="table compact"><thead><tr><th>File</th><th>Uploaded</th><th>SHA-256</th><th /></tr></thead>
      <tbody>{evidence.map(f => <tr key={f.evidence_id}><td>{f.filename}<div className="muted small">{Math.max(1, Math.round(f.size_bytes / 1024))} KB</div></td>
        <td>{f.uploaded_by}<div className="muted small">{fmtDate(f.uploaded_at)}</div></td><td><code>{f.sha256.slice(0, 16)}…</code></td>
        <td><button className="btn small" onClick={() => download(`/evidence/${f.evidence_id}/download`, f.filename).catch(e => notify(e.message, 'error'))}>Download</button></td></tr>)}</tbody></table>}
  </section>;
}
