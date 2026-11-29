import { useEffect, useState } from 'react';
import { api, json } from '../api';
import { useStore } from '../store';
import { fmtDate } from '../types';
import { Empty, Kpis, PageHead } from '../components/ui';

export default function History() {
  const { project, setProject, projects, organizations, refreshWorkspace, openAudit, go, notify, audit, user } = useStore();
  const [audits, setAudits] = useState<any[]>([]);
  const [summary, setSummary] = useState<any>(null);
  const [newProject, setNewProject] = useState('');
  const [org, setOrg] = useState('org-default');
  const [newOrg, setNewOrg] = useState('');
  const isAdmin = !user || user.role === 'Admin';
  const canCreateProject = !user || ['Admin', 'Auditor'].includes(user.role);

  useEffect(() => {
    api(`/audits?project_id=${encodeURIComponent(project)}`).then(j => setAudits(j.audits || [])).catch(e => notify(e.message, 'error'));
    api(`/executive/summary?project_id=${encodeURIComponent(project)}`).then(setSummary).catch(() => setSummary(null));
  }, [project, audit]);

  async function createProject() {
    try { const j = await api('/projects', json('POST', { organization_id: org, name: newProject.trim(), description: '' }));
      setNewProject(''); await refreshWorkspace(); setProject(j.project_id); notify(`Project "${j.name || newProject}" created.`); }
    catch (e: any) { notify(e.message, 'error'); }
  }
  async function createOrg() {
    try { const j = await api('/organizations', json('POST', { name: newOrg.trim() })); setNewOrg(''); await refreshWorkspace(); setOrg(j.organization_id); notify('Organisation created.'); }
    catch (e: any) { notify(e.message, 'error'); }
  }
  const current = projects.find(p => p.project_id === project);

  return <>
    <PageHead title="Audit history" sub={current ? `${current.organization_name} / ${current.name}` : undefined}
      actions={<select value={project} onChange={e => setProject(e.target.value)} aria-label="Project">
        {projects.map(p => <option key={p.project_id} value={p.project_id}>{p.organization_name} / {p.name}</option>)}</select>} />
    {summary && <Kpis items={[
      { value: summary.audit_count, label: 'audits in this project' }, { value: summary.device_count, label: 'devices' },
      { value: summary.finding_count, label: 'findings across audits' }, { value: `${summary.average_risk_score}`, label: 'average risk score' }]} />}

    <section><h2>Audits</h2>
      {audits.length ? <table className="table">
        <thead><tr><th>Date</th><th>Profile</th><th className="num">Devices</th><th className="num">Findings</th><th className="num">Risk</th><th /></tr></thead>
        <tbody>{audits.map(a => <tr key={a.audit_id} className={audit?.audit_id === a.audit_id ? 'active' : ''}>
          <td>{fmtDate(a.created_at)}<div className="muted small"><code>{a.audit_id.slice(0, 8)}</code></div></td><td>{a.profile_name || 'Default'}</td>
          <td className="num">{a.files}</td><td className="num">{a.findings}</td><td className="num"><b>{a.risk_score}</b> <span className="muted small">{a.risk_level}</span></td>
          <td className="num">{audit?.audit_id === a.audit_id ? <span className="muted small">Open now</span> :
            <button className="btn small" onClick={() => openAudit(a.audit_id).then(() => go('overview')).catch(e => notify(e.message, 'error'))}>Open</button>}</td>
        </tr>)}</tbody></table> : <Empty title="No audits in this project yet" action={<button className="btn primary" onClick={() => go('audit')}>Start an audit</button>} />}
    </section>

    {canCreateProject && <section><h2>Organisations and projects</h2>
      <p className="muted">Group audits by customer, site or engagement. Trends and the executive summary are calculated per project.</p>
      <div className="form-grid">
        <label>Organisation<select value={org} onChange={e => setOrg(e.target.value)}>{organizations.map(o => <option key={o.organization_id} value={o.organization_id}>{o.name}</option>)}</select></label>
        <label>New project name<span className="input-row"><input value={newProject} onChange={e => setNewProject(e.target.value)} maxLength={120} />
          <button className="btn" disabled={!newProject.trim()} onClick={createProject}>Create project</button></span></label>
        {isAdmin && <label>New organisation name<span className="input-row"><input value={newOrg} onChange={e => setNewOrg(e.target.value)} maxLength={120} />
          <button className="btn" disabled={!newOrg.trim()} onClick={createOrg}>Create organisation</button></span></label>}
      </div>
    </section>}
  </>;
}
