import { useState } from 'react';
import { FileText, Upload, X, ShieldCheck } from 'lucide-react';
import { api } from '../api';
import { useStore } from '../store';
import type { Audit } from '../types';
import { PageHead } from '../components/ui';

const CONFIG_EXT = /\.(cfg|txt|conf|backup|bak|xml|set|log)$/i;
export const CONFIG_ACCEPT = '.cfg,.txt,.conf,.backup,.bak,.xml,.set,.log,text/plain';
const MAX_FILES = 30, MAX_BYTES = 5 * 1024 * 1024;

export default function NewAudit() {
  const { profiles, projects, project, setProject, setAudit, go, notify, user, refreshWorkspace } = useStore();
  const [files, setFiles] = useState<File[]>([]);
  const [profile, setProfile] = useState('default');
  const [busy, setBusy] = useState(false);
  const [drag, setDrag] = useState(false);
  const [rejected, setRejected] = useState<string[]>([]);
  const canRun = !user || ['Admin', 'Auditor'].includes(user.role);

  function add(list: FileList | null) {
    if (!list) return;
    const bad: string[] = []; const ok: File[] = [];
    Array.from(list).forEach(f => {
      if (!CONFIG_EXT.test(f.name)) bad.push(`${f.name} is not a .cfg, .txt, .conf, .xml, .set, .log, .backup or .bak file`);
      else if (f.size > MAX_BYTES) bad.push(`${f.name} is larger than 5 MB`);
      else ok.push(f);
    });
    setRejected(bad);
    setFiles(prev => {
      const merged = [...prev]; ok.forEach(f => { if (!merged.some(m => m.name === f.name && m.size === f.size)) merged.push(f); });
      if (merged.length > MAX_FILES) notify(`Only the first ${MAX_FILES} files are kept.`, 'error');
      return merged.slice(0, MAX_FILES);
    });
  }

  async function run() {
    setBusy(true);
    try {
      const fd = new FormData(); files.forEach(f => fd.append('files', f)); fd.append('profile_id', profile); fd.append('project_id', project);
      const result = await api<Audit>('/audits', { method: 'POST', body: fd });
      setAudit(result); try { localStorage.setItem('na.audit', result.audit_id); } catch { /* ignore */ }
      setFiles([]); refreshWorkspace().catch(() => {});
      notify(`Audit complete: ${result.total_findings} findings across ${result.files.length} device${result.files.length === 1 ? '' : 's'}.`);
      go('overview');
    } catch (e: any) { notify(e.message, 'error'); } finally { setBusy(false); }
  }

  const selectedProfile = profiles.find(p => p.profile_id === profile);
  return <>
    <PageHead title="New audit" sub="Configuration backups are analysed on this machine. Raw configurations are not stored; only results and device fingerprints are kept." />
    {!canRun && <div className="notice">Your role can review audits but not run them. Ask an Admin or Auditor to run the assessment.</div>}
    <div className="audit-form">
      <section className="step">
        <h2><span className="step-n">1</span>Add configuration files</h2>
        <label className={`dropzone ${drag ? 'over' : ''}`} onDragOver={e => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)}
          onDrop={e => { e.preventDefault(); setDrag(false); add(e.dataTransfer.files); }}>
          <input type="file" multiple accept={CONFIG_ACCEPT} onChange={e => { add(e.target.files); e.target.value = ''; }} disabled={!canRun} />
          <Upload size={22} aria-hidden="true" />
          <b>Drop files here or choose files</b>
          <span>Running-config backups or <code>show running-config</code> logs (Cisco IOS/IOS XE, ASA, NX-OS, Arista EOS), FortiGate full backups, Junos <code>show configuration</code> (either format) or PAN-OS running-config XML. Up to 30 files, 5 MB each.</span>
        </label>
        {rejected.length > 0 && <ul className="rejected">{rejected.map(r => <li key={r}>{r}</li>)}</ul>}
        {files.length > 0 && <ul className="file-list">{files.map((f, i) => <li key={`${f.name}-${i}`}>
          <FileText size={15} aria-hidden="true" /><span>{f.name}</span><small>{Math.max(1, Math.round(f.size / 1024))} KB</small>
          <button type="button" className="icon-btn" onClick={() => setFiles(old => old.filter((_, n) => n !== i))} aria-label={`Remove ${f.name}`}><X size={14} /></button></li>)}
        </ul>}
      </section>

      <section className="step">
        <h2><span className="step-n">2</span>Choose scope</h2>
        <div className="form-grid">
          <label>Project<select value={project} onChange={e => setProject(e.target.value)}>
            {projects.map(p => <option key={p.project_id} value={p.project_id}>{p.organization_name} / {p.name}</option>)}</select>
            <small>Results and trends are grouped by project. Create projects under Audit history.</small></label>
          <label>Audit profile<select value={profile} onChange={e => setProfile(e.target.value)}>
            {profiles.map(p => <option key={p.profile_id} value={p.profile_id}>{p.name}{p.is_builtin ? '' : ' (custom)'}</option>)}</select>
            <small>{selectedProfile?.description || 'Defines which checks run and any severity overrides.'}</small></label>
        </div>
        <p className="muted small">Assessed: Cisco IOS and IOS XE, Cisco ASA, Cisco NX-OS, Juniper Junos, Palo Alto PAN-OS, Arista EOS and FortiGate (FortiOS). Each device is checked only against its own platform's checks.</p>
      </section>

      <section className="step">
        <h2><span className="step-n">3</span>Run the assessment</h2>
        <button className="btn primary large" onClick={run} disabled={busy || !files.length || !canRun}>
          {busy ? <><span className="spinner" aria-hidden="true" />Analysing {files.length} file{files.length === 1 ? '' : 's'}…</> : <><ShieldCheck size={17} />{files.length ? `Run audit on ${files.length} file${files.length === 1 ? '' : 's'}` : 'Add files to run an audit'}</>}
        </button>
      </section>
    </div>
  </>;
}
