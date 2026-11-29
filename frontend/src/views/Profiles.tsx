import { useEffect, useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { api, json } from '../api';
import { useStore } from '../store';
import { SEVERITIES, type Profile } from '../types';
import { PageHead } from '../components/ui';

type Check = { id: string; title: string; match_text: string; severity: string; category: string; description: string; impact: string; recommendation: string };
const blankCheck = { title: '', match_text: '', severity: 'Medium' };

export default function Profiles() {
  const { profiles, availableRules, refreshProfiles, notify, user } = useStore();
  const [sel, setSel] = useState('default');
  const [titles, setTitles] = useState<Record<string, string>>({});
  const [newName, setNewName] = useState('');
  const canEdit = !user || ['Admin', 'Auditor'].includes(user.role);
  useEffect(() => {
    api('/coverage/catalog').then(j => { const t: Record<string, string> = {}; (j.controls || []).forEach((c: any) => { if (c.rule_id && !t[c.rule_id]) t[c.rule_id] = c.title; }); setTitles(t); }).catch(() => {});
  }, []);
  const profile = profiles.find(p => p.profile_id === sel) || profiles[0];

  async function duplicate() {
    if (!profile) return;
    try { const j = await api('/profiles', json('POST', { name: newName.trim(), description: `Based on ${profile.name}`, config: profile.config }));
      await refreshProfiles(); setSel(j.profile_id); setNewName(''); notify(`Profile "${newName.trim()}" created. You can now edit its rules.`); }
    catch (e: any) { notify(e.message, 'error'); }
  }
  async function remove() {
    if (!profile || profile.is_builtin || !confirmDelete(profile.name)) return;
    try { await api(`/profiles/${profile.profile_id}`, { method: 'DELETE' }); setSel('default'); await refreshProfiles(); notify('Profile deleted.'); }
    catch (e: any) { notify(e.message, 'error'); }
  }

  return <>
    <PageHead title="Audit profiles" sub="A profile decides which checks run, their severity, and any extra literal checks for your own baseline." />
    <div className="master-detail profiles">
      <nav className="master" aria-label="Profiles">
        {profiles.map(p => <button key={p.profile_id} className={`row-btn ${p.profile_id === profile?.profile_id ? 'active' : ''}`} onClick={() => setSel(p.profile_id)}>
          <b>{p.name}</b><span className="muted small">{p.is_builtin ? 'Built in, read only' : 'Custom'}</span></button>)}
        {canEdit && <div className="dup"><label>Copy the selected profile as<input value={newName} onChange={e => setNewName(e.target.value)} placeholder="New profile name" maxLength={80} /></label>
          <button className="btn" disabled={!newName.trim()} onClick={duplicate}>Duplicate profile</button></div>}
      </nav>
      {profile && <Editor key={profile.profile_id + JSON.stringify(profile.config)} profile={profile} rules={availableRules} titles={titles}
        canEdit={canEdit && !profile.is_builtin} onDelete={remove} />}
    </div>
  </>;
}

function confirmDelete(name: string) { try { return window.confirm(`Delete the profile "${name}"? Audits already run with it keep their results.`); } catch { return true; } }

function Editor({ profile, rules, titles, canEdit, onDelete }: { profile: Profile; rules: string[]; titles: Record<string, string>; canEdit: boolean; onDelete: () => void }) {
  const { refreshProfiles, notify } = useStore();
  const [enabled, setEnabled] = useState<Set<string>>(() => new Set(profile.config.all_rules ? rules : profile.config.enabled_rules));
  const [overrides, setOverrides] = useState<Record<string, string>>(profile.config.severity_overrides || {});
  const [checks, setChecks] = useState<Check[]>(profile.config.custom_checks || []);
  const [q, setQ] = useState('');
  const [draft, setDraft] = useState(blankCheck);
  const [editing, setEditing] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const shown = useMemo(() => rules.filter(r => `${r} ${titles[r] || ''}`.toLowerCase().includes(q.toLowerCase())), [rules, titles, q]);
  const dirty = JSON.stringify([[...enabled].sort(), overrides, checks]) !==
    JSON.stringify([[...(profile.config.all_rules ? rules : profile.config.enabled_rules)].sort(), profile.config.severity_overrides || {}, profile.config.custom_checks || []]);

  async function save() {
    setBusy(true);
    const all = rules.every(r => enabled.has(r));
    const config = { ...profile.config, all_rules: all, enabled_rules: all ? [] : [...enabled], severity_overrides: overrides, custom_checks: checks };
    try { await api(`/profiles/${profile.profile_id}`, json('PUT', { name: profile.name, description: profile.description, config })); await refreshProfiles(); notify('Profile saved. It applies to the next audit you run.'); }
    catch (e: any) { notify(e.message, 'error'); } finally { setBusy(false); }
  }
  function commitCheck() {
    const c: Check = { id: editing || `CUSTOM-${Date.now().toString().slice(-8)}`, title: draft.title.trim(), match_text: draft.match_text, severity: draft.severity,
      category: 'Custom Configuration', description: 'A configured literal pattern was found in the device backup.',
      impact: 'The matched setting requires review against the organisation security baseline.',
      recommendation: 'Validate the setting and remediate it if it violates the approved configuration standard.' };
    setChecks(prev => editing ? prev.map(x => x.id === editing ? { ...x, ...c } : x) : [...prev, c]);
    setDraft(blankCheck); setEditing(null);
  }
  const toggle = (r: string) => setEnabled(prev => { const n = new Set(prev); n.has(r) ? n.delete(r) : n.add(r); return n; });

  return <div className="detail profile-editor">
    <header className="panel-head"><div><h2>{profile.name}</h2><p className="muted">{profile.description}</p></div>
      {canEdit && <div className="actions"><button className="btn ghost" onClick={onDelete}>Delete profile</button>
        <button className="btn primary" disabled={!dirty || busy} onClick={save}>{busy ? 'Saving…' : 'Save profile'}</button></div>}</header>
    {!canEdit && <div className="notice">{profile.is_builtin ? 'Built-in profiles are read only. Duplicate this one to change its rules.' : 'Your role can view profiles but not change them.'}</div>}

    <section><h3>Built-in checks <span className="muted small">{enabled.size} of {rules.length} enabled</span></h3>
      <div className="toolbar"><label className="search"><Search size={16} aria-hidden="true" /><input type="search" value={q} onChange={e => setQ(e.target.value)} placeholder="Filter by rule ID or title" aria-label="Filter rules" /></label>
        {canEdit && <><button className="btn small" onClick={() => setEnabled(new Set([...enabled, ...shown]))}>Enable shown</button>
          <button className="btn small" onClick={() => setEnabled(new Set([...enabled].filter(r => !shown.includes(r))))}>Disable shown</button></>}</div>
      <div className="rule-table" role="table">
        {shown.map(r => <div role="row" key={r} className={enabled.has(r) ? '' : 'off'}>
          <label role="cell"><input type="checkbox" checked={enabled.has(r)} disabled={!canEdit} onChange={() => toggle(r)} /><code>{r}</code></label>
          <span role="cell">{titles[r] || <span className="muted">Platform notice</span>}</span>
          <select role="cell" aria-label={`Severity for ${r}`} disabled={!canEdit} value={overrides[r] || 'Default'}
            onChange={e => setOverrides(o => { const n = { ...o }; if (e.target.value === 'Default') delete n[r]; else n[r] = e.target.value; return n; })}>
            <option value="Default">Default severity</option>{SEVERITIES.map(s => <option key={s}>{s}</option>)}</select>
        </div>)}
      </div>
    </section>

    <section><h3>Custom literal checks</h3>
      <p className="muted small">A finding is raised when the backup contains this text (case-insensitive). These are literal matches only: no regular expressions and nothing is executed.</p>
      {checks.length ? <table className="table compact"><tbody>{checks.map(c => <tr key={c.id}>
        <td><b>{c.title}</b><div className="muted small"><code>{c.id}</code>, matches <code>{c.match_text}</code></div></td><td>{c.severity}</td>
        <td className="num">{canEdit && <><button className="btn small ghost" onClick={() => { setEditing(c.id); setDraft({ title: c.title, match_text: c.match_text, severity: c.severity }); }}>Edit</button>
          <button className="btn small ghost" onClick={() => setChecks(prev => prev.filter(x => x.id !== c.id))}>Remove</button></>}</td></tr>)}</tbody></table>
        : <p className="muted">No custom checks in this profile.</p>}
      {canEdit && <div className="form-grid">
        <label>Title<input value={draft.title} onChange={e => setDraft(d => ({ ...d, title: e.target.value }))} placeholder="Telnet enabled on VTY" maxLength={160} /></label>
        <label>Text to find<input value={draft.match_text} onChange={e => setDraft(d => ({ ...d, match_text: e.target.value }))} placeholder="transport input telnet" maxLength={200} /></label>
        <label>Severity<select value={draft.severity} onChange={e => setDraft(d => ({ ...d, severity: e.target.value }))}>{SEVERITIES.map(s => <option key={s}>{s}</option>)}</select></label>
        <div className="form-actions"><button className="btn" disabled={!draft.title.trim() || !draft.match_text.trim()} onClick={commitCheck}>{editing ? 'Update check' : 'Add check'}</button>
          {editing && <button className="btn ghost" onClick={() => { setEditing(null); setDraft(blankCheck); }}>Cancel</button>}</div>
      </div>}
      {canEdit && dirty && <p className="notice small">You have unsaved changes. Select Save profile to keep them.</p>}
    </section>
  </div>;
}
