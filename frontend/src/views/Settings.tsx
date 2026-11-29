import { useEffect, useState } from 'react';
import { Download, Upload } from 'lucide-react';
import { api, download, json } from '../api';
import { useStore, localStorageGet, localStorageSet } from '../store';
import { fmtDate } from '../types';
import { PageHead } from '../components/ui';

const ROLES = ['Admin', 'Auditor', 'Reviewer', 'Viewer'];
const ROLE_HELP: Record<string, string> = { Admin: 'Everything, including users', Auditor: 'Run audits, edit profiles and projects',
  Reviewer: 'Update finding workflow, read activity', Viewer: 'Read only' };

export default function Settings() {
  const { user, authEnabled } = useStore();
  const isAdmin = !authEnabled || user?.role === 'Admin';
  const canReadActivity = !authEnabled || ['Admin', 'Reviewer'].includes(user?.role || '');
  return <>
    <PageHead title="Settings" />
    <Appearance />
    {authEnabled && <Account />}
    {authEnabled && <TwoFactor />}
    {authEnabled && isAdmin && <Users />}
    {isAdmin && <OrgSettings />}
    <Intelligence admin={isAdmin} />
    {isAdmin && <Operations />}
    {canReadActivity && <Activity />}
    {!authEnabled && <section><h2>Sign-in</h2><p className="muted">Authentication is off, so this workspace runs in local single-user mode. Set <code>NETAUDIT_AUTH_ENABLED=true</code> with an admin username and password before the API starts to enable accounts and roles. See the README.</p></section>}
  </>;
}

export function applyTheme(t: string) {
  const dark = t === 'dark' || (t === 'system' && window.matchMedia?.('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
}

function Appearance() {
  const [theme, setTheme] = useState(localStorageGet('na.theme') || 'system');
  useEffect(() => { applyTheme(theme); localStorageSet('na.theme', theme); }, [theme]);
  return <section><h2>Appearance</h2>
    <div className="seg-control" role="radiogroup" aria-label="Theme">{[['system', 'Match system'], ['light', 'Light'], ['dark', 'Dark']].map(([k, l]) =>
      <button key={k} role="radio" aria-checked={theme === k} className={theme === k ? 'on' : ''} onClick={() => setTheme(k)}>{l}</button>)}</div></section>;
}

function Account() {
  const { user, notify } = useStore();
  const [f, setF] = useState({ current_password: '', new_password: '', confirm: '' });
  const mismatch = f.confirm && f.new_password !== f.confirm;
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try { await api('/auth/change-password', json('POST', { current_password: f.current_password, new_password: f.new_password }));
      setF({ current_password: '', new_password: '', confirm: '' }); notify('Password changed. Other sessions were signed out.'); }
    catch (err: any) { notify(err.message, 'error'); }
  }
  return <section><h2>Your account</h2>
    <p>{user?.display_name} <span className="muted">({user?.username}, {user?.role})</span></p>
    <form className="form-grid" onSubmit={submit}>
      <label>Current password<input type="password" autoComplete="current-password" required value={f.current_password} onChange={e => setF({ ...f, current_password: e.target.value })} /></label>
      <label>New password<input type="password" autoComplete="new-password" required minLength={12} value={f.new_password} onChange={e => setF({ ...f, new_password: e.target.value })} />
        <small>At least 12 characters.</small></label>
      <label>Confirm new password<input type="password" autoComplete="new-password" required value={f.confirm} onChange={e => setF({ ...f, confirm: e.target.value })} aria-invalid={!!mismatch} />
        {mismatch && <small className="err">The passwords do not match.</small>}</label>
      <div className="form-actions"><button className="btn primary" disabled={!!mismatch || !f.new_password}>Change password</button></div>
    </form></section>;
}

function Users() {
  const { notify, user: me } = useStore();
  const [users, setUsers] = useState<any[]>([]);
  const [n, setN] = useState({ username: '', display_name: '', role: 'Viewer', password: '' });
  const [reset, setReset] = useState<{ username: string; pw: string } | null>(null);
  const load = () => api('/users').then(j => setUsers(j.users || [])).catch(e => notify(e.message, 'error'));
  useEffect(() => { load(); }, []);
  const act = (p: Promise<any>, msg: string) => p.then(() => { notify(msg); load(); }).catch(e => notify(e.message, 'error'));

  return <section><h2>Users and roles</h2>
    <table className="table">
      <thead><tr><th>User</th><th>Role</th><th>Organizations</th><th>Status</th><th>Created</th><th /></tr></thead>
      <tbody>{users.map(u => { const self = u.username === me?.username; return <tr key={u.username} className={u.active ? '' : 'closed'}>
        <td><b>{u.display_name}</b><div className="muted small">{u.username}{self ? ', you' : ''}</div></td>
        <td><select value={u.role} disabled={self} aria-label={`Role for ${u.username}`} onChange={e => act(api(`/users/${encodeURIComponent(u.username)}`, json('PATCH', { role: e.target.value })), `${u.username} is now ${e.target.value}.`)}>
          {ROLES.map(r => <option key={r}>{r}</option>)}</select></td>
        <td className="small">{u.role === 'Admin' ? 'All (administrator)' : <OrgPicker value={u.organizations || []} onChange={orgs => act(api(`/users/${encodeURIComponent(u.username)}`, json('PATCH', { organizations: orgs })), `${u.username} now belongs to ${orgs.length} organization(s); their sessions were signed out.`)} />}</td>
        <td>{u.active ? 'Active' : 'Disabled'}{u.mfa_enabled ? <div className="muted small">Two-factor on</div> : null}</td><td className="small">{fmtDate(u.created_at)}</td>
        <td className="num row-actions">
          {!self && <button className="btn small ghost" onClick={() => act(api(`/users/${encodeURIComponent(u.username)}`, json('PATCH', { active: !u.active })), u.active ? `${u.username} disabled.` : `${u.username} enabled.`)}>{u.active ? 'Disable' : 'Enable'}</button>}
          <button className="btn small ghost" onClick={() => setReset({ username: u.username, pw: '' })}>Reset password</button>
          <button className="btn small ghost" onClick={() => act(api(`/users/${encodeURIComponent(u.username)}/revoke-sessions`, { method: 'POST' }), `${u.username} was signed out everywhere.`)}>Sign out everywhere</button>
          {u.mfa_enabled && <button className="btn small ghost" onClick={() => act(api(`/users/${encodeURIComponent(u.username)}/mfa/reset`, { method: 'POST' }), `Two-factor sign-in reset for ${u.username}.`)}>Reset two-factor</button>}
        </td></tr>; })}</tbody>
    </table>
    {reset && <form className="form-grid inline-form" onSubmit={e => { e.preventDefault(); act(api(`/users/${encodeURIComponent(reset.username)}/reset-password`, json('POST', { new_password: reset.pw })), `Password reset for ${reset.username}.`).then(() => setReset(null)); }}>
      <label>New password for {reset.username}<input type="password" autoComplete="new-password" minLength={12} required value={reset.pw} onChange={e => setReset({ ...reset, pw: e.target.value })} /></label>
      <div className="form-actions"><button className="btn primary">Reset password</button><button type="button" className="btn ghost" onClick={() => setReset(null)}>Cancel</button></div></form>}

    <h3>Add a user</h3>
    <form className="form-grid" onSubmit={e => { e.preventDefault(); act(api('/users', json('POST', n)), `${n.username} added.`).then(() => setN({ username: '', display_name: '', role: 'Viewer', password: '' })); }}>
      <label>Username<input required value={n.username} onChange={e => setN({ ...n, username: e.target.value })} autoComplete="off" maxLength={64} /></label>
      <label>Display name<input value={n.display_name} onChange={e => setN({ ...n, display_name: e.target.value })} maxLength={120} /></label>
      <label>Role<select value={n.role} onChange={e => setN({ ...n, role: e.target.value })}>{ROLES.map(r => <option key={r}>{r}</option>)}</select><small>{ROLE_HELP[n.role]}</small></label>
      <label>Initial password<input type="password" required minLength={12} value={n.password} onChange={e => setN({ ...n, password: e.target.value })} autoComplete="new-password" /></label>
      <div className="form-actions"><button className="btn primary">Add user</button></div>
    </form></section>;
}

function Activity() {
  const [events, setEvents] = useState<any[]>([]);
  const [err, setErr] = useState('');
  useEffect(() => { api('/activity?limit=100').then(j => setEvents(j.events || [])).catch(e => setErr(e.message)); }, []);
  return <section><h2>Activity log</h2>
    {err ? <p className="muted">{err}</p> : events.length ? <table className="table compact">
      <thead><tr><th>When</th><th>User</th><th>Action</th><th>Resource</th></tr></thead>
      <tbody>{events.map((e, i) => <tr key={i}><td className="small">{fmtDate(e.occurred_at)}</td><td>{e.username}</td><td><code>{e.action}</code></td>
        <td className="small">{e.resource}{e.details ? <div className="muted">{e.details}</div> : null}</td></tr>)}</tbody></table> : <p className="muted">No activity recorded yet.</p>}
  </section>;
}


function OrgPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const { organizations } = useStore();
  const [open, setOpen] = useState(false);
  const [sel, setSel] = useState<string[]>(value);
  if (!open) return <button className="link-plain" onClick={() => { setSel(value); setOpen(true); }}>
    {value.length ? organizations.filter(o => value.includes(o.organization_id)).map(o => o.name).join(', ') : 'None'} <span className="muted">(change)</span></button>;
  return <div className="org-picker">{organizations.map(o => <label key={o.organization_id} className="check">
    <input type="checkbox" checked={sel.includes(o.organization_id)} onChange={e => setSel(e.target.checked ? [...sel, o.organization_id] : sel.filter(x => x !== o.organization_id))} />{o.name}</label>)}
    <div className="form-actions"><button className="btn small primary" onClick={() => { onChange(sel); setOpen(false); }}>Save</button><button className="btn small ghost" onClick={() => setOpen(false)}>Cancel</button></div></div>;
}

function TwoFactor() {
  const { notify } = useStore();
  const [state, setState] = useState<{ enabled: boolean; recovery_codes_left: number } | null>(null);
  const [setup, setSetup] = useState<any>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [pw, setPw] = useState('');
  const load = () => api('/auth/mfa').then(setState).catch(() => {});
  useEffect(() => { load(); }, []);
  async function start() { try { setSetup(await api('/auth/mfa/setup', { method: 'POST' })); } catch (e: any) { notify(e.message, 'error'); } }
  async function enable(e: React.FormEvent) {
    e.preventDefault();
    try { const r = await api('/auth/mfa/enable', json('POST', { code })); setCodes(r.recovery_codes); setSetup(null); setCode(''); load(); notify('Two-factor sign-in is on.'); }
    catch (err: any) { notify(err.message, 'error'); }
  }
  async function disable(e: React.FormEvent) {
    e.preventDefault();
    try { await api('/auth/mfa/disable', json('POST', { password: pw })); setPw(''); load(); notify('Two-factor sign-in is off.'); } catch (err: any) { notify(err.message, 'error'); }
  }
  if (!state) return null;
  return <section><h2>Two-factor sign-in</h2>
    {codes && <div className="notice"><p><b>Save these recovery codes now.</b> Each works once if you lose your phone. They are not shown again.</p>
      <pre className="evidence">{codes.join('\n')}</pre><button className="btn small" onClick={() => navigator.clipboard?.writeText(codes.join('\n'))}>Copy codes</button>
      <button className="btn small ghost" onClick={() => setCodes(null)}>I have saved them</button></div>}
    {state.enabled ? <>
      <p>On. {state.recovery_codes_left} recovery code(s) left.</p>
      <form className="form-grid" onSubmit={disable}><label>Password to turn it off<input type="password" autoComplete="current-password" required value={pw} onChange={e => setPw(e.target.value)} /></label>
        <div className="form-actions"><button className="btn">Turn off two-factor sign-in</button></div></form>
    </> : setup ? <div className="mfa-setup">
      <img src={`data:image/svg+xml;base64,${btoa(setup.qr_svg)}`} alt="QR code for your authenticator app" width={180} height={180} />
      <div><p>Scan the code with an authenticator app (Microsoft Authenticator, Google Authenticator, FreeOTP, or similar), or enter this key by hand:</p>
        <p><code className="secret">{setup.secret.match(/.{1,4}/g)?.join(' ')}</code></p>
        <form className="form-grid" onSubmit={enable}><label>Six-digit code from the app<input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,8}" required value={code} onChange={e => setCode(e.target.value)} /></label>
          <div className="form-actions"><button className="btn primary">Turn on</button><button type="button" className="btn ghost" onClick={() => setSetup(null)}>Cancel</button></div></form></div>
    </div> : <><p className="muted">Off. With two-factor sign-in, a password alone is not enough to sign in.</p><button className="btn" onClick={start}>Set up two-factor sign-in</button></>}
  </section>;
}

function OrgSettings() {
  const { organizations, notify } = useStore();
  const [org, setOrg] = useState('');
  const [cfg, setCfg] = useState<any>(null);
  useEffect(() => { if (!org && organizations[0]) setOrg(organizations[0].organization_id); }, [organizations]);
  useEffect(() => { if (org) api(`/organizations/${org}/settings`).then(setCfg).catch(() => setCfg(null)); }, [org]);
  const save = (patch: any) => api(`/organizations/${org}/settings`, json('PUT', patch)).then(r => { setCfg(r); notify('Organization settings saved.'); }).catch(e => notify(e.message, 'error'));
  if (!cfg) return null;
  return <section><h2>Organization settings</h2>
    <div className="toolbar"><select value={org} onChange={e => setOrg(e.target.value)} aria-label="Organization">{organizations.map(o => <option key={o.organization_id} value={o.organization_id}>{o.name}</option>)}</select></div>
    <div className="form-grid">
      <label>Configuration snapshots<select value={cfg.snapshot_policy} onChange={e => save({ snapshot_policy: e.target.value })}>
        <option value="redacted">Keep an encrypted copy with secrets masked (enables the source viewer)</option><option value="evidence_only">Keep only evidence lines</option></select>
        <small>Unredacted configurations are never stored.</small></label>
      <label>Suppression rules<select value={String(cfg.require_suppression_approval)} onChange={e => save({ require_suppression_approval: e.target.value === 'true' })}>
        <option value="false">Apply immediately</option><option value="true">Need approval by a different Admin or Reviewer</option></select></label>
    </div></section>;
}

function Intelligence({ admin }: { admin: boolean }) {
  const { notify } = useStore();
  const [keys, setKeys] = useState<any[]>([]);
  const [bundles, setBundles] = useState<any>({ bundles: [], active: {} });
  const [k, setK] = useState({ name: '', public_key: '' });
  const load = () => Promise.all([api('/intel/keys'), api('/intel/bundles')]).then(([a, b]) => { setKeys(a.keys || []); setBundles(b); }).catch(() => {});
  useEffect(() => { load(); }, []);
  const act = (p: Promise<any>, msg: string) => p.then(() => { notify(msg); load(); }).catch(e => notify(e.message, 'error'));
  async function upload(f: File | null) {
    if (!f) return; const fd = new FormData(); fd.append('file', f); fd.append('activate', 'true');
    act(api('/intel/bundles', { method: 'POST', body: fd }), 'Bundle verified, imported and activated. Use "Match with the active bundle" on an audit to apply it.');
  }
  const active = new Set(Object.values(bundles.active || {}));
  return <section><h2>Vulnerability intelligence</h2>
    <p className="muted">Advisory data comes from signed bundles you build on a connected computer (<code>python -m app.intel_builder</code>, see the README) and import here. NetAudit itself never connects to the internet. Only bundles signed by a trusted key are accepted.</p>
    <h3>Bundles</h3>
    {bundles.bundles.length ? <table className="table compact"><thead><tr><th>Bundle</th><th>Built</th><th className="num">Records</th><th>Signed by</th><th /></tr></thead>
      <tbody>{bundles.bundles.map((b: any) => <tr key={b.bundle_id}><td><b>{b.bundle_version}</b><div className="muted small"><code>{b.bundle_id}</code></div></td>
        <td className="small">{fmtDate(b.created_at_source)}<div className="muted">imported {fmtDate(b.imported_at)}</div></td><td className="num">{b.records}</td><td><code>{b.signer_key_id}</code></td>
        <td className="num">{active.has(b.bundle_id) ? <span className="muted small">Active</span> : admin && <button className="btn small" onClick={() => act(api('/intel/active', json('PUT', { bundle_id: b.bundle_id })), 'Bundle activated.')}>Activate</button>}</td></tr>)}</tbody></table>
      : <p className="muted">No bundle imported.</p>}
    {admin && <label className="btn"><Upload size={15} />Import bundle<input type="file" hidden accept=".zip" onChange={e => { upload(e.target.files?.[0] || null); e.target.value = ''; }} /></label>}
    <h3>Trusted signing keys</h3>
    {keys.length ? <table className="table compact"><tbody>{keys.map(x => <tr key={x.key_id}><td><b>{x.name}</b><div className="muted small"><code>{x.key_id}</code></div></td>
      <td className="small">added by {x.added_by}, {fmtDate(x.added_at)}</td><td className="num">{admin && <button className="btn small ghost" onClick={() => act(api(`/intel/keys/${x.key_id}`, { method: 'DELETE' }), 'Key removed.')}>Remove</button>}</td></tr>)}</tbody></table>
      : <p className="muted">No trusted key yet.</p>}
    {admin && <form className="form-grid" onSubmit={e => { e.preventDefault(); act(api('/intel/keys', json('POST', k)), 'Key trusted.').then(() => setK({ name: '', public_key: '' })); }}>
      <label>Key name<input required maxLength={80} value={k.name} onChange={e => setK({ ...k, name: e.target.value })} placeholder="SOC bundle key" /></label>
      <label className="wide">Public key (from netaudit-intel-public.txt)<input required value={k.public_key} onChange={e => setK({ ...k, public_key: e.target.value })} /></label>
      <div className="form-actions"><button className="btn">Trust key</button></div></form>}
  </section>;
}

function Operations() {
  const { notify } = useStore();
  const [chain, setChain] = useState<any>(null);
  return <section><h2>Backup and integrity</h2>
    <p className="muted">The backup contains the database, evidence files and encrypted configuration snapshots. The data key that decrypts snapshots is <b>not</b> included: back up <code>netaudit.key</code> (next to the database) separately and keep it safe.</p>
    <div className="form-actions">
      <button className="btn" onClick={() => download('/admin/backup', 'netaudit-backup.zip').then(() => notify('Backup downloaded.')).catch(e => notify(e.message, 'error'))}><Download size={15} />Download backup</button>
      <button className="btn" onClick={() => api('/activity/verify').then(setChain).catch(e => notify(e.message, 'error'))}>Verify activity log</button>
      {chain && <span className={`status tone-${chain.valid ? 'good' : 'bad'}`}>{chain.valid ? `Intact: ${chain.events} events, hash chain verified` : `Broken at event ${chain.first_bad_id}`}</span>}
    </div></section>;
}
