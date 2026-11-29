import { useEffect, useState } from 'react';
import { LayoutDashboard, FileUp, ListChecks, ShieldCheck, Server, History as HistoryIcon, SlidersHorizontal, GitCompare, Settings as SettingsIcon, LogOut, Menu, Bug, Wrench } from 'lucide-react';
import { api, setToken } from './api';
import { StoreProvider, useStore, localStorageGet } from './store';
import type { User } from './types';
import { isOpen, rows } from './types';
import Overview from './views/Overview';
import NewAudit from './views/NewAudit';
import Findings from './views/Findings';
import Coverage from './views/Coverage';
import Devices from './views/Devices';
import History from './views/History';
import Profiles from './views/Profiles';
import Compare from './views/Compare';
import Settings, { applyTheme } from './views/Settings';
import Vulnerabilities from './views/Vulnerabilities';
import Remediation from './views/Remediation';

export const APP_VERSION = '2.5.0';

export default function App() {
  const [status, setStatus] = useState<{ enabled: boolean; setup_required: boolean } | null>(null);
  const [user, setUser] = useState<User | null>(null);
  useEffect(() => { applyTheme(localStorageGet('na.theme') || 'system'); api('/auth/status').then(setStatus).catch(() => setStatus({ enabled: false, setup_required: false })); }, []);

  if (!status) return <div className="auth-screen"><p className="muted">Connecting to the local API…</p></div>;
  if (status.enabled && !user) return <Login setupRequired={status.setup_required} onSignedIn={setUser} />;
  return <StoreProvider authEnabled={status.enabled} user={user} setUser={setUser}><Shell /></StoreProvider>;
}

function Login({ setupRequired, onSignedIn }: { setupRequired: boolean; onSignedIn: (u: User) => void }) {
  const [u, setU] = useState(''); const [p, setP] = useState(''); const [otp, setOtp] = useState(''); const [needOtp, setNeedOtp] = useState(false);
  const [busy, setBusy] = useState(false); const [err, setErr] = useState('');
  async function submit(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setErr('');
    try { const j = await api('/auth/login', { method: 'POST', body: JSON.stringify({ username: u, password: p, ...(needOtp ? { otp } : {}) }) }); setToken(j.access_token); setP(''); setOtp(''); onSignedIn(j.user); }
    catch (ex: any) { if (ex.message === 'mfa_required') { setNeedOtp(true); setErr(''); } else setErr(ex.message); } finally { setBusy(false); }
  }
  return <div className="auth-screen"><form className="auth-card" onSubmit={submit}>
    <Brand /><h1>Sign in</h1>
    {setupRequired && <div className="notice">No administrator account exists yet. Set NETAUDIT_ADMIN_USERNAME and NETAUDIT_ADMIN_PASSWORD, then restart the API.</div>}
    <label>Username<input value={u} onChange={e => setU(e.target.value)} autoComplete="username" required autoFocus /></label>
    <label>Password<input type="password" value={p} onChange={e => setP(e.target.value)} autoComplete="current-password" required /></label>
    {needOtp && <label>Authentication code<input value={otp} onChange={e => setOtp(e.target.value)} autoComplete="one-time-code" inputMode="numeric" required autoFocus
      placeholder="6-digit code or a recovery code" /></label>}
    {err && <p className="err" role="alert">{err}</p>}
    <button className="btn primary large" disabled={busy || setupRequired}>{busy ? 'Signing in…' : 'Sign in'}</button>
    <p className="muted small">Your session is kept in memory only. Refreshing the page signs you out.</p>
  </form></div>;
}

function Brand() {
  return <div className="brand"><svg width="26" height="26" viewBox="0 0 26 26" aria-hidden="true"><rect x="1" y="1" width="24" height="24" rx="5" className="brand-box" />
    {[6, 10, 14, 18].map((x, i) => <rect key={x} x={x} y={7} width="2.4" height="12" rx="1" className={`brand-port p${i}`} />)}</svg>
    <span><b>NetAudit Pro</b><small>Configuration security audit</small></span></div>;
}

const NAV = [
  { group: 'Assessment', items: [['overview', 'Overview', LayoutDashboard], ['audit', 'New audit', FileUp], ['findings', 'Findings', ListChecks],
    ['vulnerabilities', 'Vulnerabilities', Bug], ['coverage', 'Coverage and compliance', ShieldCheck], ['remediation', 'Remediation', Wrench]] },
  { group: 'Estate', items: [['devices', 'Devices', Server], ['history', 'Audit history', HistoryIcon], ['compare', 'Compare configurations', GitCompare]] },
  { group: 'Configure', items: [['profiles', 'Audit profiles', SlidersHorizontal], ['settings', 'Settings', SettingsIcon]] },
] as const;

function Shell() {
  const { view, go, user, authEnabled, setUser, audit, toasts } = useStore();
  const [navOpen, setNavOpen] = useState(false);
  const openCount = rows(audit).filter(isOpen).length;
  useEffect(() => { setNavOpen(false); document.querySelector<HTMLElement>('main')?.focus(); window.scrollTo(0, 0); }, [view]);
  const page = { overview: <Overview />, audit: <NewAudit />, findings: <Findings />, coverage: <Coverage />, devices: <Devices />, history: <History />,
    compare: <Compare />, profiles: <Profiles />, settings: <Settings />, vulnerabilities: <Vulnerabilities />, remediation: <Remediation /> }[view] || <Overview />;

  return <div className={`shell ${navOpen ? 'nav-open' : ''}`}>
    <a href="#main" className="skip">Skip to content</a>
    <aside className="sidebar">
      <Brand />
      <nav aria-label="Main">{NAV.map(g => <div key={g.group} className="nav-group"><p>{g.group}</p>
        {g.items.map(([k, label, Icon]) => <a key={k} href={`#/${k}`} className={view === k ? 'on' : ''} aria-current={view === k ? 'page' : undefined}>
          <Icon size={17} aria-hidden="true" /><span>{label}</span>{k === 'findings' && audit ? <b className="count">{openCount}</b> : null}</a>)}
      </div>)}</nav>
      <div className="side-foot">
        {audit && <button className="current-audit" onClick={() => go('overview')}><span className="muted small">Open assessment</span>
          <b>{audit.files.map(f => f.hostname || f.filename).slice(0, 2).join(', ')}{audit.files.length > 2 ? ` and ${audit.files.length - 2} more` : ''}</b></button>}
        <div className="who"><span><b>{user?.display_name || 'Local operator'}</b><small>{authEnabled ? user?.role : 'Local mode, sign-in off'}</small></span>
          {authEnabled && <button className="icon-btn" title="Sign out" aria-label="Sign out" onClick={() => { setToken(''); setUser(null); }}><LogOut size={16} /></button>}</div>
        <small className="muted">Offline analysis, v{APP_VERSION}</small>
      </div>
    </aside>
    <button className="nav-toggle icon-btn" aria-label="Open navigation" aria-expanded={navOpen} onClick={() => setNavOpen(o => !o)}><Menu size={20} /></button>
    {navOpen && <div className="scrim" onClick={() => setNavOpen(false)} aria-hidden="true" />}
    <main id="main" tabIndex={-1} className={['findings', 'vulnerabilities', 'coverage'].includes(view) ? 'wide' : ''}>{page}</main>
    <div className="toasts" aria-live="polite">{toasts.map(t => <div key={t.id} className={`toast ${t.tone}`} role={t.tone === 'error' ? 'alert' : 'status'}>{t.text}</div>)}</div>
  </div>;
}
