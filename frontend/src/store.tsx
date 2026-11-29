import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api } from './api';
import type { Audit, Profile, User } from './types';

type Toast = { id: number; text: string; tone: 'ok' | 'error' };
type Store = {
  user: User | null; authEnabled: boolean; setUser: (u: User | null) => void;
  audit: Audit | null; setAudit: (a: Audit | null) => void; openAudit: (id: string) => Promise<void>; reloadAudit: () => Promise<void>;
  project: string; setProject: (p: string) => void; projects: any[]; organizations: any[]; refreshWorkspace: () => Promise<void>;
  profiles: Profile[]; availableRules: string[]; refreshProfiles: () => Promise<void>;
  view: string; go: (view: string, params?: Record<string, string>) => void; params: Record<string, string>;
  notify: (text: string, tone?: 'ok' | 'error') => void; toasts: Toast[];
};
const Ctx = createContext<Store>(null as unknown as Store);
export const useStore = () => useContext(Ctx);

function parseHash() {
  const [view, query] = (location.hash.replace(/^#\/?/, '') || 'overview').split('?');
  return { view: view || 'overview', params: Object.fromEntries(new URLSearchParams(query || '')) };
}

export function StoreProvider({ children, authEnabled, user, setUser }: { children: ReactNode; authEnabled: boolean; user: User | null; setUser: (u: User | null) => void }) {
  const [audit, setAudit] = useState<Audit | null>(null);
  const [project, setProjectState] = useState(() => localStorageGet('na.project') || 'default');
  const [projects, setProjects] = useState<any[]>([]);
  const [organizations, setOrganizations] = useState<any[]>([]);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [availableRules, setAvailableRules] = useState<string[]>([]);
  const [route, setRoute] = useState(parseHash);
  const [toasts, setToasts] = useState<Toast[]>([]);

  useEffect(() => { const f = () => setRoute(parseHash()); window.addEventListener('hashchange', f); return () => window.removeEventListener('hashchange', f); }, []);
  const go = useCallback((view: string, params?: Record<string, string>) => {
    location.hash = `/${view}${params && Object.keys(params).length ? '?' + new URLSearchParams(params) : ''}`;
  }, []);
  const notify = useCallback((text: string, tone: 'ok' | 'error' = 'ok') => {
    const id = Date.now() + Math.random();
    setToasts(t => [...t, { id, text, tone }]);
    setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), tone === 'error' ? 7000 : 3500);
  }, []);
  const openAudit = useCallback(async (id: string) => { setAudit(await api<Audit>(`/audits/${id}`)); localStorageSet('na.audit', id); }, []);
  const reloadAudit = useCallback(async () => { if (audit) setAudit(await api<Audit>(`/audits/${audit.audit_id}`)); }, [audit]);
  const refreshWorkspace = useCallback(async () => {
    const [o, p] = await Promise.all([api('/organizations'), api('/projects')]);
    setOrganizations(o.organizations || []); setProjects(p.projects || []);
  }, []);
  const refreshProfiles = useCallback(async () => {
    const j = await api('/profiles'); setProfiles(j.profiles || []); setAvailableRules(j.available_rules || []);
  }, []);
  const setProject = (p: string) => { setProjectState(p); localStorageSet('na.project', p); };

  useEffect(() => {
    refreshWorkspace().catch(() => {}); refreshProfiles().catch(() => {});
    const last = localStorageGet('na.audit');
    if (last) openAudit(last).catch(() => localStorageSet('na.audit', ''));
  }, [user, refreshWorkspace, refreshProfiles, openAudit]);

  const value = useMemo(() => ({ user, authEnabled, setUser, audit, setAudit, openAudit, reloadAudit, project, setProject, projects,
    organizations, refreshWorkspace, profiles, availableRules, refreshProfiles, view: route.view, params: route.params, go, notify, toasts }),
    [user, authEnabled, setUser, audit, openAudit, reloadAudit, project, projects, organizations, refreshWorkspace, profiles, availableRules, refreshProfiles, route, go, notify, toasts]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

// Light, per-browser conveniences only; never security-relevant state.
export function localStorageGet(key: string) { try { return localStorage.getItem(key) || ''; } catch { return ''; } }
export function localStorageSet(key: string, value: string) { try { localStorage.setItem(key, value); } catch { /* storage unavailable */ } }
