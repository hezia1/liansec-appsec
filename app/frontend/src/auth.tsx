import { BRAND } from './branding';
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { api, explain, post, session } from './api';
import type { Permissions, User } from './api';
import { navigate, State, useRemote } from './ui';
type Identity = {
    user: User;
    permissions: Permissions;
    logout: () => void;
    can: (module: string) => boolean;
    canWrite: (module: string) => boolean;
};
const Context = createContext<Identity | null>(null);
export const useIdentity = () => { const identity = useContext(Context); if (!identity)
    throw new Error('Identity required'); return identity; };
export function Auth({ children }: {
    children: ReactNode;
}) {
    const [token, setToken] = useState(() => {
        if (location.pathname === '/login' && new URLSearchParams(location.search).get('pentest_logout') === '1') {
            session.clear();
            window.history.replaceState(null, '', '/login');
        }
        return session.token();
    });
    const [identity, setIdentity] = useState<{
        user: User;
        permissions: Permissions;
    }>();
    const [error, setError] = useState<string>();
    const [revision, retry] = useState(0);
    const logout = useCallback(() => { session.clear(); setToken(null); setIdentity(undefined); navigate('/login', true); }, []);
    const contextValue = useMemo<Identity | null>(() => {
        if (!identity) return null;
        return {
            ...identity,
            logout,
            can: module => identity.user.role === 'admin' || !identity.permissions.restricted || !!identity.permissions.roles[module],
            canWrite: module => identity.user.role === 'admin' || !identity.permissions.restricted || ['module_user', 'module_admin'].includes(identity.permissions.roles[module]),
        };
    }, [identity, logout]);
    useEffect(() => { const expired = () => { setToken(null); setIdentity(undefined); navigate('/login', true); }; window.addEventListener('session-expired', expired); return () => window.removeEventListener('session-expired', expired); }, []);
    useEffect(() => {
        if (!token)
            return;
        const controller = new AbortController();
        setError(undefined);
        setIdentity(undefined);
        Promise.all([api<User>('/api/users/me', { signal: controller.signal }), api<Permissions>('/api/modules/me', { signal: controller.signal })])
            .then(([user, permissions]) => { if (!controller.signal.aborted)
            { setIdentity({ user, permissions });
              if (location.pathname === '/login' || location.pathname === '/') {
                  const can = (module: string) => user.role === 'admin' || !permissions.restricted || !!permissions.roles[module];
                  const first = Object.entries(permissions.modules).find(([key]) => !!permissions.roles[key]);
                  navigate(can('dashboard') ? '/dashboard' : can('projects') ? '/projects' : first?.[1].path || '/api-keys', true);
              }
            } })
            .catch(error => { if (!controller.signal.aborted)
            setError(explain(error)); });
        return () => controller.abort();
    }, [token, revision]);
    if (!token)
        return <Login onLogin={value => {
            session.set(value);
            // Keep the workspace destination when signing in through a direct link.
            if (!/^\/pentest(?:-reports)?\/?$/.test(location.pathname)) navigate('/login', true);
            setToken(value);
        }}/>;
    if (!contextValue)
        return <main className="auth-loading"><State loading={!error} error={error}><span /></State>{error && <div className="actions"><button onClick={() => retry(revision + 1)}>重试</button><button className="secondary" onClick={logout}>重新登录</button></div>}</main>;
    return <Context value={contextValue}>{children}</Context>;
}
function Login({ onLogin }: {
    onLogin: (token: string) => void;
}) {
    const mode = useRemote<{
        mode: string;
        sso_provider?: {
            name: string;
        };
    }>('/api/auth/mode');
    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');
    const [error, setError] = useState<string>();
    const [busy, setBusy] = useState(false);
    useEffect(() => {
        const params = new URLSearchParams(location.search);
        const code = params.get('code');
        const state = params.get('state');
        if (!code || !state)
            return;
        const controller = new AbortController();
        history.replaceState({}, '', '/login');
        setBusy(true);
        post<{ token: string }>('/api/auth/sso/callback', { code, state }, controller.signal)
            .then(result => { if (!controller.signal.aborted) onLogin(result.token); })
            .catch(e => { if (!controller.signal.aborted) setError(explain(e)); })
            .finally(() => { if (!controller.signal.aborted) setBusy(false); });
        return () => controller.abort();
    }, []);
    async function submit(event: FormEvent) { event.preventDefault(); setBusy(true); setError(undefined); try {
        const result = await post<{
            token: string;
        }>('/api/auth/login', { username, password });
        setPassword('');
        onLogin(result.token);
    }
    catch (error) {
        setError(explain(error));
    }
    finally {
        setBusy(false);
    } }
    async function signOn() { setBusy(true); setError(undefined); try {
        const result = await api<{
            authorization_url: string;
        }>('/api/auth/sso/authorize?redirect_uri=' + encodeURIComponent(location.origin + '/login'));
        const url = new URL(result.authorization_url);
        if (!['http:', 'https:'].includes(url.protocol))
            throw new Error('Invalid SSO URL');
        location.assign(url.href);
    }
    catch (error) {
        setError(explain(error));
        setBusy(false);
    } }
    return <main className="login-page"><section className="login-story"><div className="wordmark"><span className="brand-mark">{BRAND.mark}</span>{BRAND.name}<span className="edition">本地部署</span></div><p className="eyebrow">应用安全工作台</p><h1>砺安<br />安全工作台</h1><p>在同一个工作台检查代码、管理依赖并复核安全证据。</p><div className="story-foot">代码审计 <span>／</span> 软件供应链 <span>／</span> 动态验证</div></section><section className="login-form"><div><p className="eyebrow">欢迎回来</p><h2>登录安全工作台</h2><p className="subtitle">使用此部署实例的账号继续。</p></div><State loading={mode.loading} error={mode.error}><form onSubmit={submit}>{['simple', 'simple+oidc'].includes(mode.data?.mode || '') && <><label>用户名<input required autoComplete="username" value={username} onChange={event => setUsername(event.target.value)}/></label><label>密码<input required type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)}/></label><button className="full" disabled={busy}>{busy ? '正在登录…' : '登录'}</button></>}{['oidc', 'simple+oidc'].includes(mode.data?.mode || '') && <button type="button" className="secondary full" disabled={busy} onClick={signOn}>通过 {mode.data?.sso_provider?.name || 'SSO'} 登录</button>}{error && <p className="notice error" role="alert">{error}</p>}</form></State><p className="login-note">会话仅保存在当前浏览器标签页。退出后会清除登录凭据。</p></section></main>;
}
