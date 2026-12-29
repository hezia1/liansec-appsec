import { useEffect, useState } from 'react';

const key = 'liansec.pentest.theme';
const validThemes = new Set(['system', 'light', 'dark']);

function readIncomingTheme(): string | null {
    try {
        const url = new URL(window.location.href);
        const incoming = url.searchParams.get('liansec_theme');
        if (incoming && validThemes.has(incoming)) {
            localStorage.setItem(key, incoming);
            url.searchParams.delete('liansec_theme');
            const clean = url.pathname + (url.search ? url.search : '') + url.hash;
            window.history.replaceState(null, '', clean);
            return incoming;
        }
    } catch {
        // Ignore URL/storage errors in restricted contexts.
    }
    return null;
}

function preference() {
    const synced = readIncomingTheme();
    if (synced) return synced;
    try { return localStorage.getItem(key) || 'system'; } catch { return 'system'; }
}

export function ThemePreference() {
    const [mode, setMode] = useState(preference);
    useEffect(() => {
        const media = matchMedia('(prefers-color-scheme: dark)');
        const apply = () => { document.documentElement.dataset.theme = mode === 'dark' || (mode === 'system' && media.matches) ? 'dark' : 'light'; };
        const sync = () => setMode(preference());
        apply();
        media.addEventListener('change', apply);
        window.addEventListener('storage', sync);
        return () => { media.removeEventListener('change', apply); window.removeEventListener('storage', sync); };
    }, [mode]);
    return <select className="theme-choice" aria-label="界面主题" value={mode} onChange={event=>{
        const next=event.target.value;
        try { localStorage.setItem(key,next); } catch { /* Apply for this session. */ }
        setMode(next);
    }}><option value="system">跟随系统</option><option value="light">浅色</option><option value="dark">深色</option></select>;
}
