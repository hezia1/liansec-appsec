import { useEffect, useState } from 'react';

const key = 'liansec.pentest.theme';
function preference() {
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
