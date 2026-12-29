// Independent workspace navigation, with no token in URLs or cross-origin storage.
(() => {
    const THEME_KEY = 'liansec.pentest.theme';
    const FROM_PROJECT_KEY = 'liansec.from_project';
    const VALID_THEMES = new Set(['system', 'light', 'dark']);

    const scriptEl = document.currentScript;
    const configuredMainPort = scriptEl?.dataset?.mainPort || '18677';

    // Sync cross-port theme and originating platform project ID from URL handoff.
    try {
        const currentUrl = new URL(window.location.href);
        let urlChanged = false;
        const incomingTheme = currentUrl.searchParams.get('liansec_theme');
        if (incomingTheme && VALID_THEMES.has(incomingTheme)) {
            localStorage.setItem(THEME_KEY, incomingTheme);
            if (typeof window.setThemePreference === 'function') {
                window.setThemePreference(incomingTheme);
            } else {
                const mediaDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
                const resolved = incomingTheme === 'dark' || (incomingTheme === 'system' && mediaDark) ? 'dark' : 'light';
                document.documentElement.setAttribute('data-theme-preference', incomingTheme);
                document.documentElement.setAttribute('data-theme', resolved);
                document.documentElement.style.colorScheme = resolved;
            }
            currentUrl.searchParams.delete('liansec_theme');
            urlChanged = true;
        }
        const incomingProject = currentUrl.searchParams.get('from_project');
        if (incomingProject && /^[1-9]\d*$/.test(incomingProject)) {
            sessionStorage.setItem(FROM_PROJECT_KEY, incomingProject);
            currentUrl.searchParams.delete('from_project');
            urlChanged = true;
        }
        if (urlChanged) {
            const clean = currentUrl.pathname + (currentUrl.search ? currentUrl.search : '') + currentUrl.hash;
            window.history.replaceState(null, '', clean);
        }
    } catch {
        // Never block workspace boot if storage or History API is restricted.
    }

    const header = document.querySelector('.header-actions');
    header?.querySelector('button[data-i18n="header.github"]')?.remove();
    if (!header || document.getElementById('liansec-return')) return;

    function buildMainUrl(pathname) {
        const target = new URL(window.location.href);
        target.port = configuredMainPort;
        target.pathname = pathname;
        target.search = '';
        target.hash = '';
        try {
            const theme = localStorage.getItem(THEME_KEY);
            if (theme && VALID_THEMES.has(theme)) {
                target.searchParams.set('liansec_theme', theme);
            }
        } catch {
            // Ignore storage read restrictions.
        }
        return target.href;
    }

    let fromProject = '';
    try {
        const saved = sessionStorage.getItem(FROM_PROJECT_KEY) || '';
        if (/^[1-9]\d*$/.test(saved)) fromProject = saved;
    } catch {
        fromProject = '';
    }

    const link = document.createElement('a');
    link.id = 'liansec-return';
    const targetPath = fromProject ? `/projects/${fromProject}` : '/dashboard';
    link.href = buildMainUrl(targetPath);
    link.textContent = fromProject ? '← 返回项目' : '← 返回砺安';
    const refreshHref = () => {
        link.href = buildMainUrl(targetPath);
    };
    link.addEventListener('pointerdown', refreshHref);
    link.addEventListener('focus', refreshHref);
    link.addEventListener('click', refreshHref);
    header.prepend(link);
})();
