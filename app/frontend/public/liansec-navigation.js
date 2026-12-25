// Independent workspace navigation, with no token in URLs or cross-origin storage.
(() => {
    const scriptEl = document.currentScript;
    const configuredMainPort = scriptEl?.dataset?.mainPort || '18677';
    const header = document.querySelector('.header-actions');
    header?.querySelector('button[data-i18n="header.github"]')?.remove();
    if (!header || document.getElementById('liansec-return')) return;
    const target = new URL(window.location.href);
    target.port = configuredMainPort;
    target.pathname = '/dashboard';
    target.search = '';
    target.hash = '';
    const link = document.createElement('a');
    link.id = 'liansec-return';
    link.href = target.href;
    link.textContent = '← 返回砺安';
    header.prepend(link);
})();
