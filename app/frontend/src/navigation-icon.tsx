const paths:Record<string,string>={
 '/dashboard':'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 '/projects':'M3 7V5a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z',
 '/groups':'M3 3h7v6H3z M14 15h7v6h-7z M3 15h7v6H3z M6.5 9v3h11v3 M6.5 12v3',
 '/aspm':'M3 17l5-5 4 3 8-10 M15 5h5v5 M3 21h18',
 '/ai-chat':'M4 4h16v13H8l-4 4V4z M8 8h8 M8 12h5',
 '/scans':'M4 8V4h4 M16 4h4v4 M20 16v4h-4 M8 20H4v-4 M4 12h16',
 '/agent-scan':'M12 3l8 4v6c0 4-8 8-8 8s-8-4-8-8V7l8-4z M8 12l3 3 5-6',
 '/pentest':'M3 12h4l3-8 4 16 3-8h4',
 '/skills':'M4 4h7v7H4z M14 4h6v7h-6z M4 14h7v6H4z M17 14v6 M14 17h6',
 '/reports':'M6 3h9l4 4v14H6V3z M14 3v5h5 M9 12h7 M9 16h7',
 '/pentest-reports':'M6 3h9l4 4v14H6V3z M14 3v5h5 M9 13h2l1-2 2 4 1-2h2',
 '/tools':'M4 7h16v13H4z M8 7V4h8v3 M4 12h16 M10 12v2h4v-2',
 '/src-reports':'M5 4h10v6 M5 4v16h7 M9 8h3 M9 12h2 M18 13a4 4 0 1 0 3 4 M18 13v4h4',
 '/api-guide':'M8 5l-6 7 6 7 M16 5l6 7-6 7 M14 3l-4 18',
 '/api-keys':'M14 8a5 5 0 1 1-2 4L3 21l-2-2 3-3 2 2 2-2-2-2 6-6 M16 5h.01',
 '/users':'M16 21v-3a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v3 M9 3a4 4 0 1 1 0 8 4 4 0 0 1 0-8 M17 4a4 4 0 0 1 0 7 M22 21v-3a4 4 0 0 0-3-4',
 '/audit':'M6 3h12v18H6V3z M9 7h6 M9 11h6 M9 15h4',
 '/admin/failures':'M12 3L1 21h22L12 3z M12 9v5 M12 17h.01',
 '/admin/bounty-rules':'M12 3l9 5v8l-9 5-9-5V8l9-5z M8 12h8 M12 8v8',
 '/settings':'M9 3h6l1 4 4 2v6l-4 2-1 4H9l-1-4-4-2V9l4-2 1-4z M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6',
 '/license':'M3 4h18v12H3V4z M8 21h8 M12 16v5 M6 8h.01 M9 8h.01',
};
export function NavigationIcon({href}:{href:string}) {
 return <svg className="nav-symbol" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[href]||paths['/projects']}/></svg>;
}
