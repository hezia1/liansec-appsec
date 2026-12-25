import { Component, useEffect, useRef, useState } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { BRAND } from './branding';
import { Auth, useIdentity } from './auth';
import { navigation, resolveRoute, warmRoute } from './routes';
import type { Route } from './routes';
import { Heading, Link, useLocation } from './ui';
import { NavigationIcon } from './navigation-icon';
import { useUIVersion } from './ui-version';
import './style.css';
import './theme.css';
import './workspace.css';
import './workspace-skin.css';
import './studio.css';
import './unified-theme.css';
import { ThemePreference } from './theme-preference';

const primaryLinks = [
    ['/dashboard', '总览'],
    ['/projects', '项目'],
    ['/scans', '扫描任务'],
    ['/pentest', '渗透测试'],
    ['/reports', '报告'],
];
const toolGroups = [
    {label:'审计配置', links:[
        {href:'/pentest-reports', description:'按项目或会话导出已保存的发现'},
        {href:'/skills', description:'查看技能、版本和反馈'},
    ]},
    {label:'接口接入', links:[
        {href:'/api-keys', description:'管理个人访问密钥'},
        {href:'/api-guide', description:'查看接口文档和接入方式'},
    ]},
    {label:'系统管理', links:[
        {href:'/settings', description:'模型、通知和更新计划'},
        {href:'/users', description:'账号、角色和模块权限'},
        {href:'/audit', description:'追踪平台操作记录'},
        {href:'/admin/failures', description:'查看任务故障与执行日志'},
        {href:'/license', description:'版本、运行环境和维护信息'},
    ]},
];

function ToolsDirectory({ allowed }: {
    allowed: (route: Route) => boolean;
}) {
    return <div className="tools-page">
        <Heading eyebrow="TOOLS" title="工具与管理"/>
        <div className="tool-directory">
            {toolGroups.map(group => {
                const links = group.links.flatMap(link => {
                    const match = resolveRoute(link.href);
                    return match&&allowed(match.route) ? [{...link, title:match.route.title}] : [];
                });
                return links.length>0&&<section className="tools-section" key={group.label}>
                    <h2>{group.label}</h2>
                    <ul className="workspace-list">{links.map(({href,title,description}) =>
                        <li key={href}>
                            <Link href={href} aria-label={title}>
                                <span className="tool-icon"><NavigationIcon href={href}/></span>
                                <span className="tool-text"><strong>{title}</strong><small>{description}</small></span>
                                <span className="tool-arrow" aria-hidden="true"/>
                            </Link>
                        </li>
                    )}</ul>
                </section>;
            })}
        </div>
    </div>;
}

class PageBoundary extends Component<{children:ReactNode},{failed:boolean}> {
    state={failed:false};
    static getDerivedStateFromError(){return {failed:true};}
    componentDidCatch(error: Error, info: ErrorInfo) {
        console.error('[LianSec UI Error]', error, info.componentStack);
    }
    render(){
        return this.state.failed
            ? <section className="panel"><div className="panel-title"><h2>页面暂时无法显示</h2></div><p>请重试渲染或重新加载页面。若问题持续，可以查看故障与诊断记录。</p><div className="actions"><button onClick={()=>this.setState({failed:false})}>重试</button><button className="secondary" onClick={()=>location.reload()}>重新加载</button></div></section>
            : this.props.children;
    }
}
function PageFinder({groups}:{groups:{label:string;links:string[][]}[]}) {
    const box=useRef<HTMLDialogElement>(null);
    const [query,setQuery]=useState('');
    function open(){setQuery('');box.current?.showModal();box.current?.querySelector('input')?.focus();}
    useEffect(()=>{
        const keys=(event:KeyboardEvent)=>{
            if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'&&!document.querySelector('dialog[open]')){
                event.preventDefault();open();
            }
        };
        window.addEventListener('keydown',keys);
        return ()=>window.removeEventListener('keydown',keys);
    },[]);
    const matches=groups.flatMap(g=>g.links.map(([href,title])=>({href,title,group:g.label})))
        .filter(x=>(x.title+x.group+x.href+(x.href.includes('agent')?'agent':'')).toLowerCase().includes(query.trim().toLowerCase()));
    return <><button className="finder-trigger secondary" onClick={open} aria-label="查找页面">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true"><circle cx="10" cy="10" r="7"/><path d="M15 15l6 6"/></svg>
        <span>查找页面</span><kbd>Ctrl K</kbd></button>
        <dialog className="finder" ref={box} aria-label="查找页面">
            <div className="finder-head"><input type="search" aria-label="搜索页面" value={query} placeholder="输入页面名称或路径" onChange={e=>setQuery(e.target.value)} onKeyDown={e=>{
                if(e.key==='Escape'&&!e.nativeEvent.isComposing){e.preventDefault();box.current?.close();}
                if(e.key==='Enter'&&!e.nativeEvent.isComposing){e.preventDefault();box.current?.querySelector('a')?.click();}
            }}/><button className="secondary" onClick={()=>box.current?.close()}>关闭</button></div>
            <div className="finder-body">{matches.map(x=><Link key={x.href} href={x.href} onClick={()=>box.current?.close()}>
                <NavigationIcon href={x.href}/><strong>{x.title}</strong><small>{x.group}</small></Link>)}
                {!matches.length&&<p className="state">没有匹配的页面</p>}</div>
        </dialog></>;
}

function Workspace() {
    const identity=useIdentity(); const url=useLocation();
    const [version]=useUIVersion();
    const modern=version==='v2';
    const [menu,setMenu]=useState(false);
    const menuButton=useRef<HTMLButtonElement>(null);
    const navigationPanel=useRef<HTMLElement>(null);
    const [collapsed,setCollapsed]=useState(()=>{try{return localStorage.getItem('liansec.ui.nav.collapsed')==='true';}catch{return false;}});
    function collapse(){setCollapsed(value=>{try{localStorage.setItem('liansec.ui.nav.collapsed',String(!value));}catch{}return !value;});}
    useEffect(()=>{
        if(!menu)return;
        const overflow=document.body.style.overflow;document.body.style.overflow='hidden';
        navigationPanel.current?.querySelector<HTMLElement>('a[href]')?.focus();
        const keyboard=(event:KeyboardEvent)=>{
            if(event.key==='Escape'){event.preventDefault();setMenu(false);}
            if(event.key!=='Tab')return;
            const links=Array.from(navigationPanel.current?.querySelectorAll<HTMLElement>('a[href],button:not([disabled])')||[]);
            const target=event.shiftKey?links.at(-1):links[0];
            if((event.shiftKey&&document.activeElement===links[0])||(!event.shiftKey&&document.activeElement===links.at(-1))){event.preventDefault();target?.focus();}
        };
        window.addEventListener('keydown',keyboard);
        return()=>{document.body.style.overflow=overflow;window.removeEventListener('keydown',keyboard);requestAnimationFrame(()=>menuButton.current?.focus());};
    },[menu]);
    useEffect(()=>{const wide=matchMedia('(min-width:701px)');const resize=()=>{if(wide.matches)setMenu(false);};wide.addEventListener('change',resize);return()=>wide.removeEventListener('change',resize);},[]);
    const allowed=(route:Route)=>route.admin?identity.user.role==='admin':!route.module||(identity.can(route.module)&&(!route.write||identity.canWrite(route.module)));
    const allowedLink=([href]:string[])=>{
        const resolved=resolveRoute(href);
        return resolved && allowed(resolved.route);
    };
    const allGroups=navigation.map(group=>({...group,links:group.links.filter(allowedLink)}));
    const primary=primaryLinks.map(([href,title])=>[href==='/scans'&&!identity.can('scans')?'/agent-scan':href,title]).filter(allowedLink);
    const home=(modern?primary[0]:allGroups.flatMap(group=>group.links)[0])?.[0] || (modern?'/tools':'/api-keys');
    const path=modern&&url==='/'?home:url.split('?')[0].replace(/\/$/, '')||'/';
    const match=resolveRoute(path);
    const isTools=modern&&path==='/tools';
    const visibleNavigation=modern?[{label:'工作空间',links:primary},{label:'工具与管理',links:[['/tools','工具与管理']]}]:allGroups;
    const route=match?.route; const denied=!!route&&!allowed(route);
    const pageTitle = isTools ? '工具与管理' : route?.title || '页面';
    useEffect(() => {
        document.title = `${pageTitle} · ${BRAND.name}`;
    }, [pageTitle]);
    return <div className={'workspace '+('workspace-modern '+(menu?'menu-open ':'')+(collapsed?'nav-collapsed':''))}>
        <a href="#main-content" className="skip-link">跳到页面内容</a>
        {menu&&<button className="navigation-backdrop" aria-label="关闭导航遮罩" onClick={()=>setMenu(false)}/>}
        <aside ref={navigationPanel} className="sidebar" id="workspace-navigation">

            <Link className="rail-brand" href={home} aria-label="砺安首页" onClick={()=>setMenu(false)}><span className="emblem" aria-hidden="true"/><span className="nav-title">砺安</span></Link>
            <nav aria-label="主导航">{visibleNavigation.map(group=>group.links.length>0&&<div className="nav-group" key={group.label}>
                {group.links.length>1&&<p className="sidebar-label">{group.label}</p>}
                {group.links.map(([href,title])=>{
                    const active=path===href||path.startsWith(href+'/')||(modern&&(
                        (href==='/dashboard'&&path==='/aspm')||
                        (href==='/projects'&&(path==='/groups'||path.startsWith('/groups/')))||
                        (href==='/scans'&&(path==='/agent-scan'||path.startsWith('/agent-scan/')))||
                        (href==='/pentest'&&path==='/pentest-reports')||
                        (href==='/tools'&&toolGroups.some(group=>group.links.some(link=>link.href===path)))
                    ));
                    return <Link key={href} href={href} aria-label={title} title={title} aria-current={active?'page':undefined} onClick={()=>setMenu(false)} onMouseEnter={()=>warmRoute(href)} onFocus={()=>warmRoute(href)} className={active?'active':''}><span className="nav-icon"><NavigationIcon href={modern&&href==='/agent-scan'?'/scans':href}/></span><span className="nav-title">{title}</span></Link>;
                })}
            </div>)}</nav>
            <div className="rail-caption"><span className="emblem" aria-hidden="true"/>本地安全工作台</div>
            {!modern&&<div className="sidebar-bottom"><span className="edition">{BRAND.englishName}</span><span className="sidebar-caption">本地工作台</span></div>}
        </aside>
        <div className="main-area" inert={menu}>
            <header className="topbar">
                <div className="topbar-location">
                    <>
                        <button ref={menuButton} className="mobile-menu icon-button" aria-label={menu?'关闭导航':'展开导航'} aria-controls="workspace-navigation" aria-expanded={menu} onClick={()=>setMenu(!menu)}>☰</button>
                        <button className="desktop-menu icon-button" aria-label={collapsed?'展开侧栏':'收起侧栏'} title={collapsed?'展开侧栏':'收起侧栏'} aria-controls="workspace-navigation" aria-expanded={!collapsed} onClick={collapse}><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/></svg></button>
                    </>
                    <Link className="wordmark" href={home} aria-label={BRAND.name}><span className="brand-mark">{BRAND.mark}</span><span>{BRAND.name} </span></Link>
                    <span className="location-label">{!modern&&<>工作空间 <span>／</span> </>}{isTools?'工具与管理':route?.title||'页面'}</span>
                </div>
                <div className="account"><PageFinder groups={allGroups}/><ThemePreference/>
                    <span className="avatar">{identity.user.username.slice(0,1).toUpperCase()}</span><span>{identity.user.username}<small>{identity.user.role==='admin'?'管理员':'成员'}</small></span><button className="text-button" onClick={identity.logout}>退出</button>
                </div>
            </header>
            <main className="content" id="main-content" tabIndex={-1}>
                <PageBoundary key={path}>
                    {denied?<><Heading eyebrow="ACCESS" title="无法访问此模块"/><div className="notice error" role="alert">当前账号没有此模块的访问权限，请联系管理员。</div></>
                        :isTools?<ToolsDirectory allowed={allowed}/>
                        :match?match.route.render(match.params)
                        :<><Heading eyebrow="404" title="没有找到此页面"/><p>请检查地址，或从导航选择可访问的工作区。</p><Link href={home}>返回可访问工作区</Link></>}
                </PageBoundary>
            </main>
            {!modern&&<footer className="app-footer">{BRAND.name} · {BRAND.englishName} <span>·</span> 本地安全工作台</footer>}
        </div>
    </div>;
}
function App() {
    const path=useLocation().split('?')[0];const match=resolveRoute(path);
    useEffect(() => {
        if (match?.route.public) document.title = `${match.route.title} · ${BRAND.name}`;
    }, [match?.route.public, match?.route.title]);
    if(match?.route.public)return <PageBoundary key={path}>{match.route.render(match.params)}</PageBoundary>;
    return <Auth><Workspace/></Auth>;
}
warmRoute(location.pathname);
createRoot(document.getElementById('root')!).render(<App/>);
