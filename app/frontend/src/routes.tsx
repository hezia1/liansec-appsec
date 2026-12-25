import { createElement, useEffect, useState } from 'react';
import type { ComponentType, ComponentProps, ReactNode } from 'react';

// Resolve route modules independently so cached modules render synchronously on return visits.
function page<T extends ComponentType<any>>(load: () => Promise<{ default: T }>) {
    let ready: T | undefined;
    return function RouteView(props: ComponentProps<T>) {
        const [View, setView] = useState(() => ready);
        const [failed, setFailed] = useState(false);
        useEffect(() => {
            if (View) return;
            let active = true;
            load().then(
                module => {
                    ready = module.default;
                    if (active) setView(() => module.default);
                },
                () => {
                    if (active) setFailed(true);
                },
            );
            return () => {
                active = false;
            };
        }, [View]);
        if (failed) throw new Error('页面资源加载失败');
        if (!View) return <div className="state loading-lines" role="status">正在载入页面…<i /><i /><i /></div>;
        return createElement(View, props);
    };
}

const projectModule = () => import('./projects');
const taskModule = () => import('./scans');
const homeModule = () => import('./home');
const overviewModule = () => import('./overview');
const assistantModule = () => import('./assistant');
const agentModule = () => import('./agents');
const skillsModule = () => import('./skills');
const reportsModule = () => import('./reports');
const publicReportModule = () => import('./public-report');
const pentestModule = () => import('./pentest');
const pentestReportsModule = () => import('./pentest-reports');
const pentestEvidenceModule = () => import('./pentest-evidence');
const adminModule = () => import('./admin');

const Home = page(homeModule);
const Projects = page(() => projectModule().then(m => ({ default: m.Projects })));
const ProjectDetail = page(() => projectModule().then(m => ({ default: m.ProjectDetail })));
const Scans = page(() => taskModule().then(m => ({ default: m.Scans })));
const ScanDetail = page(() => taskModule().then(m => ({ default: m.ScanDetail })));
const Assistant = page(() => assistantModule().then(m => ({ default: m.Assistant })));
const Dashboard = page(() => overviewModule().then(m => ({ default: m.Dashboard })));
const Groups = page(() => overviewModule().then(m => ({ default: m.Groups })));
const GroupDetail = page(() => overviewModule().then(m => ({ default: m.GroupDetail })));
const AgentScans = page(() => agentModule().then(m => ({ default: m.AgentScans })));
const NewAgentScan = page(() => agentModule().then(m => ({ default: m.NewAgentScan })));
const AgentDetail = page(() => agentModule().then(m => ({ default: m.AgentDetail })));
const Skills = page(() => skillsModule().then(m => ({ default: m.Skills })));
const Reports = page(() => reportsModule().then(m => ({ default: m.Reports })));
const SrcReports = page(() => reportsModule().then(m => ({ default: m.SrcReports })));
const SrcDetail = page(() => reportsModule().then(m => ({ default: m.SrcDetail })));
const PeriodicForm = page(() => reportsModule().then(m => ({ default: m.PeriodicForm })));
const PeriodicDetail = page(() => reportsModule().then(m => ({ default: m.PeriodicDetail })));
// Public share routes load directly without pulling internal reports/projects/contracts chunks.
const PublicReport = page(() => publicReportModule().then(m => ({ default: m.PublicSecurityReport })));
const Pentest = page(() => pentestModule().then(m => ({ default: m.Pentest })));
const PentestReports = page(() => pentestReportsModule().then(m => ({ default: m.PentestReports })));
const PentestEvidence = page(() => pentestEvidenceModule().then(m => ({ default: m.PentestEvidence })));
const Settings = page(() => adminModule().then(m => ({ default: m.Settings })));
const Users = page(() => adminModule().then(m => ({ default: m.Users })));
const Audit = page(() => adminModule().then(m => ({ default: m.Audit })));
const Failures = page(() => adminModule().then(m => ({ default: m.Failures })));
const BountyRules = page(() => adminModule().then(m => ({ default: m.BountyRules })));
const Edition = page(() => adminModule().then(m => ({ default: m.Edition })));
const ApiKeys = page(() => adminModule().then(m => ({ default: m.ApiKeys })));
const ApiGuide = page(() => adminModule().then(m => ({ default: m.ApiGuide })));

const WARM_LOADERS: Record<string, () => Promise<unknown>> = {
    '': homeModule,
    dashboard: homeModule,
    projects: projectModule,
    scans: taskModule,
    aspm: overviewModule,
    groups: overviewModule,
    'ai-chat': assistantModule,
    'agent-scan': agentModule,
    skills: skillsModule,
    reports: reportsModule,
    'src-reports': reportsModule,
    pentest: pentestModule,
    'pentest-reports': pentestReportsModule,
    settings: adminModule,
    users: adminModule,
    audit: adminModule,
    admin: adminModule,
    license: adminModule,
    'api-keys': adminModule,
    'api-guide': adminModule,
};

export function warmRoute(path: string) {
    const first = path.split(/[/?]/)[1] ?? '';
    const loader = WARM_LOADERS[first];
    if (loader) void loader().catch(() => { /* normal navigation supplies retry UI */ });
}

type Params = Record<string, string>;
export type Route = {
    path: string;
    title: string;
    module?: string;
    admin?: boolean;
    public?: boolean;
    write?: boolean;
    render: (params: Params) => ReactNode;
};

export const routes: Route[] = [
    { path: '/login', title: '登录', module: 'projects', render: () => <Projects /> },
    { path: '/agent-scan/public/reports/:token', title: '智能体分享报告', public: true, render: p => <PublicReport token={p.token} agent /> },
    { path: '/report-shares/public/:token', title: '分享报告', public: true, render: p => <PublicReport token={p.token} /> },
    { path: '/', title: 'AI 安全助手', module: 'ai_assistant', render: () => <Assistant /> },
    { path: '/ai-chat', title: 'AI 安全助手', module: 'ai_assistant', render: () => <Assistant /> },
    { path: '/dashboard', title: '安全总览', module: 'dashboard', render: () => <Home /> },
    { path: '/aspm', title: '安全态势', module: 'dashboard', render: () => <Dashboard aspm /> },
    { path: '/projects', title: '项目', module: 'projects', render: () => <Projects /> },
    { path: '/projects/:id', title: '项目工作区', module: 'projects', render: p => <ProjectDetail id={p.id} /> },
    { path: '/projects/:id/pentest-evidence', title: '漏洞证据与对照', module: 'vuln_tests', render: p => <PentestEvidence key={p.id} id={p.id} /> },
    { path: '/groups', title: '项目组', module: 'groups', render: () => <Groups /> },
    { path: '/groups/:id', title: '项目组工作区', module: 'groups', render: p => <GroupDetail id={p.id} /> },
    { path: '/scans', title: '扫描任务', module: 'scans', render: () => <Scans /> },
    { path: '/scans/:id', title: '扫描详情', module: 'scans', render: p => <ScanDetail id={p.id} /> },
    { path: '/agent-scan/new', write: true, title: '新建智能体审计', module: 'agent_scan', render: () => <NewAgentScan /> },
    { path: '/agent-scan', title: '智能体与扩展审计', module: 'agent_scan', render: () => <AgentScans /> },
    { path: '/agent-scan/:id', title: '智能体审计详情', module: 'agent_scan', render: p => <AgentDetail id={p.id} /> },
    { path: '/skills', title: '技能库', module: 'skills', render: () => <Skills /> },
    { path: '/reports', title: '报告中心', module: 'reports', render: () => <Reports /> },
    { path: '/pentest-reports', title: '渗透报告', module: 'vuln_tests', render: () => <PentestReports /> },
    { path: '/src-reports', title: 'SRC 报告与周期验证', module: 'src_reports', render: () => <SrcReports /> },
    { path: '/src-reports/periodic/new', write: true, title: '新建周期任务', module: 'src_reports', render: () => <PeriodicForm /> },
    { path: '/src-reports/periodic/:id/edit', write: true, title: '编辑周期任务', module: 'src_reports', render: p => <PeriodicForm id={p.id} /> },
    { path: '/src-reports/periodic/:id/executions/:execId', title: '周期验证执行', module: 'src_reports', render: p => <PeriodicDetail id={p.id} execId={p.execId} /> },
    { path: '/src-reports/periodic/:id', title: '周期验证任务', module: 'src_reports', render: p => <PeriodicDetail id={p.id} /> },
    { path: '/src-reports/:id', title: 'SRC 报告详情', module: 'src_reports', render: p => <SrcDetail id={p.id} /> },
    { path: '/pentest', title: '渗透测试', module: 'vuln_tests', render: () => <Pentest /> },
    { path: '/api-guide', title: '接口接入指南', module: 'api_guide', render: () => <ApiGuide /> },
    { path: '/api-keys', title: '接口密钥', render: () => <ApiKeys /> },
    { path: '/users', title: '用户与权限', admin: true, render: () => <Users /> },
    { path: '/audit', title: '审计日志', admin: true, render: () => <Audit /> },
    { path: '/admin/failures', title: '故障与诊断', admin: true, render: () => <Failures /> },
    { path: '/admin/bounty-rules', title: '赏金规则', admin: true, render: () => <BountyRules /> },
    { path: '/settings', title: '系统设置', admin: true, render: () => <Settings /> },
    { path: '/license', title: '部署与维护', admin: true, render: () => <Edition /> },
];

// Pre-compile route matchers once at module load instead of reallocating RegExp on every render.
const compiledRoutes = routes.map(route => {
    const keys: string[] = [];
    const pattern = route.path.replace(/:[A-Za-z]+/g, key => {
        keys.push(key.slice(1));
        return '([^/]+)';
    });
    return { route, keys, regex: new RegExp('^' + pattern + '/?$') };
});

export function resolveRoute(path: string) {
    for (const entry of compiledRoutes) {
        const match = path.match(entry.regex);
        if (match) {
            try {
                return {
                    route: entry.route,
                    params: Object.fromEntries(entry.keys.map((key, index) => [key, decodeURIComponent(match[index + 1])])),
                };
            } catch {
                return undefined;
            }
        }
    }
    return undefined;
}

export const navigation = [
    { label: '工作空间', links: [['/dashboard', '安全总览', '◈'], ['/projects', '项目', '▦'], ['/groups', '项目组', '▧'], ['/aspm', '安全态势', '◉']] },
    { label: '安全分析', links: [['/ai-chat', 'AI 安全助手', '✧'], ['/scans', '扫描任务', '◎'], ['/agent-scan', '智能体审计', '◇'], ['/pentest', '渗透测试', '⌁'], ['/skills', '技能库', '▤']] },
    { label: '报告与接入', links: [['/reports', '报告中心', '▱'], ['/pentest-reports', '渗透报告', '▱'], ['/src-reports', 'SRC 与周期验证', '◷'], ['/api-guide', '接口指南', '⌘'], ['/api-keys', '接口密钥', '⚿']] },
    { label: '系统管理', links: [['/users', '用户与权限', '♧'], ['/audit', '审计日志', '≡'], ['/admin/failures', '故障与诊断', '△'], ['/admin/bounty-rules', '赏金规则', '⊞'], ['/settings', '系统设置', '⚙'], ['/license', '部署与维护', '▣']] },
];
