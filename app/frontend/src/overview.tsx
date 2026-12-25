import { RiskSummary } from './risk-summary';
import { PostureSummary,PostureRanking,PostureSla } from './posture';
import { GroupCorrelation, GroupAttackChains } from './group-analysis';
import { GroupProjectPicker } from './project-pickers';
import { useState } from 'react';
import { useIdentity } from './auth';
import { formatDate, Heading, Link, navigate, State, useRemote } from './ui';
import { displayValue } from './presentation';
import WorkspaceOverview from './home';
import { useUIVersion } from './ui-version';
import type { Page, Scan } from './api';
import { Action, Collection, Detail, idOf, label, ReadPanel, RequestForm, row, Tabs, text, useRefresh } from './workbench';

function OverviewMetrics({data}:{data:Record<string,unknown>}) {
    const primary=['total_scans','completed_scans','failed_scans','recent_7d_scans','active_projects','avg_duration_ms'];
    const secondary=Object.entries(data).filter(([key,value])=>typeof value==='number'&&!primary.includes(key));
    function metric(key:string,value:unknown) {
        const duration=key==='avg_duration_ms';
        const seconds=typeof value==='number'?Math.max(0,Math.round(value/1000)):undefined;
        const formatted=seconds===undefined?'—':seconds<60?`${seconds}秒`:seconds<3600?`${Math.floor(seconds/60)}分${seconds%60}秒`:`${Math.floor(seconds/3600)}时${Math.floor(seconds%3600/60)}分`;
        return <article className="metric" key={key}><span>{duration?'平均耗时':label(key)}</span><strong className={duration?'metric-duration':undefined}>{duration?formatted:text(value)}</strong></article>;
    }
    return <><div className="metric-grid overview-metrics" aria-label="核心安全统计">{primary.filter(key=>key in data).map(key=>metric(key,data[key]))}</div>{secondary.length>0&&<details className="overview-secondary"><summary>更多统计 · {secondary.length} 项</summary><div className="metric-grid">{secondary.map(([key,value])=>metric(key,value))}</div></details>}</>;
}

export function Dashboard({ aspm = false }: {aspm?: boolean}) {
    const [version]=useUIVersion();
    if(!aspm&&version==='v2') return <WorkspaceOverview/>;
    return <>{!aspm&&<Heading eyebrow="SECURITY OVERVIEW" title="安全总览">项目代码与依赖的安全分析结果。</Heading>}<StaticDashboard aspm={aspm}/></>;
}

function StaticDashboard({ aspm = false }: {aspm?: boolean}) {
    const identity=useIdentity();
    const overview = useRemote<Record<string, unknown>>(aspm ? '/api/aspm/overview' : '/api/stats/overview');
    const data = overview.data || {};
    return <>{aspm&&<Heading eyebrow={aspm ? 'SECURITY POSTURE' : 'OVERVIEW'} title={aspm ? '安全态势' : '安全总览'} actions={identity.can('projects')&&<Link className="button" href="/projects">进入项目工作区 ↗</Link>}>从当前账号可见的项目与任务，追踪风险和处理进展。</Heading>}<State loading={overview.loading} error={overview.error}>{!aspm&&<OverviewMetrics data={data}/>}<RiskSummary value={data.risk_counts}/>{data.findings_by_severity !== undefined && <section className="panel"><div className="panel-title"><h2>待处理风险等级</h2></div><div className="severity-chart">{Object.entries(row(data.findings_by_severity)).map(([key, value]) => <div key={key}><span>{displayValue('severity',key.toUpperCase())}</span><div className="severity-meter" role="meter" aria-label={displayValue('severity',key.toUpperCase())} aria-valuemin={0} aria-valuemax={Math.max(1, ...Object.values(row(data.findings_by_severity)).map(Number))} aria-valuenow={Number(value)}><span data-severity={key.toLowerCase()} style={{width:`${Number(value)/Math.max(1, ...Object.values(row(data.findings_by_severity)).map(Number))*100}%`}}/></div><strong>{text(value)}</strong></div>)}</div></section>}{aspm && <PostureSummary data={data}/>}</State>{aspm?<PostureRanking/>:<Collection title="项目风险" path={aspm ? '/api/aspm/projects/risk' : '/api/stats/project-summaries'} columns={['name', 'risk_score', 'risk_grade', 'total_open', 'total_scans']} link={identity.can('projects')?value => `/projects/${idOf(value)}`:undefined} />}{aspm && <><PostureSla/><ReadPanel title="全局风险趋势" path="/api/aspm/trends" /><ReadPanel title="重点漏洞" path="/api/aspm/vulns/top" /></>}</>;
}
export function Groups() {
    const identity = useIdentity(); const [revision, refresh] = useRefresh();
    return <><Heading eyebrow="PROJECT GROUPS" title="项目组">以业务系统组织项目，查看跨项目风险和关系。</Heading><Collection refreshKey={revision} title="项目组" path="/api/groups" columns={['name','description','project_count','created_at']} link={value => `/groups/${idOf(value)}`} create={(identity.user.role==='admin' || identity.permissions.roles.groups==='module_admin') && <Action title="创建项目组" path="/api/groups" after={refresh} />} /></>;
}
export function GroupDetail({id}: {id: string}) {
    const [tab, change] = useState('overview'); const [revision, refresh] = useRefresh(); const identity = useIdentity();
    const base = `/api/groups/${id}`; const result = useRemote<Record<string, unknown>>(base, revision);
    const writer = identity.user.role==='admin' || identity.permissions.roles.groups==='module_admin';
    return <><Link className="breadcrumb" href="/groups">← 项目组</Link><Heading eyebrow="GROUP WORKSPACE" title={text(result.data?.name || '项目组详情')} actions={writer && <><Action title="编辑项目组" method="PUT" path={base} loadPath={base} dirtyOnly after={refresh} /><GroupProjectPicker id={id} after={refresh}/><Action danger title="删除项目组" method="DELETE" path={base} after={()=>navigate('/groups')}/></>}>查看业务拓扑、漏洞关联和攻击链。</Heading><State loading={result.loading} error={result.error}><Tabs options={[["overview","概况"],["projects","项目"],["correlation","漏洞关联"],["topology","业务拓扑"],["chains","攻击链"]]} value={tab} change={change} />{tab === 'overview' && <><ReadPanel title="风险统计" path={base+'/dashboard/stats'} revision={revision}/><ReadPanel title="风险评分" path={base+'/dashboard/risk-score'} /><ReadPanel title="近期扫描" path={base+'/dashboard/recent-scans'} /><ReadPanel title="风险趋势" path={base+'/dashboard/trend'} />{writer && <Action title="刷新统计" path={base+'/dashboard/refresh'} after={refresh}/>}</>}{tab === 'projects' && <Collection refreshKey={revision} title="组内项目" path={base} dataKey="projects" columns={['name','language','framework']} detail={(value, update) => <>{identity.can('projects')&&<Link href={`/projects/${idOf(value)}`}>打开项目 ↗</Link>}<Detail value={value}/>{writer && <Action danger title="移出项目组" method="DELETE" path={base+'/projects/'+idOf(value)} after={update}/>}</>} />}{tab === 'correlation' && <GroupCorrelation id={id}/>}{tab === 'topology' && <><ReadPanel title="业务拓扑" graph path={base+'/topology'} revision={revision}/><Collection title="拓扑关系" path={base+'/topology'} dataKey="edges" refreshKey={revision} columns={['source','target','edge_type','label','confidence']} detail={(value,update)=><><Detail value={value}/>{writer && <div className="actions"><Action title="编辑关系" method="PUT" path={base+'/topology/edges/'+idOf(value)} initial={value} dirtyOnly after={()=>{update();refresh();}}/><Action danger title="删除关系" method="DELETE" path={base+'/topology/edges/'+idOf(value)} after={()=>{update();refresh();}}/></div>}</>}/>{writer && <div className="actions"><GroupProjectPicker id={id} edge after={refresh}/><Action title="自动推断关系" path={base+'/topology/auto-infer'} after={refresh}/></div>}</>}{tab === 'chains' && <GroupAttackChains id={id} writer={writer}/>}</State></>;
}
