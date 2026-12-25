import { RiskSummary } from './risk-summary';
import { NavigationIcon } from './navigation-icon';
import './overview-dashboard.css';
import { displayValue } from './presentation';
import { useIdentity } from './auth';
import { formatDate, Link, State, useRemote, Badge } from './ui';
import type { Page, Scan } from './api';

const destinations = [
    ['projects','/projects','项目分析','检查源码与依赖清单'],
    ['vuln_tests','/pentest','渗透测试','打开验证工作区'],
    ['reports','/reports','报告中心','查阅与导出报告'],
] as const;

function ScanDistribution({total,completed,failed}:{total:number;completed:number;failed:number}) {
    const other = Math.max(0,total - completed - failed);
    const slices = [
        {label:'已完成', count:completed, color:'#118779'},
        {label:'失败', count:failed, color:'#db6059'},
        {label:'其他状态', count:other, color:'#7990b3'},
    ];
    let end = 0;
    const stops = slices.map(({count,color})=>{
        const start = end;
        end += total ? count / total * 100 : 0;
        return color + ' ' + start + '% ' + end + '%';
    });
    return <section className="od-card"><h2>扫描状态分布</h2><div className="od-distribution">
        <div className="od-ring" aria-hidden="true" style={{background:total?'conic-gradient('+stops.join(',')+')':'var(--border)'}}>
            <div><strong>{total.toLocaleString()}</strong><small>累计扫描</small></div>
        </div>
        <ul aria-label={'累计扫描 '+total+' 次'}>{slices.map(item=><li key={item.label}><i style={{background:item.color}}/>{item.label}<b>{item.count.toLocaleString()}</b></li>)}</ul>
    </div></section>;
}

export default function WorkspaceOverview() {
    const identity = useIdentity();
    const scans = identity.can('scans');
    const overview = useRemote<Record<string,number>>('/api/stats/overview');
    const recent = useRemote<Page<Scan>>(scans?'/api/scans?page=1&page_size=4&compact=true':undefined);
    const tasks = recent.data?.items ?? [];
    const data = overview.data;
    return <div className="od">
        <header className="od-intro">
            <h1>安全总览</h1>
            <p>项目活跃度与扫描执行情况{identity.can("dashboard")&&<Link className="posture-link" href="/aspm">安全态势</Link>}</p>
            <div className="od-entries">{destinations.filter(([permission])=>identity.can(permission)).map(([,href,title,description])=>
                <Link href={href} key={href}><NavigationIcon href={href}/><span><strong>{title}</strong><small>{description}</small></span><b aria-hidden="true">↗</b></Link>)}</div>
        </header>
        <State loading={overview.loading} error={overview.error}>{data&&<dl className="od-metrics" aria-label="扫描统计">
            {([['total_projects','可见项目','/projects'],['active_projects','近 30 天活跃项目','/groups'],['recent_7d_scans','近 7 天扫描','/scans']] as const).map(([key,title,icon])=>
                <div key={key}><dt><NavigationIcon href={icon}/>{title}</dt><dd>{data[key]?.toLocaleString()??'—'}</dd></div>)}
        </dl>}</State>
        <RiskSummary value={data?.risk_counts}/>
        <div className="od-panels">
            {data&&<ScanDistribution total={data.total_scans??0} completed={data.completed_scans??0} failed={data.failed_scans??0}/>}
            {scans&&<section className="od-card"><div className="od-head"><h2>最近扫描</h2><Link href="/scans">全部任务 →</Link></div>
                <State loading={recent.loading} error={recent.error}>{tasks.length?<ul className="od-tasks">{tasks.map(scan=><li key={scan.id}>
                    <Link href={`/scans/${scan.id}`}><span><strong>{scan.project_name||scan.display_name||`扫描 #${scan.id}`}</strong>
                    <small>{displayValue('scan_type',scan.scan_type)} · {formatDate(scan.created_at)}</small></span>{scan.status==="completed"?<span className="badge completed">执行结束</span>:<Badge value={scan.status}/>}</Link>
                </li>)}</ul>:<p className="muted">暂无扫描任务。</p>}</State>
            </section>}
        </div>
    </div>;
}
