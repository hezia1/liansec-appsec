import { useEffect, useRef, useState } from 'react';
import type { Page, Scan } from './api';
import { useIdentity } from './auth';
import { ComponentEvidence, InstallEvidence } from './component-evidence';
import { ExecutionBadge } from './scan-outcome';
import { formatDate, isActive, Link, State, useRemote } from './ui';
import { Action, Collection, Detail, Download, idOf, ReadPanel, text, useRefresh } from './workbench';
import type { Row, Schema } from './workbench';

const internalSchema:Schema = {type:'object',properties:{is_internal:{type:'boolean',nullable:true,booleanLabels:['自动识别','内部组件','外部组件'],title:'内部组件标记'}},required:['is_internal']};
const branchSchema:Schema = {type:'object',properties:{branch:{type:'string'}},required:['branch']};

function UpgradePlan({base,taskId,branch,revision}: {base:string;taskId:number;branch:string;revision:number}) {
    const [tick,refresh] = useRefresh();
    const result = useRemote<Row>(`${base}/sbom/upgrade-plan/${taskId}?branch=${encodeURIComponent(branch)}`,revision+tick);
    useEffect(()=>{if (!result.data || !isActive(text(result.data.status))) return;const timer=setTimeout(refresh,2500);return()=>clearTimeout(timer);},[result.data]);
    return <section className="panel" aria-label="升级计划结果"><div className="panel-title"><h2>升级计划 #{taskId}</h2><button className="text-button" onClick={refresh}>刷新计划</button></div><State loading={result.loading} error={result.error}>{result.data && <>
        <ExecutionBadge status={text(result.data.status)}/><progress aria-label="升级计划进度" max={100} value={Number(result.data.progress)||0}/>
        {result.data.error && <p className="notice error" role="alert">{text(result.data.error)}</p>}
        {result.data.is_stale === true && <p className="notice warning">此计划基于较早的 SBOM，请重新生成后再采用。</p>}
        {result.data.status === 'completed' && <><p className="muted">{result.data.ai_generated === true ? '包含模型生成的建议，请审阅后使用。' : '此结果未标记为模型生成。'}</p><Detail value={result.data}/><Download path={`${base}/sbom/upgrade-plan/${taskId}/export`} filename="liansec-upgrade-plan.md">下载升级计划</Download></>}
    </>}</State></section>;
}

function SupplyTasks({id,branch,revision,changed,selectPlan}: {id:string;branch:string;revision:number;changed:()=>void;selectPlan:(id:number)=>void}) {
    const [page,setPage]=useState(1);const [tick,refresh]=useRefresh();const prior=useRef<Scan[]>([]);
    const result=useRemote<Page<Scan>>(`/api/scans?project_id=${id}&scan_type=sca${branch ? "&branch="+encodeURIComponent(branch) : ""}&page=${page}&page_size=10&compact=true`,revision+tick);
    useEffect(()=>{const scans=result.data?.items;if(!scans)return;const finished=prior.current.some(old=>isActive(old.status)&&scans.some(now=>now.id===old.id&&!isActive(now.status)));prior.current=scans;if(finished)changed();if(!scans.some(scan=>isActive(scan.status)))return;const timer=setTimeout(refresh,2500);return()=>clearTimeout(timer);},[result.data]);
    return <section className="panel" aria-label="供应链任务"><div className="panel-title"><h2>供应链任务</h2><button className="text-button" onClick={refresh}>刷新任务</button></div><State loading={result.loading} error={result.error}>{result.data?.items.length ? <div className="table-wrap"><table><thead><tr><th>任务</th><th>阶段</th><th>执行状态</th><th>进度</th><th>创建时间</th><th>结果</th></tr></thead><tbody>{result.data.items.map(task=><tr key={task.id}><td><Link href={'/scans/'+task.id}>{task.display_name || `扫描 #${task.id}`}</Link></td><td>{task.scan_mode}</td><td><ExecutionBadge status={task.status}/></td><td>{task.progress}%</td><td>{formatDate(task.created_at)}</td><td>{task.scan_mode==='upgrade_plan' && <button className="text-button" onClick={()=>selectPlan(task.id)}>查看升级计划</button>}</td></tr>)}</tbody></table></div> : <p className="state compact">当前范围没有供应链任务。</p>}
        {result.data && result.data.total>10 && <footer className="pagination"><span>第 {page} 页 / 共 {Math.ceil(result.data.total/10)} 页</span><button className="secondary" disabled={page===1} onClick={()=>setPage(page-1)}>上一页</button><button className="secondary" disabled={page*10>=result.data.total} onClick={()=>setPage(page+1)}>下一页</button></footer>}
    </State></section>;
}

export function SupplyChain({id,branch,editor}: {id:string;branch:string;editor:boolean}) {
    const identity=useIdentity();const [revision,refresh]=useRefresh();const [plan,setPlan]=useState<number>();const [format,setFormat]=useState('cyclonedx');
    const [view,setView]=useState('漏洞');
    const base=`/api/projects/${id}`;
    const [chosen,choose]=useState(branch);
    const summary=useRemote<{sbom:null|{id:number;branch:string;total_components:number;total_vulnerabilities:number;matching_status?:string;matching_count?:string|number;generated_at:string}}>(base+'/sbom'+(chosen?'?branch='+encodeURIComponent(chosen):''),revision);
    const branches=useRemote<string[]>(base+'/sbom/branches',revision);
    const sbom=summary.data?.sbom;
    const activeBranch=chosen||sbom?.branch||'';
    const query=activeBranch?'?branch='+encodeURIComponent(activeBranch):'';
    const params=new URLSearchParams(query);
    const taskChanged=()=>{refresh();window.dispatchEvent(new Event('scans-updated'));};
    return <>
        <section className="panel sca-overview"><div className="panel-title"><h2>软件物料清单</h2><button className="text-button" onClick={refresh}>刷新</button></div>
        <div className="sca-controls"><label>分支 <select value={chosen} onChange={e=>{choose(e.target.value);setPlan(undefined);}}><option value="">最近清单{sbom?.branch&&!chosen?' · '+sbom.branch:''}</option>{branches.data?.map(b=><option key={b}>{b}</option>)}</select></label>
        {editor&&identity.canWrite('scans')&&<Action title="运行供应链扫描" path={base+'/sca/scan'} bodySchema={branchSchema} fields={[]} fixed={{branch:activeBranch}} closeAfterSuccess after={taskChanged}/>}</div>
        <State loading={summary.loading} error={summary.error}>{sbom?<><dl className="sca-metrics"><div><dt>依赖清单</dt><dd>#{sbom.id}</dd></div><div><dt>组件</dt><dd>{sbom.total_components}</dd></div><div><dt>依赖漏洞</dt><dd>{sbom.matching_count ?? sbom.total_vulnerabilities}</dd></div></dl>
            {sbom.matching_status && sbom.matching_status!=='已完成' && <p className="notice warning">漏洞匹配 · {sbom.matching_status}</p>}<div className="sca-controls"><small>{formatDate(sbom.generated_at)}</small>
            <label>下载格式 <select value={format} onChange={e=>setFormat(e.target.value)}><option value="cyclonedx">CycloneDX JSON</option><option value="spdx">SPDX JSON</option><option value="csv">CSV</option></select></label>
            <Download path={base+'/sbom/download'+(query?query+'&':'?')+'format='+format} filename={'liansec-sbom.'+(format==='csv'?'csv':'json')}>下载 SBOM</Download>
            <Download path={base+'/sca/export'+query} filename="liansec-sca.md">导出供应链报告</Download></div></>:<p className="state compact">{chosen?'所选分支':'当前项目'}尚未保存 SBOM。完成供应链扫描后，清单将显示在这里。</p>}</State></section>
        {identity.can('scans') && <details className="supply-history"><summary>扫描历史</summary><SupplyTasks key={activeBranch} id={id} branch={chosen} revision={revision} changed={refresh} selectPlan={setPlan}/></details>}
        {plan && <UpgradePlan key={plan} base={base} taskId={plan} branch={activeBranch} revision={revision}/>}
        {sbom&&<>
        <div className="tabs">{['漏洞','组件'].map(k=><button key={k} className={view===k?'selected':''} aria-pressed={view===k} onClick={()=>setView(k)}>{k}</button>)}</div>
        {view==='组件'?<Collection key={params.toString()} refreshKey={revision} title="依赖组件" path={base+'/sbom/components?'+params} queryKey="name" columns={['name','version','license',{key:'dependency_relation',render:v=>({direct:'直接依赖',transitive:'间接依赖'}[String(v.dependency_relation)]||'关系待确认')}]}
            detail={(value,update)=><><InstallEvidence value={value}/><ReadPanel title="依赖路径" path={base+'/sbom/components/'+idOf(value)+'/paths'}/>{editor && <Action title="设置内部组件" method="PATCH" path={base+'/sbom/components/'+idOf(value)+'/internal'} bodySchema={internalSchema} initial={{is_internal:value.internal_override ?? null}} closeAfterSuccess after={()=>{update();refresh();}}/>}</>}/>
        :<Collection refreshKey={revision} title="依赖漏洞" path={base+'/sca/vulnerabilities'+query} queryKey="search" columns={['cve_id','package_name',{key:'result_scope',title:'依赖用途'},'package_version','severity',{key:'fix_versions',title:'修复版本',render:v=>Array.isArray(v.fix_versions)&&v.fix_versions.length?v.fix_versions.join('、'):'暂无记录'}]} detail={value=><ComponentEvidence value={value}/>}/>}
        </>}
    </>;
}
