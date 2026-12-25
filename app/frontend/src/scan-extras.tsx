import { diagnostics, present, readable } from './report-view';
import { SourceAudit } from './source-audit';
import { componentVersionColumn, ComponentEvidence, InstallEvidence } from './component-evidence';
import { SkillProposalCreate } from './skill-feedback';
import { useIdentity } from './auth';
import { useState } from 'react';
import type { ReactNode } from 'react';
import { Link, navigate, State, useRemote } from './ui';
import { Action, Collection, Detail, Download, idOf, ReadPanel, Tabs, useRefresh } from './workbench';
import type { Row } from './workbench';

function npmCoverageNotice(response:Row) {
    const count=Number(response.npm_declaration_count);
    return count>0 ? <p className="notice">{count} 个 npm 组件仅有声明，版本待解析，尚未参与漏洞匹配。</p> : null;
}

function ScanLogs({id, active, revision}:{id:string;active:boolean;revision:number}) {
    const [tick, refresh] = useRefresh(active ? 3000 : 0);
    const result = useRemote<{log_text:string;error_message?:string}>(`/api/scans/${id}/logs`, tick+revision);
    return <section className="panel"><div className="panel-title"><h2>扫描日志</h2><button className="text-button" onClick={refresh}>刷新</button></div>
        <State loading={result.loading} error={result.error}>
            {result.data?.error_message && <p className="notice error">{readable(result.data.error_message)}</p>}
            <pre className="scan-log" aria-label="扫描执行日志">{(result.data?.log_text && readable(result.data.log_text)) || (active?'等待 Worker 返回执行日志…':'此任务没有记录执行日志。')}</pre>
        </State>{active && <p className="muted">任务执行中，每 3 秒自动更新。</p>}
    </section>;
}

export function ScanActions({id,editor,status,retryAllowed=true,children}:{id:string;editor:boolean;status:string;retryAllowed?:boolean;children?:ReactNode}) {
    const completed = status === 'completed';
    const ended = completed || ['completed_partial','failed','cancelled','timeout'].includes(status);
    return <div className="actions scan-actions" aria-label="扫描操作">{children}{(completed || status === 'completed_partial') && <Download path={`/api/report-shares/html?report_type=scan&resource_id=${id}`} filename={`liansec-scan-${id}.html`}>下载报告</Download>}{editor && ended && <Action title="重试扫描" path={`/api/scans/${id}/retry`} disabled={!retryAllowed} closeAfterSuccess after={value=>{if(value.task_id)navigate(`/scans/${value.task_id}`);}}/>}{editor && completed && <Action title="创建报告分享" path="/api/report-shares" initial={{report_type:'scan',resource_id:Number(id)}}/>}</div>;
}

export function ScanExtras({id,summary,ledger=false,active=false,revision=0,retryAllowed=true,modern=false}:{ledger?:boolean;summary?:Row;id:string;editor:boolean;active?:boolean;revision?:number;retryAllowed?:boolean;modern?:boolean}) {
    const identity=useIdentity();const [tab,change]=useState('logs'); const base=`/api/scans/${id}`;
    const views:[string,string][]=[['logs','执行日志'],['diagnostic','诊断'],['evidence','代码证据'],['components','扫描依赖'],['sca','依赖漏洞']];
    const data=diagnostics(summary||{});
    const sections=[['reviews','候选复核记录'],['resolution','依赖解析诊断'],['execution','技术诊断']] as const;
    for(const [key,title] of sections)if(present(data[key]))views.push([key,title]);
    return <>
        {modern?<div className="diagnostic-picker"><label>查看内容<select value={tab} onChange={event=>change(event.target.value)}>{views.map(([value,title])=><option key={value} value={value}>{title}</option>)}</select></label></div>:<Tabs value={tab} change={change} options={[...(ledger?[["audit","审计覆盖"] as [string,string]]:[]),views[2],views[0],views[1],...views.slice(3)]}/>}
        
        {sections.map(([key,title])=>tab===key&&<section key={key} className="panel">
            <div className="panel-title"><h2>{title}</h2></div>
            {key==='reviews'&&<p className="diagnostic-note">这里列出规则线索的复核过程。同一项发现可能对应多条线索，漏洞数量以「发现」为准。</p>}
            <Detail value={data[key]}/>
        </section>)}
        {!retryAllowed&&<p className="notice">合并请求触发的扫描由仓库事件管理，请推送新的更新再次触发。</p>}
        {ledger&&tab==='audit'&&<SourceAudit id={id} active={active} revision={revision}/>}
        {tab==='evidence'&&<Collection refreshKey={revision} title="发现与代码证据" path={base+'/findings'} columns={['title','severity','file_path','line_number','source']} detail={value=><><Detail value={value}/><ReadPanel title="源码上下文" path={base+'/findings/'+idOf(value)+'/code'}/>{identity.canWrite('skills')&&<SkillProposalCreate source="finding_id" sourceId={Number(value.id)}/>}</>}/>}
        {tab==='logs'&&<ScanLogs id={id} active={active} revision={revision}/>}
        {tab==='diagnostic'&&<ReadPanel title="扫描诊断" path={base+'/diagnostic'} revision={revision}/>}
        {tab==='components'&&<Collection refreshKey={revision} title="本次扫描依赖" path={base+'/sbom/components'} queryKey="name" columns={['name',componentVersionColumn,'type','license']} notice={npmCoverageNotice} detail={value=><InstallEvidence value={value}/>}/>}
        {tab==='sca'&&<Collection refreshKey={revision} title="本次依赖漏洞" path={base+'/sca/vulnerabilities'} queryKey="search" columns={['cve_id','package_name',{key:'result_scope',title:'依赖用途'},'severity','fix_version']} notice={npmCoverageNotice} detail={value=><ComponentEvidence value={value}/>}/>}
    </>;
}
