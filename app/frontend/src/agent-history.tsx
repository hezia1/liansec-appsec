import { useState } from 'react';
import { AgentAuditDiagnostics, AgentAuditSummary } from './agent-audit-detail';
import { SandboxEvidence, SandboxRunStatus } from './agent-sandbox';
import { State, useRemote } from './ui';
import { Collection, Detail, Records, Download, idOf, items, ReadPanel, row, Tabs, text } from './workbench';
import type { Row } from './workbench';

function HistoricalRun({path}:{path:string}) {
    const result=useRemote<Row>(path);const [tab,change]=useState('overview');
    const data=result.data;const findings=items(data?.findings),suppressed=items(data?.suppressed_findings);
    return <State loading={result.loading} error={result.error}>{data&&<><p className="notice">正在阅读第 {text(data.run_number)} 次执行的历史快照。历史发现仅供阅读；处理结论请返回当前执行。</p><Tabs value={tab} change={change} options={[["overview","执行与覆盖"],["findings","发现"],["sandbox","沙箱证据"],["logs","日志与诊断"]]}/>{tab==='overview'&&<AgentAuditSummary task={data} title="历史执行摘要"/>} {tab==='findings'&&<>{findings.length?findings.map(finding=><details key={idOf(finding)}><summary>{text(finding.severity)} · {text(finding.title)}</summary><Detail value={finding}/></details>):<p className="muted">本次执行没有返回可报告发现，请结合执行状态和覆盖限制判断。</p>}{suppressed.length>0&&<details><summary>被误报记忆抑制的发现（{suppressed.length}）</summary>{<Records data={suppressed} render={finding=><Detail value={finding}/>}/>}</details>}</>} {tab==='sandbox'&&<>
        <SandboxRunStatus status={{status:data.sandbox_status, agent:data.sandbox_agent, container_id:data.sandbox_container_id}} summary={row(data.sandbox_result)}/>
        <SandboxEvidence summary={row(data.sandbox_result)} findings={findings.filter(finding => finding.source === 'sandbox')} status={data.sandbox_status}/>
    </>} {tab==='logs'&&<><AgentAuditDiagnostics task={data}/><ReadPanel title="本次执行日志" path={path+'/log'}/><ReadPanel title="本次诊断事件" path={path+'/diagnostic/events'}/><Download path={path+'/diagnostic/events?limit=1000'} filename={'liansec-agent-run-'+text(data.run_id)+'-diagnostic.json'}>下载诊断记录</Download></>}{!['pending','running'].includes(text(data.status))&&<Download path={path+'/report'} filename={'liansec-agent-run-'+text(data.run_id)+'.md'}>下载本次报告</Download>}</>}</State>;
}

export function AgentHistory({base,revision}:{base:string;revision:number}) {
    return <Collection title="执行历史" path={base+'/runs'} refreshKey={revision} columns={['run_number','execution_mode','status','started_at','completed_at']} detail={value=><HistoricalRun key={idOf(value)} path={base+'/runs/'+idOf(value)}/>}/>;
}
