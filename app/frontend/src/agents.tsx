import { AgentHistory } from './agent-history';
import { AgentSandbox } from './agent-sandbox';
import { AgentCreateButton } from './agent-target-form';
import { AgentVerdict, AgentMemories } from './agent-review';
import { SkillProposalCreate, SkillFeedback } from './skill-feedback';
import { AgentAuditDrawer, AuditQueued } from './agent-flow';
import { AgentAuditDiagnostics, AgentAuditSummary, AgentFindingEvidence, AgentFindingTitle, AgentRerunButton } from './agent-audit-detail';
import { ScanTaskNavigation } from './scan-task-navigation';
import { useState } from 'react';
import { useIdentity } from './auth';
import { Dialog, Heading, Link, navigate, State, useRemote } from './ui';
import { Action, Collection, Detail, Download, idOf, items, ReadPanel, RequestForm, row, Tabs, text, useRefresh } from './workbench';

export function AgentScans({ startOpen = false }: { startOpen?: boolean }) {
    const [tab, change]=useState('tasks'); const identity=useIdentity(); const [revision,refresh]=useRefresh();
    const [creating, setCreating] = useState(startOpen);
    const [settings, setSettings] = useState(false);
    const [queued, setQueued] = useState<number>();
    return <>
        <Heading eyebrow="AGENT SECURITY" title="智能体与扩展审计" actions={<>
            <button className="secondary" onClick={()=>setSettings(true)}>审计配置</button>
            {identity.canWrite('agent_scan')&&<button onClick={()=>setCreating(true)}>新建审计</button>}
        </>}>对 Skill、MCP 服务、插件和智能体的源码及配置做静态检查，可按需启用模型复核。</Heading>
        <ScanTaskNavigation current="agent"/>
        <Tabs value={tab} change={change} options={[["tasks","审计任务"],["targets","已登记对象"]]}/>
        {queued&&<AuditQueued id={queued}/>}
        {tab==='tasks'&&<Collection refreshKey={revision} title="智能体审计任务" path="/api/agent-scan/tasks" columns={['id','target_name','target_type','status','created_at']} queryKey="search" link={value=>`/agent-scan/${idOf(value)}`}/>}
        {tab==='targets'&&<Collection refreshKey={revision} title="已登记对象" path="/api/agent-scan/targets" columns={['name','target_type','source_type']} create={identity.canWrite('agent_scan')&&<AgentCreateButton after={refresh}/>} detail={(value,update)=><>
            <Detail value={value}/>
            {identity.canWrite('agent_scan')&&<Action title="编辑目标" method="PATCH" path={`/api/agent-scan/targets/${idOf(value)}`} loadPath={`/api/agent-scan/targets/${idOf(value)}`} dirtyOnly after={update}/>}
            <AgentMemories target={idOf(value)} writer={identity.canWrite('agent_scan')} revision={revision}/>
        </>}/>}
        {settings&&<Dialog title="审计配置" close={()=>setSettings(false)}>
            <ReadPanel title="审计规则" path="/api/agent-scan/rules"/>
            <ReadPanel title="可用审计技能" path="/api/agent-scan/skills"/>
        </Dialog>}
        {creating&&identity.canWrite('agent_scan')&&<AgentAuditDrawer close={()=>setCreating(false)} onSubmitted={id=>{setQueued(id);setCreating(false);refresh();}}/>}
    </>;
}
export function NewAgentScan() { return <AgentScans startOpen/>; }
export function AgentDetail({ id }: { id: string }) {
    const [tab, change] = useState('findings');
    const [findingView, setFindingView] = useState('active');
    const [pollMs, setPollMs] = useState(5000);
    const [revision, refresh] = useRefresh(pollMs);
    const identity = useIdentity();
    const base = '/api/agent-scan/tasks/' + id;
    const result = useRemote<Record<string, unknown>>(base + '?include_report_share=false', revision);
    const task = result.data;
    const taskActive = !task || ['pending', 'running', 'cancelling'].includes(text(task.status));
    if ((taskActive ? 5000 : 0) !== pollMs) setPollMs(taskActive ? 5000 : 0);
    const caps = task?.capabilities as { manage?: boolean; cancel?: boolean; delete?: boolean; rerun?: boolean } | undefined;
    const writer = identity.canWrite('agent_scan') && caps?.manage === true;

    return <>
        <Link className="breadcrumb" href="/agent-scan">← 智能体审计</Link>
        <Heading eyebrow={'审计任务 #' + id} title={text(task?.target_name || task?.name || '审计详情')} actions={<>
            {task && !['pending', 'running'].includes(text(task.status)) &&
                <Download path={base + '/report'} filename={'liansec-agent-' + id + '.md'}>导出报告</Download>}
            {writer && <>
                {caps?.cancel && <Action title="取消审计" path={base + '/cancel'} fields={[]} after={refresh} closeAfterSuccess/>}
                {caps?.rerun && task && <AgentRerunButton key={id} path={base + '/rerun'} task={task} after={refresh}/>}
                {caps?.delete && <Action title="删除审计记录" method="DELETE" path={base} danger fields={[]}
                    after={() => navigate('/agent-scan')} closeAfterSuccess/>}
            </>}
        </>}/>
        <State loading={result.loading} error={result.error}>
            {task && <AgentAuditSummary task={task}/>}
            <Tabs value={tab} change={change} options={[
                ['findings','发现'], ['feedback','反馈提案'], ['shares','公开分享'], ['memory','误报记忆'],
                ['runs','执行历史'], ['sandbox','沙箱行为'], ['logs','日志与诊断'], ['lifecycle','生命周期'],
            ]}/>
            {tab === 'findings' && <>
                <label>发现范围<select value={findingView} onChange={event => setFindingView(event.target.value)}>
                    <option value="active">当前风险</option>
                    <option value="lifecycle">全部结论（含误报与已解决）</option>
                    <option value="suppressed">被目标记忆抑制</option>
                </select></label>
                <Collection refreshKey={revision} title="审计发现" dataKey={findingView === 'suppressed' ? 'suppressed_findings' : 'findings'}
                    path={base + (findingView === 'active' ? '' : '/lifecycle') + '?include_report_share=false'}
                    columns={[
                        { key: 'title', render: finding => <AgentFindingTitle finding={finding}/> }, 'severity',
                        ...(task?.scan_mode === 'rules_only' ? [] : ['ai_verdict']),
                        { key: 'rule_id', title: '规则编号' },
                    ]}
                    detail={(finding, update) => <>
                        <AgentFindingEvidence finding={finding}/>
                        {writer && findingView !== 'suppressed' && <>
                            {task?.status === 'completed' && <AgentVerdict finding={finding} after={() => { setFindingView('lifecycle'); update(); refresh(); }}/>}
                            <SkillProposalCreate source="agent_scan_finding_id" sourceId={Number(finding.id)} after={update}/>
                        </>}
                        {findingView === 'suppressed' && <p className="notice">此发现已由目标误报记忆抑制。可在误报记忆中调整或停用对应记忆，再重新审计。</p>}
                    </>}/>
            </>}
            {tab === 'feedback' && <SkillFeedback agentTaskId={id}/>}
            {tab === 'shares' && <AgentReportShares task={id} writer={writer} revision={revision}/>}
            {tab === 'memory' && task?.target_id != null && <AgentMemories target={String(task.target_id)} writer={writer} revision={revision}/>}
            {tab === 'runs' && <AgentHistory base={base} revision={revision}/>}
            {tab === 'sandbox' && <AgentSandbox base={base} writer={writer} revision={revision} after={refresh}/>}
            {tab === 'logs' && <>
                {task && <AgentAuditDiagnostics task={task}/>}
                <ReadPanel title="审计日志" path={base + '/log'} revision={revision}/>
                <ReadPanel title="诊断事件" path={base + '/diagnostic/events'} revision={revision}/>
                <Download path={base + '/diagnostic/export'} filename={'liansec-agent-' + id + '-diagnostic.json'}>导出诊断</Download>
                {writer && <Action title="重试降噪" path={base + '/retry-denoise'} after={refresh}/>}
            </>}
            {tab === 'lifecycle' && <ReadPanel title="任务生命周期" path={base + '/lifecycle?include_report_share=false'}/>}
        </State>
    </>;
}

function AgentReportShares({task,writer,revision}:{task:string;writer:boolean;revision:number}) {
 const [tick,refresh]=useRefresh();return <><p className="muted">此处管理智能体专用报告链接。撤销后旧链接立即失效，需要继续分享时可主动创建新链接。</p><Collection pagination create={writer&&<Action title="创建公开链接" path={'/api/agent-scan/tasks/'+task+'/report-share'} fields={[]} after={refresh}/>} title="智能体报告分享" refreshKey={revision+tick} path={'/api/agent-scan/report-shares?task_id='+task} columns={['id','status','expires_label','access_count','created_at']} detail={(value,update)=><><Detail value={value}/>{!value.revoked_at&&<><ReadPanel title="公开报告链接" path={'/api/agent-scan/report-shares/'+idOf(value)+'/link'}/>{writer&&<Action danger title="撤销公开链接" method="DELETE" path={'/api/agent-scan/report-shares/'+idOf(value)} fields={[]} after={update} closeAfterSuccess/>}</>}</>}/></>;
}
