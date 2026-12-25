import { useState } from 'react';
import type { FormEvent } from 'react';
import { explain, post } from './api';
import { Dialog } from './ui';
import { State, useRemote } from './ui';
import { Detail, idOf, items, row, text, useRefresh } from './workbench';
import type { Row } from './workbench';
import { sandboxEvidence } from './agent-sandbox-evidence';
import { displayValue } from './presentation';

function SandboxStart({base,after}:{base:string;after:()=>void}){
    const options=useRemote<Row>(base+'/sandbox/options');const [platform,setPlatform]=useState('claude-code'),[profile,setProfile]=useState(''),[timeout,setTimeoutValue]=useState(300),[busy,setBusy]=useState(false),[error,setError]=useState('');const profiles=items(options.data?.profiles).filter(p=>p.platform===platform);const max=Number(options.data?.max_timeout||600);
    async function submit(event:FormEvent){event.preventDefault();setBusy(true);setError('');try{await post(base+'/sandbox/start',{platform,...(profile?{sandbox_runtime_profile_id:profile}:{}),timeout:Math.min(timeout,max)});after();}catch(e){setError(explain(e));}finally{setBusy(false);}}
    return <State loading={options.loading} error={options.error}>{options.data?.supported===false?<p className="notice">此目标类型不支持动态沙箱验证。</p>:<form className="request-form" onSubmit={submit}>{!!options.data?.configuration_error&&<p className="notice error" role="alert">{text(options.data.configuration_error)}</p>}<label>沙箱平台<select value={platform} onChange={e=>{setPlatform(e.target.value);setProfile('');}}>{(Array.isArray(options.data?.platforms)?options.data.platforms:[]).map(value=><option key={String(value)}>{String(value)}</option>)}</select></label><label>运行配置<select value={profile} onChange={e=>setProfile(e.target.value)}><option value="">按平台使用默认配置</option>{profiles.map(p=><option key={idOf(p)} value={idOf(p)}>{text(p.name)} · {text(p.model)}</option>)}</select></label><label>执行超时（秒）<input type="number" min={1} max={max} required value={Math.min(timeout,max)} onChange={e=>setTimeoutValue(Number(e.target.value))}/></label><p className="muted">沙箱执行需要对应运行镜像、平台凭据和模型配置。提交成功表示已入队，请查看最终状态与行为证据。</p>{error&&<p className="notice error" role="alert">{error}</p>}<button disabled={busy||options.data?.can_start!==true}>{busy?'正在提交…':'启动沙箱验证'}</button></form>}</State>;
}
const sandboxStatuses: Record<string, string> = {
    pending: '排队中', running: '运行中', completed: '已完成', failed: '验证失败', timeout: '已超时',
    cancelled: '已取消', not_enabled: '尚未运行', not_applicable: '不适用',
};

function formatElapsed(seconds: number) {
    const minutes = Math.floor(seconds / 60);
    return minutes ? `${minutes} 分 ${seconds % 60} 秒` : `${seconds} 秒`;
}

import { readable } from './report-view';
export function SandboxRunStatus({status, summary}: {status: Row; summary: Row}) {
    const evidence = sandboxEvidence(summary);
    const model = evidence.responseModel || evidence.configuredModel;
    return <div className="agent-report-body">
        <p className="muted">沙箱在隔离容器中运行审计对象，观察技能触发、工具调用和实际运行行为。</p>
        <dl className="agent-report-fields">
            <dt>执行状态</dt><dd>{status.status == null ? '尚未运行' : sandboxStatuses[text(status.status)] || '状态待确认'}</dd>
            {status.agent != null && <><dt>运行平台</dt><dd>{status.agent === 'claude-code' ? 'Claude Code' : text(status.agent)}</dd></>}
            {typeof status.elapsed === 'number' && <><dt>总耗时</dt><dd>{formatElapsed(status.elapsed)}</dd></>}
            {model && <><dt>{evidence.responseModel ? '响应模型' : '日志中的模型配置'}</dt><dd>{model}</dd></>}
            {(evidence.modelStatus || Object.keys(summary).length > 0) && <>
                <dt>沙箱模型执行</dt><dd>{evidence.modelStatus || '暂无可确认的模型执行证据'}</dd>
            </>}
        </dl>
        {status.container_id != null && <details className="agent-technical-details">
            <summary>运行标识</summary><dl className="agent-report-fields"><dt>容器编号</dt><dd>{text(status.container_id)}</dd></dl>
        </details>}
    </div>;
}

const behaviorMetrics = [
    ['total_events', '记录的行为事件'], ['new_findings', '沙箱新增发现'], ['verified_count', '已验证的风险发现'],
    ['suppressed_retest_new_findings', '按误报记忆过滤的复测发现'], ['ai_mcp_pentest_promoted_findings', '历史 MCP 动态验证转入的发现'],
    ['risk_score', '风险分数'],
] as const;

export function SandboxEvidence({summary, findings, status}: {summary: Row; findings: Row[]; status: unknown}) {
    const evidence = sandboxEvidence(summary);
    const output = typeof summary.probe_output === 'string' ? summary.probe_output.trim() : '';
    const {probe_output: _rawOutput, ...technical} = summary;
    const metrics = behaviorMetrics.filter(([key]) => typeof summary[key] === 'number' &&
        (key !== 'ai_mcp_pentest_promoted_findings' || Number(summary[key]) > 0));
    return <div className="agent-report-body">
        {(metrics.length > 0 || typeof summary.duration_ms === 'number') && <dl className="agent-report-fields agent-sandbox-metrics">
            {metrics.map(([key, title]) => <div key={key}>
                <dt>{title}</dt><dd>{text(summary[key])}{key === 'risk_score' ? '' : ' 条'}</dd>
            </div>)}
            {typeof summary.duration_ms === 'number' && <div>
                <dt>容器执行耗时</dt><dd>{(summary.duration_ms / 1000).toLocaleString('zh-CN', {maximumFractionDigits: 2})} 秒</dd>
            </div>}
        </dl>}
        {evidence.skillCalls.length > 0 && <div className="agent-sandbox-calls">
            <h3>已记录的技能调用</h3>
            <ul>{evidence.skillCalls.map(call => <li key={call.name}><code>{call.name}</code> 成功调用 {call.count} 次</li>)}</ul>
        </div>}
        {findings.length > 0 ? findings.map(finding => <details className="agent-technical-details" key={idOf(finding)}>
            <summary>{displayValue('severity', finding.severity)} · {text(finding.title)}</summary><Detail value={finding}/>
        </details>) : <p className="muted">{status === 'completed'
            ? '本次没有返回沙箱风险发现。结论限于本轮实际观察到的行为。'
            : '当前暂无沙箱风险发现，运行结论以执行状态和已采集的证据为准。'}</p>}
        {evidence.modelNameWarning && <p className="muted">Claude Code 提示未识别自定义模型名称。实际模型执行情况见上方。</p>}
        {output && <details className="agent-technical-details agent-report-evidence">
            <summary>查看原始模型输出与运行日志</summary><pre>{readable(output)}</pre>
        </details>}
        {Object.keys(technical).length > 0 && <details className="agent-technical-details">
            <summary>查看技术详情与证据引用</summary><Detail value={technical}/>
        </details>}
    </div>;
}

export function AgentSandbox({base, writer, revision, after}: {base: string; writer: boolean; revision: number; after: () => void}) {
    const [show, setShow] = useState(false);
    const [tick, refresh] = useRefresh();
    const status = useRemote<Row>(base + '/sandbox/status', revision + tick);
    const behavior = useRemote<Row>(base + '/sandbox/behaviors', revision + tick);
    const summary = row(behavior.data?.summary);
    const active = ['pending', 'running'].includes(text(status.data?.status));
    return <>
        <section className="panel">
            <div className="panel-title"><h2>沙箱执行</h2><div className="actions">
                <button className="text-button" onClick={refresh}>刷新沙箱</button>
                {writer && !active && <button className="secondary" onClick={() => setShow(true)}>配置并启动沙箱</button>}
            </div></div>
            <State loading={status.loading} error={status.error}><SandboxRunStatus status={row(status.data)} summary={summary}/></State>
        </section>
        <section className="panel">
            <div className="panel-title"><h2>行为摘要与证据</h2></div>
            <State loading={behavior.loading} error={behavior.error}>
                <SandboxEvidence summary={summary} findings={items(behavior.data?.findings)} status={status.data?.status}/>
            </State>
        </section>
        {show && <Dialog title="配置沙箱验证" close={() => setShow(false)}>
            <SandboxStart base={base} after={() => {setShow(false); refresh(); after();}}/>
        </Dialog>}
    </>;
}
