import { readable } from './report-view';
import { useId, useState } from 'react';
import type { FormEvent } from 'react';
import { explain, post } from './api';
import { displayValue } from './presentation';
import { Dialog } from './ui';
import { Badge, formatDate } from './ui';
import { Detail, row, text } from './workbench';
import type { Row } from './workbench';
import { sandboxEvidence } from './agent-sandbox-evidence';

const scanModes = {
    rules_only: '静态规则检查',
    rules_and_ai: '静态规则 + 模型复核',
    ai_only: '仅模型分析',
};
const modelStatuses: Record<string, string> = {
    not_run: '未运行', completed: '已完成', completed_with_warnings: '已完成，有告警',
    timeout: '已超时', failed: '未完成',
};
const runtimeStatuses: Record<string, string> = {
    not_enabled: '未启用', not_applicable: '不适用', pending: '等待验证', running: '运行中',
    failed: '验证失败', timeout: '已超时', covered: '已验证', partial: '部分验证',
    not_covered: '缺少运行证据', unknown: '暂无记录',
};
const riskLevels = [['critical', '严重'], ['high', '高危'], ['medium', '中危'], ['low', '低危'], ['info', '信息']] as const;
const foundTitles: Record<string, string> = {
    SUPPLY_CHAIN_012: 'Node.js 动态加载模块',
    SHELL_EXEC_006: 'Shell 反引号命令替换',
    SECRET_011: '发现电子邮箱地址',
    SECRET_019: '发现 IPv4 地址',
    EXFIL_005: '直接使用 IP 地址和端口',
};

function scanModeLabel(mode: string) {
    return scanModes[mode as keyof typeof scanModes] || '沿用原审计方式';
}

export function AgentAuditSummary({ task, title = '本次审计' }: { task: Row; title?: string }) {
    const summaryId = useId();
    const status = text(task.status);
    const mode = text(task.scan_mode);
    const checklist = row(task.checklist);
    const summary = row(task.summary);
    const scanned = typeof checklist.rule_files_read === 'number' ? checklist.rule_files_read : undefined;
    const evaluated = checklist.rules_evaluated;
    const staticStatus = scanned
        ? `检查 ${scanned} 个文件${typeof evaluated === 'number' ? ' · 应用 ' + evaluated + ' 条规则' : ''}`
        : checklist.rules_executed === 0 || mode === 'ai_only' ? '未运行'
        : Number(checklist.rules_executed) > 0 ? '已运行'
        : ['pending', 'running'].includes(status) ? '等待结果' : '暂无记录';
    const modelStatus = mode === 'rules_only' ? '未启用' : modelStatuses[text(task.ai_stage_status)] || '暂无记录';
    const runtimeStatus = runtimeStatuses[text(task.runtime_coverage_status)] || (task.sandbox_enabled === false ? '未启用' : '暂无记录');
    const sandbox = sandboxEvidence(row(task.sandbox_result));
    const scope = task.effective_source_label || task.source_subdir;
    return <section className="panel agent-report-summary" aria-labelledby={summaryId}>
        <div className="panel-title">
            <h2 id={summaryId}>{title}</h2>
            <Badge value={status}/>
        </div>
        <div className="agent-report-body">
            <dl className="agent-report-stages">
                <div><dt>静态规则</dt><dd>{staticStatus}</dd></div>
                <div><dt>{mode === 'ai_only' ? '静态模型分析' : '静态模型复核'}</dt><dd>{modelStatus}</dd>
                    <small className="muted">{mode === 'rules_only' ? '本轮静态审计只使用规则检查' : mode === 'ai_only' ? '由模型分析源码和配置' : '由模型复核静态规则发现'}</small></div>
                <div><dt>沙箱运行验证</dt><dd>{runtimeStatus}</dd>
                    <small className="muted">{sandbox.modelStatus || '在隔离容器里观察实际行为'}</small></div>
            </dl>
            <dl className="agent-report-fields">
                {task.target_type != null && <><dt>对象类型</dt><dd>{displayValue('target_type', task.target_type)}</dd></>}
                <dt>审计方式</dt><dd>{scanModeLabel(mode)}</dd>
                {scope != null && <><dt>审计范围</dt><dd>{text(scope)}</dd></>}
                {task.completed_at != null && <><dt>完成时间</dt><dd>{formatDate(text(task.completed_at))}</dd></>}
            </dl>
            {typeof summary.total === 'number' && <div className="agent-report-counts">
                <strong>本次发现共 {summary.total} 条</strong>
                {riskLevels.filter(([key]) => Number(summary[key]) > 0).map(([key, title]) => <span key={key}>{title} {text(summary[key])}</span>)}
            </div>}
            {!!task.error_message && <p className="notice error" role="alert">本轮执行遇到错误，可在「日志与诊断」查看原因。</p>}
        </div>
    </section>;
}

export function AgentAuditDiagnostics({ task }: { task: Row }) {
    const userFields = new Set(['findings', 'suppressed_findings', 'scan_config', 'target', 'report_html', 'report_markdown', 'capabilities']);
    return <details className="panel agent-technical-details">
        <summary>技术详情</summary>
        <Detail value={Object.fromEntries(Object.entries(task).filter(([key]) => !userFields.has(key)))}/>
    </details>;
}

export function AgentFindingTitle({ finding }: { finding: Row }) {
    return <>{foundTitles[text(finding.rule_id)] || text(finding.title)}</>;
}

export function AgentFindingEvidence({ finding }: { finding: Row }) {
    return <>
        <dl className="agent-report-fields">
            <dt>风险级别</dt><dd><Badge value={text(finding.severity)}/></dd>
            {finding.file_path != null && <><dt>位置</dt><dd>{readable(text(finding.file_path) || '')}{finding.line_number ? ' · 第 ' + text(finding.line_number) + ' 行' : ''}</dd></>}
            {finding.rule_id != null && <><dt>规则编号</dt><dd>{text(finding.rule_id)}</dd></>}
            {finding.ai_verdict != null && <><dt>模型结论</dt><dd>{displayValue('ai_verdict', finding.ai_verdict)}</dd></>}
            {finding.fix_suggestion != null && <><dt>修复建议</dt><dd>{readable(text(finding.fix_suggestion) || '')}</dd></>}
        </dl>
        {finding.matched_text && <div className="agent-report-evidence"><h3>命中内容</h3><pre>{readable(text(finding.matched_text) || '')}</pre></div>}
        {finding.context && <div className="agent-report-evidence"><h3>源码上下文</h3><pre>{readable(text(finding.context) || '')}</pre></div>}
        <details className="agent-technical-details"><summary>原始规则与证据</summary><Detail value={finding}/></details>
    </>;
}

export function AgentRerunButton({ path, task, after }: { path: string; task: Row; after: () => void }) {
    const [open, setOpen] = useState(false);
    return <><button className="secondary" onClick={() => setOpen(true)}>重新审计</button>
        {open && <AgentRerunForm path={path} task={task} close={() => setOpen(false)} after={after}/>}
    </>;
}

function AgentRerunForm({ path, task, close, after }: { path: string; task: Row; close: () => void; after: () => void }) {
    const [mode, setMode] = useState('');
    const [execution, setExecution] = useState('rescan');
    const [exclusions, setExclusions] = useState('inherit');
    const [patterns, setPatterns] = useState('');
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);

    async function submit(event: FormEvent<HTMLFormElement>) {
        event.preventDefault();
        if (busy) return;
        setBusy(true);
        setError('');
        try {
            await post(path, {
                execution_mode: execution,
                ...(mode ? { scan_mode: mode } : {}),
                ...(exclusions === 'disabled' ? { path_excludes_enabled: false } : {}),
                ...(exclusions === 'custom' ? {
                    path_excludes_enabled: true,
                    path_exclude_patterns: patterns.split('\n').map(line => line.trim()).filter(Boolean),
                } : {}),
            });
            close();
            after();
        } catch (error) {
            setError(explain(error));
        } finally {
            setBusy(false);
        }
    }

    return <Dialog title="重新审计" close={() => { if (!busy) close(); }}>
        <form onSubmit={submit} className="agent-rerun-form">
            <p>重新检查「{text(task.target_name)}」。此前结果可在「执行历史」中查看。</p>
            {task.sandbox_enabled === true
                && <p className="muted">本轮会沿用此任务已保存的运行验证设置。</p>}
            <fieldset disabled={busy}>
                <label>审计方式<select value={mode} onChange={event => setMode(event.target.value)}>
                    <option value="">沿用本次 · {scanModeLabel(text(task.scan_mode))}</option>
                    {Object.entries(scanModes).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
                </select></label>
                <details className="agent-technical-details">
                    <summary>高级选项</summary>
                    <label>复扫方式<select value={execution} onChange={event => setExecution(event.target.value)}>
                        <option value="rescan">重新完整审计</option>
                        <option value="auto">自动选择</option>
                        <option value="retest">复核已有结果</option>
                    </select></label>
                    {task.target_source_type === 'url' && <>
                        <label>排除路径<select aria-label="排除路径" value={exclusions} onChange={event => setExclusions(event.target.value)}>
                            <option value="inherit">沿用本次设置</option>
                            <option value="disabled">关闭路径排除</option>
                            <option value="custom">自定义排除路径</option>
                        </select></label>
                        {exclusions === 'custom' && <label>排除路径模式<textarea rows={4} required value={patterns}
                            placeholder="一行一个，例如 docs/**" onChange={event => setPatterns(event.target.value)}/></label>}
                    </>}
                </details>
                {error && <p className="notice error" role="alert">{error}</p>}
                <footer className="dialog-actions">
                    <button type="button" className="secondary" onClick={close}>取消</button>
                    <button disabled={exclusions === 'custom' && !patterns.trim()}>{busy ? '正在提交…' : '开始重新审计'}</button>
                </footer>
            </fieldset>
        </form>
    </Dialog>;
}
