import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { api, explain, post } from './api';
import { Link, State, useRemote } from './ui';
import { idOf, items, text } from './workbench';
import './agent-flow.css';

const targetTypes = { skill: 'Skill', mcp: 'MCP 服务', plugin: '插件', ai_agent: '智能体' };
const materialChoices = [
    ['archive', '上传制品', '上传 Skill、MCP 服务、插件或智能体的源码归档。'],
    ['existing', '选择已有对象', '从已登记的对象中选择可静态检查的源码或制品。'],
    ['config', '导入 MCP 配置', '校验 JSON 结构与平台配置策略。'],
] as const;
type Source = typeof materialChoices[number][0] | 'url' | 'source_code';
type Project = { id: number; name: string };
type Archive = { file_path: string; filename: string };
type Inspection = { suggested_type?: string; type_evidence?: Record<string, string[]> };
type Target = { id: number; name: string; target_type: string; source_type: string; metadata_json?: { runtime?: { attached_mcp_config?: unknown } } };

function targetLabel(value: string) {
    return targetTypes[value as keyof typeof targetTypes] || value;
}

export function AuditQueued({ id }: { id: number }) {
    return <p className="notice success" role="status">审计任务 #{id} 已提交。 <Link href={'/agent-scan/' + id}>查看任务</Link></p>;
}

export function AgentAuditDrawer({ close, onSubmitted, project }: {
    close: () => void;
    onSubmitted: (id: number) => void;
    project?: Project;
}) {
    const panel = useRef<HTMLDialogElement>(null);
    const submissionLock = useRef(false);
    const [confirm, setConfirm] = useState(false);
    const [source, setSource] = useState<Source>('archive');
    const [file, setFile] = useState<File>();
    const [archive, setArchive] = useState<Archive>();
    const [inspection, setInspection] = useState<Inspection>();
    const [targetId, setTargetId] = useState('');
    const [targetType, setTargetType] = useState('');
    const [name, setName] = useState('');
    const [sourceValue, setSourceValue] = useState('');
    const [gitRef, setGitRef] = useState('');
    const [subdir, setSubdir] = useState('');
    const [config, setConfig] = useState('');
    const [validated, setValidated] = useState(false);
    const [mode, setMode] = useState<'rules_only' | 'rules_and_ai'>('rules_only');
    const [registered, setRegistered] = useState<{ payload: string; id: number }>();
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const targets = useRemote<unknown>(source === 'existing' ? '/api/agent-scan/targets' : undefined);
    const target = useRemote<Target>(source === 'existing' && targetId ? '/api/agent-scan/targets/' + targetId : undefined);
    const acceptedTarget = target.data && ['archive', 'url', 'source_code'].includes(target.data.source_type)
        && !target.data.metadata_json?.runtime?.attached_mcp_config ? target.data : undefined;
    const chosenName = acceptedTarget?.name || name.trim();
    const chosenType = acceptedTarget?.target_type || targetType;
    const hasNewTarget = !!(chosenName && chosenType && (source === 'archive' ? archive : sourceValue.trim()));
    const canContinue = source === 'config' || (source === 'existing' ? !!acceptedTarget : hasNewTarget);

    useEffect(() => {
        const dialog = panel.current;
        dialog?.showModal();
        return () => dialog?.close();
    }, []);

    useEffect(() => {
        if (confirm) panel.current?.querySelector<HTMLElement>('[data-confirm-heading]')?.focus();
    }, [confirm]);

    function choose(value: Source) {
        setSource(value);
        setError('');
        setName('');
        setTargetType('');
        setTargetId('');
        setSourceValue('');
        setGitRef('');
        setSubdir('');
        setArchive(undefined);
        setInspection(undefined);
        setFile(undefined);
        setConfig('');
        setValidated(false);
    }

    async function upload() {
        if (!file || submissionLock.current) return;
        submissionLock.current = true;
        setBusy(true);
        setError('');
        try {
            const body = new FormData();
            body.set('file', file);
            const uploaded = await api<Archive>('/api/agent-scan/upload', { method: 'POST', body });
            const checked = await post<Inspection>('/api/agent-scan/import/archive-inspect', { archive_path: uploaded.file_path });
            setArchive(uploaded);
            setInspection(checked);
            setTargetType(checked.suggested_type && Object.hasOwn(targetTypes, checked.suggested_type) ? checked.suggested_type : '');
            setName((uploaded.filename || file.name).slice(0, 240));
        } catch (error) { setError(explain(error)); }
        finally { submissionLock.current = false; setBusy(false); }
    }

    async function submit(event: FormEvent<HTMLFormElement>) {
        event.preventDefault();
        if (submissionLock.current) return;
        setError('');
        if (!confirm) {
            if (canContinue) setConfirm(true);
            return;
        }
        submissionLock.current = true;
        setBusy(true);
        try {
            if (source === 'config') {
                let parsed: unknown;
                try { parsed = JSON.parse(config); }
                catch { setError('请输入有效的 MCP 配置 JSON。'); return; }
                if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                    setError('MCP 配置必须是 JSON 对象。');
                    return;
                }
                await post('/api/agent-scan/mcp-config/validate', { config: parsed });
                setConfig('');
                setValidated(true);
                return;
            }

            let id = acceptedTarget?.id;
            if (source === 'existing' && !id) {
                setError('请选择可静态审计的对象。');
                return;
            }
            if (!id) {
                const payload = {
                    name: chosenName, target_type: chosenType, source_type: source,
                    source_value: source === 'archive' ? archive?.file_path : source === 'url' ? sourceValue.trim() : sourceValue,
                    ...(source === 'archive' ? { attached_config_mode: 'disabled' } : {}),
                    ...(source === 'url' ? { git_ref: gitRef.trim() || undefined } : {}),
                    ...(source === 'url' || source === 'archive' ? { source_subdir: subdir.trim() || undefined } : {}),
                };
                const key = JSON.stringify(payload);
                if (registered?.payload === key) id = registered.id;
                else {
                    const created = await post<Target>('/api/agent-scan/targets', payload);
                    id = created.id;
                    setRegistered({ payload: key, id });
                }
            }
            const result = await post<{ task_id: number }>('/api/agent-scan/tasks', {
                target_id: id, project_id: project?.id, scan_mode: mode,
                scan_config: { sandbox_enabled: false, static_only: true }, risk_profile_enabled: false,
            });
            onSubmitted(result.task_id);
        } catch (error) {
            setError(explain(error));
        } finally {
            submissionLock.current = false;
            setBusy(false);
        }
    }

    return <dialog ref={panel} className="agent-audit-drawer" aria-labelledby="agent-audit-title"
        onCancel={event => { event.preventDefault(); if (!submissionLock.current) close(); }}>
        <header className="agent-audit-header">
            <div><h2 id="agent-audit-title">新建审计</h2><p className="muted">{project ? '关联项目 · ' + project.name : '智能体与扩展审计'}</p></div>
            <button autoFocus type="button" aria-label="关闭新建审计" className="secondary" disabled={busy} onClick={close}>关闭</button>
        </header>
        <form onSubmit={submit}>
            <div className="agent-audit-body">
                <ol className="agent-audit-steps" aria-label="审计步骤">
                    <li aria-current={confirm ? undefined : 'step'}>选择材料</li>
                    <li aria-current={confirm ? 'step' : undefined}>{source === 'config' ? '校验配置' : '确认并提交'}</li>
                </ol>
                <fieldset disabled={busy}>
                    {confirm ? <>
                        <h3 tabIndex={-1} data-confirm-heading>{source === 'config' ? '校验 MCP 配置' : '确认审计'}</h3>
                        {source === 'config' ? <>
                            <p className="muted">仅检查配置结构和策略。服务连接状态需单独确认。</p>
                            {validated
                                ? <p className="notice success" role="status">配置校验通过。</p>
                                : <label>配置 JSON<textarea className="code-input" value={config} required rows={10} onChange={e => setConfig(e.target.value)}/></label>}
                        </> : <>
                            <dl className="agent-audit-summary">
                                <dt>审计对象</dt><dd>{chosenName}</dd>
                                <dt>对象类型</dt><dd>{targetLabel(chosenType)}</dd>
                                <dt>任务归属</dt><dd>{project?.name || '独立任务'}</dd>
                            </dl>
                            <fieldset className="scan-types">
                                <legend>审计方式</legend>
                                <label><input type="radio" name="audit-mode" checked={mode === 'rules_only'} onChange={() => setMode('rules_only')}/><span><strong>静态规则检查</strong><small>使用本地规则检查源码和配置。</small></span></label>
                                <label><input type="radio" name="audit-mode" checked={mode === 'rules_and_ai'} onChange={() => setMode('rules_and_ai')}/><span><strong>静态规则 + 模型复核</strong><small>使用已配置的模型辅助分析源码、配置和规则发现。</small></span></label>
                            </fieldset>
                        </>}
                    </> : <>
                        <fieldset className="scan-types">
                            <legend>审计材料</legend>
                            {materialChoices.map(([value, title, description]) => <label key={value}>
                                <input type="radio" name="audit-source" checked={source === value} onChange={() => choose(value)}/>
                                <span><strong>{title}</strong><small>{description}</small></span>
                            </label>)}
                        </fieldset>
                        <details open={source === 'url' || source === 'source_code'} className="agent-audit-more">
                            <summary>其他源码来源</summary>
                            <label className="checkbox"><input type="radio" name="audit-source" checked={source === 'url'} onChange={() => choose('url')}/>仓库或制品地址</label>
                            <label className="checkbox"><input type="radio" name="audit-source" checked={source === 'source_code'} onChange={() => choose('source_code')}/>粘贴源码</label>
                        </details>
                        {source === 'archive' && <>
                            <label>审计制品文件<input type="file" accept=".zip,.tar,.tar.gz,.tgz,.tar.bz2" onChange={e => {
                                setFile(e.target.files?.[0]); setArchive(undefined); setInspection(undefined); setError('');
                            }}/></label>
                            {file && !archive && <button className="secondary" type="button" onClick={upload}>{busy ? '正在识别…' : '上传并识别'}</button>}
                            {archive && <>
                                <p className="muted">{inspection?.suggested_type && targetType ? '已识别制品类型，可调整。' : '请选择本次审计聚焦的对象类型。'}</p>
                                {Object.entries(inspection?.type_evidence || {}).map(([kind, paths]) => <p className="muted agent-audit-evidence" key={kind}>{targetLabel(kind)} · {paths.join('、')}</p>)}
                            </>}
                        </>}
                        {source === 'existing' && <>
                            <State loading={targets.loading} error={targets.error}>
                                {items(targets.data).length ? <label>已登记对象<select value={targetId} onChange={e => setTargetId(e.target.value)}>
                                    <option value="">请选择</option>
                                    {items(targets.data).map(item => <option key={idOf(item)} value={idOf(item)}>{text(item.name)} · {targetLabel(text(item.target_type))}</option>)}
                                </select></label> : <p className="muted">当前没有已登记对象，可上传制品开始审计。</p>}
                            </State>
                            <State loading={target.loading} error={target.error}>
                                {target.data && !acceptedTarget && <p className="notice warning">此对象关联运行配置。请上传对应源码，或用「导入 MCP 配置」单独校验配置。</p>}
                            </State>
                        </>}
                        {source === 'url' && <>
                            <label>仓库或制品地址<input type="url" required value={sourceValue} onChange={e => setSourceValue(e.target.value)}/></label>
                            <label>Git 分支或提交<input value={gitRef} onChange={e => setGitRef(e.target.value)} placeholder="可选"/></label>
                        </>}
                        {source === 'source_code' && <label>源码内容<textarea className="code-input" required rows={8} value={sourceValue} onChange={e => setSourceValue(e.target.value)}/></label>}
                        {(archive && source === 'archive' || source === 'url' || source === 'source_code') && <>
                            <label>对象名称<input required maxLength={240} value={name} onChange={e => setName(e.target.value)}/></label>
                            <label>对象类型<select required value={targetType} onChange={e => setTargetType(e.target.value)}>
                                <option value="">请选择</option>
                                {Object.entries(targetTypes).map(([value, title]) => <option key={value} value={value}>{title}</option>)}
                            </select></label>
                            {source !== 'source_code' && <label>审计子目录<input value={subdir} onChange={e => setSubdir(e.target.value)} placeholder="留空检查全部内容"/></label>}
                        </>}
                    </>}
                </fieldset>
                {error && <p className="notice error" role="alert">{error}</p>}
            </div>
            <footer className="agent-audit-footer">
                {confirm && !validated && <button type="button" className="secondary" disabled={busy} onClick={() => { setConfirm(false); setError(''); }}>上一步</button>}
                {validated
                    ? <button type="button" onClick={close}>完成</button>
                    : <button disabled={busy || (!confirm && !canContinue)}>
                        {busy ? '正在处理…' : !confirm ? '下一步' : source === 'config' ? '校验配置' : '提交审计'}
                    </button>}
            </footer>
        </form>
    </dialog>;
}
