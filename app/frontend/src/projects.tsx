import { useUIVersion } from './ui-version';
import { ProjectAssets } from './assets';
import { ProjectManagement } from './project-management';
import { Batches } from './batch';
import { AgentAuditDrawer, AuditQueued } from './agent-flow';
import { LatestProjectReports } from './latest-project-reports';
import { useState } from 'react';
import type { FormEvent } from 'react';
import { api, explain, post } from './api';
import type { Member, Page, Project, Scan } from './api';
import { useIdentity } from './auth';
import { Dialog, formatDate, Heading, Link, navigate, State, useRemote } from './ui';
export { Dialog };
export function Projects() {
    const [version] = useUIVersion();
    const modern = version === 'v2';
    const identity = useIdentity();
    const [revision, refresh] = useState(0);
    const data = useRemote<Project[]>('/api/projects', revision);
    const [search, setSearch] = useState('');
    const [creating, setCreating] = useState(false);
    const [showBatches, setShowBatches] = useState(false);
    const canCreate = identity.user.role === 'admin' || !identity.permissions.restricted || identity.permissions.roles.projects === 'module_admin';
    const items = data.data?.filter(project => project.name.toLocaleLowerCase().includes(search.toLocaleLowerCase())) || [];
    const update = () => refresh(value=>value+1);
    return <>
        <Heading eyebrow="PROJECTS" title={modern&&showBatches?'项目批量管理':'项目'} actions={<>
            {modern&&!showBatches&&identity.can('groups')&&<Link className="button secondary" href="/groups">项目组</Link>}
            {modern&&<button className="secondary" onClick={()=>setShowBatches(value=>!value)}>{showBatches?'返回项目列表':'批量管理'}</button>}
            {!modern&&<button className="secondary" onClick={update}>刷新</button>}
            {canCreate&&<button onClick={()=>setCreating(true)}>{modern?'创建项目':'＋ 创建项目'}</button>}
        </>}>{!modern?'管理代码资产，在同一个项目中积累扫描、发现与验证证据。':undefined}</Heading>
        {(!modern||!showBatches)&&<section className="panel project-directory">
            <div className="panel-toolbar">
                <div><strong>可见项目</strong>{data.data&&<span className="muted">{items.length} 个项目</span>}</div>
                <label className="search-label"><span className="sr-only">搜索项目</span><input placeholder="搜索项目名称…" value={search} onChange={e=>setSearch(e.target.value)}/></label>
            </div>
            <State loading={data.loading} error={data.error}>
                {items.length ? <div className={modern?'project-rows':'project-grid'}>
                    {items.map(project=><article className="project-card" key={project.id} aria-label={project.name}>
                        <Link className="project-card-content" href={`/projects/${project.id}`}>
                            <span className="project-icon">{project.name.slice(0,1).toUpperCase()}</span>
                            <div><h2>{project.name}</h2><p>{[project.language,project.framework].filter(Boolean).join(' · ')||'尚未标注技术栈'}</p></div>
                            <footer><span>{project.project_type==='vendor'?'供应商项目':'源码项目'}</span><span>{project.member_count??0} 位成员 <b aria-hidden="true">›</b></span></footer>
                        </Link>
                        {!modern&&<div className="project-card-actions"><ProjectManagement id={String(project.id)} changed={update} deleted={update}/></div>}
                    </article>)}
                </div>:<div className="state"><h3>{search?'没有找到匹配项目':'还没有可见项目'}</h3><p>{search?'尝试其他名称或清除筛选。':canCreate?'创建项目后可以上传源码或连接仓库。':'请联系项目管理员添加你的访问权限。'}</p></div>}
            </State>
        </section>}
        {(!modern||showBatches)&&<Batches canImport={canCreate} changed={update}/>}
        {creating&&<CreateProject close={()=>setCreating(false)} created={project=>{setCreating(false);navigate(`/projects/${project.id}`);}}/>}
    </>;
}
function CreateProject({ close, created }: {
    close: () => void;
    created: (project: Project) => void;
}) {
    const [name, setName] = useState('');
    const [repo, setRepo] = useState('');
    const [language, setLanguage] = useState('');
    const [projectType,setProjectType]=useState('source');
    const [vendor,setVendor]=useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string>();
    async function submit(event: FormEvent) { event.preventDefault(); setBusy(true); setError(undefined); try {
        created(await post<Project>('/api/projects', { name: name.trim(), project_type: projectType, vendor_name: projectType==='vendor'?vendor || null:null, repo_url: repo || null, language: language || null }));
    }
    catch (error) {
        setError(explain(error));
    }
    finally {
        setBusy(false);
    } }
    return <Dialog title="创建项目" close={close}><form onSubmit={submit}><label>项目名称<input autoFocus required maxLength={200} value={name} onChange={e => setName(e.target.value)}/></label><label>项目类型<select aria-label="项目类型" value={projectType} onChange={e=>setProjectType(e.target.value)}><option value="source">源码项目</option><option value="vendor">供应商项目</option></select></label>{projectType==='vendor' && <label>供应商名称<input value={vendor} onChange={e=>setVendor(e.target.value)}/></label>}<label>仓库地址（可选）<input type="url" placeholder="https://…" value={repo} onChange={e => setRepo(e.target.value)}/></label><label>主要语言（可选）<input placeholder="例如 Python" value={language} onChange={e => setLanguage(e.target.value)}/></label>{error && <div className="notice error" role="alert">{error}</div>}<footer className="dialog-actions"><button type="button" className="secondary" disabled={busy} onClick={close}>取消</button><button disabled={busy || !name.trim()}>{busy ? '正在创建…' : '创建项目'}</button></footer></form></Dialog>;
}
export function ProjectDetail({ id }: {
    id: string;
}) {
    const [version] = useUIVersion();
    const identity = useIdentity();
    const [revision, refresh] = useState(0);
    const result = useRemote<Project>(`/api/projects/${id}`, revision);
    const members = useRemote<Member[]>(result.data ? `/api/projects/${id}/members` : undefined);
    const [uploadError, setUploadError] = useState<string>();
    const [busy, setBusy] = useState(false);
    const [notice, setNotice] = useState('');
    const [scanning, setScanning] = useState(false);
    const [auditQueued, setAuditQueued] = useState<number>();
    const [uploading, setUploading] = useState(false);
    const [managing, setManaging] = useState(false);
    const modern = version === 'v2';
    const editor = identity.canWrite('projects') && (identity.user.role === 'admin' || identity.permissions.roles.projects === 'module_admin' || members.data?.some(m => m.user_id === identity.user.id && ['owner', 'editor'].includes(m.role)));
    const owner = !!(identity.canWrite('projects') && (identity.user.role === 'admin' ||
        identity.permissions.roles.projects === 'module_admin' ||
        members.data?.some(m => m.user_id === identity.user.id && m.role === 'owner')));
    async function upload(event: FormEvent<HTMLFormElement>) { event.preventDefault(); const form = event.currentTarget; const payload = new FormData(form); const file = payload.get('file'); if (!(file instanceof File) || !file.size)
        return; setBusy(true); setUploadError(undefined); setNotice(''); try {
        await api(`/api/projects/${id}/upload-source`, { method: 'POST', body: payload });
        setNotice('源码已上传，项目工作区已更新。');
        form.reset();
        setUploading(false);
        refresh(revision + 1);
    }
    catch (error) {
        setUploadError(explain(error));
    }
    finally {
        setBusy(false);
    } }
    const project = result.data;
    const management = <ProjectManagement id={id} changed={()=>{setManaging(false);refresh(value=>value+1);}} deleted={()=>navigate('/projects')}/>;
    const uploadForm = <form onSubmit={upload}>
        <p className="subtitle">支持 ZIP、TAR.GZ 和 TGZ 源码包，以及 JAR、WAR、EAR、WHL 制品。</p>
        <label>选择文件<input required name="file" type="file" accept=".zip,.tar.gz,.tgz,.jar,.war,.ear,.whl" disabled={busy}/></label>
        <button disabled={busy}>{busy?'正在上传并处理…':'上传至项目'}</button>
        {uploadError&&<p className="notice error" role="alert">{uploadError}</p>}
    </form>;
    return <>
        <Link className="breadcrumb" href="/projects">← 全部项目</Link>
        <Heading eyebrow="PROJECT WORKSPACE" title={project?.name||'项目详情'} actions={project&&<>
            {identity.can('vuln_tests')&&<>
                <Link className="button secondary" href={`/pentest?project=${id}`}>渗透测试 ↗</Link>
                <Link className="button secondary" href={`/projects/${id}/pentest-evidence`}>漏洞证据与对照</Link>
            </>}
            {modern?(editor&&<button className="secondary" onClick={()=>setManaging(true)}>项目操作</button>):management}
            {editor&&(identity.canWrite('scans')||identity.canWrite('agent_scan'))&&<button onClick={()=>setScanning(true)}>运行扫描</button>}
        </>}/>
        {notice&&<p className="notice success" role="status">{notice}</p>}
        {auditQueued&&<AuditQueued id={auditQueued}/>}
        <State loading={result.loading} error={result.error}>{project&&<>
            <div className={modern?'project-summary':'detail-grid'}>
                <section className="panel">
                    <div className="panel-title"><h2>项目源码</h2>{modern&&editor?<button className="secondary" onClick={()=>{setUploadError(undefined);setUploading(true);}}>{project.local_path?'替换源码':'上传源码'}</button>:<span className="tag">{project.project_type==='vendor'?'供应商':'源码'}</span>}</div>
                    <dl>
                        {project.project_type==='vendor'&&<><dt>供应商</dt><dd>{project.vendor_name||'未填写'}</dd></>}
                        <dt>代码工作区</dt><dd>{project.local_path?'已有本地工作区':'尚未上传源码'}</dd>
                        <dt>技术栈</dt><dd>{[project.language,project.framework].filter(Boolean).join(' · ')||'未设置'}</dd>
                        <dt>代码仓库</dt><dd>{project.repo_url||'未连接仓库'}</dd>
                        <dt>创建时间</dt><dd>{formatDate(project.created_at)}</dd>
                    </dl>
                </section>
                {!modern&&<section className="panel"><div className="panel-title"><h2>上传源码</h2></div>{editor?uploadForm:<p className="subtitle">上传需要此项目的编辑权限。{members.error?'成员权限信息暂时无法读取。':''}</p>}</section>}
            </div>
            {identity.can('scans')&&<LatestProjectReports key={id} id={id}/>}
            <ProjectAssets key={id} id={id} editor={!!editor} owner={owner}/>
        </>}</State>
        {modern&&uploading&&editor&&<Dialog title={project?.local_path?'替换源码':'上传源码'} close={()=>{if(!busy)setUploading(false);}}>{uploadForm}</Dialog>}
        {modern&&managing&&editor&&<Dialog title="项目操作" close={()=>setManaging(false)}><div className="actions">{management}</div></Dialog>}
        {scanning&&project&&<StartScan project={project} close={()=>setScanning(false)} onAudit={id=>{setAuditQueued(id);setScanning(false);}}/>}
    </>;
}
const IAC_TOOLS = [
    ['trivy', 'Trivy（容器与通用 IaC）'],
    ['checkov', 'Checkov（Terraform / K8s / CloudFormation）'],
    ['kubesec', 'Kubesec（Kubernetes 安全评分）'],
    ['tflint', 'TFLint（Terraform 静态检查）'],
] as const;

type SkillOption = { skill_name?: string; name?: string; display_name?: string; purpose?: string; purposes?: string[] };

function StartScan({project,close,onAudit}:{project:Project;close:()=>void;onAudit:(id:number)=>void}) {
    const identity = useIdentity();
    const canScan = identity.canWrite('scans');
    const canAudit = identity.canWrite('agent_scan');

    const [openAgent, setOpenAgent] = useState(false);
    const [enableSca, setEnableSca] = useState(false);
    const [enableScaDenoise, setEnableScaDenoise] = useState(true);
    const [enableSast, setEnableSast] = useState(true);
    const [enableIac, setEnableIac] = useState(false);
    const [enableIacAi, setEnableIacAi] = useState(false);

    const [showAdvanced, setShowAdvanced] = useState(false);
    const [scanMode, setScanMode] = useState<'full'|'file'|'diff'|'pr'>('full');
    const [targetFilesText, setTargetFilesText] = useState('');
    const [branch, setBranch] = useState('');
    const [baseBranch, setBaseBranch] = useState('');
    const [skillOverride, setSkillOverride] = useState('');
    const [enabledIacTools, setEnabledIacTools] = useState<string[]>(IAC_TOOLS.map(([k])=>k));
    const [iacSubPath, setIacSubPath] = useState('');

    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string>();

    const hasSource = !!(project.local_path || project.repo_url);
    const hasRepo = !!project.repo_url;
    const anyCodeSelected = enableSca || enableSast || enableIac;
    const needsAi = enableSast || (enableSca && enableScaDenoise) || (enableIac && enableIacAi);

    const isAdmin = identity.user.role === 'admin';
    const aiStatus = useRemote<{
        mode?: string;
        external_enabled?: boolean;
        channels?: Record<string, {channel?:string; model?:string; configured?:boolean; ready?:boolean}>;
    }>(
        canScan && isAdmin && needsAi ? '/api/system/ai/channels' : undefined,
    );
    const activeScans = useRemote<Page<Scan>>(
        canScan ? `/api/scans?project_id=${project.id}&status=running&page_size=5&compact=true` : undefined,
    );
    const skillsData = useRemote<{items?:SkillOption[]}|SkillOption[]>(
        canScan && showAdvanced && enableSast ? '/api/skills?page_size=100' : undefined,
    );

    if (openAgent && canAudit) {
        return <AgentAuditDrawer project={project} close={close} onSubmitted={onAudit}/>;
    }

    const aiChannels = aiStatus.data?.channels;
    const sastChannel = aiChannels && typeof aiChannels === 'object' && !Array.isArray(aiChannels)
        ? (aiChannels.source || Object.values(aiChannels)[0])
        : Array.isArray(aiChannels) ? aiChannels[0] : undefined;
    const aiDisabled = !!(aiStatus.data && (
        aiStatus.data.mode !== 'external'
        || aiStatus.data.external_enabled === false
        || (sastChannel && sastChannel.ready === false)
    ));
    const runningCount = activeScans.data?.total ?? 0;

    const rawSkills: SkillOption[] = Array.isArray(skillsData.data)
        ? skillsData.data
        : Array.isArray(skillsData.data?.items) ? skillsData.data.items : [];
    const sastSkills = rawSkills.filter(s => {
        const name = s.skill_name || s.name;
        if (!name) return false;
        const purposes = Array.isArray(s.purposes) ? s.purposes : s.purpose ? [s.purpose] : [];
        return !purposes.length || purposes.some(p => /sast|audit|code|security/i.test(p));
    });

    const hasAdvancedControls = hasRepo || enableSast || enableIac;

    function toggleIacTool(tool: string, checked: boolean) {
        setEnabledIacTools(prev => checked ? Array.from(new Set([...prev, tool])) : prev.filter(item => item !== tool));
    }

    async function submit(event: FormEvent) {
        event.preventDefault();
        if (!anyCodeSelected || !hasSource) return;

        const targetFiles = enableSast && scanMode === 'file'
            ? targetFilesText.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
            : [];
        if (enableSast && scanMode === 'file' && !targetFiles.length) {
            setError('指定文件模式需要至少填写一个相对项目根目录的文件路径。');
            return;
        }
        if (enableIac && !enabledIacTools.length) {
            setError('启用容器与 IaC 检查时，请至少保留一个检查工具。');
            return;
        }

        const effectiveMode = enableSast ? scanMode : (enableSca && !enableIac ? 'sca' : 'full');
        const disabledIacTools = enableIac
            ? IAC_TOOLS.map(([k]) => k).filter(k => !enabledIacTools.includes(k))
            : [];
        const trimmedIacPath = iacSubPath.trim().replace(/^\/+/, '');

        const payload: Record<string, unknown> = {
            project_name: project.name,
            enable_sast: enableSast,
            enable_sca: enableSca,
            enable_sca_denoise: enableSca ? enableScaDenoise : false,
            enable_container_iac: enableIac,
            enable_container_iac_ai: enableIac ? enableIacAi : false,
            container_iac_skill_mode: enableIac && enableIacAi ? 'auto_append' : 'disabled',
            scan_mode: effectiveMode,
        };
        if (hasRepo && branch.trim()) payload.branch = branch.trim();
        if (enableSast && (scanMode === 'diff' || scanMode === 'pr') && baseBranch.trim()) {
            payload.base_branch = baseBranch.trim();
        }
        if (enableSast && scanMode === 'file') {
            payload.target_files = targetFiles;
        }
        if (enableSast && skillOverride.trim()) {
            payload.skill_override = skillOverride.trim();
        }
        if (enableIac && disabledIacTools.length) {
            payload.container_iac_disabled_tools = disabledIacTools;
        }
        if (enableIac && trimmedIacPath) {
            payload.container_iac_target = { target_type: 'path', path: trimmedIacPath };
        }

        setBusy(true);
        setError(undefined);
        try {
            const res = await post<{task_id?:number; task_ids?:Record<string,number>}>('/api/scans', payload);
            window.dispatchEvent(new Event('scans-updated'));
            const nextId = res.task_id ?? (res.task_ids ? Object.values(res.task_ids)[0] : undefined);
            close();
            if (nextId) navigate(`/scans/${nextId}`);
        } catch (err) {
            setError(explain(err));
        } finally {
            setBusy(false);
        }
    }

    return <Dialog title="运行安全扫描" close={close}>
        <p className="subtitle">扫描结果关联到项目「{project.name}」。通常只需勾选分析类型后直接提交，无需额外配置。</p>
        {canScan && <form className="scan-launch-form" onSubmit={submit}>
            {!hasSource && <p className="notice warning" role="alert">该项目尚未上传源码且未连接代码仓库，请先在项目页上传源码或绑定仓库后再启动扫描。</p>}
            {runningCount > 0 && <p className="notice">当前项目已有 {runningCount} 个扫描任务正在运行中，新提交的任务将自动并发或排队执行。</p>}

            <fieldset className="scan-types">
                <legend>代码安全分析（可单选或多选组合）</legend>

                <div className={`scan-module-card ${enableSast ? 'selected' : ''}`}>
                    <label>
                        <input type="checkbox" checked={enableSast} onChange={e => setEnableSast(e.target.checked)}/>
                        <span>
                            <strong>源码审计（SAST）</strong>
                            <small>Semgrep 静态预扫 + 架构画像 + AI 并发源码审计与蓝方独立复核。</small>
                        </span>
                    </label>
                </div>

                <div className={`scan-module-card ${enableSca ? 'selected' : ''}`}>
                    <label>
                        <input type="checkbox" checked={enableSca} onChange={e => setEnableSca(e.target.checked)}/>
                        <span>
                            <strong>软件供应链（SCA）</strong>
                            <small>生成 SBOM 依赖清单与依赖图，结合 AST 调用点与 CVSS/EPSS/KEV 匹配组件漏洞。</small>
                        </span>
                    </label>
                    {enableSca && <div className="scan-module-sub">
                        <label className="checkbox">
                            <input type="checkbox" checked={enableScaDenoise} onChange={e => setEnableScaDenoise(e.target.checked)}/>
                            <span>启用 SCA AI 降噪（推荐，结合暴露面与调用可达性智能分级）</span>
                        </label>
                    </div>}
                </div>

                <div className={`scan-module-card ${enableIac ? 'selected' : ''}`}>
                    <label>
                        <input type="checkbox" checked={enableIac} onChange={e => setEnableIac(e.target.checked)}/>
                        <span>
                            <strong>容器与基础设施（IaC）</strong>
                            <small>使用本地 Trivy / Checkov / Kubesec / TFLint 检查 Dockerfile、K8s 与 Terraform 配置。</small>
                        </span>
                    </label>
                    {enableIac && <div className="scan-module-sub">
                        <label className="checkbox">
                            <input type="checkbox" checked={enableIacAi} onChange={e => setEnableIacAi(e.target.checked)}/>
                            <span>启用 IaC AI 深度分析（默认关闭，仅运行本地静态规则）</span>
                        </label>
                    </div>}
                </div>
            </fieldset>

            {enableSast && enableSca && <p className="notice">同时勾选 SAST 与 SCA 时将自动拆分为 2 个并行任务执行，两边均内置离线上下文兜底，互不阻塞。</p>}
            {needsAi && aiDisabled && <p className="notice warning" role="alert">当前外部 AI 模型未启用，{enableSast ? '源码审计将无法执行' : 'AI 降噪/分析将被跳过'}。请先前往 <Link href="/settings">模型配置</Link> 开启。</p>}
            {needsAi && !aiDisabled && sastChannel?.model && <p className="muted scan-model-hint">已检测到可用外部模型：<code>{sastChannel.model}</code></p>}

            {anyCodeSelected && hasAdvancedControls && <div className="scan-advanced-box">
                <button type="button" className="text-button scan-advanced-toggle" aria-expanded={showAdvanced} onClick={() => setShowAdvanced(v => !v)}>
                    {showAdvanced ? '▾ 收起高级选项' : '▸ 高级选项（可选，默认全量扫描）'}
                </button>
                {showAdvanced && <div className="scan-advanced-fields">
                    {hasRepo && <label>
                        Git 分支（可选）
                        <input value={branch} onChange={e => setBranch(e.target.value)} placeholder="留空则使用仓库默认分支"/>
                    </label>}

                    {enableSast && <>
                        <label>
                            源码审计范围
                            <select value={scanMode} onChange={e => setScanMode(e.target.value as 'full'|'file'|'diff'|'pr')}>
                                <option value="full">全量源码审计（推荐）</option>
                                <option value="file">仅审计指定文件</option>
                                {hasRepo && <option value="diff">仅审计变更差异（diff）</option>}
                                {hasRepo && <option value="pr">合并请求变更审计（PR）</option>}
                            </select>
                        </label>
                        {scanMode === 'file' && <label>
                            目标文件路径（每行一个，相对项目根目录）
                            <textarea rows={4} className="code-input" value={targetFilesText} onChange={e => setTargetFilesText(e.target.value)} placeholder={"src/main/java/com/example/Controller.java\nsrc/api/auth.py"}/>
                        </label>}
                        {(scanMode === 'diff' || scanMode === 'pr') && <label>
                            基线分支（可选）
                            <input value={baseBranch} onChange={e => setBaseBranch(e.target.value)} placeholder="例如 main"/>
                        </label>}
                        <label>
                            指定审计技能（可选）
                            {sastSkills.length > 0 ? <select value={skillOverride} onChange={e => setSkillOverride(e.target.value)}>
                                <option value="">自动匹配项目适用技能（默认）</option>
                                {sastSkills.map(s => {
                                    const val = s.skill_name || s.name || '';
                                    return <option key={val} value={val}>{s.display_name ? `${s.display_name} (${val})` : val}</option>;
                                })}
                            </select> : <input value={skillOverride} onChange={e => setSkillOverride(e.target.value)} placeholder="留空则按项目语言自动匹配"/>}
                        </label>
                    </>}

                    {enableIac && <>
                        <div className="scan-iac-tools">
                            <span className="scan-field-label">启用的 IaC 检查工具</span>
                            <div className="scan-iac-tool-list">
                                {IAC_TOOLS.map(([key, title]) => <label key={key} className="checkbox">
                                    <input type="checkbox" checked={enabledIacTools.includes(key)} onChange={e => toggleIacTool(key, e.target.checked)}/>
                                    <span>{title}</span>
                                </label>)}
                            </div>
                        </div>
                        <label>
                            限定扫描子路径（可选）
                            <input value={iacSubPath} onChange={e => setIacSubPath(e.target.value)} placeholder="留空扫描整个仓库，例如 deploy/k8s"/>
                        </label>
                    </>}
                </div>}
            </div>}

            {error && <p className="notice error" role="alert">{error}</p>}

            <footer className="dialog-actions">
                <button type="button" className="secondary" disabled={busy} onClick={close}>取消</button>
                <button disabled={busy || !anyCodeSelected || !hasSource || (enableSast && !!aiDisabled)}>
                    {busy ? '正在提交…' : enableSast && enableSca ? '提交并发扫描任务' : '提交扫描任务'}
                </button>
            </footer>
        </form>}

        {canAudit && <div className="scan-agent-divider">
            <div>
                <strong>需要审计 AI 技能、MCP 服务或智能体扩展？</strong>
                <small className="muted">智能体与扩展审计使用独立专用配置流程，结果同样关联至本项目。</small>
            </div>
            <button type="button" className="secondary" onClick={() => setOpenAgent(true)}>智能体与扩展审计 ›</button>
        </div>}
    </Dialog>;
}
