import { useUIVersion } from './ui-version';
import { ProjectManagement } from './project-management';
import { Batches } from './batch';
import { RequestForm } from './workbench';
import { AgentAuditDrawer, AuditQueued } from './agent-flow';
import { LatestProjectReports } from './latest-project-reports';
import { useState } from 'react';
import type { FormEvent } from 'react';
import { api, explain, post } from './api';
import type { Member, Project } from './api';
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
            {identity.can('vuln_tests')&&<Link href={`/projects/${id}/pentest-evidence`}>漏洞证据与对照</Link>}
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
        </>}</State>
        {modern&&uploading&&editor&&<Dialog title={project?.local_path?'替换源码':'上传源码'} close={()=>{if(!busy)setUploading(false);}}>{uploadForm}</Dialog>}
        {modern&&managing&&editor&&<Dialog title="项目操作" close={()=>setManaging(false)}><div className="actions">{management}</div></Dialog>}
        {scanning&&project&&<StartScan project={project} close={()=>setScanning(false)} onAudit={id=>{setAuditQueued(id);setScanning(false);}}/>}
    </>;
}
function StartScan({project,close,onAudit}:{project:Project;close:()=>void;onAudit:(id:number)=>void}) {
    const [version] = useUIVersion();
    const identity = useIdentity();
    const canScan = identity.canWrite('scans');
    const canAudit = identity.canWrite('agent_scan');
    const [kind, setKind] = useState(version==='v1'&&canScan?'sca':'');
    const [advanced, setAdvanced] = useState(false);
    const types = [...(canScan?[
        ['sca','软件供应链','识别依赖漏洞，生成依赖清单（SBOM）。'],
        ['iac','容器与 IaC','检查容器镜像和基础设施配置。'],
        ['sast','源码审计','分析代码中的安全问题，需要已启用的模型。'],
    ]:[]), ...(canAudit?[['agent','智能体与扩展审计','审计技能、MCP 服务、插件或智能体，结果关联本项目。']]:[])];
    const initial = {project_name:project.name, enable_sast:kind==='sast', enable_sca:kind==='sca',  enable_container_iac:kind==='iac', enable_container_iac_ai:false, container_iac_skill_mode:'disabled', scan_mode:kind==='sca'?'sca':'full'};
    if (kind === 'agent' && canAudit) return <AgentAuditDrawer project={project} close={close} onSubmitted={onAudit}/>;
    return <Dialog title="运行安全扫描" close={close}>
        <p className="subtitle">扫描结果关联到项目「{project.name}」。</p>
        {version==='v2'?<fieldset className="scan-types"><legend>分析类型</legend>{types.map(([value,label,description])=><label key={value}>
            <input type="radio" name="scan-type" value={value} checked={kind===value} onChange={()=>setKind(value)}/>
            <span><strong>{label}</strong><small>{description}</small></span>
        </label>)}</fieldset>:<label>分析类型<select aria-label="分析类型" value={kind} onChange={e=>setKind(e.target.value)}>{!kind&&<option value="">请选择</option>}{types.map(([value,title])=><option key={value} value={value}>{title}</option>)}</select></label>}
        {kind&&<>
            <p className="notice">{kind==='sca'?'生成 SBOM 后匹配依赖漏洞；对高危及以上结果，后台自动尝试 AI 降噪。':kind==='iac'?'运行本地容器和基础设施配置检查，默认关闭 AI 复核。':'源码审计需要已启用的真实模型配置。提交成功只代表进入队列，请查看最终执行状态。'}</p>
            {kind!=='sca'&&<label className="checkbox"><input type="checkbox" checked={advanced} onChange={e=>setAdvanced(e.target.checked)}/>高级扫描选项</label>}
            <RequestForm key={kind+advanced} title="提交扫描任务" path="/api/scans" initial={initial} fixed={advanced?undefined:initial} fields={kind==='sca'?['branch']:advanced?undefined:['branch']} after={value=>{if(value.task_id)navigate(`/scans/${value.task_id}`);}}/>
        </>}
    </Dialog>;
}
