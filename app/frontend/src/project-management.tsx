import { useState } from 'react';
import type { FormEvent } from 'react';
import { api, ApiError, explain } from './api';
import type { Member, Project } from './api';
import { useIdentity } from './auth';
import { Dialog } from './ui';
import { State, useRemote } from './ui';

export function ProjectManagement({ id, changed, deleted }: { id: string; changed: () => void; deleted: () => void }) {
    const identity = useIdentity();
    const manager = identity.user.role === 'admin' || identity.permissions.roles.projects === 'module_admin';
    const writable = identity.canWrite('projects');
    const members = useRemote<Member[]>(writable && !manager ? `/api/projects/${id}/members` : undefined);
    const role = members.data?.find(member => member.user_id === identity.user.id)?.role;
    const editor = writable && (manager || role === 'owner' || role === 'editor');
    const owner = writable && (manager || role === 'owner');
    const [action, setAction] = useState<'edit' | 'delete'>();
    return <>{editor && <button className="secondary" onClick={() => setAction('edit')}>修改项目</button>}{owner && <button className="danger" onClick={() => setAction('delete')}>删除项目</button>}{action && <ProjectManagementDialog key={id+action} id={id} action={action} close={() => setAction(undefined)} done={() => { setAction(undefined); if (action === 'delete') deleted(); else changed(); }}/>}</>;
}

function ProjectManagementDialog({ id, action, close, done }: { id: string; action: 'edit' | 'delete'; close: () => void; done: () => void }) {
    const result = useRemote<Project>(`/api/projects/${id}`);
    return <Dialog title={action === 'edit' ? '修改项目' : '删除项目'} close={close}><State loading={result.loading} error={result.error}>{result.data && <ProjectManagementForm project={result.data} action={action} close={close} done={done}/>}</State></Dialog>;
}

const editableFields = ['name', 'project_type', 'vendor_name', 'repo_url', 'language', 'framework'] as const;
function ProjectManagementForm({ project, action, close, done }: { project: Project; action: 'edit' | 'delete'; close: () => void; done: () => void }) {
    const [values, setValues] = useState(() => Object.fromEntries(editableFields.map(field => [field, project[field] || ''])) as Record<typeof editableFields[number], string>);
    const [confirmation, setConfirmation] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const update = (field: typeof editableFields[number], value: string) => setValues(current => ({ ...current, [field]: value }));
    async function submit(event: FormEvent) {
        event.preventDefault();
        if (busy || (action === 'delete' ? confirmation !== project.name : !values.name.trim())) return;
        setBusy(true); setError('');
        try {
            if (action === 'delete') await api(`/api/projects/${project.id}?hard_delete=true`, { method: 'DELETE' });
            else {
                const changes: Record<string, string | null> = {};
                for (const field of editableFields) {
                    if (values[field] === (project[field] || '')) continue;
                    changes[field] = values[field].trim() || null;
                }
                if (Object.keys(changes).length) await api(`/api/projects/${project.id}`, { method: 'PUT', body: JSON.stringify(changes) });
            }
            done();
        } catch (error) { setError(action === 'delete' && error instanceof ApiError && error.status === 409 ? '项目仍有正在执行或排队的任务，请先取消或等待完成，再删除。' : explain(error)); }
        finally { setBusy(false); }
    }
    return <form className="project-management-form" onSubmit={submit}><fieldset disabled={busy}>{action === 'edit' ? <><label>项目名称<input autoFocus required maxLength={200} value={values.name} onChange={event => update('name', event.target.value)}/></label><label>项目类型<select aria-label="项目类型" value={values.project_type} onChange={event => update('project_type', event.target.value)}><option value="source">源码项目</option><option value="vendor">供应商项目</option></select></label>{values.project_type === 'vendor' && <label>供应商名称<input value={values.vendor_name} onChange={event => update('vendor_name', event.target.value)}/></label>}<label>仓库地址（可选）<input type="url" value={values.repo_url} onChange={event => update('repo_url', event.target.value)}/></label><label>主要语言（可选）<input value={values.language} onChange={event => update('language', event.target.value)}/></label><label>框架（可选）<input value={values.framework} onChange={event => update('framework', event.target.value)}/></label></> : <><p className="notice error">将永久删除项目「{project.name}」及其关联扫描、发现、报告等数据，并按现有规则清理项目工作区。此操作无法撤销。</p><p className="muted">若项目有正在执行或排队的任务，请先取消或等待完成，再删除。</p><label>输入项目名称确认删除<input autoFocus autoComplete="off" value={confirmation} onChange={event => setConfirmation(event.target.value)}/></label></>}{error && <p className="notice error" role="alert">{error}</p>}<footer className="dialog-actions"><button type="button" className="secondary" onClick={close}>取消</button><button className={action === 'delete' ? 'danger' : undefined} disabled={action === 'delete' ? confirmation !== project.name : !values.name.trim()}>{busy ? '正在处理…' : action === 'delete' ? '确认删除' : '保存修改'}</button></footer></fieldset></form>;
}
