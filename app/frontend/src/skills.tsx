import { readable } from './report-view';
import { SkillCreateForm } from './skill-create';
import { useState } from 'react';
import { useIdentity } from './auth';
import { SkillFeedback } from './skill-feedback';
import { Heading, State, useRemote } from './ui';
import { Action, Collection, Detail, Download, idOf, ReadPanel, RequestForm, row, Tabs, text, useRefresh } from './workbench';

function SkillDetail({id,update}:{id:string;update:()=>void}) {
    const identity=useIdentity();const [revision,refresh]=useRefresh();const info=useRemote<Record<string,unknown>>(`/api/skills/${id}`,revision);
    const writer=identity.canWrite('skills') && (identity.user.role==='admin' || identity.permissions.roles.skills==='module_admin' || info.data?.created_by===identity.user.id);
    const after=()=>{refresh();update();};
    return <State loading={info.loading} error={info.error}><Detail value={info.data}/>{info.data?.on_disk ? <>{!info.data.is_bundled && <Download path={`/api/skills/${id}/download`} filename="liansec-skill.zip">下载技能</Download>}<SkillContent id={id} writer={writer} update={after}/></>:<p className="notice">当前只有技能登记信息。导入包含 SKILL.md 的技能文件后可编辑内容和下载。</p>}{writer && <><Action title="编辑技能信息" method="PUT" path={`/api/skills/${id}`} loadPath={`/api/skills/${id}`} dirtyOnly after={after}/><Action danger title="删除技能" method="DELETE" path={`/api/skills/${id}`} after={update}/></>}</State>;
}
function SkillContent({id,writer,update}:{id:string;writer:boolean;update:()=>void}) {
    const [revision,refresh]=useRefresh();const content=useRemote<Record<string,unknown>>(`/api/skills/${id}/content`,revision);
    return <section><div className="panel-title"><h3>技能内容</h3><button className="text-button" onClick={refresh}>重新读取内容</button></div><State loading={content.loading} error={content.error}>{content.data && (writer ? <><p className="subtitle">保存时检查内容版本，其他人修改后需重新读取，避免覆盖。</p><RequestForm key={String(content.data.content_hash)} title="保存技能内容" method="PUT" path={`/api/skills/${id}/content`} fields={['content']} initial={{content:content.data.content}} fixed={{expected_hash:content.data.content_hash}} after={()=>{refresh();update();}}/></>:<pre className="scan-log">{readable(String(content.data.content || ''))}</pre>)}</State></section>;
}
export function Skills() {
    const [tab,change]=useState('library');const identity=useIdentity();const [revision,refresh]=useRefresh();const writer=identity.canWrite('skills');
    return <><Heading eyebrow="SKILLS" title="技能库">管理规则、分析指引和经过审核的反馈修订。</Heading><Tabs value={tab} change={change} options={[["library","技能库"],["upload","导入技能"],["create","AI 创建"],["feedback","反馈提案"]]}/>{tab==='library' && <Collection refreshKey={revision} title="可用技能" path="/api/skills" columns={['display_name','skill_name','description','is_active']} queryKey="q" create={writer && <Action title="注册已有技能" path="/api/skills/register" after={refresh}/>} detail={(value,update)=><SkillDetail id={idOf(value)} update={update}/>}/>} {tab==='upload' && writer && <div className="detail-grid"><section className="panel"><h2>导入技能文件</h2><p className="notice">上传包含 SKILL.md 的 ZIP。同名技能会替换现有文件；请先下载当前版本，确认后再导入。</p><RequestForm title="上传技能" path="/api/skills/upload" after={refresh}/></section><section className="panel"><h2>批量导入</h2>{identity.user.role==='admin'?<><p className="notice">归档应包含多个技能目录；同名目录会被替换。导入完成后请查看安装、更新、跳过和错误明细。</p><RequestForm title="批量上传技能" path="/api/skills/batch-upload" after={refresh}/></>:<p className="muted">批量导入仅管理员可操作，请使用单个技能导入。</p>}</section></div>}{tab==='create' && <>{writer && <section className="panel"><h2>描述需求，生成技能</h2><SkillCreateForm after={refresh}/></section>}<Collection refreshKey={revision} title="创建任务" path="/api/skills/creation-tasks" columns={['id','status','created_at']} detail={(value,update)=><CreationTask id={idOf(value)} update={update}/>}/></>}{tab==='feedback' && <><p className="notice">反馈用于修订已有技能或目标误报记忆。请先选择一条实际发现并说明原因，生成提案后审阅差异；应用才会修改内容。它不会训练模型或直接改写扫描工具的内置规则。</p><SkillFeedback/></>}</>;
}

function CreationTask({id,update}:{id:string;update:()=>void}) {
    const identity=useIdentity();
    const [pollMs, setPollMs] = useState(3000);
    const [revision,refresh]=useRefresh(pollMs);const result=useRemote<Record<string,unknown>>('/api/skills/create/'+id,revision);
    const value=result.data;
    const active = !value || ['pending','running'].includes(text(value.status));
    if ((active ? 3000 : 0) !== pollMs) setPollMs(active ? 3000 : 0);
    const canCancel=identity.canWrite('skills')&&value&&['pending','running'].includes(text(value.status))&&(identity.user.role==='admin'||identity.permissions.roles.skills==='module_admin'||value.created_by===identity.user.id||value.created_by_user_id===identity.user.id);
    return <State loading={result.loading} error={result.error}><Detail value={value}/>{!!value?.error_message&&<p className="notice error" role="alert">{text(value.error_message)}</p>}{canCancel&&<Action title="取消创建" path={'/api/skills/create/'+id+'/cancel'} fields={[]} closeAfterSuccess after={()=>{refresh();update();}}/>}{value?.status==='completed'&&<p className="notice success">创建任务已完成，可返回技能库读取和编辑实际文件。</p>}</State>;
}
