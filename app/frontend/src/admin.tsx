import { SystemParameters } from './system-parameters';
import { DeploymentStatus } from './deployment-status';
import { ExportRecords, FailureRecords } from './admin-records';
import { BountyRuleLibrary } from './bounty-rules';
import { ConfigurationSettings } from './configuration';
import { useState } from 'react';
import type { FormEvent } from 'react';
import { api, explain } from './api';
import { useIdentity } from './auth';
import { Heading, State, useDebouncedValue, useRemote } from './ui';
import { Action, Collection, Detail, idOf, items, Tabs, text, useRefresh } from './workbench';
import type { Row } from './workbench';
import { useContracts } from './contracts-loader';

export function Settings() {
    return <ConfigurationSettings parameters={<SystemParameters/>}/>;
}
const moduleNames:Record<string,string>={ai_assistant:'AI 助手',dashboard:'总览',projects:'项目',groups:'项目组',scans:'扫描',agent_scan:'智能体审计',skills:'技能库',reports:'报告',src_reports:'SRC 报告',vuln_tests:'渗透测试',api_guide:'接口指南'};
function PermissionEditor({value={},after}:{value?:Row;after:()=>void}) {
    const [name,setName]=useState(String(value.name??''));const [description,setDescription]=useState(String(value.description??''));
    const [assignments,setAssignments]=useState<Record<string,string>>(Object.fromEntries(items(value.modules).map(m=>[text(m.module_key),text(m.role)])));
    const [members,setMembers]=useState<number[]>(items(value.members).map(m=>Number(m.user_id)));const users=useRemote<unknown>('/api/users');
    const [busy,setBusy]=useState(false);const [error,setError]=useState('');const [notice,setNotice]=useState('');
    async function submit(event:FormEvent){event.preventDefault();setBusy(true);setError('');setNotice('');try{await api(value.id?`/api/modules/permission-groups/${value.id}`:'/api/modules/permission-groups',{method:value.id?'PUT':'POST',body:JSON.stringify({name,description,modules:Object.entries(assignments).filter(([,role])=>role).map(([module_key,role])=>({module_key,role})),member_user_ids:members})});setNotice('权限组已保存');after();}catch(e){setError(explain(e));}finally{setBusy(false);}}
    return <form onSubmit={submit}><label>权限组名称<input required value={name} onChange={e=>setName(e.target.value)}/></label><label>说明<textarea value={description} onChange={e=>setDescription(e.target.value)}/></label><div className="permissions-grid">{Object.entries(moduleNames).map(([key,title])=><label key={key}>{title}<select aria-label={title} value={assignments[key]||''} onChange={e=>setAssignments(prev=>({...prev,[key]:e.target.value}))}><option value="">不授予权限</option><option value="module_viewer">只读</option><option value="module_user">使用</option><option value="module_admin">模块管理</option></select></label>)}</div><fieldset><legend>成员</legend><State loading={users.loading} error={users.error}>{items(users.data).map(user=><label className="checkbox" key={idOf(user)}><input type="checkbox" checked={members.includes(Number(user.id))} onChange={e=>setMembers(prev=>e.target.checked?[...prev,Number(user.id)]:prev.filter(id=>id!==Number(user.id)))}/>{text(user.username)}</label>)}</State></fieldset>{error&&<p className="notice error" role="alert">{error}</p>}{notice&&<p className="notice success" role="status">{notice}</p>}<button disabled={busy}>{busy?'正在保存…':'保存权限组'}</button></form>;
}
export function Users() {
    const [tab,change]=useState('users');const [revision,refresh]=useRefresh();
    return <><Heading eyebrow="ACCESS MANAGEMENT" title="用户与权限">管理账号状态、角色和模块权限组。账号角色、模块权限与项目成员权限共同决定可执行的操作；用户名中的 viewer 不代表实际只读权限。</Heading><Tabs value={tab} change={change} options={[["users","用户"],["groups","模块权限组"],["new-group","新建权限组"]]}/>{tab==='users' && <Collection refreshKey={revision} title="用户" path="/api/users" columns={['username','role','is_active','created_at']} create={<Action title="新建用户" path="/api/users" initial={{role:'viewer'}} after={refresh}/>} detail={(value,update)=><><Detail value={value}/><Action title="编辑用户" method="PUT" path={`/api/users/${idOf(value)}`} initial={{role:value.role,is_active:value.is_active}} dirtyOnly after={update}/></>}/>} {tab==='groups' && <Collection refreshKey={revision} title="模块权限组" path="/api/modules/permission-groups" columns={['name','description','updated_at']} detail={(value,update)=><><PermissionEditor value={value} after={update}/><Action danger title="删除权限组" method="DELETE" path={`/api/modules/permission-groups/${idOf(value)}`} after={update}/></>}/>} {tab==='new-group' && <section className="panel"><PermissionEditor after={()=>{refresh();change('groups');}}/></section>}</>;
}
export function ApiKeys() {
    const identity=useIdentity();const [tab,change]=useState('personal');const [revision,refresh]=useRefresh();const base=tab==='global'?'/api/settings/api-keys':'/api/users/me/api-keys';
    return <><Heading eyebrow="API ACCESS" title="接口密钥">完整密钥仅在创建后显示，请妥善保存并按需撤销。</Heading><Tabs value={tab} change={change} options={identity.user.role==='admin'?[["personal","个人密钥"],["global","全局密钥"]]:[["personal","个人密钥"]]}/><Collection key={tab} refreshKey={revision} title={tab==='global'?'全局密钥':'个人密钥'} path={base} columns={['name','key_prefix','is_active','expires_at','created_at']} create={<Action title="创建密钥" path={base} after={refresh}/>} detail={(value,update)=><><Detail value={value}/><Action danger title="撤销密钥" method="DELETE" path={base+'/'+idOf(value)} after={update}/></>}/></>;
}
export function Audit() {
    const [source,setSource]=useState('platform');
    const [filters,setFilters]=useState<Record<string,string>>({});
    const debouncedFilters = useDebouncedValue(filters, 250);
    const query=new URLSearchParams();for(const [key,value] of Object.entries(debouncedFilters))if(value)query.set(key,value);
    const native=source==='pentest';const path=(native?'/api/pentest/audit?':'/api/audit/logs?')+query;
    const archivePath='/api/pentest/audit/archive?'+query.toString();
    return <><Heading eyebrow="AUDIT TRAIL" title="审计日志">按操作、用户和资源类型追溯业务变更。</Heading><Tabs value={source} change={value=>{setSource(value);setFilters({});}} options={[["platform","平台操作"],["pentest","渗透工作区"]]}/>{native&&<p className="notice">实时读取引擎保留的原生审计记录。用户以 liansec_平台用户ID 标识；仅展示事件摘要，工具正文与凭据不在此显示。此列表实时读取引擎；可将筛选结果前100条摘要归档到平台操作日志（操作类型 pentest.native.event）。归档不会补齐未被引擎记录的操作，也不会保存工具正文。</p>}<div className="filter-bar">{[['action','操作'],[native?'actor':'username','用户'],['resource_type','资源类型']].map(([key,title])=><label key={key}>{title}<input value={filters[key]||''} onChange={e=>setFilters({...filters,[key]:e.target.value})}/></label>)}<button className="secondary" onClick={()=>setFilters({})}>清空筛选</button>{native&&<Action title="归档筛选结果前100条" path={archivePath} fields={[]}/>}<ExportRecords path={path} name={native?'liansec-pentest-audit.json':'liansec-audit.json'}/></div><Collection pagination key={source} title="操作记录" path={path} columns={native?['timestamp','actor','action','resource_type','resource_id','result']:['timestamp','username','action','resource_type','resource_id','success']} detail={value=><Detail value={value}/>}/></>;
}
export function Failures() { return <FailureRecords/>; }
export function BountyRules() { return <BountyRuleLibrary/>; }
export function Edition() {
    return <><Heading eyebrow="LOCAL EDITION" title="部署与维护">查看本地部署能力、使用情况和依赖就绪状态。</Heading><DeploymentStatus/></>;
}
import {operationNames} from './api-labels';

export function ApiGuide() {
    const { bundle, loading } = useContracts(true);
    const [limit,setLimit]=useState(30);
    const [expanded,setExpanded]=useState<Set<string>>(new Set());
    function toggle(key:string,open:boolean){
        setExpanded(previous=>{
            if(previous.has(key)===open)return previous;
            const next=new Set(previous);
            if(open)next.add(key);else next.delete(key);
            return next;
        });
    }
    const [search,setSearch]=useState('');const [method,setMethod]=useState('');
    const entries=Object.entries(bundle.operations).filter(([key,value])=>(!method||key.startsWith(method+' '))&&(!search||(key+' '+value.summary+' '+(operationNames[value.summary]||'')).toLowerCase().includes(search.toLowerCase())));
    return <><Heading eyebrow="API REFERENCE" title="接口接入指南">使用个人或项目接口密钥接入。凭据通过请求头传递，请按服务端定义的权限访问。</Heading><section className="panel"><div className="panel-toolbar"><strong>{entries.length} 个接口</strong><div className="actions"><input aria-label="搜索 API" placeholder="搜索接口路径或用途…" value={search} onChange={e=>setSearch(e.target.value)}/><select aria-label="请求方法" value={method} onChange={e=>setMethod(e.target.value)}><option value="">全部方法</option>{['GET','POST','PUT','PATCH','DELETE'].map(value=><option key={value}>{value}</option>)}</select></div></div><State loading={loading}><div className="api-guide">{entries.slice(0,limit).map(([key,value])=><details key={key} onToggle={e=>toggle(key,e.currentTarget.open)}><summary><code>{key}</code><span>{operationNames[value.summary]||value.summary}</span></summary>{expanded.has(key)&&<>{value.parameters.length>0&&<Detail value={value.parameters.map(param=>({name:param.name,in:({query:"查询参数",path:"路径参数",header:"请求头",cookie:"浏览器凭据"} as Record<string,string>)[param.in]||param.in,type:param.schema.type}))}/>}<Detail value={value.body}/></>}</details>)}{!entries.length&&<p className="state">没有匹配的接口</p>}{entries.length>limit&&<button className="secondary" onClick={()=>setLimit(limit+30)}>显示更多接口（剩余 {entries.length-limit}）</button>}</div></State></section></>;
}
