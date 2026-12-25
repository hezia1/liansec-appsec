import { useEffect, useState } from 'react';
import { State, useRemote } from './ui';
import { idOf, items, text } from './workbench';

export function AssistantContext({scope,value,change,disabled}:{scope:string;value:string;change:(value:string)=>void;disabled:boolean}){
    const [project,setProject]=useState('');const [branch,setBranch]=useState('main');const [page,setPage]=useState(1);
    useEffect(()=>{if((scope==='sca'||scope==='vulnerability')&&value){const split=value.indexOf(':');if(split>=0){setProject(value.slice(0,split));setBranch(value.slice(split+1));}}},[scope,value]);
    const projectScope=scope==='sca'||scope==='vulnerability';
    const path=scope!=='general'?'/api/chat/context-options?scope_type='+scope+'&page='+page+'&page_size=100':undefined;
    const options=useRemote<unknown>(path);const records=items(options.data);
    if(scope==='general')return null;
    return <State loading={options.loading} error={options.error}><label>{projectScope?'上下文项目':'上下文任务'}<select value={projectScope?project:value} disabled={disabled} required onChange={e=>{if(projectScope){setProject(e.target.value);change(e.target.value?e.target.value+':'+branch:'');}else change(e.target.value);}}><option value="">{projectScope?'选择实际项目':'选择实际任务'}</option>{(projectScope?project:value)&&!records.some(record=>idOf(record)===(projectScope?project:value))&&<option value={projectScope?project:value}>当前会话上下文 #{projectScope?project:value}</option>}{records.map(record=><option key={idOf(record)} value={idOf(record)}>#{idOf(record)} · {text(record.name||record.display_name||record.project_name||record.target_url||record.scan_mode||record.test_mode)}{record.status?' · '+text(record.status):''}</option>)}</select></label>{projectScope?<label>上下文分支<input value={branch} disabled={disabled} onChange={e=>{setBranch(e.target.value);change(project?project+':'+e.target.value:'');}} required/></label>:null}<div className="pagination"><button type="button" className="secondary" disabled={disabled||page===1} onClick={()=>{setPage(page-1);setProject('');change('');}}>上一页</button><span>第 {page} 页</span><button type="button" className="secondary" disabled={disabled||records.length<100} onClick={()=>{setPage(page+1);setProject('');change('');}}>下一页</button></div>{!options.loading&&!options.error&&records.length===0&&<p className="muted">此范围没有可访问的项目或任务。</p>}</State>;
}
