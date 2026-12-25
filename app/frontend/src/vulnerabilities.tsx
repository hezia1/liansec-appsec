import { RiskSummary, ReviewNote } from './risk-summary';
import { displayValue } from './presentation';
import { SkillProposalCreate } from './skill-feedback';
import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { api, explain } from './api';
import { useIdentity } from './auth';
import { Dialog } from './ui';
import { navigate, Link, State, useRemote } from './ui';
import { Action, Collection, Detail, Download, idOf, useRefresh } from './workbench';
import type { Row } from './workbench';

function VulnerabilityDetail({id,editor,retest,updated}:{id:string;editor:boolean;retest:boolean;updated:()=>void}) {
    const identity=useIdentity();const [revision,refresh]=useRefresh();const base='/api/vulnerabilities/'+id;
    const result=useRemote<Row>(base,revision);const after=()=>{refresh();updated();};
    return <State loading={result.loading} error={result.error}><ReviewNote value={result.data?.review_note}/><Detail value={result.data&&Object.fromEntries(Object.entries(result.data).filter(([k])=>k!=='review_note'))}/>{editor&&result.data&&<div className="actions">
        <Action title="更新状态" method="PATCH" path={base+'/status'} initial={{status:result.data.status}} after={after}/>
        <Action title="调整严重程度" method="PATCH" path={base+'/adjust-severity'} initial={{adjusted_severity:result.data.effective_severity}} after={after}/>
        <Action title="恢复原始严重程度" method="PATCH" path={base+'/adjust-severity'} fixed={{adjusted_severity:result.data.severity}} fields={['reason']} disabled={!result.data.adjusted_severity} after={after}/>
        {result.data.is_fp?<Action key="undo-fp" title="撤销误报" method="DELETE" path={base+'/false-positive'} after={after}/>:<Action key="mark-fp" title="标记误报" path={base+'/false-positive'} after={after}/>}
        {retest&&<Action title="复测此漏洞" path="/api/vulnerabilities/retest" fixed={{project_id:result.data.project_id,branch:result.data.branch,vuln_ids:[Number(id)]}} fields={[]} disabled={!result.data.retest_eligible} after={value=>{if(value.task_id)navigate('/scans/'+value.task_id);}}/>}
    </div>}{result.data&&identity.canWrite('skills')&&<SkillProposalCreate source="project_vulnerability_id" sourceId={Number(id)} after={after}/>}</State>;
}
function MergeSelection({project,branch,values,done}:{project:string;branch:string;values:Row[];done:(message:string)=>void}) {
    const [open,setOpen]=useState(false),[keeper,keep]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState(false);
    const eligible=values.length>=2&&values.every(value=>value.merge_eligible===true);
    async function submit(event:FormEvent){event.preventDefault();setBusy(true);setError('');try{
        const result=await api<Row>('/api/projects/'+project+'/vulnerabilities/merge',{method:'POST',body:JSON.stringify({branch,keep_id:Number(keeper),merge_ids:values.filter(value=>idOf(value)!==keeper).map(value=>Number(value.id))})});
        setOpen(false);done('合并完成，已保留漏洞 #'+result.id+'。');
    }catch(error){setError(explain(error));}finally{setBusy(false);}}
    return <><button className="danger" disabled={!eligible} onClick={()=>{keep(idOf(values[0]));setError('');setOpen(true);}}>合并所选漏洞</button>{open&&<Dialog title="合并所选漏洞" close={()=>setOpen(false)}><form onSubmit={submit}><p>将所选重复记录的历史与关联信息合并到主漏洞，并移除其余记录。主漏洞保留自己的描述和人工严重程度调整；若任一记录待处理，合并后为待处理。</p><label>保留的主漏洞<select aria-label="保留的主漏洞" required value={keeper} onChange={e=>keep(e.target.value)}>{values.map(value=><option key={idOf(value)} value={idOf(value)}>#{idOf(value)} · {String(value.title)}</option>)}</select></label><ul className="merge-review-list">{values.map(value=><li key={idOf(value)}>#{idOf(value)} · {String(value.title)}</li>)}</ul>{error&&<p className="notice error" role="alert">{error}</p>}<button className="danger" disabled={busy}>{busy?'正在合并…':'确认合并'}</button></form></Dialog>}</>;
}
export function ProjectVulnerabilities({id,branch,editor}:{id:string;branch:string;editor:boolean}) {
    const [revision,refresh]=useRefresh();
    const [status,setStatus]=useState(''),[severity,setSeverity]=useState(''),[source,setSource]=useState(''),[search,setSearch]=useState('');
    const [includeFp,setIncludeFp]=useState(false),[fpOnly,setFpOnly]=useState(false),[selected,select]=useState<Row[]>([]),[notice,setNotice]=useState('');
    const identity=useIdentity();const canRetest=editor&&identity.canWrite('scans');const currentBranch=branch||'main';
    const summary=useRemote<Row>(`/api/vulnerabilities/summary?project_id=${id}&branch=${encodeURIComponent(currentBranch)}`,revision);
    const sources=useRemote<string[]>('/api/vulnerabilities/sources?project_id='+id,revision);
    useEffect(()=>{select([]);setNotice('');},[id,branch,status,severity,source,includeFp,fpOnly,search]);
    const query=new URLSearchParams({project_id:id,branch:currentBranch,include_fp:String(includeFp)});
    if(fpOnly)query.set('is_fp','true');
    if(status)query.set('status',status);if(severity)query.set('severity',severity);if(source)query.set('source',source);if(search)query.set('search',search);
    const ids=selected.map(value=>Number(value.id));const done=(message:string)=>{select([]);setNotice(message);refresh();};const updated=()=>{select([]);refresh();};
    const toolbar=<div className="selection-toolbar"><strong>已选 {selected.length} 条</strong><span className="muted">翻页可继续选择；更换筛选会清空选择。</span><div className="actions">
        <button className="text-button" disabled={!ids.length} onClick={()=>select([])}>清空选择</button>
        <Action title="批量更新状态" path="/api/vulnerabilities/batch-status" fixed={{vuln_ids:ids}} fields={['status','reason']} disabled={!ids.length} closeAfterSuccess after={value=>done('已更新 '+value.updated+' 条，跳过 '+(Array.isArray(value.skipped)?value.skipped.length:0)+' 条。')}/>
        <Action title="批量调整严重程度" path="/api/vulnerabilities/batch-adjust-severity" fixed={{vuln_ids:ids}} fields={['adjusted_severity','reason']} disabled={!ids.length} closeAfterSuccess after={value=>done('已调整 '+value.updated+' 条漏洞的严重程度。')}/>
        <BulkFalsePositive values={selected} done={done}/>
        <MergeSelection project={id} branch={currentBranch} values={selected} done={done}/>
        {canRetest&&<Action title="复测所选漏洞" path="/api/vulnerabilities/retest" fixed={{project_id:Number(id),branch:currentBranch,vuln_ids:ids}} fields={[]} disabled={!selected.length||!selected.every(value=>value.retest_eligible===true)} after={value=>{if(value.task_id)navigate('/scans/'+value.task_id);}}/>}
    </div><small>合并不支持依赖漏洞、误报或已抑制记录。复测仅支持待处理的源码发现，需要已配置的模型和验证环境；入队后可在扫描详情查看实际结果。</small></div>;
    return <><div className="actions vuln-filters">
        <label>处理状态<select aria-label="漏洞处理状态" value={status} onChange={e=>setStatus(e.target.value)}><option value="">全部状态</option><option value="open">待处理</option><option value="suppressed">已抑制</option><option value="accepted_risk">接受风险</option><option value="fixed">已修复</option></select></label>
        <label>当前严重程度<select aria-label="漏洞严重程度" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">全部严重程度</option>{['CRITICAL','HIGH','MEDIUM','LOW','INFORMATIONAL'].map(value=><option key={value} value={value}>{displayValue(['CRITICAL','HIGH','MEDIUM','LOW','INFO','INFORMATIONAL'].includes(value)?'severity':'status',value)}</option>)}</select></label>
        <label>来源<select aria-label="漏洞来源" value={source} onChange={e=>setSource(e.target.value)}><option value="">全部来源</option>{sources.data?.map(value=><option key={value} value={value}>{displayValue(['CRITICAL','HIGH','MEDIUM','LOW','INFO','INFORMATIONAL'].includes(value)?'severity':'status',value)}</option>)}</select></label>
        <label className="checkbox"><input type="checkbox" checked={includeFp} onChange={e=>setIncludeFp(e.target.checked)}/>包含误报</label>
        <label className="checkbox"><input type="checkbox" checked={fpOnly} onChange={e=>setFpOnly(e.target.checked)}/>仅查看误报</label>
        <Download path={'/api/vulnerabilities/export?'+query} filename="liansec-vulnerabilities.md">导出漏洞台账</Download>
    </div>{notice&&<p className="notice success" role="status">{notice}</p>}
    <State loading={summary.loading} error={summary.error}><RiskSummary value={summary.data?.risk_counts}/><Detail value={summary.data&&Object.fromEntries(Object.entries(summary.data).filter(([k])=>k!=='risk_counts'))}/></State>
    <Collection key={[id,branch,status,severity,source,includeFp,fpOnly].join(':')} refreshKey={revision} title="漏洞台账" path={'/api/vulnerabilities?'+query} queryKey="search" searchValue={search} onSearch={setSearch} selection={editor?{selected,change:select,actions:toolbar}:undefined} columns={['id','title',{key:'risk_category',title:'统计分类'},{key:'result_scope',title:'证据结论 / 用途'},{key:'effective_severity',title:'当前严重程度'},{key:'severity',title:'原始严重程度'},'status','source','file_path','is_fp']} detail={(value,update)=><VulnerabilityDetail id={idOf(value)} editor={editor} retest={canRetest} updated={()=>{update();updated();}}/>}/>
    </>;
}

function BulkFalsePositive({values,done}:{values:Row[];done:(message:string)=>void}) {
    const [open,setOpen]=useState(false),[undo,setUndo]=useState(false),[reason,setReason]=useState(''),[busy,setBusy]=useState(false),[results,setResults]=useState<Row[]>([]);
    async function submit(event:FormEvent){event.preventDefault();setBusy(true);const output:Row[]=[];for(const value of values){try{await api('/api/vulnerabilities/'+value.id+'/false-positive',{method:undo?'DELETE':'POST',...(!undo?{body:JSON.stringify({reason})}:{})});output.push({id:value.id,status:'已完成'});}catch(e){output.push({id:value.id,status:'失败',error:explain(e)});}setResults([...output]);}setBusy(false);}
    return <><button className="secondary" disabled={!values.length} onClick={()=>{setResults([]);setOpen(true);}}>批量误报处理</button>{open&&<Dialog title="批量误报处理" close={()=>{if(!busy){setOpen(false);if(results.length)done('误报处理完成 '+results.filter(r=>r.status==='已完成').length+' 条，失败 '+results.filter(r=>r.status==='失败').length+' 条。');}}}><form onSubmit={submit}><p>将逐项处理所选 {values.length} 条漏洞。部分失败会保留每项结果，不会显示为全部成功。</p><label>操作<select disabled={busy} value={undo?'undo':'mark'} onChange={e=>{setUndo(e.target.value==='undo');setResults([]);}}><option value="mark">标记为误报</option><option value="undo">撤销误报</option></select></label>{!undo&&<label>误报原因<textarea value={reason} onChange={e=>setReason(e.target.value)} disabled={busy} required/></label>}{results.length>0&&<Detail value={results}/>}<button disabled={busy||results.length>0}>{busy?'正在逐项处理…':'确认处理'}</button></form></Dialog>}</>;
}
