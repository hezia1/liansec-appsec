import { SkillProposalCreate } from './skill-feedback';
import { useState } from 'react';
import type { FormEvent } from 'react';
import { api, explain } from './api';
import { Dialog } from './ui';
import { Action, Collection, Detail, idOf, text } from './workbench';
import type { Row } from './workbench';

export function AgentVerdict({finding,after}:{finding:Row;after:()=>void}){
    const [show,setShow]=useState(false),[verdict,setVerdict]=useState('TP'),[reason,setReason]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState('');
    async function submit(event:FormEvent){event.preventDefault();setBusy(true);setError('');try{await api('/api/agent-scan/findings/'+finding.id+'/verdict?verdict='+verdict,{method:'PUT',body:JSON.stringify({reason:reason.trim()})});setShow(false);after();}catch(e){setError(explain(e));}finally{setBusy(false);}}
    return <><button className="secondary" onClick={()=>{setVerdict(finding.ai_verdict==='FP'?'FP':'TP');setReason('');setError('');setShow(true);}}>更新结论</button>{show&&<Dialog title="更新审计结论" close={()=>{if(!busy)setShow(false);}}><form onSubmit={submit}><p>{text(finding.title)}</p><label>人工结论<select value={verdict} onChange={e=>setVerdict(e.target.value)}><option value="TP">确认发现</option><option value="FP">误报</option></select></label><label>结论原因<textarea value={reason} onChange={e=>setReason(e.target.value)} required={verdict==='FP'} rows={4}/></label>{verdict==='FP'&&<p className="notice">误报结论会创建或更新当前目标的误报记忆，并重新计算审计分数。确认发现会撤销对应误报记忆。</p>}{error&&<p className="notice error" role="alert">{error}</p>}<button disabled={busy}>{busy?'正在保存…':'保存结论'}</button></form></Dialog>}</>;
}
export function AgentMemories({target,writer,revision=0}:{target:string;writer:boolean;revision?:number}){
    const base='/api/agent-scan/targets/'+target+'/fp-memories';return <Collection refreshKey={revision} title="目标误报记忆" path={base} columns={['id','status','reason','updated_at']} detail={(value,update)=><><Detail value={value}/>{writer&&value.status==='active'&&value.source_finding_id!=null&&<SkillProposalCreate source="agent_scan_finding_id" sourceId={Number(value.source_finding_id)} after={update}/>}{writer&&<Action title="编辑误报记忆" method="PATCH" path={base+'/'+idOf(value)} loadPath={base+'/'+idOf(value)} dirtyOnly fields={['status','reason','applies_when','still_report_when']} after={update} closeAfterSuccess/>}</>}/>;
}
