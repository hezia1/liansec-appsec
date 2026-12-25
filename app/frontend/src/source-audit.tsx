import type { Scan } from './api';
import { useState } from 'react';
import { State, useRemote } from './ui';
import { useRefresh } from './workbench';

export type AuditSummary = {phase?:string; units_total?:number; units_reviewed?:number; units_pending?:number;
    candidates_total?:number; candidates_pending?:number; followups_pending?:number; calls_used?:number;
    findings_saved?:number; calls_in_flight?:number; concurrency?:number; max_calls?:number|null; input_tokens?:number; output_tokens?:number; complete?:boolean; stop_reason?:string};
// File-backed audits advertise an audit summary. Newer runs use audit_completion.
export function hasSourceLedger(scan:Scan){
    const audit=scan.summary?.audit;
    return !['sca','tool'].includes(scan.scan_type) && scan.scan_mode!=='sca' &&
        scan.scan_mode!=='retest' && scan.summary?.retest!==true &&
        !!audit && typeof audit==='object' && !Array.isArray(audit) &&
        ('units_total' in audit || 'run_id' in audit || 'phase' in audit);
}
const phases:Record<string,string> = {inventory:'建立源码清单',authentication_configuration:'认证、密码与配置',entry_authorization:'入口与业务授权',dataflow_sensitive_returns:'数据流与敏感返回',remaining_source:'其他源码',complete:'范围审查结束',partial:'仍有待审项目'};
const states:Record<string,string> = {pending:'待审查',provided:'已提供',reviewed:'已收到审查结论',needs_review:'需要复核',needs_followup:'需要追踪',not_found:'定义未找到',awaiting_recheck:'依赖已定位，等待原问题复核',resolved:'追踪完成',confirmed:'已确认',rejected:'已排除',needs_evidence:'证据不足',out_of_scope:'不在本次范围'};
const stops:Record<string,string> = {audit_deadline:'审计已在队列强制中断前收尾，已保存有效发现与未审清单',execution_interrupted:'执行被中断，已保存完成批次，未完成批次不计入覆盖',model_stream_failure:'模型回复流未完整结束，当前批次重试后仍失败，已保留发现与待审项目',model_connection_failure:'模型网关连接失败或连接中断，当前批次重试后仍失败',model_timeout:'模型调用超时，已保留待审项目',model_output_limit:'模型回复达到输出上限，未取得完整结论',budget_exhausted:'已达到调用次数或时间预算',context_or_total_input_budget:'已达到上下文或累计输入预算',model_or_response_failure:'模型请求或回复未通过校验',unresolved_reviews_or_evidence:'仍有未决审查、引用或规则候选',context_limit:'片段超出上下文预算',AI_NOT_CONFIGURED:'模型未配置',cancelled:'用户取消'};

export function AuditProgress({value,active=false}:{value:AuditSummary;active?:boolean}) {
    return <section className="panel" aria-label="源码审计覆盖"><div className="panel-title"><h2>源码审计覆盖</h2><span className="tag">{phases[value.phase||'']||'准备审查'}</span></div>
        <p className={!active&&!value.complete?'notice warning':'muted'}>{active?'正在按清单分批审查，未决项目会保留。':value.complete?'计划范围内的片段和候选已取得带源码引用的结论。':'本次审计存在未完成项目，请在范围与覆盖中查看待审项目。'}{value.stop_reason&&' '+(stops[value.stop_reason]||'请结合任务日志检查停止原因。')}</p>
        <dl className="verification-counts">{[[`${value.units_reviewed??0} / ${value.units_total??0}`,'审查单元'],[value.units_pending??0,'待审单元'],[value.candidates_pending??0,'未决规则候选'],[value.followups_pending??0,'待追踪引用'],[value.max_calls==null?`${value.calls_used??0} 次（不设额度）`:`${value.calls_used??0} / ${value.max_calls}`,'模型调用']].map(([count,label])=><div key={String(label)}><dt>{label}</dt><dd>{count}</dd></div>)}</dl>
        {value.concurrency!=null&&<p className="muted">同时执行 {value.calls_in_flight??0} / {value.concurrency} 批；已保存 {value.findings_saved??0} 条有效发现。有效发现会逐批显示，未完成范围继续保留。</p>}
        <p className="muted">单元计数表示源码片段已提供并收到带引用的模型结论，不代表漏洞召回率。</p>
    </section>;
}

type Row={id:string;path?:string;line_start?:number;line_end?:number;line?:number;rule?:string;symbol?:string;state:string;reason?:string;blocked_reason?:string;validation_error?:string;evidence?:{line:number;quote:string};content?:never};
import { readable } from './report-view';
export function SourceAudit({id,active,revision}:{id:string;active:boolean;revision:number}) {
    const [view,change]=useState('units'),[page,setPage]=useState(1),[pending,setPending]=useState(false);
    const [tick]=useRefresh(active?3000:0);
    const result=useRemote<{available:boolean;summary:AuditSummary;items:Row[];total:number}>(`/api/scans/${id}/audit?view=${view}&page=${page}&page_size=20&pending_only=${pending}`,tick+revision);
    const error=result.status===409?'台账与当前任务或项目不匹配，已停止显示明细。':
        result.status===503?'审计台账暂时无法读取，请稍后重试。':result.error;
    return <State loading={result.loading} error={error}>{result.data?.available?<><section className="panel"><div className="panel-toolbar"><label>查看范围<select aria-label="审计台账类型" value={view} onChange={e=>{change(e.target.value);setPage(1);}}><option value="units">源码审查单元</option><option value="candidates">规则候选复核</option><option value="followups">待追踪引用</option></select></label><label><input type="checkbox" checked={pending} onChange={e=>{setPending(e.target.checked);setPage(1);}}/>仅看未完成</label></div>
        {result.data.items.length?<div className="audit-ledger">{result.data.items.map(item=><article key={item.id}><header><span className="tag">{states[item.state]||item.state}</span><strong>{readable(String(item.rule||item.symbol||item.path||item.id))}</strong><span>{item.line_start?`${item.line_start}–${item.line_end}`:item.line||''}</span></header><div><p>{item.validation_error==='finding_requires_same_unit_anchor'?'模型关联了其他片段的发现，本片段仍需补齐独立定位证据。':readable(item.reason||item.blocked_reason||'尚未取得可核对的审查结论。')}</p>{item.evidence&&<><p>源码引用 · 第 {item.evidence.line} 行</p><pre className="scan-log">{readable(item.evidence.quote)}</pre></>}</div></article>)}</div>:<p className="muted">当前条件下没有台账项目。</p>}
        <footer className="pagination"><span>共 {result.data.total} 项 · 每页20项 · 第 {page} 页</span><div className="actions"><button className="secondary" disabled={page<=1} onClick={()=>setPage(page-1)}>上一页</button><button className="secondary" disabled={page*20>=result.data!.total} onClick={()=>setPage(page+1)}>下一页</button></div></footer></section></>:active
        ? <p role="status" className="muted">审计进行中，正在等待台账明细，页面会自动刷新。</p>
        : <p role="alert" className="notice warning">任务已保存审计摘要，但未找到可用的台账文件，无法核对逐项明细。</p>}</State>;
}
