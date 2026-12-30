/// <reference types="vite/client" />

import { ReviewNote } from './risk-summary';
import './result-scope.css';
import { useEffect, useState } from 'react';
import { explain, post } from './api';
import type { Finding, Member, Page, Scan } from './api';
import { useIdentity } from './auth';
import { readable } from './report-view';
import { displayValue } from './presentation';
import { Dialog } from './ui';
import { NewQuickScan } from './quick-scan';
import { ScanActions, ScanExtras } from './scan-extras';
import { CompletionNotice, ExecutionBadge, ExecutionProgress, ScanOutcome } from './scan-outcome';
import { ScanTaskNavigation } from './scan-task-navigation';
import { SkillProposalCreate } from './skill-feedback';
import { SourceAudit, hasSourceLedger } from './source-audit';
import { Badge, formatDate, Heading, isActive, Link, State, useRemote } from './ui';
import { useUIVersion } from './ui-version';
import { Detail, Tabs, Records, row } from './workbench';

const scanStatuses = [
    ['pending','排队中'], ['running','运行中'], ['completed','执行结束'],
    ['failed','失败'], ['cancelled','已取消'], ['completed_partial','部分完成、覆盖受限或待复核'], ['timeout','超时'],
];
const scanTypes = [
    ['sast','源码审计'], ['sca','软件供应链（SCA）'], ['both','源码与供应链'], ['container_iac','容器与 IaC'],
];
const supplyChainModes = [
    ['sca','依赖分析'], ['sbom','生成依赖清单（SBOM）'], ['sca_denoise','依赖漏洞降噪'], ['upgrade_plan','依赖升级计划'],
];
const codeModes = [
    ['full','完整扫描'], ['pr','合并请求检查'], ['diff','变更差异检查'], ['file','指定文件检查'], ['retest','已有问题复测'],
];

export function Scans({ projectId }: {projectId?: string}) {
    const [version] = useUIVersion();
    const identity = useIdentity();
    const modern = version === 'v2';
    const [page, setPage] = useState(1);
    const [filters, setFilters] = useState<Record<string,string>>({});
    const [revision, refresh] = useState(0);
    const [showMore, setShowMore] = useState(false);
    const [creating, setCreating] = useState(false);
    const query = new URLSearchParams({page: String(page), page_size: '20'});
    if (projectId) query.set('project_id', projectId);
    for (const [key,value] of Object.entries(filters)) if (value) query.set(key,value);
    const result = useRemote<Page<Scan>>('/api/scans?' + query + '&compact=true', revision);
    const update = () => refresh(value=>value+1);
    useEffect(()=>{
        window.addEventListener('scans-updated',update);
        return ()=>window.removeEventListener('scans-updated',update);
    },[]);
    useEffect(()=>{
        if (!result.data?.items.some(scan=>isActive(scan.status))) return;
        const timer = setTimeout(update,5000);
        return ()=>clearTimeout(timer);
    },[result.data]);
    function filter(key: string, value: string) {
        setFilters(previous=>({...previous,[key]:value,...(key==='scan_type'?{scan_mode:''}:{})}));
        setPage(1);
    }
    const origins = Array.from(new Set(['api','pr_webhook','webhook','scheduled','batch',...(result.data?.items.flatMap(scan=>scan.trigger_type?[scan.trigger_type]:[])??[])]));
    const sca = filters.scan_type === 'sca';
    const moreActive = !!(filters.scan_mode||filters.branch||filters.trigger_type);
    return <>
        {!projectId&&<>
            <Heading eyebrow="SCANS" title="扫描任务" actions={<>
                <button className="secondary" onClick={update}>刷新任务</button>
                {modern&&identity.canWrite('scans')&&<button onClick={()=>setCreating(true)}>新建任务</button>}
            </>}/>
            <ScanTaskNavigation current="project"/>
        </>}
        <section className="panel scan-queue">
            <div className="panel-toolbar"><div><strong>{projectId?'项目扫描记录':'全部可见任务'}</strong>{result.data&&<span className="muted">{result.data.total} 条记录</span>}</div></div>
            <div className="filter-bar">
                <label>搜索任务<input value={filters.search||''} onChange={e=>filter('search',e.target.value)}/></label>
                <label>状态<select aria-label="扫描状态" value={filters.status||''} onChange={e=>filter('status',e.target.value)}>
                    <option value="">全部状态</option>{scanStatuses.map(([value,title])=><option key={value} value={value}>{title}</option>)}
                </select></label>
                <label>任务类别<select value={filters.scan_type||''} onChange={e=>filter('scan_type',e.target.value)}>
                    <option value="">全部类型</option>{scanTypes.map(([value,title])=><option key={value} value={value}>{title}</option>)}
                </select></label>
                {modern&&<button className="secondary" aria-expanded={showMore} aria-controls="scan-extra-filters" onClick={()=>setShowMore(value=>!value)}>
                    {showMore?'收起筛选':'更多筛选'}{moreActive?'（已启用）':''}
                </button>}
                {Object.values(filters).some(Boolean)&&<button className="secondary" onClick={()=>{setFilters({});setPage(1);}}>清空筛选</button>}
            </div>
            <div id="scan-extra-filters" className="filter-bar" hidden={modern&&!showMore}>
                <label>{sca?'供应链任务':'检查范围'}<select value={filters.scan_mode||''} onChange={e=>filter('scan_mode',e.target.value)}>
                    <option value="">全部</option>{(sca?supplyChainModes:codeModes).map(([value,title])=><option key={value} value={value}>{title}</option>)}
                </select></label>
                <label>分支<input value={filters.branch||''} onChange={e=>filter('branch',e.target.value)}/></label>
                <label>触发方式<select value={filters.trigger_type||''} onChange={e=>filter('trigger_type',e.target.value)}>
                    <option value="">全部来源</option>{origins.map(value=><option key={value} value={value}>{displayValue('trigger_type',value)}</option>)}
                </select></label>
            </div>
            <State loading={result.loading} error={result.error}>
                {result.data?.items.length?<div className="table-wrap"><table>
                    <thead><tr><th>任务</th><th>项目</th><th>类型</th><th>状态</th><th>进度</th><th>创建时间</th></tr></thead>
                    <tbody>{result.data.items.map(scan=><tr key={scan.id}>
                        <td><Link href={`/scans/${scan.id}`}>{scan.display_name||`扫描 #${scan.id}`}</Link></td>
                        <td>{scan.project_id===null?'独立任务':scan.project_name}</td><td>{displayValue('scan_type',scan.scan_type)}</td>
                        <td><ExecutionBadge status={scan.status} kind={scan.completion_kind}/></td>
                        <td>{!modern||isActive(scan.status)?<ExecutionProgress scan={scan}/>:<span className="muted">—</span>}</td>
                        <td className="muted">{formatDate(scan.created_at)}</td>
                    </tr>)}</tbody>
                </table></div>:<div className="state"><h3>当前条件下没有扫描任务</h3></div>}
                {result.data&&result.data.total>20&&<Pagination page={page} total={result.data.total} change={setPage} label="扫描任务分页"/>}
            </State>
        </section>
        {creating&&<NewQuickScan close={()=>setCreating(false)}/>}
    </>;
}

function Pagination({page,total,change,label}: {page:number;total:number;change:(page:number)=>void;label:string}) {
    const pageCount = Math.ceil(total/20);
    return <footer className="pagination" aria-label={label}>
        <span>共 {total} 项 · 第 {page} / {pageCount} 页</span>
        <div className="actions">
            <button className="secondary" disabled={page<=1} onClick={()=>change(page-1)}>上一页</button>
            <button className="secondary" disabled={page>=pageCount} onClick={()=>change(page+1)}>下一页</button>
        </div>
    </footer>;
}

const findingTitle = (finding: Finding) => finding.title||finding.vuln_name||`发现 #${finding.id}`;
const findingLocation = (finding: Finding) => finding.file_path ? finding.file_path+(finding.line_number?`:${finding.line_number}`:'') : '';
const findingSeverity = (finding: Finding) => finding.severity.toUpperCase().replace(/^INFORMATIONAL$/,'INFO');

function ComparisonHistory({project, finding}: {project:number; finding:number}) {
    const [offset, setOffset] = useState(0);
    const result = useRemote<{items:{id:number; title:string; version:string; native_status:string;
        evidence_state?:string; outcome:string; rationale:string; reviewed_at:string}[]; has_more:boolean; limit:number}>(
        `/api/pentest/projects/${project}/source-findings/${finding}/comparisons?offset=${offset}`);
    const outcomes:Record<string,string> = {supports:'支持', refutes:'反证成立', inconclusive:'证据不足'};
    return <State loading={result.loading} error={result.error}>{result.data&&<>
        {result.data.items.length ? result.data.items.map(item=><section key={item.id}><h4>{item.title}</h4>
            <p>人工对照 · {item.evidence_state||outcomes[item.outcome]} · {formatDate(item.reviewed_at)}</p><p>{item.rationale}</p>
            <p>源码版本 {item.version||'无记录'} · 原生状态 {item.native_status||'无记录'}</p></section>) :
            <p>当前页无可查看的人工对照。</p>}
        <div className="actions">{offset>0&&<button onClick={()=>setOffset(offset-result.data!.limit)}>上一页</button>}
            {result.data.has_more&&<button onClick={()=>setOffset(offset+result.data!.limit)}>下一页</button>}</div>
    </>}</State>;
}

type EvidenceReview = {title:string;file:string;line:number;status:string;confidence:string;confidence_basis?:string;reason?:string;
    flow_paths?:{condition:string;parameter_check?:string;steps:{file:string;line:number;detail:string;matched:boolean;static_binding_verified?:boolean}[];gaps:string[]}[];
    red_claims?:string[];source_context?:{file:string;line:number;quote:string}[];
    blue_arguments?:{claim:string;outcome:string;reason:string;refs:number[]}[];
    adjudicated_claims?:{claim:string;outcome:string;reason:string}[];
    counterevidence?:string;defense_analysis?:string;anchors:{file:string;line:number;role:string;matched:boolean;quote?:string;graph_edge?:string}[]};

function FindingEvidence({finding, scanId, reviews, project}: {finding:Finding;scanId:string;reviews:EvidenceReview[];project:number|null}) {
    const [comparisons, showComparisons] = useState(false);
    const matches=reviews.filter(r=>r.title===findingTitle(finding) && r.file===finding.file_path && r.line===finding.line_number);
    const review=finding.source==='ai' && matches.length===1 && (!finding.review_state||finding.review_state===matches[0].status) ? matches[0] : undefined;
    const identity = useIdentity();
    return <div className="finding-evidence">
        <p className="muted">发现 #{finding.id} · {finding.source||'来源未标注'}{finding.result_scope&&' · '+finding.result_scope}</p>
        <ReviewNote value={finding.review_note}/>
        {findingLocation(finding)&&<p className="code-location">{readable(findingLocation(finding))}</p>}
        <p className="pre-wrap">{(finding.description && readable(finding.description))||'此发现没有附加描述。'}</p>
        {finding.recommendation&&<><h3>修复建议</h3><p className="pre-wrap">{readable(finding.recommendation)}</p></>}
        {finding.vulnerable_code&&<pre className="scan-log">{readable(finding.vulnerable_code)}</pre>}
        {!review&&finding.source==='ai'&&<p className="notice warning">独立复核 · {finding.review_state||(matches.length?'复核关联有歧义':'缺少复核记录')}，请人工核对。</p>}
        {review&&<section><h3>源码证据复核</h3><p>{displayValue('status',review.status)} · 置信度 {review.confidence}</p>
            {review.confidence_basis&&<p>置信度依据 · {readable(review.confidence_basis)}</p>}
            {review.flow_paths?.map((path,i)=><div key={i}><h4>报告的传播路径 · {readable(path.condition)}</h4>
                {path.parameter_check&&<p>{readable(path.parameter_check)}</p>}
                <ol>{path.steps.map((step,j)=><li key={j}>{readable(step.file)}:{step.line} · {readable(step.detail)} · {step.static_binding_verified?'静态调用已核对':step.matched?'引文匹配':'引文未匹配'}</li>)}</ol>
                {path.gaps.map((gap,j)=><p key={j}>待核对 · {readable(gap)}</p>)}</div>)}
            {review.red_claims&&<><h4>红方主张</h4><ul>{review.red_claims.map((claim,i)=><li key={i}>{readable(claim)}</li>)}</ul></>}
            {review.blue_arguments&&<><h4>蓝方逐项复核</h4><ol>{review.blue_arguments.map((part,i)=><li key={i}>
                {readable(part.claim)} · {part.outcome}<p>{readable(part.reason)}</p>
                {part.refs.map(ref=>{const line=review.source_context?.[ref];return line&&<p key={ref}><code>{readable(line.file)}:{line.line} · {readable(line.quote)}</code></p>})}
            </li>)}</ol></>}
            {review.adjudicated_claims&&<><h4>逐项裁定</h4><ul>{review.adjudicated_claims.map((part,i)=><li key={i}>{readable(part.claim)} · {part.outcome}</li>)}</ul></>}
            {review.reason&&!review.adjudicated_claims&&<p>{readable(review.reason)}</p>}{review.counterevidence&&<p>反证与局限 · {readable(review.counterevidence)}</p>}
            {review.defense_analysis&&<p>防御分析 · {readable(review.defense_analysis)}</p>}
            <ul>{review.anchors.map((a,i)=><li key={i}>{readable(a.file)}:{a.line} · {a.matched?'源码行吻合':'未核实源码行'} {a.graph_edge} {a.quote&&<code>{readable(a.quote)}</code>}</li>)}</ul>
        </section>}
        {import.meta.env.VITE_LIANSEC_SOURCE_COMPARISONS === 'true'
            && project && ['ai','semgrep'].includes(finding.source||'') && identity.can('vuln_tests') && <div>
            <button className="secondary" onClick={()=>showComparisons(!comparisons)}>{comparisons?'收起人工对照':'查看我的人工对照'}</button>
            {comparisons&&<ComparisonHistory key={finding.id} project={project} finding={finding.id}/>}
        </div>}
        {(finding.cve_id||finding.cwe_id)&&<p>{[finding.cve_id,finding.cwe_id].filter(Boolean).join(' · ')}</p>}
        <div className="actions">
            {identity.canWrite('skills')&&<SkillProposalCreate source="finding_id" sourceId={finding.id}/>}
            
        </div>
    </div>;
}

function verdictTone(verdict: string): string {
    if (verdict === '已确认') return 'confirmed';
    if (verdict === '待复核') return 'pending';
    if (verdict === '已排除') return 'excluded';
    return 'incomplete';
}

function RepeatHistory({scan}:{scan:Scan}) {
    const [page,setPage]=useState(1);
    const [filter,setFilter]=useState<'all'|'confirmed'|'pending'|'excluded'|'absent'|'disputed'>('all');
    const [search,setSearch]=useState('');
    const [expanded,setExpanded]=useState<Record<number,boolean>>({});
    const history=scan.scan_history;
    if(!history?.records.length)return null;
    const {runs,records,graph_runs}=history;
    const confirmed=records.filter(r=>r.verdict==='已确认').length;
    const pending=records.filter(r=>r.verdict==='待复核').length;
    const excluded=records.filter(r=>r.verdict==='已排除').length;
    const absent=records.filter(r=>!r.current).length;
    const conflicts=records.filter(r=>r.disputed).length;
    const term=search.trim().toLowerCase();
    const filtered=records
        .map((record, originalIndex) => ({ record, originalIndex }))
        .filter(({record: r}) => {
            if (filter === 'confirmed' && r.verdict !== '已确认') return false;
            if (filter === 'pending' && r.verdict !== '待复核') return false;
            if (filter === 'excluded' && r.verdict !== '已排除') return false;
            if (filter === 'absent' && r.current) return false;
            if (filter === 'disputed' && !r.disputed) return false;
            if (term && !readable(r.title).toLowerCase().includes(term)) return false;
            return true;
        });
    const totalPages=Math.max(1,Math.ceil(filtered.length/20));
    const currentPage=Math.min(page,totalPages);
    const visible=filtered.slice((currentPage-1)*20,currentPage*20);
    const filterOptions: Array<['all'|'confirmed'|'pending'|'excluded'|'absent'|'disputed', string, number]> = [
        ['all', '全部', records.length],
        ['confirmed', '已确认', confirmed],
        ['pending', '待复核', pending],
        ['excluded', '已排除', excluded],
        ['absent', '本次未出现', absent],
        ...(conflicts > 0 ? [['disputed', '评级变化', conflicts] as ['disputed', string, number]] : []),
    ];

    return <section className="panel repeat-history">
        <div className="panel-title">
            <h2>同一源码的历次对比</h2>
            <span className="tag">{runs.length} 次全量审计</span>
        </div>
        <div className="history-overview">
            <p className="muted history-caption">截至本次任务，最多对比最近 20 次源码清单摘要相同的全量审计。未再次检出不能证明已修复；历次记录不计入本次新增。</p>
            <div className="history-runs" aria-label="参与对比的扫描任务">
                {runs.map(id=><Link key={id} className={`history-run-chip${id===scan.id?' current':''}`} href={'/scans/'+id}>
                    <strong>#{id}</strong>{id===scan.id&&<span>本次</span>}{graph_runs.includes(id)&&<span>使用图谱</span>}
                </Link>)}
            </div>
            <div className="history-toolbar">
                <div className="history-filter-pills" role="group" aria-label="按历次结论筛选">
                    {filterOptions.map(([key, label, count]) => <button
                        key={key}
                        type="button"
                        className="history-filter-btn"
                        aria-pressed={filter === key}
                        onClick={() => { setFilter(key); setPage(1); }}
                    >
                        {label} <strong>{count}</strong>
                    </button>)}
                </div>
                <input
                    className="history-search"
                    aria-label="搜索历次发现标题"
                    placeholder="按标题关键词筛选…"
                    value={search}
                    onChange={e => { setSearch(e.target.value); setPage(1); }}
                />
            </div>
        </div>
        {visible.length > 0 ? <ul className="history-cards">{visible.map(({record: r, originalIndex}) => {
            const note = r.review_note && typeof r.review_note === 'object' ? (r.review_note as Record<string,string>) : null;
            const isOpen = !!expanded[originalIndex];
            const tone = verdictTone(r.verdict);
            return <li key={originalIndex} className={`history-card tone-${tone}`}>
                <div className="history-card-top">
                    <div className="history-badges">
                        <span className={`history-verdict verdict-${tone}`}>{r.verdict}</span>
                        <span className="history-meta-pill">出现 {r.count}/{runs.length} 次</span>
                        {!r.current && <span className="history-meta-pill dashed">本次未出现</span>}
                        {r.disputed && <span className="history-meta-pill disputed">评级变化</span>}
                    </div>
                    <div className="history-obs-list" aria-label="各轮检出记录">
                        {r.observations.map((o, j) => {
                            const sevKey = (o.severity || 'INFO').toUpperCase().replace(/^INFORMATIONAL$/, 'INFO');
                            return <span key={j} className="history-obs-chip">
                                <i className={`sev-dot sev-${sevKey.toLowerCase()}`} aria-hidden="true"/>
                                #{o.scan} · {displayValue('severity', o.severity)} · {o.verdict}
                            </span>;
                        })}
                    </div>
                </div>
                <h3 className="history-card-title">{readable(r.title)}</h3>
                {note && <div className="history-note-bar">
                    {note['原因'] && <span className="history-note-summary">{note['原因']}</span>}
                    <button
                        type="button"
                        className="text-button history-note-toggle"
                        aria-expanded={isOpen}
                        onClick={() => setExpanded(prev => ({ ...prev, [originalIndex]: !prev[originalIndex] }))}
                    >
                        {isOpen ? '收起复核依据 ▴' : '展开复核依据 ▾'}
                    </button>
                </div>}
                {note && isOpen && <ReviewNote value={note}/>}
            </li>;
        })}</ul> : <div className="state compact"><p className="muted">当前筛选条件下没有匹配的历次记录。</p></div>}
        {filtered.length>20&&<Pagination page={currentPage} total={filtered.length} change={setPage} label="历次记录分页"/>}
    </section>;
}

function ScanFindings({scan, modern}: {scan:Scan;modern:boolean}) {
    const [scope, setScope] = useState('');
    const [severity, setSeverity] = useState('');
    const [page, setPage] = useState(1);
    const [openId, setOpenId] = useState<number>();
    const completion = scan.summary?.audit_completion as {finding_reviews?:EvidenceReview[]} | undefined;
    const reviews = Array.isArray(completion?.finding_reviews) ? completion.finding_reviews : [];
    const all = scan.findings??[];
    const currentFinding = all.find(finding=>finding.id===openId);
    const levels = ['CRITICAL','HIGH','MEDIUM','LOW','INFO'];
    const groups=Object.entries(scan.scope_counts||{});
    const findings = all.filter(finding=>(!scope||finding.result_scope?.split('、')[0]===scope)&&(!severity||findingSeverity(finding)===severity));
    const currentPage = Math.min(page,Math.max(1,Math.ceil(findings.length/20)));
    const visible = findings.slice((currentPage-1)*20,currentPage*20);
    const active = isActive(scan.status);
    const activity = scan.summary?.scan_activity as {phase?:string;stage_completed?:number;stage_total?:number}|undefined;
    const reviewingLive = active && scan.summary?.execution_flow === 'autonomous_cli' && activity?.phase === 'independent_review';
    return <section className="panel scan-findings">
        <div className="panel-toolbar">
            <div><strong>扫描发现</strong><span className="muted">{scan.findings?`${all.length} 条已返回的发现`:'未返回发现明细'}</span></div>
            <label className="filter-label">严重度<select aria-label="发现严重度" value={severity} onChange={e=>{setSeverity(e.target.value);setPage(1);}}>
                <option value="">全部严重度</option>{levels.map(level=><option key={level} value={level}>{displayValue('severity',level)}</option>)}
            </select></label>
        </div>
        {reviewingLive&&<p className="notice">蓝方独立复核进行中{typeof activity?.stage_completed==='number'&&typeof activity?.stage_total==='number'&&activity.stage_total>0?`（已完成 ${activity.stage_completed}/${activity.stage_total} 批）`:''}：当前列表显示红方暂存的 {all.length} 条候选发现，全部批次复核完成后将一次性刷新最终确认状态。</p>}
        {groups.length>0&&<div className="scope-summary">
            <div className="actions" aria-label="按结果分类筛选">
                {[['全部',all.length] as const,...groups].map(([key,n])=><button key={key} type="button"
                    aria-pressed={(scope||'全部')===key} onClick={()=>{setScope(key==='全部'?'':key);setPage(1)}}>
                    {key} <strong>{n}</strong></button>)}
            </div>
            {scan.scope_counts?.['已确认']!==undefined&&<p className="muted">已确认仅统计完整主张获得支持的模型发现。风险等级与证据结论分别展示。未完成检查仅统计已有发现。</p>}
            {scan.scope_counts?.['生产依赖']!==undefined&&<p className="muted">按已保存的来源统计，兼有多种用途时按生产、开发、测试顺序计一次。历史记录可能缺少锁文件用途，测试路径不代表仅用于测试。</p>}
        </div>}
        {findings.length>0?(modern?<ul className="workspace-list finding-rows">
            {visible.map(finding=><li key={finding.id}><button className="finding-row" onClick={()=>setOpenId(finding.id)}>
                <Badge value={findingSeverity(finding)}/><span><strong>{findingTitle(finding)}</strong><small>{finding.result_scope&&<b className="scope-label">{finding.result_scope} · </b>}{findingLocation(finding)||finding.source||'来源未标注'}{finding.review_state&&' · '+finding.review_state}</small></span><span aria-hidden="true">›</span>
            </button></li>)}
        </ul>:<div className="findings">{visible.map(finding=><details key={finding.id}>
            <summary><Badge value={findingSeverity(finding)}/><strong>{findingTitle(finding)}</strong><span className="muted">{finding.source||'来源未标注'}</span></summary>
            <FindingEvidence finding={finding} scanId={String(scan.id)} reviews={reviews} project={scan.capabilities?.review_sources ? scan.project_id : null}/>
        </details>)}</div>):<div className="state">
            <h3>{severity||scope?'当前筛选条件下没有发现':active?'正在等待工具返回发现':'当前没有可显示的发现'}</h3>
            {!severity&&<p>{active?'任务状态将自动刷新。':'请结合执行状态和审计范围判断覆盖情况。'}</p>}
        </div>}
        {(findings.length>20||!modern&&findings.length>0)&&<Pagination page={currentPage} total={findings.length} change={setPage} label="扫描发现分页"/>}
        {modern&&currentFinding&&<Dialog title={findingTitle(currentFinding)} close={()=>setOpenId(undefined)}><FindingEvidence finding={currentFinding} scanId={String(scan.id)} reviews={reviews} project={scan.capabilities?.review_sources ? scan.project_id : null}/></Dialog>}
    </section>;
}

// Keep additional metadata from newer scan versions, without rendering the same lists twice.
function executionFields(summary:Record<string,unknown>,kind?:string|null){
    const fields={...summary};
    if(kind==='review_pending'||kind==='coverage_limited'){
        // The task banner already explains these exact backend warnings.
        if(kind==='coverage_limited' && typeof fields.warning==='string' && /^部分完成，.*需复核。未自动结案。$/.test(fields.warning))delete fields.warning;
        if(kind==='review_pending' && fields.warning==='AI output incomplete — showing partial results')delete fields.warning;
        if(kind==='review_pending' && fields.partial_reason==='independent_review_incomplete')delete fields.partial_reason;
    }
    if(summary.source_languages && typeof summary.source_languages==='object'){
        const {primary,source,file_counts,entries,workspace_inventory,...metadata}=row(summary.source_languages);
        const {items,groups,adapters,limited,skipped,omitted,item_limit,scope_unavailable,count_complete,...extra}=row(entries);
        if(!Array.isArray(items)&&entries!=null)metadata.entries=entries;
        else if(Object.keys(extra).length)metadata.entries=extra;
        if(Object.keys(metadata).length)fields.source_languages=metadata;
        else delete fields.source_languages;
        delete fields.graph_context_used;
        const {source_checks,...completion}=row(summary.audit_completion);
        if(Array.isArray(source_checks)){
            if(Object.keys(completion).length)fields.audit_completion=completion;
            else delete fields.audit_completion;
        }
    }
    for(const key of ['sast_skill_selection','sast_loaded_skills','sast_review_skill','sca_denoise_skill']){
        const skills=Array.isArray(fields[key])?fields[key]:[fields[key]];
        if(skills.every(skill=>typeof row(skill).name==='string' && Object.keys(row(skill)).every(k=>['name','skill_type','project_bound','reason','hash'].includes(k))))delete fields[key];
    }
    return fields;
}

function SourceContext({summary}: {summary: NonNullable<Scan['summary']>}) {
    const inventory = summary.source_languages;
    if (!inventory || typeof inventory !== 'object') return null;
    const data = inventory as Record<string, unknown>;
    const counts = data.file_counts && typeof data.file_counts === 'object'
        ? Object.entries(data.file_counts).filter(([, count]) => typeof count === 'number')
        : [];
    const files = data.workspace_inventory as {listed:number;read:number;failed:number;directory_errors:number}|undefined;
    const inventoryEntries = data.entries as {items?: {file: string; line: number; basis: string}[];
        adapters?: string[]; limited?: boolean; skipped?: number; scope_unavailable?:boolean;
        omitted?:number; item_limit?:number; count_complete?:boolean;
        groups?:Record<string,{found:number;listed:number}>} | undefined;
    const ruleCoverage = data.rules as {parsing_warning_count?:number; recovered_dockerfiles?:string[];
        parsing_locations?:{file:string;line:number|null;end_line:number|null}[]} | undefined;
    const entryGroups = {source:'项目源码', examples:'示例', tests:'测试'};
    const completion = summary.audit_completion as {source_checks?: {
        id:string; kind:string; file:string; line:number; basis:string; status:string; reason?:string
    }[]} | undefined;
    const statuses:Record<string,string> = {confirmed:'已确认', rejected:'已排除', pending:'待复核',
        unverified:'证据不足', out_of_scope:'超出范围'};
    const entryChecks = completion?.source_checks?.filter(check=>check.kind==='entry');
    const sources: Record<string, string> = {
        configured: '项目配置', source_files: '源码文件', manifest: '依赖声明', unknown: '未识别',
    };
    return <section className="panel source-context"><div className="panel-title"><h2>源码审计上下文</h2></div><dl className="fact-grid"><div>
        <dt>知识图谱</dt><dd>{summary.graph_context_used === true ? '本次已加载' :
            summary.graph_context_used === false ? '本次未加载' : '无加载记录'}</dd></div>
        <div><dt>主语言</dt><dd>{typeof data.primary === 'string' ? displayValue('language',data.primary) : '未识别'}</dd></div>
        <div><dt>识别依据</dt><dd>{sources[String(data.source)] ?? '无记录'}</dd></div>
        <div className="fact-wide"><dt>工作区源码文件</dt><dd>{counts.map(([name, count]) => displayValue('language',name) + ' ' + count).join('、') || '无文件计数'}</dd></div>
    </dl>{files && <p className={files.failed || files.directory_errors ? 'notice warning' : 'muted'}>
        工作区完整读取 {files.read} / {files.listed} 个源码文件
        {!!files.failed && `，读取失败 ${files.failed} 个`}
        {!!files.directory_errors && `，无法遍历 ${files.directory_errors} 个目录，文件总数未知`}。清点范围为整个工作区，模型审查范围另计。
    </p>}{!!ruleCoverage?.recovered_dockerfiles?.length && <p>已用等义的空参数写法复扫 Dockerfile · {ruleCoverage.recovered_dockerfiles.join('、')}</p>}
    {!!ruleCoverage?.parsing_warning_count && <div className="notice warning"><strong>Semgrep 源码解析不完整 · {ruleCoverage.parsing_warning_count} 条警告</strong>
        <p>有解析警告的位置可能只有部分规则覆盖。</p>
        {ruleCoverage.parsing_locations?.map((location,index)=><p key={index}>{location.file}{location.line?`:${location.line}`:''}{location.end_line&&location.end_line!==location.line?`–${location.end_line}`:''}</p>)}
    </div>}
    {Array.isArray(inventoryEntries?.items) && <section className="fact-section"><h4>本次范围的入口候选 · {inventoryEntries.items.length} 项</h4>
        <p>{inventoryEntries.adapters?.length ? inventoryEntries.adapters.join('、')+'。' : ''}按声明位置识别，审查结论见任务复核记录。</p>
        {inventoryEntries.groups && <p>{Object.entries(entryGroups).map(([group,label])=>{
            const counts=inventoryEntries.groups?.[group];
            return `${label} ${counts?.found ?? 0} 项，列出 ${counts?.listed ?? 0} 项`;
        }).join('；')}</p>}
        {entryChecks && <p>入口复核结果 · {Object.entries(statuses).map(([status,label])=>
            label+' '+entryChecks.filter(check=>check.status===status).length).join('、')}</p>}
        {inventoryEntries.scope_unavailable && <p>未取得变更文件清单，本次入口范围未知。</p>}
        {!!inventoryEntries.omitted && <p>入口清单最多列出 {inventoryEntries.item_limit} 项，优先列出项目源码，另有 {inventoryEntries.omitted} 项未列出。</p>}
        {inventoryEntries.count_complete===false && <p>已达到源码读取上限，入口统计只覆盖已读取的文件。</p>}
        {inventoryEntries.limited && inventoryEntries.count_complete===undefined && <p>达到清点上限，入口清单不完整。</p>}
        {!!inventoryEntries.skipped && <p>有 {inventoryEntries.skipped} 个文件无法解析或超过大小限制。</p>}
        <Records data={inventoryEntries.items} render={item=><>{item.file}:{item.line} · {item.basis}</>}/>
    </section>}{Array.isArray(completion?.source_checks) && <section className="fact-section">
        <h4>入口与规则复核记录 · {completion.source_checks.length} 项</h4>
        <Records data={completion.source_checks} render={check=><><strong>
            {check.kind==='entry'?'入口':check.kind==='region'?'图谱区域':'规则'} · {check.basis}</strong> {check.file}{check.line ? ':'+check.line : ''}
            <p>{statuses[check.status] || check.status} · {(check.reason && readable(check.reason)) || '尚无复核理由'}</p></>}/>
    </section>}</section>;
}

function ScanSkillSummary({summary}: {summary: NonNullable<Scan['summary']>}) {
    const selected = Array.isArray(summary.sast_skill_selection) ? summary.sast_skill_selection : [];
    const loaded = Array.isArray(summary.sast_loaded_skills) ? summary.sast_loaded_skills :
        (summary.sast_review_skill ? [summary.sast_review_skill] : []);
    const selectedOnly = selected.filter(item=>!loaded.some(entry=>entry?.name===item?.name));
    const entries = [
        ...loaded.map(entry=>({entry,stage:'SAST 源码审计',status:'已加载'})),
        ...selectedOnly.map(entry=>({entry,stage:'SAST 源码审计',status:'已选择，暂无加载记录'})),
        ...(summary.sca_denoise_skill ? [{entry:summary.sca_denoise_skill,stage:'SCA 依赖降噪',status:'已加载'}] : []),
    ].filter(({entry})=>typeof entry?.name==='string');
    if (!entries.length && !Array.isArray(summary.sast_skill_selection)) return null;
    return <section className="panel"><div className="panel-title"><h2>本次扫描技能</h2></div>
        {entries.map(({entry,stage,status})=><p key={stage+entry.name}><strong>{entry.name}</strong> · {stage} · {status}
            {entry.skill_type==='generic' && ' · 通用技能'}{entry.skill_type==='project_specific' && ' · 项目专属技能'}
            {typeof entry.project_bound==='boolean' && (entry.project_bound?' · 已绑定本项目':' · 无项目绑定')}
            <br/>{readable(entry.reason)} <small title={entry.hash}>{entry.hash?.slice(0,19)}</small></p>)}
        {Array.isArray(summary.sast_skill_selection) && !selected.length && !loaded.length && <p>SAST 源码审计未选择额外技能。</p>}
        {!!loaded.length && <p>加载记录表示技能正文已写入审计提示词。单次扫描未测量各技能新增的发现数量。</p>}
    </section>;
}

export function ScanDetail({ id }: {id: string}) {
    const identity = useIdentity();
    const [version] = useUIVersion();
    const modern = version === 'v2';
    const [revision, refresh] = useState(0);
    const result = useRemote<Scan>(`/api/scans/${id}`, revision);
    const scan = result.data;
    const members = useRemote<Member[]>(scan?.project_id&&identity.can('projects')?`/api/projects/${scan.project_id}/members`:undefined);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string>();
    const [tab, setTab] = useState('findings');
    const editor = scan?.capabilities?.manage ?? (identity.canWrite('scans')&&(identity.user.role==='admin'||identity.permissions.roles.scans==='module_admin'||members.data?.some(member=>member.user_id===identity.user.id&&['owner','editor'].includes(member.role))));
    const active = !!scan&&isActive(scan.status);
    const retryAllowed = scan?.trigger_type !== 'pr_webhook';
    useEffect(()=>{
        if (!active) return;
        const timer = setTimeout(()=>refresh(value=>value+1),3000);
        return ()=>clearTimeout(timer);
    },[active,scan]);
    async function cancel() {
        setBusy(true);
        setError(undefined);
        try { await post(`/api/scans/${id}/cancel`,{}); refresh(value=>value+1); }
        catch (error) { setError(explain(error)); }
        finally { setBusy(false); }
    }
    return <>
        <nav className="task-links" aria-label="任务导航"><Link className="breadcrumb" href="/scans">← 扫描任务</Link>
        {scan?.project_id&&identity.can('projects')&&<Link className="breadcrumb" href={`/projects/${scan.project_id}`}>查看所属项目</Link>}</nav>
        <Heading eyebrow={`SCAN #${id}`} title={scan?.display_name||'扫描详情'} actions={scan&&<ScanActions id={id} editor={!!editor} status={scan.status} retryAllowed={retryAllowed}>
            {editor&&active&&<button className="danger" disabled={busy} onClick={cancel}>{busy?'正在取消…':'取消任务'}</button>}
        </ScanActions>}/>
        {error&&<p className="notice error" role="alert">{error}</p>}
        <State loading={result.loading} error={result.error}>{scan&&<>
            <section className="panel task-status">
                <div><ExecutionBadge status={scan.status} kind={scan.completion_kind}/>
                    {(!modern||active)&&<h2><ExecutionProgress scan={scan}/></h2>}
                    <CompletionNotice scan={scan}/>
                </div>
                <dl><dt>扫描类型</dt><dd>{displayValue('scan_type',scan.scan_type)}</dd>
                    <dt>所属项目</dt><dd>{scan.project_id===null?'独立任务':identity.can('projects')?<Link href={`/projects/${scan.project_id}`}>{scan.project_name}</Link>:scan.project_name}</dd>
                    <dt>创建时间</dt><dd>{formatDate(scan.created_at)}</dd>
                </dl>
            </section>
            <ScanOutcome scan={scan}/>
            {scan.result_quality&&<section className="panel"><div className="panel-title"><h2>结果核对</h2></div>
                <div className="fact-sheet"><dl className="fact-grid">{Object.entries(scan.result_quality).map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
                {scan.review_counts&&<><p>独立复核分布 · {Object.entries(scan.review_counts).map(([k,n])=>k+' '+n).join('、')}</p>
                <p className="muted">按模型发现逐条统计。复核支持不等于人工确认，缺少记录的发现保留待核对。</p></>}</div></section>}
            {Number(scan.summary?.severity_conflicts || 0)>0 && <p className="notice warning">
                有 {Number(scan.summary?.severity_conflicts)} 项发现的原始评级存在分歧，暂按较高级别展示，请复核。
            </p>}
            {scan.summary && <ScanSkillSummary summary={scan.summary}/>}
            {modern&&<Tabs value={(tab==='history'&&!(scan.scan_history?.records?.length))?'findings':tab} change={setTab} options={[
                ['findings','发现'],
                ...((scan.scan_history?.records?.length??0)>0 ? [['history',`历次对比 (${scan.scan_history!.records.length})`] as [string,string]] : []),
                ['scope','范围与覆盖'],
                ['diagnostics','证据与诊断'],
            ]}/>}
            {(!modern||tab==='scope')&&scan.summary&&<SourceContext summary={scan.summary}/>}
            {(!modern||tab==='scope')&&<section className="panel">
                <div className="panel-title"><h2>执行摘要</h2>{scan.branch&&<span className="tag">{scan.branch}</span>}</div><Detail field="summary" value={scan.summary ? executionFields(scan.summary,scan.completion_kind) : null}/>
            </section>}
            {modern&&tab==='scope'&&hasSourceLedger(scan)&&<SourceAudit id={id} active={active} revision={revision}/>}
            {(!modern||tab==='findings')&&<ScanFindings scan={scan} modern={modern}/>}
            {((modern&&tab==='history')||!modern)&&<RepeatHistory key={scan.id} scan={scan}/>}
            {(!modern||tab==='diagnostics')&&<ScanExtras ledger={hasSourceLedger(scan)} summary={scan.summary} key={version} modern={modern} retryAllowed={retryAllowed} id={id} editor={!!editor} active={active} revision={revision}/>}
        </>}</State>
    </>;
}
