import type { Scan } from './api';
import { Badge, isActive } from './ui';
import { AuditProgress, hasSourceLedger } from './source-audit';
import type { AuditSummary } from './source-audit';

export function ExecutionBadge({status,kind}: {status:string;kind?:string|null}) {
    if(status==='completed_partial'||status==='completed'){
        if(kind==='review_pending')return <span className="badge completed_partial">已完成 · 待复核</span>;
        if(kind==='coverage_unknown')return <span className="badge completed_partial">执行结束 · 覆盖未知</span>;
        if(kind==='coverage_limited')return <span className="badge completed_partial">已完成 · 覆盖受限</span>;
    }
    return status === 'completed' ? <span className="badge completed">执行结束</span> : <Badge value={status}/>;
}

export function CompletionNotice({scan}:{scan:Scan}){
    const summary=scan.summary||{};
    if(scan.completion_kind==='review_pending'){
        const audit=summary.audit_completion as {finding_reviews?:{status?:string;reason?:string}[]};
        const pending=Array.isArray(audit?.finding_reviews)?audit.finding_reviews.filter(r=>r?.status==='待复核'):[];
        const timed=pending.filter(r=>r.reason?.includes('超时')).length;
        const absent=scan.review_counts?.['缺少复核记录']||0;
        return <p className="notice warning">源码扫描已结束，{pending.length?pending.length+' 条记录':'部分记录'}仍待独立复核。{timed>0&&('其中 '+timed+' 条复核超时。')}{absent>0&&('另有 '+absent+' 条发现缺少复核记录。')}已保留扫描结果。</p>;
    }
    if(scan.completion_kind==='coverage_unknown')return <p className="notice warning">本次未识别到依赖组件，无法判断依赖风险。请确认上传内容包含项目清单和锁文件。</p>;
    if(scan.completion_kind==='coverage_limited'){
        const versions=Number(scan.coverage_counts?.versions??summary.sca_version_gaps??0),links=Number(scan.coverage_counts?.missing??summary.sca_unresolved??0);
        return <p className="notice warning">依赖扫描已结束。{versions>0&&versions+' 个直接依赖的实际版本未确认。'}{links>0&&links+' 条记录缺少组件或公告关联。'}请复核覆盖缺口，未自动结案。</p>;
    }
    return scan.error_message?<p className="notice error">{/SoftTimeLimitExceeded|Scan exceeded Celery time limit/.test(scan.error_message)?'任务达到队列执行时限，审计未完成。已保存的发现可在下方查看。':scan.error_message}</p>:null;
}

type ScanActivity = {
    phase?: string;
    stage_completed?: number;
    stage_total?: number;
    elapsed_seconds?: number;
    findings_saved?: number;
};

export function ExecutionProgress({scan}: {scan:Scan}) {
    if (isActive(scan.status) && scan.summary?.execution_flow === 'autonomous_cli') {
        const activity = scan.summary.scan_activity as ScanActivity | undefined;
        const saved = activity?.findings_saved ?? 0;
        const done = activity?.stage_completed;
        const tot = activity?.stage_total;
        const hasStage = typeof done === 'number' && typeof tot === 'number' && tot > 0;
        if (activity?.phase === 'independent_review' && hasStage) {
            const pct = Math.min(99, Math.max(scan.progress || 50, 50 + Math.floor(40 * done / tot)));
            return <><span>蓝方独立复核 · {done}/{tot} 批 · 已保存 {saved} 条发现</span><progress aria-label="蓝方独立复核进度" max={100} value={pct}/></>;
        }
        if (activity?.phase === 'source_batch' && hasStage) {
            const pct = Math.min(50, Math.max(scan.progress || 20, 20 + Math.floor(30 * done / tot)));
            return <><span>红方并发审计 · {done}/{tot} 批 · 已保存 {saved} 条发现</span><progress aria-label="红方并发审计进度" max={100} value={pct}/></>;
        }
        return <><span>自主审计进行中 · 已保存 {saved} 条发现</span><progress aria-label="自主审计进行中"/></>;
    }
    const audit = scan.summary?.audit as AuditSummary | undefined;
    const audited = audit && (audit.units_total || 0) > 0;
    const value = audited ? Math.floor(100 * (audit.units_reviewed || 0) / audit.units_total!)
        : scan.status === 'completed' ? scan.progress : Math.min(scan.progress, 99);
    return <><span>{audited ? '审计覆盖' : '执行进度'} · {value}%</span><progress aria-label={audited?'审计覆盖':'执行进度'} max={100} value={value}/></>;
}

export function ScanOutcome({scan}: {scan:Scan}) {
    const summary = scan.summary || {};
    const retest = scan.scan_mode === 'retest' || summary.retest === true;
    const count = (key:string) => typeof summary[key] === 'number' ? Number(summary[key]) : undefined;
    const needsReview = count('needs_review');
    const unavailable = /AI_NOT_CONFIGURED|not configured|endpoint is disabled/i.test(scan.error_message || '');
    if (hasSourceLedger(scan)) return <AuditProgress value={summary.audit as AuditSummary} active={isActive(scan.status)}/>;
    if (!retest && summary.execution_flow === 'autonomous_cli') {
        const activity = summary.scan_activity as ScanActivity | undefined;
        const saved = scan.findings?.length ?? activity?.findings_saved ?? count('total');
        const mins = Math.floor((activity?.elapsed_seconds ?? 0) / 60);
        const done = activity?.stage_completed;
        const tot = activity?.stage_total;
        const hasStage = typeof done === 'number' && typeof tot === 'number' && tot > 0;
        let detail: string;
        if (isActive(scan.status)) {
            if (activity?.phase === 'independent_review' && hasStage) {
                detail = `蓝方独立证据复核中（已完成 ${done}/${tot} 批），已运行 ${mins} 分钟。全部批次复核结束后将统一回写这 ${saved ?? 0} 条发现的最终确认结论。`;
            } else if (activity?.phase === 'source_batch' && hasStage) {
                detail = `红方并发源码审计中（已完成 ${done}/${tot} 批），已运行 ${mins} 分钟，已暂存 ${saved ?? 0} 条候选发现。`;
            } else {
                detail = `已运行 ${mins} 分钟。${saved === undefined ? '发现数量暂不可用。' : `已保存 ${saved} 条发现。`}`;
            }
        } else {
            detail = `执行已结束。${saved === undefined ? '发现数量暂不可用。' : `已保存 ${saved} 条发现。`}`;
        }
        return <section className="panel scan-audit-state" aria-label="源码审计执行状态"><h2>源码审计</h2><p>{detail}</p></section>;
    }
    if (!retest && !unavailable) return null;
    const active = isActive(scan.status);
    const incomplete = !active && (scan.status !== 'completed' || !!scan.error_message || (needsReview || 0) > 0);
    return <section className="panel verification-outcome" aria-label="验证结果">
        <h2>验证结果</h2>
        <p className={incomplete ? 'notice warning' : 'muted'}>{active ? '验证尚在执行，请等待实际结果。' : unavailable ? '模型未配置，验证未完成，需要复核。' : incomplete ? '存在未完成或需要复核的项目，请结合错误与执行日志处理。' : '执行已结束，请按各项验证结论处理。'}</p>
        {retest && <dl className="verification-counts">{[['total','复测总数'],['fixed','已修复'],['still_open','仍未修复'],['needs_review','需要复核']].map(([key,label])=><div key={key}><dt>{label}</dt><dd>{count(key) ?? '未返回'}</dd></div>)}</dl>}
        <p className="muted">任务执行状态表示处理流程是否结束；漏洞是否修复以验证结论为准。</p>
    </section>;
}
