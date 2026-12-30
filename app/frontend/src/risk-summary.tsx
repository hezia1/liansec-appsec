import type { ReactNode } from 'react';
import './risk-summary.css';

export function RiskSummary({value}:{value:unknown}){
    if(!value || typeof value!=='object')return null;
    const counts=Object.entries(value).filter(([key,n])=>key!=='重复发现'&&typeof n==='number');
    const duplicates=Number((value as Record<string,unknown>)['重复发现']||0);
    return <section className="panel risk-summary">
        <div className="panel-title"><h2>台账分类</h2><span>去重后 {counts.reduce((n,[,v])=>n+Number(v),0)} 条</span></div>
        <dl>{counts.map(([label,n])=><div key={label}><dt>{label}</dt><dd>{Number(n).toLocaleString()}</dd></div>)}</dl>
        <p className="muted">已识别 {duplicates} 次重复发现，不计入合计。按项目、分支、扫描来源及指纹归并。依赖公告单独统计，待处理等级分布只含尚未关闭且未排除的风险。</p>
    </section>;
}

function splitReviewPoints(raw: string): string[] {
    const normalized = raw.replace(/\r\n/g, '\n').trim();
    if (!normalized) return [];
    const lines = normalized.includes('\n')
        ? normalized.split('\n')
        : normalized.split(/。；\s*|；\s*(?=(?:分项核验|refs?\s+\d|DELETE|POST|PUT|GET|PATCH|SecurityConfig|@|[A-Z][A-Za-z0-9_]+))/);
    const points: string[] = [];
    const seen = new Set<string>();
    for (const part of lines) {
        const cleaned = part.replace(/^[\s•·\-;；]+/, '').replace(/[;；]+$/, '').trim();
        if (!cleaned || seen.has(cleaned)) continue;
        seen.add(cleaned);
        points.push(cleaned);
    }
    return points.length ? points : [normalized];
}

function renderReviewSegment(text: string): ReactNode {
    const parts = text.split(/(\(source_anchors\[[^\]]+\]\))/g);
    if (parts.length === 1) return text;
    return parts.map((part, idx) =>
        /^\(source_anchors\[[^\]]+\]\)$/.test(part)
            ? <code key={idx} className="risk-ref-chip">{part.slice(1, -1)}</code>
            : <span key={idx}>{part}</span>,
    );
}

export function ReviewNote({value}:{value:unknown}){
    if(!value||typeof value!=='object')return null;
    const note=value as Record<string,string>;
    const entries = (['原因','已有依据','缺少证据'] as const).filter(key => !!note[key]?.trim());
    if (!entries.length) return null;
    return <dl className="risk-evidence">{entries.map(key => {
        const points = splitReviewPoints(note[key]);
        return <div key={key}>
            <dt>{key}</dt>
            <dd>
                {points.length > 1 ? <ul className="risk-evidence-list">
                    {points.map((point, idx) => <li key={idx}>{renderReviewSegment(point)}</li>)}
                </ul> : renderReviewSegment(points[0])}
            </dd>
        </div>;
    })}</dl>;
}
