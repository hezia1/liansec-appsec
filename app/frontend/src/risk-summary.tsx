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

export function ReviewNote({value}:{value:unknown}){
    if(!value||typeof value!=='object')return null;
    const note=value as Record<string,string>;
    return <dl className="risk-evidence">{['原因','已有依据','缺少证据'].map(key=>note[key]&&<div key={key}><dt>{key}</dt><dd>{note[key]}</dd></div>)}</dl>;
}
