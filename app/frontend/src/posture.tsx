import { useState } from 'react';
import { useIdentity } from './auth';
import { formatDate, useRemote,State,navigate } from './ui';
import { items,row,Table,text } from './workbench';
import type { Row } from './workbench';
const grades=[['A','0–9','低'],['B','10–29','较低'],['C','30–49','中等'],['D','50–74','高'],['F','75–100','很高']];
export function PostureSummary({data}:{data:Row}){
 const severity=row(data.severity_distribution),distribution=row(data.grade_distribution);
 return <><div className="metric-grid">{[['total_projects','可见项目','个'],['total_scans','累计扫描任务','次'],['total_open_findings','待处理风险','条记录'],['avg_risk_score','平均项目风险分数','/ 100']].map(([key,title,unit])=><article className="metric" key={key}><span>{title}</span><strong>{data[key]==null?'暂无':text(data[key])} <small>{unit}</small></strong></article>)}</div><p className="muted">待处理数量按去重台账统计，包含待复核和未完成检查的记录。</p><div className="detail-grid"><section className="panel"><h2>待处理风险等级</h2>{[['critical','严重'],['high','高危'],['medium','中危'],['low','低危'],['info','信息项']].map(([key,title])=><div className="distribution-row" key={key}><span>{title}</span><meter min={0} max={Math.max(1,...Object.values(severity).map(Number))} value={Number(severity[key]||0)}/><strong>{Number(severity[key]||0)} 条</strong></div>)}</section><section className="panel"><h2>项目风险等级分布</h2>{grades.map(([grade,range,title])=><div className="distribution-row" key={grade}><span>{grade} · {title}风险<br/><small>{range} 分</small></span><meter min={0} max={Math.max(1,...Object.values(distribution).map(Number))} value={Number(distribution[grade]||0)}/><strong>{Number(distribution[grade]||0)} 个项目</strong></div>)}</section></div><details className="panel"><summary>这些数字如何计算？</summary><p>项目风险分数为 0～100，越高表示需要优先处理。计算综合源码发现、依赖风险、动态验证证据和问题积压时间；此处显示各项目分数的平均值。</p><p>A：0～9；B：10～29；C：30～49；D：50～74；F：75～100。等级分布统计每个区间里的项目数量。</p><p>扫描总数包含不同状态的历史任务；待处理记录以服务端当前发现状态为准。低分可能来自扫描数据不足，不能单凭低分认定项目安全。</p></details></>;
}
export function PostureRanking(){const identity=useIdentity();const data=useRemote<unknown>('/api/aspm/projects/risk');const risks=items(data.data).map(v=>({id:v.project_id,project_name:v.project_name,score:v.score,grade:v.grade,last_scan_at:v.last_scan_at}));return <section className="panel"><h2>项目风险排序</h2><p className="muted">按项目风险分数从高到低排列。可打开项目查看发现和处理情况。</p><State loading={data.loading} error={data.error}><Table data={risks} columns={['project_name',{key:'score',title:'风险分数（0～100）'},{key:'grade',title:'风险等级'},'last_scan_at']} open={identity.can('projects')?v=>navigate('/projects/'+v.id):undefined}/></State></section>;}

export function PostureSla() {
    const identity = useIdentity();
    const [mine, setMine] = useState(false);
    const {data, loading, error} = useRemote<Row>('/api/aspm/sla'+(mine?'?mine=true':''));
    const counts = row(data?.counts);
    const deadlines = items(data);
    const trend = items(data?.trend);
    const actions = items(data?.actions);
    return <section className="panel">
        <div className="panel-title">
            <h2>漏洞处置时限</h2>
            <label className="checkbox"><input type="checkbox" checked={mine} onChange={e=>setMine(e.target.checked)}/> 只看我的提醒</label>
        </div>
        <State loading={loading} error={error}>{data && <>
            <p>临近到期 {text(counts.due_soon)} 条 · 已超期 {text(counts.overdue)} 条</p>
            {data.days_by_severity && <p className="muted">
                自首次发现计时。严重 {text(row(data.days_by_severity).CRITICAL)} 天、高危 {text(row(data.days_by_severity).HIGH)} 天、中危 {text(row(data.days_by_severity).MEDIUM)} 天，到期前 {text(data.notice_hours)} 小时提醒。
            </p>}
            {deadlines.length ? <Table data={deadlines} columns={[
                'project_name', 'branch', 'title', 'severity',
                {key:'stage', title:'时限状态', render:v=>v.stage==='overdue'?'已超期':'临近到期'},
                {key:'due_at', title:'到期时间', render:v=>formatDate(String(v.due_at))},
                {key:'reminded_at', title:'我的站内提醒', render:v=>v.reminded_at?formatDate(String(v.reminded_at)):'—'},
            ]} open={identity.can('projects') ? v=>navigate('/projects/'+v.project_id) : undefined}/> :
                <p>{mine?'当前没有待处理的站内提醒。':'当前可见项目没有临近到期或超期的漏洞。'}</p>}
            {Number(counts.due_soon)+Number(counts.overdue)>deadlines.length && <p>当前显示最早到期的 {deadlines.length} 条。</p>}
            <details><summary>每日处置时限记录</summary>{trend.length ? <Table data={trend} columns={[
                {key:'day',title:'日期（UTC）'},{key:'due_soon',title:'临近到期'},
                {key:'overdue',title:'已超期'},{key:'disposed',title:'已处置存量'},
            ]}/> : <p>等待定时任务生成首份记录。</p>}</details>
            <details><summary>近期人工处置记录</summary>{actions.length ? <Table data={actions} columns={[
                'project_name','title','status',{key:'actor',title:'操作人'},
                {key:'timestamp',title:'操作时间',render:v=>formatDate(String(v.timestamp))},
                {key:'reason',title:'处置理由'},
            ]}/> : <p>暂无人工状态变更。</p>}</details>
        </>}</State>
    </section>;
}
