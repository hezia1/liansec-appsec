import { useEffect, useState } from 'react';
import { ExecutionBadge } from './scan-outcome';
import { formatDate, isActive, Link, State, useRemote } from './ui';
import { Download } from './workbench';

type LatestScan = {
    completion_kind?:string|null; kind:'sca'|'sast'; task_id:number; status:string; branch?:string; created_at:string;
    sbom_id?:number|null; matching_status?:string|null;
    report:{type:'scan'|'sbom';id:number}|null;
};

export function LatestProjectReports({id}:{id:string}) {
    const [revision,refresh]=useState(0);
    const result=useRemote<LatestScan[]>(`/api/scans/projects/${id}/latest-reports`,revision);
    useEffect(()=>{
        if(!result.data?.some(scan=>isActive(scan.status))) return;
        const timer=setTimeout(()=>refresh(n=>n+1),4000);
        return ()=>clearTimeout(timer);
    },[result.data]);
    return <section className="panel"><div className="panel-title"><h2>最近扫描</h2></div>
        <State loading={result.loading} error={result.error}>
        {result.data?.length?<ul className="workspace-list latest-project-scans">{result.data.map(scan=><li key={scan.kind}>
            <div><Link href={`/scans/${scan.task_id}`}>{scan.kind==='sca'?'软件供应链（SCA）':'源码审计（SAST）'} · #{scan.task_id}</Link>
            <small>{[scan.branch,formatDate(scan.created_at)].filter(Boolean).join(' · ')}</small>
            {scan.matching_status && scan.matching_status!=='已完成' && <small className="notice warning">漏洞匹配 · {scan.matching_status}</small>}</div>
            <ExecutionBadge status={scan.status} kind={scan.completion_kind}/>
            {scan.report?<Download path={`/api/report-shares/html?report_type=${scan.report.type}&resource_id=${scan.report.id}`} filename={`liansec-${scan.kind}-${scan.task_id}.html`}>下载报告</Download>
            :<span className="muted">{isActive(scan.status)?'等待扫描完成':'本次没有可下载的报告'}</span>}
            {scan.kind==='sca'&&scan.sbom_id&&<Download path={`/api/projects/${id}/sbom/download?sbom_id=${scan.sbom_id}`} filename={`liansec-sca-${scan.task_id}-sbom-${scan.sbom_id}.cdx.json`}>下载 SBOM</Download>}
        </li>)}</ul>:<p className="state compact">此项目还没有 SCA 或 SAST 扫描记录。</p>}</State>
    </section>;
}
