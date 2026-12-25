type Fields = Record<string,unknown>;
export const objectOf=(v:unknown):Fields=>v && typeof v==='object' && !Array.isArray(v)? v as Fields:{};
export const present=(v:unknown):boolean=>v!=null && (typeof v==='string'?!!v.trim():typeof v==='object'?Object.keys(v).length>0:true);

// For output only. Keep original paths and evidence intact for actions and API requests.
export function readable(value:string){
    if(typeof value!=='string')return '';
    return value.replace(/\/app\/data\/workspaces\/[^/\s，。]+(?:\/|$)/g,'./')
        .replace(/\$2[aby]\$\d\d\$[./\w]{53}/g,'[哈希已隐藏]')
        .replace(/\bBearer\s+[\w.~+/=-]+/gi,'Bearer [已隐藏]')
        .replace(/((?:\b(?:password|passwd|api[_-]?key|secret|access_token|auth_token|token|client_secret)|密码|口令)["']?\s*[:=：]\s*)(?:"[^"]*"|'[^']*'|[^\s,;，。)）]+)/gi,'$1[已隐藏]')
        .replace(/((?:默认密码|默认口令|默认(?=\s+[a-zA-Z0-9_]*\d))\s+)[^\s，。)）]+/gi,'$1[已隐藏]')
        .replace(/(\b[a-z][\w+.-]{1,20}:\/\/)[^/\s@]+@/g,'$1[已隐藏]@');
}

const pick=(data:Fields,keys:string[])=>Object.fromEntries(keys.filter(k=>present(data[k])).map(k=>[k,data[k]]));
const list=(v:unknown)=>Array.isArray(v)?v:[];
export function reviewRows(data:Fields){
    const reviews=list(data.candidate_reviews);
    const matches=new Map(reviews.map(r=>[r?.id,r]));
    return [...reviews,...list(data.candidate_decisions).filter(d=>{
        const other=matches.get(d?.id);
        return !other || !d?.id || !Object.entries(objectOf(d)).every(([k,v])=>JSON.stringify(other[k])===JSON.stringify(v));
    })];
}

export function diagnostics(data:Fields){
    const graph=objectOf(data.dependency_graph),audit=objectOf(data.audit_completion);
    const extractors=pick(graph,['extractors','diagnostics','java_resolver','graph_component_candidates']);
    if(JSON.stringify(graph.extractors)===JSON.stringify(graph.diagnostics))delete extractors.diagnostics;
    const batches=pick(audit,['candidate_batches','candidate_artifact_path','pending_candidate_ids','finding_reviews']);
    return {
        reviews:reviewRows(audit),
        resolution:extractors,
        execution:{...pick(data,['execution_flow','audit','container_iac_targets','grype_error']),...batches},
    };
}

export function summaryView(data:Fields){
    const out={...data};
    for(const key of ['execution_flow','audit','container_iac_targets','grype_error'])delete out[key];
    if(data.grype_error)out.coverage_warnings=[data.coverage_warnings,'依赖检查发生错误，请查看诊断记录。'].flat().filter(Boolean);
    if(data.dependency_graph && typeof data.dependency_graph==='object'){
        const graph=objectOf(data.dependency_graph);
        out.dependency_graph=pick(graph,['components_total','total_components','edge_components','direct_count','transitive_count','unknown_count','coverage_ratio','coverage','status','edge_count','relation_counts','partial_reasons','limitations','warning','error']);
    }
    if(data.audit_completion && typeof data.audit_completion==='object'){
        const audit=objectOf(data.audit_completion);
        const coverage=pick(audit,['rule_candidates','source_hints','candidates_reviewed','candidates_pending','rule_scan_success','reported','batches_total','batches_completed','pending','reason','limitations','warning','error']);
        if(coverage.candidates_reviewed==null){
            const ids=new Set(reviewRows(audit).map(r=>r?.id).filter(Boolean));
            if(ids.size)coverage.candidates_reviewed=ids.size;
        }
        out.audit_completion=coverage;
    }
    return out;
}
