import { present, readable, reviewRows, summaryView } from './report-view';
import { extraLabels,displayValue,choiceLabel } from './presentation';
import { useEffect, useId, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { api, ApiError, explain, session } from './api';
import { Badge, Dialog, formatDate, navigate, State, useDebouncedValue, useRemote } from './ui';
import { getLoadedContracts, useContracts } from './contracts-loader';
import type { ContractOperation, ContractSchema, ContractsBundle } from './contracts-loader';

export type Row = Record<string, unknown>;
export type Schema = ContractSchema;
type Contract = ContractOperation;
export const row = (value: unknown): Row => value && typeof value === 'object' && !Array.isArray(value) ? value as Row : {};
export function items(value: unknown): Row[] {
    if (Array.isArray(value)) return value.map(row);
    const data = row(value);
    for (const key of ['items', 'results', 'data', 'tasks', 'reports', 'findings', 'components', 'nodes', 'events', 'messages', 'targets', 'rules', 'skills', 'projects', 'trends', 'vulns', 'facts'])
        if (Array.isArray(data[key])) return (data[key] as unknown[]).map(row);
    return [];
}
export const text = (value: unknown): string => value == null ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value);
export const idOf = (value: Row) => text(value.id ?? value.key);
const labels: Record<string, string> = {
    page:"页码", page_size:"每页条数", in:"参数位置",
    final_severity:'最终严重程度',final_bounty_amount:'最终赏金金额',final_eligibility_result:'最终资格结论',final_operator_reply:'对外回复',reviewer_comment:'审阅意见',false_positive_reason:'误报原因',confirm_global_impact:'确认影响全局技能',proposal_scope:'作用范围',skill_display_name:'技能',expires_label:'有效期',force_refresh:'强制刷新',credential_required:'需要认证凭据',credential_configured:'已配置认证凭据',phase:'执行阶段',notification_status:'通知状态',execution_number:'执行序号',has_skill_source:'已有技能文件',
    is_internal:'内部组件标记', internal_override:'手动归属设置', force:'强制重新生成', dependency_relation:'依赖关系', graph_status:'图谱状态', graph_coverage:'关系覆盖率', partial_reasons:'覆盖限制', needs_review:'需要复核', still_open:'仍未修复', ai_generated:'模型生成', is_stale:'计划已过期', levers:'升级支点', recommendations:'升级建议', check_only:'仅查询已有结果',
    effective_severity:'当前严重程度', retest_eligible:'可复测', merge_eligible:'可合并', informational:'提示', merged_from_ids:'已合并的漏洞编号',
    review_status:'审阅状态', periodic_status:'验证阶段', periodic_result:'验证结果', finding_ids:'发现编号列表', needs_credential:'需要凭据', credential_data:'替换凭据数据', test_auth_type:'验证认证方式', test_auth_config:'替换认证配置', vuln_type:'漏洞类型', proposal_json:'动作草稿内容', approved_payload:'确认发送的内容', provided_bindings:'秘密绑定', admin_shared:'管理员共享', allow_private_http:'允许私有 HTTP 地址', time_window_start:'时间窗口开始', time_window_end:'时间窗口结束', dedup_candidate_limit_override:'重复候选检查上限', deployment_context:'部署环境说明',
    fact_key:'知识标识', summary:'摘要', body:'正文', pinned:'置顶', label:'关系说明',
    vendor_name:'供应商名称', enable_ai_scan:'源码 AI 审计', enable_sca_mode:'依赖分析策略', severity_threshold:'阻断严重度', auto_comment:'自动评论', max_findings_before_block:'阻断发现数量', branch_include:'包含分支', branch_exclude:'排除分支', enabled:'启用', app_id:'应用编号', secret:'签名秘密', allow_private_network:'允许私有网络回调', url:'地址', source_project_id:'起点项目编号', target_project_id:'终点项目编号', edge_type:'关系类型', confidence:'置信度', source_fact_key:'起点知识标识', target_fact_key:'终点知识标识', asset_key:'资产知识标识', vulnerability_key:'漏洞知识标识', objective:'验证目标', last_run_at:'上次执行', next_run_at:'下次执行',
    skill_id:'技能编号', issuer_url:'身份提供方地址', client_id:'客户端编号', client_secret:'客户端秘密', scopes:'授权范围', username_claim:'用户名声明', email_claim:'邮箱声明', groups_claim:'用户组声明', authorization_endpoint:'授权端点', token_endpoint:'令牌端点', userinfo_endpoint:'用户信息端点', jwks_uri:'公钥集地址', jwks_static:'静态公钥集', role_mapping:'角色映射', project_role_mapping:'项目角色映射', expected_hash:'内容版本', branch_mapping:'分支映射', host:'主机',
    total_components:'依赖组件数', total_vulnerabilities:'依赖漏洞数', sbom_id:'SBOM 编号', critical:'严重', high:'高危', medium:'中危', low:'低危', info:'提示', sca:'依赖分析', dependency_graph:'依赖图谱', adjusted_severity:'调整后严重程度', is_fp:'误报', recommendation:'修复建议', vulnerable_code:'代码证据', log_text:'执行日志', cve_id:'漏洞编号', cwe_id:'弱点编号',
    csv_file: '项目 CSV 文件', zip_files: '源码包列表', upload_id: '已校验上传编号', project_ids: '项目编号列表', operation: '操作类型', options: '操作选项',
    id: '编号', os: '操作系统', name: '名称', title: '标题', username: '用户名', password: '密码', role: '角色', is_active: '启用',
    status: '状态', progress: '进度', severity: '严重程度', description: '说明', project_id: '项目编号', project_name: '项目名称',
    created_at: '创建时间', updated_at: '更新时间', completed_at: '完成时间', source: '来源', source_type: '来源类型',
    source_kind: '来源方式', filename: '文件名', display_name: '显示名称', report_type: '报告类型', resource_id: '资源编号',
    expires_days: '有效天数', key_prefix: '密钥前缀', expires_at: '到期时间', action: '操作', resource_type: '资源类型',
    branch: '分支', repo_url: '仓库地址', language: '语言', framework: '框架', project_type: '项目类型', member_count: '成员数',
    scope_type: '会话范围', scope_id: '范围编号', scan_type: '扫描类型', scan_mode: '扫描模式', test_type: '测试类型', test_mode: '测试模式',
    target_type: '目标类型', target_url: '目标地址', source_value: '源码地址或路径', git_ref: 'Git 引用', target_id: '目标编号',
    file: '文件', report_file: '报告文件', apk_file: 'APK 文件', skill_md: '技能文件', content: '内容', skill_name: '技能标识',
    purpose: '用途', purposes: '用途', category: '分类', categories: '分类', tags: '标签', priority: '优先级', skill_type: '技能类型',
    languages: '语言列表', frameworks: '框架列表', target_files: '目标文件', scan_config: '扫描配置', execution_mode: '执行模式',
    api_key: '接口密钥', endpoint: '服务地址', model: '模型名称', mode: '模式', provider: '提供方',
    environment: '环境名称', base_url: '基础地址', is_default: '设为默认', safe_mode: '安全模式', auth_mode: '认证方式',
    credential_profile_id: '凭据配置编号', allowed_hosts: '允许的主机', scope_allow_hosts: '范围允许的主机',
    scope_path_prefixes: '允许的路径前缀', scope_deny_paths: '排除的路径', rate_limit_per_minute: '每分钟请求上限',
    login_url: '登录地址', login_flow: '登录步骤', login_validation: '登录验证', test_identities: '测试身份',
    members: '成员', user_id: '用户编号', member_user_ids: '成员用户编号', modules: '模块权限', key: '键', value: '值',
    config: '配置', config_json: '配置 JSON', secret_refs: '秘密引用', secret_values: '秘密值', kind: '类型',
    mcp_credential_profile_id: 'MCP 凭据配置编号', mcp_server_name: 'MCP 服务名', mcp_fetch_instructions: '拉取说明',
    mcp_read_policy: 'MCP 读取策略', mcp_write_policy: 'MCP 写入策略', approval_mode: '审批方式',
    schedule_type: '调度类型', cron_expression: 'Cron 表达式', webhook_type: '通知方式', webhook_url: '通知地址',
    notify_config: '通知配置', auto_verify: '自动验证', source_text: '规则原文', structured_rules: '结构化规则', publish: '发布版本',
    bounty_enabled: '启用赏金评估', bounty_rule_version_id: '赏金规则版本', bounty_currency: '赏金币种', total_bounty: '赏金总额',
    reason: '原因', notes: '备注', message: '消息', risk_score: '风险分数', risk_grade: '风险等级', total_open: '待处理发现',
    total_projects: '项目总数', total_scans: '扫描总数', completed_scans: '已完成扫描', failed_scans: '失败扫描',
    risk_category:'统计分类', result_scope:'证据结论或用途', review_note:'复核依据', risk_counts:'台账分类', findings_by_severity: '待处理风险等级', recent_7d_scans: '近七日扫描', active_projects: '活跃项目', avg_duration_ms: '平均耗时（毫秒）',
    error_message: '错误信息', trace_id: '追踪编号', route: '请求路径', status_code: '状态码', total: '总数',
    liansec_status: '验证状态', liansec_finding_status: '发现验证状态',
    package_name: '依赖名称', version: '版本', package_version: '依赖版本', fix_version: '修复版本', license: '许可证',
    file_path: '文件路径', line_number: '代码行', vuln_name: '漏洞名称', evidence: '证据', remediation: '修复建议',
    external_title: '外部报告标题', external_url: '外部报告地址', external_id: '外部编号', submitter_handle: '提交人',
    verify_all: '验证全部发现', auth_type: '认证类型', auth_config: '认证配置', findings_count: '发现数量',
    analyze_status: '分析状态', analyze_progress: '分析进度', ai_verdict: 'AI 结论', ticket_no: '工单编号',
    enable_sast: 'AI 源码审计（SAST）', enable_sca: '依赖与供应链（SCA）', enable_sca_denoise: 'SCA AI 降噪',
    enable_container_iac: '容器与基础设施（IaC）', enable_container_iac_ai: 'IaC AI 分析', base_branch: '基线分支',
    commit_sha: '目标提交', base_commit_sha: '基线提交', tool_types: '工具类型', skill_override: '指定技能',
    sca_policy_mode: 'SCA 策略', container_iac_policy_mode: 'IaC 策略', container_iac_target: 'IaC 目标配置',
    container_iac_disabled_tools: '禁用的 IaC 工具', container_iac_skill_mode: 'IaC 技能模式',
    container_iac_skill_overrides: '指定 IaC 技能', container_iac_disabled_default_skills: '禁用的默认 IaC 技能',
    callback_url: '回调地址', ci_context: 'CI 上下文', notify: '通知配置', vuln_ids: '指定漏洞编号',
    target_name: '目标名称', target_app: '应用标识', custom_prompt: '补充分析要求', hunt_pattern: '挖掘方向',
};
export const label = (key: string) => Object.hasOwn(labels,key) ? labels[key] : Object.hasOwn(extraLabels,key) ? extraLabels[key] : readable(key.replaceAll('_', ' '));
function fieldChoices(key: string, path: string, values: Row): string[] | undefined {
    if (path.startsWith('/api/vulnerabilities/')) {
        if (key === 'status') return ['open','suppressed','accepted_risk'];
        if (key === 'adjusted_severity') return ['CRITICAL','HIGH','MEDIUM','LOW','INFORMATIONAL'];
    }
    if (key === 'role') return path.includes('/members') ? ['owner','editor','viewer'] : path.startsWith('/api/users') ? ['admin','viewer'] : undefined;
    if (path.startsWith('/api/agent-scan')) {
        if (key === 'execution_mode') return ['auto','retest','rescan'];
        if (key === 'target_type') return ['skill','mcp','plugin','ai_agent'];
        if (key === 'source_type') return values.target_type === 'ai_agent' ? ['url','archive','source_code'] : ['url','archive','source_code','mcp_address','mcp_config'];
        if (key === 'scan_mode') return ['rules_only','ai_only','rules_and_ai'];
    }
    if (key === 'scan_mode') return ['full','pr','diff','file','retest','sca','sbom','sca_denoise'];
    if (key === 'test_type') return ['web','mobile'];
    if (key === 'test_mode') return values.test_type === 'mobile' ? ['report_verify','sast_verify','hunt'] : ['pentest','report_verify','sast_verify','custom'];
    if (key === 'source_kind') return ['skill','mcp'];
    if (key === 'schedule_type') return ['hourly','daily','weekly','cron'];
    if (key === 'approval_mode') return ['manual','auto','none'];
    if (path.includes('/system/ai/')) {
        if (key === 'mode') return ['disabled','external'];
        if (key === 'provider') return ['anthropic','openai'];
    }
    return undefined;
}
export function resolveSchema(schema: Schema, bundle: ContractsBundle = getLoadedContracts()): Schema {
    if (schema.$ref) return resolveSchema(bundle.schemas[schema.$ref.split('/').pop()!] || {}, bundle);
    if (schema.anyOf) return resolveSchema(schema.anyOf.find(s => s.type !== 'null') || {}, bundle);
    return schema;
}
export function operation(method: string, path: string, bundle: ContractsBundle = getLoadedContracts()): Contract | undefined {
    const exact = bundle.operations[method + ' ' + path];
    if (exact) return exact;
    const key = Object.keys(bundle.operations).find(key => {
        const [m, template] = key.split(' ');
        return m === method && new RegExp('^' + template.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\{[^}]+\}/g, '[^/]+') + '$').test(path.split('?')[0]);
    });
    return key ? bundle.operations[key] : undefined;
}
export type Column = string | { key: string; title?: string; render?: (value: Row) => ReactNode };
export type Selection = { selected:Row[]; change:(values:Row[])=>void; actions?:ReactNode };
export function Table({ data, columns, open, selection }: { data: Row[]; columns?: Column[]; open?: (value: Row) => void; selection?:Selection }) {
    const cols: Column[] = columns || Object.keys(data[0] || {}).filter(key => !/(secret|password|token|api_key)/i.test(key)).slice(0, 7);
    if (!data.length) return <div className="state compact">暂无记录</div>;
    const selectedIds=new Set(selection?.selected.map(idOf));
    const selectPage=(checked:boolean)=>{if(!selection)return;const visible=new Set(data.map(idOf));selection.change(checked?Array.from(new Map([...selection.selected,...data].map(value=>[idOf(value),value])).values()):selection.selected.filter(value=>!visible.has(idOf(value))));};
    return <div className="table-wrap"><table><thead><tr>{selection && <th className="selection-cell"><input type="checkbox" aria-label="全选本页" checked={data.every(value=>selectedIds.has(idOf(value)))} ref={element=>{if(element)element.indeterminate=data.some(value=>selectedIds.has(idOf(value)))&&!data.every(value=>selectedIds.has(idOf(value)));}} onChange={e=>selectPage(e.target.checked)}/></th>}{cols.map(c => <th key={typeof c === 'string' ? c : c.key}>{typeof c === 'string' ? label(c) : c.title || label(c.key)}</th>)}{open && <th>详情</th>}</tr></thead><tbody>{data.map((value, index) => <tr key={String(value.id ?? value.key ?? index)}>{selection && <td className="selection-cell"><input type="checkbox" aria-label={'选择记录 #'+idOf(value)} checked={selectedIds.has(idOf(value))} onChange={e=>selection.change(e.target.checked?[...selection.selected.filter(v=>idOf(v)!==idOf(value)),value]:selection.selected.filter(v=>idOf(v)!==idOf(value)))}/></td>}{cols.map(c => {
        const key = typeof c === 'string' ? c : c.key;
        const v = value[key];
        return <td key={key}>{typeof c !== 'string' && c.render ? c.render(value) : /status$|^severity$/.test(key) && v ? <Badge value={text(v)} /> : /_at$/.test(key) && v ? formatDate(text(v)) : <span className="cell-text">{displayValue(key,v)}</span>}</td>;
    })}{open && <td><button className="text-button" onClick={() => open(value)}>查看</button></td>}</tr>)}</tbody></table></div>;
}
export function Records<T>({data, render}: {data:T[]; render:(item:T,index:number)=>ReactNode}) {
    const [position,setPosition]=useState(0);
    const size=5;
    const page=Math.min(position,Math.max(0,Math.ceil(data.length/size)-1));
    const start=page*size;
    if(!data.length) return <span className="muted">暂无记录</span>;
    return <div className="record-list">
        {data.length>size && <div className="record-pages">
            <span aria-live="polite">{start+1}–{Math.min(start+size,data.length)} / 共 {data.length} 项</span>
            <button type="button" disabled={!page} onClick={()=>setPosition(page-1)}>上一页</button>
            <button type="button" disabled={start+size>=data.length} onClick={()=>setPosition(page+1)}>下一页</button>
        </div>}
        {data.slice(start,start+size).map((item,index)=><div className="record-item" key={start+index}>{render(item,start+index)}</div>)}
    </div>;
}

function graphFields(data:Row){
    const fields={...data};
    const same=(a:unknown,b:unknown)=>typeof a==='number' && a===b;
    if(same(data.components_total,data.total_components))delete fields.total_components;
    if(same(data.coverage_ratio,data.coverage))delete fields.coverage;
    const relations={...row(data.relation_counts)};
    for(const k of ['direct','transitive','unknown']){
        if(same(relations[k],data[k+'_count']))delete relations[k];
    }
    if(Object.keys(relations).length)fields.relation_counts=relations;
    else if(data.relation_counts && !Array.isArray(data.relation_counts) && typeof data.relation_counts==='object')delete fields.relation_counts;
    return fields;
}

export function Detail({ value, field='' }: { value: unknown; field?:string }) {
    if (value == null) return <span className="muted">暂无数据</span>;
    if (Array.isArray(value)) {
        if(value.length<=12 && value.every(v=>v===null || typeof v!=='object'))
            return <span className="pre-wrap">{displayValue(field,value)}</span>;
        return <Records data={value} render={item=><Detail value={item} field={field}/>}/>;
    }
    if (typeof value !== 'object') return <span className="pre-wrap">{displayValue(field,value)}</span>;
    let data={...row(value)};
    if(field==='summary' || data.dependency_graph || data.audit_completion)data=summaryView(data);
    if(Array.isArray(data.candidate_decisions)){
        data.candidate_reviews=reviewRows(data);
        delete data.candidate_decisions;
    }
    if(field==='dependency_graph')data=graphFields(data);
    const fields=Object.entries(data)
        .filter(([,v])=>present(v))
        .filter(([key])=>!/(secret|password|token|api_key)/i.test(key) || /^(?:input_|output_|total_|prompt_|completion_)?tokens(?:_used)?$/.test(key) && typeof row(value)[key]==='number');
    const simple=fields.filter(([,v])=>!v || typeof v!=='object' || (Array.isArray(v)&&v.length<=8&&v.every(i=>typeof i!=='object')));
    const groups=fields.filter(pair=>!simple.includes(pair));
    if(!fields.length)return <div className="state compact">暂无记录</div>;
    return <div className="fact-sheet">
        {!!simple.length && <dl className="fact-grid">{simple.map(([key,v])=>
            <div key={key} className={String(v).length>42 || /^(partial_reasons|limitations|reason)$/.test(key)?'fact-wide':String(v).length>20?'fact-path':''}><dt>{label(key)}</dt><dd>
                {typeof v==='string' && readable(v)===v && /^https?:\/\//i.test(v) && /(?:url|link)$/.test(key)
                    ? <a href={v} target="_blank" rel="noopener noreferrer">{readable(v)}</a>
                    : /_at$/.test(key) && v ? formatDate(text(v)) :
                    field==='dependency_graph' && key==='status' && v==='complete' ? '达到覆盖阈值' :
                    field==='dependency_graph' && (key==='coverage_ratio'||key==='coverage') && typeof v==='number' && v>=0 && v<=1
                        ? (v*100).toFixed(2)+'%' :
                    field==='graph_layers' && typeof v==='boolean' ? (v?'已加载':'无可用数据') : displayValue(key,v)}
            </dd></div>)}</dl>}
        {groups.map(([key,v])=><section key={key} className="fact-section"><h4>{label(key)}</h4>
            <Detail value={v} field={key}/></section>)}
    </div>;
}
export function ReadPanel({ title, path, columns, revision = 0, graph = false }: { title: string; path: string; columns?: Column[]; revision?: number; graph?: boolean }) {
    const [n, refresh] = useState(0);
    const result = useRemote<unknown>(path, revision + n);
    return <section className="panel"><div className="panel-title"><h2>{title}</h2><button className="text-button" onClick={() => refresh(n + 1)}>刷新</button></div><State loading={result.loading} error={result.error}>{graph ? <Graph value={result.data} /> : Array.isArray(result.data) || items(result.data).length ? <Table data={items(result.data)} columns={columns} /> : <Detail value={result.data} />}</State></section>;
}
export function Tabs({ options, value, change }: { options: [string, string][]; value: string; change: (key: string) => void }) {
    return <nav className="tabs" aria-label="页面分区">{options.map(([key, name]) => <button key={key} className={value === key ? 'selected' : ''} aria-current={value === key ? 'page' : undefined} onClick={() => change(key)}>{name}</button>)}</nav>;
}
export function useRefresh(interval = 0) {
    const [revision, refresh] = useState(0);
    useEffect(() => {
        if (!interval || interval <= 0) return;
        const tick = () => {
            if (!document.hidden) refresh(v => v + 1);
        };
        const timer = window.setInterval(tick, interval);
        const onVisible = () => {
            if (!document.hidden) refresh(v => v + 1);
        };
        document.addEventListener('visibilitychange', onVisible);
        return () => {
            window.clearInterval(timer);
            document.removeEventListener('visibilitychange', onVisible);
        };
    }, [interval]);
    return [revision, () => refresh(v => v + 1)] as const;
}
export function Action({ title, path, method = 'POST', schema, bodySchema, initial = {}, fixed, fields, after, danger = false, disabled = false, loadPath, dirtyOnly=false, prepare, closeAfterSuccess=false, allowMissing=false }: {
    title: string; path: string; method?: string; schema?: string; bodySchema?:Schema; initial?: Row; fixed?:Row; fields?: string[]; after?: (value: Row) => void; danger?: boolean; disabled?: boolean; loadPath?:string; dirtyOnly?:boolean; prepare?:(value:Row)=>Row; closeAfterSuccess?:boolean; allowMissing?:boolean;
}) {
    const [show, setShow] = useState(false);
    const form={title,path,method,schema,bodySchema,initial,fixed,fields,dirtyOnly,after:(value:Row)=>{if(closeAfterSuccess)setShow(false);after?.(value);}};
    return <><button className={danger ? 'danger' : 'secondary'} disabled={disabled} onClick={() => setShow(true)}>{title}</button>{show && <Dialog title={title} close={() => setShow(false)}>{loadPath?<RemoteForm {...form} readPath={loadPath} prepare={prepare} allowMissing={allowMissing}/>:<RequestForm {...form}/>}</Dialog>}</>;
}
export function RemoteForm({readPath,prepare,allowMissing=false,revision=0,...props}:Parameters<typeof RequestForm>[0]&{readPath:string;prepare?:(value:Row)=>Row;allowMissing?:boolean;revision?:number}) {
    const result=useRemote<Row>(readPath,revision);
    const missing=allowMissing && result.status===404;
    const dataVersion = useRef(0);
    const lastData = useRef<Row | undefined>(undefined);
    if (result.data !== lastData.current) {
        lastData.current = result.data;
        dataVersion.current += 1;
    }
    return <State loading={result.loading} error={missing?undefined:result.error}>{missing || result.data ? <RequestForm key={`${readPath}#${dataVersion.current}`} {...props} initial={{...props.initial,...(prepare?prepare(result.data || {}):result.data || {})}}/>:null}</State>;
}
export function RequestForm({ title = '保存', path, method = 'POST', schema, bodySchema, initial = {}, fixed = {}, fields, after, dirtyOnly=false }: {
    title?: string; path: string; method?: string; schema?: string; bodySchema?:Schema; initial?: Row; fixed?: Row; fields?: string[]; after?: (value: Row) => void; dirtyOnly?:boolean;
}) {
    const needsContracts = !bodySchema || !!schema;
    const { bundle, loading: contractsLoading } = useContracts(needsContracts);
    const contract = operation(method, path, bundle);
    const definition = resolveSchema(bodySchema || (schema ? bundle.schemas[schema] || {} : contract?.body || {}), bundle);
    const properties = definition.properties || {};
    const keys = fields || Object.keys(properties).filter(key => !key.endsWith('_raw'));
    const freeBody = !fields && !Object.keys(properties).length && definition.type === 'object';
    const [rawBody, setRawBody] = useState(JSON.stringify(initial, null, 2));
    const [values, setValues] = useState<Row>(initial);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [result, setResult] = useState<unknown>();
    const [touched,setTouched]=useState<Set<string>>(new Set());
    if (contractsLoading) return <div className="state loading-lines" role="status">正在载入表单配置…<i/><i/></div>;
    async function submit(event: FormEvent) {
        event.preventDefault(); setBusy(true); setError(''); setResult(undefined);
        try {
            const payload: Row = freeBody ? JSON.parse(rawBody) : {...fixed};
            if (freeBody && (!payload || typeof payload !== 'object' || Array.isArray(payload))) throw new Error('配置须为 JSON 对象');
            for (const key of keys) {
                if(dirtyOnly && !definition.required?.includes(key) && !touched.has(key)) continue;
                const value = values[key];
                if (value === undefined || (value === '' && !touched.has(key))) continue;
                if (value === null) {
                    if (properties[key]?.nullable || properties[key]?.anyOf?.some(spec => spec.type === 'null')) payload[key] = null;
                    continue;
                }
                if(value==='' && properties[key]?.preserveBlank) continue;
                if(value==='' && /^secret$|password|api_key|client_secret|secret_values|credential_data|test_auth_config|provided_bindings/.test(key)) continue;
                if(value==='' && touched.has(key) && (properties[key]?.nullable || properties[key]?.anyOf?.some(s=>s.type==='null'))) {payload[key]=null;continue;}
                if(typeof value==='string'&&value.trim()&&['role_mapping','project_role_mapping','jwks_static'].includes(key)) {
                    const parsed=JSON.parse(value);if(!parsed||Array.isArray(parsed)||typeof parsed!=='object')throw new Error(label(key)+'须为 JSON 对象');
                }
                const spec = resolveSchema(properties[key] || {}, bundle);
                if (value instanceof File || (Array.isArray(value) && value.every(item => item instanceof File))) payload[key] = value;
                else if(spec.type==='array'&&typeof value==='string'&&['string','number','integer'].includes(resolveSchema(spec.items||{}, bundle).type||'')) {
                    const type=resolveSchema(spec.items||{}, bundle).type;
                    const values:unknown[]=value.trim().startsWith('[')?JSON.parse(value):value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
                    if(!Array.isArray(values))throw new Error(label(key)+'须为列表');
                    if(type==='string'){if(values.some(v=>typeof v!=='string'))throw new Error(label(key)+'每项须为文本');payload[key]=values;}
                    else{const numbers=values.map(Number);if(numbers.some(n=>!Number.isFinite(n)||(type==='integer'&&!Number.isInteger(n))))throw new Error(label(key)+'每项须为有效数字');payload[key]=numbers;}
                }
                else if (spec.type === 'object' || spec.type === 'array' || key==='secret_values') payload[key] = typeof value === 'string' ? JSON.parse(value) : value;
                else if (spec.type === 'integer' || spec.type === 'number') { const n = Number(value); if (!Number.isFinite(n)) throw new Error(label(key) + '须为数字'); payload[key] = n; }
                else payload[key] = value;
            }
            let body: BodyInit | undefined;
            if(path.startsWith('/api/credentials')) {
                const masked=(value:unknown):boolean=>value==='***' || !!(value && typeof value==='object' && Object.values(value).some(masked));
                for(const key of ['config','secret_refs']) if(key in payload && masked(payload[key])) throw new Error('配置中含有脱敏值 ***，请填写完整替换值；未修改的配置无需重新提交。');
            }
            if (contract?.media.includes('form')) {
                const form = new FormData();
                Object.entries(payload).forEach(([key, value]) => {
                    if (Array.isArray(value) && value.every(item => item instanceof File)) value.forEach(file => form.append(key, file));
                    else form.set(key, value instanceof File ? value : typeof value === 'object' ? JSON.stringify(value) : String(value));
                });
                body = form;
            } else if (freeBody || Object.keys(payload).length || Object.keys(properties).length) body = JSON.stringify(payload);
            const response = await api<unknown>(path, { method, body });
            setResult(response ?? { message: '操作已完成' });
            setValues(previous => Object.fromEntries(Object.entries(previous).filter(([key]) => !/^secret$|password|client_secret|secret_values|api_key|credential_data|test_auth_config|provided_bindings/.test(key))));
            after?.(row(response));
        } catch (e) { setError(e instanceof SyntaxError ? '配置 JSON 格式无效，请检查后重试。' : e instanceof Error && !(e instanceof ApiError) ? e.message : explain(e)); }
        finally { setBusy(false); }
    }
    return <form className="request-form" onSubmit={submit}>{definition.description&&<details><summary>操作说明</summary><p>{definition.description}</p></details>}{freeBody && <label>配置 JSON<textarea className="code-input" rows={8} value={rawBody} onChange={e => setRawBody(e.target.value)} required /></label>}{keys.map(key => {
        const field = { ...resolveSchema(properties[key] || {}, bundle) };
        field.enum = field.enum || fieldChoices(key, path, values);
        const required = definition.required?.includes(key);
        const rawValue = values[key];
        const value = rawValue == null ? '' : typeof rawValue === 'object' && !(rawValue instanceof File) ? JSON.stringify(rawValue, null, 2) : String(rawValue);
        const set = (value: unknown) => {setTouched(prev=>new Set(prev).add(key));setValues(prev => ({ ...prev, [key]: value }));};
        const complex = field.type === 'array' || field.type === 'object';
        const primitiveList=field.type==='array'&&['string','number','integer'].includes(resolveSchema(field.items||{}, bundle).type||'')&&!field.items?.contentMediaType&&field.items?.format!=='binary';
        if(primitiveList)return <label key={key}><span className="field-label">{label(key)}{required&&<span className="required" aria-hidden="true"> *</span>}</span><textarea aria-label={label(key)} name={key} required={required} rows={3} placeholder="每行一项，无需输入方括号或引号" value={Array.isArray(rawValue)?rawValue.join('\n'):value} onChange={e=>set(e.target.value)}/><small>每行填写一项；没有内容可留空。</small></label>;
        const secret = /^secret$|password|api_key|client_secret|secret_values|auth_token|auth_cookie|auth_header_value|credential_data|test_auth_config|provided_bindings/.test(key) || field.format==='password';
        if(field.type==='boolean' && field.booleanLabels) return <label key={key}><span className="field-label">{label(key)}</span><select aria-label={label(key)} value={rawValue == null ? 'auto' : String(rawValue)} onChange={e=>set(e.target.value==='auto'?null:e.target.value==='true')}><option value="auto">{field.booleanLabels[0]}</option><option value="true">{field.booleanLabels[1]}</option><option value="false">{field.booleanLabels[2]}</option></select></label>;
        return <label className={field.type === 'boolean' ? 'checkbox' : ''} key={key}>{field.type === 'boolean' ? <><input aria-label={label(key)} name={key} type="checkbox" checked={rawValue === true} onChange={e => set(e.target.checked)} />{label(key)}</> : <><span className="field-label">{label(key)}{required && <span className="required" aria-hidden="true"> *</span>}</span>{field.enum ? <select aria-label={label(key)} name={key} required={required} value={value} onChange={e => set(e.target.value)}><option value="">请选择</option>{field.enum.map(v => <option key={v} value={v}>{choiceLabel(key,v)}</option>)}</select> : field.contentMediaType || field.format === 'binary' || (field.type === 'array' && (field.items?.contentMediaType || field.items?.format === 'binary')) ? <input aria-label={label(key)} name={key} type="file" required={required} multiple={field.type === 'array'} onChange={e => set(field.type === 'array' ? Array.from(e.target.files || []) : e.target.files?.[0])} /> : complex || /description|content|prompt|instructions|source_text|config_json|role_mapping|jwks_static|^body$|^summary$/.test(key) ? <textarea aria-label={label(key)} name={key} className={complex ? 'code-input' : ''} required={required} rows={complex ? 5 : 3} placeholder={complex ? field.type === 'array' ? '[]' : '{}' : undefined} value={value} onChange={e => set(e.target.value)} /> : <input aria-label={label(key)} name={key} required={required} type={secret ? 'password' : ['number', 'integer'].includes(field.type || '') ? 'number' : 'text'} step={field.type === 'number' ? 'any' : undefined} min={field.minimum} max={field.maximum} maxLength={field.maxLength} autoComplete={secret ? 'new-password' : undefined} value={value} onChange={e => set(e.target.value)} />}{field.description && <details><summary>字段说明</summary><small>{field.description}</small></details>}</>}</label>;
    })}{!keys.length && <p>确认执行“{title}”？结果将以服务端实际返回为准。</p>}{error && <div className="notice error" role="alert">{error}</div>}<button disabled={busy}>{busy ? '正在处理…' : title}</button>{result !== undefined && <div className="operation-result" role="status"><p className="notice success">请求已完成</p><Detail value={result} /></div>}</form>;
}
export function Collection({ title, path, columns, create, detail, link, queryKey, refreshKey = 0, dataKey, selection, searchValue, onSearch, pagination, notice }: {
    title: string; path: string; columns?: Column[]; create?: ReactNode; detail?: (value: Row, refresh: () => void) => ReactNode; link?: (value: Row) => string; queryKey?: string; refreshKey?: number; dataKey?:string; selection?:Selection; searchValue?:string; onSearch?:(value:string)=>void; pagination?:boolean; notice?:(response:Row)=>ReactNode;
}) {
    const [revision, refresh] = useRefresh();
    const [page, setPage] = useState(1);
    const [localSearch, setLocalSearch] = useState('');
    const search=searchValue ?? localSearch;
    const debouncedSearch = useDebouncedValue(search, queryKey ? 250 : 0);
    const setSearch=(value:string)=>{setLocalSearch(value);onSearch?.(value);selection?.change([]);};
    const [selected, setSelected] = useState<Row>();
    useEffect(()=>{setPage(1);setSelected(undefined);selection?.change([]);},[path]);
    const { bundle, loading: contractsLoading } = useContracts(pagination === undefined);
    const uri = new URL(path, location.origin);
    const spec = pagination === undefined ? operation('GET', uri.pathname, bundle) : undefined;
    const paged = pagination ?? spec?.parameters.some(p => p.name === 'page');
    if (paged) { uri.searchParams.set('page', String(page)); uri.searchParams.set('page_size', '20'); }
    if (queryKey && debouncedSearch) uri.searchParams.set(queryKey, debouncedSearch);
    const result = useRemote<unknown>(contractsLoading ? undefined : uri.pathname + uri.search, revision + refreshKey);
    const records = dataKey?items(row(result.data)[dataKey]):items(result.data);
    useEffect(()=>{if(result.data!==undefined && selected && !records.some(value=>idOf(value)===idOf(selected)))setSelected(undefined);},[result.data]);
    const currentSelected=selected && (records.find(value=>idOf(value)===idOf(selected)) || selected);
    const filtered = queryKey ? records : records.filter(r => !search || text(r).toLowerCase().includes(search.toLowerCase()));
    const total = Number(row(result.data).total ?? records.length);
    return <><section className="panel"><div className="panel-toolbar"><div><h2>{title}</h2><span className="muted">{result.data !== undefined ? `${total} 条记录` : '按当前账号显示'}</span></div><div className="actions"><input aria-label={`搜索${title}`} placeholder="搜索…" value={search} onChange={e => { setSearch(e.target.value); setPage(1); }} /><button className="text-button" onClick={refresh}>刷新</button>{create}</div></div>{selection?.actions}<State loading={result.loading} error={result.error}>{notice?.(row(result.data))}<Table data={filtered} columns={columns} selection={selection} open={detail || link ? value => link ? navigate(link(value)) : setSelected(value) : undefined} />{paged && total > 20 && <footer className="pagination"><span>第 {page} 页 / {Math.ceil(total / 20)} 页</span><div className="actions"><button className="secondary" disabled={page === 1} onClick={() => setPage(page - 1)}>上一页</button><button className="secondary" disabled={page * 20 >= total} onClick={() => setPage(page + 1)}>下一页</button></div></footer>}</State></section>{selected && detail && <Dialog title={text(selected.name ?? selected.title ?? selected.username ?? ('记录 #' + idOf(selected)))} close={() => setSelected(undefined)}>{detail(currentSelected || selected, refresh)}</Dialog>}</>;
}
export function Download({ path, children, filename = 'liansec-report', postBody, disabled = false }: {
    path: string; children: ReactNode; filename?: string; postBody?: unknown; disabled?: boolean;
}) {
    const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
    const controllerRef = useRef<AbortController | null>(null);
    useEffect(() => () => { controllerRef.current?.abort(); }, []);
    async function download() {
        controllerRef.current?.abort();
        const controller = new AbortController();
        controllerRef.current = controller;
        setBusy(true); setError('');
        try {
            if (!path.startsWith('/api/')) throw new Error('下载地址无效');
            const headers = new Headers();
            const token = session.token();
            if (token) headers.set('Authorization', `Bearer ${token}`);
            if (postBody !== undefined) headers.set('Content-Type', 'application/json');
            const response = await fetch(path, {
                headers, cache: 'no-store', signal: controller.signal,
                ...(postBody === undefined ? {} : { method: 'POST', body: JSON.stringify(postBody) }),
            });
            if (!response.ok) { if (response.status === 401) { session.clear(); window.dispatchEvent(new Event('session-expired')); } throw new Error(`下载失败（${response.status}）`); }
            const disposition = response.headers.get('content-disposition') || '';
            const rawFile = disposition.match(/filename\*=UTF-8''([^;]+)/i)?.[1] || disposition.match(/filename="?([^";]+)/i)?.[1];
            let safeName = filename;
            if (rawFile) {
                try { safeName = decodeURIComponent(rawFile).replace(/[\\/]/g, '_'); }
                catch { safeName = rawFile.replace(/[\\/]/g, '_'); }
            }
            const url = URL.createObjectURL(await response.blob());
            const a = document.createElement('a'); a.href = url; a.download = safeName; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (e) { if (!controller.signal.aborted) setError(e instanceof Error ? e.message : '下载失败'); } finally { if (!controller.signal.aborted) setBusy(false); }
    }
    return <span><button type="button" className="secondary" disabled={busy || disabled} onClick={download}>{busy ? '正在下载…' : children}</button>{error && <span className="notice error" role="alert">{error}</span>}</span>;
}
export function Graph({ value }: { value: unknown }) {
    const data=row(value);const graph=row(data.graph);const records=(value:unknown):Row[]=>Array.isArray(value)?items(value):Object.entries(row(value)).map(([key,value])=>({...row(value),id:row(value).id??key}));
    const nodes=records(data.nodes??graph.nodes??data.components);const edges=records(data.edges??graph.edges??data.links);
    const [selected,select]=useState<{kind:string;value:Row}>();const [search,setSearch]=useState('');const [zoom,setZoom]=useState(100);const marker='graph-arrow-'+useId().replace(/[^a-z0-9]/gi,'');
    const width=900,height=Math.max(360,Math.ceil(nodes.length/5)*120+80);const positions=nodes.map((_,index)=>({x:90+index%5*175,y:65+Math.floor(index/5)*120}));
    const key=(value:unknown):string=>value&&typeof value==='object'?text(row(value).id??row(value).key??row(value).project_id??row(value).fact_key??row(value).name):text(value);
    const points=new Map<string,{x:number;y:number}>();nodes.forEach((node,index)=>{for(const alias of [node.id,node.key,node.project_id,node.fact_key,node.name])if(alias!=null&&!points.has(key(alias)))points.set(key(alias),positions[index]);});
    const source=(edge:Row)=>edge.source??edge.from??edge.source_id??edge.source_project_id??edge.source_fact_key;const target=(edge:Row)=>edge.target??edge.to??edge.target_id??edge.target_project_id??edge.target_fact_key;
    const name=(node:Row)=>text(node.label||node.name||node.summary||node.key||node.fact_key||node.id);const missing=edges.filter(edge=>!points.has(key(source(edge)))||!points.has(key(target(edge)))).length;
    if(!nodes.length)return <div className="state">暂无图谱节点。请先生成对应的项目或依赖图谱。</div>;
    return <><div className="panel-toolbar"><span className="muted">{nodes.length} 个节点 · {edges.length} 条关系</span><div className="actions"><input aria-label="搜索图谱节点" placeholder="高亮节点…" value={search} onChange={e=>setSearch(e.target.value)}/><label>缩放<input aria-label="图谱缩放" type="range" min="50" max="200" step="10" value={zoom} onChange={e=>setZoom(Number(e.target.value))}/>{zoom}%</label></div></div>{missing>0&&<p className="notice warning">有 {missing} 条关系的端点不在当前节点数据中，可在关系列表查看原始记录。</p>}
    <div className="graph-view"><svg viewBox={`0 0 ${width} ${height}`} style={{width:zoom+'%',minWidth:600*zoom/100}} role="img" aria-label={`${nodes.length} 个节点的关系图`}><defs><marker id={marker} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#5c7384"/></marker></defs>
    {edges.map((edge,i)=>{const from=points.get(key(source(edge))),to=points.get(key(target(edge)));if(!from||!to)return null;const distance=Math.hypot(to.x-from.x,to.y-from.y)||1;const dx=(to.x-from.x)/distance*27,dy=(to.y-from.y)/distance*27;const label=text(edge.label||edge.edge_type||edge.dependency_type||edge.type||'关系');return <g key={i} tabIndex={0} role="button" aria-label={key(source(edge))+' → '+key(target(edge))+' · '+label} onClick={()=>select({kind:'关系',value:edge})} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select({kind:'关系',value:edge});}}}><title>{label}</title>{from===to?<path d={`M ${from.x-20} ${from.y-18} C ${from.x-65} ${from.y-65}, ${from.x+65} ${from.y-65}, ${from.x+20} ${from.y-18}`} fill="none" stroke="#8aa4b5" strokeWidth="2" markerEnd={`url(#${marker})`}/>:<><line x1={from.x+dx} y1={from.y+dy} x2={to.x-dx} y2={to.y-dy} stroke="#8aa4b5" strokeWidth="2" markerEnd={`url(#${marker})`}/><text x={(from.x+to.x)/2} y={(from.y+to.y)/2-6} textAnchor="middle" fill="#4e6474" fontSize="10">{label.slice(0,16)}</text></>}</g>;})}
    {nodes.map((node,i)=>{const p=positions[i],match=!search||name(node).toLowerCase().includes(search.toLowerCase());return <g key={i} tabIndex={0} role="button" aria-label={name(node)} opacity={match?1:.25} onClick={()=>select({kind:'节点',value:node})} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select({kind:'节点',value:node});}}}><title>{name(node)}</title><circle cx={p.x} cy={p.y} r="23" fill={selected?.value===node?'#14283a':'#087568'}/><text x={p.x} y={p.y+4} textAnchor="middle" fill="white">{i+1}</text><text x={p.x} y={p.y+44} textAnchor="middle" fill="#14283a" fontSize="12">{name(node).slice(0,22)}</text></g>;})}</svg></div>
    {selected&&<section className="graph-selection"><div className="panel-title"><h3>{selected.kind}详情</h3><button className="text-button" onClick={()=>select(undefined)}>关闭节点详情</button></div><Detail value={selected.value}/></section>}<details><summary>查看全部关系记录（{edges.length}）</summary><Table data={edges} open={value=>select({kind:'关系',value})}/></details></>;
}
