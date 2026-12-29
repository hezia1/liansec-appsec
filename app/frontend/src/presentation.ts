// Presentation only: stored values, identifiers and request payloads retain their original meaning.
import {readable} from './report-view';
export const extraLabels:Record<string,string>={
 total_imported_reports:'已导入报告',total_imported_findings:'导入发现',total_vuln_tests:'动态验证任务',total_vuln_test_findings:'动态验证发现',
 total_open_findings:'待处理扫描发现记录',severity_distribution:'发现严重程度分布',avg_risk_score:'平均项目风险分数',grade_distribution:'项目风险等级分布',
 days:'统计天数',trends:'趋势记录',date:'日期',scans:'扫描次数',total_findings:'发现记录数',vulns:'漏洞列表',occurrence_count:'出现次数',affected_projects:'受影响项目数',
 last_scan_at:'最近完成扫描',api_tools:'接口进程可见工具',docker_cli:'Docker 命令可见状态','liansec-backend.jsonl':'后端日志（liansec-backend.jsonl）','liansec-worker.jsonl':'Worker 日志（liansec-worker.jsonl）',score:'风险分数',grade:'风险等级',
 total_rules:'规则总数',applicable_rules:'适用规则',rule_count:'规则数量',type:'类型',timestamp:'操作时间',success:'操作结果',
 configure_companion:'同时配置另一协议',companion_endpoint:'另一协议服务地址',channels:'模型执行通道',agent_and_source_audit:'源码与 智能体分析',web_validation:'Web 动态验证',protocol:'接口协议',configured:'基础配置',external_enabled:'模型调用开关',ready:'配置就绪状态',cli_ready:'源码与 智能体通道状态',cai_ready:'动态验证通道状态',cli_configured:'源码与 智能体通道配置',cai_configured:'动态验证通道配置',api_key_configured:'API Key 保存状态',test_adapter_available:'模拟接口测试入口',
 db_type:'数据库类型',os_version:'操作系统版本',project_count:'项目数量',task_status_counts:'任务状态分布',log_file_sizes:'日志文件大小',log_directory_disk_bytes:'日志目录占用（字节）',
 pending:'排队中',running:'运行中',completed:'已完成',completed_partial:'部分完成',failed:'失败',cancelled:'已取消',cancelling:'正在取消',timeout:'超时',open:'待处理',fixed:'已修复',suppressed:'已抑制',accepted_risk:'已接受风险',
 edition:'部署版本',activation_required:'是否需要激活',commercial_license:'授权信息',active:'启用状态',is_expired:'是否已过期',licensed_to:'授权对象',features:'可用功能',max_projects:'项目数量上限',max_users:'用户数量上限',days_remaining:'剩余天数',applied_licenses:'已应用授权',current_projects:'当前项目数量',current_users:'当前用户数量',quotas:'使用额度',sast:'源码审计',sca:'软件供应链',agent_scan:'智能体审计',vuln_test:'动态验证',sast_verify:'源码问题验证',limit:'上限',remaining:'剩余数量',unlimited:'是否不限量',excluded_modules:'未包含的模块',
 status_counts:'处理状态分布',severity_counts:'严重程度分布',false_positive_count:'误报数量',fix_state_distribution:'修复状态分布',top_vulnerable_components:'重点风险组件',target:'目标',relation_source:'关系来源',license_id:'许可证标识',license_name:'许可证名称',license_full_name:'许可证全称',license_family:'许可证类别',risk_level:'风险程度',license_url:'许可证说明链接',component_name:'组件名称',
 has_graph:'图谱生成状态',node_count:'节点数量',edge_count:'关系数量',last_updated:'最近更新',knowledge_status:'知识处理状态',knowledge_error:'知识处理错误',facts:'知识记录',
 local_path:'代码工作区路径',git_platform:'代码托管平台',bitbucket_project:'Bitbucket 项目',bitbucket_repo:'Bitbucket 仓库',github_owner:'GitHub 所属账号',github_repo:'GitHub 仓库',skills:'关联技能',dockerfile_path:'Dockerfile 路径',dockerfile_content:'Dockerfile 内容',build_context:'构建目录',expose_port:'服务端口',deploy_env_vars:'运行环境变量',health_check_path:'健康检查路径',deploy_docs_path:'部署文档路径',artifact_path:'制品路径',deploy_notes:'部署说明',deploy_last_updated_at:'运行环境更新时间',deploy_last_updated_by_test_id:'关联验证任务',groups:'所属项目组',passed:'是否通过',open_counts:'待处理数量',
 project_docs:'需求与项目背景',doc_urls:'参考文档链接',agent_target_types:'适用的 智能体目标',is_bundled:'内置技能',on_disk:'技能文件状态',created_by:'创建人编号',created_by_user_id:'创建人编号',updated_by:'更新人编号',current_version_id:'当前版本编号',version_number:'版本序号',published_at:'发布时间',started_at:'开始时间',run_number:'执行次数',run_id:'执行编号',task_id:'任务编号',scan_task_id:'扫描任务编号',total_open:'待处理发现',access_count:'访问次数',last_accessed_at:'最近访问',revoked_at:'撤销时间',expires_label:'有效期',report_url:'报告链接',share_url:'分享链接',
 capabilities:'可执行操作',raw_json:'原始工具结果',config_json:'高级配置',celery_task_id:'队列任务标识',fingerprint:'问题关联标识',content_hash:'内容版本标识',base_content_hash:'生成时内容版本',applied_content_hash:'应用后内容版本',evidence_json:'证据详情',quality_gate_result:'质量检查结果',diff_text:'修订差异',risk_summary:'修订风险说明',proposal_scope:'反馈作用范围',fp_reason:'误报原因',base_skill_version:'技能基础版本',
 branch_name:'分支名称',trigger_type:'触发方式',triggered_by:'发起人',scan_mode:'执行范围',scan_type:'分析类型',is_default:'默认配置',can_start:'是否允许启动',supported:'是否支持',configuration_error:'配置错误',max_timeout:'最长执行时间（秒）',platforms:'支持的平台',profiles:'运行配置',platform:'运行平台',model:'模型名称',
 total_events:'行为事件总数',new_findings:'沙箱新增发现',suppressed_retest_new_findings:'按误报记忆过滤的复测发现',
 ai_mcp_pentest_promoted_findings:'历史 MCP 动态验证转入的发现',verified_count:'已验证的风险发现',duration_ms:'执行耗时（毫秒）',
 probe_output:'原始运行输出',container_id:'容器编号',checklist:'检查清单',runtime_coverage:'运行证据覆盖',hook_coverage:'工具钩子覆盖',
 loaded_components:'已加载组件',probe_executions:'探针执行记录',invocation_ledger:'调用证据记录',planned_invocations:'计划调用',
 observed_invocations:'观察到的调用',evidence_refs:'证据引用',evidence_ref:'证据引用',confidence:'置信度',tool_use_id:'工具调用编号',
 experimental_ai_mcp_pentest:'历史 MCP 动态验证记录',coverage_notes:'覆盖说明',
 $ref:'类型定义引用',properties:'字段定义',required:'必填字段',parameters:'请求参数',schema:'数据结构',items:'记录',additionalProperties:'额外字段',anyOf:'可选类型',minimum:'最小值',maximum:'最大值',minLength:'最少字符数',maxLength:'最多字符数',format:'格式',enum:'可选值',in:'参数位置',body:'正文',
 max_concurrent_scans:'同时运行的扫描上限',scan_timeout_seconds:'源码 AI 分析超时（秒）',sast_audit_concurrency:'源码审计并发批次数',sast_audit_max_calls:'源码审计最多模型调用次数',sast_audit_max_prompt_chars:'源码审计单次输入字符上限',sast_audit_max_total_prompt_chars:'源码审计累计输入字符上限',sast_audit_per_call_seconds:'源码审计单次调用超时（秒）',workspace_retention_days:'代码工作区保留天数',sbom_retention_count:'每个分支保留的依赖清单数量',default_scan_type:'默认分析类型',default_base_branch:'默认比较分支',agent_scan_max_turns:'智能体分析最大轮数',agent_scan_ai_timeout:'Agent AI 分析超时（秒）',skill_creation_timeout:'技能生成超时（秒）',skill_creation_max_turns:'技能生成最大轮数',agent_sandbox_timeout:'沙箱执行超时（秒）',maven_repo_credentials:'Maven 仓库凭据',sandbox_runtime_profiles:'沙箱运行配置',
 scan:'扫描设置',ai:'模型设置',notification:'通知设置',notifications:'通知设置',security:'安全设置',general:'常规设置',tools:'工具设置',sandbox:'沙箱设置',claude:'源码分析连接',cai:'动态验证连接',sso:'单点登录',git:'代码仓库',system:'系统设置',
};
const values:Record<string,Record<string,string>>={
 role:{admin:'管理员',user:'普通用户',viewer:'只读角色',owner:'项目所有者',editor:'项目编辑者',module_admin:'模块管理员',module_user:'可操作',module_viewer:'只读'},
 status:{false_positive:'误报',confirmed:'已确认',ignored:'已忽略',queued:'排队中',unknown:'未知',partial:'部分完成',success:'成功',error:'出错',skipped:'已跳过',pending:'排队中',running:'运行中',completed:'已完成',completed_partial:'部分完成',failed:'失败',cancelled:'已取消',cancelling:'正在取消',open:'待处理',fixed:'已修复',suppressed:'已抑制',accepted_risk:'已接受风险',proposed:'待审阅',applied:'已应用',rejected:'已驳回',replaced:'已替代',rolled_back:'已回滚',active:'启用',inactive:'停用',ready:'配置已就绪',not_configured:'尚未配置',draft:'草稿',awaiting_review:'等待审阅',awaiting_credentials:'等待凭据',timeout:'超时'},
 source:{ai:'AI 源码审计',sast:'源码审计',semgrep:'Semgrep 规则',gitleaks:'密钥检测',grype:'Grype 依赖扫描',sca:'软件供应链',pentest:'渗透测试',dast:'动态测试','dast-zap':'DAST 扫描',imported:'外部导入','audit-report':'审计报告','ai-security-audit':'AI 安全审计',trivy:'Trivy 检查',checkov:'Checkov 检查',kubesec:'Kubesec 检查',tflint:'TFLint 检查',container_iac:'容器与基础设施'},
 severity:{CRITICAL:'严重',HIGH:'高危',MEDIUM:'中危',LOW:'低危',INFO:'信息项',INFORMATIONAL:'信息项'},
 provider:{openai:'OpenAI 兼容接口',anthropic:'Anthropic 兼容接口'},protocol:{openai:'OpenAI 兼容接口',anthropic:'Anthropic 兼容接口'},
 mode:{generic:'通用技能',project:'项目专用技能',external:'使用模型服务',disabled:'已停用模型调用'},
 scan_type:{sast:'源码审计',sca:'软件供应链（SCA）',both:'源码与供应链',container_iac:'容器与基础设施配置'},
 scan_mode:{full:'完整扫描',pr:'合并请求检查',diff:'变更差异检查',file:'指定文件检查',retest:'已有问题复测',sca:'依赖分析',sbom:'依赖清单生成',sca_denoise:'依赖漏洞降噪',upgrade_plan:'依赖升级计划',rules_only:'规则检查',ai_only:'AI 分析',rules_and_ai:'规则与 AI 分析'},
 trigger_type:{api:'页面或接口提交',manual:'手动触发',webhook:'仓库事件',pr_webhook:'合并请求事件',scheduled:'定时执行',schedule:'定时执行',cron:'定时执行',batch:'批量操作',ci:'持续集成'},
 target_type:{skill:'技能',mcp:'MCP 服务',plugin:'插件',ai_agent:'智能体'},source_type:{url:'仓库或文件地址',archive:'上传归档',source_code:'粘贴源码',mcp_address:'MCP 服务地址',mcp_config:'MCP 配置'},
 source_kind:{skill:'技能文件',mcp:'MCP 接入'},project_type:{source:'源码项目',vendor:'供应商项目'},
 purposes:{sast_review:'源码安全审计',agent_scan:'智能体安全审计',web_test:'Web 动态验证',mobile_test:'移动应用验证',sca_denoise:'依赖漏洞降噪',src_report_analysis:'SRC 报告分析',src_report_verify:'SRC 报告验证'},
 categories:{sast:'源码安全',agent_scan:'智能体安全',web_security:'Web 安全',mobile_security:'移动安全',sca:'软件供应链',code_review:'代码审查',container_iac:'容器与基础设施'},
 execution_mode:{auto:'自动选择',retest:'复核已有结果',rescan:'重新完整审计'},schedule_type:{hourly:'每小时',daily:'每天',weekly:'每周',cron:'自定义时间'},approval_mode:{manual:'人工审批',auto:'自动处理',none:'不要求审批'},
 proposal_scope:{target:'当前目标的误报记忆',global_skill:'全局技能'},type:{builtin:'内置',custom:'自定义',object:'对象',string:'文本',integer:'整数',number:'数字',array:'列表',boolean:'是/否',null:'空值'},test_type:{web:'Web 应用',mobile:'移动应用'},
};
Object.assign(extraLabels,{
 candidate_decisions:'候选判定',candidate_reviews:'候选复核记录',locations:'关联位置',graph_layers:'审计参考信息',
 layer1:'代码结构与调用关系',layer2:'业务知识与信任边界',layer3:'历史漏洞标注',graph_component_candidates:'图谱候选组件数',
 partial_reasons:'覆盖限制',partial_reason:'未完整执行的原因',timed_out:'执行超时',error:'错误说明',command:'执行命令',
 stdout_tail:'输出摘要',stderr_tail:'错误输出摘要',configuration:'构建配置',task:'任务',details:'解析详情',profile:'解析环境',
 gradle_home:'Gradle 目录',maven_home:'Maven 目录',credential_matches:'匹配的凭据数',proxy_configured:'代理配置',
 custom_ca_configured:'自定义证书',resolver_home_mode:'目录来源',gradle_home_forced:'指定 Gradle 目录',
 maven_repo_local_forced:'指定 Maven 本地仓库',java_resolver:'Java 解析配置',diagnostics:'诊断记录',
 rule_candidates:'规则候选数',source_hints:'源码线索数',rule_scan_success:'规则扫描成功',candidates_reviewed:'已复核候选数',
 candidates_pending:'待复核候选数',batches_total:'复核批次总数',batches_completed:'已完成批次',reported:'已提交复核结果',
 pending:'未完成事项',candidate_batches:'复核批次',candidate_artifact_path:'候选记录文件',pending_candidate_ids:'待复核编号',
 finding_reviews:'发现复核',execution_flow:'执行过程',audit:'审计记录',container_iac_targets:'容器与基础设施检查目标',
 grype_error:'依赖检查错误',grype_scan_succeeded:'依赖检查成功',coverage_covered:'已覆盖',coverage_expected:'应覆盖',
 coverage_warnings:'覆盖警告',fallback_used:'已使用备用方案',active_total:'有效发现数',partial:'部分完成',
 container_iac_priority_counts:'容器与基础设施优先级分布',container_iac:'容器与基础设施检查',limitations:'覆盖限制',components_total:'组件总数',edge_components:'有关联的组件',direct_count:'直接依赖',transitive_count:'间接依赖',unknown_count:'关系未知',
 coverage_ratio:'覆盖率',coverage:'覆盖情况',extractors:'依赖提取记录',ecosystem:'包生态',project_dir:'项目目录',strategy:'提取方式',
 relation_counts:'依赖关系统计',direct:'直接依赖',transitive:'间接依赖',unknown:'未知',severity_conflicts:'评级分歧',
 source_languages:'源码语言',sast_skill_selection:'审计技能选择',sast_review_skill:'审计技能',sast_review_skills:'审计技能',sast_loaded_skills:'已加载审计技能',
 sca_version_gaps:'直接依赖版本待确认',sca_unresolved:'关联待确认',sca_denoise_skill:'依赖降噪技能',graph_context_used:'已加载知识图谱',primary:'主语言',file_counts:'文件统计',
 audit_completion:'审计完成情况',source_checks:'入口与规则复核记录',rule_coverage:'规则覆盖情况',skill_type:'技能类型',
 project_bound:'已绑定项目',entries:'入口清单',adapters:'识别方式',basis:'依据',parsing_locations:'解析位置',
 parsing_warning_count:'解析警告数',recovered_dockerfiles:'已复扫的 Dockerfile',component_count:'组件数量',edge_count:'关系数量',
});
const languages:Record<string,string>={java:'Java',csharp:'C#',javascript:'JavaScript',typescript:'TypeScript',python:'Python',php:'PHP',go:'Go',c:'C','c++':'C++',cpp:'C++',ruby:'Ruby',rust:'Rust',all:'全部'};
for(const key of ['language','primary'])values[key]={...values[key],...languages};
values.status={...values.status,complete:'已完成',out_of_scope:'超出审计范围',unverified:'证据不足',unavailable:'暂不可用',available:'可用',partial:'部分可用'};
values.ecosystem={...values.ecosystem,all:'全部'};
values.strategy={...values.strategy,marker_scan:'项目标记识别',java_resolver_profile:'Java 解析环境检查'};

values.resolver_home_mode={managed:'使用托管目录',ambient:'沿用运行环境'};
for(const k of ['type','kind'])values[k]={...values[k],rule_candidate:'规则候选',source_hint:'源码线索'};
for(const k of ['partial_reason','partial_reasons','limitations','reason'])values[k]={...values[k],
 independent_review_incomplete:'独立复核尚未完成',skipped_nested_java_project_unsupported:'当前解析器不支持嵌套的 Java 项目，已跳过该部分',scan_deadline:'已达到扫描时限',unresolved_work:'仍有未完成事项'};
export function displayValue(key:string,value:unknown):string {
 if(value==null)return '未提供';
 if(typeof value==='boolean'){
  if(/configured$/.test(key))return value?'已配置':'未配置';
  if(/ready$/.test(key))return value?'配置已就绪':'尚未就绪';
  if(/^(is_active|enabled|active)$/.test(key))return value?'已启用':'已停用';
  if(key==='success')return value?'成功':'失败';
  if(key==='on_disk')return value?'文件已就位':'缺少技能文件';
  return value?'是':'否';
 }
 if(Array.isArray(value))return value.length?value.map(v=>displayValue(key,v)).join('、'):'暂无';
 if(typeof value==='string'){
  const dict=Object.hasOwn(values,key)?values[key]:undefined;
  const code=[value,value.toUpperCase(),value.toLowerCase()].find(v=>dict&&Object.hasOwn(dict,v));
  if(code && dict)return dict[code];
  return readable(value).replace(/^(\d+) inventory components have no dependency edge evidence$/, '$1 个组件缺少依赖关系证据');
 }
 return typeof value==='object'?'共 '+Object.keys(value).length+' 项':String(value);
}
export function choiceLabel(key:string,value:unknown):string{return displayValue(key,value);}
export function humanError(message:string):string {
 const known:Record<string,string>={'Field required':'请填写此项','Not Found':'未找到对应记录','Not authenticated':'请先登录','Invalid credentials':'用户名或密码不正确','Proposal not found':'反馈提案不存在','No access to Skills module':'没有技能库访问权限','Only proposed proposals can be regenerated':'仅待审阅的提案可以重新生成'};
 return known[message]||(/AI_NOT_CONFIGURED/.test(message)?'模型未配置或未启用，请在系统设置核对对应执行通道。':message);
}
