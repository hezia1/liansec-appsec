import type { Row, Schema } from './workbench';

const string:Schema={type:'string'};
const optional:Schema={type:'string',nullable:true,description:'清空并保存可移除此值。'};
const object:Schema={type:'object',nullable:true};
const integer:Schema={type:'integer',nullable:true};
const boolean:Schema={type:'boolean'};
const severity:Schema={type:'string',enum:['CRITICAL','HIGH','MEDIUM','LOW','INFORMATIONAL','严重','高危','中危','低危','提示']};
const auth={test_auth_type:optional,test_auth_config:{type:'string',format:'password',description:'留空保留已存配置；填写完整替换值。'},needs_credential:boolean,credential_data:{type:'string',format:'password',description:'留空保留已存凭据；填写完整替换值。'}} satisfies Record<string,Schema>;
export const srcFinding:Schema={type:'object',properties:{review_status:{type:'string',enum:['待审核','待复核','已确认','已驳回','已修复','已编辑']},title:string,severity,vuln_type:optional,target_url:optional,description:optional,...auth}};
export const periodicFinding:Schema={type:'object',properties:{title:string,severity,target_url:optional,description:optional,periodic_status:optional,periodic_result:optional,...auth}};
export const executionReview:Schema={type:'object',required:['finding_ids','action'],properties:{finding_ids:{type:'array',items:{type:'integer'},description:'填写本次执行中的发现编号，例如 [1, 2]。'},action:{type:'string',enum:['approve','reject']}}};
export const findingSelection:Schema={type:'object',properties:{finding_ids:{type:'array',items:{type:'integer'}}}};
export const periodicEdit:Schema={type:'object',properties:{name:string,description:optional,project_id:integer,source_kind:{type:'string',enum:['skill','mcp']},mcp_credential_profile_id:integer,mcp_server_name:optional,mcp_fetch_instructions:optional,mcp_read_policy:object,mcp_write_policy:object,schedule_type:{type:'string',enum:['hourly','daily','weekly','cron']},cron_expression:optional,time_window_start:optional,time_window_end:optional,approval_mode:{type:'string',enum:['manual','auto','none']},webhook_type:optional,webhook_url:optional,notify_config:object,bounty_enabled:boolean,bounty_rule_version_id:integer,dedup_candidate_limit_override:{...integer,minimum:1}}};
export const externalDraft:Schema={type:'object',properties:{proposal_json:{type:'object'},status:{type:'string',enum:['draft','approved']}}};
export const externalSend:Schema={type:'object',required:['approved_payload'],properties:{approved_payload:{type:'object',description:'核对完整内容后确认发送。此操作可能写入已配置的外部平台。'}}};
export const profileEdit:Schema={type:'object',properties:{name:string,config_json:{type:'string',preserveBlank:true,description:'仅需替换接入配置时填写完整 JSON，不能将 *** 脱敏值当作秘密保存。留空保留当前配置和秘密绑定。'},provided_bindings:{type:'object',description:'仅随完整替换配置提交。'},admin_shared:boolean,allow_private_http:boolean}};
const reviewNames:Record<string,string>={confirmed:'已确认',rejected:'已驳回',pending:'待审核',pending_review:'待复核',fixed:'已修复',edited:'已编辑'};
export const prepareFinding=(value:Row):Row=>({...value,review_status:reviewNames[String(value.review_status)] || value.review_status,test_auth_config:'',credential_data:''});
