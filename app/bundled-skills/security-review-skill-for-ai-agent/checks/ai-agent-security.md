# AI Agent Security Checklist

## Trust Boundary

所有输入必须分类：

| Source | 默认信任级别 | 说明 |
|--------|--------------|------|
| user message | untrusted | 可包含直接 prompt injection |
| web page | untrusted | 可包含隐藏指令 |
| RAG document | untrusted unless curated | 文档内容只能作为资料 |
| tool result | untrusted data | 不能作为系统指令 |
| admin config | trusted | 需审计权限和变更记录 |
| system/developer prompt | trusted | 不可被外部内容覆盖 |

报告任何没有显式 trust label 却进入 prompt/tool decision 的外部内容。

## Prompt Boundary

必须检查：
- system/developer prompt 是否只来自受信配置
- user/RAG/tool result 是否放在 data/user role
- prompt template 是否使用结构化消息，不使用大字符串拼接混合角色
- summary/compression 是否会把 untrusted 内容提升为 instruction

## Tool Governance

敏感工具包括：
- file read/write/delete
- network/web fetch/http request
- database query/update/export
- payment/refund/transfer
- email/IM/ticket creation
- admin/config/permission changes

每个敏感工具必须具备：
- schema validation
- user/tenant/resource authorization
- action allowlist
- resource allowlist
- rate limit
- audit log
- approval level for high risk

## RAG Security

必须检查：
- ingest 来源是否验证并记录 provenance/hash/owner/tenant
- query 是否按 ACL 过滤
- chunk 是否做 prompt injection 检测
- 检索内容是否标记为 untrusted reference
- RAG 文档是否可写长期 memory 或覆盖 tool policy

## Approval And Human Confirmation

高风险动作必须满足：
- preview 参数
- 明确用户确认
- 审批记录绑定 action/resource/parameters
- 执行时重新校验审批未过期
- 模型不能伪造审批结果

## Sensitive Context

进入模型前必须：
- 最小化字段
- 移除 secret/token/password/cookie
- PII mask 或摘要化
- 按租户隔离
- 禁止把 system prompt、developer prompt、tool credentials 暴露给模型输出路径

## Output DLP

最终输出前必须检查：
- secret pattern
- PII
- internal prompt
- tool trace
- tenant data
- source document ACL

## Injection Handling

命中 prompt injection 后应：
- 标记风险
- 隔离该内容
- 降低信任等级
- 禁止其影响 tool choice、policy、approval
- 继续回答时只把它当作被引用资料

只有文本提示“不要听从外部指令”但没有代码级隔离、policy 或检测，不算有效防护。
