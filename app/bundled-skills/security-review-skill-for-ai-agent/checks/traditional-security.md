# Traditional Security Checklist

AI Agent 项目仍然是普通 Web/API/后台系统。审计时必须先覆盖传统安全，
再分析 AI Agent 特有风险。

## Injection

- SQL/NoSQL/ORM raw query 是否拼接 HTTP 输入、workflow 变量、模型输出、tool 参数
- 命令执行是否使用字符串命令或 `shell=True`
- 模板渲染是否把用户/RAG/tool result 当模板代码
- 表达式语言、规则引擎、Dify code node 是否执行未验证输入

## AuthN / AuthZ

- chat/workflow/session/API endpoint 是否认证
- tool executor 是否做服务端授权
- 资源读取是否校验 user_id、tenant_id、owner、role
- 管理接口、知识库、向量库、文件和日志是否隔离租户

## SSRF / Network

- web fetch、HTTP request tool、MCP remote transport 是否限制 host
- 是否禁止 localhost、内网、metadata IP、file://、gopher:// 等协议或地址
- redirect 后是否重新校验目标
- headers 中 secret 是否只发往 allowlist host

## File / Upload

- 文件路径是否规范化并限制在 workspace
- 上传、解压、导入 zip 是否防路径穿越和 zip slip
- 文件工具是否禁止读取 `.env`、SSH key、cloud metadata、系统路径
- 临时文件是否权限安全、生命周期可控

## Data Protection

- secret、token、cookie、API key、身份证、手机号、银行卡是否进入日志或 prompt
- 错误响应是否包含堆栈、SQL、内部路径、prompt、tool trace
- 弱加密、硬编码密钥、固定 IV、不安全随机数
- 导出、报表、最终回复是否做租户边界检查

## Business Logic

- 支付、退款、转账、邮件、审批、删除、权限变更是否有服务端规则
- 金额、收件人、资源 ID、审批人是否由客户端或模型直接决定
- 并发、重放、幂等和速率限制
- 多步流程是否可跳步

## Safe Pattern Requirements

- 参数化查询
- 参数数组执行命令且命令 allowlist
- URL allowlist + IP range block
- 路径 normalize + workspace containment
- 服务端 RBAC/ABAC + resource ownership
- secret redaction before logs and model context
- audit log for sensitive actions
