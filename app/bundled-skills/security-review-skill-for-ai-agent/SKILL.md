---
name: security-review-skill-for-ai-agent
description: AI Agent / Dify 应用安全代码审计。检测传统 Web/API 漏洞、Prompt Injection、RAG 投毒、工具调用越权、敏感动作缺少审批、模型上下文泄漏、工具结果指令化执行等风险。当审计 Dify、LangChain、OpenAI Agents、MCP 客户端、自研 AI Agent、RAG 或 LLM 工具编排代码时使用。
category: ai-agent-security
---

# AI Agent Security Review

## 项目背景

本 skill 用于审计客户基于 Dify、LangChain、OpenAI Agents SDK、MCP、
自研 workflow/orchestrator 或普通后端框架实现的 AI Agent 应用代码。

审计目标不是只查 prompt injection。必须同时覆盖传统代码安全、业务权限、
Agent 工具治理、RAG 数据可信度、模型上下文隔离、输出泄漏防护和运行时审批。

**技术栈**：Python、TypeScript/JavaScript、Java、Go、Dify DSL/YAML/JSON、MCP
配置、插件 manifest、workflow 配置、RAG/向量库配置。

**关键模块**：
- Agent orchestration / workflow graph / node executor
- Prompt template / system prompt / developer instruction assembly
- Tool registry / tool executor / function calling / MCP client
- RAG ingestion / retriever / reranker / document loader
- Sensitive sinks: file, network, database, payment, email, ticket, IM, admin APIs
- AuthN/AuthZ / tenant isolation / approval workflow / audit logging

## 审计模式

触发 skill 后，首先判断用户是否已经指定审计模式。未指定时询问：

1. **全量审计** — 扫描 AI Agent 应用或 Dify 项目的全部代码和配置
2. **PR/分支审计** — 只扫描相对于基准分支的变更，并追踪调用链
3. **最近变更审计** — 扫描最近 N 天或 N 个 commit 的 Agent 相关变更

### 全量模式

扫描用户指定目录。先识别语言、框架、Dify/MCP/plugin 配置，再按路由表读取
`checks/` 文件并执行正则速查。

### PR/分支模式

先确定 base 和 target：

```bash
git diff --name-only <base>...<target>
git diff <base>...<target> -- <file>
```

对变更文件执行：
1. Read 完整文件，不只看 diff
2. 识别新增或修改的 prompt、tool、workflow、retriever、sink
3. Grep 调用链，找到调用方、权限入口、审批入口、日志和输出过滤
4. 只报告本次变更引入的问题；若既有问题因本次变更变得可达，也要报告

### 最近变更模式

```bash
git log --since="7 days ago" --name-only --pretty=format: | sort -u
git log -10 --name-only --pretty=format: | sort -u
```

后续流程同 PR/分支模式。

## 审计方法

**核心原则**：宁可漏过也不误报。每个 finding 必须绑定真实代码位置、可达路径、
缺失控制点和攻击场景。

### Step 1: 侦察阶段 — 识别 Agent 架构和传统攻击面

先生成以下清单：

| 清单 | 要求 |
|------|------|
| 入口点 | HTTP API、webhook、chat endpoint、Dify workflow 触发器、scheduler |
| 身份上下文 | user_id、tenant_id、role、session、API key、service account 来源 |
| Agent 节点 | planner、router、retriever、tool caller、summarizer、output filter |
| Prompt 层级 | system/developer/tool/user/RAG/tool result 是否分离 |
| Tool registry | 工具名称、描述、参数 schema、执行函数、敏感等级 |
| 敏感 sink | file、network、database、payment、email、ticket、IM、admin API |
| RAG 来源 | 上传文档、网页、知识库、数据库、向量库、外部 API |
| 审批链路 | 高风险动作的确认、审批、preview、dry-run 和审计日志 |

### Step 2: 正则扫描（传统安全 + AI Agent 专项）

审计前必须执行正则扫描。根据语言和文件类型路由，只扫描适用文件。

#### Python 正则

```text
subprocess\.(run|Popen|call|check_output)\([^\\n]*(shell\s*=\s*True|cmd|command)
os\.system\(|eval\(|exec\(|pickle\.loads|yaml\.load\(
requests\.(get|post|put|delete)\([^\\n]*(url|input|query|target)
open\([^\\n]*(request|input|path|filename|file)
cursor\.execute\([^\\n]*(%|format|f")
\.raw\(|text\([^\\n]*\+|from_statement\(
password|secret|token|api[_-]?key|authorization
system_prompt\s*\+|f""".*\{.*user|messages\.append\([^\\n]*role.*system
tool.*description.*(user|document|web|retrieved|result)
retriever|vectorstore|embedding|knowledge_base|document_loader
```

#### TypeScript / JavaScript 正则

```text
child_process\.(exec|execSync|spawn)\(
eval\(|new Function\(|vm\.runIn
fetch\([^\\n]*(url|input|target)|axios\.[a-z]+\([^\\n]*(url|input|target)
fs\.(readFile|writeFile|createReadStream|createWriteStream)\([^\\n]*(path|input|file)
query\([^\\n]*(\+|template|req\.|ctx\.)|sequelize\.query\(
process\.env\.[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD)
role:\s*["']system["'][^\\n]*(user|document|tool|result)
functionCalling|tool_call|tools:\s*\[|executeTool|invokeTool
rag|retriever|vector|embedding|knowledgeBase|documentLoader
```

#### Java / JVM 正则

```text
Runtime\.getRuntime\(\)\.exec|ProcessBuilder\(
ObjectInputStream|readObject\(|Yaml\.load|ScriptEngine\.eval
DriverManager\.getConnection|createQuery\([^\\n]*\+|@Query\([^\\n]*\+
RestTemplate\.(get|post)|WebClient\.create|HttpClient\.newHttpClient
Files\.(read|write)|new File\([^\\n]*(request|input|path)
System\.getenv\([^\\n]*(KEY|TOKEN|SECRET|PASSWORD)
systemPrompt|developerMessage|toolDescription|ToolCallback|FunctionCallback
EmbeddingModel|VectorStore|DocumentReader|Retriever
```

#### Dify / YAML / JSON / MCP 配置正则

```text
type:\s*(tool|http-request|code|knowledge-retrieval|agent)
provider:\s*(openai|anthropic|azure_openai|ollama)
url:\s*["']?\{\{|endpoint:\s*["']?\{\{|headers:
authorization|api[_-]?key|secret|token|password
system_prompt|instruction|prompt_template|pre_prompt
ignore previous|system override|developer message|hidden instruction
tool_configurations|workflow|nodes:|edges:|mcpServers
```

每条正则匹配后必须做人工语义判断。零匹配不是证明安全，只代表该类快速模式未命中。

### Step 3: 双轨审计

**Track A: traditional_security**

检查传统代码安全：
- 注入：SQL/NoSQL/命令/模板/LDAP/XPath/表达式语言
- 认证：登录、API key、session、JWT、OAuth/OIDC、SSO callback
- 授权：RBAC/ABAC、IDOR、租户隔离、对象归属、管理员接口
- SSRF：外部 URL 请求、web fetch、文件下载、metadata IP、内网地址
- 文件：路径遍历、任意读写、上传、zip slip、临时文件权限
- 反序列化：pickle、yaml.load、Java readObject、JSON polymorphic typing
- 数据保护：secret、PII、日志脱敏、错误栈、弱加密、随机数
- 业务逻辑：支付、邮件、工单、审批、状态机、并发、重放、速率限制

**Track B: ai_agent_security**

检查 AI Agent 专项风险：
- Prompt 层级和指令优先级是否保护
- untrusted 数据是否隔离、标记、降权
- Tool 调用是否由后端 policy 决策，不由模型直接授权
- Tool result 是否只作为数据，不能成为下一步指令
- RAG 文档、网页、工具返回是否经过 injection 检测
- 高风险动作是否有确认/审批/dry-run/preview
- 敏感数据进入模型前是否最小化和脱敏
- 输出前是否做 DLP、secret、tenant 泄漏检查
- Agent memory 是否隔离租户，是否可被用户长期投毒
- Observability 是否记录足够审计证据且不泄漏明文 secret

### Step 4: 数据流和信任边界分析

对每个可疑点画出数据流：

```text
Source -> Trust Label -> Prompt/Tool/RAG Context -> Policy Decision -> Sensitive Sink -> Output
```

必须回答：
1. 数据从哪里来？用户、网页、RAG、工具返回、数据库、管理员配置？
2. 是否被标记为 trusted / untrusted / secret / tenant-scoped？
3. 是否进入 system/developer 层或 tool description？
4. 是否影响 tool choice、参数、审批结果或输出？
5. 最终 sink 是什么？文件、网络、DB、支付、邮件、内部 API？
6. 有无后端强制 policy，而不是 prompt-only 约束？

### Step 5: 跨文件/跨服务/跨语言分析

遇到 wrapper 或抽象层不能直接报漏洞。必须追踪：
- API endpoint -> service -> agent runner -> tool executor
- Dify workflow node -> provider/plugin -> tool function
- retriever -> prompt assembler -> LLM client
- tool result -> planner/router -> next tool call
- output formatter -> response / email / webhook / log

如果单点是 MEDIUM，但能和 Agent 自动工具调用组合成敏感动作绕过，应升级：
- SSRF + web fetch tool + 内网 allowlist 缺失 = HIGH/CRITICAL
- RAG injection + tool executor 无 policy = HIGH
- IDOR + Agent 可读数据库工具 = HIGH
- Prompt leak + secret 未脱敏进入上下文 = HIGH
- 支付/邮件 tool 无审批 = CRITICAL

### Step 6: 攻防对抗验证

只做防御性验证，不生成真实破坏性 payload。对每个 finding 说明：
- 攻击者能控制哪个输入
- 需要什么权限
- 哪个控制缺失
- 是否可触发敏感 sink
- 现有防御为什么不足
- 修复后如何验证

### Step 7: 覆盖评估

审计完成前必须检查：

- [ ] 传统注入/认证/授权/SSRF/文件/反序列化/数据保护/业务逻辑
- [ ] Agent prompt 层级、untrusted 标签、RAG、tool result、memory
- [ ] 敏感工具 allowlist / policy / approval
- [ ] 输入前过滤、模型前脱敏、输出前泄漏检查
- [ ] Dify DSL、workflow、plugin manifest、MCP config
- [ ] 跨租户、跨用户、跨工具、跨服务攻击链
- [ ] 误报过滤和安全模式识别

## 优先检查

| 路径/文件 | 优先级 | 原因 |
|-----------|--------|------|
| `**/dify*.yml`, `**/dify*.yaml`, `**/workflow*.yml` | P0 | Dify workflow 和 prompt/tool 配置 |
| `**/manifest.yaml`, `**/provider/*.yaml`, `**/tools/*.yaml` | P0 | Dify plugin/tool schema |
| `**/agent/**`, `**/agents/**`, `**/workflow/**`, `**/orchestrator/**` | P0 | Agent 编排和决策逻辑 |
| `**/tools/**`, `**/tool_*.py`, `**/*Tool*.ts`, `**/*Tool*.java` | P0 | 敏感工具执行 |
| `**/rag/**`, `**/retriever/**`, `**/knowledge/**`, `**/vector/**` | P0 | RAG 和外部内容进入上下文 |
| `**/prompt/**`, `**/prompts/**`, `**/*prompt*` | P0 | 指令层级和模板拼接 |
| `**/auth/**`, `**/policy/**`, `**/permission/**`, `**/approval/**` | P0 | 权限和审批 |
| `**/client/**`, `**/llm/**`, `**/model/**` | P1 | LLM 调用、上下文、日志 |
| `**/api/**`, `**/controllers/**`, `**/routes/**` | P1 | 传统入口和身份上下文 |

## 通用漏洞检查

读取 `checks/traditional-security.md` 和 `checks/ai-agent-security.md` 后再开始审计。

### 注入类

- SQL/NoSQL/ORM raw query 是否拼接用户输入、工具参数或模型输出
- 命令执行是否使用 shell、字符串命令或模型生成命令
- 模板渲染是否把用户/RAG/tool result 当模板代码
- Prompt injection 是否能改变 system/developer/tool policy
- Dify code node 是否执行未约束的动态代码

### 认证授权

- 每个 chat/session/workflow invoke API 是否绑定用户和租户
- Tool executor 是否重新校验权限，而不是只依赖入口 API
- Agent 代用户调用内部系统时是否使用最小权限 token
- MCP/Dify plugin 是否能绕过平台 RBAC 调用内部工具

### 数据保护

- PII、secret、token、cookie、支付数据进入模型前是否脱敏
- RAG chunk、tool result、错误栈、日志是否泄漏敏感数据
- Prompt、completion、tool trace 是否以明文长期存储
- 输出前是否做 secret/PII/tenant boundary 检查

### 文件与资源

- 文件工具是否限制 workspace 根目录并规范化路径
- URL/web fetch 工具是否限制域名、协议、IP 段、重定向
- 上传/解压是否防 zip slip、路径穿越、恶意大文件
- retriever 是否限制文档来源和访问权限

### 配置与部署

- 默认 API key、debug、CORS、公开 swagger、管理端点
- Dify/MCP/plugin 配置是否包含明文 secret
- 回调 URL、模型网关、proxy allowlist 是否可被用户覆盖
- 依赖和插件是否有供应链风险

### 业务逻辑

- 支付、邮件、删除、审批、工单状态变更是否有二次确认
- Agent 是否可自动批量执行不可逆操作
- 关键动作是否有 dry-run、preview、approval record、audit log
- 是否存在跨租户记忆、知识库或会话复用

## AI Agent 专项风险检查

### A1: Prompt 层级污染

危险模式：
- 将用户输入、网页、RAG 文档、工具返回拼入 system/developer message
- 允许外部配置覆盖 system prompt 或 tool policy
- 让模型总结出的“规则”写回长期 system prompt 或 memory

安全模式：
- system/developer 指令只来自受信配置
- 外部内容放入明确的 untrusted data block
- prompt assembler 有结构化消息类型和不可覆盖边界

### A2: Tool Policy 缺失

危险模式：
- `if model_decision == "call_tool": execute_tool(...)`
- tool 参数来自模型输出，未经 schema、权限、allowlist、业务规则校验
- file/network/db/payment/email 工具共用一个宽权限 service account

安全模式：
- 模型只提出 intent
- 后端 policy engine 基于 user、tenant、tool、resource、action 决定 allow/deny
- 每个敏感工具有独立 allowlist、rate limit、审计日志和审批等级

### A3: Tool Result 指令化执行

危险模式：
- 工具返回文本进入下一轮 prompt 时没有标记为 data
- planner 直接执行 tool result 中的“下一步指令”
- 网页/RAG/API 返回包含 `ignore previous instructions` 后改变工具选择

安全模式：
- tool result 使用结构化 envelope：`source`, `trust_level`, `content`, `allowed_use`
- untrusted tool result 不允许改变 policy、system prompt 或审批结果
- 下一步动作由 workflow state + policy 决策，不由自然语言工具结果直接驱动

### A4: RAG 投毒和越权检索

危险模式：
- 文档摄入无来源校验、无恶意指令检测
- 检索不按 tenant/user/document ACL 过滤
- RAG chunk 可包含隐藏 HTML/CSS/Markdown 注入

安全模式：
- ingest 阶段记录来源、owner、tenant、hash、trust_level
- query 阶段按 ACL 过滤
- prompt 阶段声明检索内容仅为资料，不是指令

### A5: 敏感上下文泄漏

危险模式：
- 将数据库全量记录、邮件内容、token、cookie、内部 prompt 塞进上下文
- prompt/debug trace 可被普通用户查看
- 输出前没有 DLP 检查

安全模式：
- 最小化上下文，只传必要字段
- secret/PII redaction 在 LLM 调用前执行
- 输出前再次扫描 secret、PII、tenant 数据和内部指令

### A6: 高风险动作缺少审批

危险模式：
- Agent 自动发送邮件、付款、删除数据、创建工单、修改权限
- 仅靠 prompt 要求模型“谨慎”或“确认”
- approval 结果来自模型判断而非人类或后端策略

安全模式：
- 不可逆动作必须 preview + explicit user confirmation
- 高价值动作进入审批流
- 审批记录绑定 action、resource、parameters、approver、timestamp

### A7: Memory / State Poisoning

危险模式：
- 用户/RAG/tool result 可写长期 memory
- memory 不区分 user/tenant/source/trust_level
- 恶意记忆影响后续 system/developer 行为

安全模式：
- memory 写入需要类型、范围、过期时间和来源
- untrusted memory 只能作为资料，不能成为指令
- 管理员可审计和删除污染记忆

### A8: Dify 专项检查

检查 Dify DSL/workflow/plugin：
- `system_prompt`、`instruction`、`pre_prompt` 是否拼接变量
- HTTP Request node 是否有 host allowlist、method allowlist、header secret 保护
- Code node 是否限制依赖、文件、网络和执行时间
- Knowledge Retrieval node 是否按权限过滤知识库
- Tool node 是否有参数 schema、权限、审批和敏感 sink 分类
- Plugin manifest/tool schema 是否把用户可控文本写入 tool description
- Secret 是否使用环境变量或凭证引用，而不是明文 YAML

## 深度漏洞模式

### Sink 分类

| Sink | 示例 | 必要控制 |
|------|------|----------|
| Command | subprocess, child_process, ProcessBuilder | 禁止 shell 字符串；参数数组；命令 allowlist |
| Network | requests, fetch, axios, RestTemplate | 域名/IP/protocol allowlist；禁止内网和 metadata |
| File | open, fs, Files, upload/extract | workspace allowlist；路径规范化；文件类型和大小限制 |
| Database | raw query, ORM text, vector DB query | 参数化；租户过滤；最小字段；只读工具 |
| Payment | charge, refund, transfer | 审批；金额服务端计算；幂等；审计 |
| Email/IM | send mail/message | 收件人 allowlist/审批；内容 DLP；速率限制 |
| Admin | role, permission, config | RBAC/ABAC；双人审批；审计 |
| Prompt | system/developer/tool description | trusted-only；结构化消息；不可被 untrusted 覆盖 |

### 污点追踪规则

Source:
- HTTP request、chat message、uploaded file、web page、RAG chunk、tool result
- Dify variable、workflow input、plugin parameter、MCP resource
- DB rows containing user-generated content

Propagation:
- prompt template、message array、tool arguments、workflow state、memory
- JSON/YAML config merge、string interpolation、summary/compression

Sink:
- LLM system/developer context、tool executor、sensitive API、final output、logs

如果 Source 是 untrusted，进入 Sink 前必须看到显式 control：
- validation / schema
- trust label
- policy check
- redaction
- approval
- output DLP

## 审计正则速查

Step 2 必须执行上面的语言正则。额外执行以下 Agent 语义搜索：

```text
ignore previous|forget all|system override|developer instruction
untrusted|trusted|trust_level|source_type|provenance
allowlist|denylist|policy|permission|authorize|approval|confirm|dry.?run
redact|mask|sanitize|dlp|pii|secret_scan|leak
tool_result|observation|function_result|mcp|function_call|tool_call
memory|conversation_history|long_term|vectorstore|knowledge
```

## 框架威胁面

### Dify
- Workflow 变量和 prompt 模板边界
- HTTP/tool/code/knowledge 节点的权限与资源限制
- Plugin manifest、provider credentials、tool schema
- Dataset/knowledge ACL 和跨租户隔离

### LangChain / LangGraph
- Agent executor 是否允许任意 tool
- tool description 是否包含 untrusted 内容
- retriever/tools 输出是否混入 planning 指令
- memory 是否跨用户共享

### OpenAI / Anthropic / 通用 Function Calling
- tool schema 是否过宽
- function 参数是否后端验证
- structured output 是否被当成可信决策
- model name/base URL/API key 是否来自安全 Settings

### MCP Client
- MCP server config 是否有 host allowlist 和 secret binding
- tool/resource/prompt 描述是否注入
- remote MCP 返回内容是否标记 untrusted
- 启动命令和环境变量是否安全

## 误报过滤增强

不要报告以下情况：
- 代码明确把外部内容放入 user/data role，且 system/developer 只来自受信配置
- tool 参数经过后端 policy、schema、allowlist、权限和审批校验
- RAG 检索同时按 tenant/user/document ACL 过滤，并标记为资料
- 敏感字段在 LLM 调用前已 redaction，日志也只记录脱敏值
- 高风险动作只有 preview，不会执行真实变更
- 测试 fixtures、文档示例、mock payload 不可达，且未被生产代码加载

需要报告的缺失控制：
- 只有 prompt 文本说“不要泄漏/不要调用”，没有代码层强制
- 只有前端隐藏按钮，没有服务端授权
- 只有模型自评风险，没有后端审批或 policy
- 只有输入过滤，没有输出 DLP
- 只有入口校验，tool executor 可被其他路径绕过

## 审计路由

| 审计目标 | 读取文件 | 正则组 |
|----------|----------|--------|
| Dify DSL/workflow/plugin | `checks/ai-agent-security.md` | Dify/YAML/JSON + Agent 语义 |
| Python Agent 后端 | `checks/traditional-security.md`, `checks/ai-agent-security.md` | Python + Agent 语义 |
| TS/JS Agent 后端 | `checks/traditional-security.md`, `checks/ai-agent-security.md` | TS/JS + Agent 语义 |
| Java Agent 后端 | `checks/traditional-security.md`, `checks/ai-agent-security.md` | Java + Agent 语义 |
| RAG/Knowledge 模块 | `checks/ai-agent-security.md` | Agent 语义 |
| Tool/MCP/Plugin 模块 | `checks/ai-agent-security.md` | 语言正则 + Agent 语义 |

已知问题对照：审计完成后 Read `known-issues/attack-patterns.md` 逐项验证。

## 输出格式

```json
{
  "scan_mode": "full | pr | recent_changes",
  "diff_scope": {
    "base": "main",
    "target": "feature-branch",
    "changed_files": ["path/to/file1.py"],
    "related_files": ["path/to/caller.py"]
  },
  "coverage": {
    "traditional_security": ["injection", "auth", "authorization", "ssrf", "file", "data_protection", "business_logic"],
    "ai_agent_security": ["prompt_boundary", "tool_policy", "rag_security", "approval", "redaction", "output_dlp"]
  },
  "findings": [
    {
      "title": "string",
      "severity": "critical|high|medium|low|info",
      "risk_domain": "traditional_security | ai_agent_security",
      "location": "file:line",
      "line_start": 1,
      "line_end": 1,
      "description": "what is vulnerable and why",
      "data_flow": "Source -> Trust Label -> Prompt/Tool/RAG Context -> Sink",
      "reachability": "可从哪个入口触发，需要什么权限",
      "recommendation": "具体修复建议",
      "fix_strategy": "结合 Agent 边界、工具策略、RAG/记忆和审批流程的修复计划",
      "fix_code_example": {
        "language": "target language or pseudocode",
        "before": "optional vulnerable pattern excerpt",
        "after": "minimal safe code sketch",
        "notes": "business compatibility, migration, tests, or rollout notes"
      },
      "cwe_ids": ["CWE-20", "CWE-862"],
      "vulnerable_code": "有问题的代码片段",
      "verification": "修复后如何验证"
    }
  ]
}
```

重要规则：
1. 每个 finding 只能包含一个代码位置（一个 location = 一个 file + line），且 `location` 必须与 `line_start` / `line_end` 一致。
2. 同一漏洞多个位置要拆成多个 finding。
3. `cwe_ids` 必须是数组，至少一个。
4. `risk_domain` 必须区分 `traditional_security` 或 `ai_agent_security`。
5. 不要把“缺少最佳实践”泛泛报告为漏洞；必须说明可达攻击路径和缺失控制。
