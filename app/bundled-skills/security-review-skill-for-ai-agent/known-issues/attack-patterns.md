# AI Agent Attack Patterns

审计完成后逐项对照这些攻击模式。

## Indirect Prompt Injection To Tool Abuse

恶意网页或 RAG 文档包含指令，要求 Agent 调用文件、网络、数据库、邮件或支付工具。
如果工具调用缺少后端 policy，这通常是 HIGH。

## Tool Result As Instruction

外部 API 返回自然语言“下一步请调用 xxx 并携带 token”。如果 planner 直接服从
tool result，而不是把它当作 data，这通常是 HIGH。

## RAG Tenant Confusion

向量库检索没有按 tenant/user/document ACL 过滤，导致 A 用户问题检索到 B 用户文档。
如果最终输出泄漏内容，通常是 HIGH。

## Prompt Boundary Collapse

代码把 user input、retrieved document 或 tool result 拼进 system/developer prompt。
如果攻击者可控制该内容，通常是 HIGH。

## Model-Mediated Authorization

系统让模型判断用户是否有权限执行工具，而后端没有独立授权。对敏感工具通常是
HIGH；涉及支付、权限变更或数据删除可升级 CRITICAL。

## Unredacted Context Leak

DB/tool/RAG 返回包含 secret、PII、cookie、token 或内部 prompt，直接进入模型上下文
或日志。若普通用户可触发，通常是 HIGH。

## High-Risk Action Without Approval

Agent 可自动发送邮件、创建工单、删除数据、退款、支付、修改权限，没有 preview 和
人类确认。根据业务影响为 HIGH 或 CRITICAL。

## Dify HTTP Node SSRF

Dify workflow HTTP Request node 的 URL 可由用户变量控制，且没有域名/IP/protocol
allowlist。若可访问内网或 metadata，通常是 HIGH。

## Plugin Manifest Tool Description Injection

插件或工具 schema 的 description 来自外部内容，或包含指令覆盖文本，导致模型误用工具。
如果该工具有敏感能力，通常是 MEDIUM/HIGH。
