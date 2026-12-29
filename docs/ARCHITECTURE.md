# 系统架构与部署说明

## 服务拓扑

默认 `docker compose up -d` 启动 8 个常驻服务（外加一次性 `sandbox-base` 镜像准备任务与按需 `init-dbs` Profile）：

| 服务名 | 镜像构建文件 | 职责 | 对外端口 |
| --- | --- | --- | --- |
| `frontend` | `deploy/portable/Dockerfile.frontend` | Nginx 1.28 静态托管 React 19 SPA，并同时反向代理 `/api/*` 与渗透工作区 `:8081` | `18677`（主站）、`18681`（渗透工作区） |
| `backend` | `deploy/portable/Dockerfile.backend` | FastAPI API 服务、数据库迁移、RBAC / OIDC 认证、会话桥接与报告导出 | 仅内网 `:8000` |
| `worker` | `deploy/portable/Dockerfile.worker` | Celery 扫描 Worker：SAST、SCA/SBOM、IaC、技能生成与报告任务 | 无 |
| `sandbox-worker` | `deploy/portable/Dockerfile.worker` | 独立 Celery 队列（`sandbox`），调度 Agent 与扩展动态审计沙箱 | 无 |
| `sandbox-base` | `deploy/portable/Dockerfile.sandbox-base` | 精简非 root（UID `1100`）沙箱基础镜像，供 `sandbox-worker` 按需拉起隔离容器 | 无 |
| `pentest` | `deploy/portable/Dockerfile.pentest` | CyberStrikeAI 原生渗透工作区（Go + Pi Runtime），默认核心工具集（可选 `kali`） | 仅内网 `:8080` |
| `updater` | `deploy/portable/Dockerfile.updater` | 工具与漏洞库按需更新服务（默认关闭计划，由管理员在界面手动开启） | 无 |
| `postgres` | `postgres:16-alpine` | 主站关系型数据库 | 仅内网 `:5432` |
| `redis` | `redis:7-alpine` | Celery 任务队列、限流与结果后端 | 仅内网 `:6379` |

## 持久化数据卷

| 卷名 | 挂载位置 | 存储内容 |
| --- | --- | --- |
| `pg-data` | `postgres:/var/lib/postgresql/data` | 平台项目、扫描任务、漏洞台账、审计日志、配置与用户数据 |
| `redis-data` | `redis:/data` | Redis AOF 持久化队列数据 |
| `app-data` | `backend/worker/updater:/app/data` | 上传源码、扫描产物、报告文件、自定义技能、Grype / Trivy 漏洞库缓存 |
| `tool-updates` | `backend/worker/updater:/app/tool-updates` | 管理员启用更新后拉取的扫描引擎与规则版本目录 |
| `pentest-data` | `pentest:/app/data/pentest` | 渗透工作区独立数据库、会话记录与模型设置（与主站数据卷物理隔离） |

## 关键构建参数

- **`INCLUDE_MULTI_JDK`**（默认 `false`）：主站 Worker 默认内置 OpenJDK 21，已覆盖绝大多数 Java/Maven/Gradle 项目；若需扫描依赖老版本 Gradle 6/7 的遗留 Java 项目，可在 `.env` 中设为 `true` 后重新构建 `worker` 镜像。
- **`PENTEST_TOOLS`**（默认 `core`）：
  - `core`（默认）：基于 `debian:bookworm-slim` 构建轻量核心 Web/API 工具集（共启用 15 项开箱即用工具：Nuclei、httpx、Subfinder、Feroxbuster + 内置 Web/API 字典、Nmap、SQLMap、http-framework-test、dnslog、Python PoC/venv 环境等）；容器启动时自动对账，将当前镜像未安装二进制的扩展工具临时隐藏，避免 AI Agent 误调用缺失命令。
  - `kali`（扩展完整集）：基于 `kalilinux/kali-rolling` 预装 50+ 项 Kali CLI 安全工具（补充 ffuf、gobuster、dirsearch、nikto、katana、dalfox、arjun、amass、wafw00f、wpscan、hydra、masscan、netexec、impacket、responder、smbmap、radare2、gdb、pwntools、john、hashcat、binwalk、exiftool 等）。在 `.env` 设为 `PENTEST_TOOLS=kali` 并执行 `docker compose build pentest && docker compose up -d pentest` 后，启动对账会自动将新装工具重新激活，无需重置 `pentest-data` 数据卷。
