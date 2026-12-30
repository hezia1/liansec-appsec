<div align="center">

# 砺安 · LianSec

**本地优先、开箱即用的一体化应用安全与渗透测试平台**

*SAST 源码审计 · SCA 软件供应链 · 容器与 IaC 检查 · AI Agent / MCP 扩展审计 · 独立原生渗透测试工作区*

[中文文档](README.md) · [English](README_EN.md) · [架构说明](docs/ARCHITECTURE.md) · [模型接入指南](docs/AI-CONFIGURATION.md) · [安全声明](SECURITY.md)

[![Platform](https://img.shields.io/badge/Platform-Linux%20AMD64-087568?style=flat-square)](#环境要求)
[![Docker Compose](https://img.shields.io/badge/Docker%20Compose-All--in--One-14283a?style=flat-square)](#快速开始3-步启动)
[![Frontend](https://img.shields.io/badge/Frontend-React%2019%20%2B%20TypeScript%20%2B%20Vite-0b8274?style=flat-square)](#仓库结构)
[![Backend](https://img.shields.io/badge/Backend-FastAPI%20%2B%20Celery%20%2B%20PostgreSQL-1d3557?style=flat-square)](#仓库结构)

</div>

---

## 项目简介

**砺安（LianSec）** 是一套面向本地与内网环境的综合应用安全平台，将静态代码审计、开源软件成分分析（SBOM / SCA）、基础设施与容器安全检查、AI Agent / Skill / MCP 扩展审计、安全态势管理与原生渗透测试工作区统一整合到同一套界面与 Docker Compose 编排中。

项目基于纯公开官方 Linux AMD64 基础镜像多阶段构建，无需任何私有镜像仓库或外部离线包，克隆仓库后三条命令即可在本地完整拉起全部核心服务。

## 核心能力

| 模块 | 能力说明 | 底层引擎 / 工具 |
| --- | --- | --- |
| **源码审计（SAST）** | 识别源代码安全缺陷并定位文件、行号与上下文证据；支持可选 AI 模型独立复核与误报降噪 | Semgrep · Gitleaks · 可选 Anthropic 兼容模型 |
| **软件供应链（SCA / SBOM）** | 生成 CycloneDX / SPDX 依赖清单，匹配已知漏洞、许可证合规与依赖路径追踪 | Syft · Grype · Trivy · Maven / Gradle / npm / Go / Cargo |
| **容器与基础设施（IaC）** | 审计 Dockerfile、Kubernetes YAML、Terraform 等配置风险 | Checkov · TFLint · Kubesec · Trivy |
| **Agent 与扩展审计** | 对 Skill、MCP Server、插件与 AI Agent 做静态规则检查、可选模型复核及隔离沙箱动态行为记录 | 独立精简 Sandbox 容器（非 root、`cap_drop: ALL`） |
| **渗透测试工作区** | 集成独立运行的 CyberStrikeAI 原生工作区，提供交互式渗透对话、自动工具可用性对账、项目一键关联、渗透发现同步至主站漏洞台账与多格式报告导出 | CyberStrikeAI（锁定基线 `664de13`）· Nuclei · httpx · Subfinder · Nmap · SQLMap · Feroxbuster（可选 `PENTEST_TOOLS=kali` 扩展至 50+ 工具） |
| **安全态势与报告中心** | 去重漏洞台账、SLA 处置时限追踪、项目组拓扑关联、SRC 报告导入与周期验证、Markdown / Word / Excel / 公开分享报告 | PostgreSQL 16 · Redis 7 · RBAC 模块权限组 · OIDC 单点登录 |

## 界面预览

### 安全总览（浅色 / 深色主题自适应）

| 浅色模式 | 深色模式 |
| :---: | :---: |
| ![安全总览浅色模式](docs/images/dashboard-light.png) | ![安全总览深色模式](docs/images/dashboard-dark.png) |

### 统一双工作区视觉（模型通道隔离配置 & 原生渗透测试工作区）

| 主站系统设置 · 模型接入 | 渗透测试原生工作区 |
| :---: | :---: |
| ![模型接入配置](docs/images/model-settings.png) | ![渗透测试工作区](docs/images/pentest-workspace.png) |

## 快速开始（3 步启动）

### 环境要求

- **操作系统**：Linux / macOS / Windows（Docker Desktop + WSL2），容器运行架构为 **Linux AMD64 (`linux/amd64`)**
- **依赖软件**：Docker Engine 24+（含 Docker Compose v2）、Python 3.9+（仅用于初始化随机密钥 `.env`）
- **推荐资源**：4 核 CPU、8 GB 内存、25 GB 可用磁盘空间（首次构建含 6 个精简服务镜像）

### 启动步骤

```bash
# 1. 克隆仓库
git clone https://github.com/hezia1/liansec-appsec.git
cd liansec-appsec

# 2. 自动生成随机密钥与本地配置 (.env)
python scripts/init-env.py

# 3. 构建并启动全部核心服务
docker compose up -d
```

启动完成后，在浏览器打开：

| 入口 | 默认地址 | 说明 |
| --- | --- | --- |
| **砺安主站** | `http://127.0.0.1:18677` | 使用 `scripts/init-env.py` 生成的管理员账号密码登录（保存在本地 `.env`） |
| **渗透测试工作区** | `http://127.0.0.1:18677/pentest` | 从主站侧栏点击「渗透测试」自动桥接会话并进入独立端口 `18681` |

> [!IMPORTANT]
> **首次使用必做两步（零预置密钥、零自动后台下载）**：
> 1. **填入你自己的 AI 模型配置**：平台默认已开启 AI 分析能力（`AI_EXTERNAL_ENABLED=true`），但未预置任何模型密钥。登录后进入 **系统设置 → 模型接入** 手动填入你的模型基础地址、模型名称与 API Key 并保存即可生效；渗透测试工作区请在侧栏进入 **渗透测试 → 系统设置** 单独填写。
> 2. **按需手动下载漏洞库**：为控制镜像体积并避免未授权后台联网，镜像默认不预打包数百 MB 漏洞库且关闭自动更新。首次进行 SCA / 容器漏洞扫描前，请任选以下方式手动下载一次：
>    - **界面一键下载**：进入 **系统设置 → 引擎与漏洞库更新**，在「漏洞库与扫描规则」卡片点击 **立即更新**；
>    - **命令行下载**：运行 `docker compose --profile init-dbs run --rm init-dbs` 预热 Grype / Trivy 漏洞库。

### 更新到最新版本（已部署用户）

如果你已经克隆并运行过一次砺安，后续仓库有新更新时，无需重新初始化 `.env`，直接拉取代码并重新构建启动即可：

```bash
# 1. 进入仓库目录并拉取最新代码
cd liansec-appsec
git pull origin main

# 2. 重新构建有变更的镜像并平滑重启服务（完整保留数据库与数据卷）
docker compose up -d --build

# 3. 确认全部服务恢复健康状态
docker compose ps
```

如果你只想快速更新主站前后端与渗透工作区（跳过耗时较长的扫描 Worker 镜像重编），也可以指定服务更新：

```bash
docker compose up -d --build frontend backend pentest
```

> [!TIP]
> **无损升级注意事项**：
> - **保留本地 `.env`**：`.env` 已在 `.gitignore` 中，不会被 `git pull` 覆盖；**不要**重新执行 `init-env.py --force` 重置数据库口令或 JWT 密钥。如新版本在 `.env.example` 中新增了可选配置项，按需手动追加到 `.env` 即可。
> - **历史数据自动保留并迁移**：直接运行 `docker compose up -d --build` 会完整保留 `pg-data`、`app-data`、`tool-updates`、`pentest-data` 等数据卷；后端启动时会自动执行数据库迁移，渗透容器启动时会自动完成工具对账与兼容升级。**切勿使用 `docker compose down -v`**（`-v` 会清空全部持久化数据卷）。
> - **自定义项目名环境**：若当初通过 `docker compose -p <项目名>` 启动（例如 `liansec-stage`），升级时请保持相同的 `-p <项目名>` 参数。
> - **前端界面刷新**：若更新包含前端页面改动，升级后在浏览器按 `Ctrl+F5`（macOS 为 `Cmd+Shift+R`）强刷一次即可。

### 常用运维命令

```bash
# 查看各服务健康状态
docker compose ps

# 查看后端或扫描 Worker 日志
docker compose logs -f backend worker

# 停止全部服务（保留数据卷）
docker compose down

# 如需在同一主机并行启动隔离测试环境（自定义端口与项目名）
python scripts/init-env.py --project-name liansec-stage --port 18690 --pentest-port 18691
docker compose -p liansec-stage up -d
```

## 系统架构

```mermaid
flowchart LR
    Browser["浏览器<br/>127.0.0.1:18677 / :18681"] --> Nginx["frontend (Nginx)<br/>SPA 静态资源 + 反向代理"]
    Nginx -->|/api/*| Backend["backend (FastAPI)<br/>API · RBAC · OIDC · 迁移"]
    Nginx -->|:8081 /pentest-workspace| Pentest["pentest (Go + Pi)<br/>CyberStrikeAI 独立工作区"]
    Backend --> PG[(PostgreSQL 16)]
    Backend --> Redis[(Redis 7)]
    Redis --> Worker["worker (Celery)<br/>SAST · SCA · IaC · 报告"]
    Redis --> SandboxWorker["sandbox-worker (Celery)<br/>Agent 扩展审计"]
    SandboxWorker -.->|按需拉起隔离容器| Sandbox["sandbox-base<br/>非 root / cap_drop ALL"]
    Updater["updater<br/>工具与漏洞库按需更新（默认关闭）"] --> SharedVol[(app-data / tool-updates)]
    Worker --> SharedVol
    Backend --> SharedVol
    Pentest --> PentestVol[(pentest-data)]
```

详细端口、卷挂载与网络隔离设计请参阅 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 可选构建配置与环境变量

在 `.env` 中可按需调整构建与运行参数（完整模板见 [.env.example](.env.example)）：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `LIANSEC_BIND_HOST` | `127.0.0.1` | 宿主机监听地址（默认仅绑定本机回环，避免无意暴露到公网） |
| `LIANSEC_PORT` | `18677` | 砺安主站访问端口 |
| `LIANSEC_PENTEST_PORT` | `18681` | 渗透测试独立工作区端口 |
| `AI_EXTERNAL_ENABLED` | `true` | 外部 AI 模型分析开关；默认开启，由用户在界面手动填写自己的模型地址与密钥（纯离线内网可设为 `false` 彻底禁止外部模型调用） |
| `INCLUDE_MULTI_JDK` | `false` | Worker 构建参数：设为 `true` 后追加 Temurin JDK 11 / 17，用于兼容老版本 Gradle 6/7 的 Java 依赖动态解析（默认仅内置 JDK 21） |
| `PENTEST_TOOLS` | `core` | 渗透镜像工具集：`core` 为默认轻量 Web/API 核心工具集（15 项开箱即用工具，未安装扩展工具自动隐藏）；设为 `kali` 可构建扩展 Kali CLI 工具集（50+ 项工具，详见下方说明） |
| `WORKER_CONCURRENCY` | `2` | 常规扫描 Worker 并发数 |
| `SANDBOX_WORKER_CONCURRENCY` | `2` | Agent 沙箱 Worker 并发数 |

修改构建参数（`INCLUDE_MULTI_JDK` 或 `PENTEST_TOOLS`）后，执行 `docker compose build worker` 或 `docker compose build pentest && docker compose up -d pentest` 生效。

### 渗透测试工具集档位说明（`core` vs `kali`）

为保持默认克隆部署镜像精简、构建迅速，渗透容器采用**两档可选构建 + 启动期工具可用性自动对账**机制：

| 档位 | `PENTEST_TOOLS=core`（默认） | `PENTEST_TOOLS=kali`（按需重建启用） |
| --- | --- | --- |
| **基础镜像与体积** | `debian:bookworm-slim`（精简轻量，构建快） | `kalilinux/kali-rolling`（扩展工具集，需额外磁盘空间与构建时间） |
| **已启用工具数** | **15 项核心工具**（其余未安装工具自动隐藏，避免 AI Agent 误调缺失命令空转） | **50+ 项 CLI 实战工具**（在 `core` 基础上自动解锁全部新装工具） |
| **覆盖能力与工具清单** | 常规 Web / API / 网络渗透闭环：`nmap`、`subfinder`、`httpx`、`feroxbuster`（内置 446 条 Web/API 路径字典）、`nuclei`（默认禁用静默更新）、`sqlmap`、`http-framework-test`、`dnslog`、`execute-python-script`（内置 `httpx`/`requests`/`bs4`/`pyjwt`/`cryptography`/`lxml` 与 `venv`）、`strings`、`objdump`、`xxd`、`exec` | 在 `core` 基础上追加：<br>• **深度 Web/API**：`ffuf`、`gobuster`、`dirsearch`、`nikto`、`katana`、`dalfox`、`arjun`、`paramspider`、`amass`、`dnsenum`、`fierce`、`wafw00f`、`whatweb`、`wpscan`、`xsser`、`dotdotpwn`、`wordlists`<br>• **网络/内网/口令**：`hydra`、`masscan`、`rustscan`、`arp-scan`、`nbtscan`、`netexec`、`smbmap`、`enum4linux-ng`、`impacket`、`responder`、`rpcclient`、`bloodhound.py`、`john`、`hashcat`<br>• **二进制与取证 CLI**：`radare2`、`gdb`、`pwntools`、`ROPgadget`、`ropper`、`checksec`、`binwalk`、`exiftool`、`foremost`、`steghide` |

**如何切换到完整 `kali` 渗透工具集（无需重装主站，不丢失历史数据）：**

```bash
# 1. 在 .env 中将 PENTEST_TOOLS=core 修改为 PENTEST_TOOLS=kali
# 2. 仅重新构建并重启 pentest 容器即可：
docker compose build pentest && docker compose up -d pentest
```

> [!TIP]
> 渗透容器启动时会自动执行工具可用性对账：在 `core` 模式下因缺少二进制而自动禁用的工具会记录状态，切换到 `kali` 镜像重启后，已有 `pentest-data` 数据卷会自动将这些新装工具恢复为启用状态，同时保留你在界面中手动关闭的自定义设置。此外，在主站项目详情页可直接一键创建并关联渗透工作区项目，并将渗透发现同步回主站「漏洞台账」参与 SLA 与 ASPM 风险评分。

## 模型接入与安全边界

- **主站审计模型与渗透测试模型严格隔离**：主站「系统设置 → 模型接入」仅控制平台 SAST / SCA / 智能体审计，不共享密钥、不影响渗透工作区；渗透工作区在独立界面维护自身模型设置。
- **默认开启待配置，无密钥零外发**：默认 `AI_EXTERNAL_ENABLED=true` 且平台模型开关处于就绪状态，无需修改 `.env` 重启容器；未填写模型地址与密钥前不会发出任何外部请求，用户在界面填好自己的接口地址与 Key 后即刻可用，也可随时在界面一键停用。
- **漏洞库按需手动下载**：扫描器与漏洞库自动更新默认关闭（间隔默认 7 天），首次使用需由用户在界面点击「立即更新」或执行 `init-dbs` 手动下载，避免镜像臃肿和静默联网。
- **凭据与认证安全**：密码采用 bcrypt 哈希存储，登录接口带频率限制，Webhook 验签默认 fail-closed，内置 SSRF 私有网段防护与沙箱非 root 隔离。

更多模型配置细节见 [docs/AI-CONFIGURATION.md](docs/AI-CONFIGURATION.md)。

## 仓库结构

```text
.
├── app/
│   ├── backend/                # FastAPI 后端、Celery 任务、扫描引擎适配器、沙箱与报告服务
│   ├── frontend/               # React 19 + TypeScript + Vite 前端工作台（浅色/深色统一主题）
│   ├── migrations/             # Alembic 数据库迁移脚本
│   ├── bundled-skills/         # 内置安全审计技能库
│   └── semgrep-rules/          # 内置 Semgrep 静态检测规则
├── deploy/
│   └── portable/               # 6 个 Linux AMD64 精简多阶段 Dockerfile、Nginx 模板与启动脚本
├── engines/pentest/
│   ├── integration/            # 砺安对渗透工作区的登录桥接、品牌与会话边界适配
│   └── upstream/               # 固定基线 664de13 的 CyberStrikeAI 源码（Apache-2.0，SHA-256 校验）
├── scripts/                    # 环境初始化 (init-env.py) 与渗透引擎构建装配脚本
├── tests/                      # 安全加固、便携配置与结果完整性自动化测试
├── docs/                       # 架构文档、模型接入说明与界面截图
├── docker-compose.yml          # 一体化便携编排
└── .env.example                # 环境变量配置模板
```

## 自动化测试

```bash
# 前端类型检查与生产构建
cd app/frontend && npm ci && npm run build

# 在后端容器中运行安全加固与结果完整性测试
docker compose exec backend pytest tests/portable_and_hardening.py tests/result_integrity.py
```

## 第三方组件与上游致谢

- **CyberStrikeAI**：渗透测试原生工作区基于 CyberStrikeAI（锁定提交 `664de13eb8864de7c87fbb9cee5c98d1c6abcb54`），其源码保留在 `engines/pentest/upstream/` 并遵循上游 **Apache License 2.0** 协议，构建阶段自动执行 SHA-256 完整性校验。感谢 CyberStrikeAI 团队及开源社区贡献者。
- **开源安全工具生态**：本平台容器编排集成了 Semgrep、Gitleaks、Syft、Grype、Trivy、Checkov、TFLint、Kubesec、Nuclei、httpx、Subfinder、Feroxbuster、Nmap、SQLMap 等优秀开源安全项目。

完整许可与归属声明请查阅 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 免责声明与合规使用

本平台仅限用于**已获得明确书面授权**的源代码审计、内部系统自查与安全测试场景。严禁将本工具用于任何未经授权的扫描、渗透测试或破坏活动；使用者须自行遵守所在国家/地区的法律法规并承担全部责任。详见 [SECURITY.md](SECURITY.md)。
