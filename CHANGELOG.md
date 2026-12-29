# 更新日志（Changelog）

## Unreleased — 渗透测试专项加固、主站闭环联动与性能修复

### 渗透测试引擎与工具链加固
- **补齐 Python 渗透运行环境**：在 `Dockerfile.pentest`（`core` 与 `kali` 两档）补齐 `python3-venv`、`python3-httpx`、`python3-requests`、`python3-urllib3`、`python3-bs4`、`python3-yaml`、`python3-lxml`、`python3-jwt`、`python3-cryptography`、`python3-charset-normalizer`、`python3-chardet`、`binutils` 与 `xxd`，修复 `http-framework-test`、`dnslog` 及 `execute-python-script` 开箱缺依赖报错。
- **工具可用性自动对账与运行时守卫**：新增 Go 运行时探测 `LianSecToolAvailable` 与启动期对账脚本 `reconcile-pentest-tools.py`，自动隐藏当前镜像未安装的扩展工具（`core` 默认自动禁用 65 个缺失工具、保留 15 个可用工具），切换 `PENTEST_TOOLS=kali` 重建后在已有 `pentest-data` 卷上自动恢复启用，同时保留用户手动关闭项。
- **内置 `httpx` MCP 工具、默认字典与防静默更新**：新增 `httpx.yaml` 与 446 条 Web/API 路径内置字典 `wordlists/common.txt`；默认启用 `feroxbuster`（带 `--no-state --quiet` 与内置字典）；为 `nuclei` 注入 `-duc -nc` 禁止静默更新检查；将容器 `HOME` 持久化至 `/app/data/pentest/home`；剥离 `/usr/bin/ping` 文件能力属性并配置 `net.ipv4.ping_group_range` 支持非特权 ICMP Ping；构建期全量执行全部 5 个 Go 集成测试包。
- **补齐 `PENTEST_TOOLS=kali` 扩展工具集**：在 `runtime-kali` 补入 40+ 款已验证的 Kali 官方源 CLI 实战工具（Web 深度爬虫/参数发现/XSS、内网协议/口令审计、二进制与取证 CLI），并在 `README.md` / `README_EN.md` / `docs/ARCHITECTURE.md` / `.env.example` 明确两档差异与切换重编说明。

### 主站 ↔ 渗透工作区闭环联动与缺陷修复
- **项目一键关联与渗透发现入账**：新增 `POST /api/pentest/projects/{project_id}/binding/auto` 支持一键创建并关联原生渗透项目；新增 `POST /api/pentest/projects/{project_id}/findings/sync-to-ledger` 将渗透发现幂等同步至主站 `ProjectVulnerability` 台账，并在 `risk_rollup.py` / `risk_scoring.py` 中纳入渗透发现分类与 ASPM 风险评分（人工对照确认权重 `2.0x`）。
- **选择器体验、跨端口主题与安全头**：渗透报告新增项目会话下拉选择（`GET /api/pentest/reports/projects/{project_id}/conversations`）；证据引用新增 SAST/Agent 发现搜索选择（`GET /api/pentest/projects/{project_id}/source-candidates`）；实现主站 `:18677` 与渗透工作区 `:18681` 浅色/深色主题双向同步及返回来源项目导航；修复 Nginx 子 `location` 丢失安全响应头与反代 HTTPS Cookie `Secure` 标志判定。
- **主站前端回归与查询性能修复**：恢复项目详情页缺失的 `<ProjectAssets />` 八大工作区标签页（漏洞台账、软件供应链、安全图谱、项目知识、成员、运行环境、项目技能、项目设置）；修复漏洞台账来源筛选中文映射；将 `get_all_project_risks` 与 `project_summaries` 改造为批量预取与窗口聚合，消除仪表盘与态势页 N+1 查询。

## v1.0.0 — 便携精简一体发布版

### 容器与便携部署
- 新增 6 个基于官方公开基础镜像的 Linux AMD64 多阶段精简 Dockerfile（`deploy/portable/`），总镜像体积较历史快照降低约 87%，彻底解除私有基础镜像依赖。
- 新增一体化 `docker-compose.yml` 与 `scripts/init-env.py`，克隆仓库后 3 步即可一键拉起主站、扫描 Worker、独立精简 Agent 沙箱、CyberStrikeAI 核心渗透工作区与更新服务；AI 模型分析默认开启待配置（用户在界面直填地址与密钥即用），漏洞库默认不内置、由用户在界面点击「立即更新」或通过 `--profile init-dbs` 按需手动下载。
- 支持可选构建参数 `INCLUDE_MULTI_JDK=true`（追加 Temurin JDK 11/17）与 `PENTEST_TOOLS=kali`（完整 Kali 渗透工具集），并提供按需漏洞库预热 Profile（`--profile init-dbs`）。
- 完整内嵌并 SHA-256 校验 CyberStrikeAI `664de13` 源码，确保离线及新环境直接构建不依赖外部子模块可达性。

### 前端界面重构与全站体验统一
- 统一主站与渗透测试工作区视觉语言（青绿 × 深海灰蓝，完整支持浅色与深色模式）。
- 全面巡检并修复全部 22 个路由、二级标签页、抽屉与弹窗的布局对齐、边距、表单双层框、复选框排版、必填星号换行及工具栏换行问题。
- 优化前端产物体积：关闭生产 sourcemap、拆分大体积 OpenAPI 契约块与公开报告路由、修复多处轮询泄漏与搜索防抖。

### 后端安全与性能加固
- 认证与权限：移除 `JWT_SECRET` API Key 回退逻辑，升级 bcrypt 密码哈希与登录限流，强化 OIDC 非对称算法白名单与 `redirect_uri` 校验。
- 网络与沙箱安全：补齐技能仓库拉取 SSRF 私有网段防护、Webhook 默认 fail-closed 验签、Agent 沙箱非 root 依赖安装及 `cap_drop: ALL` / `pids_limit` 限制。
- 数据库与扫描引擎：新增启动迁移分布式锁与 13 个高频查询索引，修复 N+1 查询、AI 扫描器 n-gram 性能炸弹与大 Prompt `E2BIG` 问题。
