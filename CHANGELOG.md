# 更新日志（Changelog）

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
