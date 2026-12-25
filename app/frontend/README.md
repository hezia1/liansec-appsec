# 砺安（LianSec）前端源码

当前交付为 source13 用户体验修复版（2026-10-20），React / TypeScript 源码覆盖 35 个保留路由。主入口 http://127.0.0.1:18677/ ，预览入口 http://127.0.0.1:18679/ 。两个入口使用相同前端镜像和现有业务数据。

当前镜像为 `liansec-frontend:2026.10.19-source13-amd64`。Backend 与 Worker 延续 source12 的已验收镜像。本批修复常见字段和状态说明、AI 技能需求表单、模型配置状态与校验、风险排名/等级解释、SCA 筛选及常用系统参数展示。

完整范围见主目录 `docs/前端完整交付清单.md`，操作说明见 `docs/前端用户测试指南-20261018.md`，本批问题与证据见 `docs/前端用户视角检查与修复-20261020.md`。`coverage.json` 记录当前交付和历史验收边界；用户验收仍待进行。source12 的 699 项记录代表当时版本，本批最终前端另有 349 项相关回归与部署后检查，不混用结果。

在此目录执行 `npm run build`，运行 TypeScript 检查与 Vite 构建，产物位于 `dist-next`。依赖版本固定在 `package-lock.json`；本批复用已有 `node_modules`，未下载额外组件。空白机器若运行 `npm ci` 仍需要相应依赖来源，不把它当成已有离线缓存。

隔离回归入口为主目录 `scripts/frontend-acceptance-environment.py` 和 `scripts/run-frontend-source13-usability.py`。默认关闭模型、没有 Worker、使用临时数据库；排队成功不能证明扫描或 AI 执行成功。正式页面只读检查使用 `tests/frontend_usability_audit.cjs`。

镜像构建使用主目录 `deploy/Dockerfile.frontend-next`，限定 Linux AMD64、现有本地基础镜像、不拉取组件。构建输入与产物摘要见 `provenance/frontend-source13-candidate.json`。部署使用 `deploy/compose.yml` 和 `deploy/compose.frontend-user-test.yml`，保留已保存配置。

历史批次说明和 immutable 验收 JSON 保留原内容，仅代表各自候选。未完成的外部账号/设备前提不扩大为已通过；本批不生成离线包、不重复 SDK 修复或旧归档处理。
