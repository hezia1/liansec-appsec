## 变更说明

<!-- 请简述本次 PR 解决的问题或新增的能力 -->

## 改动范围

- [ ] 前端界面 / 交互（`app/frontend/`）
- [ ] 后端 API / 任务 / 安全加固（`app/backend/`）
- [ ] 便携镜像 / Compose 编排（`deploy/portable/`, `docker-compose.yml`）
- [ ] 渗透工作区集成层（`engines/pentest/integration/`）
- [ ] 文档与测试（`docs/`, `tests/`）

## 自检清单

- [ ] 未包含 `.env`、密钥、私有证书、真实目标数据或本地绝对路径
- [ ] 前端改动已通过 `npm run build`（含 `tsc --noEmit`）并检查浅色/深色主题
- [ ] 后端/安全改动已运行针对性单元测试
- [ ] 镜像与脚本改动保持 `linux/amd64` 便携构建兼容
