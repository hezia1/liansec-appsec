# 参与贡献（Contributing）

欢迎通过 Issue 与 Pull Request 参与改进砺安（LianSec）！

## 本地开发流程

### 1. 环境初始化

```bash
python scripts/init-env.py
docker compose up -d postgres redis backend
```

### 2. 前端开发（热重载）

```bash
cd app/frontend
npm ci
npm run dev
```

提交前请确保类型检查和生产构建通过：

```bash
cd app/frontend
npm run build
```

### 3. 后端与安全测试

```bash
docker compose exec backend pytest tests/portable_and_hardening.py tests/result_integrity.py
```

## 提交规范

- 请基于 `main` 创建功能分支（如 `feat/...` 或 `fix/...`），不要直接向 `main` 强推。
- **严禁提交敏感信息**：不得将 `.env`、API Key、私有证书（`.pem`/`.key`）、数据库转储或真实业务目标数据纳入提交。
- **保持架构约束**：所有 Docker 镜像保持 `linux/amd64` 多阶段精简构建；对渗透工作区的适配请留在 `engines/pentest/integration/`，不要直接修改 `engines/pentest/upstream/` 中的校验文件。
- 涉及前端界面调整时，请同时检查浅色模式、深色模式及常见弹窗/抽屉的布局对齐。
