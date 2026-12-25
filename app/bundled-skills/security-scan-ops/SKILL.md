---
name: security-scan-ops
description: LianSec 运维手册。包含部署流程、环境配置、数据库备份恢复、故障排查、日常维护操作。当用户需要部署、运维、排障、备份恢复、或询问平台基础设施问题时使用。
---

# LianSec 运维手册

## 1. 部署架构

```
┌──────────────────────────────────────────────────────────────┐
│                    Docker Compose 部署                        │
│                                                              │
│  ┌──────────┐  ┌───────────┐  ┌──────────┐  ┌───────┐      │
│  │ Frontend │→│  Backend   │→│  Worker   │  │ Redis │      │
│  │ (nginx)  │  │ (FastAPI)  │  │ (Celery)  │  │       │      │
│  │ :80      │  │ :8000      │  │           │  │ :6379 │      │
│  └──────────┘  └─────┬──────┘  └─────┬─────┘  └───┬───┘      │
│                      │               │             │          │
│                 ┌────┴────┐                                   │
│                 │PostgreSQL│  (postgres:16-alpine, :5432)      │
│                 └─────────┘                                   │
│                      ├───── app-data 卷 ────┤             │
│                      │  (workspaces + backups)              │
│                      ├─── skills-data 卷 ───┤             │
│                      │  (bundled + uploaded skills)          │
│                      └─── grype-db 卷 ──────┘             │
└──────────────────────────────────────────────────────────────┘
```

**关键设计**：
- Backend 和 Worker 都以 `scanner` 用户 (uid 1000) 运行，共享卷无权限问题
- 工具（semgrep/gitleaks/syft/grype）原生安装在 Worker 容器内（非 Docker-in-Docker）
- AI 调用统一通过 `claude --print` + `CLAUDE_CODE_OAUTH_TOKEN`
- 任务通过 Celery + Redis 分发，默认发到 `celery` queue

## 2. 环境配置

### 2.1 必需环境变量 (.env)

```bash
# === 必填 ===
CLAUDE_CODE_OAUTH_TOKEN=xxx     # Claude Max OAuth token（AI 功能必需）
JWT_SECRET=your-secret-key      # JWT 签名（生产必须修改）
SUPER_ADMIN_PASS=admin123       # 超管密码（首次登录用）

# === Bitbucket 集成 ===
BITBUCKET_USERNAME=your.name    # Git clone 认证
BITBUCKET_TOKEN=xxx             # Bitbucket personal access token
BITBUCKET_URL=https://bitbucket.example.com  # Bitbucket 服务器
BITBUCKET_WEBHOOK_SECRET=xxx    # Webhook 签名验证（可选，不设则跳过验证）

# === GitLab 集成（可选）===
GITLAB_TOKEN=xxx
GITLAB_URL=https://gitlab.example.com
GITLAB_WEBHOOK_SECRET=xxx

# === 可选调优 ===
MAX_CONCURRENT_SCANS=2          # 最大并发扫描数
DATABASE_URL=postgresql://liansec:PASSWORD@postgres:5432/liansec  # Docker 内默认值
```

### 2.2 本地开发 vs 生产环境

| 项目 | 本地开发 | 生产 |
|------|---------|------|
| 配置文件 | `.env` | `.env`（生产服务器上独立一份） |
| 镜像来源 | `docker compose build` 本地构建 | `docker compose pull` 从 registry 拉取 |
| 数据卷 | 本地 Docker named volumes | 生产服务器 Docker named volumes |
| 端口 | `8001:8000`, `80:80`, `6379:6379` | `8001:8000`, `80:80`, Redis 不暴露 |
| DB 备份 | 不需要 | 每日自动备份（02:00 UTC） |

**数据完全隔离**：Docker 镜像不包含卷数据。本地构建推送镜像到 registry，生产拉取镜像，各自的 named volumes 互不影响。

## 3. 部署流程

### 3.1 首次部署（生产服务器）

```bash
# 1. 准备目录
ssh prod-server
mkdir -p /opt/security-scan-service
cd /opt/security-scan-service

# 2. 上传配置文件
scp docker-compose.yml docker-compose.prod.yml .env prod-server:/opt/security-scan-service/

# 3. 拉取镜像 & 启动
export REGISTRY=your-registry.example.com TAG=latest
docker compose -f docker-compose.yml -f docker-compose.prod.yml pull
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d

# 4. 验证
docker compose ps                         # 4 个容器都 Up
curl http://localhost:8001/health     # 健康检查
docker compose logs worker --tail 5       # worker ready

# 5. 同步 skills（首次）
TOKEN=$(curl -s http://localhost:8001/api/auth/login -X POST \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<SUPER_ADMIN_PASS>"}' | jq -r .token)
curl -X POST http://localhost:8001/api/skills/sync -H "Authorization: Bearer $TOKEN"
```

### 3.2 更新部署

```bash
# 本地：构建 + 推送
TAG=v1.2.0 ./scripts/deploy.sh

# 或手动分步：
# 1. 本地构建
docker compose build

# 2. 推送到 registry
for svc in backend worker frontend; do
  docker tag security-scan-service-${svc}:latest your-registry.example.com/security-scan-service/${svc}:v1.2.0
  docker push your-registry.example.com/security-scan-service/${svc}:v1.2.0
done

# 3. 生产服务器
ssh prod-server
cd /opt/security-scan-service

# 更新前备份
docker compose exec backend /app/scripts/backup-db.sh

# 拉取新镜像 & 滚动重启
export TAG=v1.2.0
docker compose -f docker-compose.yml -f docker-compose.prod.yml pull
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d

# 验证
curl http://localhost:8001/health
docker compose logs --tail 20
```

### 3.3 回滚

```bash
# 回滚到上一个版本
export TAG=v1.1.0
docker compose -f docker-compose.yml -f docker-compose.prod.yml pull
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d

# 如需回滚数据库（从备份恢复）
docker compose stop backend worker
docker compose exec -u root backend sh -c 'cp /app/data/backups/scan_20260319_020000.db.gz /tmp/ && gunzip /tmp/scan_20260319_020000.db.gz && cp /tmp/scan_20260319_020000.db /app/data/scan.db'
docker compose start backend worker
```

## 4. 数据库备份 & 恢复

> **注意**：生产数据库为 PostgreSQL（postgres:16-alpine 容器），不再使用 SQLite。

### 4.1 自动备份

- **频率**：每天 02:00 UTC（APScheduler 触发）
- **位置**：`/app/data/backups/liansec_YYYYMMDD_HHMMSS.sql.gz`
- **保留**：最近 7 份（自动轮换）
- **方式**：`pg_dump`（安全，不锁表）

### 4.2 手动备份

```bash
# 在容器内执行（推荐）
docker compose exec backend /app/scripts/backup-pg.sh

# 将备份拷贝到宿主机
docker compose cp backend:/app/data/backups/ ./backups/

# 直接用 pg_dump
docker compose exec postgres pg_dump -U liansec liansec | gzip > backup_$(date +%Y%m%d).sql.gz
```

### 4.3 恢复数据库

```bash
# 1. 停止写入服务
docker compose stop backend worker

# 2. 恢复
gunzip -c backup_20260425.sql.gz | docker compose exec -T postgres psql -U liansec liansec

# 3. 重启
docker compose start backend worker

# 4. 验证
curl http://localhost:8001/health
```

### 4.4 跨环境数据迁移

```bash
# 导出生产 DB
docker compose exec postgres pg_dump -U liansec liansec > prod_backup.sql

# 导入到本地开发
cat prod_backup.sql | docker compose exec -T postgres psql -U liansec liansec
docker compose restart backend worker
```

## 5. 日常维护

### 5.1 查看服务状态

```bash
docker compose ps                             # 容器状态
docker compose logs --tail 50                  # 最近日志
docker compose logs worker --since 1h          # Worker 最近 1 小时
curl http://localhost:8001/health          # 健康检查
curl http://localhost:8001/api/tools/available # 工具状态
```

### 5.2 Grype 漏洞库更新

```bash
# 通过 API（推荐）
TOKEN=xxx
curl -X POST http://localhost:8001/api/tools/grype/update-db -H "Authorization: Bearer $TOKEN"

# 手动（容器内）
docker compose exec worker grype db update
```

### 5.3 Skill 管理

```bash
# 同步磁盘 skill 到数据库
curl -X POST http://localhost:8001/api/skills/sync -H "Authorization: Bearer $TOKEN"

# 查看所有 skill
curl http://localhost:8001/api/skills -H "Authorization: Bearer $TOKEN"
```

### 5.4 清理工作空间

```bash
# 查看磁盘占用
docker compose exec worker du -sh /app/data/workspaces/*

# 清理指定项目的 clone 缓存
docker compose exec worker rm -rf /app/data/workspaces/<project-name>
```

### 5.5 卡住的任务清理

```bash
docker compose exec backend python3 -c "
from backend.core.database import SessionLocal
from backend.db.models import ScanTask
db = SessionLocal()
stuck = db.query(ScanTask).filter(ScanTask.status.in_(['pending','running'])).all()
for t in stuck:
    t.status = 'failed'
    t.error_message = 'Manually cleaned'
db.commit()
print(f'Cleaned {len(stuck)} stuck tasks')
db.close()
"
```

## 6. 故障排查

### 6.1 扫描一直 pending

**检查顺序**：

```bash
# 1. Worker 是否 ready？
docker compose logs worker --tail 10
# 应看到: "celery@xxx ready."

# 2. Celery queue 是否匹配？
docker compose logs worker | grep "queues" -A 5
# 应包含: celery, default, scan, skill_creation

# 3. Redis 是否有积压任务？
docker compose exec redis redis-cli llen celery

# 4. Worker 是否报错？
docker compose logs worker --since 5m | grep ERROR
```

**常见原因**：
- Queue 不匹配：Worker 必须监听 `celery` queue（`.delay()` 默认发到该 queue）
- Redis 连接失败：检查 `CELERY_BROKER_URL`
- Worker 卡在启动（Grype DB 下载超时）：entrypoint 有 30s timeout，等待即可

### 6.2 PostgreSQL 连接错误

```
sqlalchemy.exc.OperationalError: could not connect to server
```

**检查顺序**：
```bash
# 1. PostgreSQL 容器是否运行？
docker compose ps postgres          # 应为 Up (healthy)

# 2. 连接测试
docker compose exec postgres pg_isready -U liansec

# 3. DATABASE_URL 是否正确？
docker compose exec backend sh -c 'echo $DATABASE_URL'
# 应为: postgresql://liansec:PASSWORD@postgres:5432/liansec

# 4. 密码是否匹配？
# .env 中 POSTGRES_PASSWORD 必须与 DATABASE_URL 中的一致
```

**常见原因**：
- PostgreSQL 容器未启动或未 healthy
- `POSTGRES_PASSWORD` 与 `DATABASE_URL` 中密码不匹配
- 首次部署忘记创建数据库（容器自动创建 `liansec` 库）

### 6.3 Git clone 失败

```
Workspace setup failed: git clone failed
```

**检查**：
```bash
# 1. Bitbucket 凭据
docker compose exec worker sh -c 'echo BITBUCKET_USERNAME=$BITBUCKET_USERNAME'
docker compose exec worker sh -c 'echo BITBUCKET_TOKEN=${BITBUCKET_TOKEN:+set}'

# 2. 网络连通性
docker compose exec worker curl -s -o /dev/null -w "%{http_code}" https://bitbucket.example.com

# 3. 工作空间权限
docker compose exec worker ls -la /app/data/workspaces/
```

### 6.4 Semgrep/Gitleaks 无结果

```bash
# 确认工具已安装（在 worker 内）
docker compose exec worker semgrep --version
docker compose exec worker gitleaks version

# 确认规则存在
docker compose exec worker ls /app/semgrep-rules/

# 手动执行验证
docker compose exec worker semgrep --json --config /app/semgrep-rules/python /app/data/workspaces/<project>/
```

### 6.5 AI 扫描失败

```bash
# 确认 Claude CLI 可用
docker compose exec worker claude --version

# 确认 OAuth token 设置
docker compose exec worker sh -c 'echo CLAUDE_CODE_OAUTH_TOKEN=${CLAUDE_CODE_OAUTH_TOKEN:+set}'

# 手动测试
docker compose exec worker claude --print -p "hello" 2>&1 | head -5
```

### 6.6 容器频繁重启

```bash
# 查看退出原因
docker compose ps
docker compose logs <service> --tail 50

# 常见原因：
# - OOM: 增加 Docker 内存限制
# - Celery soft time limit: 检查是否有任务超 600s
# - Entrypoint 脚本错误: 检查 scripts/worker-entrypoint.sh
```

## 7. 监控检查项

### 日常巡检清单

| 检查项 | 命令 | 预期 |
|--------|------|------|
| 容器状态 | `docker compose ps` | 5 个都 Up |
| 健康检查 | `curl :8001/health` | `{"status":"healthy"}` |
| Worker ready | `docker compose logs worker --tail 3` | `celery@xxx ready` |
| 积压任务 | `redis-cli llen celery` | 0 或很小 |
| 磁盘空间 | `df -h` + `du -sh /var/lib/docker/volumes/` | 不超过 80% |
| 备份存在 | `ls /app/data/backups/` | 最近一份 < 24h |
| 卡住任务 | 查询 status=pending/running 超过 30min | 无 |

## 8. HTTPS / 域名配置

### 8.1 启用 HTTPS

release 包自带 `nginx-ssl.conf` 模板，默认不启用（HTTP 80）。

```bash
# 1. 放证书（.pem/.crt/.key 均可）
mkdir -p certs
cp /path/to/server.pem certs/
cp /path/to/server.key certs/

# 2. 编辑 nginx-ssl.conf —— 替换两处 SERVER_DOMAIN 为实际域名
sed -i 's/SERVER_DOMAIN/security.example.com/g' nginx-ssl.conf

# 3. 编辑 docker-compose.yml —— 取消注释 frontend 的 3 行 HTTPS 配置
#    ports:
#      - "${SSL_PORT:-443}:443"          ← 取消注释
#    volumes:
#      - ./nginx-ssl.conf:/etc/nginx/conf.d/default.conf:ro  ← 取消注释
#      - ./certs:/etc/nginx/certs:ro                         ← 取消注释

# 4. 更新 .env
#    CORS_ORIGINS=https://security.example.com

# 5. 重建
docker compose up -d --force-recreate frontend backend worker
```

启用后 HTTP 80 自动 301 跳转到 HTTPS 443。

### 8.2 域名配置

域名在 `nginx-ssl.conf` 的 `server_name` 字段配置（两处：HTTP server + HTTPS server）。
不用 HTTPS 时 nginx 使用镜像内置配置（`server_name _` 匹配任意域名），无需修改。

### 8.3 CORS 配置

```bash
# .env 中设置，支持逗号分隔多个来源
CORS_ORIGINS=https://security.example.com

# 过渡期同时支持 http 和 https
CORS_ORIGINS=http://security.example.com,https://security.example.com
```

改完需 `docker compose up -d --force-recreate backend worker` 生效。

### 8.4 SSL 端口自定义

默认 443，如被占用可在 `.env` 中设置：

```bash
SSL_PORT=8443
```

## 9. 密码管理

### 9.1 密码校验优先级（新版代码）

```
DB password_hash 有值 → 用 SHA256 比对 DB 中的 hash（优先）
DB password_hash 为空 + super admin → 用 .env SUPER_ADMIN_PASS 明文比对（fallback）
```

### 9.2 修改超管密码

**方式 1：改 .env（仅当 DB 中 password_hash 为空时生效）**

```bash
vi .env
# SUPER_ADMIN_PASS=新密码
docker compose up -d --force-recreate backend worker
```

**方式 2：改 DB（优先级最高，任何版本都生效）**

```bash
# 算 SHA256
NEW_HASH=$(python3 -c "import hashlib; print(hashlib.sha256(b'新密码'.encode()).hexdigest())")

# 写入 DB
docker compose exec postgres psql -U liansec -d liansec \
  -c "UPDATE users SET password_hash = '${NEW_HASH}' WHERE username = 'admin';"
```

### 9.3 老版本密码修改

老版本（0c8a603 之前）super admin **只认 .env 环境变量**，DB password_hash 对 admin 无效。

```bash
# 唯一方式：改 .env + 重建容器
vi .env   # SUPER_ADMIN_PASS=新密码
docker compose up -d --force-recreate backend worker   # 不是 restart！

# 验证容器内值已更新
docker compose exec backend env | grep SUPER_ADMIN_PASS
```

**注意**：`docker compose restart` 不会重读 `.env`，必须用 `up -d --force-recreate` 或 `down` + `up -d`。

## 10. 生产环境安全加固

```bash
# .env 文件权限
chmod 600 .env

# 修改默认密码
# JWT_SECRET: 使用 openssl rand -hex 32 生成
# SUPER_ADMIN_PASS: 使用强密码

# Redis 不对外暴露（docker-compose.prod.yml 已处理）
# Webhook secret 必须配置（防伪造触发扫描）
```
