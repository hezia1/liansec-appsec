"""Phase 0 deterministic Security Architecture Profile for SAST & SCA fusion.

Scans workspace configuration, middleware, auth/authorization declarations,
serialization/parser usage, and sensitive entity definitions without executing
repository code or consuming LLM tokens.

Used in two ways:
1. Injected into every SAST batch prompt (and independent review context) so
   concurrent batches share global auth/filter/config facts without re-reading
   infrastructure files or suffering cross-batch amnesia.
2. Persisted in ``ScanTask.summary["architecture_profile"]`` and fed into SCA
   AI denoise so vulnerability prioritization understands real application
   exposure and enabled features.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from backend.services.audit_inventory import SKIP

MAX_TOTAL_BYTES = 24 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024
MAX_CONFIG_FILES = 20
MAX_LIST_ITEMS = 12

_CODE_SUFFIXES = {
    ".py", ".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".go", ".rs", ".php", ".cs", ".rb", ".scala",
}
_CONFIG_SUFFIXES = {".yml", ".yaml", ".properties", ".toml", ".ini", ".xml", ".json", ".conf"}
_DEPENDENCY_MANIFEST_NAMES = {
    "pom.xml", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "pyproject.toml", "poetry.lock", "pipfile.lock", "go.mod", "go.sum",
    "cargo.toml", "cargo.lock", "composer.json", "composer.lock", "gemfile.lock",
}
_SECURITY_CONFIG_FILE_HINTS = (
    "security", "filter", "interceptor", "advice", "exception", "swagger", "knife4j",
    "cors", "csrf", "shiro", "application", "bootstrap", "webconfig", "resourcesconfig",
)

_CONFIG_NAME_HINTS = (
    "security", "auth", "shiro", "cors", "csrf", "filter", "interceptor",
    "middleware", "application", "settings", "config", "webconfig", "gateway",
    "router", "routes", "server", "app", "main", "program", "startup", "exception", "advice",
)

# (label, compiled_regex)
_AUTH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Spring Security FilterChain/Config", re.compile(r"\b(?:EnableWebSecurity|SecurityFilterChain|WebSecurityConfigurerAdapter)\b")),
    ("Spring 方法级鉴权 (@PreAuthorize/@Secured/@RolesAllowed)", re.compile(r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed)\b")),
    ("Spring Security permitAll 白名单", re.compile(r"\.permitAll\s*\(")),
    ("Spring Security 显式关闭 CSRF", re.compile(r"csrf\s*\([^)]*\)\s*\.disable\s*\(|AbstractHttpConfigurer::disable")),
    ("Apache Shiro 鉴权配置", re.compile(r"\b(?:ShiroFilterFactoryBean|RequiresPermissions|RequiresRoles|SecurityUtils\.getSubject)\b")),
    ("FastAPI Depends 依赖注入鉴权", re.compile(r"\b(?:OAuth2PasswordBearer|HTTPBearer|HTTPBasic|SecurityScopes)\b")),
    ("Django 鉴权/权限类", re.compile(r"\b(?:permission_classes|LoginRequiredMixin|@login_required|@permission_required|AuthenticationMiddleware)\b")),
    ("Express/Node 认证中间件", re.compile(r"\b(?:passport\.authenticate|expressjwt|express-jwt|jwt\.verify|requireAuth|authMiddleware)\b")),
    ("Go HTTP/Gin 鉴权中间件", re.compile(r"\b(?:jwt\.Parse|gin\.BasicAuth|AuthMiddleware|RequireAuth)\b")),
    ("ASP.NET [Authorize] 特性", re.compile(r"\[(?:Authorize|AllowAnonymous)\b")),
)

_FILTER_SANITIZER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("全局 XSS 过滤器", re.compile(r"\b(?:XssFilter|XssHttpServletRequestWrapper|DOMPurify|bleach\.clean|nh3\.clean|sanitizeHtml)\b", re.I)),
    ("Helmet / 安全响应头中间件", re.compile(r"\b(?:helmet\s*\(|SecurityMiddleware|Content-Security-Policy|X-Frame-Options)\b")),
    ("CORS 跨域策略配置", re.compile(r"\b(?:CORSMiddleware|CorsRegistry|CorsConfiguration|Access-Control-Allow-Origin|cors\s*\()")),
    ("全局租户/数据范围拦截器", re.compile(r"\b(?:TenantLineInnerInterceptor|DataScope|DataPermission|tenant_id|tenantId)\b")),
    ("速率限制中间件", re.compile(r"\b(?:RateLimiter|SlowApi|express-rate-limit|throttle_classes|RateLimit)\b")),
    ("全局异常处理器 (@RestControllerAdvice/@ControllerAdvice/@ExceptionHandler)", re.compile(r"@(?:RestControllerAdvice|ControllerAdvice|ExceptionHandler)\b")),
)

_PARSER_SERIALIZATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Jackson enableDefaultTyping/activateDefaultTyping（高危多态反序列化配置）", re.compile(r"\b(?:enableDefaultTyping|activateDefaultTyping)\s*\(")),
    ("Fastjson autoType 配置", re.compile(r"\b(?:setAutoTypeSupport|SupportAutoType|Feature\.SupportNonPublicField)\b")),
    ("SnakeYAML/PyYAML 非安全反序列化调用", re.compile(r"\b(?:yaml\.load\s*\(|yaml\.unsafe_load\s*\(|new\s+Yaml\s*\(\s*\))")),
    ("Java 原生 ObjectInputStream 反序列化", re.compile(r"\bObjectInputStream\b")),
    ("Python pickle/marshal 反序列化", re.compile(r"\b(?:pickle\.loads?|cPickle\.loads?|marshal\.loads?)\b")),
    ("MyBatis 字符串拼接 ${...} 风险线索", re.compile(r"\$\{[A-Za-z_][\w.]*\}")),
    ("模板引擎渲染 (Thymeleaf/Jinja2/Freemarker/EJS/Velocity)", re.compile(r"\b(?:TemplateEngine|Jinja2Templates|Environment\s*\(|render_template_string|ejs\.render|VelocityEngine)\b")),
    ("XML 解析器配置", re.compile(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|lxml\.etree)\b")),
)

_CONFIG_FLAG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Spring Actuator 暴露端点", re.compile(r"management\.endpoints\.web\.exposure\.include\s*[:=]\s*['\"]?\*|exposure:\s*\n?\s*include:\s*['\"]?\*", re.I)),
    ("H2 Web 控制台开启", re.compile(r"spring\.h2\.console\.enabled\s*[:=]\s*true|h2:\s*\n\s*console:\s*\n\s*enabled:\s*true", re.I)),
    ("Swagger / Knife4j / OpenAPI 文档配置", re.compile(r"\b(?:swagger-ui|springdoc|@EnableSwagger2|springfox|openapi_url|knife4j)\b|production\s*:\s*false", re.I)),
    ("XSS 过滤器路径范围配置 (xss.urlPatterns)", re.compile(r"\burlPatterns\s*[:=]|xss\s*:\s*\n", re.I)),
    ("调试模式开启 (DEBUG=True)", re.compile(r"^\s*DEBUG\s*[:=]\s*(?:True|true|1)\b", re.M)),
    ("宽泛 CORS 允许通配符 (*)", re.compile(r"(?:allow_origins|allowedOrigins|allowedOriginPatterns|Access-Control-Allow-Origin)\s*[:=]\s*\[?\s*['\"]\*['\"]", re.I)),
    ("关闭 SSL/TLS 证书校验线索", re.compile(r"\bverify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|TrustAllCerts")),
)

_SENSITIVE_ENTITY_FILE_RE = re.compile(
    r"(?:model|entity|entities|schema|schemas|dto|vo|domain|user|account|order|payment)",
    re.I,
)
_SENSITIVE_FIELD_RE = re.compile(
    r"\b(password|passwd|password_hash|salt|secret_key|api_key|access_token|refresh_token|"
    r"private_key|id_card|idCard|bank_card|bankCard|card_no|cardNo|ssn|credit_card)\b"
)


def _is_test_path(rel_posix: str) -> bool:
    parts = {p.lower() for p in Path(rel_posix).parts[:-1]}
    stem = Path(rel_posix).stem.lower()
    return bool(parts & {"test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata"}) or (
        stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec"))
    )


def _infer_exposure_surface(entries_report: dict[str, Any] | None, auth_hits: dict[str, list[str]]) -> dict[str, Any]:
    entries = entries_report if isinstance(entries_report, dict) else {}
    items = entries.get("items") if isinstance(entries.get("items"), list) else []

    http_count = 0
    upload_count = 0
    ws_count = 0
    msg_count = 0
    config_read_count = 0

    for item in items:
        if not isinstance(item, dict) or item.get("group") == "tests":
            continue
        basis = str(item.get("basis") or "").lower()
        if any(tok in basis for tok in ("upload", "multipart", "multer")):
            upload_count += 1
        elif any(tok in basis for tok in ("websocket", "socket.io", "ws ")):
            ws_count += 1
        elif any(tok in basis for tok in ("kafka", "rabbit", "消息")):
            msg_count += 1
        elif any(tok in basis for tok in ("环境配置", "配置注入", "process.env", "生产/安全配置项", "全局异常处理器", "全局鉴权配置")):
            config_read_count += 1
        else:
            http_count += 1

    if http_count > 0 or upload_count > 0 or ws_count > 0:
        if upload_count > 0 or ws_count > 0:
            surface = "internet_facing_web_with_upload_or_ws"
        else:
            surface = "internet_facing_web_api"
    elif msg_count > 0:
        surface = "message_queue_worker"
    elif auth_hits:
        surface = "web_or_service_application"
    else:
        surface = "library_cli_or_unknown"

    return {
        "surface": surface,
        "http_entries": http_count,
        "upload_entries": upload_count,
        "websocket_entries": ws_count,
        "message_entries": msg_count,
        "config_reads": config_read_count,
    }


def build_architecture_profile(
    workspace_dir: str | Path | None,
    *,
    entries_report: dict[str, Any] | None = None,
    dependency_versions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically build a compact Security Architecture Profile for a workspace."""
    if not workspace_dir:
        return {
            "status": "no_workspace",
            "exposure": _infer_exposure_surface(entries_report, {}),
            "auth_mechanisms": [],
            "global_filters": [],
            "serialization_and_parsers": [],
            "config_flags": [],
            "security_config_files": [],
            "sensitive_entities": [],
            "files_scanned": 0,
        }

    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        return {
            "status": "workspace_missing",
            "exposure": _infer_exposure_surface(entries_report, {}),
            "auth_mechanisms": [],
            "global_filters": [],
            "serialization_and_parsers": [],
            "config_flags": [],
            "security_config_files": [],
            "sensitive_entities": [],
            "files_scanned": 0,
        }

    auth_hits: dict[str, list[str]] = {}
    filter_hits: dict[str, list[str]] = {}
    parser_hits: dict[str, list[str]] = {}
    flag_hits: dict[str, list[str]] = {}
    security_files: list[str] = []
    sensitive_entities: list[dict[str, Any]] = []

    remaining = MAX_TOTAL_BYTES
    files_scanned = 0
    budget_exhausted = False

    def _record(bucket: dict[str, list[str]], label: str, rel: str) -> None:
        locations = bucket.setdefault(label, [])
        if rel not in locations and len(locations) < 5:
            locations.append(rel)

    for parent, dirs, files in os.walk(root):
        dirs[:] = sorted(
            d for d in dirs
            if d not in SKIP and d != "output" and not d.startswith(".")
            and not Path(parent, d).is_symlink()
        )
        for name in sorted(files):
            path = Path(parent, name)
            suffix = path.suffix.lower()
            is_env_example = name == ".env.example"
            if suffix not in _CODE_SUFFIXES and suffix not in _CONFIG_SUFFIXES and not is_env_example:
                continue
            if name == ".env" or name.startswith(".env.") and not is_env_example:
                continue
            rel = path.relative_to(root).as_posix()
            if _is_test_path(rel):
                continue
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                size = path.stat().st_size
                if size == 0 or size > MAX_FILE_BYTES:
                    continue
                if remaining - size < 0:
                    budget_exhausted = True
                    break
                with path.open("rb") as stream:
                    raw = stream.read(MAX_FILE_BYTES + 1)
                if len(raw) > MAX_FILE_BYTES:
                    continue
                remaining -= len(raw)
                text = raw.decode("utf-8-sig", errors="replace")
            except (OSError, ValueError):
                continue

            files_scanned += 1
            lower_rel = rel.lower()
            lower_name = path.name.lower()
            is_dep_manifest = lower_name in _DEPENDENCY_MANIFEST_NAMES
            is_config_candidate = (
                not is_dep_manifest
                and (
                    suffix in _CONFIG_SUFFIXES
                    or is_env_example
                    or any(tok in lower_rel for tok in _CONFIG_NAME_HINTS)
                )
            )
            is_true_sec_file = (
                not is_dep_manifest
                and (
                    suffix in {".yml", ".yaml", ".properties", ".toml", ".ini", ".conf"}
                    or any(tok in lower_name for tok in _SECURITY_CONFIG_FILE_HINTS)
                )
            )

            matched_security_file = False
            for label, pat in _AUTH_PATTERNS:
                if pat.search(text):
                    _record(auth_hits, label, rel)
                    if is_true_sec_file:
                        matched_security_file = True

            for label, pat in _FILTER_SANITIZER_PATTERNS:
                if pat.search(text):
                    _record(filter_hits, label, rel)
                    if is_true_sec_file:
                        matched_security_file = True

            for label, pat in _PARSER_SERIALIZATION_PATTERNS:
                if pat.search(text):
                    _record(parser_hits, label, rel)

            if is_config_candidate:
                for label, pat in _CONFIG_FLAG_PATTERNS:
                    if pat.search(text):
                        _record(flag_hits, label, rel)
                        if is_true_sec_file:
                            matched_security_file = True

            if matched_security_file and len(security_files) < MAX_CONFIG_FILES and rel not in security_files:
                security_files.append(rel)

            if (
                suffix in _CODE_SUFFIXES
                and len(sensitive_entities) < MAX_LIST_ITEMS
                and _SENSITIVE_ENTITY_FILE_RE.search(lower_rel)
            ):
                fields = sorted({m.group(1) for m in _SENSITIVE_FIELD_RE.finditer(text)})
                if fields:
                    sensitive_entities.append({"file": rel, "fields": fields[:6]})

        if budget_exhausted:
            break

    def _pack(bucket: dict[str, list[str]]) -> list[dict[str, Any]]:
        return [
            {"pattern": label, "files": locs}
            for label, locs in list(bucket.items())[:MAX_LIST_ITEMS]
        ]

    exposure = _infer_exposure_surface(entries_report, auth_hits)
    profile: dict[str, Any] = {
        "status": "budget_limited" if budget_exhausted else "complete",
        "files_scanned": files_scanned,
        "exposure": exposure,
        "auth_mechanisms": _pack(auth_hits),
        "global_filters": _pack(filter_hits),
        "serialization_and_parsers": _pack(parser_hits),
        "config_flags": _pack(flag_hits),
        "security_config_files": security_files,
        "sensitive_entities": sensitive_entities,
    }
    if isinstance(dependency_versions, dict) and dependency_versions.get("packages"):
        profile["core_dependencies"] = dependency_versions["packages"][:25]
    return profile


def format_architecture_profile_for_prompt(profile: dict[str, Any] | None) -> str:
    """Render a compact Chinese Markdown summary for SAST batch prompts."""
    if not isinstance(profile, dict) or profile.get("status") in (None, "no_workspace", "workspace_missing"):
        return ""

    exposure = profile.get("exposure") or {}
    lines: list[str] = [
        "## 项目安全架构画像（Phase 0 自动提取，供所有并发批次共享参考）",
        "以下为平台静态预扫描得到的全局配置与架构线索（仅作起点参考，具体生效条件仍须读取对应源码核实，不可凭此直接排除或编造漏洞）：",
        f"- **暴露面估计**：`{exposure.get('surface', 'unknown')}`"
        f"（HTTP 入口 {exposure.get('http_entries', 0)}、上传 {exposure.get('upload_entries', 0)}、"
        f"WebSocket {exposure.get('websocket_entries', 0)}、消息队列 {exposure.get('message_entries', 0)}）",
    ]

    def _append_section(title: str, items: list[dict[str, Any]]) -> None:
        if not items:
            return
        formatted = "; ".join(
            f"{it['pattern']}（{', '.join(it.get('files', [])[:3])}）"
            for it in items[:8]
            if isinstance(it, dict) and it.get("pattern")
        )
        if formatted:
            lines.append(f"- **{title}**：{formatted}")

    _append_section("认证与鉴权机制", profile.get("auth_mechanisms") or [])
    _append_section("全局过滤与数据隔离", profile.get("global_filters") or [])
    _append_section("反序列化 / 模板 / 解析器线索", profile.get("serialization_and_parsers") or [])
    _append_section("高关注配置项", profile.get("config_flags") or [])

    sec_files = profile.get("security_config_files") or []
    if sec_files:
        lines.append(f"- **核心安全配置文件**：`{'`, `'.join(sec_files[:10])}`")

    entities = profile.get("sensitive_entities") or []
    if entities:
        ent_str = "; ".join(f"{e['file']}({', '.join(e.get('fields', [])[:4])})" for e in entities[:6])
        lines.append(f"- **敏感实体/字段线索**：{ent_str}")

    if len(lines) <= 3:
        return ""
    return "\n".join(lines)[:3200]
