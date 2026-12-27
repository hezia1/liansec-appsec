"""Collect bounded source locations for supported external input declarations and configuration reads."""
import ast
import os
import re
from pathlib import Path

from backend.services.audit_inventory import SKIP
from backend.services.sast_node_entries import node_inputs

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "route", "websocket", "api_route"}
ENTRY_LIMIT = 500
ENTRY_GROUPS = ("source", "examples", "tests")
SPRING = re.compile(r"^\s*@(?:org\.springframework\.web\.bind\.annotation\.)?((?:Get|Post|Put|Patch|Delete|Request)Mapping)\b")
EXPRESS = re.compile(r"^\s*(?:app|router)\.(get|post|put|patch|delete|options|head|all|use)\s*\(")
LEXICAL = re.compile(r'/\*.*?\*/|//[^\n]*|"""[\s\S]*?"""|"(?:\\.|[^"\\])*"|\x27(?:\\.|[^\x27\\])*\x27|`(?:\\.|[^`\\])*`', re.S)


JAVA_INPUTS = {
    "org.springframework.messaging.handler.annotation.MessageMapping": "消息处理",
    "org.springframework.kafka.annotation.KafkaListener": "消息处理",
    "org.springframework.amqp.rabbit.annotation.RabbitListener": "消息处理",
    "org.springframework.web.bind.annotation.RequestPart": "multipart 请求分段",
    "org.springframework.beans.factory.annotation.Value": "配置注入",
    "jakarta.websocket.OnMessage": "WebSocket 消息",
    "javax.websocket.OnMessage": "WebSocket 消息",
    "jakarta.websocket.server.ServerEndpoint": "WebSocket 端点",
    "javax.websocket.server.ServerEndpoint": "WebSocket 端点",
    "org.springframework.web.bind.annotation.RestControllerAdvice": "全局异常处理器",
    "org.springframework.web.bind.annotation.ControllerAdvice": "全局异常处理器",
    "org.springframework.security.config.annotation.web.configuration.EnableWebSecurity": "Spring Security 全局鉴权配置",
}
_CONFIG_ENTRY_NAMES = re.compile(r"^(?:application(?:-[\w.-]+)?|bootstrap(?:-[\w.-]+)?)\.(?:ya?ml|properties)$", re.I)
# Collect at most one representative line per security config category per file so
# noisy categories (e.g. multiple Druid/datasource lines) never crowd out later
# security settings like xss.urlPatterns or knife4j.production.
_CONFIG_SECURITY_CATEGORIES = (
    ("API文档", re.compile(r"(?:\b(?:knife4j|swagger|springdoc|openapi)\b|production\s*:\s*false)", re.I)),
    ("XSS过滤范围", re.compile(r"(?:\burlPatterns\b|\bxss\.excludes\b)", re.I)),
    ("Druid控制台", re.compile(r"\b(?:druid|stat-view-servlet)\b", re.I)),
    ("Actuator端点", re.compile(r"(?:\bactuator\b|management\.endpoints)", re.I)),
    ("鉴权/密钥", re.compile(r"(?:\bpermitAll\b|security\.ignored|\ballowed-origins\b|\bjwt\b|token\.secret)", re.I)),
    ("凭据配置", re.compile(r"^\s*[\w.-]*(?:password|secret|access-?key|api-?key)\s*[:=]\s*\S+", re.I)),
)
ANNOTATION = re.compile(r"@([a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*)")
IMPORT = re.compile(r"\bimport\s+([\w.]+(?:\*)?)\s*;")


def python_name(node, imports):
    if isinstance(node, ast.Name):
        return imports.get(node.id, "")
    if isinstance(node, ast.Attribute):
        base = python_name(node.value, imports)
        return base + "." + node.attr if base else ""
    return ""


def python_inputs(tree):
    imports = {}
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                name = alias.name.split(".")[0]
                imports[alias.asname or name] = alias.name if alias.asname else name
        elif isinstance(statement, ast.ImportFrom) and statement.module and not statement.level:
            for alias in statement.names:
                imports[alias.asname or alias.name] = statement.module + "." + alias.name
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and node.annotation:
            if any(python_name(part, imports) in {"fastapi.UploadFile", "starlette.datastructures.UploadFile"}
                   for part in ast.walk(node.annotation)):
                yield node.lineno, "文件上传参数 · UploadFile"
        elif isinstance(node, ast.Call) and python_name(node.func, imports) in {"os.getenv", "os.environ.get"}:
            yield node.lineno, "环境配置读取"
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load) and python_name(node.value, imports) == "os.environ":
            yield node.lineno, "环境配置读取"


def declarations(path, source):
    if path.suffix == ".py":
        tree = ast.parse(source)
        yield from python_inputs(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                        if decorator.func.attr in HTTP_METHODS:
                            yield decorator.lineno, "Python @" + decorator.func.attr
        return
    pattern = SPRING if path.suffix == ".java" else EXPRESS
    masked = LEXICAL.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), source)
    imports = set(IMPORT.findall(masked)) if path.suffix == ".java" else set()
    annotations = {}
    for qualified, label in JAVA_INPUTS.items():
        annotations[qualified] = label
        package, short = qualified.rsplit(".", 1)
        if qualified in imports or package + ".*" in imports:
            annotations[short] = label
    for line, content in enumerate(masked.splitlines(), 1):
        if path.suffix == ".java":
            for match in ANNOTATION.finditer(content):
                symbol = match.group(1)
                if symbol in annotations:
                    yield line, annotations[symbol] + " · @" + symbol.rsplit(".", 1)[-1]
        match = pattern.match(content)
        if match:
            yield line, match.group(1)


def _entry_group(path):
    directories = {part.lower() for part in path.parts[:-1]}
    stem = path.stem.lower()
    if directories & {"test", "tests", "__tests__", "spec", "specs"} or (
        stem.startswith("test_") or stem.endswith(("_test", ".test", ".spec"))
    ):
        return "tests"
    if directories & {"example", "examples", "demo", "demos", "sample", "samples"}:
        return "examples"
    return "source"


def collect_entries(directory, scope=None):
    """None selects the workspace; an empty file selection selects nothing."""
    root = Path(directory)
    selected = None if scope is None else {Path(p).as_posix() for p in scope}
    candidates = {group: [] for group in ENTRY_GROUPS}
    counts = dict.fromkeys(ENTRY_GROUPS, 0)
    report = {"files_read": 0, "skipped": 0,
              "adapters": ["Python 路由装饰器", "Spring Mapping", "Express app/router", "FastAPI / Starlette 上传参数", "Python 环境配置读取",
                           "Spring 消息、配置与 multipart 注解", "Java WebSocket 注解",
                           "Node Multer、ws、Socket.IO、KafkaJS、process.env"]}
    budget = 24 * 1024 * 1024
    def finish(*, budget_exhausted=False):
        entries = [item for group in ENTRY_GROUPS for item in candidates[group]][:ENTRY_LIMIT]
        listed = dict.fromkeys(ENTRY_GROUPS, 0)
        for item in entries:
            listed[item["group"]] += 1
        omitted = sum(counts.values()) - len(entries)
        return {**report, "items": entries, "limited": budget_exhausted or omitted > 0,
                "count_complete": not budget_exhausted, "item_limit": ENTRY_LIMIT,
                "omitted": omitted, "groups": {group: {"found": counts[group], "listed": listed[group]}
                                               for group in ENTRY_GROUPS}}

    for parent, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not Path(parent, d).is_symlink())
        for name in sorted(files):
            path = Path(parent, name)
            rel = path.relative_to(root).as_posix()
            if selected is not None and rel not in selected:
                continue
            is_sec_config = bool(_CONFIG_ENTRY_NAMES.match(name))
            if path.suffix not in {".java", ".py", ".js", ".ts", ".mjs", ".cjs"} and not is_sec_config:
                continue
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                with path.open("rb") as stream:
                    data = stream.read(256 * 1024 + 1)
                budget -= len(data)
                if budget < 0:
                    return finish(budget_exhausted=True)
                if len(data) > 256 * 1024:
                    report["skipped"] += 1
                    continue
                report["files_read"] += 1
                source = data.decode("utf-8-sig")
                if is_sec_config:
                    locations = set()
                    seen_categories = set()
                    for ln, line_text in enumerate(source.splitlines(), 1):
                        stripped = line_text.lstrip()
                        if not stripped or stripped.startswith(("#", "//")):
                            continue
                        for cat_label, cat_pat in _CONFIG_SECURITY_CATEGORIES:
                            if cat_label in seen_categories:
                                continue
                            if cat_pat.search(line_text):
                                locations.add((ln, f"生产/安全配置项({cat_label}) · {name}"))
                                seen_categories.add(cat_label)
                                break
                        if len(seen_categories) >= len(_CONFIG_SECURITY_CATEGORIES):
                            break
                    if not locations:
                        continue
                else:
                    locations = set(declarations(path, source))
                    if path.suffix in {".js", ".ts", ".mjs", ".cjs"}:
                        try:
                            locations.update(node_inputs(path, source))
                        except (ImportError, ValueError, RuntimeError):
                            report["skipped"] += 1
                group = _entry_group(Path(rel))
                counts[group] += len(locations)
                remaining = ENTRY_LIMIT - len(candidates[group])
                candidates[group].extend({"file": rel, "line": line, "basis": basis, "group": group}
                                         for line, basis in sorted(locations)[:remaining])
            except (ValueError, SyntaxError, RecursionError, OSError):
                report["skipped"] += 1
    return finish()

def source_review_items(workspace, scope, entries, findings):
    root = Path(workspace).resolve()
    selected = None if scope is None else {Path(p).as_posix() for p in scope}
    checks = [{**item, "kind": "entry"} for item in entries]
    for item in findings:
        name = item.get("file_path")
        if not isinstance(name, str) or not name:
            continue
        try:
            rel = (root / name).resolve().relative_to(root).as_posix()
        except (OSError, ValueError, RuntimeError):
            continue
        if selected is not None and rel not in selected:
            continue
        checks.append({"kind": "semgrep", "file": rel, "line": item.get("line_number"),
                       "basis": str(item.get("title") or "Semgrep")[:256]})
    return [{**item, "id": f"source-{i}"} for i, item in enumerate(checks, 1)]
