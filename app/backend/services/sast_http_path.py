"""Check literal JS/TS HTTP JSON handoffs to FastAPI and Spring from cited source."""

import ast
import json
import re
import subprocess
from pathlib import Path

from backend.services.sast_python_path import _unique_binding
from backend.services.sast_static_path import PathCheck, read_path_source


_CLIENT_EXTENSIONS = {".js", ".mjs", ".jsx", ".ts", ".mts", ".tsx"}
_METHODS = {"post", "put", "patch"}
_ROUTE = re.compile(r"/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*/?")
_CLIENT = Path(__file__).with_name("sast_http_client.cjs")


def _unknown(step, reason):
    return PathCheck(f"跨语言传递待核对。断点 {step['file']}:{step['line']} · {reason}")


def _requests(root, name, sources, clients):
    if name not in clients:
        clients[name] = []
        body = read_path_source(root, name, sources)
        if body is not None:
            try:
                run = subprocess.run(["node", "--max-old-space-size=128", str(_CLIENT), Path(name).suffix],
                                     input=body, capture_output=True, check=True, timeout=8, encoding="utf-8")
                clients[name] = json.loads(run.stdout)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
    return clients[name]


def _import_name(module, package, symbol):
    aliases = [alias for node in module.body if isinstance(node, ast.ImportFrom)
               and node.module == package and not node.level for alias in node.names if alias.name == symbol]
    if len(aliases) == 1:
        alias = aliases[0]
        name = alias.asname or alias.name
        if _unique_binding(module, name, alias):
            return name
    return None


def _route(decorator, method, route):
    if not isinstance(decorator, ast.Call) or len(decorator.args) != 1 or decorator.keywords:
        return None
    handler, literal = decorator.func, decorator.args[0]
    if (isinstance(handler, ast.Attribute) and isinstance(handler.value, ast.Name)
            and handler.attr == method and isinstance(literal, ast.Constant) and literal.value == route):
        return handler.value.id
    return None


def _handler(module, method, route, route_line):
    matches = [(fn, deco, app) for fn in module.body if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
               for deco in fn.decorator_list if (app := _route(deco, method, route))]
    if len(matches) != 1:
        return None
    fn, decorator, app = matches[0]
    if decorator.lineno != route_line or len(fn.decorator_list) != 1 or not _unique_binding(module, fn.name, fn):
        return None
    factory = _import_name(module, "fastapi", "FastAPI")
    for node in module.body:
        if (factory and isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == app
                and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
                and node.value.func.id == factory and not node.value.args and not node.value.keywords
                and _unique_binding(module, app, node.targets[0])):
            return fn
    return None


def _returned_fields(handler, module, line):
    params = handler.args
    if (len(params.args) != 1 or params.posonlyargs or params.vararg or params.kwarg
            or params.kwonlyargs or params.defaults or len(handler.body) != 1):
        return set()
    param = params.args[0]
    returned = handler.body[0]
    if (not isinstance(param.annotation, ast.Name) or not isinstance(returned, ast.Return)
            or returned.lineno != line):
        return set()
    base = _import_name(module, "pydantic", "BaseModel")
    models = [node for node in module.body if isinstance(node, ast.ClassDef) and node.name == param.annotation.id]
    if not base or len(models) != 1:
        return set()
    model = models[0]
    if (len(model.bases) != 1 or not isinstance(model.bases[0], ast.Name) or model.bases[0].id != base
            or model.decorator_list or model.keywords or not _unique_binding(module, model.name, model)
            or any(not isinstance(node, ast.AnnAssign) or not isinstance(node.target, ast.Name)
                   or not isinstance(node.annotation, ast.Name) or node.annotation.id not in {"str", "int", "bool", "float"}
                   or node.value is not None for node in model.body)):
        return set()
    values = returned.value.values if isinstance(returned.value, ast.Dict) else [returned.value]
    declared = {node.target.id for node in model.body}
    if len(declared) != len(model.body):
        return set()
    return {node.attr for node in values if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name) and node.value.id == param.arg and node.attr in declared}


def inspect_http_path(root, steps, sources, clients):
    if len(steps) < 2 or Path(steps[0]["file"]).suffix not in _CLIENT_EXTENSIONS:
        return None
    server = Path(steps[-1]["file"]).suffix
    if server not in {".py", ".java"}:
        return None
    if not all(step["matched"] for step in steps):
        return _unknown(next(step for step in steps if not step["matched"]), "源码引文未匹配。")
    entry = steps[0]
    effect = steps[-1]
    roles = [step["role"] for step in steps]
    dto = None
    if server == ".java" and roles == ["input", "call", "input", "input", "effect"]:
        dto = steps[3]
        if Path(dto["file"]).suffix != ".java":
            return _unknown(dto, "独立 DTO 需要引用 Java 声明。")
    elif roles != ["input", "call", "input", "effect"]:
        return _unknown(entry, "需要依次引用客户端形参、请求、服务端路由声明及返回。")
    outbound, incoming = steps[1:3]
    if entry["file"] != outbound["file"] or incoming["file"] != effect["file"]:
        return _unknown(outbound, "客户端和服务端分别需要同文件引用。")
    requests = [item for item in _requests(root, entry["file"], sources, clients)
                if item["entry"] == entry["line"] and item["call"] == outbound["line"]]
    if len(requests) != 1:
        return _unknown(outbound, "未取得直接使用形参的字面路径 JSON 请求。")
    request = requests[0]
    method, route = request["method"].lower(), request["route"]
    if method not in _METHODS or not _ROUTE.fullmatch(route):
        return _unknown(outbound, "只核对静态相对路径的 POST、PUT 或 PATCH 请求。")
    if server == ".java":
        from backend.services.sast_spring_http import spring_fields

        consumed, failed, reason = spring_fields(root, incoming, effect, dto, method, route, sources)
        if failed is not None:
            return _unknown(failed, reason)
        framework = "Java Spring"
    else:
        source = read_path_source(root, incoming["file"], sources)
        try:
            module = ast.parse(source or "")
        except (SyntaxError, ValueError, RecursionError):
            return _unknown(incoming, "不能解析引用的 Python 服务端源码。")
        handler = _handler(module, method, route, incoming["line"])
        if not handler:
            return _unknown(incoming, "未取得唯一且同方法、同路径的 FastAPI 路由。")
        consumed = _returned_fields(handler, module, effect["line"])
        framework = "FastAPI"
    fields = [(field, parameter) for field, parameter in request["fields"] if field in consumed]
    if not fields:
        return _unknown(effect, "JSON 字段未与模型声明及引用返回同时对齐。")
    bindings = "；".join(f"客户端形参 {parameter} → JSON 字段 {field} → 服务端返回引用" for field, parameter in fields)
    description = (f"{outbound['file']}:{outbound['line']} · {request['method']} {route} → "
                   f"{incoming['file']}:{incoming['line']} · {framework} 路由 → "
                   f"{effect['file']}:{effect['line']}。{bindings}。")
    return PathCheck(description, ((outbound["file"], outbound["line"]),), boundary=True)
