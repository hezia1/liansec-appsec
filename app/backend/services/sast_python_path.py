"""Bounded Python argument and return chains over matched source citations."""

import ast
from pathlib import Path

from backend.services.sast_static_path import PathCheck, read_path_source


def _function(module, line):
    matches = [node for node in module.body if isinstance(node, ast.FunctionDef)
               and node.lineno <= line <= node.end_lineno]
    if len(matches) != 1:
        return None
    function = matches[0]
    if function.decorator_list or any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in ast.walk(function)):
        return None
    return function


def _parameters(function):
    return [argument.arg for argument in function.args.posonlyargs + function.args.args]


def _none_guard(test, parameter):
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return None
    left, right = test.left, test.comparators[0]
    if isinstance(left, ast.Constant) and left.value is None:
        left, right = right, left
    if not (isinstance(left, ast.Name) and left.id == parameter
            and isinstance(right, ast.Constant) and right.value is None):
        return None
    if isinstance(test.ops[0], ast.Is):
        return True
    if isinstance(test.ops[0], ast.IsNot):
        return False
    return None


def _unique_binding(module, name, declaration):
    for node in ast.walk(module):
        if node is declaration:
            continue
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
            return False
        if isinstance(node, ast.arg) and node.arg == name:
            return False
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler,
                             ast.MatchAs, ast.MatchStar)) and node.name == name:
            return False
        if isinstance(node, ast.MatchMapping) and node.rest == name:
            return False
        if isinstance(node, ast.alias) and (node.name == "*" or (node.asname or node.name.split(".")[0]) == name):
            return False
    return True


def _resolve_call(source_file, source, target_file, target, callee, symbol):
    if not _unique_binding(target, callee.name, callee):
        return False
    if source_file == target_file:
        return symbol == callee.name
    expected = ".".join(Path(target_file).with_suffix("").parts)
    declarations = [(node, alias) for node in source.body if isinstance(node, ast.ImportFrom)
                    for alias in node.names if (alias.asname or alias.name) == symbol]
    if len(declarations) != 1:
        return False
    node, alias = declarations[0]
    return (not node.level and node.module == expected and alias.name == callee.name
            and _unique_binding(source, symbol, alias))


def _transfer_in_body(statements, line):
    """Return direct tail calls, including a call assigned and immediately returned."""
    for index, statement in enumerate(statements):
        if isinstance(statement, ast.If):
            yield from _transfer_in_body(statement.body, line)
            yield from _transfer_in_body(statement.orelse, line)
        if statement.lineno != line:
            continue
        if isinstance(statement, ast.Return) and isinstance(statement.value, ast.Call):
            yield statement, statement.value
        if (isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call)
                and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name)
                and index + 1 < len(statements)):
            following = statements[index + 1]
            if (isinstance(following, ast.Return) and isinstance(following.value, ast.Name)
                    and following.value.id == statement.targets[0].id):
                yield statement, statement.value


def _reach(body, endpoint, parameter, controls, states):
    """Propagate None/non-None and cited-guard coverage through supported branches."""
    reached = set()
    checked_none = False

    def walk(statements, incoming):
        nonlocal checked_none
        for statement in statements:
            if not incoming:
                break
            if statement is endpoint:
                reached.update(incoming)
                return set()
            if isinstance(statement, ast.If):
                if isinstance(statement.test, ast.Constant) and type(statement.test.value) is bool:
                    selected = statement.body if statement.test.value else statement.orelse
                    incoming = walk(selected, incoming)
                    continue
                if any(isinstance(n, (ast.NamedExpr, ast.Lambda, ast.Await, ast.Yield, ast.Call))
                       for n in ast.walk(statement.test)):
                    raise ValueError("unsupported condition")
                cited = statement.lineno in controls
                if cited and any(isinstance(n, ast.Name) and n.id == parameter for n in ast.walk(statement.test)):
                    incoming = {(is_none, True) for is_none, _ in incoming}
                condition = _none_guard(statement.test, parameter) if cited else None
                if condition is None:
                    incoming = walk(statement.body, incoming) | walk(statement.orelse, incoming)
                else:
                    checked_none = True
                    yes = {state for state in incoming if state[0] == condition}
                    incoming = walk(statement.body, yes) | walk(statement.orelse, incoming - yes)
            elif isinstance(statement, (ast.Return, ast.Raise)):
                return set()
            elif not (isinstance(statement, ast.Pass) or (isinstance(statement, ast.Expr)
                       and isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str))):
                raise ValueError("unsupported flow")
        return incoming

    walk(body, states)
    return reached, checked_none


def _unknown(step, reason):
    return PathCheck(f"参数与返回值传递待核对。断点 {step['file']}:{step['line']} · {reason}")


def inspect_python_path(root, steps, sources, modules):
    calls = [step for step in steps if step["role"] == "call"]
    if not calls or not all(step["file"].endswith(".py") for step in steps):
        return None
    if not all(step["matched"] for step in steps):
        return _unknown(next(step for step in steps if not step["matched"]), "源码引文未匹配。")
    effect = steps[-1]
    if len(calls) > 6 or steps[0]["role"] != "input" or effect["role"] != "effect":
        return _unknown(effect, "缺少路径端点或超过六次调用。")

    for site in (*calls, effect):
        name = site["file"]
        if name not in modules:
            try:
                modules[name] = ast.parse(read_path_source(root, name, sources) or "")
            except (SyntaxError, ValueError, RecursionError):
                modules[name] = ast.Module(body=[])
    sites = [*calls, effect]
    functions = [_function(modules[site["file"]], site["line"]) for site in sites]
    for site, function in zip(sites, functions):
        if function is None:
            return _unknown(site, "未取得唯一的普通模块级函数。")
    if len({(site["file"], function.lineno) for site, function in zip(sites, functions)}) != len(sites):
        return _unknown(effect, "递归或重复函数超出当前分析范围。")

    returns = [node for node in ast.walk(functions[-1]) if isinstance(node, ast.Return)
               and node.lineno == effect["line"]]
    if len(returns) != 1 or not isinstance(returns[0].value, ast.Name):
        return _unknown(effect, "引用终点没有直接返回形参。")
    parameter = returns[0].value.id
    path = [(effect, functions[-1], returns[0], parameter)]
    for index in reversed(range(len(calls))):
        call, target_site = sites[index:index + 2]
        caller, callee = functions[index:index + 2]
        transfers = list(_transfer_in_body(caller.body, call["line"]))
        if len(transfers) != 1 or not isinstance(transfers[0][1].func, ast.Name):
            return _unknown(call, "调用结果未直接返回或赋值后立即返回。")
        endpoint, invocation = transfers[0]
        if not _resolve_call(call["file"], modules[call["file"]], target_site["file"],
                             modules[target_site["file"]], callee, invocation.func.id):
            return _unknown(call, "函数绑定未与下一跳匹配。")
        params = _parameters(callee)
        if (parameter not in params or invocation.keywords or callee.args.kwonlyargs or callee.args.vararg
                or len(invocation.args) != len(params)
                or any(not isinstance(arg, (ast.Name, ast.Constant)) for arg in invocation.args)):
            return _unknown(call, "无法按位置对齐下游形参。")
        value = invocation.args[params.index(parameter)]
        if not isinstance(value, ast.Name) or value.id not in _parameters(caller):
            return _unknown(call, "调用参数来自未核对的表达式或变量。")
        parameter = value.id
        path.append((call, caller, endpoint, parameter))

    entry = steps[0]
    if entry["file"] != calls[0]["file"] or entry["line"] != functions[0].lineno:
        return _unknown(entry, "入口需要引用首个函数的形参声明。")

    states = {(False, False), (True, False)}
    checked_none = False
    for site, function, endpoint, parameter in reversed(path):
        controls = {step["line"] for step in steps if step["role"] == "control" and step["file"] == site["file"]}
        try:
            states, guard = _reach(function.body, endpoint, parameter, controls, states)
        except (ValueError, RecursionError):
            return _unknown(site, "到达引用位置之前存在未支持的控制流或赋值。")
        if not states:
            return _unknown(site, "给定的路径条件无法到达该引用位置。")
        checked_none |= guard

    forward = list(reversed(path))
    segments = [f"{site['file']}:{site['line']} · {argument} → {target.name}({receives})"
                for (site, _, _, argument), (_, target, _, receives) in zip(forward, forward[1:])]
    coverage = {observed for _, observed in states}
    scope = "全部已分析分支" if coverage == {True} else "部分已分析分支" if True in coverage else "未观察到"
    segments.append(f"{effect['file']}:{effect['line']} 返回 {path[0][3]}。引用条件的求值覆盖为{scope}。")
    if checked_none:
        segments.append("仍不能排除 None 到达该返回。" if any(is_none for is_none, _ in states)
                        else "源码中的身份检查阻止 None 到达该返回。")
    return PathCheck(" ".join(segments), tuple((site["file"], site["line"]) for site in calls), complete=True)
