"""Small source-derived leads for the existing CLI audit, never findings."""
import re
from pathlib import Path

_GUARD = re.compile(r'@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|RequiresPermissions)\b')
_ROUTE = re.compile(r'^[ \t]*@(Get|Post|Put|Delete|Patch|Request)Mapping\b[^\n]*', re.M)
_SECRET_GETTER = re.compile(r'public\s+String\s+(get(?:Password|Secret|Token|ApiKey))\s*\(\s*\)', re.I)


def _nested_calls(code, call):
    setter = re.search(r'\.\s*(?:set[A-Z]\w*|put|add)\s*\(', code)
    if not setter:
        return []
    methods = []
    for match in call.finditer(code, setter.end()):
        depth, end = 1, match.end()
        while depth and end < len(code):
            depth += (code[end] == '(') - (code[end] == ')')
            end += 1
        # userService.load(...).getDisplayName() returns a scalar, not the entity.
        if depth == 0 and not code[end:].lstrip().startswith('.'):
            methods.append(match.group(1))
    return methods


def java_audit_hints(workspace_dir, target_files=None, scan_mode='full'):
    root = Path(workspace_dir).resolve()
    # Diff semantics belong to the existing driver; never widen their scope.
    if scan_mode not in ('full', 'file') or (scan_mode == 'file' and not target_files):
        return []
    hints = []
    sources = {}
    for path in sorted(root.rglob('*.java')):
        if path.is_symlink() or any(p in {'.git', 'target', 'build', 'test', 'tests'} for p in path.relative_to(root).parts):
            continue
        try:
            relative = path.resolve().relative_to(root).as_posix()
            text = path.read_text(encoding='utf-8', errors='replace')
        except (OSError, ValueError):
            continue
        sources[relative] = text
    for relative, text in sources.items():
        getters = [{'symbol': m.group(1), 'line': text.count('\n', 0, m.start()) + 1}
                   for m in _SECRET_GETTER.finditer(text)]
        if getters:
            if not target_files or relative in target_files:
                hints.append({'kind': 'sensitive_response_trace', 'file_path': relative, 'getters': getters,
                              'question': '追踪该实体所有已验证 HTTP 返回链，包括 Object/Map/DTO 嵌套赋值；检查实际 JSON 序列化器、字段和 getter 注解及脱敏。Excel 导出注解不能证明 JSON 安全；分别列出直接与嵌套入口及认证前提。仅返回自己的密码哈希也不能当作安全排除理由。'})
            entity = re.search(r'\bclass\s+(\w+)', text)
            if entity:
                returned_by = set()
                pattern = re.compile(r'\b' + re.escape(entity.group(1)) + r'\s+(\w+)\s*\(')
                for body in sources.values():
                    returned_by.update(m.group(1) for m in pattern.finditer(body))
                if returned_by:
                    call = re.compile(r'\b(' + '|'.join(re.escape(n) for n in sorted(returned_by)) + r')\s*\(')
                    for caller, body in sources.items():
                        if target_files and caller not in target_files:
                            continue
                        transfers = []
                        for line, code in enumerate(body.splitlines(), 1):
                            methods = _nested_calls(code, call)
                            if methods:
                                transfers.append({'line': line, 'returned_by': sorted(set(methods))})
                        if transfers:
                            hints.append({'kind': 'nested_sensitive_response', 'file_path': caller,
                                          'entity_file': relative, 'transfers': transfers,
                                          'question': '这里把返回敏感实体的方法结果写入另一对象/集合。核对真实返回类型与字段是否填充，沿该容器追到HTTP响应和序列化；即使实体直接返回入口已报告，也必须单独说明这条嵌套链的结论。此词法线索可能存在同名方法，须核对实现，不直接当成漏洞。'})
        if target_files and relative not in target_files:
            continue
        if not re.search(r'@(RestController|Controller)\b', text) or not _GUARD.search(text):
            continue
        routes = []
        for match in _ROUTE.finditer(text):
            following = text[match.end():match.end()+1200]
            method = re.search(r'\bpublic\s+[^;{}]+?\s+(\w+)\s*\(', following)
            if not method:
                continue
            end = match.end() + method.start()
            previous_end = text.rfind('\n    }', 0, match.start())
            prefix = text[max(0, previous_end):end]
            if 'class ' in prefix or _GUARD.search(prefix):
                continue
            routes.append({'mapping': match.group(0).strip(), 'method': method.group(1),
                           'line': text.count('\n', 0, match.start()) + 1})
        if routes:
            hints.append({'kind': 'method_authorization_gap', 'file_path': relative, 'routes': routes,
                          'question': '同控制器存在受权限保护的接口；逐个核对这些方法自己的注解、类级/全局/服务层授权及实际读写影响。不得把相邻方法的注解套用过来，不因标准框架或低严重度跳过；返回公开配置或自助操作可排除，但需源码理由。'})
    from backend.services.java_coverage_hints import coverage_hints, route_evidence
    for hint in hints:
        if hint['kind'] == 'sensitive_response_trace':
            match = re.search(r'\bclass\s+(\w+)', sources[hint['file_path']])
            if match:
                hint['http_mapping_evidence'] = route_evidence(sources, match.group(1))
                hint['question'] += ' HTTP路径必须来自类级+方法级Mapping注解；方法名不是URL，数组映射需逐项核对。'
    hints.extend(coverage_hints(root, sources, target_files))
    from backend.services.java_operation_hints import operation_hints, filter_scope_hints
    hints.extend(operation_hints(sources, target_files))
    hints.extend(filter_scope_hints(root, target_files))
    return hints
