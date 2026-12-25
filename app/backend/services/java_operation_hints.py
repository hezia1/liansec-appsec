"""Source leads for operation effects and executable inputs; not verdicts."""
import re


def _code_mask(text):
    # Preserve offsets/line numbers; ignore braces and call names in comments/strings.
    return re.sub(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                  lambda m: ''.join('\n' if c == '\n' else ' ' for c in m.group()), text)


def _methods(text):
    masked = _code_mask(text)
    signature = re.compile(r'\b(?:public|protected)\s+(?:(?:static|final|synchronized)\s+)*[\w<>\[\],.? ]+\s+(\w+)\s*\([^;{}]*\)\s*(?:throws\s+[\w., ]+)?\{')
    for match in signature.finditer(masked):
        depth, end = 1, match.end()
        while depth and end < len(masked):
            depth += (masked[end] == '{') - (masked[end] == '}')
            end += 1
        if depth:
            continue
        yield match.group(1), match.start(), end, masked[match.end():end-1]


def operation_hints(sources, target_files=None):
    hints = []
    for path, text in sources.items():
        if target_files and path not in target_files:
            continue
        boundaries = []
        executable = []
        scoped_queries = []
        for name, start, end, body in _methods(text):
            if 'SecurityUtils' in body and re.search(r'\.(startedBy|taskAssignee|taskCandidateOrAssigned)\s*\(', body):
                lines = text[start:end].splitlines()
                scoped_queries.append({'method': name, 'line': text.count('\n', 0, start)+1,
                    'scope_lines': [line.strip() for line in lines if re.search(r'SecurityUtils|\.(startedBy|taskAssignee|taskCandidateOrAssigned)\s*\(', line)]})
            calls = re.findall(r'\b(\w+)\s*\(', body)
            mutation_name = re.match(r'(stop|terminate|cancel|delete|remove|insert|update|save|add|start)[A-Z_]', name)
            # Narrow leads: short mutator-looking bodies with only getters or no calls.
            # Assignment effects still require model verification; no automatic suppression.
            no_effect_lead = mutation_name and len(body) < 400 and not re.search(r'\b(new|throw)\b', body) and all(re.match(r'(get|is)[A-Z_]', c) for c in calls)
            conditional_create = (re.search(r'\bif\s*\(', body) and re.search(r'\belse\b', body)
                                  and any(re.match(r'insert[A-Z_]', c) for c in calls)
                                  and re.search(r'\breturn\s+\d+\s*;', body))
            if no_effect_lead or conditional_create:
                boundaries.append({'method': name, 'line': text.count('\n', 0, start)+1,
                                   'line_end': text.count('\n', 0, end)+1,
                                   'lead': 'verify_actual_effect' if no_effect_lead else 'verify_create_only_branch',
                                   'source': text[start:end] if end-start <= 2400 else None})
            if 'createDeployment' in calls and any(c in calls for c in ('addInputStream', 'addString', 'addBytes')):
                executable.append({'method': name, 'line': text.count('\n', 0, start)+1,
                                   'line_end': text.count('\n', 0, end)+1})
        if scoped_queries:
            hints.append({'kind': 'authorization_scope_contract', 'file_path': path, 'methods': scoped_queries,
                          'question': '这些方法存在当前用户查询约束，逐方法核对真实数据范围。不能把相邻写方法的taskId/instanceId副作用套到只查询本人数据的方法，缺少控制器权限注解本身不证明越权。独立的敏感字段返回风险仍须单独追查，不因有数据范围就排除。'})
        if boundaries:
            hints.append({'kind': 'operation_effect_contract', 'file_path': path, 'methods': boundaries,
                          'question': '逐个读取实际实现及对应HTTP入口。权限缺失不证明有写操作；空实现/仅取参数不能描述成终止、删除。条件新增需分别说明已有记录和不存在记录分支，不能把插入写成覆盖。报告数据流只写真实存在的调用，不根据方法名、常见框架行为补造调用；结论覆盖本候选列出的每个方法。'})
        if executable:
            hints.append({'kind': 'executable_definition_input', 'file_path': path, 'methods': executable,
                          'question': '追踪上传/保存的流程定义到部署、启动和引擎表达式/监听器求值。部署越权与代码执行是不同结论，分别核对输入限制、引擎版本、表达式/脚本配置与可调用能力。证据足够才报告RCE；依赖源码/执行能力无法确认时用unverified明确记录未证实的代码执行风险及缺失证据，不能用已报告授权问题代替此结论。'})
    return hints


def filter_scope_hints(root, target_files=None):
    locations = []
    paths = [*root.rglob('*.yml'), *root.rglob('*.yaml'), *root.rglob('*.properties')]
    for path in paths:
        if path.is_symlink() or any(p in {'.git', 'target', 'build', 'node_modules'} for p in path.relative_to(root).parts):
            continue
        try:
            relative = path.resolve().relative_to(root).as_posix()
            if target_files and relative not in target_files:
                continue
            text = path.read_text(encoding='utf-8', errors='replace')
        except (OSError, ValueError):
            continue
        if 'xss' not in text.lower():
            continue
        for line, value in enumerate(text.splitlines(), 1):
            if re.match(r'\s*(?:[\w.-]*xss[\w.-]*\.)?urlPatterns\s*[:=]', value, re.I):
                locations.append({'file_path': relative, 'line': line, 'pattern': value.strip()})
    if not locations:
        return []
    return [{'kind': 'filter_route_scope', 'locations': locations,
             'question': '核对XSS过滤器是否注册启用、urlPatterns实际匹配规则与业务入口、是否有其他防护。已确认未覆盖业务路径可作为低风险防御配置缺口报告，明确不是已证实XSS。只有追到输出/渲染执行点才另报可利用XSS；若覆盖有意且存在有效替代防护则给源码排除理由，不能因无前端就悄悄省略配置缺口。'}]
