"""Source evidence for omitted policy/config/object checks; never automatic findings."""
import re
from backend.services.java_operation_hints import _methods


def route_evidence(sources, entity):
    evidence = []
    for path, text in sources.items():
        if not re.search(r'@(RestController|Controller)\b', text) or not re.search(r'\b' + re.escape(entity) + r'\b', text):
            continue
        # Keep literal annotations, including arrays; do not invent paths from names.
        mappings = [{'line': text.count('\n', 0, m.start()) + 1, 'annotation': m.group(0)}
                    for m in re.finditer(r'@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\([^)]*\)', text)]
        if mappings:
            evidence.append({'file_path': path, 'mapping_annotations': mappings})
    return evidence


def coverage_hints(root, sources, target_files=None):
    hints = []
    for path, text in sources.items():
        if target_files and path not in target_files:
            continue
        lookups = []
        for name, start, end, body in _methods(text):
            # Narrow source lead: query by caller supplied key followed by a single
            # record lookup. Presence/absence of authorization is for the auditor.
            if re.search(r'\.eq\s*\(', body) and re.search(r'\b(getOne|selectOne)\s*\(', body):
                lookups.append({'method': name, 'line': text.count('\n', 0, start)+1,
                                'line_end': text.count('\n', 0, end)+1})
        if lookups:
            hints.append({'kind': 'object_lookup_authorization', 'file_path': path, 'methods': lookups,
                'question': '逐个追到HTTP入口、调用者参数与返回DTO，核对所有者/部门/发布状态授权。列表查询的过滤不能自动保护详情查询；按标题或业务键查一条记录也可能越权，不能只查数字ID。不返回下载URL不等于没有敏感元数据。若为公开数据或已有有效授权，提供实际源码理由；合并报告必须保留本入口和影响。'})
        constants = [{'symbol': m.group(1), 'value': int(m.group(2)), 'line': text.count('\n',0,m.start())+1}
                     for m in re.finditer(r'\b(\w*(?:PASSWORD|PASSWD)\w*(?:MIN|LENGTH)\w*)\s*=\s*(\d+)\s*;', text, re.I)]
        if constants:
            hints.append({'kind': 'password_policy_boundary', 'file_path': path, 'constants': constants,
                'question': '追踪这些密码长度常量到实际登录、注册、重置、修改和导入校验，核对最短长度与复杂度是否生效。默认账号口令和密码策略是不同问题，不能以已报告默认密码替代策略结论；仅登录兼容长度不能直接证明创建密码策略，必须核对写入口。低风险也给明确结论。'})
    locations = []
    for path in sorted(root.rglob('*')):
        if path.suffix not in ('.yml', '.yaml', '.properties') or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if any(p in {'.git','target','build','node_modules','output','.claude'} for p in path.relative_to(root).parts) or (target_files and rel not in target_files):
            continue
        try:
            lines = path.read_text(encoding='utf-8').splitlines()
        except (OSError, UnicodeError):
            continue
        stack = []
        for n, line in enumerate(lines, 1):
            m = re.match(r'^(\s*)([\w.-]+)\s*[:=]\s*([^#]*)', line)
            if not m:
                continue
            indent, key, value = len(m[1]), m[2], m[3].strip()
            while stack and stack[-1][0] >= indent:
                stack.pop()
            full = '.'.join([x[1] for x in stack] + [key])
            if not value:
                stack.append((indent,key))
            elif re.search(r'(swagger|knife4j|springdoc)', full, re.I) and re.search(r'(enable[d]?|production)$',full,re.I):
                # Only booleans: never copy credentials into candidate metadata.
                if value.lower() in ('true','false'):
                    locations.append({'file_path':rel,'line':n,'key':full,'value':value.lower()})
    if locations:
        hints.append({'kind':'api_documentation_exposure','locations':locations,
            'question':'核对各环境文档启用/production开关、Swagger/OpenAPI/Knife4j配置类、全局安全白名单及实际认证。凭据硬编码不能替代生产文档暴露结论；分别确认或排除，不凭开关单独断言匿名可达。合并时保留启用环境、路由及所需修复。'})
    return hints
