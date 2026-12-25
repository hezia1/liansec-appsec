"""Report audit scope and explicit conclusions without promoting leads to findings."""

LABELS = {
    'authorization_scope_contract': '服务层数据范围',
    'operation_effect_contract': '实际调用与条件分支',
    'executable_definition_input': '流程定义执行能力',
    'filter_route_scope': 'XSS过滤器覆盖范围',
}
STATUSES = {'confirmed': '已确认', 'rejected': '已排除', 'out_of_scope': '范围外', 'unverified': '未确认'}


def scan_skill_sections(summary):
    selected = summary.get("sast_skill_selection")
    loaded = summary.get("sast_loaded_skills")
    if not isinstance(loaded, list):
        loaded = [summary.get("sast_review_skill")]
    items = []
    loaded_names = set()

    def add(stage, record, status):
        if not isinstance(record, dict) or not isinstance(record.get("name"), str):
            return
        parts = [stage, record["name"], status]
        kind = {"generic": "通用技能", "project_specific": "项目专属技能"}.get(record.get("skill_type"))
        if kind:
            parts.append(kind)
        if isinstance(record.get("project_bound"), bool):
            parts.append("已绑定本项目" if record["project_bound"] else "无项目绑定")
        parts.extend(value for value in (record.get("reason"), record.get("hash")) if isinstance(value, str) and value)
        items.append(" · ".join(parts))

    for record in loaded:
        if isinstance(record, dict) and isinstance(record.get("name"), str):
            loaded_names.add(record["name"])
            add("SAST 源码审计", record, "已加载")
    if isinstance(selected, list):
        for record in selected:
            if isinstance(record, dict) and record.get("name") not in loaded_names:
                add("SAST 源码审计", record, "已选择，暂无加载记录")
        if not selected and not loaded_names:
            items.append("SAST 源码审计未选择额外技能。")
    add("SCA 依赖降噪", summary.get("sca_denoise_skill"), "已加载")
    if loaded_names:
        items.append("加载记录表示技能正文已写入审计提示词。单次扫描未测量各技能新增的发现数量。")
    return [{"title": "本次扫描技能", "items": items}] if items else []


def audit_scope_sections(scan_type, completion):
    sections = []
    if scan_type == 'sast':
        sections.append({'title': '扫描范围', 'items': [
            '本报告为源码审计（SAST），未执行依赖组件漏洞匹配（SCA）。未出现依赖CVE不代表依赖安全；请通过SCA或综合扫描核查。']})
    reviews = completion.get('candidate_reviews', []) if isinstance(completion, dict) else []
    items = []
    if isinstance(reviews, list):
        for review in reviews:
            if not isinstance(review, dict):
                continue
            kind, status = review.get('kind'), review.get('status')
            if kind not in LABELS and status not in ('unverified', 'out_of_scope'):
                continue
            reason = review.get('reason')
            if not isinstance(reason, str) or not reason.strip():
                continue
            items.append(f"{LABELS.get(kind, '审计候选')} · {STATUSES.get(status, '未知')} · {review.get('file_path') or review.get('id', '')}：{reason}")
    if items:
        sections.append({'title': '关键风险与适用条件核对', 'items': items})
    source_checks = completion.get("source_checks", []) if isinstance(completion, dict) else []
    if source_checks:
        checks = []
        for item in source_checks:
            status = STATUSES.get(item.get("status"), "待复核")
            loc = item.get("file", "") + (f":{item['line']}" if item.get("line") else "")
            checks.append(f"{item.get('basis', '')} · {loc} · {status} · {item.get('reason') or '暂无结论'}")
        sections.append({"title": "入口、规则与图谱区域复核", "items": checks})
    for review in completion.get("finding_reviews", []) if isinstance(completion, dict) else []:
        items = [f"{review['file']}:{review['line']} · {review['status']} · 置信度 {review['confidence']}"]
        if review.get("confidence_basis"):
            items.append("置信度依据 · " + review["confidence_basis"])
        for anchor in review.get("anchors", []):
            location = f"{anchor['file']}:{anchor['line']}"
            match = "源码行吻合" if anchor["matched"] else "未核实源码行"
            items.append(" · ".join(filter(None, [location, match, anchor.get("graph_edge"), anchor.get("quote")])))
        for path in review.get("flow_paths", []):
            items.append("报告的传播路径 · " + path["condition"])
            if path.get("parameter_check"):
                items.append(path["parameter_check"])
            for step in path["steps"]:
                status = "静态调用已核对" if step.get("static_binding_verified") else (
                    "引文匹配" if step["matched"] else "引文未匹配")
                items.append(f"{step['file']}:{step['line']} · {step['detail']} · {status}")
            items.extend("待核对 · " + gap for gap in path["gaps"])
        for claim in review.get("red_claims", []):
            items.append("红方主张 · " + claim)
        context = review.get("source_context", [])
        for part in review.get("blue_arguments", []):
            items.append(f"蓝方复核 · {part['claim']} · {part['outcome']} · {part['reason']}")
            for ref in part["refs"]:
                if type(ref) is int and 0 <= ref < len(context):
                    line = context[ref]
                    items.append(f"{line['file']}:{line['line']} · {line['quote']}")
        if review.get("defense_analysis"):
            items.append("防御分析：" + review["defense_analysis"])
        if review.get("reason"):
            items.append("裁定理由：" + review["reason"])
        if review.get("counterevidence"):
            items.append("反证与局限：" + review["counterevidence"])
        sections.append({"title": "源码证据复核 · " + review["title"], "items": items})
    limitations = completion.get('limitations', []) if isinstance(completion, dict) else []
    if isinstance(limitations, list) and any(isinstance(x, str) and x.strip() for x in limitations):
        sections.append({'title': '证据限制与范围外事项', 'items': [x for x in limitations if isinstance(x, str) and x.strip()]})
    return sections
