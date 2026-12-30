"""Read-only evidence attribution. No change to stored decisions or finding counts."""
from collections import Counter, defaultdict


def review_map(findings, reviews):
    """Only one-to-one matches are attributable, including when evidence disappears."""
    def key(f):
        return (f.file_path, f.line_number, f.title)
    ai = [f for f in findings if f.source == 'ai']
    counts = Counter(map(key, ai))
    index = defaultdict(list)
    for r in reviews if isinstance(reviews, list) else []:
        if not isinstance(r, dict):
            continue
        k = (r.get('file'), r.get('line'), r.get('title'))
        if isinstance(k[0], str) and type(k[1]) is int and isinstance(k[2], str):
            index[k].append(r)
    result = {}
    for f in ai:
        rows = index.get(key(f), [])
        if not rows:
            state, review = '缺少复核记录', None
        elif len(rows) != 1 or counts[key(f)] != 1:
            state, review = '复核关联有歧义', None
        else:
            review = rows[0]
            state = review.get('status') or '待复核'
            if not isinstance(state, str):
                state = '待复核'
            anchors = review.get('anchors')
            if state == '支持' and not any(isinstance(a, dict) and a.get('matched') is True
                                         for a in (anchors if isinstance(anchors, list) else [])):
                state, review = '缺少有效引用', None
            elif state == '支持' and any(not isinstance(a, dict) or a.get('matched') is not True for a in anchors):
                state = '部分引用未匹配'
                review = dict(review, status=state)
        result[f.id] = (state, review)
    return result


def review_counts(attribution):
    return dict(Counter(state for state, _ in attribution.values()))


def sca_overlays(db, tasks):
    """Resolve old and new task snapshots in two bulk queries. Never borrow a project's latest scan."""
    from backend.db.models import ProjectSBOM, SBOMComponent as C
    from backend.services.result_integrity import import_gaps, json_object
    from backend.services.sbom_service import direct_gap, _grype_diagnostic_error
    from sqlalchemy.orm import load_only
    selected = {t.id:t for t in tasks if t.scan_type == 'sca' and t.status in ('completed','completed_partial')}
    if not selected:
        return {}
    S = ProjectSBOM
    snapshots = {}
    for s in db.query(S).options(load_only(S.id, S.scan_task_id, S.project_id, S.sca_diagnostics,
                                           S.total_components, S.total_vulnerabilities)).filter(
            S.scan_task_id.in_(selected)).order_by(S.id):
        if selected[s.scan_task_id].project_id == s.project_id:
            snapshots[s.scan_task_id] = s
    if not snapshots:
        return {}
    gaps = Counter()
    for sid, version, purl, dynamic, kind in db.query(C.sbom_id,C.version,C.purl,C.version_is_dynamic,C.type).filter(
            C.sbom_id.in_([s.id for s in snapshots.values()]), C.is_direct.is_(True)):
        gaps[sid] += direct_gap(version,purl,dynamic,kind)
    overlays = {}
    for task_id,s in snapshots.items():
        task = selected[task_id]
        data = json_object(task.summary)
        diag = json_object(s.sca_diagnostics)
        if data.get('grype_error') or _grype_diagnostic_error(diag.get('grype')) or data.get('partial_reason') or data.get('denoise_failed'):
            continue
        versions = max(gaps[s.id], positive(data.get('sca_version_gaps')))
        missing = max(import_gaps(s), positive(data.get('sca_unresolved')))
        if versions or missing:
            kind='coverage_limited'
        elif s.total_components == 0 and not s.total_vulnerabilities and task.grype_scan_succeeded is True:
            kind='coverage_unknown'
        else:
            continue
        overlays[task_id] = {'completion_kind':kind,'coverage_counts':{'versions':versions,'missing':missing}}
    return overlays


def positive(value):
    return value if type(value) is int and value>0 else 0


def _sast_coverage_label(task, kind):
    from backend.services.result_integrity import json_object

    summary = json_object(getattr(task, 'summary', None))
    source_langs = json_object(summary.get('source_languages'))
    inv = json_object(source_langs.get('workspace_inventory'))
    entries = json_object(source_langs.get('entries'))
    audit = json_object(summary.get('audit'))
    ac = json_object(summary.get('audit_completion'))

    files_listed = inv.get('listed') if type(inv.get('listed')) is int and inv.get('listed') > 0 else 0
    files_read = inv.get('read') if type(inv.get('read')) is int and inv.get('read') >= 0 else None
    inv_incomplete = bool(
        inv.get('failed')
        or inv.get('directory_errors')
        or (files_listed and files_read is not None and files_read < files_listed)
    )
    entries_limited = bool(
        entries.get('limited')
        or entries.get('scope_unavailable')
        or entries.get('count_complete') is False
        or entries.get('skipped')
        or entries.get('omitted')
    )
    partial_reason = summary.get('partial_reason')
    partial_flag = (
        (task.status == 'completed_partial' and kind != 'review_pending')
        or (bool(partial_reason) and partial_reason != 'independent_review_incomplete')
    )
    coverage_degraded = bool(summary.get('fallback_used'))
    ai_failed = getattr(task, 'ai_scan_succeeded', None) is False and kind != 'review_pending'
    unfinished = task.status != 'completed' and kind != 'review_pending'
    if inv_incomplete and files_listed and files_read is not None:
        file_suffix = f' · {files_read}/{files_listed} 文件'
    elif files_read and files_read > 0:
        file_suffix = f' · {files_read} 文件'
    else:
        file_suffix = ''

    units_total = positive(audit.get('units_total'))
    if units_total:
        units_reviewed = audit.get('units_reviewed') if type(audit.get('units_reviewed')) is int and audit.get('units_reviewed') >= 0 else 0
        units_pending = (
            positive(audit.get('units_pending'))
            + positive(audit.get('candidates_pending'))
            + positive(audit.get('followups_pending'))
        )
        limited = (
            partial_flag
            or coverage_degraded
            or ai_failed
            or unfinished
            or units_pending > 0
            or units_reviewed < units_total
            or audit.get('complete') is False
            or inv_incomplete
            or entries_limited
        )
        detail = f'{units_reviewed}/{units_total} 单元{file_suffix}'
        return f'受限（{detail}）' if limited else f'已覆盖（{detail}）'

    batches_total = positive(ac.get('batches_total'))
    if batches_total:
        batches_completed = ac.get('batches_completed') if type(ac.get('batches_completed')) is int and ac.get('batches_completed') >= 0 else 0
        ac_pending = ac.get('pending')
        ac_pending_items = [
            item for item in (ac_pending if isinstance(ac_pending, list) else [])
            if not (kind == 'review_pending' and isinstance(item, str) and '独立复核' in item)
        ]
        has_pending = bool(ac_pending_items) or positive(ac.get('candidates_pending')) > 0
        limited = (
            partial_flag
            or coverage_degraded
            or ai_failed
            or unfinished
            or has_pending
            or batches_completed < batches_total
            or inv_incomplete
            or entries_limited
        )
        detail = f'{batches_completed}/{batches_total} 批{file_suffix}'
        return f'受限（{detail}）' if limited else f'已覆盖（{detail}）'

    if files_listed and files_read is not None:
        if partial_flag or coverage_degraded or ai_failed or inv_incomplete or entries_limited:
            return f'受限（{files_read}/{files_listed} 文件）'
        if not unfinished:
            return f'已清点（{files_read} 文件）'

    if partial_flag or coverage_degraded:
        return '受限'
    return '未知'


def dimensions(task, kind, counts):
    """Execution, coverage, evidence and review are independent observations."""
    execution = {'completed':'执行结束','completed_partial':'部分完成','timeout':'已超时',
                 'cancelled':'已取消','failed':'失败','running':'执行中','pending':'排队中'}.get(task.status,'未知')
    if task.status in ('completed','completed_partial') and kind:
        execution = '执行结束'
    coverage = '未知'
    evidence = '未评定'
    review = '无独立复核记录'
    if task.scan_type == 'sca':
        review = '不适用源码复核'
        if kind == 'coverage_limited':
            coverage, evidence, review = '受限','存在版本或关联缺口','需核对缺口'
        elif kind == 'coverage_unknown':
            evidence = '未识别到组件'
        elif task.status == 'completed' and task.grype_scan_succeeded is True:
            coverage, evidence = '已执行匹配','以组件清单为准'
    else:
        coverage = _sast_coverage_label(task, kind)
        if counts:
            missing = sum(counts.get(k,0) for k in ('缺少复核记录','复核关联有歧义','缺少有效引用','部分引用未匹配'))
            evidence = '关联有歧义' if counts.get('复核关联有歧义') else ('存在缺口' if missing else '已关联复核记录')
            unresolved = missing + counts.get('待复核',0) + counts.get('证据不足',0) + counts.get('部分成立',0)
            review = f'待核对 {unresolved} 条' if unresolved else '已记录复核意见'
        elif kind == 'review_pending':
            review = '待复核'
    return {'执行状态':execution,'覆盖情况':coverage,'证据情况':evidence,'复核情况':review}
