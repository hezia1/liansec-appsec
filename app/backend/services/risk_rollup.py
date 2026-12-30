"""Read-only project risk counts and evidence explanations."""
from collections import Counter, defaultdict
from backend.core.redact import redact_text
from backend.services.result_scope import ledger_labels
from backend.services.result_integrity import severity_order

LEVELS = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("已确认", "待复核", "未完成检查", "已排除", "已核验修复", "修复未核验",
              "依赖公告", "其他来源", "已抑制", "已接受风险")


def explanation(state, review):
    """Describe the saved review only. Never create missing facts."""
    r = review if isinstance(review, dict) else {}
    claims = r.get("adjudicated_claims") or r.get("blue_arguments") or []
    claims = [c for c in claims if isinstance(c, dict)] if isinstance(claims, list) else []
    reasons = {
        "部分成立": "仅部分判断获得支持，整体影响尚未证实。",
        "证据不足": "已有复核意见，但支持完整结论的依据不足。",
        "部分引用未匹配": "部分引用与保存的源码位置不一致。",
        "缺少有效引用": "没有匹配成功的源码引用。",
        "复核关联有歧义": "同一位置和标题对应多份记录，无法唯一关联。",
        "待复核": "独立复核尚未返回有效结果。",
        "支持": "复核意见支持，但逐项依据或置信度未达到确认条件。",
    }
    reason = reasons.get(state, "没有可唯一关联的独立复核记录。")
    gaps = []
    for c in claims:
        if c.get("outcome") == "证据不足":
            gaps.append(c.get("reason") or c.get("claim"))
    if state == "支持" and r.get("confidence") not in ("高","中"):
        gaps.append("需要进一步佐证以达到中或高置信度。" + str(r.get("confidence_basis") or ""))
    if state in ("部分引用未匹配","缺少有效引用"):
        gaps.insert(0, "与报告位置及内容相符的源码引用。")
    if not any(gaps):
        gaps = [r.get("reason") or r.get("confidence_basis") or
                "缺少可与这条发现唯一对应的复核结论、引用及逐项判断。"]
    def clean(parts):
        normalized = []
        for p in parts:
            text = str(p).strip().rstrip("；;").strip()
            if text:
                normalized.append(text)
        return redact_text("\n".join(dict.fromkeys(normalized)))[:2400]
    supported = clean(c.get("claim") for c in claims if c.get("outcome") == "支持")
    return {"原因": reason, "已有依据": supported or "未保存可单独确认的子项。",
            "缺少证据": clean(gaps) or "缺少完整复核依据。"}


def level(row):
    sev = (getattr(row, "adjusted_severity", None) or row.severity or "info").lower()
    return sev if sev in LEVELS else "info"


def canonical(rows):
    """Keep separate branches, review lanes and PRs. Missing identities stay distinct."""
    chosen = {}
    for v in rows:
        key = (v.project_id,v.branch,v.source,v.source_class,v.skill_used,v.pr_id,
               v.fingerprint or ("row",v.id))
        prior = chosen.get(key)
        if not prior or (v.last_seen_scan_id or 0,v.id) > (prior.last_seen_scan_id or 0,prior.id):
            chosen[key] = v
    return list(chosen.values())


def distinct_findings(rows):
    chosen = {}
    for f in rows:
        key = (f.source,f.fingerprint or ("row",f.id))
        old = chosen.get(key)
        if not old or (bool(f.is_fp),severity_order(f.severity),f.id) < (
                bool(old.is_fp),severity_order(old.severity),old.id):
            chosen[key] = f
    return list(chosen.values())


def repeat_counts(db, rows):
    from backend.db.models import ScanFinding as F, ScanTask as T
    if not rows:
        return {}
    ids = {v.project_id for v in rows}
    hits = Counter()
    for project,branch,pr,source,fp,skill in db.query(
            T.project_id,T.branch,T.pr_id,F.source,F.fingerprint,T.skill_used).join(
                F,F.scan_task_id == T.id).filter(T.project_id.in_(ids),
                T.status.in_(("completed","completed_partial")), F.fingerprint.isnot(None), F.fingerprint != ""):
        hits[project,branch or "unknown",pr,"sca" if source=="grype" else source,fp,"sca" if source=="grype" else skill] += 1
    result = {}
    for v in rows:
        key = (v.project_id,v.branch,v.pr_id,v.source,v.fingerprint,v.skill_used)
        result[v.id] = max(0,hits.pop(key,0)-1)
    return result


def category(v, label, verified):
    if v.is_fp or label == "已排除":
        return "已排除"
    if v.status == "suppressed":
        return "已抑制"
    if v.status == "accepted_risk":
        return "已接受风险"
    if v.status == "fixed":
        return "已核验修复" if (v.project_id,v.fixed_by_scan_id) in verified else "修复未核验"
    if v.source == "ai":
        return label or "未完成检查"
    if v.source == "pentest":
        return label or "待复核"
    if v.source in ("sca","grype") or v.source_class == "sca":
        return "依赖公告"
    return "其他来源"


def describe(db, rows, *, details=True):
    from backend.db.models import ScanTask as T
    notes = {}
    labels = ledger_labels(db, rows if details else [v for v in rows if v.source=="ai"], notes=notes if details else None)
    fixed = {v.fixed_by_scan_id for v in rows if v.status=="fixed" and v.fixed_by_scan_id}
    verified = set(db.query(T.project_id,T.id).filter(T.id.in_(fixed),T.scan_mode=="retest",
                   T.status=="completed").all()) if fixed else set()
    result = {}
    for v in rows:
        label = labels.get(v.id)
        if v.source == "pentest":
            verdict_val = getattr(v, "dast_verdict", None)
            if verdict_val == "verified_exploitable":
                label = "已确认"
            elif verdict_val == "tested_not_exploitable":
                label = "已排除"
            else:
                label = "待复核"
        kind = category(v,label,verified)
        record = {"risk_category":kind,"result_scope":label or kind}
        if kind in ("待复核","未完成检查") or (label or "").startswith(("待复核","未完成检查")):
            if v.source == "pentest":
                record["review_note"] = {
                    "原因": "源自渗透测试工作区，尚未完成平台人工证据对照确认。",
                    "已有依据": "已从绑定的渗透工作区同步原始发现记录。",
                    "缺少证据": "在项目「漏洞证据与对照」中留存观测与对照证据并提交人工确认。",
                }
            else:
                record["review_note"] = notes.get(v.id) or explanation(None,None)
        if kind == "修复未核验":
            record.setdefault("review_note", {"原因":"台账标记了修复，但缺少成功的定向复测记录。",
                "已有依据":"保留原始处置状态。","缺少证据":"与本条风险关联的修复验证结果。"})
        result[v.id] = record
    return result


def summary(rows, records, repeats):
    cats = Counter()
    levels = Counter()
    for v in rows:
        kind = records[v.id]["risk_category"]
        cats[kind] += 1
        if v.status=="open" and kind!="已排除":
            levels[level(v)] += 1
    return {"risk_counts":{**{k:cats[k] for k in CATEGORIES},
                          "重复发现":sum(repeats.get(v.id,0) for v in rows)},
            "severity_counts":{k:levels[k] for k in LEVELS},"total_open":sum(levels.values())}


def overview(db, projects, branch=None):
    from backend.db.models import ProjectVulnerability as P
    query = db.query(P).filter(P.project_id.in_(projects))
    if branch is not None:
        query = query.filter(P.branch==branch)
    rows = canonical(query.all())
    records = describe(db,rows,details=False)
    repeats = repeat_counts(db,rows)
    groups = defaultdict(list)
    for v in rows:
        groups[v.project_id].append(v)
    return summary(rows,records,repeats), {i:summary(groups[i],records,repeats) for i in projects}


def per_scan(db, tasks):
    """Per-run counters for task lists and trends without changing audit rows."""
    from backend.db.models import ScanFinding as F
    grouped = defaultdict(list)
    ids = [t.id for t in tasks if t.scan_type in ("sca","sast","both") and t.scan_mode != "retest"]
    if not ids:
        return {}
    for f in db.query(F.id,F.scan_task_id,F.source,F.severity,F.fingerprint,F.is_fp).filter(
            F.scan_task_id.in_(ids)):
        grouped[f.scan_task_id].append(f)
    return {sid:distinct_findings(rows) for sid,rows in grouped.items()}


def task_counts(rows):
    counts = Counter(level(f) for f in rows if not f.is_fp)
    return {"total":sum(counts.values()), **{k:counts[k] for k in LEVELS}}


def ledger_query(query):
    """Select the newest ledger owner before filtering or paging."""
    from backend.db.models import ProjectVulnerability as P
    from sqlalchemy import func, case
    rank = func.row_number().over(partition_by=(
        P.project_id,P.branch,P.source,P.source_class,P.skill_used,P.pr_id,P.fingerprint,
        case((P.fingerprint.is_(None) | (P.fingerprint==""),P.id),else_=0)),
        order_by=(func.coalesce(P.last_seen_scan_id,0).desc(),P.id.desc()))
    owners = query.with_entities(P.id.label("owner"),rank.label("r")).subquery()
    return query.filter(P.id.in_(query.session.query(owners.c.owner).filter(owners.c.r==1)))
