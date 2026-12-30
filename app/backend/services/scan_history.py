"""Compare stored full-scan observations. No inference from missing observations."""
from collections import defaultdict
import re

from backend.db.models import ScanFinding, ScanTask
from backend.services.result_integrity import json_object
from backend.services.result_quality import review_map
from backend.services.result_scope import verdict


def _inventory(summary):
    source = json_object(summary.get("source_languages"))
    inv = json_object(source.get("workspace_inventory"))
    if (inv.get("failed") != 0 or inv.get("directory_errors") != 0
            or type(inv.get("read")) is not int or inv["read"] <= 0
            or inv["read"] != inv.get("listed")):
        return None
    digest = inv.get("digest")
    if isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest):
        return digest
    return None


def scan_history(db, task):
    """Only include comparable, successful project tasks through the selected task."""
    if (not task.project_id or task.scan_type != "sast" or task.scan_mode != "full"
            or task.parent_task_id or task.pr_id or task.status != "completed"
            or task.ai_scan_succeeded is not True or not task.completed_at):
        return None
    digest = _inventory(json_object(task.summary))
    if not digest:
        return None
    T = ScanTask
    candidates = db.query(T.id, T.summary).filter(
        T.project_id == task.project_id, T.branch == task.branch, T.skill_used == task.skill_used,
        T.target_files == task.target_files, T.scan_mode == "full", T.scan_type == "sast",
        T.status == "completed", T.ai_scan_succeeded.is_(True), T.parent_task_id.is_(None),
        T.pr_id.is_(None), T.id <= task.id, T.completed_at <= task.completed_at,
        T.summary.contains(digest)).order_by(T.id.desc()).limit(20)
    runs = {}
    for sid, raw in candidates:
        data = json_object(raw)
        if _inventory(data) == digest:
            runs[sid] = data
    if task.id not in runs or len(runs) < 2:
        return None

    F = ScanFinding
    by_task = defaultdict(list)
    for row in db.query(F.id, F.scan_task_id, F.title, F.file_path, F.line_number, F.fingerprint,
                        F.severity, F.is_fp, F.source, F.status).filter(
                            F.scan_task_id.in_(runs), F.source == "ai").order_by(F.id):
        by_task[row.scan_task_id].append(row)
    groups = {}
    for sid in sorted(runs):
        rows = by_task[sid]
        reviews = json_object(runs[sid].get("audit_completion")).get("finding_reviews")
        attribution = review_map(rows, reviews)
        for f in rows:
            identity = f.fingerprint or ("unlinked", f.id)
            group = groups.setdefault(identity, {"observations": []})
            group["title"] = (f.title or "未命名记录")[:180]
            from backend.services.risk_rollup import explanation
            group["_note"] = explanation(*attribution.get(f.id,(None,None)))
            group["observations"].append({"scan":sid, "severity":f.severity or "UNKNOWN",
                                          "verdict":verdict(f, attribution)})
    records = []
    for group in groups.values():
        obs = group["observations"]
        ids = {item["scan"] for item in obs}
        group["count"] = len(ids)
        group["current"] = task.id in ids
        group["disputed"] = len({item["severity"] for item in obs}) > 1
        states = {item["verdict"] for item in obs}
        group["verdict"] = next(iter(states)) if len(states) == 1 else "待复核"
        if group["verdict"] in ("待复核","未完成检查"):
            if len(states)>1:
                group["review_note"] = {"原因":"不同任务的证据结论不一致。","缺少证据":"需要核对各轮分歧并取得一致的复核依据。"}
            else:
                group["review_note"] = group.pop("_note",None)
        group.pop("_note",None)
        records.append(group)
    verdict_rank = {"已确认": 0, "待复核": 1, "未完成检查": 2, "已排除": 3}
    records.sort(key=lambda r: (
        not r["disputed"],
        verdict_rank.get(r["verdict"], 2),
        not r["current"],
        -r["count"],
        r["title"],
    ))
    return {"runs": sorted(runs), "records": records,
            "graph_runs": sorted(i for i, data in runs.items() if data.get("graph_context_used"))}
