"""Evidence and dependency use are separate from severity and workflow state."""
import json
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

from backend.services.result_integrity import json_object
from backend.services.result_quality import review_map

SAST = ("已确认", "待复核", "已排除", "未完成检查")
SCA = ("生产依赖", "开发依赖", "测试样本", "用途未知")
TEST = {"test", "tests", "fixtures", "__tests__", "__fixtures__", "testdata"}


def verdict(finding, attribution):
    if finding.is_fp or finding.status in ("false_positive", "rejected"):
        return "已排除"
    state, review = attribution.get(finding.id, (None, None))
    if state == "反证成立":
        return "已排除"
    if state == "支持":
        claims = review.get("adjudicated_claims")
        if (isinstance(claims, list) and claims and
                all(isinstance(c, dict) and c.get("outcome") == "支持" for c in claims)
                and review.get("confidence") in ("高", "中")):
            return "已确认"
    if state in ("支持", "证据不足", "部分成立", "部分引用未匹配"):
        return "待复核"
    return "未完成检查"


def test_path(path):
    parts = PurePosixPath(str(path).replace(chr(92), "/").lower()).parts
    return any(p in TEST and (not i or parts[i-1] != "node_modules")
               for i,p in enumerate(parts[:-1]))


def npm_snapshot(workspace, components):
    """Freeze lock usage during inventory. Never open paths supplied by a report."""
    scopes = defaultdict(set)
    paths = {Path("package-lock.json"), Path("npm-shrinkwrap.json")}
    for item in components:
        if not str(item.get("purl")).startswith("pkg:npm/"):
            continue
        name, version = item.get("name"), item.get("version")
        for prop in item.get("properties") or []:
            if not isinstance(prop, dict) or not str(prop.get("name")).startswith("syft:location:") or not str(prop.get("name")).endswith(":path"):
                continue
            path = Path(str(prop.get("value") or "").lstrip("/"))
            if ".." in path.parts or path.is_absolute():
                continue
            if test_path(path):
                scopes[f"{name}@{version}"].add("test")
            if path.name in ("package-lock.json", "npm-shrinkwrap.json"):
                paths.add(path)
    if not workspace:
        return {}
    root = Path(workspace).resolve()
    budget = 64 * 1024 * 1024
    for rel in sorted(paths, key=lambda p: (len(p.parts), str(p)))[:128]:
        try:
            file = root / rel
            if file.resolve() != file or not file.is_file():
                continue
            size = file.stat().st_size
            if size > budget:
                continue
            budget -= size
            with file.open("rb") as stream:
                data = stream.read(size + 1)
            if len(data) != size:
                continue
            lock = json.loads(data)
        except (ValueError, OSError, RuntimeError):
            continue
        if not isinstance(lock, dict):
            continue
        packages = lock.get("packages")
        if isinstance(packages, dict):
            rows = ((path.split("node_modules/")[-1], pkg) for path,pkg in packages.items()
                    if "node_modules/" in path)
        else:
            rows = []
            stack = [lock.get("dependencies")]
            while stack:
                deps = stack.pop()
                if isinstance(deps, dict):
                    rows.extend(deps.items())
                    stack.extend(d.get("dependencies") for d in deps.values() if isinstance(d, dict))
        for name, pkg in rows:
            if not isinstance(pkg, dict) or pkg.get("link") or not isinstance(pkg.get("version"), str):
                continue
            key = f"{pkg.get('name') or name}@{pkg['version']}"
            if test_path(rel):
                scopes[key].add("test")
            elif pkg.get("dev") is True:
                scopes[key].add("dev")
            elif pkg.get("dev", False) is False and not pkg.get("devOptional"):
                scopes[key].add("prod")
    return {key: sorted(values) for key,values in scopes.items()}


def usage(raw, scopes):
    artifact = json_object(raw).get("artifact")
    if not isinstance(artifact, dict):
        return "用途未知"
    flags = set()
    if artifact.get("type") == "npm":
        key = f"{artifact.get('name')}@{artifact.get('version')}"
        flags.update(scopes.get(key, []))
    locations = artifact.get("locations")
    if isinstance(locations, list) and any(isinstance(p, dict) and test_path(p.get("path")) for p in locations):
        flags.add("test")
    return "、".join(label for flag,label in zip(("prod","dev","test"), SCA) if flag in flags) or "用途未知"


def classify(db, task, findings, attribution):
    from backend.db.models import ProjectSBOM
    scopes = {}
    if any(f.source == "grype" for f in findings):
        row = db.query(ProjectSBOM.sca_diagnostics).filter_by(
            scan_task_id=task.id, project_id=task.project_id).order_by(ProjectSBOM.id.desc()).first()
        if row:
            scopes = json_object(row[0]).get("npm_usage") or {}
    labels = {}
    counts = {}
    for source,groups in (("ai", SAST), ("grype", SCA)):
        subset = [f for f in findings if f.source == source]
        if not subset:
            continue
        tally = Counter()
        for f in subset:
            label = verdict(f, attribution) if source == "ai" else usage(f.raw_json, scopes)
            labels[f.id] = label
            tally[label.split("、")[0]] += 1
        counts.update({key:tally[key] for key in groups})
    return labels, counts


def unresolved_ledger_ids(db, vulns):
    labels = ledger_labels(db, vulns)
    return {v.id for v in vulns if labels.get(v.id) in ("待复核", "未完成检查")}


def ledger_labels(db, vulns, *, notes=None):
    from backend.db.models import ScanTask, ScanFinding, ProjectSBOM
    from sqlalchemy import or_, case
    if not vulns:
        return {}
    result = {}
    fixed_ids = {v.fixed_by_scan_id for v in vulns if v.status == "fixed" and v.fixed_by_scan_id}
    swept = set()
    if fixed_ids:
        swept = set(db.query(ScanTask.id, ScanTask.project_id).filter(
            ScanTask.id.in_(fixed_ids), ScanTask.scan_mode.in_(("full", "pr"))).all())
    task_ids = {v.last_seen_scan_id for v in vulns if v.last_seen_scan_id}
    tasks = {t.id:t for t in db.query(ScanTask.id, ScanTask.summary, ScanTask.project_id)
             .filter(ScanTask.id.in_(task_ids))}
    # Keep all AI keys for ambiguous evidence. Load raw matches only for this ledger page.
    grouped = defaultdict(list)
    F = ScanFinding
    for row in db.query(F.id, F.scan_task_id, F.source, F.file_path, F.line_number, F.title,
                        F.fingerprint, F.is_fp, F.status, case((F.source=="grype",F.raw_json)).label("raw_json")).filter(
            F.scan_task_id.in_(task_ids),
            or_(F.source == "ai", F.fingerprint.in_({v.fingerprint for v in vulns}))):
        grouped[row.scan_task_id].append(row)
    scopes = {}
    sca_ids = [i for i, rows in grouped.items() if any(f.source == "grype" for f in rows)]
    if sca_ids:
        S = ProjectSBOM
        for sid, pid, raw in db.query(S.scan_task_id, S.project_id, S.sca_diagnostics).filter(
                S.scan_task_id.in_(sca_ids)).order_by(S.id):
            scopes[sid, pid] = json_object(raw).get("npm_usage") or {}
    for task in tasks.values():
        reviews = (json_object(task.summary).get("audit_completion") or {}).get("finding_reviews")
        rows = grouped[task.id]
        attribution = review_map(rows, reviews)
        by_key = defaultdict(set)
        for f in rows:
            if f.fingerprint and f.source in ("ai", "grype"):
                label = verdict(f, attribution) if f.source == "ai" else usage(
                    f.raw_json, scopes.get((task.id, task.project_id), {}))
                by_key[f.source, f.fingerprint].add(label)
        if notes is not None:
            from backend.services.risk_rollup import explanation
            evidence = defaultdict(list)
            for f in rows:
                if f.fingerprint and f.source=="ai":
                    evidence[f.fingerprint].append(attribution.get(f.id,(None,None)))
        for v in vulns:
            if v.project_id == task.project_id and v.last_seen_scan_id == task.id:
                if notes is not None and v.source=="ai":
                    matches = evidence[v.fingerprint]
                    if len(matches)==1:
                        notes[v.id] = explanation(*matches[0])
                    elif matches:
                        notes[v.id] = explanation("复核关联有歧义",None)
                choices = by_key["grype" if v.source == "sca" else v.source, v.fingerprint]
                if len(choices) == 1:
                    label = "已排除" if v.is_fp else next(iter(choices))
                    if (label in ("待复核", "未完成检查") and v.status == "fixed"
                            and (v.fixed_by_scan_id, v.project_id) in swept):
                        label += " · 历史扫描未再次检出，修复未核验"
                    result[v.id] = label
    return result
