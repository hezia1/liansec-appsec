"""Structured Grype threat intelligence (CVSS / EPSS / CISA KEV) and deterministic SCA pre-triage.

Pure-Python module (zero external dependencies, zero schema migrations).
Extracts threat signals from existing ``SCAVulnerability.raw_match`` JSON so both
new scans and historical SBOM snapshots benefit immediately.
"""

from __future__ import annotations

import json
import re
from typing import Any

# Thresholds for deterministic pre-triage and MEDIUM escalation
MEDIUM_EPSS_ESCALATION_THRESHOLD = 0.30
CRITICAL_EPSS_FAST_P0_THRESHOLD = 0.70

_PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}

_AV_MAP = {
    "N": "NETWORK",
    "A": "ADJACENT",
    "L": "LOCAL",
    "P": "PHYSICAL",
}
_PR_MAP = {
    "N": "NONE",
    "L": "LOW",
    "H": "HIGH",
}
_UI_MAP = {
    "N": "NONE",
    "R": "REQUIRED",
    "P": "PASSIVE",
    "A": "ACTIVE",
}
_AC_MAP = {
    "L": "LOW",
    "H": "HIGH",
}

# Core frameworks, containers, serializers, loggers, auth, and DB drivers that
# can be invoked reflectively/implicitly by runtime containers even without
# direct application-level imports (zero-false-negative boundary).
_CORE_RUNTIME_TOKENS = (
    "spring-",
    "springframework",
    "tomcat",
    "jetty",
    "undertow",
    "netty",
    "log4j",
    "logback",
    "slf4j",
    "jackson-databind",
    "jackson-core",
    "fastjson",
    "shiro",
    "snakeyaml",
    "commons-collections",
    "commons-beanutils",
    "commons-text",
    "xstream",
    "struts",
    "hibernate",
    "mybatis",
    "thymeleaf",
    "freemarker",
    "velocity",
    "django",
    "fastapi",
    "starlette",
    "flask",
    "werkzeug",
    "jinja2",
    "sqlalchemy",
    "pyyaml",
    "cryptography",
    "openssl",
    "bouncycastle",
    "express",
    "koa",
    "fastify",
    "next",
    "nuxt",
    "jsonwebtoken",
    "pyjwt",
    "jjwt",
    "java-jwt",
    "nimbus-jose-jwt",
    "mysql-connector",
    "postgresql",
    "psycopg",
    "pymysql",
    "mariadb-java-client",
    "ojdbc",
    "mssql-jdbc",
    "h2",
    "druid",
    "hikaricp",
)

_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


def _as_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, TypeError):
            return {}
    return {}


def _cvss_version_rank(version: str | None) -> tuple[int, int]:
    """Higher tuple means newer preferred CVSS version (v4 > v3.1 > v3.0 > v2)."""
    if not version:
        return (0, 0)
    parts = re.findall(r"\d+", str(version))
    major = int(parts[0]) if len(parts) >= 1 else 0
    minor = int(parts[1]) if len(parts) >= 2 else 0
    return (major, minor)


def _parse_cvss_vector(vector: str | None) -> dict[str, str | None]:
    """Parse CVSS v3/v4 vector metrics into structured fields."""
    parsed: dict[str, str | None] = {
        "attack_vector": None,
        "attack_complexity": None,
        "privileges_required": None,
        "user_interaction": None,
    }
    if not vector or not isinstance(vector, str):
        return parsed
    tokens: dict[str, str] = {}
    for segment in vector.strip().split("/"):
        if ":" not in segment:
            continue
        k, v = segment.split(":", 1)
        tokens[k.strip().upper()] = v.strip().upper()
    if "AV" in tokens:
        parsed["attack_vector"] = _AV_MAP.get(tokens["AV"])
    if "AC" in tokens:
        parsed["attack_complexity"] = _AC_MAP.get(tokens["AC"])
    if "PR" in tokens:
        parsed["privileges_required"] = _PR_MAP.get(tokens["PR"])
    if "UI" in tokens:
        parsed["user_interaction"] = _UI_MAP.get(tokens["UI"])
    return parsed


def _iter_vuln_records(match: dict[str, Any]):
    """Yield primary vulnerability dict followed by relatedVulnerabilities."""
    vuln = match.get("vulnerability")
    if isinstance(vuln, dict):
        yield vuln
    related = match.get("relatedVulnerabilities")
    if isinstance(related, list):
        for item in related:
            if isinstance(item, dict):
                yield item


def extract_grype_intel(raw_match: str | dict[str, Any] | None) -> dict[str, Any]:
    """Extract structured CVSS, EPSS, CISA KEV, and CWE signals from a Grype match.

    Never fabricates or defaults missing EPSS/KEV values to "safe". Missing data
    is represented as ``None`` (or explicit ``intel_gaps``) so downstream logic
    preserves conservative zero-false-negative behavior on older Grype DBs.
    """
    match = _as_dict(raw_match)

    best_cvss_key: tuple[tuple[int, int], float] | None = None
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None

    epss_score: float | None = None
    epss_percentile: float | None = None

    in_kev = False
    kev_ransomware: str | None = None
    kev_date_added: str | None = None

    cwes: list[str] = []
    seen_cwes: set[str] = set()

    for record in _iter_vuln_records(match):
        # 1. CVSS entries
        cvss_entries = record.get("cvss")
        if isinstance(cvss_entries, list):
            for entry in cvss_entries:
                if not isinstance(entry, dict):
                    continue
                metrics = entry.get("metrics")
                raw_score = metrics.get("baseScore") if isinstance(metrics, dict) else None
                try:
                    score = float(raw_score) if raw_score is not None else None
                except (TypeError, ValueError):
                    score = None
                if score is None or not (0.0 <= score <= 10.0):
                    continue
                ver = str(entry.get("version") or "").strip() or None
                vec = str(entry.get("vector") or "").strip() or None
                rank_key = (_cvss_version_rank(ver), score)
                if best_cvss_key is None or rank_key > best_cvss_key:
                    best_cvss_key = rank_key
                    cvss_score = round(score, 1)
                    cvss_version = ver
                    cvss_vector = vec

        # 2. EPSS entries (Grype JSON: [{"cve": ..., "epss": 0.94, "percentile": 0.99}])
        epss_entries = record.get("epss")
        if isinstance(epss_entries, list):
            for entry in epss_entries:
                if not isinstance(entry, dict):
                    continue
                try:
                    val = float(entry.get("epss"))
                except (TypeError, ValueError):
                    continue
                if not (0.0 <= val <= 1.0):
                    continue
                if epss_score is None or val > epss_score:
                    epss_score = round(val, 5)
                    try:
                        pct = entry.get("percentile")
                        epss_percentile = round(float(pct), 5) if pct is not None else None
                    except (TypeError, ValueError):
                        epss_percentile = None

        # 3. CISA KEV (Grype JSON: knownExploited: [{"cve": ..., "knownRansomwareCampaignUse": ...}])
        kev_entries = record.get("knownExploited")
        if isinstance(kev_entries, list) and kev_entries:
            for entry in kev_entries:
                if not isinstance(entry, dict):
                    continue
                in_kev = True
                rw = str(entry.get("knownRansomwareCampaignUse") or "").strip()
                if rw and (kev_ransomware is None or rw.lower() == "known"):
                    kev_ransomware = rw
                added = str(entry.get("dateAdded") or "").strip()
                if added and kev_date_added is None:
                    kev_date_added = added

        # 4. CWE extraction (if present in raw record)
        raw_cwes = record.get("cwes")
        if isinstance(raw_cwes, list):
            for item in raw_cwes:
                val = item.get("cwe") if isinstance(item, dict) else item
                if not isinstance(val, str):
                    continue
                for found in _CWE_RE.findall(val):
                    normalized = found.upper()
                    if normalized not in seen_cwes:
                        seen_cwes.add(normalized)
                        cwes.append(normalized)

    vector_metrics = _parse_cvss_vector(cvss_vector)

    intel_gaps: list[str] = []
    if cvss_score is None:
        intel_gaps.append("missing_cvss")
    if epss_score is None:
        intel_gaps.append("missing_epss")
    if not in_kev:
        intel_gaps.append("kev_not_present_in_match")

    return {
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "cvss_vector": cvss_vector,
        **vector_metrics,
        "epss_score": epss_score,
        "epss_percentile": epss_percentile,
        "in_kev": in_kev,
        "kev_ransomware": kev_ransomware,
        "kev_date_added": kev_date_added,
        "cwes": cwes[:8],
        "intel_gaps": intel_gaps,
    }


def is_core_runtime_package(package_name: str | None, purl: str | None = None) -> bool:
    """Return True if package belongs to core runtime/framework/container/auth/JDBC tier."""
    haystack = f"{package_name or ''} {purl or ''}".lower()
    if not haystack.strip():
        return False
    # Exclude explicit test starters/helpers even if they contain a framework token
    lower_name = (package_name or "").lower()
    if lower_name.endswith(("-test", "-testing", "-test-autoconfigure", "-mock")):
        return False
    return any(tok in haystack for tok in _CORE_RUNTIME_TOKENS)


def is_non_production_scope(
    result_scope: str | None,
    source_evidence: dict[str, Any] | None = None,
) -> tuple[bool, str | None]:
    """Return (True, reason) ONLY when positive evidence proves non-production usage.

    Zero-false-negative invariant:
    - Unknown scope (``用途未知``) or mixed prod+dev scope (``生产依赖、开发依赖``)
      ALWAYS returns ``(False, None)``.
    - Incomplete / errored evidence never qualifies unless canonical ``result_scope``
      explicitly confirms non-production usage without production usage.
    """
    scope_text = str(result_scope or "").strip()
    if scope_text and scope_text != "用途未知":
        parts = [p.strip() for p in scope_text.split("、") if p.strip()]
        if parts and "生产依赖" not in parts and all(p in {"开发依赖", "测试样本"} for p in parts):
            return True, f"依赖用途为「{scope_text}」（不含生产依赖）"
        if "生产依赖" in parts:
            return False, None

    ev = source_evidence if isinstance(source_evidence, dict) else {}
    ev_status = str(ev.get("evidence_status") or "").strip().lower()
    if ev_status in {"input_limit", "error", "parse_error"}:
        return False, None

    pom_scope = str(ev.get("pom_scope") or "").strip().lower()
    if pom_scope == "test":
        return True, "Maven pom_scope 为 test 专用依赖"

    java_meta = ev.get("java_static_imports")
    if isinstance(java_meta, dict):
        if str(java_meta.get("pom_scope") or "").strip().lower() == "test":
            return True, "Maven pom_scope 为 test 专用依赖"
        if java_meta.get("only_in_test_sources") is True and pom_scope not in {"compile", "runtime"}:
            return True, "Java 源码引用仅出现在测试目录"

    npm_lock = ev.get("npm_lock")
    if isinstance(npm_lock, dict):
        lock_scopes = npm_lock.get("scopes") or npm_lock.get("usage")
        if isinstance(lock_scopes, list) and lock_scopes:
            norm = {str(s).lower() for s in lock_scopes}
            if norm.issubset({"dev", "test"}) and "prod" not in norm:
                return True, f"npm 锁文件声明仅属于 {'/'.join(sorted(norm))} 范围"

    return False, None


def should_include_in_denoise(
    severity: str | None,
    intel: dict[str, Any] | None,
    *,
    is_direct: bool | None = None,
    has_uses: bool = False,
) -> tuple[bool, str]:
    """Decide whether an SCA vulnerability enters priority triage.

    - All CRITICAL and HIGH records enter triage (preserving historical behavior).
    - MEDIUM records are escalated into triage when backed by strong threat
      signals (CISA KEV, high EPSS >= 0.30, or direct network-exploitable + used).
    """
    sev = str(severity or "").upper()
    if sev in {"CRITICAL", "HIGH"}:
        return True, "severity_high_plus"
    if sev != "MEDIUM":
        return False, "severity_below_threshold"

    info = intel if isinstance(intel, dict) else {}
    if info.get("in_kev") is True:
        return True, "medium_in_kev"
    epss = info.get("epss_score")
    if isinstance(epss, (int, float)) and epss >= MEDIUM_EPSS_ESCALATION_THRESHOLD:
        return True, "medium_high_epss"
    if is_direct is True and has_uses and info.get("attack_vector") == "NETWORK":
        return True, "medium_direct_used_network"
    return False, "medium_not_escalated"


def deterministic_pre_triage(vuln_summary: dict[str, Any]) -> tuple[str, str] | None:
    """Fast-path deterministic priority decision before calling LLM.

    Returns ``(priority, reason)`` if a high-confidence deterministic rule applies,
    or ``None`` when the item should be sent to the LLM batch.
    """
    severity = str(vuln_summary.get("severity") or "UNKNOWN").upper()
    intel = vuln_summary.get("intel") if isinstance(vuln_summary.get("intel"), dict) else {}
    source_ev = vuln_summary.get("source_evidence") if isinstance(vuln_summary.get("source_evidence"), dict) else {}
    result_scope = vuln_summary.get("result_scope")
    package = str(vuln_summary.get("package") or "")
    purl = str(source_ev.get("purl") or "")

    uses = source_ev.get("uses")
    has_uses = isinstance(uses, list) and len(uses) > 0
    callsite_reach = source_ev.get("callsite_reachability") if isinstance(source_ev.get("callsite_reachability"), dict) else {}
    affected_symbol_called = callsite_reach.get("status") == "affected_symbol_called"
    is_direct = source_ev.get("is_direct")
    is_core = is_core_runtime_package(package, purl)
    non_prod, non_prod_reason = is_non_production_scope(result_scope, source_ev)

    in_kev = intel.get("in_kev") is True
    epss = intel.get("epss_score")
    high_epss_network = (
        isinstance(epss, (int, float))
        and epss >= CRITICAL_EPSS_FAST_P0_THRESHOLD
        and intel.get("attack_vector") == "NETWORK"
    )

    # Rule 1: Fast-path P0 — active exploitation (KEV) or extreme EPSS network threat
    # on a non-test component that is directly depended on, statically referenced,
    # hits an affected vulnerable symbol, is core runtime, or is already CRITICAL.
    if not non_prod and (in_kev or high_epss_network):
        if is_direct is True or has_uses or affected_symbol_called or is_core or severity == "CRITICAL":
            signals: list[str] = []
            if in_kev:
                rw_note = "（涉及已知勒索利用）" if str(intel.get("kev_ransomware") or "").lower() == "known" else ""
                signals.append(f"命中 CISA KEV 在野利用清单{rw_note}")
            if isinstance(epss, (int, float)) and epss >= CRITICAL_EPSS_FAST_P0_THRESHOLD:
                signals.append(f"EPSS={epss:.2%} 且攻击向量为 NETWORK")
            exposure: list[str] = []
            if affected_symbol_called:
                exposure.append("源码命中公告受影响符号调用")
            if has_uses:
                exposure.append("源码存在静态引用")
            if is_direct is True:
                exposure.append("生产直接依赖")
            if is_core:
                exposure.append("核心运行/框架组件")
            if severity == "CRITICAL":
                exposure.append("原始评级 CRITICAL")
            reason = (
                f"[确定性规则] {'；'.join(signals)}，且满足{'/'.join(exposure)}，"
                "直通最高优先级 P0，禁止降级。"
            )
            return "P0", reason

    # Rule 2: Fast-path P3 — positively verified dev/test-only dependency with no KEV
    # and no extreme EPSS signal.
    if non_prod and not in_kev:
        if isinstance(epss, (int, float)) and epss >= CRITICAL_EPSS_FAST_P0_THRESHOLD:
            # Extreme EPSS even on dev/test tooling deserves AI review (CI/build risk)
            return None
        reason = (
            f"[确定性规则] {non_prod_reason}，当前漏洞库未见 KEV 在野利用记录，"
            "按非生产依赖规则直接归为 P3（未验证构建/测试环境执行条件）。"
        )
        return "P3", reason

    return None


def enforce_zero_fn_guardrail(
    vuln_summary: dict[str, Any],
    priority: str,
    reason: str,
) -> tuple[str, str, bool]:
    """Hard code-level zero-false-negative floor applied after LLM triage.

    Returns ``(final_priority, final_reason, adjusted)``.
    """
    severity = str(vuln_summary.get("severity") or "UNKNOWN").upper()
    intel = vuln_summary.get("intel") if isinstance(vuln_summary.get("intel"), dict) else {}
    source_ev = vuln_summary.get("source_evidence") if isinstance(vuln_summary.get("source_evidence"), dict) else {}
    result_scope = vuln_summary.get("result_scope")
    package = str(vuln_summary.get("package") or "")
    purl = str(source_ev.get("purl") or "")

    non_prod, _ = is_non_production_scope(result_scope, source_ev)
    if non_prod:
        return priority, reason, False

    uses = source_ev.get("uses")
    has_uses = isinstance(uses, list) and len(uses) > 0
    callsite_reach = source_ev.get("callsite_reachability") if isinstance(source_ev.get("callsite_reachability"), dict) else {}
    reach_status = callsite_reach.get("status")
    affected_symbol_called = reach_status == "affected_symbol_called"
    safe_alt_only = reach_status == "safe_alternative_only"
    is_direct = source_ev.get("is_direct") is True
    is_core = is_core_runtime_package(package, purl)
    in_kev = intel.get("in_kev") is True

    floor: str | None = None
    floor_reasons: list[str] = []

    if in_kev:
        kev_floor = "P0" if (severity == "CRITICAL" or has_uses or affected_symbol_called) else "P1"
        floor = kev_floor
        floor_reasons.append("命中 CISA KEV 在野利用")

    if affected_symbol_called and severity in {"CRITICAL", "HIGH", "MEDIUM"}:
        sym_floor = "P0" if severity == "CRITICAL" else ("P1" if severity == "HIGH" else "P2")
        if floor is None or _PRIORITY_RANK[sym_floor] < _PRIORITY_RANK[floor]:
            floor = sym_floor
        floor_reasons.append("源码调用点命中公告受影响符号")

    if severity in {"CRITICAL", "HIGH"}:
        # When AST call-site analysis positively proves ONLY safe alternative APIs
        # are called (e.g. yaml.safe_load only) and CVE is not in KEV, allow LLM
        # conservative downgrade to P2 (never P3) instead of pinning to P0/P1.
        if safe_alt_only and not in_kev:
            if floor is None or _PRIORITY_RANK["P2"] < _PRIORITY_RANK[floor]:
                floor = "P2"
                floor_reasons.append("静态调用仅见安全替代 API（运行时未验，最低保留 P2）")
        else:
            sev_floor = "P0" if severity == "CRITICAL" else "P1"
            protected_reasons: list[str] = []
            if has_uses:
                protected_reasons.append("源码存在静态引用")
            if is_direct:
                protected_reasons.append("生产直接依赖")
            if is_core:
                protected_reasons.append("核心运行/框架组件")
            if protected_reasons:
                if floor is None or _PRIORITY_RANK[sev_floor] < _PRIORITY_RANK[floor]:
                    floor = sev_floor
                floor_reasons.extend(protected_reasons)

    if floor is not None and _PRIORITY_RANK.get(priority, 3) > _PRIORITY_RANK[floor]:
        dedup_reasons = "、".join(dict.fromkeys(floor_reasons))
        adjusted_reason = (
            f"{reason.rstrip('。')}。（零漏杀护栏纠偏：{dedup_reasons}，"
            f"由模型建议 {priority} 回调至 {floor}）"
        )
        return floor, adjusted_reason, True

    return priority, reason, False
