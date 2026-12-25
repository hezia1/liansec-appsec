"""Skill quality gate + auto-fix + scan coverage tracking.

P0: Validates LLM-generated skills against quality standards.
P3: ScanCoverageTracker checks AI audit coverage.
"""

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from backend.services.sast_finding_contract import (
    CANONICAL_OUTPUT_CONTRACT,
    REQUIRED_FINDING_TOP_LEVEL_FIELDS,
)

logger = logging.getLogger(__name__)

LANG_CORE_CWE = {
    "python": ["CWE-89", "CWE-78", "CWE-502", "CWE-918", "CWE-22"],
    "java": ["CWE-89", "CWE-78", "CWE-502", "CWE-639", "CWE-862"],
    "go": ["CWE-78", "CWE-89", "CWE-400", "CWE-327"],
    "typescript": ["CWE-79", "CWE-352", "CWE-918", "CWE-502"],
    "javascript": ["CWE-79", "CWE-352", "CWE-918", "CWE-502"],
}


@dataclass
class QualityIssue:
    type: str
    severity: str  # critical, warning
    detail: str = ""


UNIVERSAL_BASELINE_SECTION = """\

## 横向通用漏洞基线 Sweep

在完成 Recon 和语言/框架正则扫描后、进入项目特定深挖前，必须执行一次横向通用漏洞基线 sweep。项目专属规则用于增加深度，但不能替代这一步。

覆盖范围按当前技术栈裁剪，至少对照 OWASP Top 10 与 CWE Top 25 风格风险族逐项检查：
- 访问控制与越权：认证缺失、授权绕过、IDOR、租户/资源归属校验缺失（CWE-862, CWE-863, CWE-639）。
- 注入与不可信解释执行：SQL/NoSQL/命令/模板/表达式/LDAP/XPath/反序列化注入（CWE-89, CWE-78, CWE-94, CWE-502）。
- SSRF、路径/文件与上传下载：URL 请求、路径拼接、压缩包解压、文件读取写入、任意上传下载（CWE-918, CWE-22, CWE-434）。
- 敏感数据与密码学：硬编码密钥、日志/错误泄露、弱加密、弱随机数、明文存储或传输（CWE-798, CWE-312, CWE-327, CWE-330）。
- 安全配置与组件使用：调试接口、默认配置、CORS/安全头、危险依赖/API、权限过大的中间件或插件（CWE-16, CWE-200, CWE-269）。
- 完整性、业务逻辑与可用性：状态机绕过、竞态、重放、价格/额度/审批绕过、资源耗尽（CWE-345, CWE-367, CWE-400, CWE-840）。

执行方式：
1. 先列出入口、Source、Sink、权限控制点和信任边界，再按风险族做代码搜索。
2. 每个风险族至少检查一个代表性 Source→Sink 或 Control 缺失路径；无适用场景时跳过该族，不要硬报。
3. 只有同时具备代码位置、可控输入或缺失控制、可达路径、影响说明时才输出 finding。
4. 输出 finding 时必须写明对应 CWE、数据流、可达性、修复策略和最小修复示例。
"""

BUSINESS_RECALL_BASELINE_SECTION = """\

### 业务漏检防线（来自跨产品 SAST 复盘）

对 Java/Spring、BFF、OpenAPI、支付/优惠券/订单类项目，通用基线之后必须
额外做一次业务型漏洞 recall sweep，重点补足纯技术规则容易漏掉的真实风险：

- 客户端身份字段信任：搜索并追踪 `mcdId`、`customerId`、`openId`、
  `phone`、`externalUserId`、`channelCode`、`identities`、`cardNo` 等
  请求参数或 DTO 字段；如果它们参与查卡、查券、查订单、查会话、渠道
  选择或用户画像，必须确认是否被服务端登录态、签名主体、网关身份或
  权威用户服务覆盖。
- 资源归属校验链路：不要只看 Controller。对 `orderId`、`couponCode`、
  `cardNo`、`invoiceId`、`sessionId`、`mac` 等资源标识，沿 Controller
  → Service → Client/Mapper → 下游请求追踪，确认是否绑定当前用户/租户/
  渠道；本层缺失但下游可能校验时输出“条件性确认/需下游证据”，不要
  静默跳过。
- OpenAPI / 服务间信任边界：对 `OpenApi*`、`External*`、渠道回调、
  车机/小程序/第三方代理接口，区分“调用方认证”与“被代理用户授权”。
  AppId、签名或白名单只证明调用方身份，不自动证明其可代表任意
  `phone/openId/customerId` 操作。
- 业务边界与批量资源滥用：检查 `quantity`、`amount`、`count`、
  `pageSize`、集合参数、批量券码/偏好/列表操作是否有正数、上限、
  长度和溢出保护；低影响但真实的探测/枚举/资源消耗也应报告并合理降级。
- 幂等、竞态与事务一致性：检查 get-compare-set、Redis 计数、`leftPop`/
  队列消费、重试整个有副作用流程、下游 tradeNo/幂等键范围不一致、
  状态更新非原子、off-by-one 次数限制。
- 敏感日志与响应泄露：搜索完整 request/response/param/result 日志，
  确认是否记录券码、token、卡号、余额、绑卡状态、交易流水、手机号、
  签名材料或下游响应。
- 条件性低影响信息泄露：MAC/WiFi 会话、卡状态、绑定状态、内部 deep link、
  短链参数等如果代码数据流真实但影响受客户端、网关或下游约束，应以
  LOW/MEDIUM 条件性 finding 呈现，而不是漏报或夸大。

输出要求：
1. 每个业务型 finding 必须说明“身份来源”“资源标识”“归属校验点/缺失点”
   “是否依赖下游或网关前提”。
2. 如果只能证明本层缺失，不能证明最终可利用，`verification`/`reachability`
   中标为条件性，并给出需要补充的下游证据。
3. 如果下游或前置校验已覆盖，必须 suppress，并在理由中写明具体校验函数，
   避免把调用链已拦截的问题报成漏洞。
"""


def has_universal_baseline(content: str) -> bool:
    lowered = content.lower()
    return (
        "owasp top 10" in lowered
        and "cwe top 25" in lowered
        and (
            "baseline sweep" in lowered
            or "基线 sweep" in lowered
            or "通用漏洞基线" in lowered
        )
    )


def has_business_recall_baseline(content: str) -> bool:
    marker_groups = (
        ("业务漏检防线",),
        ("客户端身份字段信任", "client-controlled identity"),
        ("资源归属校验链路", "resource ownership"),
        ("OpenAPI / 服务间信任边界", "服务间信任边界", "service-to-service trust"),
        (
            "幂等、竞态与事务一致性",
            "幂等/竞态/事务一致性",
            "idempotency/race/transaction consistency",
        ),
        ("敏感日志与响应泄露", "sensitive logs"),
        ("业务边界与批量资源滥用", "数量/金额/列表边界", "quantity/amount/list"),
        (
            "条件性低影响信息泄露",
            "conditional low-impact information leaks",
        ),
    )
    return all(any(marker in content for marker in group) for group in marker_groups)


def ensure_business_recall_baseline(content: str) -> tuple[str, bool]:
    """Insert the business recall addendum into an existing skill markdown body."""
    if has_business_recall_baseline(content):
        return content, False

    addendum = BUSINESS_RECALL_BASELINE_SECTION.rstrip()
    project_specific = re.search(r"(?m)^##\s+项目特定检查\b", content)
    if project_specific:
        updated = (
            content[:project_specific.start()].rstrip()
            + "\n\n"
            + addendum
            + "\n\n"
            + content[project_specific.start():]
        )
        return updated, True

    output_format = re.search(r"(?m)^##\s+输出格式\b", content)
    if output_format:
        updated = (
            content[:output_format.start()].rstrip()
            + "\n\n"
            + addendum
            + "\n\n"
            + content[output_format.start():]
        )
        return updated, True

    return content.rstrip() + "\n\n" + addendum + "\n", True


def ensure_universal_baseline(content: str) -> tuple[str, bool]:
    """Insert the universal baseline sweep section into a skill markdown body."""
    if has_universal_baseline(content):
        return ensure_business_recall_baseline(content)

    insertion = (
        UNIVERSAL_BASELINE_SECTION.rstrip()
        + "\n\n"
        + BUSINESS_RECALL_BASELINE_SECTION.rstrip()
    )
    patterns = (
        r"(?m)^##\s+项目特定检查\b",
        r"(?m)^##\s+深度漏洞模式\b",
        r"(?m)^##\s+输出格式\b",
    )
    for pattern in patterns:
        match = re.search(pattern, content)
        if match:
            updated = (
                content[:match.start()].rstrip()
                + "\n\n"
                + insertion
                + "\n\n"
                + content[match.start():]
            )
            return updated, True

    return content.rstrip() + "\n\n" + insertion + "\n", True


def _iter_json_blocks(markdown: str):
    for match in re.finditer(r"```json\s*(.*?)```", markdown, re.DOTALL | re.IGNORECASE):
        yield match.group(1).strip()


def _finding_schemas(markdown: str) -> list[dict]:
    """Return JSON finding objects from documented output schemas."""
    schemas: list[dict] = []
    for block in _iter_json_blocks(markdown):
        try:
            data = json.loads(block)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            findings = data.get("findings")
            if isinstance(findings, list) and findings and isinstance(findings[0], dict):
                schemas.append(findings[0])
        if isinstance(data, list) and data and isinstance(data[0], dict):
            schemas.append(data[0])
    return schemas


def _collect_nested_keys(value, *, depth: int = 0, top_level: bool = True) -> set[str]:
    if depth > 4:
        return set()
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, nested in value.items():
            if not top_level:
                keys.add(str(key))
            keys.update(_collect_nested_keys(nested, depth=depth + 1, top_level=False))
    elif isinstance(value, list):
        for item in value:
            keys.update(_collect_nested_keys(item, depth=depth + 1, top_level=False))
    return keys


def _append_canonical_output_contract(content: str) -> str:
    marker = "必须把关键字段放在 finding 一级字段"
    if marker in content:
        return content
    return content.rstrip() + "\n\n" + CANONICAL_OUTPUT_CONTRACT


def validate_skill(skill_path: Path, project_langs: list[str]) -> list[QualityIssue]:
    """Check generated skill against quality standards."""
    issues: list[QualityIssue] = []
    skill_md_path = skill_path / "SKILL.md"
    if not skill_md_path.exists():
        issues.append(QualityIssue("missing_skill_md", "critical"))
        return issues

    skill_md = skill_md_path.read_text(encoding="utf-8")

    # 1. JSON schema checks
    if "cwe_ids" not in skill_md:
        issues.append(QualityIssue("missing_cwe_ids", "critical"))

    finding_schemas = _finding_schemas(skill_md)
    valid_finding_schema = False
    finding_schema = finding_schemas[0] if finding_schemas else None
    for schema in finding_schemas:
        top_keys = {str(key) for key in schema.keys()}
        if all(field in top_keys for field in REQUIRED_FINDING_TOP_LEVEL_FIELDS):
            valid_finding_schema = True
            break
    if finding_schema is not None and not valid_finding_schema:
        top_keys = {str(key) for key in finding_schema.keys()}
        nested_keys = _collect_nested_keys(finding_schema)
        missing_top_level = [
            field for field in REQUIRED_FINDING_TOP_LEVEL_FIELDS
            if field not in top_keys
        ]
        nested_required = [
            field for field in missing_top_level
            if field in nested_keys
        ]
        if nested_required:
            issues.append(
                QualityIssue(
                    "nested_finding_schema",
                    "critical",
                    "finding fields must be top-level: "
                    + ", ".join(nested_required),
                )
            )
        missing_not_nested = [
            field for field in missing_top_level
            if field not in nested_keys
        ]
        if missing_not_nested:
            issues.append(
                QualityIssue(
                    "missing_output_schema_fields",
                    "critical",
                    "missing top-level finding fields: "
                    + ", ".join(missing_not_nested),
                )
            )
    else:
        has_location = '"location"' in skill_md or "'location'" in skill_md
        has_line_start = '"line_start"' in skill_md or "'line_start'" in skill_md
        if not has_location or not has_line_start:
            issues.append(
                QualityIssue(
                    "missing_finding_schema",
                    "critical",
                    "finding JSON must include location, line_start, line_end",
                )
            )

    if '"findings"' not in skill_md and "'findings'" not in skill_md:
        issues.append(
            QualityIssue(
                "missing_finding_schema",
                "critical",
                "output JSON must include findings array",
            )
        )

    # 2. no-merge directive
    has_no_merge = "no-merge" in skill_md.lower() or "不合并" in skill_md or "禁止合并" in skill_md
    if not has_no_merge:
        issues.append(QualityIssue("missing_no_merge", "warning"))

    # 3. Language core CWE coverage
    for lang in project_langs:
        lang_lower = lang.lower()
        for cwe in LANG_CORE_CWE.get(lang_lower, []):
            if cwe not in skill_md:
                issues.append(QualityIssue("missing_core_cwe", "warning", f"{lang}: {cwe}"))

    # 4. Size check (60KB token limit)
    size = skill_md_path.stat().st_size
    if size > 60_000:
        issues.append(QualityIssue("oversized", "critical", f"{size} bytes"))

    # 5. Audit methodology
    has_recon = "Recon" in skill_md or "recon" in skill_md.lower()
    has_dataflow = "DataFlow" in skill_md or "data flow" in skill_md.lower() or "数据流" in skill_md
    if not has_recon or not has_dataflow:
        issues.append(QualityIssue("missing_methodology", "warning"))

    if not has_universal_baseline(skill_md):
        issues.append(
            QualityIssue(
                "missing_universal_baseline",
                "warning",
                "missing OWASP Top 10 + CWE Top 25 style baseline sweep",
            )
        )
    elif not has_business_recall_baseline(skill_md):
        issues.append(
            QualityIssue(
                "missing_business_recall_baseline",
                "warning",
                "missing business logic recall sweep from cross-product SAST review",
            )
        )

    return issues


def auto_fix_skill(
    skill_path: Path, issues: list[QualityIssue], project_langs: list[str]
) -> None:
    """Auto-fix skill quality issues. Logs all fixes."""
    skill_md_path = skill_path / "SKILL.md"
    if not skill_md_path.exists():
        return

    content = skill_md_path.read_text(encoding="utf-8")
    original = content
    fixes_applied = []

    for issue in issues:
        if issue.type == "missing_cwe_ids":
            cwe_list = []
            for lang in project_langs:
                cwe_list.extend(LANG_CORE_CWE.get(lang.lower(), []))
            if not cwe_list:
                cwe_list = ["CWE-XXX"]
            inject = f'\n"cwe_ids": {json.dumps(cwe_list)},\n'
            if '"findings"' in content:
                content = content.replace('"findings"', inject + '"findings"', 1)
            else:
                content += f"\n\n<!-- Auto-injected: cwe_ids schema -->\n{inject}"
            fixes_applied.append("missing_cwe_ids")

        elif issue.type == "missing_finding_schema":
            content = _append_canonical_output_contract(content)
            fixes_applied.append("missing_finding_schema")

        elif issue.type in {"nested_finding_schema", "missing_output_schema_fields"}:
            content = _append_canonical_output_contract(content)
            fixes_applied.append(issue.type)

        elif issue.type == "missing_no_merge":
            no_merge_rule = (
                "\n\n> **重要规则**：每个 finding 只能包含一个代码位置（一个 location = 一个 file + line）。"
                "如果同一漏洞类型出现在多个位置，为每个位置分别创建独立的 finding，禁止合并。"
            )
            content += no_merge_rule
            fixes_applied.append("missing_no_merge")

        elif issue.type == "missing_core_cwe":
            cwe_id = issue.detail.split(": ")[-1] if ": " in issue.detail else "CWE-XXX"
            content += f"\n\n<!-- Auto-injected: missing core CWE check -->\n- Check for {cwe_id}"
            fixes_applied.append(f"missing_core_cwe({cwe_id})")

        elif issue.type == "missing_universal_baseline":
            content, changed = ensure_universal_baseline(content)
            if changed:
                fixes_applied.append("missing_universal_baseline")

        elif issue.type == "missing_business_recall_baseline":
            content, changed = ensure_business_recall_baseline(content)
            if changed:
                fixes_applied.append("missing_business_recall_baseline")

        elif issue.type == "oversized":
            # Truncate non-essential sections (comments, examples)
            lines = content.split("\n")
            kept = []
            skip = False
            for line in lines:
                if line.strip().startswith("<!-- Example:") or line.strip().startswith("## 示例"):
                    skip = True
                elif skip and line.startswith("##"):
                    skip = False
                if not skip:
                    kept.append(line)
            content = "\n".join(kept)
            fixes_applied.append("oversized(truncated examples)")

    if content != original:
        skill_md_path.write_text(content, encoding="utf-8")
        logger.warning(f"auto-fixed {len(fixes_applied)} issues: {fixes_applied}")


class ScanCoverageTracker:
    """P3: Pre/post scan coverage tracking to detect AI laziness."""

    def __init__(self, graph_builder=None):
        self.gb = graph_builder

    def compute_expected_scope(self, scan_mode: str, changed_files: list = None) -> dict:
        """Pre-scan: compute what AI should cover."""
        if not self.gb or not self.gb.graph_db.exists():
            return {"mode": "no_graph", "regions": []}

        communities = self.gb.query_communities()
        flows = self.gb.query_flows()

        # Build community→file-paths map for accurate coverage matching.
        # CRG members are "path::Class.method"; extract unique file paths.
        community_files = {}
        for c in communities:
            name = c.get("name", "")
            files = set()
            for m in c.get("members", []):
                # Members format: "/abs/path/File.java::ClassName.method"
                fpath = m.split("::")[0] if "::" in m else m
                if fpath:
                    files.add(fpath)
            community_files[name] = files

        if scan_mode in ("pr", "diff") and changed_files:
            affected = set()
            for cf in changed_files:
                for c in communities:
                    if cf.startswith(c.get("path", "")):
                        affected.add(c.get("name", ""))
            return {
                "mode": "diff",
                "regions": list(affected),
                "community_files": {k: v for k, v in community_files.items() if k in affected},
                "total_communities": len(communities),
                "total_flows": len(flows),
            }

        return {
            "mode": "full",
            "regions": [c.get("name", "") for c in communities],
            "community_files": community_files,
            "total_communities": len(communities),
            "total_flows": len(flows),
        }

    def check_coverage(
        self, expected: dict, findings: list, scan_output: str
    ) -> list[str]:
        """Post-scan: check AI didn't skip regions."""
        warnings = []

        # 1. Check for lazy dismissal patterns
        lazy_patterns = [
            "不需要审查", "无安全风险", "此处不可能",
            "no security concern", "no risk here", "low risk area",
        ]
        lower_output = (scan_output or "").lower()
        for p in lazy_patterns:
            if p.lower() in lower_output:
                warnings.append(f"AI used lazy dismissal: '{p}'")

        # 2. Check community coverage (only if graph available)
        if expected.get("mode") != "no_graph" and findings:
            covered_files = set(f.get("file_path", "") or f.get("file", "") for f in findings)
            regions = expected.get("regions", [])
            if regions and len(covered_files) < len(regions) * 0.5:
                warnings.append(
                    "Over 50% modules uncovered: "
                    f"{len(covered_files)} files for {len(regions)} modules"
                )

        # 3. Check execution flow coverage (design spec line 392-397)
        if self.gb and self.gb.graph_db.exists() and findings:
            flows = self.gb.query_flows()
            if flows:
                covered_flows = []
                for flow in flows:
                    entry_points = flow.get("entry_points", [])
                    if any(ep in str(covered_files) for ep in entry_points):
                        covered_flows.append(flow)
                if len(covered_flows) < len(flows) * 0.3:
                    warnings.append(
                        f"Low flow coverage: {len(covered_flows)}/{len(flows)} execution flows"
                    )

        return warnings
