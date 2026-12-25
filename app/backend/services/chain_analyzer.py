"""Dual-channel attack chain analyzer.

Channel A: Template-based pattern matching against CWE_CHAIN_TEMPLATES.
Channel B: LLM open discovery via Claude CLI for novel chain patterns.
"""

import itertools
import json
import logging
import subprocess
from collections import defaultdict
from typing import Any

from sqlalchemy.orm import Session

from backend.core.config import get_setting

from backend.services.chain_templates import CWE_CHAIN_TEMPLATES

logger = logging.getLogger(__name__)

_MAX_CHAINS_PER_TEMPLATE = 3

# Keyword → CWE mapping for PVs without explicit CWE IDs.
# Matches against title and description text (case-insensitive).
_CWE_KEYWORD_MAP: list[tuple[list[str], str]] = [
    (["sql inject", "sqli", "sql 注入"], "CWE-89"),
    (["xss", "cross-site scripting", "跨站脚本"], "CWE-79"),
    (["ssrf", "server-side request", "服务端请求伪造"], "CWE-918"),
    (["command inject", "命令注入", "os inject", "rce", "远程代码执行", "remote code"], "CWE-78"),
    (["path traversal", "目录遍历", "路径遍历", "directory traversal", "../"], "CWE-22"),
    (["auth bypass", "认证绕过", "authentication bypass", "无授权", "未授权", "无权限", "missing auth"], "CWE-287"),
    (["access control", "越权", "idor", "权限", "authorization", "insecure direct"], "CWE-862"),
    (["hardcoded", "硬编码", "credential", "密钥泄露", "secret", "password in"], "CWE-798"),
    (["deseriali", "反序列化", "pickle", "unserialize"], "CWE-502"),
    (["xxe", "xml external", "xml 外部实体"], "CWE-611"),
    (["privilege escalat", "提权", "权限提升"], "CWE-269"),
    (["information disclos", "信息泄露", "data expos", "sensitive data", "数据泄露"], "CWE-200"),
    (["redirect", "open redirect", "重定向"], "CWE-601"),
    (["csrf", "cross-site request forgery", "跨站请求伪造"], "CWE-352"),
    (["overflow", "溢出", "truncat", "截断", "integer overflow", "buffer overflow"], "CWE-190"),
    (["mint", "burn", "transfer", "withdraw", "充值", "提现", "铸造"], "CWE-862"),
    (["签名", "signature", "verify", "校验"], "CWE-347"),
    (["重入", "reentrancy", "reentrant"], "CWE-841"),
    (["oracle", "价格操纵", "price manipul"], "CWE-840"),
]


def _infer_cwe_from_text(title: str | None, description: str | None) -> list[str]:
    """Infer possible CWE IDs from vulnerability title/description keywords."""
    text = ((title or "") + " " + (description or "")).lower()
    if not text.strip():
        return []
    matched: list[str] = []
    for keywords, cwe in _CWE_KEYWORD_MAP:
        for kw in keywords:
            if kw in text:
                matched.append(cwe)
                break
    return matched


class ChainAnalyzer:
    """Discovers attack chains across project vulnerabilities."""

    def __init__(self, db: Session):
        self.db = db

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(self, group_id: int, project_ids: list[int]) -> list[dict]:
        """Run full dual-channel analysis for a project group.

        1. Clear existing chains for the group.
        2. Gather open PVs across all projects.
        3. Build connected-project pairs from GroupProjectEdge.
        4. Channel A: template matching.
        5. Channel B: LLM discovery.
        6. Evaluate feasibility for all candidates.
        7. Persist to DB.
        """
        from backend.db.models import (
            AttackChain, AttackChainStep, GroupProjectEdge,
            ProjectVulnerability, Project,
        )

        # 1. Clear old chains
        self.db.query(AttackChain).filter(
            AttackChain.group_id == group_id
        ).delete(synchronize_session=False)
        self.db.flush()

        # 2. Gather open PVs
        pvs = (
            self.db.query(ProjectVulnerability)
            .filter(
                ProjectVulnerability.project_id.in_(project_ids),
                ProjectVulnerability.status == "open",
            )
            .all()
        )
        if len(pvs) < 2:
            logger.info("chain_analyzer: fewer than 2 open PVs, skipping")
            return []

        # 3. Build connected pairs
        edges_rows = (
            self.db.query(GroupProjectEdge)
            .filter(GroupProjectEdge.group_id == group_id)
            .all()
        )
        connected_pairs: set[tuple[int, int]] = set()
        edge_dicts: list[dict] = []
        for e in edges_rows:
            connected_pairs.add((e.source_project_id, e.target_project_id))
            connected_pairs.add((e.target_project_id, e.source_project_id))
            edge_dicts.append({
                "source": e.source_project_id,
                "target": e.target_project_id,
                "edge_type": e.edge_type,
                "label": e.label or "",
            })

        # 4. Channel A
        ch_a = self._match_templates(pvs, connected_pairs)

        # 5. Channel B
        ch_b = self._llm_discover(pvs, edge_dicts, project_ids)

        # 6. Evaluate all candidates
        candidates = ch_a + ch_b
        evaluated = self._llm_evaluate(candidates, pvs, edge_dicts)
        allowed_project_ids = set(project_ids)
        pv_project_ids = {pv.id: pv.project_id for pv in pvs}

        # 7. Persist
        stored: list[dict] = []
        for c in evaluated:
            safe_steps = []
            for step in c.get("steps", []):
                vuln_id = step.get("vuln_id")
                resolved_project_id = pv_project_ids.get(vuln_id)
                if resolved_project_id is None:
                    resolved_project_id = step.get("project_id")
                if resolved_project_id not in allowed_project_ids:
                    logger.warning(
                        "chain_analyzer: dropping out-of-scope chain step "
                        "vuln_id=%s project_id=%s",
                        vuln_id,
                        resolved_project_id,
                    )
                    continue
                safe_steps.append((step, resolved_project_id))
            if not safe_steps:
                continue

            chain = AttackChain(
                group_id=group_id,
                name=c["name"],
                feasibility=c.get("feasibility", "medium"),
                source=c.get("source", "template"),
                template_name=c.get("template_name"),
                reasoning=c.get("reasoning"),
            )
            self.db.add(chain)
            self.db.flush()  # get chain.id

            for i, (step, resolved_project_id) in enumerate(safe_steps):
                self.db.add(AttackChainStep(
                    chain_id=chain.id,
                    step_order=i,
                    phase=step.get("phase", "entry"),
                    project_id=resolved_project_id,
                    vuln_id=step.get("vuln_id"),
                    cwe_id=step.get("cwe_id"),
                    cve_id=step.get("cve_id"),
                    description=step.get("description"),
                ))

            stored.append({"id": chain.id, "name": chain.name, "feasibility": chain.feasibility})

        self.db.commit()
        return stored

    def get_chains(self, group_id: int, feasibility: str | None = None,
                   source: str | None = None) -> list:
        """List chains for a group, optionally filtered."""
        from backend.db.models import AttackChain

        q = self.db.query(AttackChain).filter(AttackChain.group_id == group_id)
        if feasibility:
            q = q.filter(AttackChain.feasibility == feasibility)
        if source:
            q = q.filter(AttackChain.source == source)
        return q.order_by(AttackChain.created_at.desc()).all()

    def get_chain_detail(self, chain_id: int, group_id: int):
        """Get a single chain with steps."""
        from backend.db.models import AttackChain

        return (
            self.db.query(AttackChain)
            .filter(AttackChain.id == chain_id, AttackChain.group_id == group_id)
            .first()
        )

    def delete_chain(self, chain_id: int, group_id: int) -> bool:
        """Delete a chain. Returns True if found and deleted."""
        from backend.db.models import AttackChain

        n = (
            self.db.query(AttackChain)
            .filter(AttackChain.id == chain_id, AttackChain.group_id == group_id)
            .delete(synchronize_session=False)
        )
        if n:
            self.db.commit()
        return n > 0

    # ------------------------------------------------------------------
    # Channel A: Template matching
    # ------------------------------------------------------------------

    def _match_templates(
        self,
        pvs: list,
        connected_pairs: set[tuple[int, int]],
    ) -> list[dict]:
        """Match PVs against CWE chain templates.

        Returns candidate chain dicts (not yet persisted).
        Uses explicit CWE when available, falls back to keyword matching
        on title/description for PVs without CWE.
        """
        # Build CWE → PVs index (explicit CWE + keyword-inferred)
        cwe_pvs: dict[str, list] = defaultdict(list)
        for pv in pvs:
            if pv.cwe_id:
                cwe_pvs[pv.cwe_id].append(pv)
            else:
                # Infer CWE from title keywords
                for cwe in _infer_cwe_from_text(pv.title, None):
                    cwe_pvs[cwe].append(pv)

        results: list[dict] = []

        for tmpl in CWE_CHAIN_TEMPLATES:
            pattern = tmpl["pattern"]

            # Collect PV lists per pattern slot, skip CVE: prefix patterns
            slot_pvs: list[list] = []
            skip = False
            for _phase, cwe in pattern:
                if cwe.startswith("CVE:"):
                    skip = True
                    break
                if cwe not in cwe_pvs:
                    skip = True
                    break
                slot_pvs.append(cwe_pvs[cwe])

            if skip or not slot_pvs:
                continue

            # Generate all combinations
            count = 0
            for combo in itertools.product(*slot_pvs):
                if count >= _MAX_CHAINS_PER_TEMPLATE:
                    break

                # Check precondition
                pids = [pv.project_id for pv in combo]
                if not self._check_precondition(tmpl["precondition"], pids, connected_pairs):
                    continue

                # Build candidate
                steps = []
                for i, (phase, cwe) in enumerate(pattern):
                    pv = combo[i]
                    steps.append({
                        "phase": phase,
                        "vuln_id": pv.id,
                        "project_id": pv.project_id,
                        "cwe_id": pv.cwe_id,
                        "cve_id": pv.cve_id,
                        "description": pv.title,
                    })

                results.append({
                    "name": tmpl["name"],
                    "template_name": tmpl["name"],
                    "source": "template",
                    "steps": steps,
                })
                count += 1

        return results

    @staticmethod
    def _check_precondition(
        precondition: str,
        project_ids: list[int],
        connected_pairs: set[tuple[int, int]],
    ) -> bool:
        """Validate chain precondition against project relationships."""
        unique_pids = set(project_ids)

        if precondition == "same_project":
            return len(unique_pids) == 1

        if precondition == "data_flow_connected":
            if len(unique_pids) == 1:
                return False  # Must span projects
            for a, b in itertools.combinations(project_ids, 2):
                if (a, b) in connected_pairs:
                    return True
            return False

        if precondition == "same_or_connected_project":
            if len(unique_pids) == 1:
                return True
            for a, b in itertools.combinations(project_ids, 2):
                if a != b and (a, b) in connected_pairs:
                    return True
            return False

        return False

    # ------------------------------------------------------------------
    # Channel B: LLM open discovery
    # ------------------------------------------------------------------

    def _llm_discover(
        self,
        pvs: list,
        edges: list[dict],
        project_ids: list[int],
    ) -> list[dict]:
        """Use Claude CLI for open-ended chain discovery.

        Returns candidate chain dicts with source='llm'.
        Sends code-level PVs (sast + imported) — excludes SCA/CVE dependency
        findings which don't chain well.
        """
        # Filter to code-level PVs (sast + imported audit findings).
        # SCA findings are dependency-level CVEs, not useful for attack chains.
        code_pvs = [pv for pv in pvs if pv.source_class in ("sast", "imported")]
        if not code_pvs:
            return []

        # Simplified summaries to reduce token count
        pv_summaries = []
        for pv in code_pvs:
            pv_summaries.append({
                "id": pv.id,
                "project_id": pv.project_id,
                "cwe_id": pv.cwe_id,
                "severity": (pv.severity or "MEDIUM").lower(),
                "title": (pv.title or "")[:120],
                "file": (pv.file_path or "")[:60],
            })

        prompt = (
            "You are a security analyst. Given these vulnerabilities found across "
            "multiple projects in the same product group, and their connectivity edges, "
            "discover realistic attack chains where an attacker combines multiple "
            "vulnerabilities to achieve greater impact.\n\n"
            "Focus on the vulnerability TITLES and DESCRIPTIONS to understand what "
            "each vulnerability allows. Chain them logically: entry point → pivot → "
            "deeper access → final impact. Vulnerabilities don't need CWE IDs to be "
            "chained — use the actual vulnerability semantics.\n\n"
            f"Vulnerabilities:\n{json.dumps(pv_summaries, indent=2)}\n\n"
            f"Project edges:\n{json.dumps(edges, indent=2)}\n\n"
            "Return a JSON array of attack chains (1-5 chains, most impactful first). "
            "Each chain:\n"
            '{"name": "<short descriptive name>", '
            '"steps": [{"phase": "entry|pivot|access|impact", '
            '"vuln_id": <int>, "description": "<how this step enables the next>"}, ...], '
            '"reasoning": "<end-to-end attack narrative>"}\n\n'
            "Only return the JSON array, no other text."
        )

        try:
            from backend.core.config import get_claude_env, get_claude_model_args
            max_turns = str(int(get_setting("attack_chain_max_turns", "20")))
            result = subprocess.run(
                [
                    "claude",
                    "--print",
                    "--max-turns",
                    max_turns,
                    *get_claude_model_args(),
                    "-p",
                    prompt,
                ],
                capture_output=True,
                text=True,
                timeout=int(get_setting("attack_chain_llm_timeout", "600")),
                env=get_claude_env(),
            )
            if result.returncode != 0:
                logger.warning("chain_analyzer: claude CLI returned %d", result.returncode)
                return []

            raw = result.stdout.strip()
            # Extract JSON array from response
            start = raw.find("[")
            end = raw.rfind("]")
            if start == -1 or end == -1:
                logger.warning("chain_analyzer: no JSON array in LLM response")
                return []

            chains = json.loads(raw[start:end + 1])
            for c in chains:
                c["source"] = "llm"
            return chains

        except subprocess.TimeoutExpired:
            logger.warning("chain_analyzer: claude CLI timed out")
            return []
        except (json.JSONDecodeError, Exception) as exc:
            logger.warning("chain_analyzer: LLM discovery failed: %s", exc)
            return []

    # ------------------------------------------------------------------
    # Unified feasibility evaluation
    # ------------------------------------------------------------------

    def _llm_evaluate(
        self,
        candidates: list[dict],
        pvs: list,
        edges: list[dict],
    ) -> list[dict]:
        """Evaluate feasibility of candidate chains.

        For now, applies heuristic scoring. LLM evaluation can be added later.
        """
        for c in candidates:
            steps = c.get("steps", [])
            if not steps:
                c["feasibility"] = "low"
                continue

            # Heuristic: more steps with higher severity = higher feasibility
            severity_scores = {"critical": 4, "high": 3, "medium": 2, "low": 1}
            # Build PV lookup
            pv_map = {pv.id: pv for pv in pvs}

            total = 0
            for step in steps:
                vid = step.get("vuln_id")
                if vid and vid in pv_map:
                    total += severity_scores.get(pv_map[vid].severity, 1)
                else:
                    total += 2  # default medium

            avg = total / len(steps) if steps else 0
            if avg >= 3.5:
                c["feasibility"] = "high"
            elif avg >= 2.0:
                c["feasibility"] = "medium"
            else:
                c["feasibility"] = "low"

        return candidates
