"""Offline regression tests for P0-1: Grype threat intelligence & deterministic SCA pre-triage."""

import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

APP_DIR = str(Path(__file__).resolve().parents[1] / "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from backend.services.grype_intel import (  # noqa: E402
    deterministic_pre_triage,
    enforce_zero_fn_guardrail,
    extract_grype_intel,
    is_core_runtime_package,
    is_non_production_scope,
    should_include_in_denoise,
)


def _grype_match(
    *,
    vuln_id="GHSA-xxxx-yyyy-zzzz",
    cve_id="CVE-2025-12345",
    cvss_v2=None,
    cvss_v3=None,
    epss=None,
    kev=False,
    ransomware=None,
    pkg_name="demo-lib",
    pkg_version="1.2.3",
    pkg_type="npm",
    locations=None,
):
    vuln = {"id": vuln_id, "cvss": [], "cwes": [{"cwe": "CWE-502"}]}
    related_entry = {"id": cve_id, "cvss": []}
    if cvss_v2 is not None:
        vuln["cvss"].append({
            "version": "2.0",
            "vector": "AV:N/AC:M/Au:N/C:P/I:P/A:P",
            "metrics": {"baseScore": cvss_v2},
        })
    if cvss_v3 is not None:
        score, vector = cvss_v3
        related_entry["cvss"].append({
            "version": "3.1",
            "vector": vector,
            "metrics": {"baseScore": score},
        })
    if epss is not None:
        related_entry["epss"] = [{"cve": cve_id, "epss": epss, "percentile": min(0.999, epss + 0.05)}]
    if kev:
        entry = {"cve": cve_id, "dateAdded": "2025-02-01"}
        if ransomware:
            entry["knownRansomwareCampaignUse"] = ransomware
        related_entry["knownExploited"] = [entry]
    return {
        "vulnerability": vuln,
        "relatedVulnerabilities": [related_entry],
        "artifact": {
            "name": pkg_name,
            "version": pkg_version,
            "type": pkg_type,
            "locations": locations or [{"path": "package-lock.json"}],
        },
    }


class TestGrypeIntelExtraction(unittest.TestCase):
    def test_extracts_cvss_epss_kev_from_related_vulnerabilities(self):
        match = _grype_match(
            cvss_v2=6.8,
            cvss_v3=(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            epss=0.9123,
            kev=True,
            ransomware="Known",
        )
        intel = extract_grype_intel(json.dumps(match))
        self.assertEqual(intel["cvss_score"], 9.8)
        self.assertEqual(intel["cvss_version"], "3.1")
        self.assertEqual(intel["attack_vector"], "NETWORK")
        self.assertEqual(intel["privileges_required"], "NONE")
        self.assertEqual(intel["user_interaction"], "NONE")
        self.assertAlmostEqual(intel["epss_score"], 0.9123, places=4)
        self.assertTrue(intel["in_kev"])
        self.assertEqual(intel["kev_ransomware"], "Known")
        self.assertEqual(intel["cwes"], ["CWE-502"])
        self.assertEqual(intel["intel_gaps"], [])

    def test_missing_epss_and_kev_recorded_as_gaps_never_zero(self):
        match = _grype_match(cvss_v3=(7.5, "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:N/A:N"))
        intel = extract_grype_intel(match)
        self.assertIsNone(intel["epss_score"])
        self.assertFalse(intel["in_kev"])
        self.assertEqual(intel["attack_vector"], "LOCAL")
        self.assertEqual(intel["privileges_required"], "LOW")
        self.assertEqual(intel["user_interaction"], "REQUIRED")
        self.assertIn("missing_epss", intel["intel_gaps"])
        self.assertIn("kev_not_present_in_match", intel["intel_gaps"])

    def test_malformed_or_empty_raw_match_never_raises(self):
        for bad in (None, "", "{not-json", "[]", 12345):
            intel = extract_grype_intel(bad)
            self.assertIsNone(intel["cvss_score"])
            self.assertIsNone(intel["epss_score"])
            self.assertFalse(intel["in_kev"])
            self.assertIn("missing_cvss", intel["intel_gaps"])


class TestInclusionAndPreTriage(unittest.TestCase):
    def test_medium_escalation_rules(self):
        plain_intel = extract_grype_intel(_grype_match(cvss_v3=(5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"), epss=0.02))
        self.assertEqual(should_include_in_denoise("MEDIUM", plain_intel, is_direct=False, has_uses=False), (False, "medium_not_escalated"))
        self.assertEqual(should_include_in_denoise("LOW", plain_intel, is_direct=True, has_uses=True), (False, "severity_below_threshold"))

        kev_intel = extract_grype_intel(_grype_match(kev=True))
        self.assertEqual(should_include_in_denoise("MEDIUM", kev_intel), (True, "medium_in_kev"))

        high_epss_intel = extract_grype_intel(_grype_match(epss=0.45))
        self.assertEqual(should_include_in_denoise("MEDIUM", high_epss_intel), (True, "medium_high_epss"))

        self.assertEqual(
            should_include_in_denoise("MEDIUM", plain_intel, is_direct=True, has_uses=True),
            (True, "medium_direct_used_network"),
        )

    def test_non_production_scope_zero_fn_boundary(self):
        self.assertTrue(is_non_production_scope("开发依赖")[0])
        self.assertTrue(is_non_production_scope("测试样本")[0])
        self.assertTrue(is_non_production_scope("开发依赖、测试样本")[0])
        # Mixed prod + dev or unknown MUST NOT be treated as non-production
        self.assertFalse(is_non_production_scope("生产依赖、开发依赖")[0])
        self.assertFalse(is_non_production_scope("生产依赖")[0])
        self.assertFalse(is_non_production_scope("用途未知")[0])
        # Maven test scope qualifies only when evidence is not errored
        self.assertTrue(is_non_production_scope("用途未知", {"pom_scope": "test", "evidence_status": "analyzed"})[0])
        self.assertFalse(is_non_production_scope("用途未知", {"pom_scope": "test", "evidence_status": "input_limit"})[0])

    def test_deterministic_fast_p0_and_fast_p3(self):
        kev_intel = extract_grype_intel(_grype_match(kev=True, ransomware="Known"))
        fast_p0 = deterministic_pre_triage({
            "severity": "MEDIUM",
            "package": "spring-webmvc",
            "result_scope": "生产依赖",
            "intel": kev_intel,
            "source_evidence": {"purl": "pkg:maven/org.springframework/spring-webmvc@5.3.1", "is_direct": True, "uses": []},
        })
        self.assertIsNotNone(fast_p0)
        self.assertEqual(fast_p0[0], "P0")
        self.assertIn("KEV", fast_p0[1])

        # High EPSS + NETWORK + statically referenced -> P0
        epss_intel = extract_grype_intel(_grype_match(cvss_v3=(8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"), epss=0.82))
        fast_p0_epss = deterministic_pre_triage({
            "severity": "HIGH",
            "package": "some-helper",
            "result_scope": "生产依赖",
            "intel": epss_intel,
            "source_evidence": {"purl": "pkg:npm/some-helper@1.0.0", "is_direct": False, "uses": [{"file": "src/a.js", "line": 2}]},
        })
        self.assertIsNotNone(fast_p0_epss)
        self.assertEqual(fast_p0_epss[0], "P0")

        # Pure dev dependency without KEV or extreme EPSS -> fast P3
        no_kev = extract_grype_intel(_grype_match(epss=0.05))
        fast_p3 = deterministic_pre_triage({
            "severity": "HIGH",
            "package": "jest-helper",
            "result_scope": "开发依赖",
            "intel": no_kev,
            "source_evidence": {"purl": "pkg:npm/jest-helper@1.0.0", "is_direct": False, "uses": []},
        })
        self.assertIsNotNone(fast_p3)
        self.assertEqual(fast_p3[0], "P3")

        # Dev dependency WITH KEV must NOT auto-P3 (sent to AI)
        dev_with_kev = deterministic_pre_triage({
            "severity": "HIGH",
            "package": "jest-helper",
            "result_scope": "开发依赖",
            "intel": kev_intel,
            "source_evidence": {"purl": "pkg:npm/jest-helper@1.0.0", "is_direct": False, "uses": []},
        })
        self.assertIsNone(dev_with_kev)

        # Unknown scope regular HIGH -> sent to AI
        regular = deterministic_pre_triage({
            "severity": "HIGH",
            "package": "regular-lib",
            "result_scope": "用途未知",
            "intel": no_kev,
            "source_evidence": {"purl": "pkg:npm/regular-lib@1.0.0", "is_direct": False, "uses": []},
        })
        self.assertIsNone(regular)

    def test_zero_fn_guardrail_clamps_unsafe_llm_downgrades(self):
        self.assertTrue(is_core_runtime_package("jackson-databind", "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.0"))
        self.assertFalse(is_core_runtime_package("spring-boot-starter-test", "pkg:maven/org.springframework.boot/spring-boot-starter-test@3.0.0"))

        # LLM tries to downgrade a statically used HIGH prod dep to P3 -> clamped to P1
        p, reason, adjusted = enforce_zero_fn_guardrail(
            {
                "severity": "HIGH",
                "package": "custom-lib",
                "result_scope": "生产依赖",
                "intel": extract_grype_intel(None),
                "source_evidence": {"purl": "pkg:npm/custom-lib@1.0.0", "is_direct": False, "uses": [{"file": "app.js", "line": 4}]},
            },
            "P3",
            "模型误判为低风险",
        )
        self.assertTrue(adjusted)
        self.assertEqual(p, "P1")
        self.assertIn("零漏杀护栏纠偏", reason)

        # LLM tries to downgrade KEV prod dep to P2 -> clamped to P1 (or P0 if CRITICAL)
        p_kev, _, adj_kev = enforce_zero_fn_guardrail(
            {
                "severity": "MEDIUM",
                "package": "helper-lib",
                "result_scope": "生产依赖",
                "intel": extract_grype_intel(_grype_match(kev=True)),
                "source_evidence": {"purl": "pkg:npm/helper-lib@1.0.0", "is_direct": False, "uses": []},
            },
            "P2",
            "模型建议常规修复",
        )
        self.assertTrue(adj_kev)
        self.assertEqual(p_kev, "P1")

        # Pure transitive unused non-core HIGH without KEV downgraded to P2 -> allowed
        p_ok, _, adj_ok = enforce_zero_fn_guardrail(
            {
                "severity": "HIGH",
                "package": "left-pad-extra",
                "result_scope": "生产依赖",
                "intel": extract_grype_intel(_grype_match(epss=0.01)),
                "source_evidence": {"purl": "pkg:npm/left-pad-extra@1.0.0", "is_direct": False, "uses": []},
            },
            "P2",
            "静态导入未命中，保守降一级",
        )
        self.assertFalse(adj_ok)
        self.assertEqual(p_ok, "P2")


class TestScaDenoiseIntegrationIfAvailable(unittest.TestCase):
    def test_end_to_end_pre_triage_and_guardrail_with_sqlite(self):
        try:
            from sqlalchemy import create_engine
            from sqlalchemy.orm import sessionmaker
            from backend.core.database import Base
            from backend.db import models as m
            from backend.services import sca_denoise as d
        except ImportError:
            self.skipTest("SQLAlchemy not installed in this Python runtime")

        engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        db = Session()
        try:
            proj = m.Project(name="p0-demo", language="javascript")
            db.add(proj)
            db.flush()
            task = m.ScanTask(project_id=proj.id, scan_type="sca", scan_mode="full", status="running")
            db.add(task)
            db.flush()
            sbom = m.ProjectSBOM(
                project_id=proj.id,
                scan_task_id=task.id,
                sca_diagnostics=json.dumps({
                    "npm_usage": {
                        "dev-pkg@1.0.0": ["dev"],
                        "prod-kev@2.0.0": ["prod"],
                        "prod-ai@3.0.0": ["prod"],
                        "prod-med-plain@4.0.0": ["prod"],
                    }
                }),
            )
            db.add(sbom)
            db.flush()

            c_dev = m.SBOMComponent(sbom_id=sbom.id, name="dev-pkg", version="1.0.0", purl="pkg:npm/dev-pkg@1.0.0", is_direct=False)
            c_kev = m.SBOMComponent(sbom_id=sbom.id, name="prod-kev", version="2.0.0", purl="pkg:npm/prod-kev@2.0.0", is_direct=True)
            c_ai = m.SBOMComponent(sbom_id=sbom.id, name="prod-ai", version="3.0.0", purl="pkg:npm/prod-ai@3.0.0", is_direct=True)
            c_med = m.SBOMComponent(sbom_id=sbom.id, name="prod-med-plain", version="4.0.0", purl="pkg:npm/prod-med-plain@4.0.0", is_direct=False)
            db.add_all([c_dev, c_kev, c_ai, c_med])
            db.flush()

            v_dev = m.SCAVulnerability(
                sbom_id=sbom.id, sbom_component_id=c_dev.id, cve_id="CVE-2025-0001", severity="HIGH",
                raw_match=json.dumps(_grype_match(pkg_name="dev-pkg", pkg_version="1.0.0", epss=0.01)),
            )
            v_kev = m.SCAVulnerability(
                sbom_id=sbom.id, sbom_component_id=c_kev.id, cve_id="CVE-2025-0002", severity="MEDIUM",
                raw_match=json.dumps(_grype_match(pkg_name="prod-kev", pkg_version="2.0.0", kev=True)),
            )
            v_ai = m.SCAVulnerability(
                sbom_id=sbom.id, sbom_component_id=c_ai.id, cve_id="CVE-2025-0003", severity="HIGH",
                raw_match=json.dumps(_grype_match(pkg_name="prod-ai", pkg_version="3.0.0", epss=0.05)),
            )
            v_med = m.SCAVulnerability(
                sbom_id=sbom.id, sbom_component_id=c_med.id, cve_id="CVE-2025-0004", severity="MEDIUM",
                raw_match=json.dumps(_grype_match(pkg_name="prod-med-plain", pkg_version="4.0.0", epss=0.01)),
            )
            db.add_all([v_dev, v_kev, v_ai, v_med])
            db.commit()

            # Mock LLM to return P3 for the 1 item reaching AI -> guardrail must clamp prod direct HIGH back to P1
            seen_batches = []

            def fake_batch(summary, ctx):
                seen_batches.append(summary)
                return [{"index": 0, "priority": "P3", "reason": "尝试错误降级"}]

            with patch.object(d, "denoise_sca_batch", side_effect=fake_batch):
                res = d.run_sca_denoise_and_propagate(db, task, sbom.id)

            self.assertFalse(res["failed"])
            self.assertEqual(res["total"], 3)                # v_dev + v_kev (escalated MEDIUM) + v_ai; v_med excluded
            self.assertEqual(res["medium_escalated"], 1)
            self.assertEqual(res["deterministic_updated"], 2) # v_dev -> P3, v_kev -> P0
            self.assertEqual(res["ai_updated"], 1)           # only v_ai went to LLM
            self.assertEqual(res["guardrail_adjusted"], 1)   # v_ai clamped P3 -> P1
            self.assertEqual(len(seen_batches), 1)
            self.assertEqual(len(seen_batches[0]), 1)
            self.assertEqual(seen_batches[0][0]["cve_id"], "CVE-2025-0003")

            db.refresh(v_dev)
            db.refresh(v_kev)
            db.refresh(v_ai)
            db.refresh(v_med)
            self.assertEqual(v_dev.ai_priority, "P3")
            self.assertEqual(v_kev.ai_priority, "P0")
            self.assertEqual(v_ai.ai_priority, "P1")
            self.assertIn("零漏杀护栏纠偏", v_ai.ai_reason)
            self.assertIsNone(v_med.ai_priority)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
