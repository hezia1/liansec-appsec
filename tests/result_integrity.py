"""Offline integrity tests. Only synthetic observations and a private in-memory DB."""
import asyncio
import json
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from backend.agent_scan.coverage import build_coverage_matrix, coverage_summary
from backend.agent_scan.finding_dedup import dedupe_findings
from backend.agent_scan.status_summary import _runtime_counts
from backend.api.scans import _normalize_scan_request, latest_project_reports
from backend.api import sbom as sbom_api
from backend.core.database import Base
from backend.db import models as m
from backend.services import report_share_service as reports
from backend.services import sbom_service as sbom
from backend.services import vuln_reconciler as ledger
from backend.services.html_report_renderer import render_html_report
from backend.services.result_integrity import merge_scan_ratings
from backend.services.result_parser import normalize_finding
from backend.services.sast_finding_contract import CANONICAL_FINDING_EXAMPLE
from backend.tasks import scan_task as worker


def sample(severity="LOW", version="1", ecosystem="pypi", identifier="TEST-001"):
    artifact = {"name": "alpha", "version": version, "purl": f"pkg:{ecosystem}/alpha@{version}"}
    return {"cve_id": identifier, "severity": severity, "raw_json": json.dumps({"artifact": artifact})}


class Integrity(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://")
        tables = (m.Project, m.ScanTask, m.ScanFinding, m.ProjectSBOM, m.SBOMComponent,
                  m.SCAVulnerability, m.ProjectVulnerability, m.VulnSnapshot, m.SystemSetting, m.DependencyEdge, m.SkillMapping)
        Base.metadata.create_all(engine, tables=[t.__table__ for t in tables])
        self.db = Session(engine)
        self.addCleanup(engine.dispose)
        self.addCleanup(self.db.close)
        self.db.add(m.Project(id=1, name="fixture"))

    def test_full_scan_absence_does_not_resolve_pending_review(self):
        first = m.ScanTask(project_id=1, branch="main", scan_type="sast", scan_mode="full",
                           skill_used="test", status="completed", ai_scan_succeeded=True)
        self.db.add(first)
        self.db.flush()
        reviews = []
        for n, state in enumerate(["部分成立","证据不足","支持","待复核"], 1):
            title = f"sample{n}"
            self.db.add(m.ScanFinding(scan_task_id=first.id, source="ai", title=title,
                                      file_path="sample", line_number=n, severity="MEDIUM"))
            reviews.append(dict(file="sample", line=n, title=title, status=state, confidence="中",
                                anchors=[{"matched": True}], adjudicated_claims=[{"outcome":"支持"}]))
        first.summary = json.dumps({"audit_completion":{"finding_reviews":reviews}})
        self.db.commit()
        ledger.reconcile_vulnerabilities(self.db, first.id, 1)
        second = m.ScanTask(project_id=1, branch="main", scan_type="sast", scan_mode="full",
                            skill_used="test", status="completed", ai_scan_succeeded=True)
        self.db.add(second)
        self.db.flush()
        self.db.add(m.ScanFinding(scan_task_id=second.id, source="ai", title="sample1",
                                  file_path="sample", line_number=1, severity="MEDIUM"))
        self.db.commit()
        result = ledger.reconcile_vulnerabilities(self.db, second.id, 1)
        rows = {v.title:v for v in self.db.query(m.ProjectVulnerability).all()}
        self.assertEqual(rows["sample1"].last_seen_scan_id, second.id)
        self.assertEqual(rows["sample2"].status, "open")
        self.assertEqual(rows["sample4"].status, "open")
        self.assertEqual(rows["sample3"].status, "fixed")
        self.assertEqual((result.fixed_count,result.open_total), (1,3))

    def test_scan_history_separates_scope_and_respects_cutoff(self):
        from datetime import datetime
        from backend.services.scan_history import scan_history
        def add(sid, fingerprint, severity="MEDIUM", digest="a", failed=0, **overrides):
            inv = dict(digest=digest*64, listed=1, read=1, failed=failed, directory_errors=0)
            review = dict(title=str(sid), file="fixture", line=1, status="部分成立")
            args = dict(id=sid, project_id=1, branch="main", scan_type="sast", scan_mode="full",
                        status="completed", completed_at=datetime(2026,1,sid), ai_scan_succeeded=True,
                        summary=json.dumps(dict(source_languages=dict(workspace_inventory=inv),
                                                audit_completion=dict(finding_reviews=[review]))))
            task = m.ScanTask(**{**args, **overrides})
            self.db.add(task)
            self.db.add(m.ScanFinding(scan_task_id=sid, title=str(sid), file_path="fixture",
                                      line_number=1, source="ai", fingerprint=fingerprint, severity=severity))
            self.db.flush()
            return task
        first = add(1, "one", "HIGH")
        add(2, "wrong-branch", branch="other")
        add(3, "failed", failed=1)
        add(4, "other-digest", digest="b")
        add(5, "not-full", scan_mode="diff")
        add(6, "other", scan_type="sca")
        add(7, "two")
        current = add(8, "one")
        add(9, "future")
        self.assertIsNone(scan_history(self.db, first))
        result = scan_history(self.db, current)
        self.assertEqual(result["runs"], [1,7,8])
        self.assertEqual([(x["count"], x["current"], x["disputed"], x["verdict"])
                          for x in result["records"]], [(2,True,True,"待复核"),(1,False,False,"待复核")])
        self.assertEqual(scan_history(self.db, current),result)
        self.assertEqual(len(current.findings),1)

    def test_risk_rollup_identity_and_explanations(self):
        from backend.services.risk_rollup import canonical, overview, describe, ledger_query
        for id_,branch in [(1,"main"),(2,"main"),(3,"other")]:
            reviews=[dict(title="sample", file="fixture", line=1, status="部分成立",
                          adjudicated_claims=[{"outcome":"证据不足","reason":"缺少运行记录"},
                                             {"outcome":"支持","claim":"已保存片段"}])]
            task=m.ScanTask(id=id_,project_id=1,scan_type="sast",scan_mode="full",
                            branch=branch,status="completed",ai_scan_succeeded=True,
                            summary=json.dumps({"audit_completion":{"finding_reviews":reviews}}))
            self.db.add(task)
            self.db.add(m.ScanFinding(scan_task_id=id_,source="ai",file_path="fixture",line_number=1,
                                      fingerprint="repeat",title="sample",severity="HIGH"))
            self.db.commit()
            ledger.reconcile_vulnerabilities(self.db,id_,1)
        rows=canonical(self.db.query(m.ProjectVulnerability).all())
        self.assertEqual(len(rows),2)
        self.assertEqual(ledger_query(self.db.query(m.ProjectVulnerability)).count(),2)
        notes=describe(self.db,rows)
        for item in notes.values():
            self.assertEqual(item["review_note"]["缺少证据"],"缺少运行记录")
            self.assertEqual(item["review_note"]["已有依据"],"已保存片段")
        data,_=overview(self.db,[1])
        self.assertEqual((data["total_open"],data["risk_counts"]["待复核"],data["risk_counts"]["重复发现"]),(2,2,1))
        rows[0].is_fp=True
        self.db.commit()
        data,_=overview(self.db,[1])
        self.assertEqual((data["risk_counts"]["已排除"],data["total_open"]),(1,1))
        self.assertEqual(overview(self.db,[])[0]["total_open"],0)

    def fixture(self, mode="sca"):
        task = m.ScanTask(project_id=1, branch="main", scan_mode=mode, status="running",
                          skill_used="sca", scan_type="sca")
        self.db.add(task)
        self.db.flush()
        snapshot = m.ProjectSBOM(project_id=1, scan_task_id=task.id, total_components=1)
        snapshot.components.append(m.SBOMComponent(name="alpha", version="1", purl="pkg:pypi/alpha@1"))
        self.db.add(snapshot)
        self.db.commit()
        return task, snapshot

    def lane(self, inputs, mode="sca", *, missing=False, denoise=False, extra=()):
        task, snapshot = self.fixture(mode)
        if extra:
            snapshot.components.extend(extra)
            snapshot.total_components = len(snapshot.components)
            self.db.commit()

        async def match(db, sbom_id, **kwargs):
            if isinstance(inputs, dict):
                return inputs
            return sbom.ingest_grype_findings_into_sbom(db, sbom_id, inputs)

        with (patch.object(sbom, "generate_and_store_sbom", return_value=None if missing else snapshot),
              patch.object(sbom, "run_grype_on_sbom", side_effect=match),
              patch("backend.services.sca_denoise.run_sca_denoise_and_propagate",
                    return_value={"failed": True, "error": "fixture"})):
            rows, summary, task.status = worker._run_sca_lane(
                self.db, task, None, "/tmp", denoise, dedicated=mode == "sca",
            )
        summary.update(worker._finding_summary(rows))
        task.summary = json.dumps(summary)
        self.db.commit()
        return task, snapshot, summary

    def report(self, kind, resource):
        target = reports.resolve_report_target(self.db, None, kind, resource.id, None, None)
        return target, reports._sbom_payload(self.db, target)

    def test_batch_contract_and_rollback(self):
        from backend.services import sca_denoise as d
        a = dict(index=0, priority="P0", reason="first")
        b = dict(index=1, priority="P1", reason="second")
        self.assertEqual(d._validated_decisions([b, a], 2)[0], ("P0", "first"))
        for bad in ([a], [a, a], [a, b, b], [a, dict(b, index=True)], [a, dict(b, index=2)],
                    [a, dict(b, reason=" ")], [a, dict(b, priority="P4")], [a, {"index": 1}]):
            with self.assertRaises(ValueError):
                d._validated_decisions(bad, 2)
        self.assertEqual(d._parse_ai_response("failed " + json.dumps([a, b])), [])
        task, snap, _ = self.lane([sample("HIGH"), sample("HIGH", identifier="TEST-002")])
        rows = self.db.query(m.SCAVulnerability).filter_by(sbom_id=snap.id).all()
        self.assertEqual(len(rows), 2)
        for row in rows:
            row.ai_priority = "P3"
        self.db.commit()
        with patch.object(d, "denoise_sca_batch", return_value=[a, a]):
            result = d.run_sca_denoise_and_propagate(self.db, task, snap.id)
        self.assertTrue(result["failed"])
        self.assertEqual(result["updated"], 0)
        self.assertEqual([row.ai_priority for row in rows], ["P3", "P3"])

    def test_graph_snapshot_risk_and_duplicate_nodes(self):
        with patch.object(sbom_api, "_require_grc_sbom_read"):
            _, old = self.fixture()
            self.db.add(m.DependencyEdge(sbom_id=old.id, child_id=old.components[0].id))
            self.db.commit()
            task, snap = self.fixture()
            task.status = "completed_partial"
            task.grype_scan_succeeded = False
            self.db.commit()
            def graph():
                return asyncio.run(sbom_api.get_dependency_graph(1, "main", self.db, None))
            first = graph()
            self.assertEqual(first["sbom_id"], snap.id)
            self.assertEqual(first["stats"]["unknown"], 1)
            self.assertEqual(first["stats"]["safe"], 0)
            snap.components.append(m.SBOMComponent(name="alpha", version="1", purl="pkg:pypi/alpha@1"))
            self.db.flush()
            for component, level in zip(snap.components, ("HIGH", "CRITICAL")):
                self.db.add(m.SCAVulnerability(sbom_id=snap.id, sbom_component_id=component.id,
                    severity=level, ai_priority="P3", cve_id="TEST-001"))
            self.db.commit()
            data = graph()
            self.assertEqual(data["stats"]["total"], 1)
            self.assertEqual(data["stats"]["p0"], 1)
            node = data["nodes"][1]
            self.assertEqual((node["severity"], node["ai_priority"], node["cve_count"]), ("critical", "P3", 1))

    def test_sast_missing_anchor_limits_confidence(self):
        from backend.services.sast_evidence import adjudicate
        lines = [dict(file="demo.py", line=i, matched=True) for i in (1, 2)]
        review = {"anchors": lines + [{"matched": False}]}
        candidate = dict(claims=["title"], anchors=lines, source_context=lines)
        result = dict(counterevidence="limited", arguments=[
            dict(claim_id=0, refs=[0, 1], outcome="支持", reason="fixture")])
        self.assertIsNone(adjudicate(review, candidate, result))
        self.assertEqual(review["confidence"], "中")

    def test_report_false_positive_is_retained_but_not_counted_as_risk(self):
        task, _ = self.fixture("full")
        task.scan_type = "sast"
        task.status = "completed"
        for i, status in enumerate(("false_positive", "open", "open", "fixed")):
            self.db.add(m.ScanFinding(scan_task_id=task.id, source="ai", title=str(i), severity="HIGH",
                                      is_fp=i == 1, status=status))
        self.db.commit()
        target = reports.resolve_report_target(self.db, None, "scan", task.id, None, None)
        data = reports._scan_payload(self.db, target)
        self.assertEqual(len(data["findings"]), 3)
        self.assertEqual(data["summary"]["已标误报"], 2)
        self.assertEqual(data["summary"]["未标误报的 Critical/High"], "0/1")

    def test_native_report_page_scope_and_consistency(self):
        from backend.api import pentest_reports as api
        from fastapi import HTTPException
        from uuid import UUID
        project, conversation = (str(UUID(int=i)) for i in (1, 2))
        req = api.ExportRequest(project_id=project, conversation_id=conversation, title="test", format="md")
        rows = [dict(project_id=project, conversation_id=conversation, id=str(UUID(int=i+3)),
                     status="open", title="test", evidence="private-marker") for i in range(51)]

        async def page(token, path, params):
            self.assertEqual(params["project_id"], project)
            self.assertEqual(params["conversation_id"], conversation)
            offset = params["offset"]
            return {"total": len(rows), "vulnerabilities": rows[offset:offset+50]}

        with patch.object(api, "read_native", side_effect=page):
            records = asyncio.run(api._native_findings("fixture", req))
            self.assertEqual(len(records), 51)
            self.assertNotIn("private-marker", str(records))
            for field, value, code in (("project_id", conversation, 502), ("conversation_id", project, 502),
                                       ("id", rows[0]["id"], 409)):
                with patch.dict(rows[-1], {field: value}), self.assertRaises(HTTPException) as exc:
                    asyncio.run(api._native_findings("fixture", req))
                self.assertEqual(exc.exception.status_code, code)

    def test_pentest_saved_states_all_exports(self):
        from backend.api.pentest_reports import _status_properties
        from backend.services.pentest_report import PentestReport, render_pentest_report
        from io import BytesIO
        from zipfile import ZipFile
        statuses = ("open", "confirmed", "false_positive", "fixed", "ignored", "", "unexpected")
        rows = tuple((str(i), "fixture", "high", s, "", "") for i, s in enumerate(statuses))
        properties = _status_properties(rows)
        self.assertEqual(dict(properties)["状态未知"], "2")
        self.assertEqual(dict(properties)["原生标记已确认"], "1")
        self.assertEqual(sum(int(v) for _, v in properties), len(rows))
        report = PentestReport("砺安", properties, rows)
        for kind in ("md", "docx", "xlsx"):
            raw = render_pentest_report(report, kind)
            if kind != "md":
                with ZipFile(BytesIO(raw)) as z:
                    raw = b"".join(z.read(path) for path in z.namelist() if path.endswith(".xml"))
            self.assertIn("已标误报", raw.decode())

    def test_transient_review_failure_retries_without_changing_verdict(self):
        from backend.services.sast_evidence import independent_review
        from unittest.mock import AsyncMock
        review = dict(title="draft", status="待复核", defense_analysis="", anchors=[{"matched": True}])
        result = {"id": 0, "counterevidence": "no context", "arguments": [
            dict(claim_id=0, outcome="证据不足", refs=[], reason="unknown")]}
        success = dict(returncode=0, stdout=json.dumps(dict(type="result", subtype="success",
                       is_error=False, structured_output={"reviews": [result]})))
        cli = AsyncMock(side_effect=[dict(returncode=1, hit_max_turns=True), success])
        asyncio.run(independent_review([review], cli, None))
        self.assertEqual([c.args[2] for c in cli.await_args_list], ["3", "5"])
        self.assertEqual(review["status"], "证据不足")
        cli = AsyncMock(return_value=dict(returncode=1, stderr="API Error: 401"))
        review = dict(title="draft", status="待复核", defense_analysis="", anchors=[{"matched": True}])
        asyncio.run(independent_review([review], cli, None))
        self.assertEqual(cli.await_count, 1)
        self.assertEqual(review["status"], "待复核")

    def test_report_keeps_review_and_scope_by_location(self):
        task, _ = self.fixture("full")
        task.scan_type = "sast"
        task.status = "completed"
        review = dict(file="one.py", line=1, title="example", status="部分成立", confidence="低", counterevidence="未证明外部入口")
        review["blue_arguments"] = [dict(outcome="反证成立", claim="已导出", reason="仅包内可见", refs=[]),
                                    dict(outcome="支持", claim="写入日志", reason="直接调用", refs=[])]
        task.summary = json.dumps(dict(audit_completion=dict(finding_reviews=[review]),
            source_languages=dict(rules=dict(limited_language_rules=["csharp", "php"]))))
        worker._persist_scan_finding_dicts(self.db, task, [
            dict(source="ai", title="example", file_path=n, line_number=1, description="original",
                 severity="HIGH") for n in ("one.py", "two.py")], None)
        self.db.commit()
        target = reports.resolve_report_target(self.db, None, "scan", task.id, None, None)
        data = reports._scan_payload(self.db, target)
        self.assertIn("php", data["summary"]["仅日志隐私专项"])
        self.assertIn("未证明外部入口", str(data["findings"][0]))
        self.assertNotIn("未证明外部入口", str(data["findings"][1]))
        html = render_html_report(data)
        for text in ("尚未标记，请结合复核意见判断", "影响尚未完全证实", "被反驳的判断", "仅包内可见", "有证据支持的判断", "写入日志"):
            self.assertIn(text, html)

    def test_reviewed_revision_reuses_provisional_row(self):
        first = dict(source="ai", file_path="sample.txt", line_number=1, title="draft",
                     cwe_id="CWE-78", severity="CRITICAL", vulnerable_code="same excerpt")
        final = dict(first, title="revised", cwe_id="CWE-88", severity="HIGH")
        review = dict(file="sample.txt", line=1, title="revised")
        for protected, both, different in [(False, False, False), (True, False, False),
                                           (False, True, False), (False, False, True)]:
            task, _ = self.fixture("full")
            save = worker._persist_scan_finding_dicts
            save(self.db, task, [first], None)
            self.db.commit()
            row = self.db.query(m.ScanFinding).filter_by(scan_task_id=task.id).one()
            if protected:
                row.is_fp = True
                self.db.commit()
            reviews = [review, dict(review, title="draft")] if both else [review]
            revised = dict(final, vulnerable_code="different") if different else final.copy()
            rows = save(self.db, task, [first, revised], None, reviews=reviews)
            self.db.commit()
            if protected or both or different:
                self.assertEqual(len(rows), 2)
                self.assertEqual(row.title, "draft")
            else:
                self.assertEqual(len(rows), 1)
                self.assertEqual((row.title, row.severity), ("revised", "HIGH"))
                self.assertEqual(json.loads(row.raw_json)["liansec_previous_revision"]["title"], "draft")

    def test_timeout_splits_only_pending_with_bounded_retry(self):
        from backend.services.sast_evidence import independent_review
        calls = []
        async def model(prompt, *_args, **_kwargs):
            packet = json.loads(prompt.split("材料：")[-1])
            calls.append([entry["id"] for entry in packet])
            if len(calls) == 1 or calls[-1] == [1]:
                raise asyncio.TimeoutError()
            rows = [{"id": item["id"], "counterevidence": "fixture", "arguments": [
                dict(claim_id=c["claim_id"], refs=[], reason="fixture", outcome="证据不足")
                for c in item["claims"]]} for item in packet]
            return dict(returncode=0, stdout=json.dumps(dict(type="result", subtype="success",
                        is_error=False, structured_output={"reviews": rows})))
        reviews = [dict(title=str(i), anchors=[{"matched": True}], status="待复核",
                        defense_analysis="", red_claims=["fixture"] * 5) for i in range(4)]
        asyncio.run(independent_review(reviews, model, None))
        self.assertEqual(calls, [[0, 1], [2, 3], [0], [1]])
        self.assertEqual([r["status"] for r in reviews], ["证据不足", "待复核", "证据不足", "证据不足"])
        self.assertIn("超时", reviews[1]["reason"])
        asyncio.run(independent_review([dict(reviews[1])], model, 0))
        self.assertEqual(len(calls), 4)

    def test_reviewed_constraint_is_scoped(self):
        from backend.services.inventory_evidence import before_reviewed_start
        advisory = "GHSA-f23m-r3pf-42rh"
        def check(version, package="lodash", constraint="<=4.17.23 (semantic)"):
            url = f"pkg:npm/{package}@{version}"
            raw = {"artifact": {"purl": url, "version": version},
                   "matchDetails": [{"found": {"vulnerabilityID": advisory,
                                               "versionConstraint": constraint}}]}
            return before_reviewed_start(m.SBOMComponent(purl=url, version=version),
                                         advisory, "CVE-2026-2950", raw)
        self.assertTrue(check("4.17.22"))
        self.assertFalse(check("4.17.23"))
        self.assertFalse(check("4.17.15", "lodash.unset"))
        self.assertFalse(check("4.17.15", constraint="<4.18.0"))
        self.assertFalse(check("4.17.23-beta.1"))

    def test_manifest_projection_keeps_raw_references_and_distinct_versions(self):
        from pathlib import Path
        from backend.services.inventory_evidence import declaration_edges
        task, _ = self.fixture()
        rows = [{"bom-ref": str(i), "purl": "pkg:maven/g/a@" + v, "name": "a", "version": v}
                for i, v in enumerate(("1", "1", "2"))]
        rows.append({"name": "my-lib", "version": "1", "purl": "pkg:pypi/my-lib@1"})
        snap = sbom.store_sbom(self.db, 1, {"components": rows}, scan_task_id=task.id)
        self.assertEqual(snap.total_components, 3)
        self.assertEqual(len(json.loads(snap.raw_sbom)["components"]), 4)
        with TemporaryDirectory() as tmp, patch("backend.services.inventory_evidence._setting_int", return_value=1):
            (Path(tmp) / "requirements.txt").write_text("My_Lib==1\nignored>=2")
            (Path(tmp) / "pom.xml").write_text(
                "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>"
                "<version>1</version></dependency></dependencies></project>")
            self.assertEqual({e.child_purl for e in declaration_edges(tmp, rows)},
                             {"pkg:maven/g/a@1", "pkg:pypi/my-lib@1"})

    def test_pending_nuget_is_separate_in_html(self):
        task, snap = self.fixture()
        task.status = "completed_partial"
        comp = m.SBOMComponent(name="alpha", version="1", purl="pkg:nuget/alpha@1",
                               is_direct=True, version_is_dynamic=True, version_source="csproj")
        snap.components.append(comp)
        self.db.commit()
        row = sample(ecosystem="nuget")
        result = sbom.ingest_grype_findings_into_sbom(self.db, snap.id, [row, row])
        self.assertEqual(result["total"], 0)
        _, report = self.report("sbom", snap)
        self.assertEqual(len(report["tables"][1]["rows"]), 1)
        self.assertIn("待确认的 NuGet 声明", render_html_report(report))
        self.assertEqual(sbom.direct_version_gaps(self.db, snap.id), 1)
        comp.version_is_dynamic = False
        comp.version_source = "packages.lock.json"
        self.db.commit()
        self.assertEqual(sbom.ingest_grype_findings_into_sbom(self.db, snap.id, [row])["total"], 1)
        self.assertEqual(len(self.report("sbom", snap)[1]["tables"]), 1)

    def test_nuget_lock_distinguishes_direct_and_transitive(self):
        from pathlib import Path
        from backend.services.inventory_evidence import locked_nuget_edges
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "packages.lock.json").write_text(json.dumps({"dependencies": {"net8.0": {
                "Example": {"type": "Direct", "requested": "[1.0.0, )", "resolved": "1.2.3"},
                "Helper": {"type": "Transitive", "resolved": "1.4.2"},
            }}}))
            edge, = locked_nuget_edges(root)
            self.assertEqual(edge.child_purl, "pkg:nuget/Example@1.2.3")
            self.assertFalse(edge.child_version_is_dynamic)

    def test_npm_repeat_attribution(self):
        _, snap = self.fixture()
        for direct in (False, True, True):
            snap.components.append(m.SBOMComponent(name="alpha", version="1", type="library",
                                   purl="pkg:npm/alpha@1", is_direct=direct))
        self.db.commit()
        owner = min(c.id for c in snap.components if c.is_direct)
        rows = [sample(ecosystem="npm"), sample(ecosystem="npm", severity="HIGH"),
                sample(ecosystem="npm", identifier="TEST-002")]
        for order in (rows, rows[::-1]):
            result = sbom.ingest_grype_findings_into_sbom(self.db, snap.id, order)
            self.assertEqual((result["total"], result["unresolved"]), (2, 0))
            self.assertEqual(len(snap.components), 4)  # includes unrelated PyPI fixture
            records = self.db.query(m.SCAVulnerability).filter_by(sbom_id=snap.id).all()
            self.assertEqual({v.sbom_component_id for v in records}, {owner})
            self.assertEqual(sum(c.vuln_count for c in snap.components), 2)
            diag = json.loads(snap.sca_diagnostics)["grype_ingest"]
            self.assertEqual((diag["npm_repeat_matches"], diag["skipped_duplicate"]), (3, 1))

    def test_npm_repeat_requires_equal_identity(self):
        _, snap = self.fixture()
        for _ in range(2):
            snap.components.append(m.SBOMComponent(name="@team/alpha", version="1", type="library",
                                   purl="pkg:npm/%40team/alpha@1"))
        self.db.commit()
        def result(name="@team/alpha", purl="pkg:npm/%40team/alpha@1", version="1"):
            row = sample(ecosystem="npm")
            row["raw_json"] = json.dumps({"artifact":dict(name=name,purl=purl,version=version)})
            return sbom.ingest_grype_findings_into_sbom(self.db, snap.id, [row])["unresolved"]
        self.assertEqual(result(), 0)
        self.assertEqual(result(name="other"), 1)
        self.assertEqual(result(version="2"), 1)
        self.assertEqual(result(purl=""), 1)
        self.assertEqual(result(purl="pkg:npm/%40team/alpha@1?other=1"), 1)
        self.assertEqual(result(purl="pkg:nuget/alpha@1"), 1)
        for key,value in [("is_internal", True), ("type", "application"), ("version_is_dynamic", True)]:
            component = next(c for c in snap.components if c.name == "@team/alpha")
            previous = getattr(component, key)
            setattr(component,key,value)
            self.assertEqual(result(), 1)
            setattr(component,key,previous)
            self.db.commit()

    def test_same_maven_coordinate_two_sources(self):
        _, snap = self.fixture()
        purl = "pkg:maven/example/alpha@1"
        for _ in range(2):
            snap.components.append(m.SBOMComponent(name="alpha", version="1", purl=purl))
        self.db.commit()
        row = sample(ecosystem="maven/example")
        result = sbom.ingest_grype_findings_into_sbom(self.db, snap.id, [
            row, row, sample(ecosystem="maven/another"), sample(ecosystem="maven/example", version="2"),
        ])
        self.assertEqual((result["total"], result["unresolved"]), (1, 2))
        self.assertEqual(len(snap.components), 3)

    def test_go_selection_per_graph(self):
        from backend.services.dependency_parser import parse_go_mod_graph
        graph = """root a@v1.0.0
root b@v1.10.0
a@v1.0.0 b@v1.9.0
a@v1.0.0 c@v1.0.0-rc.2
b@v1.10.0 c@v1.0.0-rc.10
b@v1.9.0 c@v1.0.0-rc.1
root go@1.20"""
        edges = parse_go_mod_graph(graph, {"a", "b"})
        self.assertEqual({e.child_purl for e in edges}, {
            "pkg:golang/a@v1.0.0", "pkg:golang/b@v1.10.0", "pkg:golang/c@v1.0.0-rc.10",
        })
        self.assertEqual(len([e for e in edges if e.parent_purl is None]), 2)
        self.assertEqual(parse_go_mod_graph("root b@v1.9.0", {"b"})[0].child_purl,
                         "pkg:golang/b@v1.9.0")

    def test_nested_manifest_inventory(self):
        from pathlib import Path
        from backend.services import dependency_parser as parser
        with TemporaryDirectory() as tmp, patch.object(parser, "_setting_int", return_value=1), \
                patch.object(parser, "_extract_node_tree", return_value=[]):
            folder = Path(tmp) / "sub"
            folder.mkdir()
            (folder / "package.json").write_text('{"dependencies":{"@x/a":"1.2.3","b":"^1.0.0"}}')
            (folder / "composer.json").write_text('{"require":{"x/a":"2.3.4","php":"8.2.0"}}')
            (folder / "x.csproj").write_text(
                '<Project xmlns="urn:example"><ItemGroup><PackageReference Include="Name">'
                '<Version>[1.0.0]</Version></PackageReference></ItemGroup></Project>')
            def inventory():
                return {x.child_purl for x in parser._additional_manifest_edges(tmp, []) +
                        parser._extract_node_tree_with_diagnostics(tmp, [])}
            self.assertEqual(inventory(), {"pkg:npm/%40x/a@1.2.3", "pkg:composer/x/a@2.3.4",
                                           "pkg:nuget/Name@1.0.0"})
            (folder / "x.csproj").write_text(
                '<Project><ItemGroup><PackageReference Include="Name" Version="1.0.0"/>'
                '</ItemGroup></Project>')
            nuget = next(e for e in parser._additional_manifest_edges(tmp, [])
                         if e.child_purl.startswith("pkg:nuget/"))
            self.assertTrue(nuget.child_version_is_dynamic)
            for name in ("composer.lock", "packages.lock.json", "yarn.lock"):
                (folder / name).touch()
            self.assertFalse(inventory())

    def test_unresolved_never_closes_history(self):
        self.lane([sample()])
        original = self.db.query(m.ProjectVulnerability).one()
        for bad in (sample(identifier=""), sample(version="9"), sample(ecosystem="npm")):
            task, snapshot, summary = self.lane([bad])
            self.assertEqual(task.status, "completed_partial")
            self.assertFalse(task.grype_scan_succeeded)
            self.assertEqual((summary["sca_unresolved"], summary["total"]), (1, 0))
            self.assertEqual(original.status, "open")
            # Independent safeguard even for callers with a stale success flag.
            task.grype_scan_succeeded = True
            ledger.reconcile_sca_vulnerabilities(self.db, task.id, 1, snapshot.id)
            self.assertEqual(original.status, "open")
        self.lane([], "diff")
        self.assertEqual(original.status, "open")
        self.lane([])
        self.assertEqual(original.status, "fixed")

    def test_incomplete_direct_versions_never_authorize_clean_report(self):
        self.lane([sample()])
        original = self.db.query(m.ProjectVulnerability).one()
        extra = [
            m.SBOMComponent(name="pom.xml", type="file", version=""),
            m.SBOMComponent(name="cover", is_direct=True, version="", purl="pkg:maven/invalid.liansec/cover"),
            m.SBOMComponent(name="label", is_direct=True, version="unknown"),
            m.SBOMComponent(name="ink", is_direct=True, version="", purl="pkg:maven/invalid.liansec/ink@2.4"),
        ]
        task, snapshot, summary = self.lane([], extra=extra)
        self.assertEqual(task.status, "completed_partial")
        self.assertEqual(summary["sca_version_gaps"], 2)
        self.assertFalse(task.grype_scan_succeeded)
        self.assertEqual(original.status, "open")
        task.status, task.grype_scan_succeeded, task.summary = "completed", True, "{}"
        self.db.commit()
        ledger.reconcile_sca_vulnerabilities(self.db, task.id, 1, snapshot.id)
        self.assertEqual(original.status, "open")
        self.assertEqual(sbom.sbom_status(self.db, snapshot)[::2], ("completed_partial", "未确认"))
        with patch("backend.api.scans.grc_accessible_project_ids", return_value={1}):
            latest = latest_project_reports(1, db=self.db, principal=None)[0]
            self.assertEqual(latest["status"], "completed_partial")
            self.assertIn("2 个直接依赖", latest["matching_status"])
            self.assertEqual(task.status, "completed")
        for kind, obj in (("scan", task), ("sbom", snapshot)):
            _, payload = self.report(kind, obj)
            self.assertIn("2 个直接依赖", payload["summary"]["漏洞匹配"])

    def test_version_gap_preserves_observations_and_file_only_is_not_a_gap(self):
        _, failed, _ = self.lane({"error": "fixture"}, extra=[
            m.SBOMComponent(name="cover", is_direct=True, version="")])
        self.assertIn("匹配失败", sbom.sbom_status(self.db, failed)[1])
        task, snapshot, summary = self.lane([sample()], "full", extra=[
            m.SBOMComponent(name="paper", is_direct=True, version="1.+", version_is_dynamic=True)])
        self.assertEqual((task.status, summary["total"]), ("completed_partial", 1))
        self.assertEqual(sbom.sbom_status(self.db, snapshot)[2], 1)
        task, snapshot, _ = self.lane([], extra=[
            m.SBOMComponent(name="pom.xml", is_direct=True, type="file", version="")])
        self.assertEqual(sbom.sbom_status(self.db, snapshot), ("completed", "已完成", 0))

    def test_conflicting_version_evidence_preserves_history(self):
        self.lane([sample()])
        original = self.db.query(m.ProjectVulnerability).one()
        for bad in (dict(sample(), package_version="2"),
                    sample(version=""), sample(version="unknown")):
            task, _, summary = self.lane([bad])
            self.assertEqual((task.status, summary["sca_unresolved"], summary["total"]),
                             ("completed_partial", 1, 0))
            self.assertEqual(original.status, "open")

    def test_inventory_version_must_agree_with_purl(self):
        _, snapshot = self.fixture()
        component = snapshot.components[0]
        component.purl = "pkg:pypi/alpha@2"
        self.db.commit()
        sbom.ingest_grype_findings_into_sbom(self.db, snapshot.id, [sample()])
        self.assertEqual(self.db.query(m.SCAVulnerability).count(), 0)
        component.version = ""
        self.db.commit()
        sbom.ingest_grype_findings_into_sbom(self.db, snapshot.id, [sample(version="2")])
        self.assertEqual(self.db.query(m.SCAVulnerability).count(), 1)

    def test_refutation_precedes_partial_support(self):
        from backend.services.sast_evidence import adjudicate
        cases = [
            (["反证成立", "支持"], "反证成立"),
            (["支持", "支持", "反证成立"], "反证成立"),
            (["证据不足", "支持"], "部分成立"),
            (["支持", "支持", "证据不足"], "部分成立"),
        ]
        for outcomes, expected in cases:
            review = {}
            candidate = {"claims": [str(i) for i in range(len(outcomes))],
                         "source_context": [{"file": "fixture.py", "line": 1}]}
            row = {"counterevidence": "fixture", "arguments": [
                {"claim_id": i, "refs": [0], "outcome": outcome, "reason": "fixture"}
                for i, outcome in enumerate(outcomes)]}
            self.assertIsNone(adjudicate(review, candidate, row))
            self.assertEqual(review["status"], expected)
            self.assertEqual([v["outcome"] for v in review["blue_arguments"]], outcomes)
            if expected == "反证成立":
                self.assertEqual(review["adjudicated_claims"][0]["outcome"], expected)

    def test_partial_keeps_valid_rows(self):
        task, snapshot, summary = self.lane([sample(), sample(version="9")], "full")
        self.assertEqual((task.status, summary["total"]), ("completed_partial", 1))
        for kind, obj in (("scan", task), ("sbom", snapshot)):
            target, report = self.report(kind, obj)
            self.assertEqual(target.status, "completed_partial")
            self.assertIn("部分完成", report["summary"]["漏洞匹配"])
            self.assertEqual(len(report["findings"]), 1)

    def test_matching_failure_distinct_from_zero(self):
        for mode in ("sca", "full"):
            task, snapshot, summary = self.lane({"error": "internal detail"}, mode)
            self.assertIsNone(summary["total_vulnerabilities"])
            for kind, obj in (("scan", task), ("sbom", snapshot)):
                target, report = self.report(kind, obj)
                self.assertEqual(target.status, "completed_partial")
                self.assertEqual(report["summary"]["漏洞数"], "结果不可用")
                html = render_html_report(report)
                self.assertIn("匹配失败", html)
                self.assertNotIn("internal detail", html)
            self.assertEqual(self.lane([], mode, missing=True)[0].status, "failed")
            success, _, _ = self.lane([], mode)
            _, report = self.report("scan", success)
            self.assertEqual(report["summary"]["漏洞数"], 0)

    def test_latest_inventory_does_not_reuse_an_earlier_positive(self):
        self.lane([sample()])
        for rows in ([], {"error": "fixture"}):
            task, snapshot, _ = self.lane(rows)
            stats = sbom.get_sca_stats(self.db, 1, "main")
            self.assertEqual(stats["sbom_id"], snapshot.id)
            self.assertEqual(stats["total_vulnerabilities"], 0)
            self.assertEqual(stats["matching_status"] == "已完成", not rows)

    def test_current_project_and_exports(self):
        self.lane([sample()])
        task, snapshot, _ = self.lane({"error": "fixture"})
        with patch("backend.api.scans.grc_accessible_project_ids", return_value={1}):
            latest = latest_project_reports(1, db=self.db, principal=None)[0]
            self.assertEqual(latest["report"]["id"], snapshot.id)
            self.assertIn("匹配失败", latest["matching_status"])
        with (patch.object(sbom_api, "get_user_project_ids", return_value={1}),
              patch.object(sbom_api, "_require_sca_entitlement")):
            response = asyncio.run(sbom_api.export_sca_report(1, "main", self.db, None))
            text = response.body.decode()
            self.assertIn("匹配失败", text)
            self.assertNotIn("No urgent upgrades", text)
            self.assertNotIn("TEST-001", text)
            csv = asyncio.run(sbom_api.export_sca_vulnerabilities(1, "main", self.db, None))
            self.assertIn("匹配失败", csv.body.decode())
            self.assertNotIn("TEST-001", csv.body.decode())

    def test_same_sbom_reset(self):
        task, snapshot, _ = self.lane([sample("HIGH")])
        component = snapshot.components[0]
        self.assertEqual(component.vuln_count, 1)
        sbom.ingest_grype_findings_into_sbom(self.db, snapshot.id, [])
        self.assertEqual((snapshot.total_vulnerabilities, component.vuln_count, component.highest_severity),
                         (0, 0, None))
        self.assertEqual(self.db.query(m.SCAVulnerability).count(), 0)

    def test_sca_rating_order_and_denoise_failure(self):
        for order in (["HIGH", "LOW"], ["LOW", "HIGH"]):
            task, snapshot, summary = self.lane([sample(v) for v in order])
            self.assertEqual((summary["high"], summary["total"], summary["severity_conflicts"]), (1, 1, 1))
            self.assertIn("评级有分歧", render_html_report(self.report("scan", task)[1]))
        pv = self.db.query(m.ProjectVulnerability).one()
        pv.severity = "MEDIUM"
        for mode in ("sca", "full"):
            task, _, summary = self.lane([sample("HIGH")], mode, denoise=True)
            self.assertTrue(summary["denoise_failed"])
            self.assertEqual(pv.severity, "MEDIUM")

    def test_distinct_packages_and_legacy_decision(self):
        original, _, _ = self.lane([sample()])
        prior = self.db.query(m.ProjectVulnerability).one()
        prior.status = "suppressed"
        prior.fingerprint = ledger.compute_sca_fingerprint("TEST-001", "alpha", "1")
        task, snapshot = self.fixture()
        snapshot.components.append(m.SBOMComponent(name="alpha", version="1", purl="pkg:npm/alpha@1"))
        self.db.commit()
        result = sbom.ingest_grype_findings_into_sbom(self.db, snapshot.id, [
            sample(), sample(ecosystem="npm"), {"package_name": "alpha", "cve_id": "TEST-002"},
        ])
        self.assertEqual((result["total"], result["unresolved"]), (2, 1))
        ledger.reconcile_sca_vulnerabilities(self.db, task.id, 1, snapshot.id)
        self.assertEqual(self.db.query(m.ProjectVulnerability).count(), 2)
        self.assertEqual((prior.status, prior.last_seen_scan_id), ("suppressed", task.id))
        self.assertEqual(prior.fingerprint, ledger.compute_sca_fingerprint(
            "TEST-001", "alpha", "1", "pkg:pypi/alpha@1"))

    def test_offline_scanner_finalization(self):
        from backend.services.scanner import run_ai_scan

        async def fake_audit(*args, **kwargs):
            items = [{**CANONICAL_FINDING_EXAMPLE, "location": "note.txt:1", "title": "Note",
                      "severity": severity} for severity in ("LOW", "HIGH")]
            kwargs["on_findings"](items[:1])
            return {"findings": items}

        with (TemporaryDirectory() as directory,
              patch("backend.core.ai_runtime.ai_state", return_value={"cli_ready": True}),
              patch("backend.services.autonomous_audit.run_autonomous_audit", side_effect=fake_audit)):
            result = asyncio.run(run_ai_scan(directory))
        self.assertEqual((result["summary"]["total"], result["summary"]["high"]), (1, 1))
        self.assertEqual(json.loads(result["findings"][0]["raw_json"])["liansec_severities"], ["HIGH", "LOW"])

    def test_empty_inventory_not_authoritative(self):
        self.lane([sample()])
        task, snapshot = self.fixture()
        snapshot.total_components = 0
        snapshot.components.clear()
        task.grype_scan_succeeded = True
        self.db.commit()
        ledger.reconcile_sca_vulnerabilities(self.db, task.id, 1, snapshot.id)
        self.assertEqual(self.db.query(m.ProjectVulnerability).one().status, "open")

    def test_streamed_ratings_and_report(self):
        for order in (["HIGH", "LOW"], ["LOW", "HIGH"], ["HIGH", "HIGH"]):
            task, _ = self.fixture("full")
            task.scan_type = "sast"
            records = [{**CANONICAL_FINDING_EXAMPLE, "title": "Note", "location": "a.txt:1",
                        "severity": v, "description": v} for v in order]
            for item in records:
                worker._persist_scan_finding_dicts(self.db, task, [normalize_finding(item)], None)
                self.db.commit()
            final = merge_scan_ratings(records)
            self.assertEqual(len(final), 1)
            rows = worker._persist_scan_finding_dicts(self.db, task, [normalize_finding(final[0])], None)
            summary = worker._finding_summary(rows)
            self.assertEqual((summary["total"], summary["high"]), (1, 1))
            self.assertEqual(summary["severity_conflicts"], int(len(set(order)) > 1))
            self.assertEqual(rows[0]["description"], "HIGH")
            task.status = "completed"
            target = reports.resolve_report_target(self.db, None, "scan", task.id, None, None)
            report = reports._scan_payload(self.db, target)
            self.assertEqual([r["severity"] for r in report["findings"]], ["HIGH"])
        task.scan_type = "container_iac"
        target = reports.resolve_report_target(self.db, None, "scan", task.id, None, None)
        self.assertIn("IaC", reports._scan_payload(self.db, target)["title"])

    def test_agent_empty_ledger_and_history(self):
        for kind in ("skill", "mcp", "plugin"):
            matrix = build_coverage_matrix(kind, "archive", "rules_only", {}, [], {
                "status": "completed", "runtime_coverage": {"invocation_ledger": {"detection_assertions": []}},
            }, rule_files_read=1)
            items = [r for r in matrix["items"] if r["group"] == "runtime" and r["status"] != "skipped"]
            self.assertTrue(items)
            self.assertTrue(all(r["status"] == "not_run" for r in items))
            old = [dict(r, status="clean") for r in items]
            self.assertTrue(coverage_summary({"items": old})["runtime_pending"])
            self.assertEqual(_runtime_counts(old)["covered"], 0)
            self.assertEqual(old[0]["status"], "clean")

    def test_agent_coverage_union_and_source_isolation(self):
        a, b = [dict(source="rule", title="Note", file_path="a", line_number=2, severity=level,
                     raw_json={"coverage_item_ids": ["A", other]}) for other, level in (("B", "low"), ("C", "high"))]
        for pair in ([a, b], [b, a]):
            merged = dedupe_findings(pair)
            self.assertEqual(merged[0]["raw_json"]["coverage_item_ids"], ["A", "B", "C"])
            self.assertEqual(merged[0]["severity"], "high")
        self.assertEqual(len(dedupe_findings([a, dict(a, source="sandbox"), dict(a, source="ai")])), 3)

    def test_legacy_requests(self):
        for settings, expected in (({}, (True, False)), ({"scan_type": "both"}, (True, True)),
                                   ({"scan_mode": "sca"}, (False, True)),
                                   ({"scan_type": "tool", "tool_types": ["grype"]}, (False, True))):
            normalized = _normalize_scan_request(settings)
            self.assertEqual((normalized["enable_sast"], normalized["enable_sca"]), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
