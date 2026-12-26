"""Offline regression tests for P1:
- P1-1: SAST Phase 0 security architecture profile & concurrent batching
- P1-2: Bidirectional SAST <-> SCA context fusion
- P1-3: Multi-language AST call-site extraction & advisory symbol cache
"""

import asyncio
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

APP_DIR = str(Path(__file__).resolve().parents[1] / "app")
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from backend.services.advisory_symbol_cache import (  # noqa: E402
    assess_callsite_reachability,
    enrich_advisory_symbols_with_ai,
    extract_symbols_from_advisory_text,
    resolve_advisory_symbols,
)
from backend.services.grype_intel import enforce_zero_fn_guardrail, extract_grype_intel  # noqa: E402
from backend.services.sast_arch_profile import (  # noqa: E402
    build_architecture_profile,
    format_architecture_profile_for_prompt,
)
from backend.services.sast_sca_fusion import (  # noqa: E402
    build_dependency_version_context,
    format_dependency_versions_for_sast,
    load_project_architecture_context,
)
from backend.services.sca_callsite_evidence import collect_callsite_evidence  # noqa: E402


class TestP1ArchitectureProfileAndConcurrentSAST(unittest.TestCase):
    def test_phase0_architecture_profile_extracts_security_facts_and_skips_env_and_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "SecurityConfig.java").write_text(
                "@EnableWebSecurity\n"
                "public class SecurityConfig {\n"
                "  SecurityFilterChain chain(HttpSecurity http) {\n"
                "    http.csrf(AbstractHttpConfigurer::disable).authorizeHttpRequests(a -> a.requestMatchers(\"/public/**\").permitAll());\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "JsonUtil.java").write_text(
                "ObjectMapper m = new ObjectMapper(); m.enableDefaultTyping();\n",
                encoding="utf-8",
            )
            (root / "application.yml").write_text(
                "spring:\n  h2:\n    console:\n      enabled: true\n"
                "management.endpoints.web.exposure.include: '*'\n",
                encoding="utf-8",
            )
            (root / "UserEntity.java").write_text(
                "public class UserEntity { private String password; private String idCard; }\n",
                encoding="utf-8",
            )
            # Must skip .env and tests/
            (root / ".env").write_text("DEBUG=True\nSECRET=top-secret\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_demo.py").write_text("pickle.loads(data)\n", encoding="utf-8")

            entries_report = {
                "items": [
                    {"file": "OrderController.java", "line": 10, "basis": "PostMapping", "group": "source"},
                    {"file": "UploadController.java", "line": 12, "basis": "multipart 请求分段 · @RequestPart", "group": "source"},
                ]
            }
            profile = build_architecture_profile(root, entries_report=entries_report)
            self.assertEqual(profile["status"], "complete")
            self.assertEqual(profile["exposure"]["surface"], "internet_facing_web_with_upload_or_ws")
            self.assertEqual(profile["exposure"]["http_entries"], 1)
            self.assertEqual(profile["exposure"]["upload_entries"], 1)

            auth_labels = {it["pattern"] for it in profile["auth_mechanisms"]}
            self.assertTrue(any("Spring Security" in p for p in auth_labels))
            self.assertTrue(any("CSRF" in p for p in auth_labels))

            parser_labels = {it["pattern"] for it in profile["serialization_and_parsers"]}
            self.assertTrue(any("enableDefaultTyping" in p for p in parser_labels))
            # tests/test_demo.py pickle.loads must NOT pollute production profile
            self.assertFalse(any("pickle" in p for p in parser_labels))

            flag_labels = {it["pattern"] for it in profile["config_flags"]}
            self.assertTrue(any("H2" in p for p in flag_labels))
            self.assertTrue(any("Actuator" in p for p in flag_labels))
            # .env DEBUG=True must NOT be read
            self.assertFalse(any("DEBUG=True" in p for p in flag_labels))

            self.assertTrue(any(e["file"] == "UserEntity.java" and "password" in e["fields"] for e in profile["sensitive_entities"]))

            prompt_text = format_architecture_profile_for_prompt(profile)
            self.assertIn("项目安全架构画像", prompt_text)
            self.assertIn("SecurityConfig.java", prompt_text)
            self.assertIn("enableDefaultTyping", prompt_text)

    def test_concurrent_source_batches_run_in_parallel_with_isolated_jsonl_and_shared_profile(self):
        from backend.services import scanner as s
        from backend.services.autonomous_audit import run_autonomous_audit

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "output").mkdir()
            (root / "SecurityConfig.java").write_text("@EnableWebSecurity\nclass SecurityConfig {}\n", encoding="utf-8")

            # Create 18 source files -> partitioned into 3 batches (MAX_SOURCE_BATCH_FILES=8)
            checks = []
            for i in range(1, 19):
                fname = f"svc_{i:02d}.py"
                (root / fname).write_text(f"def endpoint_{i}(x):\n    return eval(x)\n", encoding="utf-8")
                checks.append({"id": f"source-{i}", "kind": "entry", "file": fname, "line": 1, "basis": "Python @get"})

            in_flight = 0
            max_in_flight = 0
            seen_prompts = []

            async def fake_run_one_round(prompt, workspace_dir, max_turns, timeout, *, session_id=None, resume=False, evidence_only=False):
                nonlocal in_flight, max_in_flight
                if evidence_only:
                    # Independent review round
                    m = re.search(r"材料：(\[.*\])", prompt, re.S)
                    packet = json.loads(m.group(1))
                    reviews = [{
                        "id": item["id"],
                        "arguments": [{"claim_id": c["claim_id"], "outcome": "支持", "reason": "ok", "refs": [0]} for c in item["claims"]],
                        "counterevidence": "none",
                    } for item in packet]
                    return {"returncode": 0, "stdout": json.dumps({"type": "result", "subtype": "success", "is_error": False, "structured_output": {"reviews": reviews}}), "stderr": "", "hit_max_turns": False}

                seen_prompts.append(prompt)
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
                await asyncio.sleep(0.08)
                in_flight -= 1

                # Parse batch file target & check IDs from prompt
                bf = re.search(r"\./output/batches/batch-(\d+)\.jsonl", prompt)
                self.assertIsNotNone(bf, "Concurrent batch must receive isolated per-batch JSONL path")
                batch_no = int(bf.group(1))
                ids = re.findall(r'"id":\s*"(source-\d+)"', prompt)
                target_file = f"svc_{int(ids[0].split('-')[1]):02d}.py"
                finding = {
                    "title": f"批次 {batch_no} 代码注入",
                    "severity": "HIGH",
                    "location": f"{target_file}:2",
                    "file_path": target_file,
                    "line_start": 2,
                    "line_end": 2,
                    "description": "eval 执行用户输入",
                    "data_flow": "x -> eval",
                    "reachability": "direct",
                    "recommendation": "remove eval",
                    "fix_strategy": "safe parser",
                    "fix_code_example": {"language": "python", "before": "eval(x)", "after": "json.loads(x)", "notes": "safe"},
                    "cwe_ids": ["CWE-94"],
                    "vulnerable_code": "return eval(x)",
                    "source_anchors": [{"role": "effect", "file": target_file, "line": 2, "quote": "return eval(x)"}],
                }
                batch_jsonl = Path(workspace_dir) / "output" / "batches" / f"batch-{batch_no}.jsonl"
                batch_jsonl.write_text(json.dumps(finding, ensure_ascii=False) + "\n", encoding="utf-8")

                completion = {
                    "findings": [],
                    "audit_completion": {
                        "pending": [],
                        "limitations": [],
                        "candidate_decisions": [{"id": cid, "status": "confirmed", "reason": "checked"} for cid in ids],
                    },
                }
                return {"returncode": 0, "stdout": json.dumps(completion, ensure_ascii=False), "stderr": "", "hit_max_turns": False}

            dep_ctx = {"source": "current_sbom", "packages": [{"ecosystem": "pypi", "name": "fastapi", "version": "0.115.0", "locked": True}]}

            def fake_setting(key, default=""):
                if key == "sast_audit_concurrency":
                    return "4"
                if key == "sast_audit_per_call_seconds":
                    return "0"
                return default

            with patch.object(s, "_run_one_round", side_effect=fake_run_one_round), \
                 patch("backend.core.config.get_setting", side_effect=fake_setting):
                result = asyncio.run(run_autonomous_audit(
                    str(root),
                    scan_mode="full",
                    source_checks=checks,
                    dependency_versions=dep_ctx,
                ))

            # Proves true concurrency (3 batches ran concurrently, max_in_flight >= 2)
            self.assertGreaterEqual(max_in_flight, 2)
            self.assertEqual(len(seen_prompts), 3)
            # Every concurrent batch received Phase 0 architecture profile AND SCA dependency versions
            for p in seen_prompts:
                self.assertIn("项目安全架构画像", p)
                self.assertIn("SecurityConfig.java", p)
                self.assertIn("fastapi@0.115.0", p)
            # All 3 batch findings merged cleanly without file write collisions
            self.assertEqual(len(result["findings"]), 3)
            self.assertFalse(result["partial"])
            self.assertTrue(result["scan_meta"]["architecture_profile_used"])
            self.assertTrue(result["scan_meta"]["dependency_versions_used"])


class TestP1BidirectionalFusion(unittest.TestCase):
    def test_dependency_version_manifest_fallback_and_formatting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "package.json").write_text(
                json.dumps({"dependencies": {"express": "4.18.2", "jsonwebtoken": "^9.0.0", "left-pad": "1.0.0"}}),
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text("fastapi==0.111.0\npyyaml>=6.0\n", encoding="utf-8")
            dep_ctx = build_dependency_version_context(None, None, workspace_dir=root)
            self.assertEqual(dep_ctx["source"], "workspace_manifests")
            by_name = {p["name"]: p for p in dep_ctx["packages"]}
            self.assertIn("express", by_name)
            self.assertTrue(by_name["express"]["locked"])
            self.assertIn("jsonwebtoken", by_name)
            self.assertFalse(by_name["jsonwebtoken"]["locked"])
            self.assertIn("fastapi", by_name)
            self.assertTrue(by_name["fastapi"]["locked"])
            self.assertNotIn("left-pad", by_name)

            text = format_dependency_versions_for_sast(dep_ctx)
            self.assertIn("express@4.18.2", text)
            self.assertIn("jsonwebtoken@^9.0.0(未锁定)", text)

    def test_load_architecture_context_prefers_prior_sast_task_summary(self):
        try:
            from sqlalchemy import create_engine
            from sqlalchemy.orm import sessionmaker
            from backend.core.database import Base
            from backend.db import models as m
        except ImportError:
            self.skipTest("SQLAlchemy not installed in this Python runtime")

        engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(engine)
        db = sessionmaker(bind=engine)()
        try:
            proj = m.Project(name="fusion-demo", language="python")
            db.add(proj)
            db.flush()
            prior_profile = {
                "exposure": {"surface": "internet_facing_web_api", "http_entries": 12, "upload_entries": 1, "websocket_entries": 0, "message_entries": 0},
                "auth_mechanisms": [{"pattern": "FastAPI Depends 依赖注入鉴权", "files": ["auth.py"]}],
                "config_flags": [{"pattern": "Swagger / OpenAPI 文档配置", "files": ["main.py"]}],
            }
            t = m.ScanTask(
                project_id=proj.id, branch="main", scan_type="sast", scan_mode="full", status="completed",
                summary=json.dumps({"architecture_profile": prior_profile}),
            )
            db.add(t)
            db.commit()

            ctx = load_project_architecture_context(db, proj.id, "main")
            self.assertEqual(ctx["exposure_surface"], "internet_facing_web_api")
            self.assertEqual(ctx["http_entries"], 12)
            self.assertIn("FastAPI Depends 依赖注入鉴权", ctx["auth_mechanisms"])
            self.assertTrue(ctx["source"].startswith("prior_sast_task#"))
        finally:
            db.close()


class TestP1CallSiteAndAdvisorySymbolReachability(unittest.TestCase):
    def test_multilanguage_ast_callsites_without_vendor_wheelhouse_or_jars(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            # Python (PyYAML alias -> yaml)
            (root / "loader.py").write_text(
                "import yaml as y\n"
                "def parse_safe(s):\n"
                "    return y.safe_load(s)\n"
                "def parse_unsafe(s):\n"
                "    return y.load(s)\n",
                encoding="utf-8",
            )
            # JS (lodash template)
            (root / "render.js").write_text(
                "const _ = require('lodash');\n"
                "function render(tpl, data) {\n"
                "  return _.template(tpl)(data);\n"
                "}\n",
                encoding="utf-8",
            )
            # Java (ObjectMapper + StringSubstitutor without JARs)
            (root / "Demo.java").write_text(
                "import com.fasterxml.jackson.databind.ObjectMapper;\n"
                "import org.apache.commons.text.StringSubstitutor;\n"
                "public class Demo {\n"
                "  void run(String s) {\n"
                "    ObjectMapper mapper = new ObjectMapper();\n"
                "    mapper.enableDefaultTyping();\n"
                "    StringSubstitutor.createInterpolator().replace(s);\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            # Go (without vendor/)
            (root / "parse.go").write_text(
                "package main\n"
                'import gyaml "gopkg.in/yaml.v3"\n'
                "func f(b []byte) {\n"
                "    var out any\n"
                "    _ = gyaml.Unmarshal(b, &out)\n"
                "}\n",
                encoding="utf-8",
            )

            components = [
                {"name": "PyYAML", "purl": "pkg:pypi/pyyaml@5.3.1"},
                {"name": "lodash", "purl": "pkg:npm/lodash@4.17.20"},
                {"name": "jackson-databind", "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8"},
                {"name": "commons-text", "purl": "pkg:maven/org.apache.commons/commons-text@1.9"},
                {"name": "gopkg.in/yaml.v3", "purl": "pkg:golang/gopkg.in/yaml.v3@v3.0.0"},
            ]
            ev = collect_callsite_evidence(root, components)
            self.assertEqual(ev["status"], "analyzed")
            uses = ev["uses"]

            py_syms = {s["symbol"] for s in uses["pkg:pypi/pyyaml@5.3.1"]}
            self.assertIn("yaml.safe_load", py_syms)
            self.assertIn("yaml.load", py_syms)

            js_syms = {s["symbol"] for s in uses["pkg:npm/lodash@4.17.20"]}
            self.assertIn("lodash.template", js_syms)

            jack_syms = {s["symbol"] for s in uses["pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8"]}
            self.assertIn("com.fasterxml.jackson.databind.ObjectMapper#enableDefaultTyping", jack_syms)

            ct_syms = {s["symbol"] for s in uses["pkg:maven/org.apache.commons/commons-text@1.9"]}
            self.assertIn("org.apache.commons.text.StringSubstitutor#createInterpolator", ct_syms)

            go_syms = {s["symbol"] for s in uses["pkg:golang/gopkg.in/yaml.v3@v3.0.0"]}
            self.assertIn("gopkg.in/yaml.v3.Unmarshal", go_syms)

            # Match against curated advisory seeds
            ct_reach = assess_callsite_reachability(
                uses["pkg:maven/org.apache.commons/commons-text@1.9"],
                resolve_advisory_symbols("CVE-2022-42889", "commons-text"),
            )
            self.assertEqual(ct_reach["status"], "affected_symbol_called")

            # Safe alternative only check (only safe_load)
            safe_only = [s for s in uses["pkg:pypi/pyyaml@5.3.1"] if s["symbol"] == "yaml.safe_load"]
            py_safe_reach = assess_callsite_reachability(
                safe_only,
                resolve_advisory_symbols("CVE-2020-14343", "pyyaml"),
            )
            self.assertEqual(py_safe_reach["status"], "safe_alternative_only")

            # Guardrail allows conservative P2 downgrade for safe_alternative_only (non-KEV), clamps P3 -> P2
            p_p2, _, adj_p2 = enforce_zero_fn_guardrail(
                {
                    "severity": "CRITICAL",
                    "package": "pyyaml",
                    "result_scope": "生产依赖",
                    "intel": extract_grype_intel(None),
                    "source_evidence": {"purl": "pkg:pypi/pyyaml@5.3.1", "is_direct": True, "uses": safe_only, "callsite_reachability": py_safe_reach},
                },
                "P2",
                "仅调用 yaml.safe_load，保守降至 P2",
            )
            self.assertFalse(adj_p2)
            self.assertEqual(p_p2, "P2")

            p_p3, _, adj_p3 = enforce_zero_fn_guardrail(
                {
                    "severity": "CRITICAL",
                    "package": "pyyaml",
                    "result_scope": "生产依赖",
                    "intel": extract_grype_intel(None),
                    "source_evidence": {"purl": "pkg:pypi/pyyaml@5.3.1", "is_direct": True, "uses": safe_only, "callsite_reachability": py_safe_reach},
                },
                "P3",
                "尝试降到 P3",
            )
            self.assertTrue(adj_p3)
            self.assertEqual(p_p3, "P2")

    def test_advisory_deterministic_extraction_and_ai_disk_cache_reuse(self):
        det = extract_symbols_from_advisory_text(
            "Arbitrary code execution in `foo.parse_unsafe()` when untrusted data reaches Bar.eval_expr()."
        )
        self.assertEqual(det["source"], "advisory_text_deterministic")
        self.assertIn("foo.parse_unsafe", det["affected_symbols"])
        self.assertIn("Bar.eval_expr", det["affected_symbols"])

        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "symbols-cache.json"
            calls = []

            def fake_ai(prompt):
                calls.append(prompt)
                return json.dumps([{
                    "key": "CVE-2025-99999|mysterylib",
                    "affected_symbols": ["mysterylib.deserialize"],
                    "safe_alternatives": ["mysterylib.safe_parse"],
                    "trigger_conditions": "untrusted bytes passed to deserialize",
                }])

            items = [{
                "cve_id": "CVE-2025-99999",
                "package": "mysterylib",
                "description": "Remote code execution occurs when untrusted input is processed by the legacy deserialization entrypoint.",
            }]
            first = enrich_advisory_symbols_with_ai(items, ai_caller=fake_ai, cache_path=cache_file)
            self.assertEqual(len(calls), 1)
            self.assertEqual(first["CVE-2025-99999|mysterylib"]["affected_symbols"], ["mysterylib.deserialize"])

            # Second call MUST hit disk cache with ZERO additional AI calls
            second = enrich_advisory_symbols_with_ai(items, ai_caller=fake_ai, cache_path=cache_file)
            self.assertEqual(len(calls), 1)
            self.assertEqual(second["CVE-2025-99999|mysterylib"]["affected_symbols"], ["mysterylib.deserialize"])


if __name__ == "__main__":
    unittest.main()
