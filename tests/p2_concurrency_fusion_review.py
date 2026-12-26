"""Unit tests for P2 hardening:
1. Git workspace concurrency lock (serialized clone/fetch/checkout without .git/index.lock races)
2. Simultaneous SAST+SCA fusion fallback (on-demand entry discovery + lockfile/Maven property resolution)
3. Blue-team independent review tail-latency guardrails (context-budget batching + soft per-call timeout split)
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = REPO_ROOT / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from backend.services.git_manager import (  # noqa: E402
    _is_git_head_clean_at,
    checkout_commit,
    clone_repo,
    workspace_git_lock,
)
from backend.services.sast_context_slicer import (  # noqa: E402
    build_semantic_source_context,
    slice_brace_language_context,
)
from backend.services.sast_evidence import (  # noqa: E402
    REVIEW_BATCH_MAX_CONTEXT_LINES,
    SINGLE_ITEM_REVIEW_PER_CALL_SECONDS,
    independent_review,
    inspect_finding,
)
from backend.services.sast_sca_fusion import (  # noqa: E402
    build_dependency_version_context,
    load_project_architecture_context,
)


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


class TestGitWorkspaceConcurrencyLock(unittest.TestCase):
    def test_workspace_git_lock_serializes_concurrent_threads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "proj-a")
            in_flight = 0
            max_in_flight = 0
            guard = threading.Lock()
            errors: list[Exception] = []

            def worker() -> None:
                nonlocal in_flight, max_in_flight
                try:
                    with workspace_git_lock(ws):
                        with guard:
                            in_flight += 1
                            max_in_flight = max(max_in_flight, in_flight)
                        time.sleep(0.05)
                        with guard:
                            in_flight -= 1
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            self.assertEqual(max_in_flight, 1)
            # Lock file lives beside workspace, not inside it
            self.assertFalse(os.path.exists(ws))

    def test_concurrent_clone_repo_and_clean_head_skip_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            origin = tmp_path / "origin.git"
            seed = tmp_path / "seed"
            ws_dir = tmp_path / "workspaces" / "demo-proj"
            seed.mkdir(parents=True)
            ws_dir.parent.mkdir(parents=True)

            subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
            subprocess.run(["git", "init", "-b", "main", str(seed)], check=True, capture_output=True)
            _git(seed, "config", "user.email", "test@example.com")
            _git(seed, "config", "user.name", "Test")
            (seed / "app.py").write_text("print('hello')\n", encoding="utf-8")
            _git(seed, "add", "app.py")
            _git(seed, "commit", "-m", "init")
            _git(seed, "remote", "add", "origin", str(origin))
            _git(seed, "push", "-u", "origin", "main")
            head_sha = _git(seed, "rev-parse", "HEAD")

            results: list[str] = []
            errors: list[Exception] = []

            def run_clone() -> None:
                try:
                    with mock.patch("backend.services.git_manager.get_setting", return_value="60"):
                        out = clone_repo(
                            str(origin),
                            branch="main",
                            target_dir=str(ws_dir),
                            project_name="demo-proj",
                        )
                    results.append(out)
                except Exception as exc:
                    errors.append(exc)

            t1 = threading.Thread(target=run_clone)
            t2 = threading.Thread(target=run_clone)
            t1.start()
            t2.start()
            t1.join()
            t2.join()

            self.assertEqual(errors, [])
            self.assertEqual(len(results), 2)
            self.assertTrue(_is_git_head_clean_at(str(ws_dir), "origin/main"))

            # Subsequent checkout to same commit should be a no-op without invoking git checkout
            with mock.patch("backend.services.git_manager._run_git", wraps=None) as mock_git:
                mock_git.side_effect = [
                    mock.Mock(stdout=head_sha + "\n"),
                    mock.Mock(stdout=head_sha + "\n"),
                    mock.Mock(stdout=""),
                ]
                checkout_commit(str(ws_dir), head_sha)
                called_cmds = [c.args[1][0] for c in mock_git.call_args_list]
                self.assertNotIn("checkout", called_cmds)


class TestSimultaneousFusionFallback(unittest.TestCase):
    def test_on_demand_architecture_context_discovers_http_entries_without_prior_sast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "server.js").write_text(
                "const express = require('express');\n"
                "const app = express();\n"
                "app.get('/api/users', (req, res) => res.json([]));\n"
                "app.post('/api/login', (req, res) => res.send('ok'));\n",
                encoding="utf-8",
            )
            ctx = load_project_architecture_context(None, None, workspace_dir=root)
            self.assertEqual(ctx["source"], "on_demand_workspace_profile")
            self.assertEqual(ctx["exposure_surface"], "internet_facing_web_api")
            self.assertGreaterEqual(ctx["http_entries"], 2)

    def test_manifest_fallback_resolves_package_lock_and_maven_properties(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # package-lock.json (v3) with locked versions + dev dep filtered out
            (root / "package-lock.json").write_text(
                json.dumps({
                    "name": "demo",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"dependencies": {"express": "^4.16.0"}},
                        "node_modules/express": {"version": "4.16.4"},
                        "node_modules/jsonwebtoken": {"version": "9.0.2"},
                        "node_modules/mocha": {"version": "10.0.0", "dev": True},
                    },
                }),
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps({"dependencies": {"express": "^4.16.0", "helmet": "^7.0.0"}}),
                encoding="utf-8",
            )
            # Subdir pom.xml with <parent> and <properties> placeholders + test scope skip
            sub = root / "service"
            sub.mkdir()
            (sub / "pom.xml").write_text(
                """
                <project>
                  <parent>
                    <groupId>org.springframework.boot</groupId>
                    <artifactId>spring-boot-starter-parent</artifactId>
                    <version>2.7.18</version>
                  </parent>
                  <properties>
                    <dom4j.version>2.1.0</dom4j.version>
                    <jackson.version>2.9.8</jackson.version>
                  </properties>
                  <dependencies>
                    <dependency>
                      <groupId>org.dom4j</groupId>
                      <artifactId>dom4j</artifactId>
                      <version>${dom4j.version}</version>
                    </dependency>
                    <dependency>
                      <groupId>com.fasterxml.jackson.core</groupId>
                      <artifactId>jackson-databind</artifactId>
                      <version>${jackson.version}</version>
                    </dependency>
                    <dependency>
                      <groupId>org.apache.shiro</groupId>
                      <artifactId>shiro-core</artifactId>
                      <version>1.9.0</version>
                      <scope>test</scope>
                    </dependency>
                  </dependencies>
                </project>
                """,
                encoding="utf-8",
            )

            dep_ctx = build_dependency_version_context(None, None, workspace_dir=root)
            self.assertEqual(dep_ctx["source"], "workspace_manifests")
            by_name = {p["name"]: p for p in dep_ctx["packages"]}

            # Exact locked version from package-lock.json wins over package.json ^4.16.0
            self.assertEqual(by_name["express"]["version"], "4.16.4")
            self.assertTrue(by_name["express"]["locked"])
            self.assertEqual(by_name["jsonwebtoken"]["version"], "9.0.2")
            self.assertTrue(by_name["jsonwebtoken"]["locked"])
            # Direct dep only in package.json still picked up
            self.assertEqual(by_name["helmet"]["version"], "^7.0.0")
            self.assertFalse(by_name["helmet"]["locked"])
            # Maven property resolution & parent version & test-scope exclusion
            self.assertEqual(by_name["dom4j"]["version"], "2.1.0")
            self.assertTrue(by_name["dom4j"]["locked"])
            self.assertEqual(by_name["jackson-databind"]["version"], "2.9.8")
            self.assertTrue(by_name["jackson-databind"]["locked"])
            self.assertEqual(by_name["spring-boot-starter-parent"]["version"], "2.7.18")
            self.assertNotIn("shiro-core", by_name)


class TestReviewTailLatencyGuardrails(unittest.TestCase):
    def _make_review(self, idx: int, ctx_lines: int) -> dict:
        return {
            "title": f"Finding #{idx}",
            "status": "待复核",
            "anchors": [{"file": f"src/F{idx}.java", "line": 10, "matched": True, "role": "sink"}],
            "red_claims": [f"Main claim {idx}", f"Premise {idx}"],
            "flow_paths": [],
            "source_context": [
                {"file": f"src/F{idx}.java", "line": 10 + i, "text": f"int x_{i} = req.getParameter(\"a\");"}
                for i in range(ctx_lines)
            ],
            "defense_analysis": "none",
        }

    def test_context_budget_splits_heavy_findings_into_smaller_batches(self) -> None:
        # 4 findings x 100 lines each -> exceeds REVIEW_BATCH_MAX_CONTEXT_LINES (160) if paired
        reviews = [self._make_review(i, 100) for i in range(4)]
        batch_sizes: list[int] = []
        seen_timeouts: list[float | None] = []

        async def fake_run_round(prompt, work, max_turns, timeout, *, evidence_only=False):
            packet = json.loads(prompt.split("材料：", 1)[1])
            batch_sizes.append(len(packet))
            seen_timeouts.append(timeout)
            rows = [
                {
                    "id": item["id"],
                    "arguments": [
                        {"claim_id": c["claim_id"], "outcome": "支持", "reason": "verified", "refs": [0]}
                        for c in item["claims"]
                    ],
                    "counterevidence": "none",
                }
                for item in packet
            ]
            return {
                "returncode": 0,
                "stdout": json.dumps({"type": "result", "subtype": "success", "is_error": False, "structured_output": {"reviews": rows}}),
                "stderr": "",
                "hit_max_turns": False,
            }

        asyncio.run(
            independent_review(
                reviews,
                fake_run_round,
                deadline=None,
                concurrency=4,
                per_call_timeout=180,
            )
        )
        # Because 100 + 100 > 160, each heavy candidate gets its own 1-item batch
        self.assertGreater(REVIEW_BATCH_MAX_CONTEXT_LINES, 100)
        self.assertEqual(batch_sizes, [1, 1, 1, 1])
        self.assertTrue(all(t == float(SINGLE_ITEM_REVIEW_PER_CALL_SECONDS) for t in seen_timeouts))
        self.assertTrue(all(r["status"] == "支持" for r in reviews))

    def test_soft_timeout_triggers_split_and_completes_all_reviews(self) -> None:
        # 2 small findings packed into 1 batch -> simulate timeout on 2-item batch, succeed after split
        reviews = [self._make_review(i, 20) for i in range(2)]
        call_log: list[tuple[int, float | None]] = []

        async def fake_run_round(prompt, work, max_turns, timeout, *, evidence_only=False):
            packet = json.loads(prompt.split("材料：", 1)[1])
            call_log.append((len(packet), timeout))
            if len(packet) > 1:
                raise asyncio.TimeoutError("simulated slow multi-item review")
            rows = [
                {
                    "id": item["id"],
                    "arguments": [
                        {"claim_id": c["claim_id"], "outcome": "支持", "reason": "ok after split", "refs": [0]}
                        for c in item["claims"]
                    ],
                    "counterevidence": "none",
                }
                for item in packet
            ]
            return {
                "returncode": 0,
                "stdout": json.dumps({"type": "result", "subtype": "success", "is_error": False, "structured_output": {"reviews": rows}}),
                "stderr": "",
                "hit_max_turns": False,
            }

        asyncio.run(
            independent_review(
                reviews,
                fake_run_round,
                deadline=None,
                concurrency=2,
                per_call_timeout=240,
            )
        )
        # Initial 2-item batch got 240s soft timeout, timed out, split into two 1-item batches with 420s cap
        self.assertEqual(call_log[0], (2, 240.0))
        self.assertEqual(sorted(call_log[1:]), [(1, float(SINGLE_ITEM_REVIEW_PER_CALL_SECONDS)), (1, float(SINGLE_ITEM_REVIEW_PER_CALL_SECONDS))])
        self.assertTrue(all(r["status"] == "支持" for r in reviews))


class TestSlicerAnnotationAndMultiFileFairness(unittest.TestCase):
    def test_java_leading_javadoc_and_previous_closing_brace_included(self) -> None:
        source = "\n".join([
            "package com.example;",
            "@RestController",
            "public class SysConfigController {",
            "    @PreAuthorize(\"@ss.hasPermi('system:config:list')\")",
            "    @GetMapping(\"/list\")",
            "    public String list() {",
            "        return \"ok\";",
            "    }",
            "",
            "    /**",
            "     * 根据参数键名查询参数值",
            "     */",
            "    @GetMapping(\"/configKey/{key}\")",
            "    public String getConfigKey(String key) {",
            "        return key;",
            "    }",
            "}",
        ])
        lines = source.splitlines()
        # Anchor sits directly on @GetMapping("/configKey/{key}") (line 13)
        selected = slice_brace_language_context(source, lines, 13, ".java")
        # Must include previous method closing brace (line 8) and Javadoc (lines 10-12),
        # leaving zero uninspected gap where @PreAuthorize could hide.
        self.assertIn(8, selected)
        self.assertIn(10, selected)
        self.assertIn(12, selected)
        self.assertIn(13, selected)
        self.assertIn(14, selected)

    def test_multi_file_round_robin_prevents_alphabetical_starvation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = ["a_controller.java", "b_security.java", "s_service.java", "z_constants.java"]
            anchors = []
            for fname in names:
                body = ["public class C {", "    public void run() {"]
                for i in range(1, 51):
                    body.append(f"        int v{i} = {i}; // {fname}")
                body.extend(["    }", "}"])
                (root / fname).write_text("\n".join(body) + "\n", encoding="utf-8")
                anchors.append({"file": fname, "line": 25, "matched": True})

            ctx = build_semantic_source_context(root, anchors, max_lines=60, max_chars=20_000)
            by_file: dict[str, int] = {}
            for rec in ctx:
                by_file[rec["file"]] = by_file.get(rec["file"], 0) + 1
            # Every single file (especially s_service.java and z_constants.java) must get fair context
            for fname in names:
                self.assertGreaterEqual(by_file.get(fname, 0), 10, f"starved file {fname}: {by_file}")

    def test_inspect_finding_scales_context_budget_for_multi_file_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            anchors = []
            for idx in range(5):
                fname = f"layer_{idx}.java"
                body = [f"public class L{idx} {{", "    public void handle() {"]
                for i in range(1, 45):
                    body.append(f"        int step{i} = {i};")
                body.extend(["    }", "}"])
                (root / fname).write_text("\n".join(body) + "\n", encoding="utf-8")
                anchors.append({
                    "role": "input" if idx == 0 else ("effect" if idx == 4 else "call"),
                    "file": fname,
                    "line": 20,
                    "quote": "int step18 = 18;",
                    "caller": f"L{idx}.handle",
                    "callee": f"L{idx+1}.handle",
                })
            finding = {
                "title": "Layered auth bypass",
                "severity": "HIGH",
                "file_path": "layer_0.java",
                "line_number": 20,
                "source_anchors": anchors,
                "supporting_claims": ["claim 1"],
            }
            review = inspect_finding(root, finding, edges=set())
            # 5 unique files -> budget scales beyond default 120 lines (up to 195)
            self.assertGreater(len(review["source_context"]), 120)


if __name__ == "__main__":
    unittest.main()
