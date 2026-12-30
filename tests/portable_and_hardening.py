"""Offline unit & structural verification for portable build and security/perf hardening."""
from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
sys.path.insert(0, str(ROOT / "scripts"))

HAS_BACKEND_DEPS = all(
    importlib.util.find_spec(mod) is not None
    for mod in ("fastapi", "sqlalchemy", "jwt", "httpx", "pydantic")
)


class PortableBuildIntegrityTests(unittest.TestCase):
    def test_portable_dockerfiles_and_dockerignores_exist(self):
        portable_dir = ROOT / "deploy/portable"
        required = (
            "Dockerfile.frontend",
            "Dockerfile.backend",
            "Dockerfile.worker",
            "Dockerfile.sandbox-base",
            "Dockerfile.pentest",
            "Dockerfile.updater",
        )
        for name in required:
            df = portable_dir / name
            di = portable_dir / f"{name}.dockerignore"
            self.assertTrue(df.is_file(), f"Missing {df}")
            self.assertTrue(di.is_file(), f"Missing {di}")
            content = df.read_text(encoding="utf-8")
            self.assertIn("--platform=linux/amd64", content, f"{name} must enforce linux/amd64")
            self.assertNotIn("local-security-", content, f"{name} must not depend on private local snapshots")
            self.assertNotIn("liansec-hexstrike:", content, f"{name} must not depend on private hexstrike snapshots")

        pentest_df = (portable_dir / "Dockerfile.pentest").read_text(encoding="utf-8")
        self.assertIn("FROM --platform=linux/amd64 kalilinux/kali-rolling AS runtime-kali", pentest_df)
        for pkg in ("katana", "dalfox", "hydra", "impacket-scripts", "radare2", "python3-httpx", "python3-venv"):
            self.assertIn(pkg, pentest_df, f"Dockerfile.pentest missing expected package {pkg}")

    def test_init_env_generates_unique_secrets_and_protects_existing(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("init_env", ROOT / "scripts/init-env.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / ".env"
            generated = mod.generate_env(
                ROOT / ".env.example",
                out,
                project_name="liansec-stage",
                port=18690,
                pentest_port=18691,
            )
            self.assertIn("JWT_SECRET", generated)
            self.assertGreaterEqual(len(generated["JWT_SECRET"]), 64)
            text = out.read_text(encoding="utf-8")
            self.assertIn("COMPOSE_PROJECT_NAME=liansec-stage", text)
            self.assertIn("LIANSEC_PORT=18690", text)
            self.assertIn("LIANSEC_PENTEST_PORT=18691", text)
            self.assertIn("CORS_ORIGINS=http://127.0.0.1:18690,http://localhost:18690", text)
            with self.assertRaises(FileExistsError):
                mod.generate_env(ROOT / ".env.example", out)

    def test_nginx_template_blocks_sourcemaps_and_metrics(self):
        tpl = (ROOT / "deploy/portable/nginx.conf.template").read_text(encoding="utf-8")
        self.assertIn(r"location ~* \.map$", tpl)
        self.assertIn("deny all;", tpl)
        self.assertIn("X-Forwarded-Proto $scheme;", tpl)
        self.assertIn("map $http_upgrade $connection_upgrade", tpl)
        self.assertIn("${LIANSEC_PORT}", tpl)
        # Child locations with add_header must not drop parent security headers.
        self.assertGreaterEqual(tpl.count('add_header X-Content-Type-Options "nosniff" always;'), 6)
        self.assertGreaterEqual(tpl.count('add_header Referrer-Policy "same-origin" always;'), 6)

    def test_shell_scripts_use_lf_line_endings(self):
        targets = [
            ROOT / "deploy/managed-tool",
            ROOT / "engines/pentest/integration/entrypoint.sh",
            *sorted((ROOT / "deploy/portable").glob("*.sh")),
        ]
        for path in targets:
            self.assertTrue(path.is_file(), f"Missing script {path}")
            self.assertNotIn(b"\r\n", path.read_bytes(), f"CRLF detected in {path}")

    def test_pentest_engine_assembly_and_integration_assets(self):
        import json
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/prepare-pentest-engine.py"), "--dest", tmp, "--portable", "--overwrite"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertTrue(payload.get("upstream_hashes_verified"))

            ctx = Path(tmp)
            src = ctx / "source"
            for rel in (
                "tools/httpx.yaml",
                "internal/security/liansec_tool_availability.go",
                "internal/security/liansec_tool_availability_test.go",
                "internal/database/liansec_execution_audit_test.go",
                "internal/handler/liansec_timeout_test.go",
                "internal/handler/liansec_result_review_test.go",
                "internal/handler/liansec_result_review_model_test.go",
                "internal/app/liansec_project_context_test.go",
                "internal/report/liansec_vulnerability_export_test.go",
                "internal/handler/liansec_vulnerability_export_handler_test.go",
            ):
                self.assertTrue((src / rel).is_file(), f"Missing assembled file {rel}")
            self.assertTrue((ctx / "wordlists/common.txt").is_file())
            self.assertTrue((ctx / "reconcile-pentest-tools.py").is_file())

            ferox = (src / "tools/feroxbuster.yaml").read_text(encoding="utf-8")
            self.assertIn("enabled: true", ferox)
            self.assertIn("--no-state", ferox)
            self.assertIn("/opt/liansec-pentest/wordlists/common.txt", ferox)

            nuclei = (src / "tools/nuclei.yaml").read_text(encoding="utf-8")
            self.assertIn("-duc", nuclei)

            executor = (src / "internal/security/executor.go").read_text(encoding="utf-8")
            self.assertIn("LianSecToolAvailable(&e.config.Tools[i])", executor)
            self.assertIn("!LianSecToolAvailable(&toolConfig)", executor)

    def test_reconcile_pentest_tools_auto_disable_and_recover(self):
        spec = importlib.util.spec_from_file_location(
            "reconcile_pentest_tools",
            ROOT / "engines/pentest/integration/reconcile-pentest-tools.py",
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tpl = root / "tpl"
            run = root / "run"
            (tpl / "tools").mkdir(parents=True)
            (run / "tools").mkdir(parents=True)

            (tpl / "tools/httpx.yaml").write_text('name: "httpx"\ncommand: "httpx"\nenabled: true\n', encoding="utf-8")
            (tpl / "tools/feroxbuster.yaml").write_text('name: "feroxbuster"\ncommand: "feroxbuster"\nargs: ["--no-state"]\nenabled: true\n', encoding="utf-8")
            (run / "tools/feroxbuster.yaml").write_bytes((ROOT / "engines/pentest/upstream/tools/feroxbuster.yaml").read_bytes())
            (run / "tools/ffuf.yaml").write_text('name: "ffuf"\ncommand: "ffuf"\nenabled: true\n', encoding="utf-8")
            (run / "tools/manual_off.yaml").write_text('name: "manual_off"\ncommand: "nmap"\nenabled: false\n', encoding="utf-8")
            (run / "tools/metasploit.yaml").write_text('name: "metasploit"\ncommand: "python3"\nenabled: true\n', encoding="utf-8")

            core_bins = {"httpx", "feroxbuster", "nmap", "python3"}
            res1 = mod.reconcile_tools(run, tpl, which=lambda b: f"/usr/bin/{b}" if b in core_bins else None, has_module=lambda _: True)
            self.assertEqual(res1["seeded"], 1)
            self.assertEqual(res1["upgraded"], 1)
            self.assertIn("enabled: true", (run / "tools/httpx.yaml").read_text(encoding="utf-8"))
            self.assertIn("--no-state", (run / "tools/feroxbuster.yaml").read_text(encoding="utf-8"))
            self.assertIn("enabled: false", (run / "tools/ffuf.yaml").read_text(encoding="utf-8"))
            self.assertIn("enabled: false", (run / "tools/metasploit.yaml").read_text(encoding="utf-8"))
            self.assertIn("enabled: false", (run / "tools/manual_off.yaml").read_text(encoding="utf-8"))

            # Switching to a fuller image automatically re-enables auto-disabled tools, not manual_off.
            kali_bins = core_bins | {"ffuf"}
            res2 = mod.reconcile_tools(run, tpl, which=lambda b: f"/usr/bin/{b}" if b in kali_bins else None, has_module=lambda _: True)
            self.assertEqual(res2["reenabled"], 1)
            self.assertIn("enabled: true", (run / "tools/ffuf.yaml").read_text(encoding="utf-8"))
            self.assertIn("enabled: false", (run / "tools/manual_off.yaml").read_text(encoding="utf-8"))


class SecurityAndPerfHardeningTests(unittest.TestCase):
    @unittest.skipUnless(HAS_BACKEND_DEPS, "Requires backend runtime dependencies (run inside backend container or venv)")
    def test_password_hashing_and_legacy_sha256_upgrade(self):
        from backend.core.auth import hash_password, verify_password

        hashed = hash_password("S3cur3!Pass#2026")
        self.assertNotEqual(hashed, hashlib.sha256(b"S3cur3!Pass#2026").hexdigest())
        ok, needs_rehash = verify_password("S3cur3!Pass#2026", hashed)
        self.assertTrue(ok)
        self.assertFalse(needs_rehash)

        bad, _ = verify_password("wrong-password", hashed)
        self.assertFalse(bad)

        # Legacy SHA-256 hash verifies and requests transparent upgrade
        legacy_hash = hashlib.sha256(b"legacy-pass").hexdigest()
        ok_legacy, rehash_legacy = verify_password("legacy-pass", legacy_hash)
        self.assertTrue(ok_legacy)
        self.assertTrue(rehash_legacy)

    @unittest.skipUnless(HAS_BACKEND_DEPS, "Requires backend runtime dependencies (run inside backend container or venv)")
    def test_verify_api_key_never_accepts_jwt_secret(self):
        from backend.core.auth import verify_api_key
        from backend.core.config import config

        self.assertFalse(verify_api_key(config.JWT_SECRET))

    @unittest.skipUnless(HAS_BACKEND_DEPS, "Requires backend runtime dependencies (run inside backend container or venv)")
    def test_skills_same_origin_and_ssrf_guard(self):
        from fastapi import HTTPException
        from backend.api.skills import _same_origin, _require_safe_fetch_url

        self.assertTrue(_same_origin("https://bb.example.com/projects/A/repos/B", "https://bb.example.com"))
        self.assertFalse(_same_origin("https://evil.example.com/?x=https://bb.example.com", "https://bb.example.com"))
        self.assertFalse(_same_origin("http://bb.example.com/projects/A", "https://bb.example.com"))

        for blocked in ("http://127.0.0.1:8000/metrics", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
            with self.assertRaises(HTTPException):
                _require_safe_fetch_url(blocked)

    @unittest.skipUnless(HAS_BACKEND_DEPS, "Requires backend runtime dependencies (run inside backend container or venv)")
    def test_webhooks_fail_closed_when_secret_unset(self):
        from backend.api.webhooks import _verify_bitbucket_signature, _verify_github_signature, _verify_gitlab_token

        old = os.environ.pop("WEBHOOK_ALLOW_UNSIGNED", None)
        try:
            self.assertFalse(_verify_github_signature(b"{}", None))
            self.assertFalse(_verify_gitlab_token(None))
            self.assertFalse(_verify_bitbucket_signature(b"{}", None))
        finally:
            if old is not None:
                os.environ["WEBHOOK_ALLOW_UNSIGNED"] = old

    @unittest.skipUnless(HAS_BACKEND_DEPS, "Requires backend runtime dependencies (run inside backend container or venv)")
    def test_chat_request_rejects_cli_option_injection(self):
        from pydantic import ValidationError
        from backend.api.chat import ChatRequest

        ok = ChatRequest(message="hello", session_id="sess_12345678")
        self.assertEqual(ok.session_id, "sess_12345678")
        for malicious in ("--dangerously-skip-permissions", "-p", "../etc/passwd", "abc"):
            with self.assertRaises(ValidationError):
                ChatRequest(message="hello", session_id=malicious)

    @unittest.skipUnless(HAS_BACKEND_DEPS, "Requires backend runtime dependencies (run inside backend container or venv)")
    def test_oidc_query_encoding_and_alg_allowlist(self):
        from types import SimpleNamespace
        from backend.core.oidc import OIDCClient, _ALLOWED_OIDC_ALGS

        self.assertNotIn("HS256", _ALLOWED_OIDC_ALGS)
        self.assertNotIn("none", _ALLOWED_OIDC_ALGS)
        provider = SimpleNamespace(
            issuer_url="https://idp.example.com",
            authorization_endpoint="https://idp.example.com/auth",
            client_id="liansec",
            scopes="openid profile email",
        )
        with OIDCClient(provider) as client:
            url = client.get_authorization_url(
                redirect_uri="https://app.example.com/login?next=1&foo=bar",
                state="st1",
                nonce="nn1",
                code_challenge="cc1",
            )
            self.assertIn("redirect_uri=https%3A%2F%2Fapp.example.com%2Flogin%3Fnext%3D1%26foo%3Dbar", url)

    def test_ai_scanner_scrubber_is_fast_on_120kb_prompt(self):
        from backend.agent_scan.ai.ai_scanner import _scrub_agent_ai_diagnostic_text

        huge_prompt = "\n".join(
            f"Line {i}: Inspect function handler_{i} for unsafe command execution across module_{i % 20}"
            for i in range(1600)
        )
        t0 = time.monotonic()
        scrubbed = _scrub_agent_ai_diagnostic_text("sample output Line 5: Inspect function handler_5 for unsafe command execution across module_5", prompt=huge_prompt)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5, f"Diagnostic scrubber took too long: {elapsed:.3f}s")
        self.assertIn("[redacted prompt body]", scrubbed)

    def test_rate_limiter_memory_window(self):
        from backend.core.rate_limiter import _check_memory

        key = f"test:unit:{time.time_ns()}"
        for _ in range(3):
            allowed, _ = _check_memory(key, max_requests=3, window_seconds=60)
            self.assertTrue(allowed)
        allowed, retry = _check_memory(key, max_requests=3, window_seconds=60)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 1)

    @unittest.skipUnless(HAS_BACKEND_DEPS, "Requires backend runtime dependencies (run inside backend container or venv)")
    def test_pentest_source_class_is_dast_and_never_swept(self):
        from backend.services.vuln_reconciler import _SOURCE_TO_CLASS, _SWEEP_SOURCES_BY_TASK_ACTION

        self.assertEqual(_SOURCE_TO_CLASS.get("pentest"), "dast")
        for bucket in _SWEEP_SOURCES_BY_TASK_ACTION.values():
            self.assertNotIn("pentest", bucket)

    def test_sast_dimensions_reports_real_coverage(self):
        import json
        from types import SimpleNamespace
        from backend.services.result_quality import dimensions

        full_task = SimpleNamespace(
            status="completed",
            scan_type="sast",
            ai_scan_succeeded=True,
            summary=json.dumps({
                "source_languages": {
                    "workspace_inventory": {"listed": 339, "read": 339, "failed": 0, "directory_errors": 0},
                    "entries": {"limited": False, "count_complete": True, "skipped": 0, "omitted": 0},
                },
                "audit_completion": {"batches_completed": 11, "batches_total": 11, "pending": []},
                "coverage_warnings": ["Low flow coverage: 0/50 execution flows"],
            }),
        )
        self.assertEqual(dimensions(full_task, None, {"支持": 10})["覆盖情况"], "已覆盖（11/11 批 · 339 文件）")

        partial_task = SimpleNamespace(
            status="completed_partial",
            scan_type="sast",
            ai_scan_succeeded=True,
            summary=json.dumps({
                "source_languages": {
                    "workspace_inventory": {"listed": 339, "read": 320, "failed": 19, "directory_errors": 0},
                },
                "audit_completion": {"batches_completed": 7, "batches_total": 11, "pending": ["batch-8"]},
            }),
        )
        self.assertEqual(dimensions(partial_task, None, {})["覆盖情况"], "受限（7/11 批 · 320/339 文件）")

        ledger_task = SimpleNamespace(
            status="completed_partial",
            scan_type="sast",
            ai_scan_succeeded=True,
            summary=json.dumps({
                "source_languages": {
                    "workspace_inventory": {"listed": 120, "read": 120, "failed": 0, "directory_errors": 0},
                },
                "audit": {"units_total": 8, "units_reviewed": 8, "units_pending": 0, "complete": True},
                "partial_reason": "independent_review_incomplete",
            }),
        )
        self.assertEqual(dimensions(ledger_task, "review_pending", {})["覆盖情况"], "已覆盖（8/8 单元 · 120 文件）")

        review_pending_task = SimpleNamespace(
            status="completed_partial",
            scan_type="sast",
            ai_scan_succeeded=False,
            summary=json.dumps({
                "source_languages": {
                    "workspace_inventory": {"listed": 339, "read": 339, "failed": 0, "directory_errors": 0},
                },
                "audit_completion": {
                    "batches_completed": 9,
                    "batches_total": 9,
                    "pending": ["2 条发现尚未取得独立复核结果。"],
                    "reported": True,
                },
                "partial_reason": "independent_review_incomplete",
            }),
        )
        self.assertEqual(dimensions(review_pending_task, "review_pending", {})["覆盖情况"], "已覆盖（9/9 批 · 339 文件）")

        ai_failed_task = SimpleNamespace(
            status="completed",
            scan_type="sast",
            ai_scan_succeeded=False,
            summary=json.dumps({
                "source_languages": {
                    "workspace_inventory": {"listed": 50, "read": 50, "failed": 0, "directory_errors": 0},
                },
                "audit_completion": {"batches_completed": 2, "batches_total": 2, "pending": []},
            }),
        )
        self.assertEqual(dimensions(ai_failed_task, None, {})["覆盖情况"], "受限（2/2 批 · 50 文件）")

        unknown_task = SimpleNamespace(status="completed", scan_type="sast", ai_scan_succeeded=True, summary="{}")
        self.assertEqual(dimensions(unknown_task, None, {})["覆盖情况"], "未知")


if __name__ == "__main__":
    unittest.main(verbosity=2)
