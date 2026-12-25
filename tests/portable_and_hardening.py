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


if __name__ == "__main__":
    unittest.main(verbosity=2)
