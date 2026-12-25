"""Sandbox container manager for auto-deploying projects in Docker containers.

Builds and runs project containers in the same Docker network as HexStrike,
enabling pentest tools to access the target application directly.
"""

import logging
import os
import re
import shutil
import subprocess
import time

logger = logging.getLogger(__name__)


def _get_build_timeout() -> int:
    """Read sandbox build timeout from settings, default 600s."""
    try:
        from backend.core.config import get_setting
        return int(get_setting("sandbox_build_timeout", "600"))
    except Exception:
        return 600


def _get_sandbox_ai_max_turns() -> int:
    """Read sandbox AI max turns from settings, default 50."""
    try:
        from backend.core.config import get_setting
        return int(get_setting("sandbox_ai_max_turns", "50"))
    except Exception:
        return 50


def _append_docker_mirror_hint(prompt: str) -> str:
    from backend.core.config import get_setting

    docker_mirror_hint = get_setting("docker_mirror_hint", "")
    if docker_mirror_hint:
        return f"{prompt}\n{docker_mirror_hint}\n"
    return prompt


class SandboxManager:
    NETWORK = os.getenv("SANDBOX_NETWORK", "local-security_default")
    HEALTH_TIMEOUT = 120  # 2 min
    HEALTH_INTERVAL = 3

    def _docker_cmd(
        self, args: list[str], timeout: int = 30, env: dict | None = None
    ) -> tuple[bool, str]:
        """Run docker CLI command.

        Args:
            args: Docker CLI arguments (without "docker" prefix).
            timeout: Command timeout in seconds.
            env: Extra environment variables merged into os.environ.
        """
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return False, "docker not found"
        try:
            full_env = {**os.environ, **(env or {})}
            result = subprocess.run(
                [docker_bin] + args,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=full_env,
            )
            output = (result.stdout + result.stderr).strip()
            return result.returncode == 0, output
        except subprocess.TimeoutExpired:
            return False, f"timeout after {timeout}s"
        except Exception as e:
            return False, str(e)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _get_head_sha(source_dir: str) -> str | None:
        """Return the current HEAD commit SHA for *source_dir*, or None."""
        git_bin = shutil.which("git")
        if not git_bin:
            return None
        try:
            r = subprocess.run(
                [git_bin, "rev-parse", "HEAD"],
                cwd=source_dir,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if r.returncode == 0:
                return r.stdout.strip() or None
            return None
        except Exception:
            return None

    @staticmethod
    def _detect_compose_service(source_dir: str) -> str | None:
        """Find the first service in docker-compose.yml that has a ``build`` key."""
        import yaml

        compose_path = os.path.join(source_dir, "docker-compose.yml")
        if not os.path.isfile(compose_path):
            return None
        with open(compose_path) as f:
            compose = yaml.safe_load(f)
        for name, svc in (compose or {}).get("services", {}).items():
            if "build" in svc:
                return name
        return None

    @staticmethod
    def _find_dockerfile(source_dir: str) -> str | None:
        """Find Dockerfile in root or common subdirectories.

        Returns relative path from source_dir, or None.
        If multiple Dockerfiles exist in subdirectories (no root Dockerfile),
        returns None — let AI decide which to use.
        """
        # Check root first — unambiguous
        if os.path.isfile(os.path.join(source_dir, "Dockerfile")):
            return "Dockerfile"

        # Collect all Dockerfiles in direct child directories
        found = []
        try:
            for entry in os.listdir(source_dir):
                child = os.path.join(source_dir, entry)
                if os.path.isdir(child) and not entry.startswith("."):
                    candidate = os.path.join(entry, "Dockerfile")
                    if os.path.isfile(os.path.join(source_dir, candidate)):
                        found.append(candidate)
        except Exception:
            pass

        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            # Multiple Dockerfiles — ambiguous, let AI figure it out
            logger.info(f"Found multiple Dockerfiles: {found} — deferring to AI")
            return None

        return None

    @staticmethod
    def _auto_detect_expose_port(project, source_dir: str):
        """Auto-detect EXPOSE port from Dockerfile or docker-compose.yml."""
        # Skip infra services
        _INFRA_SERVICES = {"db", "redis", "postgres", "mysql", "mongo", "memcached",
                          "celery", "worker", "nginx", "traefik", "elasticsearch"}

        # Try Dockerfile first (root + subdirs)
        dockerfile_rel = SandboxManager._find_dockerfile(source_dir)
        if dockerfile_rel:
            try:
                with open(os.path.join(source_dir, dockerfile_rel)) as f:
                    content = f.read()
                match = re.search(r'EXPOSE\s+(\d+)', content)
                if match:
                    port = int(match.group(1))
                    project.expose_port = port
                    logger.info(f"Auto-detected expose_port={port} from {dockerfile_rel}")
                    return
            except Exception:
                pass

        # Try docker-compose.yml ports (skip infra services)
        compose_path = os.path.join(source_dir, "docker-compose.yml")
        if os.path.isfile(compose_path):
            try:
                import yaml
                with open(compose_path) as f:
                    compose = yaml.safe_load(f)
                for name, svc in (compose or {}).get("services", {}).items():
                    if name.lower() in _INFRA_SERVICES:
                        continue
                    ports = svc.get("ports", [])
                    if ports:
                        # Take first port mapping (e.g. "8080:80" → 8080)
                        first_port = str(ports[0]).split(":")[0]
                        project.expose_port = int(first_port)
                        logger.info(f"Auto-detected expose_port={first_port} from docker-compose.yml service '{name}'")
                        return
            except Exception:
                pass

        # Default
        project.expose_port = 8080
        logger.info("No EXPOSE found, defaulting expose_port=8080")

    @staticmethod
    def _restore_supplementary_files(project, source_dir: str):
        """Restore supplementary files saved during writeback to the build context.

        These are files that Claude created during ai_generated deploy but don't
        exist in git (e.g. .env, config/local/*).  Without them, Dockerfile COPY
        instructions would fail.
        """
        raw = getattr(project, "deploy_supplementary_files", None)
        if not raw:
            return
        try:
            import json
            files = json.loads(raw)
        except Exception:
            return
        if not isinstance(files, dict):
            return
        restored = 0
        for rel_path, content in files.items():
            # Safety: skip absolute paths or path traversal
            if rel_path.startswith("/") or ".." in rel_path:
                continue
            full_path = os.path.join(source_dir, rel_path)
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            with open(full_path, "w") as f:
                f.write(content)
            restored += 1
        if restored:
            logger.info(
                f"Restored {restored} supplementary files for cached build: "
                f"{list(files.keys())}"
            )

    @staticmethod
    def _validate_dockerfile_copies(dockerfile_path: str, context_dir: str):
        """Pre-flight: ensure COPY source files exist; create empty placeholders for missing ones.

        Sandbox builds clone the repo but don't have runtime-only files like
        .env, .env.production, config/local/*, credentials.json, *.pem, etc.
        These files are typically in .gitignore and may have been created by
        Claude during the initial ai_generated deploy session.

        Instead of failing the build, we create empty placeholder files so
        the Dockerfile COPY succeeds.  Actual runtime values come from
        ``docker run -e`` or ``--env-file`` when the container starts.
        """
        try:
            with open(dockerfile_path) as f:
                content = f.read()
            placeholders_created = 0
            for match in re.finditer(r'^\s*COPY\s+(.+)', content, re.MULTILINE):
                parts = match.group(1).split()
                if len(parts) < 2:
                    continue
                sources = parts[:-1]
                for src in sources:
                    if src.startswith("--") or src.startswith("$"):
                        continue
                    host_path = os.path.join(context_dir, src)
                    if not os.path.exists(host_path) and "*" not in src:
                        # Create empty placeholder
                        os.makedirs(os.path.dirname(host_path), exist_ok=True)
                        with open(host_path, "w") as f:
                            pass  # empty file
                        placeholders_created += 1
                        logger.info(
                            f"Sandbox COPY fix: created empty placeholder for '{src}' "
                            f"in build context {context_dir}"
                        )
            if placeholders_created:
                logger.info(
                    f"Created {placeholders_created} empty placeholder(s) for "
                    f"missing COPY targets before build"
                )
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Source preparation (C3)
    # ------------------------------------------------------------------

    def prepare_source(
        self, project, workspace_dir: str, deploy_ref: str = None
    ) -> tuple[str, str, str | None]:
        """Clone/link source, then select verified cache or AI full deploy.

        Args:
            project: Project model instance
            workspace_dir: Working directory for this test
            deploy_ref: Optional git ref to checkout (branch, commit, tag, or PR ref)

        Returns:
            (source_dir, deploy_method, current_sha)
            ``prepare_source`` returns ``cached`` only for a verified, unchanged
            AI-generated deployment; every other source is returned as
            ``ai_generated`` for the AI full-deploy path. Legacy deploy methods
            remain supported by ``build``/``stop`` for persisted older tasks.
        """
        source_dir = os.path.join(workspace_dir, "sandbox-src")
        os.makedirs(source_dir, exist_ok=True)

        # --- Clone / link ---
        if project.local_path and os.path.isdir(project.local_path):
            src_link = os.path.join(source_dir, "src")
            if not os.path.exists(src_link):
                os.symlink(project.local_path, src_link)
            source_dir = src_link
            if deploy_ref:
                self._checkout_ref(source_dir, deploy_ref)
        elif project.repo_url:
            src_clone = os.path.join(source_dir, "src")
            if not os.path.exists(src_clone):
                # Inject credentials for private Bitbucket repos
                from backend.services.git_manager import _inject_credentials
                auth_url = _inject_credentials(project.repo_url)

                # Pass auth URL via env var to avoid leaking into process args
                ok, output = self._docker_cmd(
                    [
                        "run", "--rm",
                        "-e", "GIT_URL",
                        "-v", f"{source_dir}:/workspace",
                        "alpine/git",
                        "sh", "-c",
                        'git clone --depth=1 "$GIT_URL" /workspace/src',
                    ],
                    timeout=120,
                    env={"GIT_URL": auth_url},
                )
                if not ok:
                    # Fallback: try git directly (URL visible in args; acceptable
                    # for non-authenticated repos or when alpine/git unavailable)
                    try:
                        subprocess.run(
                            ["git", "clone", "--depth=1", auth_url, src_clone],
                            capture_output=True, text=True, timeout=120, check=True,
                        )
                    except Exception as e:
                        raise RuntimeError(f"Failed to clone repo: {e}")
            source_dir = src_clone
            if deploy_ref:
                self._checkout_ref(source_dir, deploy_ref)
        else:
            raise RuntimeError("Project has no local_path or repo_url for sandbox build")

        # --- Get current HEAD SHA ---
        current_sha = self._get_head_sha(source_dir)

        # --- Auto-detect expose port from Dockerfile if not configured ---
        if not getattr(project, "expose_port", None):
            self._auto_detect_expose_port(project, source_dir)

        # --- Deploy decision ---
        # Cached path: same commit SHA as last successful deploy → reuse cached Dockerfile
        if (
            getattr(project, "deploy_method", None) == "ai_generated"
            and project.dockerfile_content
            and current_sha
            and current_sha == project.deploy_verified_commit
        ):
            deploy_method = "cached"
            dockerfile_path = getattr(project, "dockerfile_path", None) or "Dockerfile"
            target = os.path.join(source_dir, dockerfile_path)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w") as f:
                f.write(project.dockerfile_content)
            # Restore supplementary files (e.g. .env) that Claude created
            # during the original ai_generated deploy but aren't in git.
            self._restore_supplementary_files(project, source_dir)
            logger.info(f"Deploy decision: cached (SHA match {current_sha[:12]})")
            return source_dir, deploy_method, current_sha

        # Everything else: AI handles it all (explore, Dockerfile, build, start)
        deploy_method = "ai_generated"
        logger.info("Deploy decision: AI full deploy")
        return source_dir, deploy_method, current_sha

    def _ai_generate_dockerfile(self, project, source_dir: str):
        """Generate a Dockerfile using AI (claude --print).

        Lets Claude explore the project files with multiple turns,
        just like a human would — read existing Dockerfiles, dependency
        files, project structure, then generate a working Dockerfile.
        """
        language = getattr(project, "language", None) or "unknown"
        framework = getattr(project, "framework", None) or ""
        expose_port = getattr(project, "expose_port", None) or 8080

        prompt = (
            f"You are in a project directory. Explore the project files to understand its structure.\n"
            f"Language: {language}, Framework: {framework}\n\n"
            f"Your task: generate a working Dockerfile for the application server (not database/cache/infra).\n"
            f"Expose port: {expose_port}\n\n"
            f"Steps:\n"
            f"1. Look at the directory structure\n"
            f"2. Read any existing Dockerfiles in the project (e.g. backend/Dockerfile, frontend/Dockerfile)\n"
            f"3. Read dependency files (pyproject.toml, requirements.txt, package.json, etc.)\n"
            f"4. Determine which service is the web application\n"
            f"5. Generate a minimal, production-ready Dockerfile\n\n"
            f"IMPORTANT:\n"
            f"- The build context is the project root directory (current directory)\n"
            f"- COPY paths must be relative to the project root\n"
            f"- If the app code is in backend/, use COPY backend/pyproject.toml . not COPY pyproject.toml .\n"
            f"- Include a HEALTHCHECK instruction\n"
            f"- Write the Dockerfile to ./Dockerfile\n"
        )
        prompt = _append_docker_mirror_hint(prompt)

        claude_bin = shutil.which("claude")
        if not claude_bin:
            raise RuntimeError("claude CLI not found — cannot generate Dockerfile")

        try:
            from backend.core.config import get_claude_env, get_claude_model_args

            result = subprocess.run(
                [
                    claude_bin,
                    "--print",
                    "--max-turns",
                    str(_get_sandbox_ai_max_turns()),
                    *get_claude_model_args(),
                    "-p",
                    prompt,
                ],
                capture_output=True, text=True, timeout=300,
                cwd=source_dir,
                env=get_claude_env(),
            )
            content = result.stdout.strip()
            if not content:
                raise RuntimeError("claude --print returned empty output")

            # Extract Dockerfile from Claude's output (may contain explanatory text)
            dockerfile_content = self._extract_dockerfile(content)

            dockerfile_path = os.path.join(source_dir, "Dockerfile")
            with open(dockerfile_path, "w") as f:
                f.write(dockerfile_content)
            logger.info(f"AI-generated Dockerfile written to {dockerfile_path}")

            # Re-detect expose port from the generated Dockerfile
            expose_match = re.search(r'EXPOSE\s+(\d+)', content)
            if expose_match:
                project.expose_port = int(expose_match.group(1))
                logger.info(f"Auto-detected expose_port={project.expose_port} from AI-generated Dockerfile")
        except subprocess.TimeoutExpired:
            raise RuntimeError("AI Dockerfile generation timed out (120s)")
        except Exception as e:
            if "claude CLI not found" in str(e):
                raise
            raise RuntimeError(f"AI Dockerfile generation failed: {e}")

    @staticmethod
    def _get_dir_listing(source_dir: str, max_depth: int = 2, max_chars: int = 3000) -> str:
        """Collect project directory listing (max depth 2) for AI context."""
        listing = ""
        try:
            for root, dirs, files in os.walk(source_dir):
                depth = root.replace(source_dir, "").count(os.sep)
                if depth >= max_depth:
                    dirs.clear()
                    continue
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                indent = "  " * depth
                listing += f"{indent}{os.path.basename(root)}/\n"
                for f in files[:20]:
                    listing += f"{indent}  {f}\n"
                if len(listing) > max_chars:
                    listing += "... (truncated)\n"
                    break
        except Exception:
            pass
        return listing

    @staticmethod
    def _extract_dockerfile(raw_output: str) -> str:
        """Extract Dockerfile content from Claude's raw output.

        Claude may wrap the Dockerfile in markdown code blocks or prefix
        it with explanatory text. This method extracts just the Dockerfile.
        """
        # Try to find ```dockerfile ... ``` block first
        match = re.search(r'```dockerfile\s*\n(.*?)```', raw_output, re.DOTALL)
        if match:
            return match.group(1).strip()
        # Try ``` ... ``` block
        match = re.search(r'```\s*\n(.*?)```', raw_output, re.DOTALL)
        if match:
            content = match.group(1).strip()
            # Verify it looks like a Dockerfile
            if content.startswith("FROM"):
                return content
        # If the whole output starts with FROM, use it directly
        lines = raw_output.strip().split("\n")
        for i, line in enumerate(lines):
            if line.strip().startswith("FROM"):
                return "\n".join(lines[i:]).strip()
        # Last resort: return as-is
        return raw_output.strip()

    def _ai_adjust_dockerfile(self, project, source_dir: str, build_error: str,
                              dockerfile_path: str = None, build_context: str = None):
        """Ask AI to adjust the Dockerfile based on build error output.

        Lets Claude explore the project to figure out what went wrong
        and fix it — read existing Dockerfiles, dependency files, etc.
        """
        df_path = dockerfile_path or os.path.join(source_dir, "Dockerfile")
        if not os.path.isfile(df_path):
            return

        prompt = (
            "The Dockerfile failed to build with this error:\n\n"
            f"```\n{build_error[:3000]}\n```\n\n"
            "Explore the project files to understand the structure, then fix the Dockerfile.\n"
            "The build context is the project root directory.\n"
            "Read the current Dockerfile, check where dependency files actually are, "
            "and write a corrected Dockerfile to ./Dockerfile\n"
        )

        claude_bin = shutil.which("claude")
        if not claude_bin:
            logger.warning("claude CLI not found — cannot adjust Dockerfile")
            return

        try:
            from backend.core.config import get_claude_env, get_claude_model_args

            result = subprocess.run(
                [
                    claude_bin,
                    "--print",
                    "--max-turns",
                    str(_get_sandbox_ai_max_turns()),
                    *get_claude_model_args(),
                    "-p",
                    prompt,
                ],
                capture_output=True, text=True, timeout=300,
                cwd=source_dir,
                env=get_claude_env(),
            )
            content = result.stdout.strip()
            if not content:
                logger.warning("claude --print returned empty output for Dockerfile adjustment")
                return

            # Extract Dockerfile from Claude's output
            dockerfile_content = self._extract_dockerfile(content)

            target = os.path.join(source_dir, "Dockerfile")
            with open(target, "w") as f:
                f.write(dockerfile_content)
            logger.info("AI-adjusted Dockerfile written")

            # Re-detect expose port from adjusted Dockerfile
            expose_match = re.search(r'EXPOSE\s+(\d+)', dockerfile_content)
            if expose_match:
                project.expose_port = int(expose_match.group(1))
                logger.info(f"Updated expose_port={project.expose_port} from AI-adjusted Dockerfile")
        except Exception as e:
            logger.warning(f"AI Dockerfile adjustment failed: {e}")

    def _checkout_ref(self, source_dir: str, ref: str):
        """Checkout a specific git ref (branch, tag, commit, or PR ref).

        Handles:
        - Branch names: "feature/my-branch"
        - Commit SHAs: "abc123..."
        - PR refs: "pull/123/head" (fetched from remote)
        """
        git_bin = shutil.which("git")
        if not git_bin:
            logger.warning("git not found, skipping ref checkout")
            return

        try:
            if ref.startswith("pull/") or ref.startswith("refs/"):
                # PR ref — need to fetch it first
                fetch_ref = ref if ref.startswith("refs/") else f"refs/{ref}"
                subprocess.run(
                    [git_bin, "fetch", "origin", f"{fetch_ref}:refs/remotes/origin/pr-ref"],
                    cwd=source_dir, capture_output=True, text=True, timeout=60, check=True,
                )
                subprocess.run(
                    [git_bin, "checkout", "origin/pr-ref"],
                    cwd=source_dir, capture_output=True, text=True, timeout=30, check=True,
                )
            else:
                # Branch, tag, or commit SHA — fetch full depth for the ref then checkout
                subprocess.run(
                    [git_bin, "fetch", "origin", ref],
                    cwd=source_dir, capture_output=True, text=True, timeout=60,
                )
                subprocess.run(
                    [git_bin, "checkout", ref],
                    cwd=source_dir, capture_output=True, text=True, timeout=30,
                )
                # If checkout failed (detached HEAD for SHA), try FETCH_HEAD
                result = subprocess.run(
                    [git_bin, "rev-parse", "HEAD"],
                    cwd=source_dir, capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0:
                    logger.info(f"Checked out ref '{ref}' → {result.stdout.strip()[:12]}")
        except subprocess.TimeoutExpired:
            logger.warning(f"Timeout checking out ref '{ref}'")
        except subprocess.CalledProcessError as e:
            logger.warning(f"Failed to checkout ref '{ref}': {e.stderr[:200] if e.stderr else e}")

    # ------------------------------------------------------------------
    # AI Full Deploy — one Claude session does everything
    # ------------------------------------------------------------------

    def ai_full_deploy(self, project, test_id: int, source_dir: str) -> tuple[str, str]:
        """Let Claude explore the project, write Dockerfile, build, and start.

        One Claude session handles the entire deployment: explore project files,
        understand the structure, generate a Dockerfile, build the image, start
        the container, and report back the URL.

        Returns (container_id, internal_url).
        """
        expose_port = getattr(project, "expose_port", None) or 8080
        language = getattr(project, "language", None) or "unknown"
        framework = getattr(project, "framework", None) or ""

        prompt = (
            f"You are in a project directory. Deploy the web application as a Docker container.\n"
            f"Language: {language}, Framework: {framework}\n\n"
            f"Steps:\n"
            f"1. Explore the project directory structure\n"
            f"2. Read any existing Dockerfiles (e.g. backend/Dockerfile, frontend/Dockerfile)\n"
            f"3. Read dependency files (pyproject.toml, requirements.txt, package.json, etc.)\n"
            f"4. Determine which service is the web application (NOT database, cache, or nginx)\n"
            f"5. Write a minimal Dockerfile to ./Dockerfile — COPY paths relative to project root\n"
            f"6. Build: docker build -t sandbox-{test_id} -f Dockerfile .\n"
            f"7. Start: docker run -d --name sandbox-{test_id} --network {self.NETWORK} sandbox-{test_id}\n"
            f"8. If build fails, read the error, fix the Dockerfile, and retry\n"
            f"9. After container starts, verify it's running: docker ps --filter name=sandbox-{test_id}\n\n"
            f"When done, output EXACTLY this format (nothing else on those lines):\n"
            f"DEPLOY_CONTAINER_ID=<container_id>\n"
            f"DEPLOY_URL=http://sandbox-{test_id}:<port>\n"
            f"DEPLOY_PORT=<port>\n"
        )
        prompt = _append_docker_mirror_hint(prompt)

        claude_bin = shutil.which("claude")
        if not claude_bin:
            raise RuntimeError("claude CLI not found — cannot deploy")

        logger.info(f"Starting AI full deploy for sandbox-{test_id}")
        try:
            from backend.core.config import get_claude_env, get_claude_model_args

            result = subprocess.run(
                [
                    claude_bin,
                    "--print",
                    "--max-turns",
                    str(_get_sandbox_ai_max_turns()),
                    *get_claude_model_args(),
                    "-p",
                    prompt,
                ],
                capture_output=True, text=True, timeout=300,
                cwd=source_dir,
                env=get_claude_env(),
            )
            output = result.stdout.strip()
            if not output:
                raise RuntimeError("claude --print returned empty output")

            logger.info(f"AI full deploy output ({len(output)} chars): {output[:500]}")

            # Parse container ID and URL from output
            container_id = None
            url = None
            port = None

            for line in output.split("\n"):
                line = line.strip()
                if line.startswith("DEPLOY_CONTAINER_ID="):
                    container_id = line.split("=", 1)[1].strip()
                elif line.startswith("DEPLOY_URL="):
                    url = line.split("=", 1)[1].strip()
                elif line.startswith("DEPLOY_PORT="):
                    port = line.split("=", 1)[1].strip()

            # Fallback: if Claude didn't output the structured format,
            # check if the container is actually running
            if not container_id or not url:
                ok, ps_output = self._docker_cmd(
                    ["ps", "-q", "--filter", f"name=sandbox-{test_id}"],
                    timeout=10,
                )
                if ok and ps_output.strip():
                    container_id = ps_output.strip()[:12]
                    url = f"http://sandbox-{test_id}:{port or expose_port}"
                    logger.info(f"AI deployed container found: {container_id}")
                else:
                    raise RuntimeError(
                        f"AI full deploy failed — container sandbox-{test_id} not running. "
                        f"Claude output: {output[:500]}"
                    )

            # Update project expose_port if detected
            if port:
                try:
                    project.expose_port = int(port)
                except ValueError:
                    pass

            # Read back the generated Dockerfile for caching
            dockerfile_path = os.path.join(source_dir, "Dockerfile")
            if os.path.isfile(dockerfile_path):
                try:
                    with open(dockerfile_path) as f:
                        project.dockerfile_content = f.read()
                    project.dockerfile_path = "Dockerfile"
                except Exception:
                    pass

            logger.info(f"AI full deploy success: {container_id}, URL: {url}")
            return container_id, url

        except subprocess.TimeoutExpired:
            raise RuntimeError("AI full deploy timed out (300s)")

    # ------------------------------------------------------------------
    # Build (C4)
    # ------------------------------------------------------------------

    def build(
        self, project, test_id: int, source_dir: str, deploy_method: str = None
    ) -> str:
        """Build Docker image for the project.

        Args:
            project: Project model instance
            test_id: VulnTest.id used to tag the image
            source_dir: Source directory path
            deploy_method: Deploy method from prepare_source decision tree

        Returns image tag.
        """
        # Compose mode — delegate to compose build
        if deploy_method == "project_compose":
            return self._build_compose(project, test_id, source_dir)

        image_tag = f"sandbox-{test_id}"
        dockerfile_path = getattr(project, "dockerfile_path", None) or "Dockerfile"
        build_context = getattr(project, "build_context", None) or "."

        # Resolve paths relative to source_dir
        dockerfile_full = os.path.join(source_dir, dockerfile_path)
        context_full = os.path.join(source_dir, build_context)

        if not os.path.isfile(dockerfile_full):
            raise RuntimeError(f"Dockerfile not found: {dockerfile_full}")

        # Pre-flight COPY validation
        self._validate_dockerfile_copies(dockerfile_full, context_full)

        build_timeout = _get_build_timeout()
        logger.info(f"Building sandbox image {image_tag} from {dockerfile_full} (method={deploy_method}, timeout={build_timeout}s)")
        ok, output = self._docker_cmd(
            ["build", "-t", image_tag, "-f", dockerfile_full, context_full],
            timeout=build_timeout,
        )
        if ok:
            logger.info(f"Sandbox image built: {image_tag}")
            return image_tag

        # Build failed — let AI analyze the error and retry once (all modes)
        logger.warning(
            f"Build failed (method={deploy_method}), retrying with AI-adjusted Dockerfile: "
            f"{output[:200]}"
        )
        self._ai_adjust_dockerfile(
            project, source_dir, build_error=output,
            dockerfile_path=dockerfile_full, build_context=context_full,
        )
        ok2, output2 = self._docker_cmd(
            ["build", "-t", image_tag, "-f", dockerfile_full, context_full],
            timeout=build_timeout,
        )
        if ok2:
            logger.info(f"Sandbox image built on retry: {image_tag}")
            return image_tag
        raise RuntimeError(f"Docker build failed after retry: {output2[:500]}")

        raise RuntimeError(f"Docker build failed: {output[:500]}")

    def _build_compose(self, project, test_id: int, source_dir: str) -> str:
        """Build and start services via docker compose.

        Returns the service name as the identifier (used by stop() with
        deploy_method="project_compose").
        """
        compose_file = getattr(self, "_compose_file", None)
        if not compose_file or not os.path.isfile(compose_file):
            compose_file = os.path.join(source_dir, "docker-compose.yml")
            self._compose_file = compose_file

        service = self._detect_compose_service(source_dir)
        if not service:
            raise RuntimeError(
                f"No buildable service found in {compose_file}"
            )

        image_tag = f"sandbox-{test_id}"

        # Build the specific service
        build_timeout = _get_build_timeout()
        logger.info(f"Building compose service '{service}' from {compose_file}")
        ok, output = self._docker_cmd(
            ["compose", "-f", compose_file, "build", service],
            timeout=build_timeout,
        )
        if not ok:
            raise RuntimeError(f"docker compose build failed: {output[:500]}")

        # Tag the built image for consistent cleanup
        # Compose builds images with its own naming; we start the service
        # and retrieve the container ID.
        ok, output = self._docker_cmd(
            ["compose", "-f", compose_file, "up", "-d", service],
            timeout=60,
        )
        if not ok:
            raise RuntimeError(f"docker compose up failed: {output[:500]}")

        logger.info(f"Compose service '{service}' started (test #{test_id})")
        # Return the service name — start() will be skipped for compose mode
        return service

    # ------------------------------------------------------------------
    # Start
    # ------------------------------------------------------------------

    def start(self, test_id: int, image: str, project) -> tuple[str, str]:
        """Start sandbox container.

        Returns (container_id, internal_url).
        """
        container_name = f"sandbox-{test_id}"
        expose_port = getattr(project, "expose_port", None) or 8080

        cmd = [
            "run", "-d",
            "--name", container_name,
            "--network", self.NETWORK,
        ]

        # Environment variables
        deploy_env_vars = getattr(project, "deploy_env_vars", None)
        if deploy_env_vars:
            import json
            try:
                env_dict = json.loads(deploy_env_vars) if isinstance(deploy_env_vars, str) else deploy_env_vars
                for k, v in env_dict.items():
                    cmd.extend(["-e", f"{k}={v}"])
            except Exception:
                pass

        cmd.append(image)

        logger.info(f"Starting sandbox container: {container_name}")
        ok, output = self._docker_cmd(cmd, timeout=30)
        if not ok:
            raise RuntimeError(f"Failed to start sandbox: {output[:300]}")

        container_id = output.strip()[:12]
        internal_url = f"http://{container_name}:{expose_port}"

        logger.info(f"Sandbox started: {container_id}, URL: {internal_url}")
        return container_id, internal_url

    # ------------------------------------------------------------------
    # Health check
    # ------------------------------------------------------------------

    def wait_healthy(self, url: str, path: str = "/", timeout: int = None) -> bool:
        """Wait for sandbox to respond with 2xx."""
        import httpx

        timeout = timeout or self.HEALTH_TIMEOUT
        check_url = f"{url}{path}"
        deadline = time.time() + timeout

        logger.info(f"Waiting for sandbox health: {check_url} (timeout={timeout}s)")

        while time.time() < deadline:
            try:
                resp = httpx.get(check_url, timeout=5, follow_redirects=True)
                if 200 <= resp.status_code < 400:
                    elapsed = int(timeout - (deadline - time.time()))
                    logger.info(f"Sandbox healthy (waited {elapsed}s, status={resp.status_code})")
                    return True
            except Exception:
                pass
            time.sleep(self.HEALTH_INTERVAL)

        logger.error(f"Sandbox not healthy after {timeout}s: {check_url}")
        return False

    # ------------------------------------------------------------------
    # Stop (C6)
    # ------------------------------------------------------------------

    def stop(self, container_id: str, deploy_method: str = None):
        """Stop and remove sandbox container or compose stack.

        Args:
            container_id: Container ID or compose service name.
            deploy_method: If "project_compose", runs ``docker compose down``.
        """
        if (
            deploy_method == "project_compose"
            and hasattr(self, "_compose_file")
            and self._compose_file
            and os.path.isfile(self._compose_file)
        ):
            compose_file = self._compose_file
            logger.info(f"Stopping compose stack: {compose_file}")
            self._docker_cmd(
                ["compose", "-f", compose_file, "down", "--rmi", "local", "--volumes"],
                timeout=60,
            )
            logger.info(f"Compose stack stopped: {compose_file}")
            return

        # Standard container cleanup
        ok, output = self._docker_cmd(["stop", "-t", "10", container_id], timeout=30)
        if ok:
            self._docker_cmd(["rm", "-f", container_id], timeout=15)
            logger.info(f"Sandbox container stopped and removed: {container_id}")
        else:
            # Try rm -f as fallback
            self._docker_cmd(["rm", "-f", container_id], timeout=15)
            logger.warning(f"Sandbox stop output: {output[:200]}")

    def cleanup_image(self, test_id: int):
        """Remove sandbox image."""
        image_tag = f"sandbox-{test_id}"
        ok, output = self._docker_cmd(["rmi", "-f", image_tag], timeout=30)
        if ok:
            logger.info(f"Sandbox image removed: {image_tag}")
        else:
            logger.warning(f"Failed to remove sandbox image: {output[:200]}")
