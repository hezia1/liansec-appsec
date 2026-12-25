#!/usr/bin/env python3
"""Generate a secure local .env file from .env.example for portable Docker Compose startup.

Standard library only. Never overwrites an existing .env unless --force is passed.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]

SECRET_GENERATORS = {
    "POSTGRES_PASSWORD": lambda: secrets.token_urlsafe(24),
    "SUPER_ADMIN_PASS": lambda: secrets.token_urlsafe(16),
    "JWT_SECRET": lambda: secrets.token_hex(32),
    "AGENT_SCAN_SECRET_KEY": lambda: secrets.token_hex(32),
}


def generate_env(
    template_path: Path,
    output_path: Path,
    *,
    project_name: str | None = None,
    port: int | None = None,
    pentest_port: int | None = None,
    force: bool = False,
) -> dict[str, str]:
    if output_path.exists() and not force:
        raise FileExistsError(f"{output_path} already exists (pass --force to overwrite)")
    if not template_path.is_file():
        raise FileNotFoundError(f"Template not found: {template_path}")

    generated: dict[str, str] = {}
    lines: list[str] = []
    effective_port = port or 18677

    for raw_line in template_path.read_text(encoding="utf-8").splitlines():
        if not raw_line or raw_line.lstrip().startswith("#") or "=" not in raw_line:
            lines.append(raw_line)
            continue
        key, _, value = raw_line.partition("=")
        key = key.strip()
        if key in SECRET_GENERATORS and not value.strip():
            new_val = SECRET_GENERATORS[key]()
            generated[key] = new_val
            lines.append(f"{key}={new_val}")
        elif key == "COMPOSE_PROJECT_NAME" and project_name:
            lines.append(f"{key}={project_name}")
        elif key == "LIANSEC_PORT" and port is not None:
            lines.append(f"{key}={port}")
        elif key == "LIANSEC_PENTEST_PORT" and pentest_port is not None:
            lines.append(f"{key}={pentest_port}")
        elif key == "CORS_ORIGINS" and port is not None:
            lines.append(f"{key}=http://127.0.0.1:{effective_port},http://localhost:{effective_port}")
        else:
            lines.append(raw_line)

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    try:
        output_path.chmod(0o600)
    except OSError:
        pass
    return generated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Initialize .env for portable LianSec deployment.")
    parser.add_argument("--template", type=Path, default=ROOT / ".env.example")
    parser.add_argument("--output", type=Path, default=ROOT / ".env")
    parser.add_argument("--project-name", default=None, help="Override COMPOSE_PROJECT_NAME (e.g. liansec-stage)")
    parser.add_argument("--port", type=int, default=None, help="Override LIANSEC_PORT (e.g. 18690)")
    parser.add_argument("--pentest-port", type=int, default=None, help="Override LIANSEC_PENTEST_PORT (e.g. 18691)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing .env")
    args = parser.parse_args(argv)

    try:
        generated = generate_env(
            args.template,
            args.output,
            project_name=args.project_name,
            port=args.port,
            pentest_port=args.pentest_port,
            force=args.force,
        )
    except FileExistsError as exc:
        print(f"[init-env] {exc}", file=sys.stderr)
        return 1

    print(f"[init-env] Created {args.output}")
    if "SUPER_ADMIN_PASS" in generated:
        print("[init-env] Generated random credentials in .env (including SUPER_ADMIN_PASS and JWT_SECRET).")
        print("[init-env] Inspect .env locally to retrieve the initial admin password; never commit .env to Git.")
    print("[init-env] Next step: docker compose up -d")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
