<div align="center">

# LianSec (砺安)

**Local-First, Clone-and-Run Application Security & Penetration Testing Platform**

*SAST · Software Supply Chain (SCA / SBOM) · Container & IaC · AI Agent / MCP Audit · Native Pentest Workspace*

[中文文档](README.md) · [English](README_EN.md) · [Architecture](docs/ARCHITECTURE.md) · [AI Model Setup](docs/AI-CONFIGURATION.md) · [Security Policy](SECURITY.md)

[![Platform](https://img.shields.io/badge/Platform-Linux%20AMD64-087568?style=flat-square)](#requirements)
[![Docker Compose](https://img.shields.io/badge/Docker%20Compose-All--in--One-14283a?style=flat-square)](#quick-start)
[![Frontend](https://img.shields.io/badge/Frontend-React%2019%20%2B%20TypeScript%20%2B%20Vite-0b8274?style=flat-square)](#repository-layout)
[![Backend](https://img.shields.io/badge/Backend-FastAPI%20%2B%20Celery%20%2B%20PostgreSQL-1d3557?style=flat-square)](#repository-layout)

</div>

---

## Overview

**LianSec** is a self-hosted application security platform built for local and internal environments. It brings together SAST code auditing, SBOM/SCA dependency analysis, Container & IaC checks, AI Agent / Skill / MCP extension auditing, posture tracking, and an integrated CyberStrikeAI native penetration testing workspace in a single portable Linux AMD64 Docker Compose stack.

All container images are built cleanly from public official base images with pinned, SHA-256-verified security binaries—no private registries or external tarballs required.

## Key Capabilities

- **SAST Source Audit**: Semgrep + Gitleaks static analysis with optional AI-assisted candidate review and false-positive triage.
- **Software Supply Chain (SCA / SBOM)**: Syft SBOM generation, Grype & Trivy vulnerability matching, license inventory, and dependency path analysis.
- **Container & IaC Security**: Checkov, TFLint, Kubesec, and Trivy checks for Dockerfiles, Kubernetes manifests, and Terraform.
- **AI Agent & Extension Audit**: Static rules, optional model review, and isolated non-root sandbox (`cap_drop: ALL`) runtime inspection for Skills, MCP servers, plugins, and AI agents.
- **Native Pentest Workspace**: Integrated CyberStrikeAI workspace (pinned commit `664de13`) with session bridging, automatic tool-availability reconciliation, one-click platform project binding, syncing pentest findings into the main Vulnerability Ledger / ASPM risk score, isolated credentials/volumes, and Markdown/DOCX/XLSX report exports.
- **Governance & Reporting**: Deduplicated finding ledger, SLA tracking, project group topology, SRC report inbox & periodic verification, RBAC permission groups, and OIDC SSO.

## Screenshots

| Light Theme — Security Overview | Dark Theme — Security Overview |
| :---: | :---: |
| ![Light Dashboard](docs/images/dashboard-light.png) | ![Dark Dashboard](docs/images/dashboard-dark.png) |

| Model Access Configuration | Native Pentest Workspace |
| :---: | :---: |
| ![Model Settings](docs/images/model-settings.png) | ![Pentest Workspace](docs/images/pentest-workspace.png) |

## Quick Start

### Requirements

- Docker Engine 24+ with Docker Compose v2 (`linux/amd64` containers)
- Python 3.9+ (for `scripts/init-env.py`)
- Recommended: 4+ CPU cores, 8 GB+ RAM, 25 GB free disk space

### 3-Step Launch

```bash
git clone https://github.com/hezia1/liansec-appsec.git
cd liansec-appsec
python scripts/init-env.py
docker compose up -d
```

Open the web console:

- **Main Platform**: `http://127.0.0.1:18677` (initial admin credentials are generated in `.env`)
- **Pentest Workspace**: Click **渗透测试** from the sidebar (`/pentest`), which bridges your session to `http://127.0.0.1:18681`

### First-Time Setup After Launch

1. **Enter Your AI Model Endpoint & API Key**: AI analysis is enabled by default (`AI_EXTERNAL_ENABLED=true`) with no bundled secrets. Go to **系统设置 → 模型接入** (and the Pentest Workspace Settings separately) to enter your own model base URL, model ID, and API key. No outbound model requests are made until you save your own credentials.
2. **Manually Download Vulnerability Databases**: To keep container images slim and prevent silent background downloads, vulnerability databases are **not** baked into the images and automatic updates are off by default. Before running SCA/container scans, manually download them once either via **系统设置 → 引擎与漏洞库更新 → 立即更新** in the UI or via CLI:

```bash
docker compose --profile init-dbs run --rm init-dbs
```

### Upgrading an Existing Deployment

If you have already cloned and launched LianSec, pull the latest commits and rebuild/recreate updated containers—your local `.env` and all persistent data volumes are preserved automatically:

```bash
# 1. Pull the latest updates
cd liansec-appsec
git pull origin main

# 2. Rebuild changed images and recreate containers (keeps all volumes & data)
docker compose up -d --build

# 3. Verify all services are healthy
docker compose ps
```

To speed up routine upgrades when only the web portal, API, or pentest workspace changed (skipping the heavier `worker` rebuild):

```bash
docker compose up -d --build frontend backend pentest
```

> [!TIP]
> **Safe Upgrade Notes**:
> - **Keep your existing `.env`**: `.env` is gitignored and untouched by `git pull`. Do **not** regenerate secrets with `init-env.py --force`; if new optional variables appear in `.env.example`, append only what you need.
> - **All data & migrations are preserved**: `pg-data`, `app-data`, `tool-updates`, and `pentest-data` remain intact across `docker compose up -d --build`. Backend database migrations and pentest tool reconciliation run automatically on startup. **Never run `docker compose down -v`**, which deletes all volumes.
> - **Custom Compose project name**: If you deployed with `-p <project-name>`, pass the same `-p <project-name>` when upgrading. Hard-refresh the browser (`Ctrl+F5` / `Cmd+Shift+R`) after frontend updates.

### Optional Build Variants (`core` vs `kali` Pentest Toolkit)

Set in `.env` before running `docker compose build`:

- `INCLUDE_MULTI_JDK=true` — Adds Temurin JDK 11 & 17 to the scan worker for legacy Gradle 6/7 Java projects (default builds with JDK 21 only).
- `PENTEST_TOOLS=core` *(default)* vs `PENTEST_TOOLS=kali`:
  - **`core` (default, slim)**: Ships **15 ready-to-run Web/API & network tools** (`nmap`, `subfinder`, `httpx`, `feroxbuster` with bundled 446-path Web/API wordlist, `nuclei` with update-check disabled, `sqlmap`, `http-framework-test`, `dnslog`, `execute-python-script` with preinstalled `httpx`/`requests`/`bs4`/`pyjwt`/`cryptography`/`lxml` & `venv`, `strings`, `objdump`, `xxd`, `exec`). Uninstalled extended tools are automatically hidden at container startup so the AI agent never wastes turns calling missing binaries.
  - **`kali` (extended CLI suite)**: Builds on `kalilinux/kali-rolling` with **50+ CLI security tools**, adding deep Web/API tools (`ffuf`, `gobuster`, `dirsearch`, `nikto`, `katana`, `dalfox`, `arjun`, `paramspider`, `amass`, `dnsenum`, `fierce`, `wafw00f`, `whatweb`, `wpscan`, `xsser`, `wordlists`), network/intranet/password tools (`hydra`, `masscan`, `rustscan`, `netexec`, `smbmap`, `enum4linux-ng`, `impacket`, `responder`, `rpcclient`, `bloodhound.py`, `john`, `hashcat`), and binary/forensics tools (`radare2`, `gdb`, `pwntools`, `ROPgadget`, `ropper`, `checksec`, `binwalk`, `exiftool`, `foremost`, `steghide`).

To enable the full Kali pentest toolset without rebuilding the rest of the stack or losing `pentest-data` history:

```bash
# Set PENTEST_TOOLS=kali in .env, then rebuild only the pentest service:
docker compose build pentest && docker compose up -d pentest
```

On restart, the startup reconciler automatically re-enables newly installed tools on existing `pentest-data` volumes while preserving any tools you manually disabled in the UI.

## Repository Layout

- `app/backend/` — FastAPI API, Celery workers, scan plugins, sandbox runner, and report services
- `app/frontend/` — React 19 + TypeScript + Vite SPA with unified light/dark design system
- `deploy/portable/` — 6 slim Linux AMD64 multi-stage Dockerfiles, Nginx template, and entrypoints
- `engines/pentest/` — Pinned CyberStrikeAI upstream (`664de13`, Apache-2.0) + LianSec integration layer
- `scripts/` — Environment initializer (`init-env.py`) and pentest build preparation scripts
- `tests/` — Hardening, portability, and result integrity tests

## Third-Party Attributions & Legal Notice

- The penetration testing workspace integrates **CyberStrikeAI** (commit `664de13eb8864de7c87fbb9cee5c98d1c6abcb54`) under the **Apache License 2.0**. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [engines/pentest/upstream/LICENSE](engines/pentest/upstream/LICENSE).
- **Authorized Use Only**: Use LianSec exclusively on codebases, systems, and environments where you have explicit authorization. See [SECURITY.md](SECURITY.md).
