# Third-Party Notices & Attributions

LianSec integrates and orchestrates the following third-party open-source projects. All rights and licenses remain with their respective authors.

---

## 1. Vendored Upstream Source

### CyberStrikeAI
- **Path**: `engines/pentest/upstream/`
- **Pinned Baseline Commit**: `664de13eb8864de7c87fbb9cee5c98d1c6abcb54`
- **License**: Apache License 2.0 (full text preserved at [`engines/pentest/upstream/LICENSE`](engines/pentest/upstream/LICENSE))
- **Integrity Manifest**: [`provenance/pentest-upstream-20261117.json`](provenance/pentest-upstream-20261117.json) (1,161 files verified via SHA-256 during image build)
- **Integration Boundary**: LianSec keeps the upstream tree unmodified and applies session bridging, branding, timeout, and report adapters in `engines/pentest/integration/` at build time.

---

## 2. Container-Packaged Open-Source Security Tools

The portable Linux AMD64 Dockerfiles install pinned releases of the following upstream open-source tools (each governed by its own upstream license):

| Component | Usage in LianSec | Upstream Project |
| --- | --- | --- |
| **Semgrep** | SAST static code analysis | `semgrep/semgrep` (LGPL-2.1) |
| **Gitleaks** | Secret & credential detection | `gitleaks/gitleaks` (MIT) |
| **Syft** | SBOM generation | `anchore/syft` (Apache-2.0) |
| **Grype** | Vulnerability matching on SBOMs | `anchore/grype` (Apache-2.0) |
| **Trivy** | Container, filesystem & IaC scanning | `aquasecurity/trivy` (Apache-2.0) |
| **Checkov** | Infrastructure-as-Code static analysis | `bridgecrewio/checkov` (Apache-2.0) |
| **TFLint** | Terraform linter | `terraform-linters/tflint` (MPL-2.0) |
| **Kubesec** | Kubernetes manifest security scoring | `controlplaneio/kubesec` (Apache-2.0) |
| **Nuclei** | Template-based vulnerability scanning | `projectdiscovery/nuclei` (MIT) |
| **httpx** | HTTP probing in pentest workspace | `projectdiscovery/httpx` (MIT) |
| **Subfinder** | Subdomain discovery in pentest workspace | `projectdiscovery/subfinder` (MIT) |
| **Feroxbuster** | Content discovery in pentest workspace | `epi052/feroxbuster` (MIT) |
| **Nmap / SQLMap** | Network & SQL injection testing tools | Nmap / SQLMap upstream licenses |
| **PostgreSQL / Redis / Nginx** | Storage, task queue, reverse proxy | PostgreSQL / BSD / 2-Clause BSD |
