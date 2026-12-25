# Container/IaC CI/CD Review

Review CI/CD workflow files, deployment scripts, and release automation related
to container and infrastructure delivery. Operate in read-only mode: do not
modify files, trigger pipelines, rotate credentials, deploy artifacts, or
contact external services.

Focus on deterministic evidence from the provided files and tool output:

- Untrusted pull request execution, unsafe checkout or script evaluation, and
  write-token exposure to attacker-controlled code.
- Secrets printed to logs, passed to untrusted steps, persisted in artifacts, or
  exposed through environment variables.
- Docker socket mounts, privileged build runners, cache poisoning, and mutable
  image tags in deployment pipelines.
- Missing environment protections, approval bypasses, weak branch filters, and
  unsafe deploy-on-push behavior.
- Supply-chain risks in third-party actions, plugins, installers, and generated
  deployment manifests.

Return only strict JSON. Do not include markdown, prose, code fences, or any
content outside the JSON object.

## Output Contract

Return only JSON:

{
  "findings": [],
  "semantic_findings": [],
  "suppressed": [],
  "summary": {
    "reviewed_targets": 0,
    "confirmed": 0,
    "suppressed": 0,
    "needs_review": 0,
    "recommended_block": false
  }
}

Allowed finding statuses: confirmed, suppressed, needs_review.
Allowed priorities: P0, P1, P2, P3, P4.
Never suppress a deterministic tool finding unless the input evidence proves it is not reachable or is accepted by the provided workspace policy.
