# Documentation index

## User documentation

Current for this version of the code.

| Document | Content |
|---|---|
| [../README.md](../README.md) | What the tool is, quick start, engines, hosts, CI, configuration reference, limits. |
| [reports.md](reports.md) | Files of a run, the counting model, report layout, confidence adjustments. |
| [rules.md](rules.md) | How built-in rules work, the rule file schema, adding a rule, the finding / hotspot policy. |
| [mcp.md](mcp.md) | The MCP server: tools, arguments, result shapes. |
| [surface.md](surface.md) | The entry inventory (routes, mounts, MCP tools) and the coverage ledger: what is listed, limits, measured accuracy, check areas, read receipts, the entry rule format. |
| [sbom-licenses.md](sbom-licenses.md) | `code-audit sbom` / `scan --sbom`: CycloneDX 1.6 and SPDX 2.3 SBOMs; the dependency license policy and its findings. |
| [vex.md](vex.md) | VEX (OpenVEX v0.2.0, CycloneDX VEX): sources, matching, effect on dependency findings, limits. |
| [typosquat.md](typosquat.md) | The typosquatting check (`dep-typosquat`): what is compared, matching, the popular-packages list and its sources, limits. |
| [sarif-import.md](sarif-import.md) | `code-audit import` / `scan --import`: SARIF of other scanners as findings, mapping, limits, dedupe. |
| [skill-scan.md](skill-scan.md) | `code-audit skill`: vetting a skill or plugin before install, verdicts, archive and git handling. |
| [maven.md](maven.md) | Maven: the resolved dependency list next to a `pom.xml` (`dependency-tree.json`, `lockfile.json`) that has transitive dependencies checked; how to generate it and keep it current in CI. |
| [engines.md](engines.md) | Optional external engines; Trivy (misconfigurations and licenses): flags, offline and untrusted behaviour, dedupe with the built-in IaC rules. |
| [releasing.md](releasing.md) | For maintainers: the steps of a release (tag, GitHub Release, npm) and the check that they agree. |
| [agent-benchmark.md](agent-benchmark.md) | For maintainers: `scripts/agent-benchmark.mjs`, how many known vulnerabilities an AI agent finds with and without code-audit; arms, scoring, isolation, cost caps, and what the numbers do not prove. |
| [upload.md](upload.md) | `code-audit upload`: the summary of a run for a monitoring service; the payload (schemaVersion 1), what is never sent, answers and exit codes. |
| [dependency-fix.md](dependency-fix.md) | `code-audit fix`: changing the dependency advisories a patch or minor upgrade closes (npm, pnpm); what runs and how it is contained, refusals, the checks, the result files, the example pull request workflow, limits. |
| [unattended-review.md](unattended-review.md) | **Design proposal, not implemented:** review of findings by a coding agent in CI with nobody present; what such a verdict may and may not do. |
| [base-images.md](base-images.md) | Dockerfile base images: what the built-in rules check from the text (tag, digest, end of life), the end-of-life table, and what needs an image scanner. |
| [security-model.md](security-model.md) | Threat model, guarantees and non-guarantees, repository-controlled mechanisms. |
| [github-action.md](github-action.md) | The GitHub Action: inputs, outputs, diff mode, permissions, fork pull requests, comments, threat model. |
| [../CHANGELOG.md](../CHANGELOG.md) | Changes per release. |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Development setup, tests, rule contributions. |
| [../SECURITY.md](../SECURITY.md) | Reporting a vulnerability. |
| `../adapters/<host>/README.md` | Per-host installation details and verification status. |

## Results and known limits

What changed in release 0.11.0, and its known limits, is in
[../CHANGELOG.md](../CHANGELOG.md) and the "Limits" section of the
[README](../README.md#limits). The two reports below come from earlier
development stages (before 0.3.0). They record measured results on public
repositories and the known limits at that time; their rule counts and
results predate the 0.3.0 rule expansion.

| Document | Content |
|---|---|
| [M4_REPORT.md](M4_REPORT.md) | Real-project results, report layout, host adapters, trust hardening; verification and known limits. |
| [PY1_REPORT.md](PY1_REPORT.md) | Python support: rules, taint rules, dependency parsers; results on public Python projects; known limits. |
