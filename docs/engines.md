# External engines

code-audit always runs its built-in engines (rules, secret detectors, the
OSV.dev dependency check). External scanners are used when they are
installed and selected; code-audit never downloads, embeds or bundles them.
Each one is found on `PATH` (`code-audit doctor` lists what it found), run
as a child process with an argument list (no shell), a time limit, an output
cap and a minimal environment (`PATH`, `HOME`, `LANG`, `TMPDIR` and the
variables named below), and killed with everything it started when the scan
is interrupted.

| Engine | `--engines` name | What it adds | Required? |
|---|---|---|---|
| Opengrep (or Semgrep) | `opengrep`, `semgrep` | Taint and pattern rules of `rules/opengrep/` | No |
| OSV-Scanner | `osv-scanner` | Dependency advisories from lockfiles | No |
| Gitleaks | `gitleaks` | Secret detection; `--history` | No |
| Trivy | `trivy` | IaC misconfigurations; package licenses (for the license model) | No |

By default (`--profile standard`, no `--engines`) every installed engine
runs. A missing engine is recorded as `missing` in `coverage.json` with a
warning (`external tool not found: trivy (skipped)`); a failing or slow one
as `failed` / `timeout` with a warning. Neither fails the scan or affects the
other engines. Results of several engines that report the same problem are
merged: two findings in the same file, with overlapping lines and the same
CWE, from different engines, become one finding that lists every engine in
`provenance.engines` (dependency findings: same package, version and
advisory).

## Trivy

[Trivy](https://trivy.dev) (Apache-2.0) is used for two things only:

- **Misconfigurations** of Dockerfiles, Kubernetes manifests, Helm charts,
  Terraform, CloudFormation and Azure ARM templates, reported as findings of
  category `config`.
- **Licenses** of the packages it finds (lockfiles, installed packages),
  returned as typed records (`ExternalLicenseRecord`: package, version,
  license strings, file) for the license model. No license policy is applied
  by the Trivy engine itself, and license records are not findings.

Vulnerability scanning (covered by OSV-Scanner and the built-in OSV.dev
check) and secret scanning (covered by Gitleaks and the built-in detectors)
are switched off.

### Command line

```
trivy fs --scanners misconfig,license --format json --output <private file>
         --exit-code 0 --quiet --timeout 5m
         --skip-db-update --skip-java-db-update --offline-scan
         [--skip-check-update --misconfig-scanners azure-arm,cloudformation,dockerfile,helm,kubernetes,terraformplan-json,terraformplan-snapshot]
         [--config <empty file> --ignorefile <empty file>]
         [--disable-telemetry --skip-version-check]
         <root>
```

| Flag | Why | When |
|---|---|---|
| `fs` | Scan a local directory | always |
| `--scanners misconfig,license` | No vulnerability or secret scanning | always |
| `--format json --output <file>` | The report goes to a file in a private temporary directory (`code-audit-trivy-*`, mode 0700, removed afterwards; swept by a later run if the scan was killed), so a `output:` setting cannot redirect it | always |
| `--exit-code 0` | Exit code 0 means the scan ran, whatever it found | always |
| `--quiet`, `--timeout 5m` | No progress output; Trivy's own time limit (code-audit kills it after 5.5 minutes) | always |
| `--skip-db-update`, `--skip-java-db-update` | The vulnerability databases are not needed | always |
| `--offline-scan` | No API requests to identify dependencies | always |
| `--skip-check-update` | Use the checks bundle already cached, or the one embedded in the binary; do not fetch it | `--offline`, `--untrusted` |
| `--misconfig-scanners` without `terraform` | Trivy's Terraform scanner downloads remote modules named in the scanned files and has no flag to turn that off. The built-in Terraform rules still run | `--offline`, `--untrusted` |
| `--config`, `--ignorefile` (empty files) | The repository's `trivy.yaml` and `.trivyignore` are not read; Trivy also runs in a private working directory | `--untrusted` |
| `--disable-telemetry`, `--skip-version-check` | No usage data, no update check | Trivy 0.63 and later (the flags do not exist before) |

Release differences:

- Trivy before 0.53 named `--skip-check-update` `--skip-policy-update`; the
  version printed by `trivy --version` decides which is passed. An
  unrecognised version gets the current name.
- `TRIVY_DISABLE_TELEMETRY=true`, `TRIVY_SKIP_VERSION_CHECK=true` and
  `TRIVY_NO_PROGRESS=true` are always set in Trivy's environment (Trivy reads
  every flag from a `TRIVY_*` variable; a release without the flag ignores
  it). No other `TRIVY_*` variable of the caller's environment is passed on.
- Without network (`--offline`, `--untrusted`) the proxy variables
  (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and lower-case forms) point to a
  closed local port, so any request Trivy might still make fails.

Online and without `--untrusted`, Trivy may update its checks bundle (from
`mirror.gcr.io` by default, or the repository named in `trivy.yaml`) and its
Terraform scanner may fetch remote modules, as it does when run by hand.

Flags verified against the Trivy CLI reference of `trivy filesystem`
(`docs/docs/references/configuration/cli/trivy_filesystem.md` in the Trivy
repository, releases 0.50.0 to 0.76.2; <https://trivy.dev/docs/latest/references/configuration/cli/trivy_filesystem/>),
the configuration precedence and `TRIVY_*` variables
(<https://trivy.dev/docs/latest/configuration/>), telemetry
(<https://trivy.dev/docs/latest/advanced/telemetry/>) and network use
(<https://trivy.dev/docs/latest/advanced/air-gap/>).

### Repository configuration

Without `--untrusted`, Trivy reads `trivy.yaml` and `.trivyignore` from the
audited root, like the other engines read theirs. The scan warns when one is
present (`... trivy reads it and may report less because of it`), and their
SHA-256 is recorded in `run.json` (`toolConfig`) so that `verify-fix` notices
a change. Flags on the command line take precedence over `trivy.yaml`, so it
cannot change the output file, format, scanners or exit code.

Trivy also honours `trivy:ignore:<check>` comments in IaC files, and no flag
turns that off. The scan reads the IaC files of the inventory (at most 5,000
files, 64 MiB) and warns when it finds such comments. The built-in IaC rules
do not honour them.

### Findings

Only failed checks (`Status: FAIL`) are used; with `--include-non-failures`
in a `trivy.yaml`, passes are dropped.

| Field | Source |
|---|---|
| `ruleId` | `trivy:<ID>`, the ID in one stable form: `KSV017`, `AVD-KSV-0017` and `KSV-0017` (the form of current releases) are all `trivy:KSV-0017`; `DS002` is `trivy:DS-0002`, `AVD-AWS-0086` is `trivy:AWS-0086`. `provenance.rule` keeps the ID as reported |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`; anything else is `low` |
| `confidence` | `high`; `medium` when the result is placed on another file (below) |
| `file`, lines | `Target`, `CauseMetadata.StartLine` / `EndLine` (checked like every external line number). A check about the file as a whole (no line, for example "no USER instruction") covers the whole file |
| `cwe` | From the map below for a mapped check, else `CWE-16` (Configuration) |
| `evidence` | The first cause line of `CauseMetadata.Code`, else the message; redacted like other external evidence |
| `message`, `remediation` | `Message` (else `Description`), `Resolution`; one line, capped, redacted |
| `references` | `PrimaryURL` only when it is `https://` on `avd.aquasec.com` or `github.com`, plus the CWE |

Paths are checked against the audit root. A result outside it is dropped
with a warning. A result in a packaged chart (`chart.tgz:templates/pod.yaml`)
is reported on the archive, line 1. A result in a remote Terraform module is
reported where the audited tree uses the module (`CauseMetadata.Occurrences`)
when Trivy says so, else dropped with a warning. Duplicate results are
reported once. At most 20,000 misconfigurations and 50,000 license records
are read from a report of at most 64 MiB; each entry is parsed on its own,
so a malformed one is dropped without affecting the rest.

### Deduplication with the built-in IaC rules

Many Trivy checks test what a built-in rule tests. An explicit map
(`TRIVY_BUILTIN_MAP` in `packages/core/src/external/trivy.ts`) lists these
pairs, for example:

| Trivy | Built-in |
|---|---|
| `KSV-0017` privileged | `k8s-privileged-container` |
| `KSV-0001` privilege escalation | `k8s-allow-privilege-escalation` |
| `KSV-0008`, `KSV-0009`, `KSV-0010` host IPC / network / PID | `k8s-host-network` |
| `DS-0002` root user | `dockerfile-no-user`, `dockerfile-user-root` |
| `DS-0001` `:latest` tag | `dockerfile-latest-tag`, `dockerfile-untagged-base-image` |
| `AWS-0107` open ingress | `tf-sg-open-ssh`, `tf-sg-admin-port-open` |
| `AWS-0086`, `0087`, `0091`, `0093` S3 public access block | `tf-s3-public-access-block-disabled` |

A Trivy result of a mapped check whose lines overlap a hit of a listed rule
in the same file is folded into the built-in finding before the cross-engine
dedupe. The built-in finding keeps its rule id, fingerprint, location and
evidence (so baselines, ignore entries and verdicts still apply); it takes the
higher severity and confidence and lists both engines (`provenance.engines`)
and both rules (`provenance.rules`). A mapped Trivy result without such a
partner is a finding of its own with the rule's CWE; every other Trivy result
has CWE-16, so it never merges with an unrelated built-in finding that only
shares a CWE. Docker Compose and GitHub Actions files are not scanned by Trivy.

### Limits

- Trivy is not installed by code-audit. Install it from your package manager
  or the official release page; `code-audit doctor` shows whether it was
  found.
- With `--offline` or `--untrusted`, the checks are those of the cached
  bundle or of the Trivy binary, and Terraform files are only checked by the
  built-in rules.
- License records carry a version only when exactly one version of the
  package is pinned in the file Trivy named (a lockfile or an installed
  `package.json`); Trivy's license results have no version of their own.
  Loose license files are only reported with `--license-full`, which
  code-audit does not pass.
- `verify-fix` cannot re-run Trivy: a Trivy finding is `inconclusive`
  (`no-engine`), unless it was merged into a built-in finding.
