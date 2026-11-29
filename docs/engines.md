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

## OSV-Scanner

OSV-Scanner runs as `osv-scanner scan source --format json --recursive
<root>` (plus `--offline` with `--offline`). For manifests that are not locks
(`requirements.txt`, `pom.xml`), OSV-Scanner 2.x resolves the transitive
dependencies itself through deps.dev and reports them in a separate result
entry of type `unknown`, at the versions it picked on the day of the scan.
Checked with OSV-Scanner 2.7.1: for `flask==3.0.3` / `requests==2.31.0` it
adds `certifi 2026.7.22` and `idna 3.9.0`; for a `pom.xml` with
`spring-boot-starter-web 2.5.0` and `jackson-databind 2.9.8` it adds 15
packages with 111 advisories (Tomcat, Spring, logback, SnakeYAML, ...), which
`--no-resolve` would lose (Maven has no common lockfile, and the built-in
parser reads only direct dependencies with literal versions).

code-audit keeps that coverage but never presents such a version as pinned
in the project. A package of an `unknown` entry that no project file pins
becomes a record with `resolvedBy: "osv-scanner"`, no line (the report shows
`<manifest> (resolved by osv-scanner...)`, SARIF names the file without a
region, MCP `audit_findings` adds `resolved_by` and `pinned: false`;
`start_line` is only the manifest's first line), and no SBOM component. How
much it counts depends on how deterministic the resolution is:

| Ecosystem | Resolution | Record |
|---|---|---|
| Maven (`pom.xml`) | Determined by the POM (nearest-wins, parent and BOM `dependencyManagement`): the version Maven would install. | `dependencyPath: "transitive, resolved by osv-scanner from pom.xml"`, confidence `medium`: counted in the headline and the exit code like other dependency findings. |
| PyPI (`requirements.txt`) and any other | An unpinned sub-dependency floats with the newest release at install time; the version is the one on the day of the scan. | `dependencyPath: "transitive, resolved by osv-scanner from requirements.txt, not pinned in this project"`, confidence `low`: a low-confidence candidate, outside the headline and the exit code (unless `--min-confidence low`). |

OSV-Scanner 2.7.1 resolves only `pom.xml` and `requirements.txt`; a
`build.gradle`, a `package.json` without a lockfile and a `pyproject.toml`
are not resolved (checked on Linux). A version range in a POM is resolved by
OSV-Scanner like Maven would, on the day of the scan.

The SBOM lists what the project's own files declare, so **Maven transitive
dependencies are in the advisories but not in the SBOM**, and neither are
resolved PyPI versions. A warning per manifest names the resolved packages,
and the engine row of `coverage.json` counts them. A version that another
project file of the same ecosystem pins (a `requirements-dev.txt`) is
reported once, at that pin, not as resolved. When osv-scanner resolved a
`pom.xml`, the built-in parser's "Maven results are partial" and "no matching
lockfile found" warnings for it say so. `verify-fix` resolves the manifest
again with osv-scanner to check such a record (see
[docs/reports.md](reports.md)). Pin Python
sub-dependencies in a lockfile (`pip-compile`, `uv lock`, `poetry lock`) to
have them checked as installed versions.

## Trivy

[Trivy](https://trivy.dev) (Apache-2.0) is used for two things only:

- **Misconfigurations** of Dockerfiles, Kubernetes manifests, Helm charts,
  CloudFormation and Azure ARM templates (Terraform only with
  `--trivy-terraform`, see below), reported as findings of category `config`.
- **Licenses** of the packages it finds in lockfiles, returned as typed
  records (`ExternalLicenseRecord`: package, version, license strings, file)
  for the license model. The Trivy engine applies no license policy, and
  license records are not findings.

Vulnerability scanning (covered by OSV-Scanner and the built-in OSV.dev
check) and secret scanning (covered by Gitleaks and the built-in detectors)
are switched off.

### Two runs

Trivy is run twice, at the same time: once with `--scanners misconfig`,
once with `--scanners license`. A failure of the license run (for example
Trivy refusing to start its jar analyzer because its Java database was never
downloaded and `--skip-java-db-update` forbids the download) loses only the
license records: the engine is `partial` in `coverage.json`, with
`license scan failed (...)` in its detail and a warning. A failure of the
misconfiguration run makes the engine `failed` (or `timeout`); the license
records of a successful license run are still returned. Each run has its own
time limit (5.5 minutes); as they run in parallel, the scan waits for Trivy
at most one limit plus a short kill grace, and a run that times out does not
cost the other one its results. Trivy before 0.53 keeps its scan cache in a
single database file that two processes cannot open at once: there the
license run gets a private `--cache-dir`.

### Command line

```
trivy fs --scanners misconfig|license --format json --output <private file>
         --exit-code 0 --quiet --timeout 5m
         --skip-db-update --skip-java-db-update --offline-scan
         misconfig run: --misconfig-scanners azure-arm,cloudformation,dockerfile,helm,kubernetes,terraformplan-json,terraformplan-snapshot
                        [+ terraform with --trivy-terraform] [+ ansible online on Trivy >= 0.69]
                        [--skip-check-update]
         [--config <empty file> --ignorefile <empty file>]
         [--disable-telemetry --skip-version-check]
         <root>
```

| Flag | Why | When |
|---|---|---|
| `fs` | Scan a local directory | always |
| `--scanners misconfig` / `license` | One scanner per run; no vulnerability or secret scanning | always |
| `--format json --output <file>` | The report goes to a file in a private temporary directory (`code-audit-trivy-*`, mode 0700, removed afterwards; swept by a later run if the scan was killed), so an `output:` setting cannot redirect it | always |
| `--exit-code 0` | Exit code 0 means the scan ran, whatever it found | always |
| `--quiet`, `--timeout 5m` | No progress output; Trivy's own time limit (code-audit kills it after 5.5 minutes) | always |
| `--skip-db-update`, `--skip-java-db-update` | The vulnerability databases are not needed | always |
| `--offline-scan` | No API requests to identify dependencies | always |
| `--misconfig-scanners` without `terraform` | Trivy's Terraform scanner downloads the remote modules named in the scanned files (git, https, ssh, registries) with the user's own git and ssh configuration, outside code-audit's git hardening, and has no flag to turn that off. The built-in Terraform rules cover Terraform | misconfig run, every mode |
| `terraform` added | Opt-in: `code-audit scan --trivy-terraform` (CLI only). Refused with `--offline`, `--profile quick` and `--untrusted` (exit code 2) | misconfig run, on request |
| `ansible` added | A default scanner since Trivy 0.69; not reviewed for network use, so only online and trusted. Offline and untrusted runs do not check Ansible files | misconfig run, online, trusted, Trivy >= 0.69 |
| `--skip-check-update` | Use the checks bundle already cached, or the one embedded in the binary; do not fetch it | misconfig run, `--offline`, `--untrusted` |
| `--config`, `--ignorefile` (empty files) | The repository's `trivy.yaml` and `.trivyignore` are not read; Trivy also runs in a private working directory | `--untrusted` |
| `--disable-telemetry`, `--skip-version-check` | No usage data, no update check | Trivy 0.63 and later (the flags do not exist before) |

Release differences:

- `--skip-check-update` exists since Trivy 0.51; before that it was
  `--skip-policy-update` (still accepted as a deprecated alias). The version
  printed by `trivy --version` decides which is passed; an unrecognised
  version gets the current name.
- `TRIVY_DISABLE_TELEMETRY=true`, `TRIVY_SKIP_VERSION_CHECK=true` and
  `TRIVY_NO_PROGRESS=true` are always set in Trivy's environment (Trivy reads
  every flag from a `TRIVY_*` variable; a release without the flag ignores
  it). No other `TRIVY_*` variable of the caller's environment is passed on.
- `trivy --version` (the discovery probe) runs in an empty private directory
  with the minimal environment, so a `trivy.yaml` in the directory code-audit
  was started from cannot affect it.
- Without network (`--offline`, `--untrusted`) the proxy variables
  (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and lower-case forms) point to a
  closed local port, so any request Trivy might still make fails.

Online and without `--untrusted`, Trivy may update its checks bundle (from
`mirror.gcr.io` by default, or the repository named in `trivy.yaml`), as it
does when run by hand.

Flags verified against the Trivy CLI reference of `trivy filesystem`
(`docs/docs/references/configuration/cli/trivy_filesystem.md` in the Trivy
repository, releases 0.50.0 to 0.76.2; <https://trivy.dev/docs/latest/references/configuration/cli/trivy_filesystem/>),
the configuration precedence and `TRIVY_*` variables
(<https://trivy.dev/docs/latest/configuration/>), telemetry
(<https://trivy.dev/docs/latest/advanced/telemetry/>) and network use
(<https://trivy.dev/docs/latest/advanced/air-gap/>).

### Repository configuration

Without `--untrusted` (also with `--offline`), Trivy reads `trivy.yaml` and
`.trivyignore` from the audited root, like the other engines read theirs: the
repository is the user's own. The scan warns when one is present (`... trivy
reads it and may report less because of it`), and their SHA-256 is recorded
in `run.json` (`toolConfig`) so that `verify-fix` notices a change. Flags on
the command line take precedence over `trivy.yaml`, so it cannot change the
output file, format, scanners, misconfiguration scanners or exit code. It can
still do what Trivy lets a configuration file do: filter severities, skip
files and directories, name another ignore file, load custom Rego checks from
the repository, set Trivy's cache directory or a Trivy server, and pick the
checks bundle repository (online). Files a `trivy.yaml` names are not part of
the `toolConfig` hash. Scan a repository you do not trust with
`--untrusted`, which gives Trivy an empty configuration and ignore file.

Trivy also honours `trivy:ignore:<check>` comments in IaC files, and no flag
turns that off (also with `--untrusted`). The scan reads the IaC files of the
inventory (at most 5,000 files, 64 MiB; not files inside chart archives) and
warns when it finds such comments. The built-in IaC rules do not honour them.

### Findings

Only failed checks (`Status: FAIL`) are used; with `--include-non-failures`
in a `trivy.yaml`, passes are dropped.

| Field | Source |
|---|---|
| `ruleId` | `trivy:<ID>`, the ID in one stable form: `KSV017`, `AVD-KSV-0017` and `KSV-0017` (the form of current releases) are all `trivy:KSV-0017`; `DS002` is `trivy:DS-0002`, `AVD-AWS-0086` is `trivy:AWS-0086`. `provenance.rule` keeps the ID as reported |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`; anything else is `low` |
| `confidence` | `high`; `medium` when the result is placed on another file (below) |
| `file`, lines | `Target`, `CauseMetadata.StartLine` / `EndLine` (checked like every external line number). A check about the file as a whole (Trivy gives no line, for example "no USER instruction") is reported on line 1 and marked `provenance.unplaced: true` |
| `cwe` | `CWE-16` (Configuration), always |
| `evidence` | The first cause line of `CauseMetadata.Code`, else the message; redacted like other external evidence |
| `message`, `remediation` | `Message` (else `Description`), `Resolution`; one line, capped, redacted |
| `references` | `PrimaryURL` only when it is `https://` on `avd.aquasec.com` or `github.com`, plus the CWE |

Paths are checked against the audit root. A result outside it is dropped
with a warning. A result in a packaged chart (`chart.tgz:templates/pod.yaml`)
is reported on the archive, line 1. A result in a remote Terraform module is
reported where the audited tree uses the module (`CauseMetadata.Occurrences`)
when Trivy says so, else dropped with a warning; both are `unplaced`.
Duplicate results are reported once. At most 20,000 misconfigurations and
50,000 license records are read from a report of at most 64 MiB; each entry
is parsed on its own, so a malformed one is dropped without affecting the
rest.

**Scope.** Trivy scans the whole root, code-audit does not. A result in a
file the scan does not cover is not used: below a default-excluded directory
(`node_modules/`, `vendor/`, `dist/`, `build/`, ... ; with `--untrusted`
these are scanned and their results kept), below any `.audit/` or `.git/`
directory, in the run's output directory, or a file recognised as code-audit
output. The count is in the engine's coverage detail (`N outside the scan
scope not used`) and in a warning. Results that are kept get the same path-context confidence lowering as
built-in findings (test, docs and example paths one step, vendored and
generated paths to low, with the same `path-context:<context>` reasons, and
none with `--untrusted` or `--include-tests`), with one difference: Trivy's
own `CRITICAL` does not exempt a result from it.

### Deduplication with the built-in IaC rules

Trivy results take no part in the cross-engine dedupe. After every other
merge of the scan, an explicit map (`TRIVY_BUILTIN_MAP` in
`packages/core/src/external/trivy.ts`) pairs Trivy checks with built-in
rules that test the same condition, for example:

| Trivy | Built-in |
|---|---|
| `KSV-0017` privileged | `k8s-privileged-container` |
| `KSV-0001` privilege escalation | `k8s-allow-privilege-escalation` |
| `KSV-0008`, `KSV-0009`, `KSV-0010` host IPC / network / PID | `k8s-host-network` |
| `KSV-0011`, `KSV-0018` no CPU / memory limit | `k8s-missing-resource-limits` (hotspot) |
| `DS-0002` root user | `dockerfile-no-user`, `dockerfile-user-root` |
| `DS-0001` `:latest` tag | `dockerfile-latest-tag`, `dockerfile-untagged-base-image` |
| `AWS-0107` open ingress | `tf-sg-open-ssh`, `tf-sg-admin-port-open` (hotspots) |
| `AWS-0086`, `0087`, `0091`, `0093` S3 public access block | `tf-s3-public-access-block-disabled` |

A Trivy result of a mapped check is recorded on a hit of a listed rule only
when that hit is a counted finding: kind `finding`, not suppressed, and with
a confidence (after path context) at or above the run's `--min-confidence`.
It must also be at the same place:

- when Trivy names the resource (`CauseMetadata.Resource`, for example
  `aws_kms_key.logs`) and the hit's own Terraform block can be read, both
  are the same resource and the lines overlap;
- otherwise the hit's line lies inside Trivy's range and that range covers
  at most 50 lines (a range over a whole Pod would reach other containers).

The hit keeps everything that identifies it: rule id, fingerprint, kind,
location, evidence, CWE, confidence, status and the merges already made, so
baselines, ignore entries and verdicts still apply. Only its severity can
rise to Trivy's; `trivy` is added to `provenance.engines` and the Trivy rule
id (`trivy:KSV-0017`) to `provenance.rules`. A result without a line of its
own (`unplaced`) never folds.

Every other result is a finding of its own (`trivy:<ID>`) and is never
merged with anything. When it has a partner that does not count (a hotspot,
a hit below `--min-confidence`, for example in a test path), it stays a full
finding so that a hotspot or a down-weighted hit cannot take it out of the
headline and `--fail-on`; the partner's rule id is recorded in
`provenance.relatedRule`, and the result takes the partner's CWE when the
partner is a finding (CWE-16 otherwise). Pairs that only partly match are not mapped: KSV-0030 (seccomp
profile not set) and `k8s-seccomp-unconfined`, KSV-0023 (any hostPath) and
`k8s-hostpath-mount`, KSV-0050 (manage RBAC resources) and
`k8s-rbac-escalation-verbs`, AWS-0016 (log validation) and
`tf-cloudtrail-logging-disabled`. Docker Compose and GitHub Actions files are
not scanned by Trivy.

### License records

One record per package (or loose license file) and file, with every
license string Trivy reported for it and Trivy's own category of each
(`forbidden`, `restricted`, ..., `unknown`; informational). Trivy's license
results carry no version: it is read from the lockfile Trivy named, with the
built-in lockfile parsers, when exactly one version of the package is pinned
there. Installed packages (`node_modules/`) are never read for versions.
License records from the whole root are returned, including default-excluded
directories; what the license model does with them is its decision.

### Limits

- Trivy is not installed by code-audit. Install it from your package manager
  or the official release page; `code-audit doctor` shows whether it was
  found.
- Terraform files are checked by the built-in rules only, unless
  `--trivy-terraform` is given (online, trusted scans).
- With `--offline` or `--untrusted`, the checks are those of the cached
  bundle or of the Trivy binary, and Ansible files are not checked by Trivy
  (0.69 and later check them online).
- License records carry a version only when exactly one version of the
  package is pinned in the lockfile Trivy named. Loose license files are
  only reported with `--license-full`, which code-audit does not pass.
- On a machine where Trivy never downloaded its Java database, the license
  run can fail on a repository that contains `.jar` files; the
  misconfiguration results are not affected.
- `verify-fix` cannot re-run Trivy: a Trivy finding is `inconclusive`
  (`no-engine`); a built-in finding that recorded a Trivy result is checked
  with its built-in rule.
- With Trivy installed, a default scan runs it twice in parallel (up to 5.5
  minutes).
