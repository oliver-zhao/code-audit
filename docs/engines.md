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
| TruffleHog | `trufflehog` | Secret detection (more detectors); `--verify-secrets`; `--history` | No |

By default (`--profile standard`, no `--engines`) every installed engine
runs. A missing engine is recorded as `missing` in `coverage.json` with a
warning (`external tool not found: trivy (skipped)`); a failing or slow one
as `failed` / `timeout` with a warning (`trufflehog exited with code 1; its
results were not used`, `trivy was killed by signal SIGSEGV; ...`; a tool's
own output is never quoted when it can hold secrets). Neither fails the scan
or affects the other engines. Results of several engines that report the same problem are
merged: two findings in the same file, with overlapping lines and the same
CWE, from different engines, become one finding that lists every engine in
`provenance.engines` (dependency findings: same package, version and
advisory). A dependency finding is a
[malicious package](reports.md#malicious-packages) when the built-in OSV.dev
lookup or OSV-Scanner says so, also after a merge in which only one of them
saw the malicious record; Trivy results are not classified.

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
| PyPI (`requirements.txt`) and any other | An unpinned sub-dependency floats with the newest release at install time; the version is the one on the day of the scan. | `dependencyPath: "transitive, resolved by osv-scanner from requirements.txt, not pinned in this project"`, confidence `low`: a low-confidence candidate, outside the headline and the exit code (unless `--min-confidence low`). No verdict raises it: a `confirmed` or `likely` verdict is recorded and shown, but the repository does not say which version is installed, so the record stays low confidence until the project pins the version. |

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
`pom.xml` that has no resolved dependency list next to it, the built-in
parser's "Maven has no lockfile" warning for it says so. (The built-in engine checks the transitive dependencies of a `pom.xml`
itself when a resolved dependency list is committed next to it: see
[maven.md](maven.md).) `verify-fix` resolves the manifest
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

A report is used only when it has a known shape: an object with a `Results`
array, or, for a tree without config files or packages, an object without
`Results` but with Trivy's `SchemaVersion` and `ArtifactName` (what Trivy
0.76.2 writes for an empty directory). Anything else at the top level (a
JSON array, a renamed `Results`, a `Results` with no object in it) makes that
run `failed` with a warning (`trivy report had an unexpected shape; ...`),
never an empty success: a format change of a new Trivy release must not read
as "no misconfigurations". Inside `Results`, entries that are not objects,
have no `Class` or `Target`, or have none of `Misconfigurations` /
`MisconfSummary` (config) or `Licenses` (license) are counted in a warning,
and a `SchemaVersion` other than 2 is warned about; the rest of the report
is used.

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

Each run also gets a private `TMPDIR` inside its `code-audit-trivy-*`
directory. Trivy keeps the remote Terraform modules it downloads
(`--trivy-terraform`) in `$TMPDIR/.aqua/cache`; with the private `TMPDIR`
they are fetched again for every scan and removed with the run, instead of
being shared through `/tmp/.aqua/cache` with other scans and other users of
the machine. Trivy's own cache (`~/.cache/trivy`: the checks bundle) is not
affected.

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

`--offline-scan` does not stop Trivy's Terraform scanner from downloading
remote modules (checked with Trivy 0.76.2: a raw `trivy fs --offline-scan`
over a registry module still runs `git ls-remote` and connects to
`registry.terraform.io`). Leaving `terraform` out of `--misconfig-scanners`
is what keeps the default scan from fetching them.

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
| `confidence` | `high`; `medium` when the result is placed on another file (below) or a Helm result's place was inferred |
| `file`, lines | `Target`, `CauseMetadata.StartLine` / `EndLine` (checked like every external line number, and clamped to the length of the file). A check about the file as a whole (Trivy gives no line, for example "no USER instruction") is reported on line 1 and marked `provenance.unplaced: true`. Helm: see below |
| `cwe` | `CWE-16` (Configuration), always |
| `evidence` | The first cause line of `CauseMetadata.Code`, else the message; for a Helm result the template's own line; for a remote module the line where the module is used; for a file in an archive the message. Redacted like other external evidence |
| `message`, `remediation` | `Message` (else `Description`), `Resolution`; one line, capped, redacted |
| `references` | `PrimaryURL` only when it is `https://` on `avd.aquasec.com` or `github.com`, plus the CWE |

Paths are checked against the audit root. A result outside it is dropped
with a warning. A result in a packaged chart (`chart.tgz:templates/pod.yaml`)
is reported on the archive, line 1. A result in a remote Terraform module is
reported where the audited tree uses the module (`CauseMetadata.Occurrences`)
when Trivy says so, else dropped with a warning; both are `unplaced`.
**Helm charts.** Trivy renders a chart and reports the lines of the
rendered manifest, not of the template: values are substituted, a
`# Source:` line comes first, `{{ if }}` blocks disappear, so the numbers
drift (Trivy 0.76.2 reported `- name: c` of line 7 of a template as line 8)
and the quoted code holds rendered values (from `values.yaml`) that are not
in the template. For a result of a Helm target the first cause line Trivy
quoted is looked up in the template (indexed once per file):

1. Only the `---` documents that may hold the rendered resource are
   searched: those whose `kind:` is the resource's or cannot be read
   (templated), and whose `metadata.name` is the resource's or cannot be
   read. The resource is `CauseMetadata.Resource`, else the Kubernetes kind
   and name the message gives, in any of Trivy's forms (`Container 'x' of
   Deployment 'x'`, `of 'deployment' 'x' in 'default' namespace`,
   `container "x" of deployment "x"`, `deployment x in default namespace`).
   When it cannot be told, every document is searched. The document is
   **confirmed** only when the file has one document, or exactly one
   document may hold the resource and its literal `kind:` is the
   resource's; a document with a templated kind or name never confirms a
   match for a resource it cannot be shown to hold.
2. Candidates are template lines with the first cause line's text (without
   a `{{ }}` expression) or its YAML key (`- name:`, `image:`).
3. Each candidate is scored by how much of the rest of the cause block
   follows it in order, at the same relative indentation (the same text
   counts more than the same key). The reported number only breaks ties:
   the rendered manifest is longer than the template (`include ... |
   nindent` expands), so it is not a reliable guide.

Outcomes:

- `exact`: the first cause line's text, one best candidate, in the
  confirmed document of the rendered resource. Confidence `high`; folds
  like any other result.
- `inferred`: any other best candidate. Confidence `medium`, `unplaced`.
- `resource`: candidates that cannot be told apart, or none, in a known
  document: the document's first line, confidence `medium`, `unplaced`.
- `none`: line 1, confidence `medium`, `unplaced`.

A result that is not `exact` never folds into a built-in hit and is never
dropped as a duplicate: two resources can land on one guessed line, and an
imprecise (marked) place is better than a lost result. Exact results of two
resources are not duplicates either. The resource (`kind/namespace/name`,
in `provenance.helmResource`) is part of a Helm result's fingerprint, so the
scan's fingerprint dedupe never merges results of two resources that land on
one line with the same evidence; results Trivy names no resource for get an
occurrence number in the fingerprint instead. The end line is the last cause line
matched, else the start plus the reported length, kept inside the document
and the file. The evidence is always the template's own line, and
`provenance.helmPlacement` names the outcome. A scan with guessed places
warns with the count of each outcome.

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
partner is a finding (CWE-16 otherwise). For `relatedRule` only, a partner
that does not count may also start up to three lines above Trivy's range (a
hotspot on the `containers:` line or a resource's opening line, Trivy's
range on the list item or attribute below it), in the same resource when
both can be told. Pairs that only partly match are not mapped: KSV-0030 (seccomp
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

## TruffleHog

[TruffleHog](https://github.com/trufflesecurity/trufflehog) (AGPL-3.0) adds
secret detectors to the built-in ones and Gitleaks. It is run as the user's
own executable, as a separate process; code-audit contains none of its code
or patterns. The security side (what is read, masked and never written) is
in [security-model.md](security-model.md#trufflehog-engine-and---verify-secrets).
Tested with TruffleHog 3.100.1 on Linux x86_64.

### Command line

```
trufflehog filesystem <root> --json --no-update --no-verification
           [--no-ignore-tag]                                (--untrusted, when `trufflehog --help` lists it)
trufflehog filesystem <root> --json --no-update --exclude-paths=<private file>
                                                            (scan --verify-secrets)
```

The working directory is the root; `TMPDIR` is a private
`code-audit-trufflehog-*` directory (mode 0700) removed afterwards. Output is
read from the pipe (at most 64 MiB, 10,000 results), never written to disk.
The time limit is 10 minutes. Exit code 0 is success; anything else, a
signal or a timeout makes the engine `failed` / `timeout` with a warning
(`trufflehog exited with code 1; its results were not used`), and neither
stdout nor stderr is quoted.

### What it scans

TruffleHog walks the whole root itself, including `.git/` (its object
files) and `node_modules/`: without `--verify-secrets` code-audit passes no
exclusion, and drops afterwards every result in `.git/` and (unless
`--untrusted`) in the directories the scan excludes by default
(`node_modules/`, `vendor/`, `dist/`, `build/`, ...), with a warning that
gives the count. With `--verify-secrets` the same directories are excluded
up front through `--exclude-paths`, so nothing there is read or sent to a
provider. Results outside the root, without a file, or with a URL as file
are dropped with a warning.

Placement and confidence:

- A result is placed on the line where its value is (the reported line when
  the value is there, else the nearest occurrence), with confidence
  `medium`; `high` only when TruffleHog verified it live.
- An obvious placeholder value goes to `low` (`placeholder-value`). For the
  rule `generic-api-key`, prose and made-up data go to `low` too
  (`unlikely-value`), and in a test path it goes to `low` like the built-in
  heuristic detectors; see [reports.md](reports.md#path-context-dev-dependencies-and-placeholder-secrets).
- In a generated lockfile (`package-lock.json`, `yarn.lock`, `poetry.lock`,
  ...), an unverified result whose value lies inside a package-hash field
  goes to `low` (`generated-lockfile`). The fields are npm, yarn and pnpm
  `integrity` (also `resolution: {integrity: ...}`), the `#<sha>` of a
  `resolved` URL, yarn and Cargo `checksum`, npm `shasum`, poetry / uv / pdm
  `hash = "sha256:..."`, a Pipfile.lock `hashes` entry and go.sum `h1:`. On
  TruffleHog 3.100.1 such hashes were reported as Box and TLy tokens. A
  line with credentials in a URL (`https://<token>@github.com/...`, with or
  without a password) never qualifies, nor does any other result there, and
  verified results keep their confidence.
- In an archive or a binary file (as the inventory classifies it: a binary
  extension or a NUL byte; a file over the size limit is checked for a NUL
  byte in its first 8 KiB), TruffleHog's line number belongs to a
  decompressed member or to newline bytes of the binary: the result is
  reported on line 1 with the evidence `[redacted secret]`, and the message
  says so. Its confidence does not change, so a secret only TruffleHog can
  see there still counts toward `--fail-on`.

### Merging

- Within TruffleHog: two detectors reporting the same value on the same
  line are one finding listing both rules (`provenance.rules`). So are two
  forms of one credential on one line, when one value contains the other or
  both are connection strings with the same password (JDBC's
  `jdbc:postgresql://host/db?user=u&password=p` and Postgres'
  `postgresql://u:p@host`); never when one of them is verified.
- With the built-in detectors and Gitleaks: by secret value on overlapping
  lines (the same hash, or one value containing the other); when the other
  finding's value is unknown (a private-key block), overlapping lines
  decide. The same value on another line, or a different value on the same
  line, stays a separate finding. Details in
  [security-model.md](security-model.md#trufflehog-engine-and---verify-secrets).

### Verification labels

Only with `scan --verify-secrets` (CLI only; refused with `--offline`,
`--profile quick`, `--untrusted` and over MCP) does a finding carry
`secretVerification`:

| Value | Meaning | Effect |
|---|---|---|
| `verified` | The provider accepted the credential | Confidence `high` (path context still lowers it); report: "verified live by TruffleHog"; kept apart from any finding of a different value |
| `unverified` | Checked, not confirmed live (it may still be valid) | Nothing else changes; report: "checked by TruffleHog, not confirmed live"; carried into merges of related values too |

Without `--verify-secrets` no finding has the field. A merged finding keeps
the strongest state. The history scan (`--history`) never verifies.
