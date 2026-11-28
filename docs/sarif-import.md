# Importing SARIF from other scanners

`code-audit` can read the SARIF 2.1.0 output of other scanners (CodeQL,
Semgrep, Trivy, Checkov, Snyk Code and any other tool that writes SARIF) and
turn the results into findings of a run. Imported findings go through the
same dedupe, redaction, path context, ignore file, baseline, review and
reports as the findings of the built-in engines. code-audit never runs the
other scanner: it only reads the file it wrote.

## Commands

```sh
# A new run that holds only the imported results (root: --root, default the
# working directory). Exit code as for `scan`: 1 when a finding reaches
# --fail-on and --min-confidence.
code-audit import codeql.sarif trivy.sarif --root .

# Scan and import in one run.
code-audit scan . --import codeql.sarif --import semgrep.sarif

# Add the results to an existing run (exit code 0). Findings on the same
# lines with the same CWE are merged; the run's files are rendered again.
code-audit import checkov.sarif --into <run-id> --root .
```

| Flag | Meaning |
|---|---|
| `--into <run-id\|run-dir>` | Import into a stored run instead of writing a new one. The run keeps its own thresholds and settings: `--out`, `--format`, `--fail-on`, `--min-confidence`, `--lang`, `--untrusted`, `--no-baseline`, `--no-ignore-file` and `--include-tests` are refused with `--into`. |
| `--root <dir>` | The audit root. Without `--into`: the project the results belong to. With `--into`: confirms the root of a run directory that is not `<root>/.audit/<run-id>`, as for the other run commands. |
| `--tool-name <name>` | Engine name `import:<name>` for every run of every file, instead of the `tool.driver.name` of the SARIF file. |
| `--json` | Print the result as JSON. |

Over MCP, `audit_start` takes `import: ["path", ...]`; every path must be
inside the audit root (see [mcp.md](mcp.md#audit_start)). There is no
separate MCP tool for importing, so an agent cannot import an arbitrary file
into a finished run.

## Limits

| Limit | Value | When exceeded |
|---|---|---|
| Size of one SARIF file | 64 MiB | `SARIF_TOO_LARGE` |
| Files per import | 20 | `SARIF_TOO_MANY_FILES` |
| Results per import (all files) | 50,000 | the rest are dropped with a warning |
| Nesting depth of arrays and objects | 64 | `SARIF_TOO_DEEP` (checked before parsing) |
| Message, help text | 2,000 characters | cut, with `…` |
| Audited file read for evidence | 8 MiB | the finding is kept with `[evidence not read: ...]` |

Other errors: `SARIF_NOT_FOUND`, `SARIF_UNREADABLE`, `SARIF_NOT_UTF8` (the
file must be UTF-8; UTF-16 is refused), `SARIF_INVALID_JSON`, `SARIF_INVALID`
(no `runs` array, or a `version` other than 2.1.x). Every file is checked
before anything is written; the CLI exits with code 2 and prints the code.
A result that cannot be used is dropped and counted; the counts by reason are
a warning of the run and are recorded in `run.json` (`args.imports[]`).

## Mapping

| Finding field | From |
|---|---|
| `ruleId` | `import:<tool>:<rule>`: `<tool>` from `tool.driver.name` (or `--tool-name`), `<rule>` from `ruleId` / `rule.id` / the rule at `ruleIndex`, both reduced to `[a-z0-9-]` (`js/sql-injection` becomes `js-sql-injection`, `CKV_AWS_20` becomes `ckv-aws-20`). |
| `provenance.engine` | `import:<tool>`; `provenance.rule` keeps the original rule id (characters outside identifiers and paths replaced by `?`), `provenance.version` the tool version. |
| `title` | `<tool>: <rule>`, built from the id parts only: a title is shown outside the MCP untrusted-content wrapper, so no text of the file reaches it. |
| `severity` | See below. `cvss` holds `security-severity` when present. |
| `confidence` | `properties.precision` of the result, else of the rule: `very-high` / `high` → high, `medium` → medium, `low` / `very-low` → low; otherwise medium. |
| `cwe` | The first of: a tag `external/cwe/cwe-89`, `CWE-89` or `CWE-89: ...` in `properties.tags` (result, then rule); a `properties.cwe` value; a rule relationship whose target id is `CWE-89`, or `89` in a component named `CWE`. |
| `category` | `secrets` when a tag is `secret(s)` or the rule id names a secret; `config` for Checkov, Trivy, KICS, tfsec, Terrascan, Hadolint, kube-linter, Kubescape or a tag `iac`, `misconfiguration`, `terraform`, `kubernetes`, `dockerfile`; otherwise `sast`. |
| `file`, `startLine`, `endLine` | The first `physicalLocation` (see Locations). |
| `evidence` | The start line of the audited file itself, redacted like scan evidence. A `snippet` in the SARIF file is never used. |
| `message` | `message.text` (or `markdown`, or the rule's `messageStrings` entry, `{0}` arguments filled in), else the rule's short description; see Untrusted text. |
| `remediation` | The rule's `help.text` (or `fullDescription`), else a generic sentence. |
| `references` | The rule's `helpUri` when it is a plain `https://` URL, and the CWE. |
| `status`, `suppression` | A result with an accepted suppression (no status, or `accepted`; not `underReview` or `rejected`) is imported as `suppressed` with `suppression.source: "sarif"` and the justification as the reason. With `--untrusted` (`untrusted` over MCP) it is imported as active, with `provenance.sarifSuppressed: true`. |
| `provenance.sarifBaselineState` | `new`, `unchanged` or `updated` from `baselineState`. A result with `baselineState: "absent"` (no longer present in the producing tool's own comparison) is dropped and counted. |
| `tags` | Never taken from the file: a SARIF file cannot set `malicious-intent` or any other classification label of code-audit. |

Results of `kind` `pass` or `notApplicable` are dropped and counted.

### Severity

The most specific statement wins:

1. `properties["security-severity"]` of the result, then of the rule (a
   CVSS-style score, number or numeric string 0 to 10): ≥ 9 critical, ≥ 7
   high, ≥ 4 medium, > 0 low, 0 info;
2. `properties.severity` of the result, then of the rule, when it names a
   level: `critical`; `high` or `error` → high; `medium`, `moderate` or
   `warning` → medium; `low`, `note` or `recommendation` → low; `info`,
   `informational` or `none` → info;
3. `level` of the result, else the rule's `defaultConfiguration.level`, else
   the SARIF default `warning`: `error` → high, `warning` → medium, `note` →
   low, `none` → info.

### Locations

- `artifactLocation.uri` (or the artifact at `artifactLocation.index`) with
  `uriBaseId` resolved through `originalUriBaseIds` (a base may name another
  base, up to four levels). A `uriBaseId` that is not defined, such as
  `%SRCROOT%` without a definition, stands for the audit root.
- Relative paths are resolved against that base; an absolute path or a
  `file://` URI (no host, or `localhost`) is accepted when it is inside the
  root, and then made relative. Percent-encoding is decoded first.
- The real path, every symbolic link followed, must be inside the audit root
  and be a regular file. Anything else - `../../etc/passwd`, `file:///etc/...`,
  a link that leaves the root, `https://` and other schemes, a missing file,
  a directory - drops the result.
- A start line past the end of the file drops the result (the SARIF file is
  stale); an end line past the end is cut to the last line.
- A result without a file location is dropped and counted.

## Dedupe and identity

- In a scan, active imported findings take part in the cross-engine dedupe
  (`crossEngineDedupe`): a result on overlapping lines of the same file with
  the same CWE as a finding of another engine is merged into it, and the
  merged finding lists `import:<tool>` in `provenance.engines`. When a
  code-audit engine's finding is involved it keeps its rule id, fingerprint,
  evidence and status; severity and confidence become the higher of the two.
  Two imported tools reporting the same weakness on the same lines merge in
  the same way.
- Results the producing tool suppressed are kept out of the dedupe, so a
  suppression in an imported file can never suppress another engine's
  finding.
- Fingerprints are computed as for every other finding: `sha256(ruleId +
  file + evidence)`. Importing the same SARIF file again, or a new version of
  it in which the code did not change, gives the same fingerprints: a
  baseline and `.code-audit-ignore` entries (by fingerprint or by rule id
  `import:<tool>:<rule>`) work for imported findings.
- `--into`: a result whose fingerprint the run already has is not added
  again; one that matches an existing finding is merged into it (its id,
  fingerprint and verdicts stay); the others become new findings with the
  next free ids. The new findings get path context, the run's ignore file
  (recorded as `args.ignoreFileApplied` since 0.5.0; for older runs the
  repository's `.code-audit-ignore` when the run applied it) and, when the run
  used a baseline, `baselineState`. What was added is kept in
  `imported-findings.json` of the run.

## Untrusted text

Everything in a SARIF file is data. Messages, help texts and suppression
justifications are redacted with the shared secret redaction, made one line
(line breaks become spaces; control and bidi characters become U+FFFD), cut to
2,000 characters, and any run of three or more `<` or `>` is shortened to two
(so the MCP wrapper delimiters `<<<...>>>` cannot be spelled); an `@` before
a name gets a zero-width space after it (no mentions in a pull request
comment). Markdown and SARIF reports escape the text as they escape every
repository-derived string, and the MCP tools return `message` and `evidence`
inside the untrusted-content wrapper. Tokens quoted in warnings (dropped
locations, file names) keep only identifier and path characters.
