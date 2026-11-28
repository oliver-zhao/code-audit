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
| Size of all SARIF files of one import | 64 MiB together (CLI `import --max-sarif-mib <n>`; not settable over MCP) | `SARIF_TOO_LARGE`, checked before any file is read; files are then read, checked, parsed and mapped one at a time |
| JSON values in one file (containers, elements, members) | 2,000,000 | `SARIF_TOO_COMPLEX`, refused in one pass over the text, before it is parsed |
| Elements of a `results` / `runs` / `rules` / `locations` array | 50,000 / 1,000 / 50,000 / 1,000 | `SARIF_TOO_MANY_ELEMENTS`, refused before parsing |
| Files per import | 20 | `SARIF_TOO_MANY_FILES` |
| Results per import (all files) | 50,000 | the rest are dropped (`over-limit`), import partial |
| Nesting depth of arrays and objects | 64 | `SARIF_TOO_DEEP` (checked before parsing) |
| Message, help text | 2,000 characters | cut, with `…` |
| Message template expansion (`{0}` arguments) | output stops at 8,000 characters before it is cut to 2,000; each argument at most 500 characters; at most 200 placeholders | the rest of the template is not expanded |
| SARIF runs per import (all files) | 1,000 | later runs are dropped (`too-many-tools`), import partial |
| Distinct tools per import | 20 | runs of further tools are dropped (`too-many-tools`), import partial |
| Time to map the results | 60 s | the rest are dropped (`time-limit`), import partial |
| Estimated JSON size of the imported findings | 40 MiB | `SARIF_RUN_TOO_LARGE`: the import is refused, nothing is written |
| findings.json of the run after the import | 64 MiB (half the run store's read limit) | `SARIF_RUN_TOO_LARGE`: refused, nothing is written |
| run.json, coverage.json, report.md, results.sarif after the import | the run store's limit (128 MiB), checked for every file before the first is written, in `scan --import`, `code-audit import` and `--into` | `SARIF_RUN_TOO_LARGE`: refused, nothing of the run is written (a scan leaves only its failed state) |
| Rule help recorded in run.json | 8 KiB (UTF-8) per rule, 4 MiB per import | not recorded; counted in `rulesNotRecorded` with a warning |
| Text of one finding in results.sarif | 2,500 characters (message, rule help) | cut, with `…` |
| Audited file read for evidence | 8 MiB | the finding is kept with `[evidence not read: ...]` |
| Evidence cache | 64 MiB of file text, least recently used out; each audited file is read once per SARIF run, and a file over 1 MiB is kept as text with line offsets (only the lines around the evidence line are built) | — |

Other errors: `SARIF_NOT_FOUND`, `SARIF_UNREADABLE`, `SARIF_NOT_UTF8` (the
file must be UTF-8; UTF-16 is refused), `SARIF_INVALID_JSON` (with the
position only: the text around the error is never quoted), `SARIF_INVALID`
(no `runs` array, or a `version` other than 2.1.N), `SARIF_OUTSIDE_ROOT` (over
MCP: the file is checked again, inside the root, when it is read). Every file
is checked before anything is written; the CLI exits with code 2 and prints
the code. A result that cannot be used is dropped and counted under a fixed
reason (`no-location`, `not-a-file-uri`, `outside-root`, `not-a-file`,
`bad-path`, `excluded-path`, `bad-region`, `line-past-end`, `not-applicable`,
`absent`, `malformed`, `error`, `too-many-tools`, `over-limit`,
`time-limit`); nothing about a single result (a path too long to resolve, a
link loop, no permission) can abort the import or the scan. The counts are a
warning of the run - reasons and numbers only, never text of the SARIF file -
and are recorded in `run.json` (`args.imports[]`).

`code-audit import --into` writes every changed run file to a temporary name
first, checks each one (size, and that the run store reads it back), and
only then renames them into place (`imported-findings.json` first), keeping
a backup of each file it replaces until the end. When a rename fails, the
files already renamed are restored from their backups and every temporary
file and backup is removed (`RUN_STORE_WRITE`): a refused or failed import
leaves the run as it was. Adding findings (`add-finding`, `audit_add_finding`) and importing
take the same run lock as verdicts, so two writers never give out the same
finding id.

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
| `remediation` | The rule's `help.text` (or `fullDescription`) when it has at most 300 characters; a longer one is cut to 300 in each finding and recorded in full once per rule in `run.json` (`args.imports[].rules`). Else a generic sentence. |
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
- A start line that is present but not a positive integer (`0`, `2.5`, `"3"`,
  `1e400`) drops the result (`bad-region`); a missing region means line 1.
- Evidence is never read from `.git/`, `.audit/` or, unless the audit is
  untrusted, the directories a scan skips (`node_modules`, `vendor`, `dist`,
  `build`, ...): such results are dropped (`excluded-path`).
- A start line past the end of the file drops the result (the SARIF file is
  stale); an end line past the end is cut to the last line.
- A result without a file location is dropped and counted.

## Dedupe and identity

One rule for `scan --import` and `import --into` (in a scan the imported
results are folded in after the ignore file is applied, exactly as `--into`
folds them into a stored run): an imported result merges into a code-audit
finding on overlapping lines with the same CWE, and the code-audit finding
keeps its identity, status and baseline state. When that finding is taken
out of the counts - suppressed by the ignore file, or (in a stored run)
dismissed by a reviewer - it absorbs the imported result only when the
result **starts inside the finding's own lines**; otherwise the result stays
a separate, active finding, so an ignore entry for one flaw never swallows
another tool's result for a different flaw that merely overlaps. Findings
suppressed by inline comments or by an imported SARIF file, and hotspots,
take nothing in. An imported result does not undo the placeholder demotion of a
built-in secret finding it merges into. A merged finding lists at most 100
rule ids in `provenance.rules`.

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

## Where the import shows

- A merged finding lists every engine: `Engines: builtin-rules + import:codeql`
  in report.md, `properties.engines` in results.sarif, `engines` and
  `imported_from` on `audit_findings` items, `provenance.engines` in
  findings.json.
- `audit_status`, `audit_report` (summary), `code-audit status` and the scan
  summary count the import: `Imported SARIF: N result(s) in M finding(s): X
  merged into code-audit findings, Y standalone` (`imports` in JSON).
- The SARIF files named with `--import` / `import` (or `import` of
  `audit_start`) are input, not source: the scan skips exactly those files,
  by path ("imported SARIF file" in the skipped files of coverage.json).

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
