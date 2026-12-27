# Reports and the counting model

How to read the output of a scan: which numbers exist, what lowers a
confidence, how the Markdown report is laid out, and why every output of one
run shows the same numbers. The short version is in the
[README](../README.md#reading-the-result).

## Files of a run

A scan writes a run directory, `<project>/.audit/<run-id>/` by default or
`<out>/<run-id>/` with `--out`:

| File | Content |
|---|---|
| `report.md` | The report for people (`--format md`). |
| `report.html` | The same report as one self-contained page (`--format html`); see [HTML report](#html-report). |
| `findings.json` | Every finding and hotspot with all fields, plus `run.summary` (`--format json`). |
| `results.sarif` | SARIF 2.1.0 for code-scanning tools (`--format sarif`). |
| `coverage.json` | Scanned and skipped files, engines and their status, warnings. |
| `run.json` | Options, thresholds, counts and warnings of the run. |
| `state.json` | Phase and progress (used by `status` and the MCP server while a scan runs). |
| `lines.json` | A salted hash of every line of each file a finding or hotspot is reported in (no source text), for `verify-fix` (see [Fix verification](#fix-verification)). |
| `sbom.cdx.json` / `sbom.spdx.json` | Software bill of materials of the parsed dependencies, with `--sbom cyclonedx` / `--sbom spdx` (see [sbom-licenses.md](sbom-licenses.md)). |
| `verdicts.json`, `agent-findings.json` | Written by `verdict` and `add-finding`; `verify-fix` appends its results to `verdicts.json` (`fixes`). |
| `fix-result.json`, `fix-pr.md` | Written by `code-audit fix --apply`: what was targeted, changed and left, the commands that ran and the checks; and the text for a pull request (see [dependency-fix.md](dependency-fix.md)). Feed no count. |
| `surface.json` | The entry inventory: HTTP routes, router mounts and MCP tools the scan extracted, with file, line, method, path, framework, handler and access hints (see [surface.md](surface.md)). Feeds no count. |
| `surface-ledger.json`, `read-receipts.json` | Written by `cover` / `audit_cover` and by `read` / `search`: the reviewer's conclusions per entry and check area, and which lines the tool handed out. Absent until something is recorded. |

`<project>/.audit/index.json` lists the runs of a project. With
`--latest-link`, `findings.json`, `report.md`, `results.sarif` and
`report.html` are also copied to `<out>/latest/`.

All four report formats are written unless `--format` names some of them.

### HTML report

`report.html` is built from the text of `report.md`: the same sections,
numbers and wording, so the two cannot disagree. It adds a contents list of
the sections, a colour for the severity words, a light and a dark theme
(the browser's setting) and a print layout. It is one file: no script, no
image and nothing loaded from the network (its Content-Security-Policy
refuses those), and no link other than the ones to its own sections. Text
from the audited
repository (file names, code evidence, package names, rationales) reaches
the page as text only. Open it with the `file://` address `code-audit scan`
prints, or send the file to someone: it needs nothing else.

### Terminal output

`code-audit scan` prints the counts, the line that explains the exit code
and where the report is: `Report:` the path of `report.html` (of `report.md`
when the run has no page), `Open:` the same as a `file://` address, and
last, as before, `Report directory:`. Findings are not listed in the
terminal. Warnings go to stderr: the external tools that are not installed
on one line, then the first twenty of the others and how many more there
are (all of them are in the report under "Coverage and Limitations" and in
`run.json`).

While it runs, a scan started on a terminal shows one progress line on
stderr (the step, a bar of the steps done, the seconds so far and a
spinner), which is
removed when the scan ends. It is not shown with `--ci`, when `CI` is set,
with `TERM=dumb` or when stderr is not a terminal, so the output a script
reads is unchanged. The steps that go through the files one by one (the
rules, the secret detectors) show the files done, and the bar advances
inside them.

## The numbers

Every summary — the Markdown cover, the terminal output, `--ci`, the GitHub job
summary, MCP `audit_status` / `audit_report` and `run.summary` in
`findings.json` — uses the same numbers:

| Number | What it counts |
|---|---|
| **Findings** (the headline) | Active findings with confidence at or above `--min-confidence`, broken down by severity and by category: code, secrets, configuration/IaC, dependencies. |
| **Low-confidence candidates** | Active findings below `--min-confidence`. Listed in their own section, never part of the headline and never in the exit code at that threshold. |
| **Hotspots** | Uses of dangerous APIs with no visible attacker input: a reading list for the reviewer. Never counted. |
| **Suppressed / false positive** | Excluded from all of the above; both are always listed in the report: "Suppressed findings" and "Dismissed by review". |
| **License policy findings** | `license-denied` / `license-review` / `license-unknown` (category `license`, see [sbom-licenses.md](sbom-licenses.md)). Never part of any number above; `summary.licenses` counts them, and they count toward the exit code only with `--fail-on-license`. Listed under "Dependencies and licenses". |

- **Dependencies** are counted twice on purpose: as *advisories* (one finding per
  advisory per lockfile entry) and as *vulnerable packages* (distinct
  `package@version`), each split by **dependency scope**: `runtime`,
  `dev`/`optional`, or `unknown` when the manifest does not say (for example a
  plain `requirements.txt`). The Markdown report has one row per vulnerable
  package version per lockfile, runtime first and dev/optional under their own
  heading; per-advisory detail is shown only for critical/high advisories of
  runtime packages. Everything else is in `findings.json` and `results.sarif`.
- **Malicious packages** are dependency findings of their own kind; see
  [Malicious packages](#malicious-packages).
- **Path context**: a finding in a test, docs, example, vendored or generated
  path carries a tag (`` `test` ``, `` `docs` ``, ...) next to its location.
- **Lowered confidence**: when the scan lowers a confidence because of the path
  context, a placeholder value or a dev/optional dependency, the report shows
  it as `high → low` with the reason, and the summary says how many findings
  were lowered, how many of them dropped out of the headline and how many
  dev-dependency advisories were set aside (with the flag that counts them
  again, `--include-dev`). Nothing is removed:
  a repository cannot shrink the totals unnoticed by naming a directory
  `tests/`. Use `--min-confidence low` to count everything.
- **WARNING lines**: whenever something the audited repository contains took a
  finding at or above `--fail-on` out of the exit code, or kept files away
  from the scan, the cover (and the terminal, `--ci` and step summaries) says
  so in a `WARNING` line with the counts and the flag that turns it off. See
  [security-model.md](security-model.md).
- **Verdict status**: a finding with a reviewer's verdict shows its status
  wherever it is listed (top risks, finding details, low-confidence
  candidates, hotspots, dependency rows). A `confirmed` verdict makes the
  confidence high and a `likely` verdict restores the confidence the engine
  reported (at least medium), so a finding the scan had lowered counts again.

- **Dismissed by review**: every finding and hotspot with a `false_positive`
  verdict is listed in its own section once a run has been reviewed: id,
  kind, severity, rule, file, line, reviewer, and the rationale with its
  evidence lines (one escaped line, cut at 300 characters; 500 rows, then a
  count). When any dismissed finding is at severity ≥ `--fail-on`, the cover
  and every summary say `WARNING: N finding(s) at severity ≥ <fail-on> were
  marked false positive by <reviewers> and do not count toward the exit
  code; review the section "Dismissed by review".` (`summary.reductions.
  dismissed` holds the counts and reviewer labels.) A verdict of
  `false_positive` on a `high` or `critical` finding is only accepted with a
  rationale of at least 40 characters and evidence lines, a checked `control`
  location or a `file:line` reference, and only when that evidence is found in
  the cited files (see [docs/mcp.md](mcp.md#evidence-check)). The rationale
  says where the quote was found, or that it was not found or not checked. The reviewer column says when the
  dismissal was independently reviewed, and the rationale shows the control.
- **Entry coverage** (after "Review coverage"), at most four lines, when
  the run has an [entry inventory](surface.md) with something to say: how
  many entry points (routes, mounts, MCP tools) there are and how many are
  fully examined, partly examined and not examined at all; how many carry a
  self-reported conclusion (the cited code was not fetched through the tool)
  or an open follow-up; the first five entries nobody examined (those without
  an access hint first) and the first five self-reported ones, then
  "… N more"; languages with source files where no entry was recognised
  ("not recognised is not none"); and, once the review has started, the
  project-level checks without a conclusion. An entry or check area without
  a recorded conclusion is unexamined, not free of problems. The section
  changes no count and no exit code, and it is not in `findings.json`,
  SARIF or the upload. A run without `surface.json` (made by an earlier
  version), and a project without source in a language the inventory knows,
  has no such section. When `surface.json` is there and cannot be used
  (damaged or edited), the section says that entry coverage is not known.
- **Review coverage** (under the run details), kept to a few lines so a
  reviewed report is no longer than an unreviewed one: the heading names the
  records still open after review (`needs_review`, `proof_gap`) and the
  independently reviewed ones; one line per kind says how many records there
  are, how many have a verdict and how many nobody has reviewed, with the
  rules that have the most unreviewed records. Then, when there are any, one
  line lists the **open proof gaps** (each with the fact the reviewer could
  not establish, `missing`) and one the **disputed verdicts** (the dissenting
  reviewer, status, independence and rationale, also once resolved); each
  shows the first three and then "… N more (see findings.json)". A proof gap
  counts like `needs_review`: active, never a suppression. Once a run has a
  verdict and any finding or hotspot is still unreviewed, a bold line under
  the title says `Review incomplete: ...`, an empty findings section reads
  "Nothing to list in this section. This is not a clean result: ..." and an
  empty dependency section "No vulnerable dependency was found." A plain scan
  that nobody has reviewed keeps the wording it always had. The summary JSON
  (`report --format summary`, `status --json`, MCP) carries the same numbers
  as `triage`. Finding details end with the verdict's structured evidence on
  the same line (at most three trace steps, then "… N more"), whether and
  how it was independently reviewed, and any dispute; a person's decision
  (`code-audit verdict ... --role human --replace`) is shown as "decided by a
  person (<name>)" next to the dissent history. Reviewer text is
  redacted and escaped, and `@mentions` and bare URLs in it are broken with a
  zero-width space so a report posted to GitHub neither pings nor links.

The Markdown report is ordered for reading: summary (the exit-code line, the
count table, the top 10 risks), findings grouped by rule, dependencies,
low-confidence candidates, hotspots, suppressed findings, dismissed by review
(reviewed runs only), fixed since baseline, coverage and warnings. Large groups are shortened in Markdown (a few detail
blocks per rule, then a table); `findings.json` is always complete. In SARIF,
each result carries `properties` (confidence, category, `pathContext`,
`dependencyScope`, `adjustments`) and suppressed results carry `suppressions`
(`inSource` for an inline comment, `external` for the ignore file, and
`external` with the justification `Marked false positive by <reviewer>:
<rationale>` for a `false_positive` verdict). In `findings.json` a record
with a verdict has a `review` object (status, rationale, reviewer, time,
evidence lines, and from verdicts.json schemaVersion 2 `trace`, `control`,
`conditions`, `missing`, `cwe`, `severityOverride`, `primaryStatus`, the
review `history` (newest 50 entries, rationales cut at 300 characters, each
marked `superseded` or `disagreed`), `independentlyReviewed`,
`independentReview`, `independentStatus` (the status the agreeing independent
reviewer recorded: `likely` counts as agreeing with a `confirmed` decision but
is weaker, and the report then says `confirmed (independently reviewed by
<label>: subagent, said likely)`), `disputed`, `dissent` and `disputeOpen`),
always taken from `verdicts.json`. SARIF results with a verdict have
`properties.review` (status, `independentlyReviewed`, `independence`,
`independentStatus`, `missing`, and for a
disputed verdict `disputed`, `disputeOpen` and `dissent`), and the run has
`properties.review` with the unreviewed, open, proof-gap and dispute
counts.

A finding of a rule with a [fix template](rules.md#fix-templates) has `fix`
in `findings.json` (`description`, `description_zh` and, when the rule's
replacement applies to the hit line, `replacements`); its SARIF result has
`fixes` (one `artifactChanges` entry with `replacements`) or, without a
replacement, `properties.fix.description`.

**Top risks** are ordered by severity first, with one entry per rule and one
per vulnerable `package@version` (all its advisories together). At most 3 of
the 10 entries are dependencies and at most 2 belong to one rule, so a long
advisory list cannot push code and secret findings off the list; the entries
passed over fill the list only when nothing else is left. When critical or
high findings are not on the list, the line below it says how many more are
in the sections that follow.

## Malicious packages

A malicious package is not "a version with a known vulnerability": installing
it is already the compromise, and there is no fixed version to upgrade to.
The dependency engines (the built-in OSV.dev lookup and OSV-Scanner) report
it as a dependency finding of its own kind:

| | Ordinary advisory | Malicious package |
|---|---|---|
| `advisoryKind` in `findings.json` | absent | `"malicious-package"` |
| `severity` | From the advisory (CVSS, else its severity word, else `medium`) | Always `critical` |
| `cwe` | The advisory's first CWE, else `CWE-1104` | The advisory's first CWE, else `CWE-506` |
| `title` | `<package>@<version>: <summary>` | `Malicious package: <package>@<version>: <summary>` |
| `remediation` | Upgrade to the fixed version | Remove the package, check whether it was already installed or executed (lockfiles, CI runs, developer machines), rotate the credentials it could reach |
| Dev or optional dependency | Confidence lowered (see below) | Confidence kept: install scripts run for dev and optional dependencies too |

**What counts as malicious.** An advisory group is malicious when an id or an
alias of one of its records starts with `MAL-` (the OpenSSF malicious-packages
database, served by OSV.dev), or when one of its records lists **CWE-506**
(Embedded Malicious Code) in `database_specific.cwe_ids` or in
`affected[].database_specific.cwes` of an entry about the package. Nothing
else is read: no package name, no advisory text.

**Fixed versions.** For a compromised release of a legitimate package (for
example `ua-parser-js` 0.7.29) OSV gives a fixed version. `fixedVersion` keeps
it as data, and the remediation names it after the removal advice ("OSV lists
0.7.30 as the first version without the malicious code"). No report suggests
it as an upgrade.

**Look-alike names.** When the typosquatting check (`dep-typosquat`) also
flags the name of a malicious package, its hotspot says that an advisory of
the scan reports the package as malicious, names the advisory ids, tells to
remove it, and carries the tag `known-malicious` with confidence `high`. Its
fingerprint does not change.

**In the reports.** `report.md` and `report.html` start the dependency section
with a block "Malicious packages" (package, version, scope, advisory ids,
lockfile line, what to do). The note of the block says once what to do with
each of them; the "What to do" cell of a row says "Remove" and, when OSV
gives one, the first version without the malicious code. The same packages stay in the tables below it,
where the "Recommended upgrade" cell says "Remove the package (malicious)".
The top-risk line, the per-advisory detail and the GitHub annotation of
`--ci` say to remove the package instead of naming a version.

**What does not change.** `category` stays `sca`, the rule id stays
`sca-<advisory id>` with a GHSA id preferred over a `MAL-` id, and the
fingerprint is computed as before, so ignore entries, baselines and VEX
statements written for such a finding keep matching. Counts and exit codes
follow from the severity and confidence as for every finding. The upload
payload does not carry `advisoryKind`: it has no new field and no new value
of an existing field. The finding's `title` is part of that payload, so a
receiver sees the title that now starts with "Malicious package: " (and the
severity `critical`).

**Limits.**

- Only `MAL-` ids or aliases and CWE-506 are recognised. An advisory that
  describes malware in other terms stays an ordinary advisory: the GitHub
  advisory for the PyPI package `ctx` ("Malware in ctx") lists only CWE-912
  and is reported as before.
- OSV.dev knows a malicious package only once it was reported; a new one is
  not found.
- An entry in the ignore file or a VEX `not_affected` statement still
  suppresses such a finding like any other dependency finding, and a baseline
  still marks it as existing (`--untrusted` turns the repository's own ignore
  file, baseline and VEX files off).
- `--offline` makes no OSV.dev query, so nothing is reported.
- A version OSV-Scanner resolved from a manifest (not pinned in a project
  file) keeps the lower confidence of such a result.
- Trivy results are not classified: a malicious package Trivy alone reports
  is listed as an ordinary advisory.

## Recommended upgrade and its size

The dependency tables name a **recommended upgrade** per vulnerable package
version, and say how big the step from the installed version is:

| Cell | Meaning |
|---|---|
| `1.2.6 (patch)` | Only the third number (or a later one) changes. |
| `1.4.0 (minor)` | The second number changes. |
| `0.28.0 (minor, 0.x: may be incompatible)` | A minor change of an installed 0.x version, or a patch change of an installed 0.0.x version: by the caret convention of SemVer these can break. |
| `2.0.1 (patch, from a pre-release: may be incompatible)` | The installed version is a pre-release (`2.0.0-beta.1`): a pre-release promises nothing about the releases after it. The word is still what the numbers say. |
| `4.1.12 (major, at or above every known fix; no fix in the same major)` | The first number changes, and no fixed version stays in the installed major version. |
| `3.2.25 (patch, same major, 1 with a fix above it) / 5.2.17 (major, at or above every known fix)` | The recommended version is in another major version; the highest fixed version inside the installed one is shown first, with the number of advisories whose fix lies above it. |
| `0.5.0 (size unknown)` | The two versions could not be compared. This is not a statement that the upgrade is safe. |
| `Remove the package (malicious)` | A [malicious package](#malicious-packages): no upgrade is suggested. |

The same text follows "upgrade to" in the top risks, and the per-advisory
detail says `fixed in 1.2.6 (patch)`. The Chinese report uses 补丁, 小版本,
大版本 and 升级幅度未知.

**Which version is recommended.** A package can have several advisories with
different fixed versions. Each advisory contributes its nearest fixed version
above the installed one; the highest of these is recommended: it is at or
above the nearest fixed version of every advisory of the package with a known
fix. That is all that is known. A finding carries one fixed version per
advisory, not the affected ranges, so an advisory with several affected
ranges can still affect the recommended version: with one advisory fixed in
4.2.11 and another affecting `[3.2.0, 3.2.25)` and `[4.2.0, 4.2.16)`, an
installed 3.2.10 gets the recommendation 4.2.11, which the second advisory
still affects. Scan again after the upgrade to confirm. The note that closes
the dependency section says so.

**How the size is read** (`packages/core/src/upgradeSize.ts`). The first
number that differs decides; a pre-release tag next to a change in the
numbers does not change the word, but an installed pre-release marks the
step as possibly incompatible. Each ecosystem is read with its own rules, and anything
else is "unknown" rather than a guess:

| Ecosystem | Read as | Unknown when |
|---|---|---|
| npm, crates.io, Packagist, Pub, Hex | SemVer `MAJOR.MINOR.PATCH`, optional leading `v`, build metadata ignored | Not valid SemVer: not three numbers, a number with a leading zero (`1.2.04`), an empty identifier (`1.2.4-a..b`) |
| Go | The same, with or without `v`; `+incompatible` stripped | A pseudo-version on either side: a pre-release that ends in a 14-digit time and 7 or more hex digits, in any letter case (`v0.0.0-20210101000000-abcdefabcdef` and the `-0.<time>-<commit>` forms) |
| PyPI | PEP 440: epoch, release segments (one or two are padded with zeros), pre, post, dev, local | Different epochs |
| Maven | One to four leading numbers and an optional qualifier; `Final`, `RELEASE`, `GA` and no qualifier are the same | The two sides carry different other qualifiers (`-jre` and `-android`, `-SNAPSHOT`, `-rc1`) |
| NuGet | One to four numbers; a change only in the fourth is a patch | More than four parts |
| RubyGems | Dotted numbers | A segment that is not a number |
| Everything else (OS packages, ...) | — | Always |

Also unknown: a version longer than 100 characters, equal numbers that differ
only in a pre-release, post-release or qualifier, and a target that is not
higher than the installed version.

**In `findings.json`** (fields added; nothing existing changes):

- A dependency finding with a `fixedVersion` has
  `upgrade: { "to": "<fixedVersion>", "kind": "patch" | "minor" | "major" | "unknown", "possiblyBreaking": true | false }`.
  `possiblyBreaking` is true for a major upgrade, for the 0.x cases above and
  when the installed version is a pre-release (then `"fromPrerelease": true`
  is present too), and false for `unknown`. A malicious-package finding has
  no `upgrade`, and neither has any other advisory of the same package
  version in the same file: the package is removed, and the per-advisory
  detail of the report says so instead of naming a size.
- The top-level array `dependencyUpgrades` is the "Recommended upgrade"
  column as data: one entry per vulnerable package version per file, for
  active findings, in the order of the report.

```json
{
  "package": "express",
  "ecosystem": "npm",
  "installed": "3.2.0",
  "file": "package-lock.json",
  "scope": "runtime",
  "advisories": ["GHSA-aaaa-0000-0005", "GHSA-aaaa-0000-0006"],
  "recommended": {
    "version": "5.2.17",
    "kind": "major",
    "possiblyBreaking": true,
    "reason": "chosen 5.2.17: highest of the per-advisory nearest fixed versions, at or above the nearest fixed version of all 2 advisories with a known fix; an advisory with several affected ranges can still affect it, a scan after the upgrade confirms"
  },
  "sameMajor": {
    "version": "3.2.25",
    "kind": "patch",
    "possiblyBreaking": false,
    "reason": "chosen 3.2.25: highest of the per-advisory nearest fixed versions inside the installed major version, at or above the nearest fixed version of 1 of 2 advisories with a known fix; an advisory with several affected ranges can still affect it, a scan after the upgrade confirms",
    "leavesOpen": ["GHSA-aaaa-0000-0006"]
  },
  "noKnownFix": []
}
```

  `scope` is `runtime`, `optional`, `dev` or `unknown`. `recommended` is
  absent when no advisory has a usable fixed version; `sameMajor` is present
  only when `recommended` leaves the installed major version and a fix inside
  it exists, and `leavesOpen` lists the advisories whose nearest fix is above
  it; `"noSameMajorFix": true` is present when `recommended` leaves the
  installed major version and no fix stays in it; `noKnownFix` lists the
  advisories without a usable fixed version above the installed one. A
  malicious package has `"malicious": true` and no `recommended`. With one
  advisory the reason starts `chosen <version>: nearest fixed version of the
  only advisory with a known fix`.

Both are computed when `findings.json` is written and are never read back.
Counts, exit codes, fingerprints, `results.sarif`, the `--ci` annotations and
the upload payload do not carry them and do not change.

**Limits.** The size says how far the version numbers move, not whether the
upgrade is compatible: a project may break on a patch release, and "major"
may be harmless. The recommended version is not checked against the affected
ranges of the advisories (see above): only a scan after the upgrade shows
that an advisory is gone. The `--ci` annotation keeps the text of 0.10.0
(`Recommended upgrade: 3.2.25 (same major, 1 open) / 5.2.17 (fixes all).`),
without the size. The recommendation is for the package named in the row; for
a transitive dependency it does not say which direct dependency to upgrade.

## Path context, dev dependencies and placeholder secrets

Findings that are rarely about the shipped product keep their place in
`findings.json` but get a lower `confidence`. Nothing is dropped, and every
lowered finding says so itself:

| Field | Meaning |
|---|---|
| `pathContext` | `test`, `docs`, `example`, `vendored` or `generated`; absent for ordinary source. Decided from the file path (`tests/`, `docs/`, `examples/`, `vendor/`, `*.min.js`, `*_pb2.py`, ...). When the path says nothing, a "generated by" / "do not edit" comment in the first five lines sets `generated` **as a label only**, and a finding inside a Rust `#[cfg(test)] mod name { ... }` module gets `test` (lowered like a test path; only the lines of that module). Also recorded per file in `coverage.json` (path and header only). |
| `confidenceOriginal` | The confidence the engine reported; present only when `confidence` was lowered. |
| `identicalFiles` | Other files of the scan with byte-for-byte the same content in which the same result (rule, lines, evidence, kind) is reported too; at most 50 paths. Each copy keeps its own record, id and fingerprint, and counts on its own. `report.md` and `report.html` list such a result once, at the first path in sort order, followed by `(identical file: <path> <id>)`, when the copies are in the same state (confidence, status, verdict, baseline state, path context); the summary says how many results this concerns. Not set for dependency and license findings, nor for files over 8 MiB. |
| `adjustments` | Why it was lowered: `path-context:<context>`, `placeholder-value`, `unlikely-value`, `test-name`, `comment-context`, `dev-dependency`, `optional-dependency`. |

- **Path context:** one step down (high → medium → low) in test, docs and
  example paths; low in vendored and generated paths (`node_modules/`,
  `vendor/`, `third_party/`, `dist/`, `build/`, `*.min.js`, `*_pb2.py`,
  `*.pb.go`). The policy, given that the audited repository chooses its own
  file names:
  - Only the **path** lowers. A generated-file header comment (`# @generated`,
    `DO NOT EDIT`) is recorded as `pathContext: "generated"` and lowers
    nothing: one comment line must not take a file out of the exit code.
  - Never lowered, wherever the file is: critical findings that the rule
    reports with high confidence; private-key blocks; credentials embedded in
    a URL (except in a test path, see below); credentials in a provider
    format (AWS access key ids, GitHub and Slack tokens); everything in CI /
    workflow files, Dockerfiles, dependency manifests and agent instruction
    files.
  - Test paths are `test/`, `tests/`, `__tests__/`, `spec/`, `testing/`,
    `testdata/`, `fixtures/`, `benches/`, `fuzz/`, `test-<name>/`, `e2e/`,
    `<name>-e2e/`, `e2e-<name>/`, `integration-test(s)/`,
    `<name>-integration-test(s)/`, `integrationTest/`, and the test file
    names of each language (`test_*.py`, `*_test.go`, `*.test.ts`,
    `*.spec.js`, ...).
  - **Heuristic secret detectors in a test path go straight to low.**
    `secret-generic-assignment` (`name = "value"`), `secret-url-credentials`
    and the generic rule of Gitleaks decide by a name or a URL shape, and in
    test code what they find is fixture data. This applies in any kind of
    file in a test path (a Dockerfile under `agent-e2e/` too) except CI /
    workflow files and agent instruction files, and it applies with
    `--untrusted` as well; see
    [security-model.md](security-model.md#heuristic-secret-detectors).
    Provider-format tokens and private keys keep their confidence in tests.
  - What remains (for example a medium-confidence rule in `tests/`, or a
    high-severity finding in `docs/` under `--min-confidence high`) is lowered
    and, when it would otherwise have counted toward the exit code, is counted
    in the `WARNING` line of the cover and the summaries.
  - `--include-tests` (MCP: `includeTests`) turns the lowering off.
- **Dev and optional dependencies:** an advisory in a dependency with
  `dependencyScope: "dev"` (build, lint and test tooling) is set aside: its
  confidence becomes **low**, so at the default `--min-confidence medium` it
  is not in the headline and does not affect the exit code. It is still
  listed with full data under "Development and optional dependencies" and in
  `findings.json` / `results.sarif`. An advisory in an `"optional"` dependency
  is lowered one step (high → medium) and stays in the headline. The summary
  states how many advisories and packages were set aside
  (`summary.dependenciesSetAside`). `--include-dev` (MCP: `includeDev`) gives
  both scopes full weight again; `--min-confidence low` counts everything.
  A [malicious package](#malicious-packages) is never lowered for its scope.
- **Placeholder secrets:** a detected secret is never dropped because it looks
  like a placeholder; the value comes from the audited repository, and a real
  password can contain the word "example".
  - `password = "..."` assignments and credentials in a URL: a value that is a
    placeholder **as a whole** (`changeme`, `your-password-here`, `xxxx`,
    `<password>`, `example`, one repeated character, `user:password@` in a
    URL) is reported with low confidence and `adjustments:
    ["placeholder-value"]`. A value that merely contains such a word next to
    other content (`example-Pr0d!`, `test_8f3kLq92x`) is reported with the
    detector's normal confidence.
  - References that are filled in at run time are not secrets and are not
    reported: `${VAR}`, `{{ var }}`, `$(cmd)`, `$UPPER_CASE`, `%VAR%`, format
    fields (`{name}`, `%s`, `%(name)s`), `os.environ[...]`, `process.env.X`,
    `env("X")`.
  - Tokens in a provider format (AWS, GitHub, Slack) that are documented
    examples or contain a placeholder word are reported with low confidence.
  - `--include-placeholders` reports all of them at the detector's normal
    confidence.
- **Other judgements of the two heuristic detectors**
  (`secret-generic-assignment`, `secret-url-credentials`; never applied to a
  provider-format token, a private key or a value in a credential file).
  Each one lowers and is recorded; none drops the finding:
  - `unlikely-value`, to low: the value is **prose** (it has a blank, CJK
    characters or full-width punctuation: `apiKey: 'Opsgenie API Key'`,
    `'API Key(自定义请求头)'`; a leading `Bearer `, `Basic `, `Token ` is a
    scheme, and what follows it is judged), or it is **made-up data**: words
    joined by `-`, `_` or `.`, at most four digits in all, each word in one
    letter case and with a vowel, and at least one of them a credential word
    (`password`, `secret`, `token`, `key`, ...) or a placeholder word
    (`mock`, `fake`, `test`, `example`, ...): `password123`,
    `mock-token-seed`, `real-token`, `cron-token-abc`, `some-token-value`.
    `hunter2-prod`, `Summer2024` and `Winter2024-admin` have no such word
    and keep their confidence; so does `token-xkcdqwrtplm`. This also means
    that a weak real password of this shape (`Password2024`) is reported at
    low. For a URL password only the made-up form is judged.
  - `test-name`, to low: a part of the name before the credential word is
    `mock`, `mocked`, `fake`, `dummy`, `test`, `example`, `sample`, `stub` or
    `fixture` (`MOCK_UNVERIFIED_PASSWORD`, `test.db.password`; not
    `example` before a domain label, as in `example_com_api_key`).
  - `comment-context`, one step: the match is inside a comment (`//` and
    `/* */` in Java, JavaScript, TypeScript, C#, Go, C, C++ and Rust; `#` in
    Python; a docstring is a string, not a comment). Comments are found
    with a small scanner of its own that knows strings and the common
    regular-expression literals; where it is wrong the cost is this one
    step. A line over 20,000 characters is not looked at. An example in a Javadoc
    block is not code, but a real password pasted into a comment still
    shows: `password = "..."` goes from high to medium and counts.
  - HTML entities are decoded before the value is judged, so
    `"token": "&lt;ciphertext&gt;"` in a Javadoc example is the placeholder
    `<ciphertext>`.
  - `--include-placeholders` undoes `placeholder-value`, `unlikely-value` and
    `test-name` (not `comment-context`); `--untrusted` alone does not, for
    these two detectors.
  - When Gitleaks' generic rule reports the same value, the merged finding
    keeps `unlikely-value` only if that rule got it too (the same test is
    applied to its value); `test-name` and `comment-context` are kept
    whichever of the two recorded them. When the other result is from any
    other rule (a provider-format token, a code rule such as a hard-coded
    JWT key), the merged finding carries **none** of these adjustments: a
    `name = "value"` hit on the same line never lowers it.
- **Gitleaks results:** rules with a provider-specific token format are high
  confidence; rules that decide by a keyword and entropy (`generic-api-key`,
  `curl-auth-*`, `hashicorp-tf-password`, `kubernetes-secret-yaml`) are
  medium, so a documentation example falls below the default threshold
  through its path context while the same match in ordinary source counts.
- **TruffleHog results** (`trufflehog-<detector>`, engine `trufflehog`):
  medium confidence, `low` for a placeholder value. With `--verify-secrets`
  each one carries `secretVerification`: `verified` (the provider accepted
  the credential; confidence `high`, lowered by path context like any other
  finding, and a
  "Secret verification" line in `report.md`, SARIF
  `properties.secretVerification`, MCP `secret_verification`) or
  `unverified` (checked, not confirmed; confidence unchanged). A TruffleHog
  result for the same value as a built-in or Gitleaks finding in the same
  file is merged into it (see
  [security-model.md](security-model.md#trufflehog-engine-and---verify-secrets)).

Paths are chosen by the audited repository, so the effect is counted in
`run.json` (`pathContext: { test, docs, example, vendored, generated, lowered
}`, `adjustments`, `summary.reductions`) and shown as a `WARNING` on the
cover and in every summary whenever a finding at or above `--fail-on` stopped
counting because of it.

## One set of numbers per run

The thresholds and switches a scan ran with are recorded in `run.json`
(`args`: `failOn`, `minConfidence`, `failOnExisting`, `baselineUsed`,
`includeTests`, `includeDev`, `includePlaceholders`, `untrusted`,
`noInlineIgnore`, `engines`). Every output of
that run is computed from its findings with that recorded policy by one
counting function: the report cover, `results.sarif` (`runs[0].properties`
and `countsTowardExitCode` per result), `run.summary` in `findings.json` and
`run.json`, the terminal summary, `--ci` and the GitHub step summary, and
later `code-audit status <run>`, `code-audit report <run>` and the MCP
`audit_status` / `audit_report` tools. After every `verdict` and
`add-finding` (CLI and MCP) the derived files of the run are rendered again
from the same state: `findings.json`, the counts in `run.json`, `report.md`,
`results.sarif` and `report.html` when the run has them, and their copies in
`latest/` when those belong to this run.
`code-audit report <run> --format md|json|sarif|html`
writes the requested file and refreshes the others in the same way.

Verdicts are stored with their run. A new scan starts without them, so the
cover of a reviewed run states its result as that of the reviewed run, not as
the exit code of a new scan. To carry a decision forward, write a baseline
from the reviewed run or add an entry to `.code-audit-ignore`.

The older count fields are still present and carry the same model:
`findingCounts` is the headline by severity (active findings at confidence >=
`--min-confidence`), `confidenceCounts` all active findings by confidence,
`hotspotCount` the active hotspots. `status` and `report --format summary`
also return `records` (every stored finding and hotspot, whatever its status)
and the full `summary`.

## Incremental scans

`--since <git-ref>` restricts the report to findings in files changed between
the ref and the working tree (committed, staged, unstaged and untracked but
not git-ignored files). The tool's own files (`.audit/`, the run directories
it wrote to an `--out` directory inside the project, `.code-audit-baseline.json`
and `.code-audit-ignore`) are not counted as changes.

The comparison does not let git touch the working tree (see
[security-model.md](security-model.md#what-the-tool-guarantees)): git lists
the files of the ref and of the index, and code-audit hashes each working
file itself. A file therefore counts as changed whenever its bytes differ
from the blob of the ref - also when the difference is only CRLF/LF
conversion or a clean/smudge filter (git-lfs pointers, for example) - and
when its executable bit changed. Deleted files are left out, a renamed file
is in scope under its new name, and every file below a submodule or nested
repository is in scope (with a warning), because their content is not
compared. This is useful for pre-commit hooks and pull-request checks:

```sh
code-audit scan . --since HEAD --ci --profile quick
```

## Secrets in the git history

`--history` (every commit reachable from any ref) or `--history=<range>`
(`<ref>`, `<ref>..<ref>`, `<ref>...<ref>`) adds a Gitleaks scan of the git
history, run in an isolated clone (see
[security-model.md](security-model.md#git-history-scan---history)). It needs
gitleaks and is skipped without it. It needs the full history: a shallow
clone (the default of `actions/checkout` in GitHub Actions) only has the
commits after its boundary, so the history scan is then `partial` with a
`WARNING`. Use `fetch-depth: 0` in `actions/checkout`, or run
`git fetch --unshallow` before the scan.

| Where | What |
|---|---|
| Finding field `history` | `{ commit, date, stillPresent, occurrences }`: the earliest commit (in `git rev-list --topo-order` order) that added the secret, its date (ISO 8601), whether the secret is still in the working tree, and how many history results were folded into the finding. Never the author or the commit message. Also in SARIF `properties.history` and as a "Git history" line under each finding in `report.md`. |
| History-only findings | `provenance.engine: "gitleaks-history"`, the rule id `gitleaks-<rule>` of the working-tree scan and its severity and confidence; one per rule, file and secret. With TruffleHog installed and selected, its results are merged by value (`provenance.engines` lists `gitleaks-history` and `trufflehog-history`); a secret only TruffleHog found is `provenance.engine: "trufflehog-history"`, rule `trufflehog-<detector>`, medium confidence. Their remediation: rotate the credential, because deleting the file or rewriting the history is not enough. |
| A secret that is still there | Reported once, as the current finding, with `history.stillPresent: true` and a "rotate it" sentence added to its remediation: the working-tree Gitleaks result for the same rule and value, or else the current secret finding on the line where the value is now. |
| `coverage.json` `history` | `status` (`ok`, `partial` when the commit or time limit was hit, `skipped` without gitleaks, `failed`), `range` (null for all refs), `detail`, `commits`, `maxCommits`, `results`, `findings` (history-only findings) and `annotated` (current findings that got a `history`). Also an engine `gitleaks-history` (and `trufflehog-history` when TruffleHog scanned the history) in `engines`, and `args.history` in `run.json`. |

History findings count toward the exit code like any other finding. With
`--since`, they are kept whatever file they are in: the range of `--history`
is their scope.

## Fix verification

`code-audit verify-fix <run> <finding-id>` (or `--all` for every finding whose
status is `confirmed` or `likely`; MCP [`audit_verify_fix`](mcp.md#audit_verify_fix))
runs the engine that reported a finding again on the project as it is now,
after an agent or a person changed it. `verify-fix` changes no file (the one
command that changes the project is `code-audit fix --apply`, see
[dependency-fix.md](dependency-fix.md)). A pattern
re-scan can never prove that code is fixed, so there is no "fixed" result:

| Result | Meaning |
|---|---|
| `still_vulnerable` | The same fingerprint is still reported; the rule or a rule of its group matches near the original lines; a hit of the rule or its group that the run did not report appears anywhere in the project (`moved-or-new`); the same secret value is anywhere in the project (`value-still-present`); the dependency is still present at an affected version. |
| `not_detected` | The scanner no longer finds it. **This is not proof of a fix.** Whoever changed the code must read the change and state what it changed; nobody should call the finding fixed on the strength of this check alone. |
| `inconclusive` | Neither could be shown; `reason` says why. |

A `not_detected` result can carry a **residue** warning. Text is NFKC
normalised first (fullwidth `ｏｓ` reads as `os`, as Python reads it). A
warning is given when:

- a token of the API or setting the rule is about (the rule's `residue`
  field, see [rules.md](rules.md#rule-file-schema), or its prefilter
  literals) still appears near the original lines;
- the file aliases or reaches it indirectly next to a part of a token;
- an indirection construct is on a line near the original lines that is not
  in the scan's line snapshot (a changed line), whatever it names; or
- an indirection construct is anywhere in a project file of the rule's
  languages that is new or changed since the scan (lines.json records a
  content hash of every inventoried file; a file the scan did not have
  counts as changed).

Indirection constructs: `import X as`, `from X import Y as`, `getattr(`,
`__import__`, `importlib`, `__builtins__`, `__dict__`, `vars(`,
`methodcaller`, `attrgetter`, `compile(`, `eval(`/`exec(` with a built
string, `**` spreading, base64/base32/hex/`fromhex`/`codecs.decode`/
`decompress` decoding, `chr(` lists, `require(` of a non-literal, and
`\x`/`\u` escapes inside a string literal. The CLI exits 0 only when every check is
`not_detected` without residue; otherwise 1 (2 on errors).

"Near" is the original start and end line, mapped onto the new file with the
line diff of `--diff-lines` over the salted line hashes in `lines.json`, plus
and minus 20 lines. Without a usable snapshot the original lines +-20 are
used.

Per engine:

- **Built-in rules**: the finding's rule and the rules of its `group` run over
  the whole project, with an inventory built like `--untrusted`
  (`vendor/`, `build/`, `dist/`, `.venv/`, `node_modules/` included) and
  `code-audit:ignore` comments disabled; extensionless scripts with a `#!`
  line and backup copies (`*.bak`, `*.orig`, `*.old`, `*~`) are read in the
  language of their interpreter or original name. A symbolic link to a
  directory outside the root makes the check `inconclusive`
  (`unread-files`): code behind it is never read. Any hit that the run did not report
  is `still_vulnerable` (`moved-or-new`), whatever its text. A file the rule
  covers that the pass cannot read (over the 1 MiB limit, or an extension of
  a covered language the inventory does not classify, such as `.pyi`) and
  that mentions a residue token makes the check `inconclusive`
  (`unread-files`). A hit hidden only by a comment is `suppressed-not-fixed`;
  a rule that no longer applies to the file (language, path, skill tree,
  `filePattern` / `fileAbsentPattern`) is `rule-no-longer-applies`.
- **Built-in secret detectors** and **Gitleaks**: the scan stores a salted
  hash of each secret value in `lines.json` (never the value). The check
  searches every text file of the untrusted inventory (dotfiles and `.env`
  included) for the same value: as a word, a quoted string or an assignment
  value, and decoded from base64 and hex. It also searches the bytes of every
  regular file below the root (binary files included, `.git` and the run
  directory left out, links not followed, at most 16 MiB a file and 512 MiB
  in all) for any 12-byte fragment of the value or of its reverse, by keyed
  rolling hashes stored in lines.json (`fragments`; after a provider prefix
  such as `ghp_`, no plaintext). Found anywhere: `still_vulnerable`
  (`value-still-present`); this catches a value that was split into pieces of
  12 bytes or more, reversed, or moved into a binary file. An indirection
  construct on a changed line near the original secret gives a residue
  warning (decoders, `chr` lists, rot13). **Limits:** a value re-encoded with
  base32, zlib, character codes, rot13 or any other transformation, or split
  into pieces shorter than 12 bytes, is not found as a value; only the
  residue warning flags it. Someone with lines.json can test guesses of
  12-byte fragments against the fragment hashes; a random fragment is about
  2^70 guesses. A new hit of the detector
  anywhere is `moved-or-new`. Without a stored hash (older runs, private key
  blocks): `inconclusive` (`no-value-hash`). A `gitleaks:allow` comment makes
  `not_detected` `inconclusive`. A secret that was committed stays in the
  git history: the detail says to rotate it.
- **Opengrep / Semgrep**: only the finding's rule (copied into a temporary
  rules directory, removed afterwards) over the whole project; new hits are
  `moved-or-new`; a `nosemgrep` comment in the file makes `not_detected`
  `inconclusive`. No residue check (the Opengrep rules have no literal list).
- **Dependencies** (built-in OSV.dev check and osv-scanner findings alike):
  the package name is resolved again across every manifest and lockfile of
  the project (includes such as `-r base.txt`, dev files, an untrusted
  inventory). Still pinned at the affected version anywhere (also a pin the
  parser does not resolve, `name==version` in `pyproject.toml`):
  `still_vulnerable`. Named in a dependency file without a resolved pin (a
  range, a wildcard): `inconclusive` (`unpinned`). `not_detected` only when
  every occurrence is pinned at or above the advisory's fixed version (or
  OSV.dev no longer reports the advisory for it), or the package is gone from
  every file. When the package is gone from every dependency file, all
  project text (Dockerfiles, CI files, scripts, `tox.ini`, any `*.txt`) is
  searched for the name with a version specifier (`name==1.2`, `name@1.2`,
  `"name": "^1.2"`) or in an install command (`pip install`, `npm i`,
  `go get`, ...); a hit is `inconclusive` (`pinned-outside-manifests`).
  Offline, a pin below a known fixed version or without one is
  `inconclusive` (`offline`).
  A version osv-scanner resolved from a manifest (`resolvedBy`, a transitive
  of `pom.xml` or `requirements.txt`) is in no project file, so its absence
  proves nothing: osv-scanner resolves the manifest again and decides. Still
  reported: `still_vulnerable`. No longer reported for a Maven record (a fix
  through `dependencyManagement`, a parent or BOM version, an exclusion):
  `not_detected`. No longer reported for a floating PyPI record: `inconclusive`
  (`unpinned`), since the next resolution may pick another version. Offline,
  without osv-scanner, or when it no longer reports on the manifest:
  `inconclusive` (`offline`, `engine-unavailable`, `engine-failed`). Such a
  record is printed as `<manifest> (resolved by osv-scanner)`, without a line
  (GitHub annotations of `--ci` are file-level for it). One osv-scanner run
  per `verify-fix` call checks every resolved record; it sends the project's
  manifests to deps.dev. It runs with `--all-packages`, because osv-scanner
  otherwise leaves a manifest with nothing vulnerable out of its report (a
  complete fix): with it, the manifest is listed and the record is
  `not_detected` ("reports nothing vulnerable"); a manifest osv-scanner does
  not list at all is `inconclusive` (`engine-failed`).
- **Offline runs stay offline.** A run scanned with `--offline` (or
  `--profile quick`) is verified offline whatever the call says, with a
  notice: no OSV.dev query and no osv-scanner resolution. `--offline` (MCP
  `offline: true`) can make a check of an online run offline; nothing turns
  the network on for an offline run. A run scanned online is verified online
  unless the call says `--offline`.
- **Git history results**, findings added by an agent without a rule of the
  rule set, and findings of any other engine (imported results, Trivy
  results that did not merge into a built-in finding): `inconclusive`
  (`history-finding`, `no-engine`). A built-in IaC finding that absorbed a
  Trivy result is checked with its built-in rule.

Run-level checks make every finding of the run `inconclusive`:

- `tool-config-changed`: the scan records the SHA-256 (or absence) of
  `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`, `osv-scanner.toml`,
  `trivy.yaml`, `.trivyignore`, `.trivyignore.yaml`, `.code-audit-ignore`, `.code-audit-baseline.json` and an `--ignore-file` /
  `--baseline` named on the command line in run.json (`toolConfig`). Any of
  them added, changed or removed since: inconclusive. Modification times are
  not used.
- `run-files-modified`: run.json records a digest of the reported records
  and the SHA-256 of `lines.json` (`integrity`); the first check copies it to
  verdicts.json (`runFiles`). When findings.json or lines.json no longer
  match, nothing is checked; a run that has a line snapshot (written by
  0.5.0 and later) but no `integrity` record is refused the same way. **Run files are not integrity-protected**:
  whoever can write the run directory (the agent that edits the code, for
  example) can rewrite all of them consistently. Keep run directories out of
  an agent's reach, or scan again, when this matters.
- `rules-changed`: the rule set in use (`--rules`) is not the one the run was
  scanned with; `--allow-rules-change` (CLI only) checks with it anyway.

Other `inconclusive` reasons: `removed` (the file no longer exists and no
moved copy was found; never `not_detected`), `symlink`, `not-a-file`,
`too-large`, `binary`, `not-scannable`, `outside-root`,
`rule-not-available`, `engine-unavailable`, `engine-failed`,
`group-rule-nearby` (a rule of the group matches near the original lines,
on code the run reported as another finding).

Every check is appended to `verdicts.json` under `fixes` (`type: "fix"`,
`fingerprint`, `result`, `reason`, `checkedAt`, `engine`, `detail`,
`fileSha256` of the file as checked, `newFingerprint`, `residue`). A finding
keeps its first 10 and its newest 40 checks; checks in between are dropped
and counted (`fixesDropped`, shown as "N older check(s) not kept"), so the
newest result is always the one shown. The verdicts and the counts do not
change. The newest check of a finding is `fixVerification` in
`findings.json`, `properties.fixVerification` in SARIF, and a row of the "Fix
verification" section of the Markdown report. When the file's current
content hash differs from the recorded `fileSha256`, the result is marked
stale (`stale: true`; "stale: the file changed since this check").
