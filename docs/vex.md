# VEX: suppressing dependency advisories that do not apply

A VEX (Vulnerability Exploitability eXchange) document says, for a known
vulnerability and a product, whether the product is affected. code-audit reads
VEX documents and applies them to its **dependency findings** (OSV.dev and
OSV-Scanner advisories). Nothing else is ever suppressed by a VEX statement.

## Sources

| Source | Read when |
|---|---|
| `--vex <file>` (repeatable; MCP: `vex`, paths inside the root) | Always, except that with `--untrusted` a file inside the audited repository (or its git work tree) is refused with a warning; a file outside it (absolute path) is applied and named in a `WARNING` |
| `vex.json` and `.vex/*.json` at the root of the scanned directory (not recursive) | Unless `--untrusted` or `--no-repo-vex` (MCP: `noRepoVex`) |

A relative `--vex` path is taken from the working directory on the command
line, and from the audit root in the library API. A `--vex` file that does not
exist fails the scan (exit code 2) before anything is written. A file found in
the repository that cannot be read or is not a VEX document is skipped with a
warning.

## Formats

**OpenVEX v0.2.0.** `@context` must be exactly
`https://openvex.dev/ns/v0.2.0`; `@id`, `author`, `timestamp` (ISO 8601) and an
integer `version` are required. Each statement needs `vulnerability.name`
(v0.2.0 object form), at least one product, and a `status` of `not_affected`,
`affected`, `fixed` or `under_investigation`. A product is matched by its
`@id` or `identifiers.purl` when that is a package URL, and so is every entry
of its `subcomponents`. `not_affected` needs a `justification` (one of the five
OpenVEX values) or an `impact_statement`; `affected` needs an
`action_statement`. Free text counts only with at least 3 visible characters
(white space, zero-width, format and combining characters and blank-looking
fillers are not counted). Products inherited from an encapsulating document
are not supported: a statement must name its products.

A product may carry `version_range` (a `vers:` range whose scheme is the
purl's type, on a purl without a version). This is not part of OpenVEX
v0.2.0; it is the only way to make a `not_affected` or `fixed` statement
cover more than one exact version (see Matching).

**CycloneDX VEX** (specVersion 1.4, 1.5 or 1.6, JSON). Every entry of
`vulnerabilities[]` with an `analysis` is a statement about its `id`.
`affects[].ref` is only ever a bom-ref: it names a component of the same file
(nested components included) and that component's `purl` is used, or it is a
BOM-Link (`urn:cdx:<serial>/<version>#<bom-ref>`) into this same BOM (its
`serialNumber`). A ref spelled like a purl that is no bom-ref of the file, and
a link into another BOM, resolve to nothing. `affects[].versions[]` entries give
an exact `version` or a `vers:` `range`; without them the version of the
component's purl (if any) applies. A `not_affected` / `false_positive`
analysis with a version entry whose `status` is explicitly `affected` is
contradictory: the statement is ignored with a warning. States map as follows:

| `analysis.state` | Treated as |
|---|---|
| `not_affected`, `false_positive` | `not_affected` (needs `analysis.justification` or `analysis.detail`) |
| `exploitable` | `affected` |
| `in_triage` | `under_investigation` |
| `resolved`, `resolved_with_pedigree` | `fixed` |

## Matching

A statement names one vulnerability: the OpenVEX `vulnerability.name` or the
CycloneDX `id`. Aliases written in the VEX file (`vulnerability.aliases`,
`references[].id`) are not used: which ids are the same vulnerability is
taken from OSV. A statement applies to a dependency finding when

- the vulnerability it names is the id or one of the OSV aliases of an
  advisory record grouped into the finding (case-insensitive), and
- one of its products is the same package in the same ecosystem (package URL
  types `npm`, `pypi`, `golang`, `maven`, `nuget`, `cargo`, `gem`, `composer`,
  `hex`, `pub`; PyPI names compared after PEP 503 normalisation, NuGet, npm
  and Composer without case), and
- the version matches: the product's exact version is the installed version
  (the same string; PyPI by PEP 440 equality, NuGet without case, Go with or
  without the leading `v`; nothing else is normalised, so `1-0-0` is not
  `1.0.0`), or the installed version is inside its `vers:` range (the
  containment algorithm of the vers specification, PEP 440 order for PyPI,
  SemVer for npm and crates.io; a range whose scheme is not the package's
  ecosystem contains nothing). A product without a version (or with an empty
  `@`) applies only to `affected` and `under_investigation`: a `not_affected`
  or `fixed` statement for it suppresses nothing, and the run says so.

**Grouped advisories.** One finding can group several OSV records of the same
package (a GHSA, a PYSEC and a CVE, or a record that bundles several CVEs). A
record is covered when a statement names the record's own id, or names one of
its aliases and every CVE id among its aliases is named too. The finding is
suppressed only when every record is covered by a suppressing statement;
otherwise it stays active, `vex.coveredIds` / `vex.uncoveredIds` say what was
and was not covered, and the run warns `VEX covers CVE-A but not CVE-B`. The
suppression reason names the covered ids. A finding keeps at most 32
records of 32 aliases each (64 after merging with OSV-Scanner); when a list
was cut, the finding records `advisoryMembersTruncated: true` and is never
suppressed by VEX: it stays active with the warning that the advisory group
is too large to verify coverage.

**Several statements.** Statements of `--vex` files outside the repository
(operator) and statements of the repository are decided separately. Within
one source the most recent statement (statement `last_updated`/`timestamp`,
else the document's; CycloneDX `lastUpdated`, `firstIssued`, else
`metadata.timestamp`) decides; between statements of the same time, or
without one, the most cautious wins (`affected`, `under_investigation`,
`fixed` in another version, then suppressing) and a warning names the
conflict. When the operator's decision and the repository's differ, the more
cautious one wins whatever the dates, with a warning: a repository statement
can make the result stricter, never override the operator's. A timestamp more
than one day after the start of the scan is ignored (the statement counts as
undated) and the file is named in a warning.

## Effect

| Status | Effect on the finding |
|---|---|
| `not_affected` | Suppressed when every advisory record of the finding is covered: `status: "suppressed"`, `suppression.source: "vex"`, the reason gives the justification, the impact statement, the covered ids and the file and statement (`.vex/app.json statements[0]`). Not counted in the headline or the exit code. |
| `fixed` | Counts as suppressing only when the statement names the installed version as fixed (OpenVEX: a product with exactly that version or a `version_range` containing it; CycloneDX: the version or range containing it with `status: "unaffected"`). Otherwise the finding stays active and the run warns `VEX says fixed but installed version is affected`. |
| `affected` | No change. |
| `under_investigation` | No change; the dependency table of the report notes `VEX: under_investigation N`. |

Every finding a statement applied to carries a `vex` object in findings.json
(`status`, `format`, `file`, `origin` `repository`/`operator`, `statement`,
`vulnerability`, `justification`, `impact`, `action`, `timestamp`,
`suppressed`, and `coveredIds` / `uncoveredIds`). Dependency findings carry
`advisoryMembers` (each grouped OSV record with its own aliases). Suppressed
findings are never hidden: they are listed in the "Suppressed findings"
section of report.md (source `VEX`, with the file for a repository VEX),
counted in `summary.suppressed.vex`, shown by MCP `audit_findings` with
`suppression: { source, origin, justification }`, and written to SARIF with a
suppression of kind `external` whose justification is the reason above. When
VEX files of the audited repository suppressed anything, the report cover,
the terminal and the CI summary carry a `WARNING` naming the count and
`--no-repo-vex`.

### Verdicts on suppressed findings

A reviewer (a host agent with `audit_verdict`, or a person with
`code-audit verdict`) may record a verdict on a suppressed finding, for
example after checking that the VEX claim holds. The verdict never removes
the suppression from view:

- `false_positive`, `likely`, `needs_review` and `proof_gap` are kept as the
  reviewer's assessment. The finding stays `suppressed`: it is still counted
  in `summary.suppressed` (not as "marked false positive"), still listed in
  "Suppressed findings", where a `Review` column shows the verdict, reviewer
  and rationale, and the repository-VEX `WARNING` stays on the cover.
  Agreeing with a VEX statement needs no verdict at all.
- `confirmed` means the reviewer proved the advisory real against the
  suppression (under strict evidence, with a trace). Decision: this is the
  one verdict that counts the finding again, because a VEX file of the
  audited repository is untrusted input and a proven disagreement should not
  stay hidden. The finding keeps its `suppression` and `vex` records, is
  shown in "Suppressed findings" as "overridden by review", carries
  "Suppression overridden by review" in its detail line, is still part of the
  repository-VEX `WARNING` count, and gets its own cover `WARNING` naming the
  ids (`summary.reductions.suppressionOverridden`). SARIF writes its
  suppression with `status: "rejected"`. A later verdict of another status
  puts it back to suppressed. The repository-VEX `WARNING` then reads
  "suppressed N ... (M at severity ≥ fail-on); a confirmed review counted K
  of them again", and section "Suppressed findings" says that its overridden
  rows are counted.
- A suppressed **hotspot** (ignore file, inline comment) that gets
  `confirmed` goes back to the hotspot list; hotspots never count, so it is
  not "counted again" and gets no cover `WARNING`. Promote it with
  `audit_add_finding` to count it.

The same applies to findings suppressed by the ignore file, an inline
comment or an imported SARIF suppression. `audit_verdict` returns a notice
saying which of the two cases applied.

`coverage.json` has a `vex` block: every file read (format, valid, invalid,
stale and future-dated statements, or the error), the number of statements,
and how many findings were suppressed, annotated and under investigation.
`run.json` records the files in `args.vex`.

## Limits and safety

- At most 64 VEX files per scan, 8 MiB each, 50 000 statements in all, 2 000
  products per statement, 100 000 CycloneDX components per file (16 levels).
  Files beyond the limits are not read; the run says so.
- Validation is strict per statement: an invalid statement is skipped with a
  warning (at most five lines per file plus a total), the rest of the file is
  used. A file that is not valid JSON, has an unsupported OpenVEX `@context`
  or a CycloneDX `specVersion` below 1.4 is not used.
- Repository files (and every `vex` file of MCP `audit_start`, which must
  still be inside the root when it is read) are read through the path jail
  and never through a symbolic link; a parse error never quotes the file.
- Statements and decisions are indexed by vulnerability id and package and
  cached per package version, so the work grows with the number of distinct
  packages, not statements x findings.
- Every text taken from a VEX file (justification, impact statement, action,
  ids) is made single-line, stripped of control and bidi characters, capped
  and redacted before it reaches a report.
- Statements whose timestamp is older than `--vex-max-age <days>` (default
  365; MCP `vexMaxAgeDays`; 0 turns it off) are still applied and named in a
  warning per file.
- `verify-fix` treats `vex.json`, `.vex/*.json` and every `--vex` file like
  the other tool configuration files: a file added, changed or removed after
  the scan makes it refuse (`tool-config-changed`).
- VEX statements apply only to findings of this run. A finding already
  suppressed by an inline comment or an imported SARIF suppression keeps that
  suppression; the ignore file is applied after VEX.
- CPE product identifiers and products inherited from an encapsulating
  OpenVEX document are not matched; a product must carry a package URL.
- Files are read and parsed one at a time; only the valid statements are
  kept.
