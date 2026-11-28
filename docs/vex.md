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
(v0.2.0 object form; `aliases` optional), at least one product, and a `status`
of `not_affected`, `affected`, `fixed` or `under_investigation`. A product is
matched by its `@id` or `identifiers.purl` when that is a package URL, and so
is every entry of its `subcomponents`. `not_affected` needs a `justification`
(one of the five OpenVEX values) or an `impact_statement`; `affected` needs an
`action_statement`. Products inherited from an encapsulating document are not
supported: a statement must name its products.

**CycloneDX VEX** (specVersion 1.4, 1.5 or 1.6, JSON). Every entry of
`vulnerabilities[]` with an `analysis` is a statement. The vulnerability ids
are `id` and every `references[].id`. `affects[].ref` is resolved to a package
URL through the `bom-ref` of a component in the same file (nested components
included), a BOM-Link (`urn:cdx:<serial>/<version>#<bom-ref>`, whose fragment
is looked up the same way or read as a purl), or a purl written directly.
`affects[].versions[]` entries give an exact `version` or a `vers:` `range`;
without them the version of the purl (if any) applies. States map as follows:

| `analysis.state` | Treated as |
|---|---|
| `not_affected`, `false_positive` | `not_affected` (needs `analysis.justification` or `analysis.detail`) |
| `exploitable` | `affected` |
| `in_triage` | `under_investigation` |
| `resolved`, `resolved_with_pedigree` | `fixed` |

## Matching

A statement applies to a dependency finding when

- one of its vulnerability ids equals the finding's advisory id or one of the
  aliases OSV returned for it (GHSA, CVE, PYSEC, ...; case-insensitive), and
- one of its products is the same package in the same ecosystem (package URL
  types `npm`, `pypi`, `golang`, `maven`, `nuget`, `cargo`, `gem`, `composer`,
  `hex`, `pub`; PyPI names compared after PEP 503 normalisation, NuGet and npm
  without case), and
- the product's version is the installed version, or the product has no
  version (every version), or the installed version is inside its `vers:`
  range (the containment algorithm of the vers specification, compared with
  the ecosystem's version order).

When several statements match one finding, the most recent one (statement
`last_updated`/`timestamp`, else the document's; CycloneDX `lastUpdated`,
`firstIssued`, else `metadata.timestamp`) decides. Between statements of the
same time, or without one, the most cautious status wins (`affected`, then
`under_investigation`, `fixed`, `not_affected`) and a warning names the
conflict.

## Effect

| Status | Effect on the finding |
|---|---|
| `not_affected` | Suppressed: `status: "suppressed"`, `suppression.source: "vex"`, the reason gives the justification, the impact statement and the file and statement (`.vex/app.json statements[0]`). Not counted in the headline or the exit code. |
| `fixed` | Suppressed as above only when the statement names the installed version as fixed (OpenVEX: a product purl with exactly that version; CycloneDX: the version or range containing it with `status: "unaffected"`). Otherwise the finding stays active and the run warns `VEX says fixed but installed version is affected`. |
| `affected` | No change. |
| `under_investigation` | No change; the dependency table of the report notes `VEX: under_investigation N`. |

Every finding a statement applied to carries a `vex` object in findings.json
(`status`, `format`, `file`, `origin` `repository`/`operator`, `statement`,
`vulnerability`, `justification`, `impact`, `action`, `timestamp`,
`suppressed`). Suppressed findings are never hidden: they are listed in the
"Suppressed findings" section of report.md (source `VEX`, with the file for a
repository VEX), counted in `summary.suppressed.vex`, and written to SARIF
with a suppression of kind `external` whose justification is the reason
above. When VEX files of the audited repository suppressed anything, the
report cover, the terminal and the CI summary carry a `WARNING` naming the
count and `--no-repo-vex`.

`coverage.json` has a `vex` block: every file read (format, valid, invalid
and stale statements, or the error), the number of statements, and how many
findings were suppressed, annotated and under investigation. `run.json`
records the files in `args.vex`.

## Limits and safety

- At most 64 VEX files per scan, 8 MiB each, 50 000 statements in all, 2 000
  products per statement, 100 000 CycloneDX components per file (16 levels).
  Files beyond the limits are not read; the run says so.
- Validation is strict per statement: an invalid statement is skipped with a
  warning (at most five lines per file plus a total), the rest of the file is
  used. A file that is not valid JSON, has an unsupported OpenVEX `@context`
  or a CycloneDX `specVersion` below 1.4 is not used.
- Repository files are read through the path jail and never through a
  symbolic link.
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
