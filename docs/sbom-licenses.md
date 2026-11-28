# SBOM export and dependency license policy

code-audit builds a software bill of materials (SBOM) and checks dependency
licenses from the dependencies it parses itself: every lockfile and manifest
format of the dependency audit (npm `package-lock.json`, `pnpm-lock.yaml`,
`requirements*.txt`, `poetry.lock`, `uv.lock`, `pdm.lock`, `pylock.toml`,
`Pipfile.lock`, `go.mod`, `pom.xml`, `Cargo.lock`, NuGet `packages.lock.json`,
project files and `packages.config`). No external tool runs and nothing is
fetched: when osv-scanner or Trivy are installed the SBOM does not depend on
them, so the same lockfiles give the same document (apart from its
timestamp).

## Commands

```sh
# SBOM of a directory, without a scan (stdout, or --output <file>)
code-audit sbom <path> [--format cyclonedx|spdx] [--output <file>]
                       [--license-from-installed] [--allow-sensitive-root]

# SBOM written into the run directory of a scan (and copied to <file>)
code-audit scan <path> --sbom cyclonedx[=<file>]
code-audit scan <path> --sbom spdx[=<file>]

# License policy
code-audit scan <path> [--license-policy <file>] [--license-from-installed]
                       [--fail-on-license]
```

`code-audit sbom` writes nothing into the audited directory. A scan writes
`sbom.cdx.json` (CycloneDX) or `sbom.spdx.json` (SPDX) next to `run.json`.
Over MCP, `audit_start` takes `sbom: "cyclonedx" | "spdx"`,
`licenseFromInstalled` and `failOnLicense`; `audit_report` with
`format: "sbom"` returns the path of the SBOM and the dependency summary,
not the document (see [mcp.md](mcp.md#audit_report)).

## CycloneDX 1.6 (`sbom.cdx.json`)

- `metadata.tools.components`: code-audit and its version;
  `metadata.component`: the audited directory (`bom-ref` `code-audit:root`).
- One `library` component per package URL (ecosystem, name, version). A
  package pinned by several lockfiles is one component with several
  occurrences.
- `purl` per the purl type definitions:

  | Ecosystem | Example |
  |---|---|
  | npm | `pkg:npm/%40scope/name@1.0.0` (the scope's `@` always encoded) |
  | PyPI | `pkg:pypi/django-allauth@1.0` (lower case; runs of `-`, `_`, `.` become `-`) |
  | Go | `pkg:golang/github.com/pkg/errors@v0.9.1` (module path minus its last segment as namespace; lower-cased, as the golang type definition says) |
  | Maven | `pkg:maven/org.slf4j/slf4j-api@2.0.9` |
  | NuGet | `pkg:nuget/Newtonsoft.Json@13.0.1` (case preserved) |
  | crates.io | `pkg:cargo/serde@1.0.0` |

  Every character outside `A-Z a-z 0-9 . - _ ~` is percent-encoded (`+` in a
  version is `%2B`).
- `scope`: `required` (runtime), `optional`, `excluded` (development only);
  absent when the lockfile does not say. A package used at run time by any
  lockfile is `required`.
- `licenses`: one SPDX expression (`{ "expression": ... }`) when the package
  has one compound license, otherwise a list of `{ "license": { "id" } }`
  (identifiers of code-audit's built-in SPDX list) and
  `{ "license": { "name" } }` (anything else); all with
  `acknowledgement: "declared"`.
- `properties`: `code-audit:ecosystem`, `code-audit:dependency`
  (`direct` / `transitive`), `code-audit:scope`, one `code-audit:lockfile`
  per occurrence (`<file>:<line>`), `code-audit:package-manager`,
  `code-audit:license-source` (`lockfile`, `installed`, `trivy`, ...) and
  `code-audit:license-unparsed` for license text that is not an SPDX
  expression.
- `evidence.occurrences`: `{ location, line }` per lockfile entry.
- `dependencies`: the root depends on the direct dependencies. Edges between
  packages are not recorded (the parsers keep direct / transitive, not the
  graph); a property on `metadata` says so.
- `serialNumber` is derived from the content (a UUID in version 5 layout), so
  it changes only when the dependencies change.

## SPDX 2.3 (`sbom.spdx.json`)

- One root package (`SPDXRef-RootPackage`, `APPLICATION`) that the document
  `DESCRIBES`, and one `LIBRARY` package per component with `versionInfo`, a
  `PACKAGE-MANAGER` / `purl` external reference, `downloadLocation`,
  `licenseConcluded` and `copyrightText` `NOASSERTION`, and a comment with
  ecosystem, direct / transitive, scope, lockfile locations and license
  source.
- `licenseDeclared`: the SPDX expression; several statements are joined with
  `AND`. Identifiers outside the built-in SPDX list and text that is not an
  expression become `LicenseRef-...` entries defined in
  `hasExtractedLicensingInfos`, so the document stays valid.
- Relationships: `DEPENDS_ON` (root to package) for runtime and unknown
  scope, `DEV_DEPENDENCY_OF` and `OPTIONAL_DEPENDENCY_OF` (package to root)
  for development and optional dependencies; each with a `direct` /
  `transitive` comment.

## License sources

Every license statement records its source:

| Source | What is read | When |
|---|---|---|
| `lockfile` | `license` of `package-lock.json` entries (other lockfile formats carry no license) | always |
| `installed` | `<lockfile dir>/node_modules/<name>/package.json` (`license`, legacy `licenses`; only when its `version` is the locked one) and `*.dist-info/METADATA` in `<lockfile dir>/.venv` or `venv` (`License-Expression`, `License ::` classifiers, a short `License`) | only with `--license-from-installed` |
| other engines | statements handed in as `LicenseInput` records (package, version, license, source), e.g. Trivy's license results | when that engine runs |

Installed metadata is read through the path jail: nothing outside the audit
root, no symbolic link that leaves it, at most 20000 files of 1 MiB. The Cargo
registry, the NuGet global packages folder, the Go module cache and any other
directory outside the root are never read.

## Normalisation

License strings are normalised to SPDX expressions:

- common names: `Apache 2.0`, `Apache License, Version 2.0` -> `Apache-2.0`;
  `MIT License` -> `MIT`; `BSD 3-Clause`, `New BSD` -> `BSD-3-Clause`;
  `GPLv3` -> `GPL-3.0-only`; trove classifiers likewise;
- deprecated identifiers: `GPL-2.0` -> `GPL-2.0-only`, `GPL-2.0+` ->
  `GPL-2.0-or-later` (also LGPL, AGPL, GFDL);
- canonical letter case and operators; `AND` binds tighter than `OR`;
  `WITH <exception>` is kept.

Ambiguous names (`BSD`, `GPL`, `Apache Software License`) are not guessed.
Text that is not an SPDX expression (`SEE LICENSE IN LICENSE.txt`) is kept
as written (one line, redacted, at most 256 characters) and marked
`unparsed`.

## Policy file

The policy is `--license-policy <file>` or, without it, the audited
repository's `.code-audit-license.yml`. With `--untrusted` the repository's
file is never read (a warning says so), and `--license-policy` must name a
file outside the audited repository (otherwise the scan stops with exit code
2): the audited project must not be able to relax its own policy. A
`--license-policy` that is missing or invalid stops the scan; an invalid
repository file is a warning and no policy applies. The file's SHA-256 is
recorded in run.json (`args.licensePolicy`) and in `toolConfig`.

```yaml
allow: [MIT, Apache-2.0, BSD-*, ISC]
deny: [GPL-*, AGPL-*, SSPL-1.0]
review: [LGPL-*, MPL-2.0]
unknown: review     # no license, or not an SPDX expression (default review)
unlisted: review    # a known SPDX license in no list
                    # (default: review when allow is set, else allow)
scopes:             # the strongest decision per dependency scope
  runtime: deny     # default deny
  optional: deny    # default deny
  dev: review       # default review: a denied dev dependency is only reviewed
  unknown: deny     # scope not known (default deny)
```

- Entries are SPDX identifiers (matched case-insensitively after the same
  normalisation), `<id> WITH <exception>`, a prefix ending in `*`, or an exact
  license text (`UNLICENSED`, `SEE LICENSE IN LICENSE`).
- `deny` beats `review` beats `allow` when an identifier is in several lists;
  an exact entry beats a `PREFIX*` entry (`deny: [GPL-*]` with
  `allow: [GPL-3.0-only]` allows GPL-3.0-only).
  An `<id> WITH <exception>` entry is checked before the bare `<id>`.
- `A OR B` takes the better decision (the licensee may choose), `A AND B` the
  worse one.
- An identifier outside code-audit's built-in SPDX list that no entry names
  (`BSD`, a rare SPDX id) is decided by `unknown`.
- With several statements (lockfile and installed metadata), the strictest
  decision wins.

## Findings

Each dependency occurrence (package version in a lockfile) whose decision is
not `allow` is a finding of category `license`:

| Rule | Severity | When |
|---|---|---|
| `license-denied` | high | the policy denies the license |
| `license-review` | medium | the policy asks for review, the license is unlisted, or a denied license was capped by its scope |
| `license-unknown` | high (`unknown: deny`) / medium (`unknown: review`) | no license, unparsed text, or an unrecognised identifier |

The finding names the package, version, license, decision, the policy
entries that decided it, the scope cap and the license source. At most 5000
license findings are reported per scan (a warning gives the rest).

License findings are **not** security findings: they are not in the
headline, the severity or category counts, the low-confidence candidates or
any reduction warning; `summary.licenses` counts them on their own. They
count toward the exit code only with `--fail-on-license` (MCP:
`failOnLicense`), then with the same `--fail-on` and `--min-confidence`
thresholds (with the default `--fail-on high`, only `license-denied` and
`unknown: deny` fail the run). They go through the ignore file, baseline,
verdicts and SARIF like any other finding. `verify-fix` answers
`inconclusive` for them (re-scan instead).

## Report

`report.md` gets a "Dependencies and licenses" section when the run has an
SBOM or a policy: package counts by ecosystem and scope, direct and
transitive, license coverage and sources, the policy file and digest, the
most common licenses and the license findings. run.json records the same as
`dependencies`.

## Limits

- Licenses come only from what the lockfiles say (npm `package-lock.json`)
  and, with `--license-from-installed`, from installed npm and Python
  metadata. Other ecosystems have no license data without Trivy (F9) or
  installed metadata: with a policy, their packages are `license-unknown`.
- The dependency graph is not recorded: CycloneDX lists the direct
  dependencies of the root only; SPDX relates every package to the root.
- `pnpm-lock.yaml` entries are all reported as direct (as in the dependency
  audit); npm `package-lock.json` hoisted packages under `node_modules/` are
  direct.
- The built-in SPDX list holds the common identifiers, not all of them: a
  rare SPDX identifier is written as a named license (CycloneDX) or a
  `LicenseRef-` (SPDX), and decided by `unknown` unless the policy names it.
