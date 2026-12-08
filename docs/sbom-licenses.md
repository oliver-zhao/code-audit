# SBOM export and dependency license policy

code-audit builds a software bill of materials (SBOM) and checks dependency
licenses from the dependencies it parses itself: npm `package-lock.json`,
`pnpm-lock.yaml`, `yarn.lock` (classic and berry), `requirements*.txt`,
`poetry.lock`, `uv.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock`, `go.mod`,
`Cargo.lock`, NuGet `packages.lock.json`, project files and `packages.config`,
and the direct dependencies of Maven `pom.xml` files (see "Completeness"). No
external tool runs and nothing is fetched: when osv-scanner or Trivy are
installed the SBOM does not depend on them, so the same lockfiles give the
same document (apart from its timestamp).

## Commands

```sh
# SBOM of a directory, without a scan (stdout, or --output <file>)
code-audit sbom <path> [--format cyclonedx|spdx] [--output <file>]
                       [--license-from-installed] [--sbom-include-tests]
                       [--allow-sensitive-root]

# SBOM written into the run directory of a scan (and copied to <file>)
code-audit scan <path> --sbom cyclonedx[=<file>]
code-audit scan <path> --sbom spdx[=<file>]

# License policy
code-audit scan <path> [--license-policy <file>] [--license-from-installed]
                       [--fail-on-license] [--sbom-include-tests]
```

`code-audit sbom` writes nothing into the audited directory; files that
yielded nothing are printed first among its warnings. A scan writes
`sbom.cdx.json` (CycloneDX) or `sbom.spdx.json` (SPDX) next to `run.json`.
Over MCP, `audit_start` takes `sbom: "cyclonedx" | "spdx"`,
`licensePolicy` (a file inside the root; refused with `untrusted`),
`licenseFromInstalled` and `failOnLicense`; `audit_report` with
`format: "sbom"` returns the path of the SBOM and the dependency summary,
not the document (see [mcp.md](mcp.md#audit_report)).

## What is a dependency

- **Direct** dependencies are the ones the project's manifests declare:
  `dependencies`, `devDependencies`, `optionalDependencies` and
  `peerDependencies` of the root `package.json` and of every workspace
  (npm: `packages[""]` and the workspace folders of the lockfile; pnpm: the
  `importers`; yarn: the root `package.json` and its workspaces, or the
  berry `workspace:` entries). Everything else in a lockfile is transitive,
  hoisted or not. Python, Cargo and NuGet use their manifests as before.
- **Scope**: npm `dev` -> dev, `optional` / `devOptional` -> optional, else
  runtime; pnpm `dev: true/false` and `optional`, or the importer section of
  a direct dependency; yarn by walking the lock's dependency graph from the
  manifest's runtime and dev dependencies (reached from a runtime one ->
  runtime, only from dev ones -> dev, unreachable -> unknown); Maven `test`
  -> dev, `<optional>true` -> optional. When one package version occurs
  several times (nested copies, several lockfiles), it is `dev` only when
  every copy is dev, `optional` only when every copy is optional, and
  otherwise runtime.
- npm/pnpm workspace folders, `link:` entries and yarn berry
  `workspace:`, `patch:`, `portal:`, `link:` entries (and classic
  `file:`/`link:` ones) are the project's own sources and are left out. An
  alias (npm `"sw": "npm:string-width@4"`, pnpm `debug: obug@1.0.2`, yarn
  classic `sw@npm:string-width@4.2.3` or a registry URL naming another
  package) is reported, and followed in the scope walk, under the real
  package name. The scope walk never concludes `dev` when a runtime edge
  points to a package the lockfile does not list (`unknown` instead, with a
  warning).
- yarn git and remote-tarball entries (`git+https://...`, `https://.../x.tgz`)
  are listed in the SBOM with a `vcs_url` / `download_url` purl qualifier
  (credentials removed) and are not checked against OSV (a warning counts
  them). Entries with an invalid version (spaces, quotes) or with conflicting
  `version` fields that the resolved URL does not settle are left out with a
  warning. Lockfile keys with `..` or other invalid package paths are
  skipped with a warning.
- **Test, example and docs paths**: lockfiles whose path is classified as
  test (including fixtures), example or docs are left out of the SBOM and the
  license policy, listed in `metadata` (`code-audit:excluded-lockfile`) and
  in run.json `dependencies.excludedLockfiles`, and named in a warning.
  `--sbom-include-tests` keeps them; `--untrusted` always keeps them.

Note on the dependency audit: since npm lockfile entries carry their dev
scope, an advisory in a dev-only npm package is lowered to low confidence
like other dev-only advisories (out of the headline and the exit code at
the default `--min-confidence`); `--include-dev` and `--untrusted` count it
at full weight. A bundled front end ships its devDependencies: use
`--include-dev` for such projects.

## Completeness

A dependency file whose dependencies are missing or only partly read makes
the inventory **incomplete**: a manifest without a lockfile (`package.json`,
`pyproject.toml`, `Pipfile`, `Cargo.toml`, `composer.json`), a lockfile that
yielded nothing (a parse failure, an unsupported format such as
`composer.lock`), and a `pom.xml` without a resolved dependency list next to
it (`dependency-tree.json` or `lockfile.json`, see [maven.md](maven.md); a
list that does not match its pom counts as none): Maven has no lockfile,
and only the direct dependencies of such a pom.xml are read. With a list
that matches, the SBOM holds every artifact of the list and the pom is
complete. The versions of the direct dependencies are
literal, resolve from `<properties>` or `${project.version}`, or come from
`dependencyManagement`: the pom's own, that of a parent `pom.xml` in the
scanned tree (`relativePath`), and, unless the scan is offline, that of
parent POMs and imported BOMs fetched from Maven Central (the SBOM uses the
POMs the dependency check fetched). Transitive dependencies are not
resolved, and dependencies without a resolvable version are named in a
warning. The pom is read in one linear
pass (an unterminated tag or comment ends the document) and `${...}`
resolution is bounded: at most 1024 characters per value, 64 KiB of
expansion per pom and 10 levels of nesting; a value over a limit stays
unresolved, with a warning. At most 2000 properties and 5000 dependencies
are read per pom. Each such file is warned about,
recorded in run.json (`dependencies.complete`, `dependencies.incomplete`),
in the CycloneDX `metadata.properties` (`code-audit:complete`,
`code-audit:incomplete`) and the SPDX `creationInfo.comment`. With
`--fail-on-license`, an incomplete inventory and a missing policy are each
printed as a `WARNING:` line.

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
  absent when the scope is unknown.
- `licenses`: one SPDX expression (`{ "expression": ... }`) when the package
  has one license that is not a single known identifier (`MIT OR
  Apache-2.0`, `Apache-2.0+`); identifiers outside the built-in SPDX list
  are written as `LicenseRef-<name>` in it. Otherwise a list of
  `{ "license": { "id" } }` (known SPDX identifiers) and
  `{ "license": { "name" } }` (anything else); all with
  `acknowledgement: "declared"`.
- `properties`: `code-audit:ecosystem`, `code-audit:dependency`
  (`direct` / `transitive`), `code-audit:scope`, one `code-audit:lockfile`
  per occurrence (`<file>:<line>`), `code-audit:package-manager`,
  `code-audit:license-source` (`lockfile`, `installed`, `trivy`, ...) and
  `code-audit:license-unparsed` for license text that is not an SPDX
  expression.
- `evidence.occurrences`: `{ location, line }` per lockfile entry.
- `dependencies`: one entry, the root depending on the direct dependencies.
  Edges between packages are not recorded; a `metadata` property says so.
- `serialNumber` is derived from the content (a UUID in version 5 layout of
  the root directory's name and the components): the same dependencies give
  the same serial number, and a new timestamp alone does not make a new BOM
  (`version` stays 1). This keeps the output deterministic; the same
  lockfiles in a differently named directory give another serial number. A
  `metadata` property (`code-audit:serial-number`) says so.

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
- `creationInfo.comment` says whether the inventory is complete.

## License sources

Every license statement records its source:

| Source | What is read | When |
|---|---|---|
| `lockfile` | `license` of `package-lock.json` entries (other lockfile formats carry no license) | always |
| `installed` | the `package.json` where the lockfile says the package is installed (`node_modules/<name>`, also nested copies `node_modules/a/node_modules/<name>`; `license` or legacy `licenses`; only when its `version` is the locked one) and `*.dist-info/METADATA` in `<lockfile dir>/.venv` or `venv` (`License-Expression`, `License ::` classifiers, a short `License`) | only with `--license-from-installed` |
| `trivy` | Trivy's license results (`trivy fs --scanners license`, see [engines.md](engines.md)): each package license whose file names an ecosystem (lockfile, manifest, `node_modules`, `site-packages`); OS packages and loose license files are left out. Used only for packages whose lockfile gives no license, for the versions the lockfiles list (every listed version when Trivy names none) | when the `trivy` engine runs in a scan with an SBOM or a policy |
| other engines | statements handed in as `LicenseInput` records (package, version, license, source) | when that engine runs |

Installed metadata is read through the path jail: nothing outside the audit
root, no symbolic link that leaves it, at most 20000 files of 1 MiB. The Cargo
registry, the NuGet global packages folder, the Go module cache and any other
directory outside the root are never read; pnpm and yarn installations are
looked up only at `node_modules/<name>`.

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
`unparsed`. Control, bidirectional-override and zero-width characters are
removed from license text, package names and versions in every output.

## Policy file

The policy is `--license-policy <file>` or, without it, the audited
repository's `.code-audit-license.yml`. With `--untrusted` the repository's
file is never read (a warning says so), and `--license-policy` must name a
file outside the audited repository (otherwise the scan stops with exit code
2): the audited project must not be able to relax its own policy. A
`--license-policy` that is missing or invalid stops the scan; an invalid
repository file is a warning and no policy applies. The file's SHA-256 is
recorded in run.json (`args.licensePolicy`) and in `toolConfig`.
`--fail-on-license` without a policy in force is a warning.

```yaml
allow: [MIT, Apache-2.0, BSD-*, ISC]
deny: [GPL-*, AGPL-*, SSPL-1.0, Commons-Clause]
review: [LGPL-*, MPL-2.0]
unknown: review     # no license, not an SPDX expression, or an identifier
                    # outside the built-in SPDX list (LicenseRef-* too)
                    # that no entry names (default review)
unlisted: review    # a known SPDX license in no list
                    # (default: review when allow is set, else allow)
scopes:             # the strongest decision per dependency scope
  runtime: deny     # default deny
  optional: deny    # default deny
  dev: review       # default review: a denied dev dependency is only reviewed
  unknown: deny     # scope not known (default deny)
```

How a license identifier is decided:

1. An exact entry (case-insensitive, after the same normalisation: `GPL-3.0`
   in a list means `GPL-3.0-only`). `deny` beats `review` beats `allow` when
   it is in several lists.
2. An entry for another form of the same license: a `deny` or `review` entry
   for `X`, `X-only`, `X-or-later` or `X+` covers every one of these forms
   (`deny: [GPL-3.0]` denies `GPL-3.0-or-later`); an `allow` entry for `X` or
   `X-only` also allows `X+` / `X-or-later` (the licensee may choose
   version X); an `allow` entry for `X-or-later` covers only the or-later
   forms.
3. A `PREFIX*` entry (`*` alone matches everything).
4. Otherwise: `unknown` for an identifier outside the built-in SPDX list
   (`BSD`, `Proprietary`, any `LicenseRef-...`), else `unlisted`.

Exceptions: an entry `X WITH E` decides that combination first. An exception
named on its own (`deny: [Commons-Clause]`) applies to any license with that
exception: in `deny` or `review` it makes the result at least that, in
`allow` the license decides. An exception outside the built-in list that no
entry names is decided by `unknown` (together with the license: the worse
of the two).

`A OR B` takes the better decision (the licensee may choose), `A AND B` the
worse one. Exact license text entries (`UNLICENSED`, `SEE LICENSE IN
LICENSE`) match unparsed text. With several statements (lockfile and
installed metadata), the strictest decision wins.

## Findings

Each dependency occurrence (package version in a lockfile) whose decision is
not `allow` is a finding of category `license`:

| Rule | Severity | When |
|---|---|---|
| `license-denied` | high | the policy denies the license |
| `license-review` | medium | the policy asks for review, the license is unlisted, or a denied license was capped by its scope |
| `license-unknown` | high (`unknown: deny`) / medium (`unknown: review`) | no license, unparsed text, or an unrecognised identifier or exception |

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
verdicts like any other finding. `verify-fix` answers `inconclusive` for
them (re-scan instead).

In SARIF their rules carry the tag `license` (not `security`), and their
level is `note`, or `warning` for `license-denied`; only with
`--fail-on-license` is `license-denied` an `error`. The GitHub Action's PR
comment lists them only when the run was scanned with `--fail-on-license`.

## Report

`report.md` gets a "Dependencies and licenses" section when the run has an
SBOM or a policy: package counts by ecosystem and scope, direct and
transitive, license coverage and sources, the policy file and digest, the
most common licenses and the license findings. run.json records the same as
`dependencies`, with `complete`, `incomplete` and `excludedLockfiles`.

## Limits

- Licenses come only from what the lockfiles say (npm `package-lock.json`)
  and, with `--license-from-installed`, from installed npm and Python
  metadata. Other ecosystems have no license data without Trivy (F9) or
  installed metadata: with a policy, their packages are `license-unknown`.
- The dependency graph is not recorded: CycloneDX lists the direct
  dependencies of the root only; SPDX relates every package to the root.
- Maven: direct dependencies only (see "Completeness"); Gradle is not read.
- yarn classic workspaces are found from simple `workspaces` patterns
  (`dir/*` and exact directories).
- The built-in SPDX list holds the common identifiers, not all of them: a
  rare SPDX identifier is written as a named license or `LicenseRef-`
  (CycloneDX and SPDX) and decided by `unknown` unless the policy names it.
