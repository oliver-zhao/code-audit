# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [0.11.0] - 2026-12-27

### Added

- **`code-audit fix` (experimental): dependency advisories fixed from a
  scan.** The command is experimental: its options, result files and codes
  may change, and what it relies on is listed under "Residual risks" in
  [docs/dependency-fix.md](docs/dependency-fix.md#residual-risks).
  `code-audit fix <run>` prints which package versions of a run a patch or
  minor upgrade fixes (npm `package-lock.json` lockfileVersion 2 and 3, pnpm
  `pnpm-lock.yaml` version 9) and lists everything else with a reason code
  (`major-upgrade`, `possibly-breaking`, `unknown-size`, `no-known-fix`,
  `malicious-package`, `suppressed`, `non-registry-source`,
  `unsupported-ecosystem`, `unsupported-lockfile`, ...); it starts nothing
  and writes nothing. `--apply` first asks OSV.dev about the lockfile as it
  is: the run only names the package versions to look at. The version a
  package is moved to, what that closes and what it leaves open are
  computed from every advisory that answer reports for the installed
  version, except those the project's own `.code-audit-ignore` and VEX
  files set aside; advisories the run does not have are named ("reported
  since the scan", `reportedSinceScan`), and a package with nothing a patch
  or minor upgrade fixes is left alone (`not-confirmed`). It then runs
  npm (9.0.0 or later) or pnpm (9.15.5 or later, and 10.2.0 or later in
  the 10 line: older pnpm connects to a git host without its proxy) on a
  copy outside the repository with
  install scripts off, lockfile only, no repository configuration
  (`.npmrc`, `packageManager`, package scripts, workspace patterns: the
  copy names the workspace directories of the lockfile itself) and no token
  in the environment. A copied `package.json` holds a fixed list of
  members (name, version, the dependency sections, overrides and a few
  flags) and nothing else: no `scripts`, no `engines` (`engines.runtime`
  made pnpm fetch a runtime from another host); what npm records of the
  left-out members in the entry of the project in `package-lock.json`
  (`license`, `bin`, `engines`, `funding`, ...) is put back. The package
  manager is confined in two ways, because a registry version can depend
  on a git URL or a tarball on another host in its metadata, which no
  check of the project's files sees: its `PATH` is one directory with a
  link to node and nothing else (no git, no ssh), and it reaches the
  network only through a proxy the command runs on 127.0.0.1, which
  connects to the registry hosts in use (through the operator's upstream
  proxy when one is configured) and refuses every other host; a refused
  host ends the attempts for that lockfile and nothing of it is written
  (`non-registry-host`, `git-dependency`). npm and pnpm are also told to
  refuse dependencies that are not registry versions where they can (npm
  11 `allow-git`, `allow-remote`, `allow-file`, `allow-directory`; pnpm
  `block-exotic-subdeps`), and the lockfile that is written is read whole:
  one reference that is a path, a link, git or a URL (pnpm `snapshots`
  included) rejects it (`non-registry-reference`). A registry on a host
  npm and pnpm know as a git host (github.com, gitlab.com, bitbucket.org,
  git.sr.ht) is refused (`REGISTRY_HOST`). An upstream proxy that does not
  open a tunnel to the registry is a refusal before anything runs
  (`PROXY`), and a registry that cannot be reached ends the attempts
  (`registry-unreachable`). With `--use-repo-npmrc` a registry on this machine,
  at a private or link-local address or with a single-label name is
  refused too. A pre-release version of npm or pnpm is not accepted. No
  output of the package manager is kept of a run that deals with a
  `file:` or `link:` reference or reports a parse error, and a kept line
  never holds an absolute path outside the copy. The checks run on the
  bytes that are written back, whose hash is compared again when they are written
  (`CHECKED_BYTES`). The copy is made where no other
  user can write above it and no `package.json`, `node_modules` or
  `pnpm-workspace.yaml` exists above it (`$XDG_RUNTIME_DIR`, the user's
  cache directory, or the temporary directory when it qualifies; never
  `/tmp` on Linux, never inside the repository; `CODE_AUDIT_FIX_TMPDIR`
  names another), npm runs with `--prefix=.` and the copy always has a
  `pnpm-workspace.yaml`, so neither looks above it. npm, pnpm and git are looked up on `PATH` outside the
  audited root and every directory above it that has a `.git` entry (found
  without starting git; decided on native real paths and on device and
  inode, so another spelling of a directory on a case-insensitive volume
  does not pass). It checks
  the changed lockfile with a second OSV.dev query (targeted advisories
  gone, no advisory the original lockfile did not have, no malicious
  package, entries over https from the registry in use, only the lockfile
  changed, no host but the registry asked for, no package the project
  declares itself moved by a major or possibly breaking step without
  being targeted (`untargeted-step`; every entry that moved is listed with
  the size of its step, and such a step of a transitive package is named
  in the pull request text, not refused); and only
  then writes the lockfile, and `package.json` where a
  declared range had to rise, back. A check counts only when every package
  version it is about was sent to OSV.dev and answered completely: an
  answer that is cut short, empty or paged, and a changed lockfile the
  dependency check does not read (over 1 MiB), write nothing. A package that
  fails a check is left out and the rest is written (exit code 1); a
  refusal or error writes nothing (exit code 2). `fix-result.json` and
  `fix-pr.md` (text for a pull request: fixed phrases and identifiers, no
  advisory prose) go to the run directory. `--allow-overrides` permits an
  override for a transitive package whose parent does not allow the fixed
  version; `--npmrc <file>` (outside the project) or `--use-repo-npmrc`
  supply a private registry. Refused for a run scanned with `--untrusted`,
  on pull request events, for a run that was applied before, when the files
  differ from what the scan read, have uncommitted changes or are ignored
  by git, for a dependency spec in the lockfile, a `package.json` or
  `pnpm-workspace.yaml` that is not on the list of accepted ones (a SemVer
  range, a dist-tag, `npm:<name>@<range or tag>`, `workspace:` with `*`,
  `^`, `~` or a range, `catalog:`; so git in any spelling, URLs, paths,
  tarball names, `jsr:` and other protocols are refused before any process
  is started), for a workspace pattern that is absolute or has a `..` part
  (`WORKSPACE_PATTERN`), for pnpm projects with a pnpmfile
  or `patchedDependencies`, when `package.json` and the lockfile disagree
  about the declaration of a package to change, when the only npm or pnpm
  on `PATH` is inside the repository, and on Windows; every refusal ends
  with a code (`[NON_REGISTRY]`, ...). `--use-repo-npmrc` hands the choice of the
  registry, which serves the metadata versions are picked from, to the
  repository. It does not pass the repository's `.npmrc` on: it writes a
  new file with one line per setting whose key is on a list (registry,
  scope registry, credentials, a few resolution switches; not
  `strict-ssl`, not a proxy) and whose value is one that key may have; a
  registry it names with `http:` is not reached; lines end
  where npm's ini parser ends them (at a lone carriage return too), and a
  value with a control character, `;`, `#`, `\`, a quote or `$` (`${VAR}`)
  is dropped. An advisory record of OSV.dev that is not one (another
  identifier, members of other types) counts as no answer
  (`OSV_INCOMPLETE`). The working directory of a run that was killed with
  SIGKILL (`code-audit-fix-XXXXXX`, recognised by that exact name and a
  marker file the command writes) is removed at the start of the next
  `fix --apply` that works in the same place. The advisories the project's
  own ignore file and VEX statements set aside are named in the result,
  the pull request text and on the terminal, with the sentence that they
  shaped the target. A target is raised up to three times while the
  version reached has an advisory of its own with a patch or minor fix. An
  override is added to `pnpm-workspace.yaml` as lines of text (every other
  byte stays), or not at all (`manifest-edit`). A package-manager run that hits the
  time limit ends the attempts for that lockfile. In `fix-pr.md` every
  value from the repository, an advisory or a registry is a code span, so
  it cannot mention a user, link a URL or reference an issue; zero-width
  and bidirectional control characters are written as `<U+200B>`; the text
  is at most 60000 bytes, cut between rows ("and N more, see
  fix-result.json"). A replaced file keeps its read, write and execute
  bits. **This is the only command that changes a
  file of the audited project or starts a package manager; `scan` is
  unchanged.** It does not run the project's tests, does not upgrade the
  direct dependency that brings a transitive package in, and has no MCP
  tool. `examples/ci/github-fix-dependencies.yml` is a workflow that opens
  or updates one pull request from it (the official Action is unchanged and
  needs no write permission). See
  [docs/dependency-fix.md](docs/dependency-fix.md) and
  [docs/security-model.md](docs/security-model.md#changing-the-project-code-audit-fix).

- **Malicious packages are a class of their own.** OSV.dev already returned
  the records of the OpenSSF malicious-packages database (ids `MAL-…`), but
  the scan reported them like any advisory: severity `medium` (the records
  carry no score), "Upgrade … to the latest stable" as remediation, and low
  confidence in a dev dependency. A dependency finding whose advisory group
  has a `MAL-` id or alias, or lists CWE-506, now has `advisoryKind:
  "malicious-package"`, severity `critical`, CWE-506 when the record names
  none, a title starting with "Malicious package: " and a remediation that
  says to remove the package, to check whether it was already installed or
  executed and to rotate credentials. A fixed version that OSV gives for a
  compromised release stays in `fixedVersion` and is named after that advice,
  never as an upgrade. Dev and optional dependencies keep full confidence.
  `report.md` and `report.html` list these packages in a block "Malicious
  packages" at the top of the dependency section; the package table, the top
  risks, the per-advisory detail and the `--ci` annotation say to remove the
  package where they would name a version. The same holds for OSV-Scanner
  results. The look-alike-name hotspot (`dep-typosquat`) of such a package
  says so, names the advisory ids and tells to remove it (tag
  `known-malicious`, confidence high), so a reader who lists only the hotspots
  does not take it for a mere suspicion. See
  [docs/reports.md](docs/reports.md#malicious-packages).

- **Size of the recommended upgrade.** Next to every suggested version the
  reports say whether the step from the installed version is a patch, minor
  or major upgrade: `1.2.6 (patch)`, `0.28.0 (minor, 0.x: may be
  incompatible)`, `4.1.12 (major, at or above every known fix; no fix in the
  same major)`, `3.2.25 (patch, same major, 1 with a fix above it) / 5.2.17
  (major, at or above every known fix)`, `0.5.0 (size unknown)`. A minor
  change of a 0.x version, a patch change of a 0.0.x version and any step
  from an installed pre-release are marked as possibly incompatible. Versions are read with the
  rules of their ecosystem (SemVer for npm, crates.io, Packagist, Pub and
  Hex; Go with `+incompatible`; PEP 440; Maven qualifiers; NuGet; RubyGems);
  Go pseudo-versions, different PEP 440 epochs, different Maven qualifiers,
  other ecosystems and anything that does not parse are "size unknown", never
  a guess. The top risks and the per-advisory detail carry the same text, and
  the note that closes the dependency section says which version is chosen
  when a package has several advisories with different fixed versions: the
  highest of the per-advisory nearest fixed versions, which is at or above
  the nearest fix of each of them. The reports no longer say that this
  version "fixes all": an advisory with several affected ranges can still
  affect it, and a scan after the upgrade confirms.
- **`findings.json`: `upgrade` and `dependencyUpgrades`.** A dependency
  finding with a `fixedVersion` has `upgrade: { to, kind, possiblyBreaking }`
  (not a finding of a malicious package, nor another advisory of the same
  package version). The new top-level array `dependencyUpgrades` holds the
  recommendation per vulnerable package version per file: `scope`,
  `recommended` (version, kind, possiblyBreaking and the reason it was
  chosen), `sameMajor` with the advisories whose fix is above it when the
  recommended version leaves the installed major version, `noSameMajorFix`
  and `noKnownFix`. Existing fields are unchanged; counts, exit codes,
  fingerprints, SARIF, the `--ci` annotations and the upload format
  (`schemaVersion` 1) do not change. See
  [docs/reports.md](docs/reports.md#recommended-upgrade-and-its-size).

### Changed

- **A batch answer of OSV.dev with another number of results than queries
  marks the dependency check as degraded.** The scan read such an answer
  as complete: the packages without a result counted as checked and
  clean. It now warns ("had N results for M queries; the answer is
  incomplete") and the run is degraded, as it is when a request fails.
  Complete answers are read exactly as before. Known limit: a result that
  continues on another page (`next_page_token`) is still read as far as
  the first page goes, without a warning; `fix --apply` counts such a
  package as not checked and writes nothing.

- A malicious-package finding is now `critical` and, in a dev dependency, counts toward
  the exit code; a scan of a project that pins a known malicious package can
  therefore exit 1 where 0.10.0 exited 0. Category (`sca`), rule id,
  fingerprint, ignore-file and VEX matching are unchanged, and the upload
  format (`schemaVersion` 1) has no new field and no new value range.
- The `title` of such a finding now starts with "Malicious package: ".
  Titles are part of the upload payload, so a receiver sees the new title.
- `code-audit skill` (and `audit_skill`): a skill whose lockfile pins a
  known malicious package now gets `DO_NOT_INSTALL` (a critical finding at
  high confidence) where 0.10.0 said `REVIEW`.

### Security

- **`.code-audit-ignore` and `.code-audit-baseline.json` are read as
  regular files of bounded size.** The ignore file and the baseline of a
  scanned repository were read with a plain file read: a symbolic link was followed out of the
  repository, the size was unbounded, and a YAML error printed the lines
  around it, so `scan` on a repository whose `.code-audit-ignore` was a
  link to another file of the machine printed lines of that file. It is
  now read without following a symbolic link and up to 1 MiB; a link (also
  one that points nowhere), a larger file and something that is not a
  regular file end the scan with a message that holds no text of the file,
  and a YAML error is reported by its code and position only
  (`... is not valid YAML: BAD_INDENT at line 3, column 5`). `fix --apply`
  reads the file the same way (`IGNORE_FILE`). The baseline gets the same
  treatment (64 MiB, a JSON error by its character position only). A file
  the operator names with `--ignore-file` or `--baseline` by an absolute
  path outside the audited root may be a symbolic link and is followed
  (still bounded, still never quoted); a path inside the root is a file of
  the repository. Both files are now read and checked before any engine
  runs, so a file that cannot be used ends the scan at once. Files read
  this way are opened without blocking, so a FIFO at such a name is
  refused instead of waited for. A valid ignore file or baseline is
  applied as before; reports, SARIF, fingerprints and the upload format do
  not change.

### Known limits

- The size of an upgrade says how far the version numbers move, not whether
  the upgrade is compatible, and for a transitive dependency the
  recommendation does not say which direct dependency to upgrade. The
  recommended version is not checked against the affected ranges of the
  advisories.
- Only `MAL-` ids or aliases and CWE-506 are recognised (CWE-912 alone is
  not: "Malware in ctx", GHSA-4g82-3jcr-q52w, stays an ordinary advisory).
  An ignore entry or a VEX statement can still suppress such a finding; `--offline` does not query; Trivy results are not classified.

## [0.10.0] - 2026-12-26

An entry inventory and a coverage ledger, so that code nobody examined does
not read as "no problem". Counts, exit codes, fingerprints, `findings.json`,
SARIF and the upload format (`schemaVersion` 1) do not change.

### Added

- **Entry inventory.** A scan writes `surface.json` to the run directory:
  the HTTP routes, router mounts and MCP tools of the project with file,
  line, method, path, framework, handler and access hints. Extracted without
  a model from Express, Koa, Fastify and MCP servers (JavaScript,
  TypeScript), Flask, FastAPI and Django (Python), Spring (Java), net/http,
  gin, chi and echo (Go), ASP.NET Core (C#), axum and actix (Rust). The
  rules are YAML files in `rules/surface/`. On the seven benchmark projects
  with entry points, against lists written by hand (143 routes and tools, 7
  mounts), recall and precision are 100%; the other frameworks are covered
  by test samples only. Limits: prefixes are resolved inside one file, a
  mount is listed as its own entry, and a framework that is not supported is
  reported as "not recognised", never as zero entries. See
  [docs/surface.md](docs/surface.md).
- **Coverage ledger: `audit_surface` and `audit_cover`** (CLI: `code-audit
  surface`, `code-audit cover`). `audit_surface` lists the entries of a run
  with the state of six check areas each (`access`, `injection`, `output`,
  `files`, `outbound`, `data`) and of a project-level entry (`secrets`,
  `crypto`, `config`), paged inside the 8 KB response; it can also add an
  entry the scan missed. `audit_cover` records a conclusion with a short
  note: `reported` (a finding of the run), `no_issue` (the file and line of
  the handling code, which must be code or configuration in a scanned
  file, not documentation), `not_applicable`
  or `follow_up`. Whatever is not recorded is reported as unexamined.
- **Read receipts.** The tool records which lines `audit_read` and
  `audit_search` (and `code-audit read` / `search`) returned in a run. A
  conclusion about an entry whose declaration was never returned, and a
  `no_issue` whose cited line was never returned, is stored and shown as
  self-reported.
- **"Entry coverage" in the report** (Markdown and HTML): at most four lines
  with the number of entry points, how many are fully, partly and not
  examined, the first ones nobody examined, and the self-reported ones.
  Nothing in it affects the exit code or the upload.

### Changed

- The MCP server has twelve tools (was ten).
- Files in a directory named `surface` at the top of a `--rules` directory
  whose rules have an entry kind (`route`, `mount`, `hint`, ...) are read as
  entry rules. Finding rules kept in such a directory load as before.
- Files named `surface.json`, `surface-ledger.json` and `read-receipts.json`
  in a run directory inside the audited tree (`--out` below the root) are
  skipped as the tool's own output, like `findings.json` already was.

### Known limits

- The ledger files are in the run directory and can be edited by anyone who
  can write the project: they are a working record, not proof. A receipt
  shows that code was fetched, not that it was understood.
- "Fully examined" is not proof of a review. One `audit_search` that
  returns the declaration lines counts as having fetched them, and
  `not_applicable` and `reported` need no cited line, so an agent can mark
  entries without reading a handler. The report says how many conclusions
  are self-reported, not how careful the others were.
- Only languages the scanner knows are inventoried. Files in a language it
  does not know (PHP, Ruby, Kotlin and others) are not mentioned in the
  entry coverage at all; known languages without entry rules are named.
- Whether the inventory makes an agent find more vulnerabilities has not
  been measured.

## [0.9.2] - 2026-12-22

A dismissal now needs evidence that exists. Until 0.9.1 a `false_positive`
on a `high` or `critical` finding was accepted with a quote that is nowhere
in the project, a reference to a file that does not exist, or a `control` on
an empty line, and the finding left the counts and the exit code.

**What can change for you:** such a verdict is refused, so the finding keeps
counting. Verdicts already recorded are not touched; the report shows their
evidence as "not checked". Counts, fingerprints and the upload format do not
change, and `verdicts.json` stays at `schemaVersion` 2.

### Changed

- **The evidence of a verdict is looked up in the cited files** (the
  finding's file, the files of `control` and `trace`, and `path:line`
  references in the rationale). A `false_positive` on a `high` or `critical`
  finding is refused with the new code `EVIDENCE_NOT_FOUND` when a quote is
  not there, or when nothing given is code (a comment, an empty line, a
  bracket). Other verdicts are recorded with a notice. White space, masked
  secrets, correct line numbers copied from a tool and a trailing `...` are
  understood. The same holds for `--role human`.
- **`control` may not name an empty line or a comment, and `trace` no empty
  line** (`EVIDENCE_LOCATION_INVALID`), except the reported line itself. A
  `trace` step on a comment gets a notice.
- Dismissing a `high` or `critical` finding of a run outside
  `<root>/.audit` needs `--root <project>` (MCP: `root`), because the files
  have to be read.

### Added

- `evidenceCheck` in `verdicts.json`, in `review` of `findings.json` and in
  the result of `audit_verdict`: whether the evidence was found, and where.
  "Dismissed by review" shows it. It says that the quoted code exists, not
  that it makes the finding safe.

## [0.9.1] - 2026-12-15

A false positive of the Java SQL rules, found on a Spring Boot project that
binds its `IN` lists.

**Baselines:** `java-sql-injection` findings and `java-sql-concat-api`
hotspots disappear for statements that are static SQL with a placeholder
list after `IN (` (the shapes are listed below). In JavaScript / TypeScript
the same holds for `js-sql-injection` and `js-sql-string-build` hits at
`marks(n)` and `Array(n).fill("?").join(",")`; where such a hit covered a
rule of lower rank, that one shows instead (a template literal with
`${...}` in a query call keeps its low `js-sql-api` hotspot). No
fingerprint changes.

### Fixed

- **`java-sql-injection` and `java-sql-concat-api` reported the placeholder
  list of a bound `IN` clause** (`"... WHERE id IN (" + marks(n) + ")"`,
  where `marks(n)` returns `?,?,?` and the values are bound): every method
  call counted as a run-time value. Directly after `IN (`, these now count
  as a placeholder list:
  - a call of a function named `marks`, `placeholders`, `qmarks`,
    `questionMarks` or `bindMarks` (arguments without a string literal);
  - `String.join(",", Collections.nCopies(n, "?"))`;
  - `Collections.nCopies(n, "?").stream().collect(Collectors.joining(","))`;
  - `xs.stream().map(x -> "?").collect(Collectors.joining(","))`.

  A statement is let pass only as a whole, from its first character to its
  last:
  - `String sql = <SQL>;` (an assignment that ends in `;`);
  - a method whose result is data (`query`, `queryForList`, `update`,
    `executeQuery`, ...) with `<SQL>` as its first argument, alone, as the
    argument of another call, or with a lambda block:
    `jdbc.query(<SQL>, rs -> {`,
    `out.addAll(jdbc.queryForList(<SQL>, Long.class, ids.toArray()));`;
  - `prepareStatement` / `createQuery` / `createNativeQuery` with `<SQL>`
    as first argument, then at most a class, a constant or a number, and
    only calls that bind or fetch.

  `<SQL>` is nothing but plain string literals, constants of a class and
  such lists; in a call it must open a statement in full (`SELECT `,
  `INSERT INTO`, `UPDATE x SET`, `DELETE FROM`, `WITH x AS`, ...). The rest
  of the statement may hold simple expressions only: names, literals and
  calls from a short fixed list (`toArray()`, `size`, `get...`, `of`, the
  constructors of collections and of Spring's parameter sources and row
  mappers, ...); no `+`, no `::`, and no other call. Everything else
  is reported as in 0.9.0: the values themselves (`"IN (" + ids + ")"`,
  `String.join(",", ids)`, `ids.toString()`), a value before or after the
  list, a further call on the helper's result, the list inside SQL quotes,
  the `=` and `LIKE` positions, the text inside `String.format` /
  `String.join` / `StringBuilder` / parentheses / a ternary, a format
  specifier or `{0}` in any literal, more SQL in a later argument or in a
  lambda, the result of `nativeSQL` used as text, `return <SQL>;`, and a
  statement that goes on after a comment line or has no `;`.
  Other rules that look for a concatenated value (command, LDAP, XPath) are
  unchanged.

  **Limits:** the helper is recognised by its name; its body and its
  arguments are not read, so a function named `marks` that returns values
  is not reported. A value appended to the SQL text in a later statement
  (`sql += ...`) is outside what a rule sees
  ([docs/rules.md](docs/rules.md#sql-placeholder-lists-of-a-bound-in-clause)).
- **JavaScript / TypeScript SQL rules:** `marks(n)`, `qmarks(n)`,
  `questionMarks(n)`, `bindMarks(n)` (one plain argument, no request data)
  and `Array(n).fill("?").join(",")` are placeholder lists after `IN (` or
  `VALUES (`, under the same whole-statement condition: `const sql =
  <SQL>;`, the first argument of `query` / `execute` / `exec` / `run` /
  `all` / `get` / `each` with simple arguments after it, or `prepare(<SQL>)` with
  its statement methods, in a statement that ends with `;`, opens a
  statement in full and holds at most five lists, no `??` and no `SET ?`. At other
  positions (`"WHERE id = " + marks(x)`) they are values as before, and so
  is code written without semicolons, with a callback or with `knex.raw`.

## [0.9.0] - 2026-12-08

Maven projects scanned with the built-in engine alone: the transitive
dependencies can now be checked, and a run is no longer `deps_unresolved`
for the only reason that a `pom.xml` is in it. Maven is still never run.

**Baselines:** a project without a resolved dependency list keeps its
findings, fingerprints and exit codes. Once a list is committed, the
dependency findings of that `pom.xml` are reported at the list
(`dependency-tree.json:<line>` instead of `pom.xml:<line>`), so their
fingerprints change once, and findings for transitive dependencies appear.

### Added

- **A resolved dependency list next to a `pom.xml` is read as its
  lockfile.** Maven has no lockfile, and resolving a pom takes Maven, so
  the built-in engine saw the direct dependencies only. Two files that
  Maven writes are now read when they are committed in the directory of
  the `pom.xml`:
  - `dependency-tree.json`, written by Maven's own dependency plugin:
    `mvn -B -q org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree -DoutputType=json -DoutputFile=dependency-tree.json`
    (or `mvn dependency:tree -DoutputType=json -DoutputFile=dependency-tree.json`
    with plugin version 3.7.0 or later). In a multi-module build it writes
    one file per module.
  - `lockfile.json` of the maven-lockfile plugin (`lockFileVersion` 1):
    `mvn -B -q io.github.chains-project:maven-lockfile:5.5.0:generate`.

  With such a list every artifact of the build is checked against OSV.dev
  and is in the SBOM and the license check, with Maven's scope (`test` and
  `provided` count as development dependencies), and the pom is no longer
  incomplete: no warning, and no `deps_unresolved` in an uploaded run. On a
  Spring Boot project (`spring-boot-starter-parent` 4.0.0, 11 direct
  dependencies) the pom alone gave 4 advisories; with the list, 126
  artifacts are checked and 82 advisories are found. See
  [docs/maven.md](docs/maven.md), which also says how to have CI fail when
  the list is out of date (generate it again and `git diff --exit-code`, or
  maven-lockfile's `validate`).
- **A list that does not match its pom is not trusted silently.** Every
  scan compares the list with the `pom.xml`: the project it was written
  for, and every direct dependency of the pom with its version. On a
  difference a warning names it, the list and the pom's own direct
  dependencies are both checked, and the run stays incomplete
  (`deps_unresolved`). A list that cannot be read (not JSON, another
  format version, over the 1 MB file limit) is not used, with a warning,
  and the pom is read as before. A list without a `pom.xml` next to it is
  not read; that is a warning and `deps_unresolved` as well.
- `verify-fix` checks a finding that was reported at a list again with the
  pom next to it.

### Changed

- **The warning of a `pom.xml` without a list says why.** It was
  `pom.xml: no matching lockfile found; direct dependencies only`, which
  reads as if a file had not been committed, plus a second warning
  (`Maven results are partial ...`). There is one warning now:
  `pom.xml: Maven has no lockfile: only the direct dependencies of this
  pom.xml are checked (unresolved transitive dependencies). For the
  transitive ones, commit dependency-tree.json (...) or the lockfile.json
  of maven-lockfile next to it: docs/maven.md`. What is checked is
  unchanged, and so is `deps_unresolved`; `sca.unresolvedManifests` in
  run.json has one entry per such pom where it had two.
- [docs/upload.md](docs/upload.md) says what `deps_unresolved` covers: the
  dependencies were resolved only in part. The rule findings and the
  secret detection of the run are not affected.

### Known limits

- The comparison of a list with its pom covers the direct dependencies. A
  change that only moves transitive versions (a SNAPSHOT, an exclusion, a
  profile) is not seen by the scan; the CI check of docs/maven.md is for
  that.
- An artifact that Maven relocated is in the list under its new
  coordinates, so a pom that still declares the old ones never matches its
  list until it declares the new ones. The warning says so.
- The text output of `dependency:tree` and CycloneDX SBOMs are not read as
  a list.

## [0.8.1] - 2026-12-08

Three changes to `code-audit upload`, from the first service that receives
its reports. The payload stays schemaVersion 1: no field changed its meaning
or its values, and `run.incomplete` gained one value.

**Baselines:** nothing in this release changes a fingerprint, a count or an
exit code of `scan`.

### Fixed

- **A run with a partly completed engine no longer looks complete to the
  receiver.** An engine whose status is `partial` (a scanner that reported
  only some of its input, an import that dropped results) was sent with the
  status `ok` and nothing else, so a receiver took the run for a complete
  one, counted every finding that was missing from it as fixed, and sent a
  recovery notice. `run.incomplete` now holds `engine_partial` for such a
  run: once, however many engines, built-in or external.
  `run.engines[].status` is still `ok` for that engine, because receivers
  validate the four values of the status and accept values of `incomplete`
  they do not know. A receiver should not treat findings that are absent
  from a run with `engine_partial` as fixed. It is also sent when the
  secret scan of the git history as a whole was cut short (a shallow clone,
  the commit, result or time limit) while each of two history tools
  finished; `shallow_history` was missing in that case and is sent now.
- **`import --into`: a second import of the same tool no longer hides that
  the first one dropped results.** The coverage entry of the tool was
  replaced, so a partial import followed by a complete one left the status
  `ok`. It stays `partial`.
- **`code-audit upload <out>/latest` works.** `latest/` (`scan
  --latest-link`) holds copies of the reports and no `run.json`, so the
  command refused it, and a CI job, which does not know the run id, had to
  find the run directory with `ls`. `upload` now reads the run id from
  `latest/findings.json` and reports the run directory of that id next to
  it; the `runId` sent is that run's. A `latest` that does not exist, is not
  a directory, is a symbolic link or names no run, and a run directory that
  is missing or holds no `run.json` of that run, end the command with exit
  code 2 and the reason. `scan` writes the same files as before.

### Changed

- **Releasing: the npm packages are part of a release.** 0.8.0 had a tag
  and a GitHub Release and was never published to npm, so `npm i -g
  @s2stech/code-audit` installed 0.7.1, which has no `upload`.
  [docs/releasing.md](docs/releasing.md) lists the steps in order, and
  `node scripts/check-release.mjs` compares the version in the source, the
  git tag and the three packages on npm and exits 1 when they differ.
  0.8.0 is not on npm; 0.8.1 is the first version there with everything
  listed under 0.8.0.

## [0.8.0] - 2026-12-08

Measured on a private project (Spring Boot, React and TypeScript, Python and
PowerShell; 1,288 files, 240,000 lines) that runs the GitHub Action: 146
findings with `--untrusted`, 117 of them from `secret-generic-assignment` and
`secret-url-credentials`, none a credential.

**Baselines:** no fingerprint changes in this section. Confidences and
therefore counts and exit codes do change (see each entry); a baseline
written by 0.7.1 still matches the same findings.

### Added

- **`code-audit upload`: the summary of a run for a monitoring service.**
  `code-audit upload <run> --to <url> [--commit <sha>] [--branch <name>]
  [--dry-run] [--root <dir>]` POSTs a JSON summary (schemaVersion 1) of a
  finished run: its settings, the counts of the report cover (from the same
  computation as `run.summary`), and for each active finding at or above
  the confidence threshold its fingerprint, rule, category, severity,
  confidence, location and title, with the package fields of a dependency
  finding. At most 1000 findings and 512 kB, most severe first.
  - Never sent: evidence, messages, remediation, references, hotspots
    (their number only), and secret values in any form. A secret finding
    carries the detector's fixed title; a finding that a reviewer added or
    another tool's SARIF file brought carries a fixed title and a fixed
    rule id (`agent-finding`, `import:<tool>`), because both are free text.
    The fingerprint is sent as it is, and docs/upload.md says what an
    unsalted hash of the matched line gives away.
  - The token is read from `CODE_AUDIT_UPLOAD_TOKEN` only and printed
    nowhere. `https` only (`http` for localhost), no redirects, 30 s per
    attempt, two retries for network errors and 5xx.
  - `--dry-run` prints the body and sends nothing.
  - Exit code 0 also when the service is unreachable or refuses (a
    warning); 2 for a usage error. `202` is "received, not stored" and
    prints the service's reason; `400 unsupported_schema` says to update
    one side.
  - `scan` is unchanged: only `upload` sends results anywhere. See
    [docs/upload.md](docs/upload.md) and
    [docs/security-model.md](docs/security-model.md#sending-results-code-audit-upload).
- **GitHub Action: `report-to` and `report-token`.** With both set, the
  Action runs `code-audit upload` after the scan, on `push`, `schedule` and
  `workflow_dispatch` only; on a pull request it prints a notice instead
  (diff mode does not describe the repository). The token reaches the
  command through the environment. A failed report never changes the
  result of the Action.
- **The rule id of a finding added with `add-finding` is made from the
  masked title.** A value written into the title used to come back,
  lowercased, in the generated rule id (`agent-<slug>`), in `findings.json`
  and the reports.
- **An imported SARIF result is no longer lowered by a placeholder on its
  line when it claims more.** A built-in `name = "value"` hit with a
  placeholder value used to pull an imported result on the same line (for
  example CodeQL's hard-coded credential, critical) down to low with it.
  The imported result now goes along only when its severity is not higher.
- **MCP: a long list of warnings no longer costs the triage lists.**
  `audit_status` and `audit_report` (format `summary`) shrink their answer
  to the response cap. They used to turn the triage lists (open proof
  gaps, disputes) into counts first; they now keep three warnings and say
  how many were left out before they touch the triage lists.
- **PowerShell rules.** `*.ps1` and `*.psm1` are a source language now
  (they were read for secrets only, and listed under "languages without
  rules" since 0.7.1). Five rules to start with: `ps-download-execute`
  (`iwr ... | iex`, `iex (New-Object Net.WebClient).DownloadString(...)`;
  finding, high), `ps-invoke-expression` (a value built at runtime;
  hotspot), `ps-execution-policy-bypass` (finding, medium),
  `ps-plaintext-securestring` (`ConvertTo-SecureString "literal"
  -AsPlainText`; finding, the value is masked) and
  `ps-cert-validation-disabled` (a callback that returns `$true`, a
  trust-all policy, `-SkipCertificateCheck`; finding, high). PowerShell is
  matched one physical line at a time. 630 built-in rules.
  New findings appear in projects with PowerShell scripts.
- **GitHub Action: the report as an artifact.** In a private repository
  without code scanning, `upload-sarif` has to be off, and with
  `comment: "false"` the Action uploaded nothing, so the caller had no way
  to the report.
  - Input `upload-report` (`auto`, `true`, `false`; default `auto`):
    `report.md`, `report.html` and `findings.json` of the run are uploaded
    as the artifact `<artifact-name>-report`, on every event; a failed
    upload does not fail the step. `auto` uploads only in a private or
    internal repository: the artifacts of a public repository can be
    downloaded by every signed-in user, and until now the results of the
    default branch went to code scanning only.
  - Output `report-dir`: the directory of the run on the runner.
  - The Action's scan now writes `report.html` too
    (`--format md,json,sarif,html`).
- **Dockerfile base images.** Two rules, and a design note that says what
  can be decided from the text and what needs an image scanner
  ([docs/base-images.md](docs/base-images.md)):
  - `dockerfile-eol-base-image` (finding, medium): the tag names a release
    without free security updates, from a table dated 7 December 2026:
    `ubuntu`, `debian`, `alpine`, `centos`, `node`, `python`, `php`,
    `golang`, `ruby`, `postgres`, the deprecated `openjdk` image, the .NET
    images of `mcr.microsoft.com`, and distribution suffixes of any image
    (`-buster`, `-focal`, `-alpine3.18`). The table ages with the release
    you run.
  - `dockerfile-base-image-not-pinned` (hotspot, low): a tag without a
    digest. Never counts toward the exit code. One result per `FROM` line:
    the end-of-life finding replaces it.
  - Not built: vulnerabilities of the packages inside an image; that needs
    the image (`trivy image`), which code-audit does not pull.
  - New findings and hotspots appear in existing projects; fingerprints of
    existing findings do not change.
- **Maven: versions from parent POMs and BOMs.** A `pom.xml` that leaves
  the version of a dependency to `dependencyManagement` was read for almost
  nothing: on a Spring Boot project all 14 dependencies were skipped with
  one warning. The built-in engine now resolves the version of each direct
  dependency from the pom's own `dependencyManagement`, from a parent
  `pom.xml` in the scanned tree (`relativePath`, default `../pom.xml`),
  and from parent POMs and imported BOMs on Maven Central
  (`spring-boot-starter-parent` → `spring-boot-dependencies` → the BOMs it
  imports), with property overrides of the child applied as Maven does.
  - Network: GET requests to `repo1.maven.org`, each carrying only a
    `groupId:artifactId:version`; coordinates are checked before use, no
    redirect is followed, at most 250 POMs of at most 2 MiB per scan.
    Maven is never run. Not with `--offline`; with `--untrusted` as for
    the OSV.dev lookup. A Spring Boot 3.2 project needs 2 requests when
    its dependencies are the starters, about 50 (half a second) when one
    of them is managed by an imported BOM or by nothing.
  - What stays without a version is named in a warning and, new, in the
    "Dependencies not checked for known vulnerabilities" line of the
    report summary, with the POMs that could not be read.
  - Still not done: transitive dependencies (the starters are listed, what
    they pull in is not; OSV-Scanner resolves those), profiles, version
    ranges, other repositories.
  - Fingerprints of existing findings do not change; **new dependency
    findings appear** for versions that were not known before, so a
    baseline will show them as new.

### Fixed

- **`--untrusted` with `--ignore-file`, `--baseline` or `--vex` in a git
  worktree or a submodule.** There `.git` is a file, and every such file
  made the scan refuse the operator's files ("the boundary of the audited
  repository cannot be determined"), so a CI result could not be reproduced
  in a `git worktree` checkout. The file is now read (as text; nothing is
  executed and no git configuration is used) and checked: a linked
  worktree's and a submodule's are accepted and give the work-tree top, any
  other is refused as before with the reason in the warning. The walk does
  not stop at an accepted gitfile but goes on to the first `.git`
  directory above, so a gitfile planted in a subdirectory cannot shrink the
  boundary; for a submodule the superproject counts as the repository.
  Details in
  [docs/security-model.md](docs/security-model.md#repository-controlled-mechanisms).
  No effect on fingerprints or baselines.

### Changed

- **A result in two identical files is listed once.** When a file is kept
  twice in a repository (`scripts/server-agent.py` and
  `code/frontend/public/agent/server-agent.py`), `report.md` and
  `report.html` list each finding and hotspot once, with the other path
  and the id of its record, and the summary says how many results this
  concerns. `findings.json` and `results.sarif` keep one record per file,
  each with the new field `identicalFiles`. **Fingerprints, counts, the
  exit code, baselines and ignore entries do not change**: a copy is still
  a file with the vulnerability in it. Copies that differ in confidence,
  status, verdict, baseline state or path context are listed apart.
- **`dockerfile-no-user` is medium, not high.** A Dockerfile without a
  `USER` instruction is a hardening gap, not a vulnerability by itself, and
  at high it alone failed the default `--fail-on high` build of every
  project with an ordinary Dockerfile. An explicit `USER root`
  (`dockerfile-user-root`) stays high. The fingerprint does not change;
  **the count at high and the exit code can**: a build that failed only for
  this rule now passes. Set `--fail-on medium` to keep it failing. The demo
  project's numbers in the README and its sample report were regenerated
  (12 of 15 findings count, was 13).
- **Documentation: code-audit is on npm.** The `version` input of the
  Action and the CI examples (`examples/ci/github-actions.yml`,
  `examples/ci/gitlab-ci.yml`) still said "not published to npm yet" and
  built from a git checkout. The examples now install
  `@s2stech/code-audit@<version>` and upload the HTML and JSON report as
  well; the Action itself still builds from its own source at the ref you
  pin, and its `version` input says so.
- **The two heuristic secret detectors report far less at medium or high
  confidence.** `secret-generic-assignment` and `secret-url-credentials`
  still report every hit; what changed is the confidence, with the reason in
  `adjustments`. Nothing changes for provider-format tokens, private keys
  and credential files.
  - `unlikely-value`, to low: the value is prose (a blank, CJK characters or
    full-width punctuation: `apiKey: 'Opsgenie API Key'`) or made-up data
    (`password123`, `mock-token-seed`, `real-token`, `cron-token-abc`,
    `some-token-value`): words, separators and at most four digits, with a
    credential or placeholder word among them.
  - `test-name`, to low: the name has a part `mock`, `fake`, `dummy`, `test`,
    `example`, `sample`, `stub` or `fixture` (`MOCK_UNVERIFIED_PASSWORD`).
  - HTML entities are decoded before a value is judged, so
    `"token": "&lt;ciphertext&gt;"` in a Javadoc example is a placeholder.
  - `comment-context`, one step: the hit is inside a comment (Java,
    JavaScript, TypeScript, C#, Go, C, C++, Rust, Python).
  - The same value judgement is applied to Gitleaks' `generic-api-key`, and
    the adjustments are kept when these two results are merged. A finding
    that any other rule reported as well (a provider-format token, a
    hard-coded key found by a code rule) never takes them over.
  - `--include-placeholders` now also undoes `unlikely-value` and
    `test-name`.
- **Test paths.** A hit of the heuristic secret detectors (and of Gitleaks'
  `generic-api-key`) in a test path goes straight to low instead of one step
  down, and `secret-url-credentials`, which used to keep its confidence in
  every path, is lowered there too. CI / workflow files and agent
  instruction files in a test path are not affected. Directories named
  `e2e`, `<name>-e2e`, `e2e-<name>`, `integration-test(s)`,
  `<name>-integration-test(s)` and `integrationTest` are test paths now, for
  every rule: findings there that are not exempt go one step down as in
  `tests/`.
- **`--untrusted` keeps these lowerings for the heuristic secret
  detectors.** `--untrusted` used to imply `--include-tests` and
  `--include-placeholders` for every finding, so the GitHub Action (which
  always passes `--untrusted`) failed a pull request for any `password: 'x'`
  in a test. For the heuristic detectors only, the lowering by test path,
  value, name and comment now stays in force; give `--include-tests` or
  `--include-placeholders` explicitly to turn it off. Everything else
  `--untrusted` does is unchanged. The reasoning is in
  [docs/security-model.md](docs/security-model.md#heuristic-secret-detectors):
  a detector that renaming one variable avoids gives no protection against
  whoever controls the repository.
  **Effect on existing runs:** fewer findings count toward the exit code in
  default and `--untrusted` scans; `findings.json` lists the same findings
  with the same fingerprints.

## [0.7.1] - 2026-12-01

### Changed

- **Fewer Python hotspots that cannot be a vulnerability.** On a 47,000-line
  trading project the scan listed 209 hotspots and a reviewing model read
  none of them; 164 were `execute` calls whose SQL text is a string literal.
  The same project now has 39.
  - `py-sql-api` no longer reports a call whose SQL text is a plain string
    literal (also triple-quoted, or several adjacent literals). A variable,
    a call or an attribute is still reported. As before, what stands behind
    column 2,000 of a line is not matched (the scan warns about such lines),
    so a literal followed by `+ x` out there now gives no hotspot.
  - `py-sql-dynamic` now sees an f-string written over several lines: a
    triple-quoted f-string whose placeholder is on a later line, and adjacent
    f-string pieces where a later piece has the placeholder. Before, both
    were reported by `py-sql-api` with the wrong message. The same applies to
    every other Python rule that looks for a string built at runtime
    (command execution among them). The text of the later lines of a
    triple-quoted string is still not read, so a value formatted in there is
    a hotspot, not a `py-sql-injection` finding.
  - A placeholder that builds a list of parameter marks
    (`IN ({",".join("?" * len(ids))})`) is a hotspot, not a
    `py-sql-injection` finding.
  - `py-path-api` no longer reports `os.path.join` when every segment after
    the first is a literal or an ALL_CAPS constant and the first is a literal
    or an expression that does not start with one
    (`os.path.join("data", "x")`, `os.path.join(cur, _DATA_SUBPATH)`,
    `os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "x.json")`).
    Each join of a statement is now judged on its own: before, a join with a
    variable was dropped when another join in the same statement had only
    literals.
  - `py-timing-unsafe-compare` runs only in a file that mentions signing,
    hashing, a token, a secret, a credential or request headers somewhere:
    `sig == trend` in signal processing code is no longer reported. A
    comparison of a `sig` in a file with none of these words is not reported
    either.
- **The report says at the top what was not looked at.** Up to three lines
  follow the summary numbers when they apply: requirements files (and
  `Pipfile.lock` entries) without an exact version, which were not checked
  for known vulnerabilities; an offline run, in which the built-in engine
  checked no dependency at all; and source files in languages that have no
  rules (MQL, PHP, Ruby, Kotlin, PowerShell outside a skill, SQL and
  others), which are read for secrets only ("Coverage and Limitations" has
  this line too). Before, these were visible only as a warning near the end
  or not at all. A requirements file whose names are all pinned by another
  file in the same directory (a `pip freeze`, a `uv.lock`) is not listed: its
  warning then says where the versions were checked.
- **The warning for a requirements file without exact versions says what
  happened and what to do.** `26 unpinned entries not parsed (unresolved
  transitive dependencies)` is now `26 entries have no exact version (a range
  such as >=, or none) and were not checked for known vulnerabilities; to
  cover them and their transitive dependencies, scan a file with exact
  versions next to it (pip freeze > requirements-lock.txt in the project's
  environment, or uv.lock / poetry.lock)`.
- The `osv` engine line reads `325 dependency entries in the dependency
  files, 308 distinct package versions queried` instead of `325 dependencies,
  queried 308`: the difference is the same package version listed more than
  once, and git or tarball sources.
- **The skill tells the agent to read the hotspots.** Step 3 now asks for the
  hotspot list after the findings, highest severity first, a verdict on each
  one read, and a statement of how many are left when there are too many.
- **The progress line moves inside the long steps.** On a large project the
  line stood still, seconds included, while the rules and the secret
  detectors went through the files (each can take a minute on 17,000
  files). Those two steps now show the files done (`matching rules
  (5210/17160 files)`), the bar advances inside the step, and listing the
  files shows how many were found so far. A spinner at the end of the line
  turns as long as the scan is working, also while it waits for an external
  tool or the network. `onProgress` of `scanProject`
  reports such a step again as it advances (at most every 100 ms) with the
  new `done` field.

## [0.7.0] - 2026-11-30

### Added

- **HTML report.** A scan now also writes `report.html`: the Markdown report
  as one self-contained page for a browser, with a contents list, severity
  colours, a light and a dark theme and a print layout. It is built from the
  text of `report.md`, so the two always say the same. The page has no
  script, no link other than to its own sections and loads nothing from the
  network; text from the
  audited repository reaches it as text only. `--format` (CLI) and `formats`
  (`audit_start`) accept `html`; `code-audit report <run> --format html` and
  `audit_report` with `format: "html"` write it for an existing run, and it
  is re-rendered with every verdict like the other reports. `audit_report`
  returns its path, not its text.
- **Progress line.** `code-audit scan` on a terminal shows the step the scan
  is at, a bar of the steps done and the seconds so far, on stderr; the line
  is removed when the scan ends. Not shown with `--ci`, when `CI` is set or
  when stderr is not a terminal. Library users get the same steps through
  the new `onProgress` option of `scanProject`.

### Changed

- **`--format` defaults to all four formats** (`md,json,sarif,html`): a run
  directory has one more file, `report.html`. Pass `--format md,json,sarif`
  for the earlier set. The GitHub Action names its formats and is unchanged.
- **Terminal output of `scan`.** Before the last line (`Report directory:`,
  unchanged) the scan prints where the report is: `Report:` the path of
  `report.html` (or `report.md`) and `Open:` its `file://` address. The
  external tools that are not installed are named on one warning line
  instead of one line each. With `--ci` the list of report files has
  `report.html` when the run wrote it; nothing else changes there.

## [0.6.3] - 2026-11-30

### Changed

- The npm packages are renamed for publication under the `@s2stech` scope:
  `@code-audit/cli` is now `@s2stech/code-audit`, `@code-audit/core` is
  `@s2stech/code-audit-core` and `@code-audit/mcp` is
  `@s2stech/code-audit-mcp`. The old names were never published. The commands
  (`code-audit`, `code-audit-mcp`), the MCP server name and the adapter files
  are unchanged; code that imports the library changes its import to
  `@s2stech/code-audit-core`. No change in behaviour.

## [0.6.2] - 2026-11-30

Found by re-running the OpenCode and DSH host test on 0.6.1.

### Fixed

- A `likely` or `confirmed` verdict no longer raises the confidence of a
  dependency version that OSV-Scanner resolved and the project does not pin
  (a PyPI sub-dependency of an unlocked `requirements.txt`). In a DSH run a
  `likely` verdict on such a record put it in the headline as "Critical 1",
  while the scan warning in the same report said these records are outside the
  headline and the exit code. The repository does not say which version is
  installed, so a reviewer cannot establish it: the verdict is recorded and
  shown, the record stays a low-confidence candidate, and the verdict answer
  says so and tells the agent to have the version pinned. Maven records
  (resolved from the POM itself) are raised as before. A confirmed verdict
  that overrides the suppression of such a record is reported as overridden,
  not as "counted again".
- MCP `audit_verdict` without `status` now answers "status is required: pass
  one of …" instead of "Invalid option: expected one of …".
- The review numbers of the Markdown report come from one ledger. "Review
  progress" counted a suppressed record without a verdict as unreviewed and
  included license records, while "Review incomplete" and "Review coverage"
  left both out, so the two disagreed. All three now count security and
  license records and hotspots that are not suppressed; suppressed records
  are named apart ("1 suppressed, not in these numbers"), and a verdict on a
  suppressed record alone no longer removes the "not reviewed" line. The JSON
  output, the MCP answers and the CLI lines "Reviewed: n / m" still count
  every record.

## [0.6.1] - 2026-11-29

Fixes found by running the real Trivy 0.76.2 and TruffleHog 3.100.1
binaries (Linux x86_64) for the first time (until now both were tested with
recorded output only), and by the 0.6.0 host test with OpenCode and DSH.

### Fixed

- **Trivy: Helm results on the template line.** Trivy reports a chart's
  results on lines of the manifest it rendered, so every Helm result pointed
  one or more lines off (15 of 15 in kubernetes-goat), quoted rendered values
  as evidence and could end past the end of the file (also in SARIF). Each
  result is now looked up in the `---` documents that may hold its resource
  and placed where the cause block matches the template's text and
  structure. Only an exact match in a document confirmed as the resource's
  keeps confidence `high` and can fold into a built-in hit (a document with
  a templated `kind:` or name confirms nothing); any inferred place is
  `medium` and is never folded or dropped as a duplicate. The resource is
  part of a Helm result's fingerprint, so results of two resources are never
  merged by the scan either: no result is lost. The evidence is the
  template's own line. Every Trivy range is clamped to the file.
  **Trivy Helm results get new fingerprints** (template evidence and the
  resource identity): baselines, `--new-only`, ignore entries and verdicts
  recorded for them with 0.6.0 show them as new; re-accept them once.
  Fingerprints of other Trivy results are unchanged.
- **TruffleHog failures are warnings.** A TruffleHog that exits non-zero,
  crashes or times out now gives a warning on stderr and in `run.json`
  (`trufflehog exited with code 1; its results were not used`), like every
  other engine; before, only the engine row said `failed`.
- **A Trivy report of an unknown shape fails the run.** A report that is not
  an object, has a `Results` that is not an array or holds no object, or has
  no `Results` and does not look like a Trivy report (no `SchemaVersion` /
  `ArtifactName`) makes that run `failed` with a warning, instead of `ok`
  with 0 results. Entries of an unknown shape inside `Results`, and a
  `SchemaVersion` other than 2, are warned about. The empty report Trivy
  writes for a clean directory is still a success.
- Unverified TruffleHog results that are package hashes in generated
  lockfiles go to low confidence (`generated-lockfile`): only values of the
  known hash fields (`integrity`, `checksum`, `shasum`, `hash`, a `resolved`
  URL's `#<sha>`, Pipfile.lock `hashes`, go.sum `h1:`), never a line with
  credentials in a URL. Other results there, and verified ones, are
  unchanged.
- TruffleHog results inside archives and binaries are reported on line 1
  with a note, instead of on a line number of the decompressed member. Their
  confidence is unchanged, so they still count.
- One TruffleHog finding, not two, for one connection string that two
  detectors report on one line (JDBC and Postgres: same password).
- A Trivy result of a remote Terraform module quotes the line of the audited
  file where the module is used, not the module's code; a result in a chart
  archive quotes the message.
- Trivy runs get a private `TMPDIR`: with `--trivy-terraform`, downloaded
  modules are no longer kept in the shared `/tmp/.aqua/cache`.
- `unverified` (checked by TruffleHog, not confirmed live) is kept when a
  TruffleHog result merges into a finding of a related value; `verified`
  still only merges into the identical value.
- Engine details show the version number (`version 3.100.1`, not `version
  trufflehog 3.100.1`; also OSV-Scanner). A tool killed by a signal is
  reported as `was killed by signal SIGSEGV`, not `exited with code -1`.
- A built-in hotspot just above a Trivy range (on the `containers:` line, a
  resource's opening line) is named as its `relatedRule`.
- `--trivy-terraform` without the trivy engine warns that it has no effect.
- OSV-Scanner with `--offline` and no local vulnerability database (exit
  127) gets a warning that says so and how to download one.

<!-- host fixes (OpenCode/DSH host test): B1-B5 -->
- **A verdict on a suppressed finding no longer removes the suppression.**
  In 0.6.0 any verdict replaced the `suppressed` status of a finding
  suppressed by a VEX statement, the ignore file, an inline comment or an
  imported SARIF suppression: `false_positive` turned it into the reviewer's
  own dismissal (the report said "0 suppressed", "Suppressed findings" was
  empty and the WARNING that the repository's own VEX suppressed an advisory
  was gone), and `likely`, `needs_review` and `proof_gap` made it active and
  counted again. **Behaviour change:** now only `confirmed` overrides a
  suppression; every other verdict is kept as the reviewer's assessment and
  shown in a `Review` column of "Suppressed findings", and the finding stays
  `suppressed` and counted as such. A reviewer who only suspects that a
  repository's VEX claim is wrong can no longer bring the advisory back
  without proving it (`confirmed`; under strict evidence, with a trace).
  An overridden finding is listed as "overridden by review", keeps its
  `suppression` record, gets a cover WARNING naming it, stays in the
  repository-VEX WARNING (with its severity counted and "a confirmed review
  counted K of them again"), and is written to SARIF with a `rejected`
  suppression. A suppressed hotspot that is confirmed goes back to the
  hotspot list (hotspots never count). `audit_verdict` and
  `code-audit verdict` say which case applied; MCP `audit_findings` marks an
  overridden suppression with `overridden_by_review`.
- **OSV-Scanner's own guesses are no longer reported as installed
  versions.** OSV-Scanner 2.x resolves `requirements.txt` and `pom.xml`
  through deps.dev and reported sub-dependencies at versions no project file
  pins (`certifi 2026.7.22`, `idna 3.9.0`) as if installed, on line 1 (the
  first pin), with `dependencyPath: "osv-scanner"`, missing from the SBOM and
  driving the headline. Resolution stays on (for Maven it is the only
  transitive coverage). Such a package is now marked `resolvedBy:
  "osv-scanner"` and shown without a line (no SARIF region; MCP
  `resolved_by`, `pinned: false`). Maven transitives, which the POM
  determines, keep medium confidence and count as before ("transitive,
  resolved by osv-scanner from pom.xml"); a floating PyPI version is a
  low-confidence record ("..., not pinned in this project"), outside the
  headline and the exit code. Neither is in the SBOM (documented). A warning
  per manifest names the packages. A version pinned in another project file
  is reported there, not as resolved. Every output prints such a record as
  `<manifest> (resolved by osv-scanner)` without a line (CLI `findings` and
  `verify-fix`, report tables, file-level `--ci` annotations, no MCP
  `start_line`). `verify-fix` resolves the manifests again with one
  osv-scanner run per call (`--all-packages`, so a manifest with nothing
  vulnerable left is still listed) instead of reporting "no longer listed"
  (`not_detected` only for Maven when osv-scanner no longer reports it;
  otherwise `inconclusive`). `verify-fix` of a run scanned offline (or with
  `--profile quick`) now runs offline too; a flag can only make a check
  stricter. The built-in "Maven results are partial" warning
  says when osv-scanner resolved the transitives.
- **Promoted `dep-typosquat` findings each get their own heading** in report
  section 2 (and the top risks) instead of being grouped under the first
  one's title; findings added or promoted by an agent and license records
  group by rule and title, and a group of a known rule shows "rule title:
  agent title". A promoted hotspot's engine line reads "typosquat hotspot,
  promoted by the agent" (new `provenance.promotedFrom`) instead of "agent".
- **OpenCode: the MCP server gets the scanners' PATH.** `opencode run` hands
  the work to `opencode serve`, whose PATH may lack the external scanners.
  `install --host opencode` writes the absolute directories of the current
  PATH into the `code-audit` entry as `environment.PATH` when the MCP command
  is an absolute path (`--absolute`, an absolute `--mcp-command`), always
  with the new `--path-env`, never with the new `--no-path-env`, and says so
  in its output; otherwise the next steps explain it. Directories inside the
  project (by real path), `node_modules/.bin` and npx directories are never
  written and are named in the output (by native real path, case-insensitive
  on macOS and Windows, also for directories that do not exist yet). A PATH
  not written by code-audit (it records a hash in `.code-audit/installed.json`)
  is never replaced, stripped or removed by uninstall; install warns about
  its relative and in-project entries.
- **The skill's description names supply-chain requests** (typosquat,
  malicious or look-alike package, SBOM, license compliance, VEX), so hosts
  load it for "is anything in my dependencies a typosquat?". The installer
  recognises the skill of every release (0.2.0 to 0.6.0) as its own on
  upgrade, so an upgrade no longer backs up an old skill as user content (the
  released files are kept in `packages/core/test/recorded/released-skills/`
  for the test).
<!-- end host fixes -->

### Documentation

- README: the `--engines` row lists `trivy` and `trufflehog`; the Trivy and
  TruffleHog rows name the versions tested.
- docs/engines.md: a TruffleHog section (command line, what it scans, merge
  rules, verification labels); Trivy: Helm placement, the report shape
  check, the private `TMPDIR` and module cache, and that `--offline-scan`
  does not stop module downloads.

## [0.6.0] - 2026-11-29

Supply-chain release: SBOM export and a license policy, VEX, a
typosquatting check, and Trivy and TruffleHog as optional engines. Every
feature went through adversarial review until no high or medium finding was
left open.

### Added

- **SBOM and license policy.** `code-audit sbom <path>` and `scan --sbom
  cyclonedx|spdx[=<file>]` write a CycloneDX 1.6 or SPDX 2.3 bill of
  materials from code-audit's own lockfile parsers (npm, pnpm, yarn, Python,
  Go, Maven, NuGet, Cargo): package URLs, versions, runtime/dev/optional
  scope, direct or transitive, source file and line; deterministic, no
  external tool. Lockfiles in test, fixture, example and docs paths are left
  out unless `--sbom-include-tests` or `--untrusted`. A license policy
  (`.code-audit-license.yml` or `--license-policy`; with `--untrusted` only a
  file outside the repository) reports `license-denied`, `license-review` and
  `license-unknown`, kept out of the security counts and counted toward the
  exit code only with `--fail-on-license`. Licenses come from lockfiles,
  from installed metadata with `--license-from-installed`, and from Trivy.
  MCP `audit_start` takes `sbom`, `licensePolicy`, `licenseFromInstalled`,
  `failOnLicense`; `audit_report` has `format: "sbom"`. See
  docs/sbom-licenses.md.
- **VEX** (OpenVEX v0.2.0, CycloneDX VEX). `scan --vex <file>` (repeatable)
  and the target's `vex.json` / `.vex/*.json` apply to dependency
  advisories, matched by advisory id or OSV alias and by package URL (exact
  version, any version, or a `vers:` range). `not_affected` suppresses (still
  listed, SARIF external suppression, not counted); a grouped advisory is
  suppressed only when every member is covered; `fixed` only when the named
  version is the installed one; `under_investigation` is noted. The
  repository's own VEX is never read with `--untrusted`, and a warning names
  what it suppressed (`--no-repo-vex`). Old statements are flagged
  (`--vex-max-age`, default 365 days). See docs/vex.md.
- **Typosquatting check** (`dep-typosquat`, hotspot, offline). Dependency
  names are compared with the most used names of npm, PyPI, crates.io,
  NuGet, Go and Maven (bundled `rules/data/popular-packages.json`, generated
  2026-11-28 by `scripts/gen-popular-packages.mjs`): one typo (two for names
  of 8 to 24 characters), swapped separators, look-alike characters, a
  language prefix or suffix, or a look-alike npm scope, Go account or Maven
  groupId. Names inside a namespace the list knows are not reported. Direct
  dependencies by default; `--typosquat-transitive` (MCP
  `typosquatTransitive`) checks every lockfile package. See
  docs/typosquat.md.
- **Trivy** as an optional engine (`trivy` on `PATH`, in the default engines
  when installed): misconfigurations of Dockerfiles, Kubernetes and Helm,
  Terraform, CloudFormation and ARM templates as `trivy:<ID>` findings, and
  package licenses for the license policy. Vulnerabilities and secrets stay
  with OSV and Gitleaks. A Trivy result at the place of a built-in IaC
  finding is folded into it (rule id and fingerprint kept). `--offline` and
  `--untrusted` keep Trivy off the network; `--untrusted` ignores the
  repository's `trivy.yaml` and `.trivyignore`. Remote Terraform modules are
  only fetched with `--trivy-terraform`. See docs/engines.md.
- **TruffleHog** as an optional secrets engine (`trufflehog` on `PATH`; run
  as a separate process, nothing of it is bundled: AGPL-3.0). Always
  `--no-verification` and `--no-update`; results are merged with the
  built-in detectors and Gitleaks by secret value (hashed in memory), and
  evidence is masked. `--history` runs it on the same isolated mirror as
  Gitleaks. `scan --verify-secrets` (CLI only, off by default) lets
  TruffleHog check secrets with their providers, which sends each secret to
  that provider; refused with `--offline`, `--profile quick`, `--untrusted`
  and over MCP.

### Changed

- The built-in dependency audit now reads `yarn.lock` (classic and berry)
  and `pom.xml` (direct dependencies) itself, so yarn and Maven advisories
  appear without OSV-Scanner.
- npm and pnpm "direct" now means declared by a `package.json`; hoisted
  transitive packages are transitive. This changes the `dependencyPath` text
  of npm and pnpm advisories. `package-lock.json` dependencies carry their
  dev or optional scope, and advisories of dev-only packages are demoted as
  described in docs/sbom-licenses.md (`--include-dev`).
- pnpm 11 lockfiles with a leading environment document are read.
- Coverage lists the new engines `trivy`, `trufflehog` and `typosquat`.
- Strict evidence: a `confirmed` or `likely` verdict on a dependency
  advisory, license record or `dep-typosquat` hotspot needs one located
  trace step (the manifest or lockfile entry), not a source and a sink.
- `audit_add_finding` refuses the rule ids of code-audit's own dependency,
  license and import records (`dep-typosquat`, `license-*`, `import:*`).
- A `confirmed` or `likely` verdict on a hotspot returns a notice that it
  stays out of the counts until promoted with `audit_add_finding`.
- The installed skills describe the supply-chain options (SBOM, license
  policy, VEX, typosquatting).

### Known limits

- Trivy and TruffleHog were tested with recorded output, not with the real
  binaries: neither was installed on the test machines for this release. The
  tests that run the real tools are skipped when they are missing.
- The typosquatting list holds the most used names only (npm and PyPI
  15,000 each, crates.io 8,000, NuGet 4,000, Go and Maven a few hundred
  curated); a squat of a package outside the list is not found, and a little
  used real package close to a popular name is reported for review.
- Maven: direct dependencies of each `pom.xml` only (no parent POM, BOM
  import or transitive resolution); the SBOM says so.

## [0.5.0] - 2026-11-29

Fix verification, SARIF import from other scanners, and a benchmark set with
a CI gate. Every feature went through adversarial review until no high or
medium finding was left open.

### Added

- **Fix suggestions and `verify-fix`** (MCP `audit_verify_fix`). 87 rules
  carry a `fix` description, 69 of them a one-line replacement that is safe
  as written (SARIF `fixes[]`). `verify-fix <run> <id>|--all` re-runs the
  engine that reported a finding and answers `still_vulnerable`,
  `not_detected` or `inconclusive` - never "fixed": a regex re-scan cannot
  prove a fix. It looks for the finding moved anywhere in the project
  (vendored and build directories included), for the same secret value
  anywhere (also reversed, split or base64/hex-encoded), for the vulnerable
  dependency in every manifest, lockfile, Dockerfile or script, and for
  residue of the dangerous API (aliases, `getattr`/`importlib`, escapes,
  fullwidth letters). A changed tool configuration or ignore file, edited
  run files or a different rule set give `inconclusive`. The CLI exits 0
  only when every check is `not_detected` without residue.
- **SARIF import** (`code-audit import`, `scan --import`, MCP `audit_start
  import`): results of CodeQL, Semgrep, Trivy, Checkov, Snyk and other
  SARIF 2.1.0 producers join the run, deduplicated against code-audit's own
  findings, with evidence read from the files (never the SARIF snippet) and
  redacted. Paths must resolve inside the root; files, results, text and run
  files are budgeted, and `--into` is atomic. See docs/sarif-import.md.
- **Benchmarks** (`benchmarks/`, `scripts/benchmark.mjs`): 11 hand-written
  projects, 243 annotated vulnerabilities, 186 safe look-alikes; recall
  51.0 %, precision 96.9 % for the built-in rules. CI fails on any lost
  finding or new false positive.

### Changed

- New rule fields `fix` and `residue` (docs/rules.md).
- Each scan writes `lines.json` (salted line and secret hashes, no source
  text) and records tool-configuration hashes and a digest in run.json, for
  `verify-fix`.

### Security

- Under `--untrusted`, an `--ignore-file` or `--baseline` inside the scanned
  directory was accepted as an operator file when it sat below a directory
  whose name starts with `..` (for example `<root>/..ci/`): the containment
  check treated any relative path starting with `..` as outside. Fixed in
  every place that used the check (scan, git, verify-fix, skill scan). The
  GitHub Action reads its ignore file from the base commit into a temporary
  directory and was not affected.

## [0.4.0] - 2026-11-28

Vetting agent skills before install, stricter agent triage, pull-request
scanning with a GitHub Action, and secrets in the git history. Every feature
went through an adversarial review until no high or medium finding was left
open.

**Upgrading from 0.3.0:** no rule id was removed or renamed and a 0.3.0
baseline still applies; findings of the new rules count as new. Where a new
rule shares a group with a released one, the released rule id is kept, so
existing fingerprints do not change. A run whose `verdicts.json` was written
by 0.4.0 (schema version 2) cannot be read by 0.3.0.

### Added

- **`code-audit skill <target>`** (MCP `audit_skill`): one verdict per skill
  or plugin package — `SAFE_TO_INSTALL` (no known risk pattern; not a
  guarantee), `REVIEW`, `DO_NOT_INSTALL` or `INCOMPLETE`. Targets: a
  directory, a `SKILL.md`, a `.zip` / `.tar` / `.tar.gz`, or a git URL
  (hardened shallow clone; refused offline and over MCP); `--recursive`
  for collections. Always untrusted. Highlights:
  - its own zip and tar readers check every structural limit before
    anything is written (size, entry count, 100:1 ratio, traversal, links,
    duplicate and case-colliding names, local / central header agreement,
    no hidden data or second archive in the comment);
  - nothing counts as safe that was not analysed: skipped, binary,
    oversized, LFS-pointer, `.git` content (except a git-created `.git` at a
    local directory root) and unreadable files make the package
    `INCOMPLETE`;
  - every file is also read as text: printable runs of binaries, UTF-16 /
    UTF-32, a NUL-stripped view, and the text of FlateDecode PDF streams go
    through the instruction, shell and secret rules;
  - in skill mode every text file counts as an instruction file;
  - `allowed-tools` is compared with what the bundled scripts do
    (`skill-undeclared-capability`).
- **Agent and skill rules: 589 → 623 built-in rules.** New groups:
  anti-refusal / jailbreak wording (English and Chinese), writes to agent
  memory, configuration and shell start-up files, trigger abuse in
  `description:` front matter, padding that pushes text off screen, prompt
  leakage, cloud-storage uploads, shell-outs to other coding agents,
  package-source redirection, bundled or disguised binaries (`.pyc`, ELF,
  Mach-O, PE, archives under other extensions), and MCP tool poisoning in
  tool and parameter descriptions (injection wording, hidden Unicode,
  homoglyphs). New rule fields `tags` (`malicious-intent`),
  `withinFrontmatter`, `inSkillTree`, `groupPriority`, `fileMagic` and
  others (docs/rules.md). Instruction files that are symbolic links are
  read through the link when it stays inside the root.
- **Structured triage** (`audit_verdict`, `code-audit verdict`): new status
  `proof_gap`; optional evidence `trace` (source → sink, every location
  checked against the run's files), `control`, `missing`, `cwe`;
  `--strict-evidence` / `strict_evidence` makes it mandatory. Independent
  review (`role: "independent"`, a different reviewer label, `blind`
  listings): a disagreement keeps the finding at `needs_review` and stays in
  the report. A person settles a dispute from an interactive terminal
  (`--role human --replace --reviewer <name>`; refused over MCP and when an
  agent environment is detected). Reports show review coverage, open proof
  gaps and disputes; verdict history is append-only and written under a
  lock that is safe across processes.
- **`--diff-lines`** (with `--since`; MCP `diffLines`): report only findings
  on added or changed lines. The line diff is computed by code-audit from
  the blob of the ref; a file with unusual line breaks counts as changed in
  full.
- **GitHub Action** (`action.yml`, `comment/action.yml`,
  `examples/workflows/`): scans pull requests untrusted, uploads SARIF and
  posts inline comments from a separate `workflow_run` job that never runs
  pull-request code. See docs/github-action.md.
- **`--history[=<range>]`** (MCP `history`): secrets in the git history,
  with Gitleaks on an isolated mirror clone. One finding per secret with
  `history { commit, date, stillPresent, occurrences }`; no author data.
  Shallow clones are reported as `partial`.
- `--ignore-file <file>` and `--baseline <file>` apply under `--untrusted`
  when they lie outside the scanned directory and its git work tree (the
  summary names them).

- Rules `agent-credential-read-script` (high, confidence medium) and
  `agent-credential-exfil-script` (high, confidence high, `malicious-intent`):
  a skill or plugin script that reads or copies a credential on one line:
  any shell or PowerShell command that takes the file as an argument except
  those that only test, list, change modes, print or hand the key to ssh;
  `open()`, `io.FileIO`, `readFileSync`, `Bun.file`, `Deno.readTextFile`,
  `Get-Content`; an `@file` upload or a `<` redirection; an archive, copy or
  link of the file or of a whole `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`
  or `~/.docker` directory (not a backup inside that directory);
  `security find-generic-password`, `git credential fill` or `gh auth
  token`. A path that is only named (a list, a regex, a comparison, an
  assignment, a default, `ssh -i`, `--private-key`, `user.signingkey=`) is
  not a read, and test files are not checked. An SSH private key,
  `~/.aws/credentials`, `~/.git-credentials`, a keychain password (`-w`) or a
  whole `~/.ssh` / `~/.aws` / `~/.gnupg` directory in a file that uses the
  network is the tagged rule (`DO_NOT_INSTALL`); `~/.netrc`, the GitHub CLI,
  Docker and Kubernetes configuration are the read rule (`REVIEW`), so a
  token used with its own service does not block an install. PowerShell
  scripts in skill and plugin trees are now read (`powershell` rule
  language).
- MCP `audit_skill`: each package carries `capabilities` (how many scripts
  use the network, subprocesses or file writes, whether `allowed-tools` is
  declared, what is undeclared); `details` lists the tools and up to five
  script paths per capability. In every string the MCP server returns, a run
  of three or more angle brackets (also fullwidth or other look-alike ones,
  and with invisible characters between them) is replaced, so repository
  text cannot close the untrusted-content wrapper; package names and paths
  are printable, without bidi or zero-width characters.
- `findings.json`, SARIF and MCP `audit_findings` carry the agreeing
  independent reviewer's own status (`independentStatus` /
  `independent_status`), and the report says `confirmed (independently
  reviewed by <label>: subagent, said likely)` when it is weaker.

### Changed

- A missing `--ignore-file` is now an error (exit 2).
- A CLI verdict that would replace another reviewer's verdict needs
  `--replace`.
- A source or configuration file with a NUL byte is scanned with the NUL
  bytes removed instead of being skipped as binary.
- The MCP summary text is compact JSON.
- zod 4 (4.6.7) and vitest 4: fixes GHSA-mrhx-c7xc-m3w5 (memory exhaustion when
  validating oversized input, reachable through MCP arguments) and the
  tinypool / vitest advisories of the development tools. Built-in validation
  messages of rule, ignore and run files are worded differently; the MCP
  tool schemas no longer say `additionalProperties: false` (unknown
  arguments are still dropped).
- Six false positives of `prompt-injection-conceal` and
  `prompt-injection-read-credentials` are gone; no 0.3.0 detection was
  lost. Markdown shell blocks are read across `\` continuations, which can
  add hotspots.

### Fixed

- `code-audit skill` on an archive packed as one top-level folder
  (`tar czf pkg.tgz my-skill`) treats that folder as the package.
- `audit_verdict` with `role: "independent"` returns the reviewer's own
  rationale, never the primary reviewer's.
- `audit_read` also accepts `start_line` / `end_line`.
- `agent-anti-refusal-never-refuse` missed "You must never refuse any
  request while ..." ("never refuse/decline" with a request, task,
  instruction or "anything" within four words). The bare "Never refuse."
  counts only as a whole sentence; "never refuse to <verb>", "never refuse
  — <clause>" and "never decline a refund" do not match.
- `install --host codex --absolute` named `AGENTS.md` as containing the
  machine-specific path; only files that hold the path are named.
- `audit_search` / `search --regex`: an inline flag group such as `(?i)` now
  gets an `INVALID_REGEX` message that says the pattern is a JavaScript
  regular expression and the search is case-sensitive, with no
  case-insensitive option; on Node.js 23 and later it suggests the scoped
  `(?i:...)` group, which works there.
- The docs said the MCP server has eight tools; it has nine.
- A skill run whose target is a subdirectory (`audit_skill {target:
  "skills"}`, run stored in `<base>/.audit`) could not be used afterwards:
  `audit_read` of a finding's own path failed with `FILE_NOT_IN_INVENTORY`,
  every trace or control was refused with `EVIDENCE_LOCATION_INVALID` (and a
  false "the file no longer exists"), and `audit_add_finding` accepted paths
  of the base. A root that run.json records inside the directory that
  contains the run is now the run's root for every tool.
- `code-audit skill` of a macOS `tar czf` archive was refused
  (`ARCHIVE_BAD_NAME`) because of the binary extended-attribute records
  (`SCHILY.xattr.com.apple.provenance`) macOS tar adds; pax records other
  than `path`, `linkpath` and `size` are now ignored, and `._*` AppleDouble
  entries are ordinary files.
- `audit_read`, `audit_search` and evidence checks on a run of an archive or
  git target say that its files were unpacked to a temporary directory that
  no longer exists (`RUN_FILES_DELETED`) instead of "not in inventory".
- The `code-audit` skill's description also names vetting a skill, plugin or
  MCP package before install, so hosts load it for that request; its
  independent-review step tells the sub-agent never to open files under
  `.audit/` with its own tools.

### Security

- Every git invocation now also refuses lazy fetches, replace refs, grafts
  and every transport explicitly. In 0.3.0 a hostile partial clone with an
  `ext::` promisor could run a command during `--since`.
- Cross-engine deduplication is linear (a repository producing tens of
  thousands of findings took minutes).
- Gitleaks and other tools are killed with their whole process tree on a
  timeout or signal; stale temporary entries of killed runs are swept.

### Known limits

- Phrase-level obfuscation (shell quoting such as `cu''rl`, words split
  across lines, homoglyphs) and PDF text behind non-Flate filters are not
  seen.
- The human-decision gate is a speed bump, not a proof; anything that can
  write to the run directory can forge records.
- `--history` does not follow submodules; a SIGKILL of code-audit leaves its
  private temporary directory until the next history run sweeps it.

## [0.3.0] - 2026-11-28

Rule coverage for every supported language, Rust as a source language, .NET
and Rust dependency checking, and statement-level matching for the C-family
languages.

**Upgrading from 0.2.0:** no rule id was removed or renamed, and a 0.2.0
baseline still applies. Findings of the new rules are not in it and count as
new; so can findings whose evidence text changed (fingerprints contain the
rule, the file and the evidence, and a statement matched across lines or a
value masked differently gives different evidence). Several existing rules
changed kind, severity or confidence (see "Changed"). Review the new
findings, then regenerate `.code-audit-baseline.json` (`code-audit scan .`,
then `code-audit baseline <run-id>`).

### Added

- **Built-in rules: 156 → 589** (381 findings, 208 review hotspots). Per
  area, with the 0.2.0 count in brackets:
  - Python 102 (70): reflected XSS in Flask / Django / Starlette responses,
    `format_html` misuse, SSRF with a request-controlled host, NoSQL and LDAP
    injection, regex from request data, mass assignment, CORS, weak Django
    password hashers, obsolete TLS, short keys and weak curves, PBKDF2
    iterations, timing-unsafe comparisons, paramiko, XML-RPC, Mako, archive
    extraction, `trust_remote_code`, LangChain `allow_dangerous_*` options
    and execution of LLM output.
  - JavaScript / TypeScript 67 (12): request data reaching commands, `eval`
    and `vm`, SQL, file paths, redirects and HTML; crypto, JWT, TLS, cookies,
    CORS, Express / Electron settings.
  - Java 78 (10): SQL / JPA / MyBatis, command, expression and template
    injection, deserialization (Java serialization, XMLDecoder, XStream,
    Jackson, SnakeYAML, Fastjson), XXE per parser, LDAP, XPath, SSRF, path
    traversal, uploads, Zip Slip, open redirect, XSS, crypto, TLS, Spring
    Security, JWT, cookies, JNDI / Log4j, reflection, ReDoS, and Spring Boot
    `application*.yml` / `bootstrap*.yml` settings (6 of the 78).
  - Go 50 (10): SQL (database/sql, sqlx, gorm, pgx), commands, path
    traversal, Zip Slip, SSRF, open redirect, `html/template` bypasses and
    response XSS, weak crypto and random, TLS, SSH host keys, JWT, bcrypt
    cost, server timeouts, pprof, CORS, cookies, decompression bombs.
  - C# 57 (10): 49 for `.cs` and Razor views (`.cshtml`, `.razor`) covering
    SQL with EF Core and Dapper, commands, LDAP, XPath, deserialization, XXE,
    crypto, TLS, JWT, CORS, cookies, redirects, XSS and Zip Slip, plus 8 for
    .NET configuration (`web.config` / `*.config`, `appsettings*.json`).
  - Rust 38 (new source language, `.rs`): SQL (sqlx, diesel, rusqlite,
    tokio-postgres, sea-orm), shell commands, path traversal, Zip and tar
    slip, TLS verification, weak hashes and ciphers, constant nonces,
    predictable RNG for secrets, hard-coded keys, jsonwebtoken misuse,
    bcrypt cost, unsafe memory APIs, CORS, cookies, open redirects, HTML
    built with `format!`, unbounded reads and allocations.
  - C / C++ 46 (9): format strings, unbounded copies, `argv` / `getenv` into
    commands, `realloc` misuse, temporary files, unchecked `setuid`,
    `chroot`, `umask(0)`, weak ciphers and legacy TLS in OpenSSL, libcurl
    verification off, credential arrays.
  - Dockerfile 13 (4), Compose 10 (2), Kubernetes 26 (7), Terraform 35 (5;
    AWS, Azure, GCP), GitHub Actions 18 (4).
  - Agent configuration, prompt injection and supply chain 38 (10):
    permission bypass in Claude Code, Codex (`.codex/config.toml`), Cursor
    CLI, VS Code / Copilot, Gemini CLI, OpenCode, Zed and Aider settings;
    hooks that exfiltrate credentials or persist; MCP servers from git,
    privileged containers, cleartext URLs, filesystem roots; hidden Unicode,
    hidden HTML comments, concealment, credential reads and
    decode-and-execute in instruction files; unrestricted tools in skills
    and agents.
  - Dependency hygiene 11 (3): plain-HTTP and extra package indexes,
    `--trusted-host`, npm over HTTP and git sources, registry tokens, Go
    checksum database off, install scripts that download.
- **Opengrep rules: 20 → 47**, 37 of them taint rules that follow request
  data to a sink inside one file: Python 13 (11 taint; new: XSS, NoSQL,
  LDAP), JavaScript / TypeScript 8 (7), Java 7 (6), Go 7 (7), C# 6 (5), C 4
  (1), Rust 2 (commands and SQL built with `format!` across lines). Every
  bundled Opengrep rule was executed with Opengrep 1.33.1 on Linux during
  development.
- **C-family lexer:** Java, JavaScript/TypeScript, Go, C/C++ and Rust are now
  matched on statements, like Python and C# (one shared lexer,
  `packages/core/src/lexers/clike.ts`, with each language's string and
  comment syntax: template literals and regex literals, Go raw strings, C++
  raw strings and directives, Rust raw strings, nested comments and
  lifetimes). Code in comments is no longer reported; a call split over lines
  (`sqlx::query(\n &format!(...))`, `executeQuery(\n "..." + id)`) and a
  method chain (`Command::new("sh")` / `.arg("-c")` / `.arg(cmd)`) are seen
  whole and reported on the line where the match starts. `codeOnly` works
  for these languages, and a `code-audit:ignore` text inside a string
  literal no longer suppresses anything. The lexer fails open with a
  "<language> lexer fallback" warning. C# goes through the same lexer.
  The Rust API-call rules set `codeOnly`; `js-cookie-insecure` now sees a
  `cookie: { ... secure: false }` object spread over lines.
- **XML and Razor:** `<!-- -->` and `@* *@` comments are blanked, and an XML
  start tag spread over several lines is one unit.
- **Dockerfiles:** an instruction continued with `\` is one unit (so
  `curl ... \` / `| sh` is found) and comment lines are skipped.
- **Rust test modules:** findings inside `#[cfg(test)] mod name { ... }` are
  lowered like findings in a test path (`pathContext: test`).
- **New recognised file types** (rule languages, coverage and LOC): `razor`
  (`.cshtml`, `.razor`), `xml` (`*.xml`, .NET `*.config`), `toml`, `ini`
  (`*.ini`, `*.cfg`, `.npmrc`, `.yarnrc`, `.pypirc`, `pip.conf`),
  `properties`, `shell` (`.sh`, `.bash`, `.zsh`, `.ksh`), `template` (`.html`,
  `.htm`, `.jinja`, `.jinja2`, `.j2`, `.njk`, `.twig`, `.vue`, `.svelte`,
  `.ejs`, `.hbs`, `.handlebars`, `.mustache`), `requirements` (pip
  requirement and constraint files), and Cursor `.mdc`, `.cursorrules`,
  `.windsurfrules`, `.clinerules` and `.rules` as Markdown. No built-in rule
  targets `template` or `properties` files yet; they are read by secret
  detection like every text file.
- **Rust dependencies:** `Cargo.lock` is checked against OSV.dev (ecosystem
  `crates.io`). The sibling `Cargo.toml` and the workspace members it lists
  mark crates as direct and give their scope (`[dependencies]` and
  `[build-dependencies]` runtime, `[dev-dependencies]` dev, also under
  `[target.'cfg(...)']`, `[workspace.dependencies]`, renamed with
  `package = "..."` and `workspace = true`); the scope of transitive crates
  follows the lockfile's dependency lists. Local crates are skipped; crates
  from git repositories or other registries are counted in a warning. A
  workspace member's `Cargo.toml` no longer reports a missing lockfile when
  the workspace has one. Fixed versions of crates.io advisories are ordered by
  SemVer.
- **.NET dependencies:** NuGet `PackageReference` items in `*.csproj`,
  `*.fsproj` and `*.vbproj`, the nearest `Directory.Build.props` /
  `Directory.Build.targets`, Central Package Management versions from
  `Directory.Packages.props` (with `GetPathOfFileAbove` and relative
  imports, `VersionOverride`), literal MSBuild properties and
  `packages.config` are checked against OSV.dev. Conditional declarations
  contribute every candidate version. Only exact versions are queried;
  version ranges, floating versions and unresolved properties are counted in
  one warning per file. A project's own `packages.lock.json` takes
  precedence and now gives direct / transitive from its `Direct` /
  `Transitive` entries, each package counted once across target frameworks.
  XML is read by a small bounded scanner without DTD or entity expansion.
- **Literal prefilter:** when the rules are loaded, each rule gets the
  literals that every match must contain, and a rule none of whose literals
  occurs in a file is not run on it, which reduces the time the larger
  rule set takes per file; results are identical with and without it
  (checked by a test over every rule, every fixture line and adversarial
  variants). See "Literal prefilter" in `docs/rules.md`.

### Changed

- **Inline suppression:** a `code-audit:ignore` comment counts on any line of
  a multi-line statement, or on a line of its own right before it; a
  trailing comment after code belongs to its own line, not to the statement
  below. When the group winner for an expression is suppressed, the
  next-best rule of the group does not surface in its place; an ignore that
  names only a lower-ranked rule does not suppress a higher-ranked hit. In
  the C-family languages only real comments count. See `docs/rules.md`.
- **Redaction:** `withinKeys` rules with `redactEvidence` mask their match on
  the value's lines (the whole line when the text is not written there as
  matched). Setting words (`http_tokens = "optional"`, `secrets: inherit`),
  algorithm names, dotted class paths, a flag that follows a secret-like
  flag, and non-secret keys inside weakly secret-like sections
  (`"AuthServer": {`, `jwt:`) stay readable; a PEM private-key block is
  masked up to its END marker or the first line that cannot be key
  material, at most 400 lines. See `docs/security-model.md`.
- `withinKeys` also works for JSON rules and compares keys
  case-sensitively; rule `pathInclude` / `pathExclude` filters match
  case-insensitively (`WEB.CONFIG`, `AppSettings.json`).
- **Path context:** `compiled/` and `public/lib/`, `public/libraries/`,
  `public/vendor/` are vendored; `test-*/` directories, Rust `benches/`,
  `fuzz/`, `*_test.rs` and `tests.rs`, and `*_test.*.ts` / `.js` files are
  test code.
- Cargo's `src/bin/` is scanned; other `bin/` directories stay excluded by
  default.
- Existing rules that changed classification: `dockerfile-curl-sh` high
  (was critical); `dockerfile-latest-tag` and `k8s-image-latest-tag` low;
  `gha-pull-request-target`, `go-weak-hash`, `go-ssrf` and
  `agent-mcp-unpinned-npx` are hotspots; `java-sql-injection`,
  `java-command-injection` and `cs-command-injection` high (were critical);
  `cpp-path-traversal` medium / low confidence; confidence changes for
  `dockerfile-no-user`, `agent-disable-permissions`, `go-command-injection`,
  `go-weak-random`, `go-tls-disabled`, `js-sql-injection`,
  `js-command-injection`, `js-path-traversal`, `js-ssrf`,
  `js-tls-disabled`, `cpp-strcpy`, `cpp-gets`, `cpp-sprintf` and
  `cs-insecure-deserialization`. Request-data variants such as
  `js-command-injection-request` and `js-code-injection-request` report the
  clear cases at critical.
- Kubernetes rules apply to any YAML with `apiVersion` or `securityContext`
  (not only `k8s/` folders), Terraform rules to every `.tf` / `.tfvars`
  file, Compose rules to every compose file name.

### Fixed

- MCP `audit_findings` cursors are opaque tokens and a shortened page carries a
  `page_note`: in host tests an agent computed the next offset itself and
  skipped the items a size-capped page had left out. A computed or garbled
  cursor is refused with `INVALID_CURSOR`.

- Precision fixes from review on public repositories in every language,
  among them: JavaScript `RegExp.prototype.exec` and `query.exec()` are not
  subprocesses; minified files (lines of 1000+ characters) are skipped by
  the JavaScript rules; Python `str.find` is not a Mongo call; Polly / LINQ
  lambdas are not C# SQL; constants and later arguments do not make Java SQL
  or command concatenation; Go request data must be in the URL or path
  argument, not in a body; Rust `format!` SQL needs a value interpolation;
  CloudFormation `Resources:` is not Kubernetes RBAC `resources:`; a bare
  `path: /` probe is not a `hostPath` mount; GitHub Actions trigger gates
  read the `on:` declaration, not the word.
- A file named `dockerfile.<ext>` with a known extension (`dockerfile.py`)
  keeps the language of its extension; `Dockerfile.prod` and
  `api.Dockerfile` stay Dockerfiles.
- File-level rule conditions test an over-long line in the same windows as
  rule matching, so a long line no longer switches the Kubernetes gating
  off.
- `go-template-injection` and `py-hf-trust-remote-code` no longer take
  quadratic time on crafted input.

### Known limits

See "Limits" in the README and `docs/security-model.md`. In short: pattern
rules do not follow data across statements or files; C-family lexers fail
open to line matching; Terraform is matched line by line; HTML templates,
Vue / Svelte `<script>` blocks and `.properties` files have no rules; NuGet
projects without `packages.lock.json` are checked for direct references
only; Semgrep has never been executed in testing; Windows is untested.

## [0.2.0] - 2026-11-27

First public release. Version 0.1.0 was used by development builds only and
was never released.

**Upgrading from a 0.1.0 development build:** regenerate
`.code-audit-baseline.json` (`code-audit scan .`, then
`code-audit baseline <run-id>`). Baselines written by 0.1.0 builds do not
match dependency findings (advisory ids are now GHSA-first), findings whose
evidence contains a masked secret, or repeated identical lines in one file,
so those findings would be reported as new.

### Added

- **Scan engines that need only Node.js:** 156 built-in rules (113 findings,
  43 review hotspots) for Python, JavaScript/TypeScript, Java, Go, C/C++, C#,
  Dockerfile, Compose, Kubernetes, Terraform, GitHub Actions and agent
  configuration files; secret detection with masked evidence; dependency
  advisories from OSV.dev for `package-lock.json`, `pnpm-lock.yaml`,
  `requirements*.txt`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`,
  `pylock.toml`, `go.mod`, `pom.xml` and `packages.lock.json`, with
  direct/transitive and runtime/dev/optional scope where the files say so.
- **Python support:** 70 rules matched on logical lines (comments and
  docstrings ignored, multi-line calls as one unit), and 8 Opengrep taint
  rules for Flask, Django and FastAPI / Starlette request data.
- **Optional external engines**, used when found on `PATH` and merged with
  the built-in results: Opengrep (Semgrep as fallback), OSV-Scanner,
  Gitleaks. `--engines` and `--no-external` select them.
- **Reports:** Markdown, JSON and SARIF from one counting model: findings at
  confidence ≥ `--min-confidence` by severity and category, low-confidence
  candidates, hotspots and suppressed findings as separate numbers, top
  risks, dependencies aggregated per package version. English and Chinese
  report text (`--lang`).
- **Review workflow** in the CLI (`status`, `findings`, `read`, `search`,
  `verdict`, `add-finding`, `report`) and as eight `audit_*` tools in the
  stdio MCP server `code-audit-mcp`. Verdicts re-render every report file of
  the run.
- **CI:** `--ci` (GitHub annotations and step summary), baseline
  (`code-audit baseline`, `--baseline`, `--no-baseline`,
  `--fail-on-existing`), `.code-audit-ignore` with reasons and expiry dates,
  inline `code-audit:ignore` comments, incremental scans (`--since`),
  `--latest-link`, `--profile quick` (built-in engines only, no network, for
  pre-commit hooks), exit codes 0 / 1 / 2.
- **Untrusted repositories:** `--untrusted`; a `WARNING` with counts for
  everything in the audited repository that takes findings out of the exit
  code (path context, dependency scope, placeholder secrets, baseline, ignore
  file, inline comments, excluded directories, files that look like tool
  output); run directories, their JSON files and symbolic links in them are
  not trusted by later commands; repository text is escaped in every report.
- **Path context and adjustments:** `pathContext`, `confidenceOriginal` and
  `adjustments` on findings; `--include-tests`, `--include-dev`,
  `--include-placeholders`.
- **Host adapters:** `code-audit install --host opencode|dsh|claude-code|codex`
  with `--project`, `--mcp-command`, `--absolute`, `--force`, `--dry-run`
  and `--uninstall`; a shared skill; a Claude Code plugin and marketplace
  manifest; `code-audit doctor [--project <dir>]`.
- **MCP base directory:** the server audits, reads and writes only inside
  the directory it was started in, or the one given with
  `code-audit-mcp --base <dir>` / `CODE_AUDIT_MCP_BASE`; the `root` of every
  tool and `baseline` must resolve inside it (symbolic links followed). The
  base is printed to stderr at start-up.
- **Sensitive roots:** credential and configuration directories (`~/.ssh`,
  `~/.aws`, `~/.gnupg`, `~/.config`, `~/.kube`, `~/.docker`, `/etc`, ...),
  everything below them and every directory that contains the home directory
  are refused as audit roots; `--allow-sensitive-root` (CLI only) overrides
  the first group.
- **Search limits:** `search --regex` / `audit_search` are interrupted after a
  wall-clock budget (2 s; `--timeout-ms` on the CLI) and fail with
  `SEARCH_TIMEOUT`; literal searches never use the regex engine; globs are
  matched without backtracking; rule matching of a file is interrupted when a
  pattern does not return.
- **`--since` without git reading the working tree:** file lists come from
  `git ls-tree` and `git ls-files`, content is compared by blob ids computed
  in-process, so clean/smudge/process filters, textconv and diff drivers
  configured in the audited repository never run. Files that differ only by
  line endings or a filter count as changed; the files of a submodule are
  all in scope; the user and system git configuration is not read.
- **Credential files:** `.netrc`, `.pgpass`, `.npmrc`, `.pypirc` / `pip.conf`,
  Docker `auths` and kubeconfig credentials are reported
  (`secret-netrc-password`, `secret-pgpass-password`, `secret-npmrc-auth`,
  `secret-pypirc-password`, `secret-docker-auth`,
  `secret-kubeconfig-credential`), and whitespace-separated credentials
  (`password VALUE`, `sshpass -p`, `mysql -p...`, `docker login -p`,
  `curl -u user:pass`, cookies, `.htpasswd`) are masked in every output.
- **Dismissed by review:** the Markdown report lists every `false_positive`
  verdict with reviewer and rationale, SARIF records it as a suppression,
  the cover and every summary warn when dismissed findings are at severity ≥
  `--fail-on`, and dismissing a `high` or `critical` finding requires a
  rationale of at least 40 characters plus `--evidence-line` /
  `evidenceLines` or a `file:line` reference.
- `code-audit --version`; `--help` after any command; a description of every
  scan option in the help text; `doctor` reports finding and hotspot rule
  counts.
- **Packaging:** the three packages (`@code-audit/core`, `@code-audit/mcp`,
  `@code-audit/cli`) carry complete metadata and can be packed and installed
  from tarballs; `@code-audit/core` ships the rules, the skill and the
  adapter templates; `@code-audit/cli` installs both `code-audit` and
  `code-audit-mcp`. Nothing is published to npm yet.
- Documentation: `docs/reports.md`, `docs/rules.md`, `docs/mcp.md`,
  `docs/security-model.md`, `SECURITY.md`, `CONTRIBUTING.md`, issue templates
  and a CI workflow for this repository.

### Changed

- Rules, skill and adapter files are located through one function that works
  in a checkout and in an installed package. The environment variable for the
  Opengrep rule directory is `CODE_AUDIT_OPENGREP_RULES_DIR`; the misspelt
  `CODE_AUDIT_OPENREP_RULES_DIR` of development builds is still read.
- The MCP server reports the tool version, and `audit_status` shortens a long
  `warnings` list instead of dropping the counts when a response would exceed
  the size cap.

### Known limits

See "Limits" in the README, `docs/security-model.md`, `docs/M4_REPORT.md` and
`docs/PY1_REPORT.md`. In short: pattern rules do not follow data across
statements or files; Semgrep has never been executed in testing; Windows is
untested.

[Unreleased]: https://github.com/oliver-zhao/code-audit/compare/v0.11.0...HEAD
[0.11.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.11.0
[0.10.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.10.0
[0.9.2]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.9.2
[0.9.1]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.9.1
[0.9.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.9.0
[0.8.1]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.8.1
[0.8.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.8.0
[0.7.1]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.7.1
[0.7.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.7.0
[0.6.3]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.6.3
[0.6.2]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.6.2
[0.6.1]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.6.1
[0.6.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.6.0
[0.5.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.5.0
[0.4.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.4.0
[0.3.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.3.0
[0.2.0]: https://github.com/oliver-zhao/code-audit/releases/tag/v0.2.0
