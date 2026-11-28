# Typosquatting check (`dep-typosquat`)

The scan compares the names of the project's dependencies with the most used
package names of the same ecosystem. A name that looks like a popular one but
is not it is reported as a **hotspot** `dep-typosquat` (severity medium), with
the evidence `<name> looks like <popular> (distance d)` (`(prefix/suffix)` for
a language prefix or suffix). The fingerprint is built from the ecosystem and
the dependency name only, so a baseline or ignore entry survives a refresh of
the bundled list that changes the matched popular name. Hotspots are listed
in their own report section and never count toward the totals or the exit
code; a reviewer can promote one to a finding.

The check runs with the built-in engine (`--engines builtin` or the default),
also with `--offline` and `--profile quick`: it never contacts a registry.

## What is compared

By default, the **direct** dependencies:

- npm: the `dependencies`, `devDependencies`, `optionalDependencies` and
  `peerDependencies` of every `package.json` (an alias `"x": "npm:real@1"` is
  checked as `real`; `file:`, `link:`, `workspace:`, path, git, `github:` and
  other hosted shorthands, `user/repo`, tarball URL and `jsr:` versions are
  skipped, since they do not install the registry package of that name; at
  most 20,000 dependencies per manifest);
- Python: `requirements*.txt`, `pyproject.toml` (also without a lockfile),
  `Pipfile`, and the direct entries of `poetry.lock`, `uv.lock`, `pdm.lock`,
  `pylock.toml`, `Pipfile.lock`;
- Go: the `require` entries of `go.mod` without `// indirect`;
- Rust: the direct crates of `Cargo.lock` (local crates are never compared);
- NuGet: project references and the direct entries of `packages.lock.json`;
- Maven: the dependencies of `pom.xml`.

With `--typosquat-transitive` (MCP: `typosquatTransitive: true`) every package
of the lockfiles is compared as well. The lockfiles that OSV-Scanner covers
are read for their names too (their advisories still come from OSV-Scanner
only). A name reported from a manifest is not reported again from the
lockfile in the same directory.

## How names are matched

Names are first put in the form the registry compares (PyPI: PEP 503; crates:
`_` = `-`; npm, NuGet, Go and Maven: lower case; Go: a `/vN` major-version
suffix is dropped). A name that is in the list is never reported. Otherwise
it is reported when one of these holds for a popular name (the *targets*, the
first part of the list):

| Form | Example |
|---|---|
| Damerau-Levenshtein (optimal string alignment) distance 1 from 4 characters; distance 2 when both names have 8 to 24 characters (confidence `low` at distance 2). | `lodahs` / `lodash`, `reqeusts` / `requests` |
| Only the separators `-`, `_`, `.` differ | `lodash-merge` / `lodash.merge` |
| Look-alike characters: `0`/`o`, `1`/`l`/`i`, `rn`/`m`, `vv`/`w`, Cyrillic and Greek letters that look Latin, accents | `1odash`; `lodash` spelled with a Cyrillic o |
| A language prefix or suffix added or dropped (compared with the 2,000 most used targets): PyPI `python-`, `python3-`, `py-`, `py`, `-python`, `-py`; npm `node-`, `js-`, `-js`, `.js`, `js`, `-node`; crates `rust-`, `-rs`, `-rust` | `python-requests`, `expressjs`, `dateutil` / `python-dateutil` |

Not reported, because on the projects we measured these were nearly always
different real packages:

- names shorter than 4 characters (by distance);
- distance with a target outside the 1,000 most used when either name is
  shorter than 7 characters (`pysma` / `pysmb`);
- names that differ only in digits (`xunit2` / `xunit3`, `from2` / `from`);
- distance 2 that rewrites one short part between separators
  (`apache-airflow-providers-ydb` / `...-fab`).

The specification allowed distance 2 from 5 characters; with the bundled list
that reported mostly unrelated packages (`goodwe` / `google`, `radios` /
`redis`), so the threshold is 8. Above 24 characters only distance 1 is
used: the index for distance 2 of long dotted names (NuGet) costs memory and
time out of proportion. 100,000 distinct names are checked in about 1.6 s
(Apple silicon Mac, all six ecosystems).

Namespaces that only their owner can publish to are compared at the
namespace level only:

- **npm scopes:** `@typesx/node` looks like `@types/node`. A package inside a
  scope the list knows (`@types/whatever`) is not reported: only the scope's
  owner can publish there. A known name in an unknown scope (`@acme/lodash`)
  is not reported either (scoped forks are common).
- **Go:** the host (`golang.0rg/x/net`), or the account on a shared host
  (`github.com/siruspen/logrus`), with the rest of the path unchanged. Other
  repositories of a known account or vanity host are not reported.
- **Maven:** the groupId of the same artifactId
  (`com.fasterxm1.jackson.core:jackson-databind`); groupIds are verified per
  domain on Maven Central, so a look-alike artifactId inside a known groupId
  is not reported.

PyPI, crates.io, NuGet and unscoped npm names are flat namespaces and are
compared in full. NuGet reserves some ID prefixes (for example `Microsoft.`);
the check does not know which, so a look-alike under a reserved prefix is
still reported.

## The list

`rules/data/popular-packages.json` holds, per ecosystem, the most used names
(most used first), the number of *targets* (the first names, the ones
compared against), the source, the method and the date. Every listed name is
known-good; the list keeps more names than targets so that a moderately
popular package next to a very popular one is not reported.

The file is generated by `scripts/gen-popular-packages.mjs` from public
download statistics (see the header of the script and the `source` and
`method` of each section):

| Ecosystem | Source |
|---|---|
| npm | registry search API (monthly download count of each result) over a fixed set of broad search terms, plus the dependencies of the most downloaded results (registry manifests) ranked with the npm download-counts API |
| PyPI | hugovk/top-pypi-packages (30-day downloads, public ClickHouse PyPI dataset) |
| crates.io | crates.io API, sorted by recent downloads |
| NuGet | NuGet search service, ranked by total downloads |
| Go, Maven | no public download statistics: a curated list in the script, checked against proxy.golang.org / Maven Central (or a list given with `--go-list` / `--maven-list`) |

Refresh it with `node scripts/gen-popular-packages.mjs` (about half an hour,
one request per second); `--only npm,pypi` refreshes some ecosystems and keeps
the others. The tests never run the script.

When the file is missing or unreadable, the check is skipped: the coverage
report shows the engine `typosquat` with status `skipped` and the reason, and
the run has a warning. The engine detail otherwise says how many names were
compared, how many targets each ecosystem has and the date of the list.

## Limits

- A list of popular names cannot catch a squat of a package that is not on
  it, and a legitimate but little-used package whose name is close to a
  popular one is reported (a hotspot to review; record the decision in
  `.code-audit-ignore`).
- The npm list is a sample of the most downloaded packages (the registry has
  no "top N" endpoint); Go and Maven lists are curated and much shorter.
- `yarn.lock` is not parsed: a Yarn project's direct dependencies come from
  `package.json`, its transitive ones are not compared.
- Only the name is compared. The check does not look at publishers, download
  counts or install scripts of the package itself.
