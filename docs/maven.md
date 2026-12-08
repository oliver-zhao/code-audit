# Maven: checking transitive dependencies

Maven has no lockfile. A `pom.xml` names the direct dependencies of a
project; which artifacts end up in the build is decided when Maven resolves
it (nearest-wins mediation, `dependencyManagement`, exclusions, scopes,
profiles). code-audit never runs Maven and never executes anything from the
audited repository, so on its own it can only read the pom:

- **Without a resolved dependency list**, the direct dependencies of each
  `pom.xml` are checked, with versions from the pom, its parent POMs and
  imported BOMs. Transitive dependencies are not checked. The run says so
  (a warning per pom.xml, the inventory is incomplete, and an
  [uploaded](upload.md) run has `deps_unresolved`).
- **With a resolved dependency list committed next to the `pom.xml`**
  (since 0.9.0), the list is read the way a lockfile is: every artifact of
  the build, transitive ones included, is checked against OSV.dev, is in
  the SBOM and the license check, and the pom is no longer incomplete.

OSV-Scanner as an [external engine](engines.md#osv-scanner) is the other
way to have transitive Maven dependencies checked; it resolves the pom
itself, through the network, on the day of the scan.

## The two formats

A list is a file that Maven wrote. Two are read; the name decides, and the
file must sit in the directory of the `pom.xml` it belongs to.

| File | Written by | Notes |
|---|---|---|
| `dependency-tree.json` | `maven-dependency-plugin`, goal `tree` with `-DoutputType=json` (3.7.0 or later) | The plugin is Apache Maven's own. Each resolved artifact is in the file once, with its scope and `optional`. Preferred when both files are present. |
| `lockfile.json` | [`maven-lockfile`](https://github.com/chains-project/maven-lockfile) (`io.github.chains-project:maven-lockfile`), `lockFileVersion` 1 | Holds the whole graph with checksums; entries with `"included": false` lost Maven's version mediation and are left out. The plugin has a `validate` goal. `<optional>` is not recorded. The file is several times the size of a `dependency-tree.json` (about 200 KB for 126 artifacts), and the scan reads no file over 1 MB. Tested with files written by 5.5.0; 6.0.0-beta-2 still writes `lockFileVersion` 1 with the same entries. |

Not read: the text output of `dependency:tree` (no escaping, and the layout
is meant for people), and a CycloneDX SBOM of `cyclonedx-maven-plugin` (its
`scope` is required / optional / excluded, not Maven's; test dependencies
are left out by default; it is written to `target/`, with a serial number
and a timestamp that change on every run).

### Generating `dependency-tree.json`

In the directory of the `pom.xml`:

```bash
mvn -B -q org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree -DoutputType=json -DoutputFile=dependency-tree.json
```

Naming the plugin version keeps the output the same on every machine;
`mvn dependency:tree -DoutputType=json -DoutputFile=dependency-tree.json`
works as well when the project's plugin version is 3.7.0 or later (Spring
Boot's parent manages a later one). In a multi-module build the command,
run at the root, writes one `dependency-tree.json` into the directory of
each module: commit all of them. With `-f path/to/pom.xml` the file is
written next to that pom.

### Generating `lockfile.json`

```bash
mvn -B -q io.github.chains-project:maven-lockfile:5.5.0:generate
```

### Keeping the list current in CI

The list is only as good as its last update. Have CI fail when it differs
from what Maven resolves now, before the scan:

```bash
mvn -B -q org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree -DoutputType=json -DoutputFile=dependency-tree.json
```

```bash
git diff --exit-code -- dependency-tree.json '*/dependency-tree.json'
```

The command writes the same bytes for the same resolution, so a difference
means that a pom changed (or that a SNAPSHOT or a version range resolved to
something new) and the list was not regenerated. For `lockfile.json`:

```bash
mvn -B -q io.github.chains-project:maven-lockfile:5.5.0:validate
```

This check runs Maven, so it belongs in a job that builds the project
anyway, not in the scan: the scan itself stays without Maven.

## What code-audit checks itself

A list is compared with the `pom.xml` next to it on every scan, with what
can be told without Maven:

- the list was written for this project (`artifactId`, and `groupId` where
  the pom states it);
- every direct dependency of the pom is in the list;
- with the version the pom gives it: a literal one, one from
  `<properties>`, from `dependencyManagement`, or from a parent POM or an
  imported BOM (those from Maven Central when the scan is not offline). A
  dependency whose version the pom cannot give (offline; a parent that is
  not on Maven Central), a version range, `LATEST` and `RELEASE` are
  compared by name only.

When the list **does not match**, it is not trusted silently: a warning
names the differences (`pom.xml: dependency-tree.json does not match this
pom.xml (unresolved transitive dependencies): ...`), both the list and the
direct dependencies of the pom are checked, the inventory is incomplete,
and an uploaded run has `deps_unresolved`, exactly as for a pom without a
list.

A list that **cannot be read** (not JSON, another `lockFileVersion`, an
entry without `groupId` / `artifactId` / `version`, over the 1 MB file
limit of the scan) is not used at all: a warning says why, and the pom is
read as without a list, or with the other list when both files are there.
A `lockfile.json` that does not look like maven-lockfile's at all (no
`lockFileVersion`) is taken for another tool's file and not mentioned.

What this comparison cannot see:

- a change of a transitive dependency that leaves the direct ones as they
  are (a new release of a SNAPSHOT, an edited exclusion, a
  `dependencyManagement` entry for a transitive artifact, a profile);
- a direct dependency that was removed from the pom and is still in the
  list: the comparison goes from the pom to the list only, because what a
  pom inherits from its parent is in the list and not in the pom. The old
  artifact is still checked, so this errs towards reporting too much;
- the version of the project itself.

That is what the CI check above is for.

**Relocated artifacts.** Maven lists an artifact that was relocated under
its new coordinates: a pom that declares `mysql:mysql-connector-java:8.0.33`
has `com.mysql:mysql-connector-j:8.0.33` in its list. The pom's own name is
then in no list, and the comparison fails on every scan until the pom
declares the new coordinates (Maven prints a warning about the relocation
during the build as well). The warning of the scan says so.

## Scopes

| Maven scope | In the report |
|---|---|
| `compile`, `runtime`, `system` | runtime |
| `test`, `provided` | dev |
| `<optional>true</optional>` on a `compile` / `runtime` dependency (`dependency-tree.json` only) | optional |

An artifact that is in the tree under several scopes takes the one that
reaches furthest. Without a list, the pom's own direct dependencies keep
the mapping they have always had (`test` is dev, everything else runtime).

## Limits

- The list is data from the audited repository, like any lockfile: a
  repository can commit a list that leaves artifacts out. Under
  `--untrusted` nothing of it is executed, but what it does not name is
  not checked. The comparison above covers the direct dependencies only.
- Findings are reported at the list file (`dependency-tree.json:<line>`),
  the line where the artifact is first named.
- A list without a `pom.xml` in its directory is not read (a warning says
  so).
- The file itself is not scanned by the rules and the secret detectors
  that leave generated lockfiles alone, like `package-lock.json`.
- When OSV-Scanner resolved a `pom.xml`, the built-in engine does not check
  that pom or its list a second time. Without a list that matches, the
  pom's "Maven has no lockfile" warning stays (with a note that OSV-Scanner
  resolved it) and the run keeps `deps_unresolved`, as in 0.8.1; with one,
  there is no warning.
- Modules of the build itself (`com.example:api:1.0` in the list of
  `worker`) are in the list and are looked up like any other coordinate.
