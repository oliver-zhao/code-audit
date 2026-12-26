# Fixing dependency advisories automatically: design proposal

**Status: proposal, not implemented.** Nothing in this document is in the
code yet. It answers the seven questions of the request; the points marked
**Decision needed** are for the maintainer to confirm before any of it is
built. The command lines, option names and file names below are proposals
too.

A scan already says which version of a package fixes its advisories and how
large that upgrade is (`upgrade` and `dependencyUpgrades` in findings.json,
"Recommended upgrade" in the reports). Getting from there to a changed and
checked lockfile is manual work today. The goal is one command that changes
what a scan found fixable, checks the result, and can end in a pull request
in CI.

Three principles do not change. The scanner calls no model: everything here
is deterministic. `code-audit scan` executes nothing from the audited
repository and installs nothing, and it keeps behaving exactly as it does
now. And the repository is untrusted input: its manifests, lockfiles and
package-manager configuration may be written to make a tool do something
its operator did not ask for.

One sentence in the documentation does change. `verify-fix` says
"code-audit never changes a file"; with this proposal one command, and only
that one, writes to the audited repository.

## 1. The conflict with "the scanner executes nothing"

A lockfile cannot be updated soundly by editing it: the new version has its
own dependencies, each entry needs the registry's integrity hash, and
deciding which versions satisfy every range is the package manager's
resolution algorithm. So fixing means running the package manager, and a
package manager run in a repository can execute that repository's code:

| What runs | Where it comes from | How it is avoided |
|---|---|---|
| Lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`) of the project and of every dependency | package.json files | `--ignore-scripts`, and lockfile-only mode so nothing is unpacked into `node_modules` |
| `.pnpmfile.cjs` hooks | the repository | `--ignore-pnpmfile` |
| Registry and proxy settings, auth, `script-shell`, `node-options` | the repository's `.npmrc`, `.yarnrc.yml` | the file is not there (see below) |
| A package manager binary committed to the repository or named by it | `yarnPath` of Yarn Berry, `packageManager` with Corepack | the package manager on the operator's `PATH` is used, never one the repository names |
| `prepare` of git dependencies while they are packed | the dependency's repository | projects with git, tarball-URL or `file:` dependencies in the lockfile are refused in the first version |

**The maintainer's inclination, evaluated.** A separate command, `scan`
untouched, refused for untrusted input, plan by default and changes only
with an explicit option: this is the right shape and the proposal keeps all
four. Three additions make it hold up better.

**a) The package manager never runs in the repository.** `fix` copies the
files resolution needs (the root `package.json`, the `package.json` of each
workspace, the lockfile, `pnpm-workspace.yaml`) into a new temporary
directory, runs the package manager there, checks the result, and only then
writes the changed files back. `.npmrc`, `.pnpmfile.cjs`, `.yarnrc.yml`,
patches and source files are not copied. Consequences:

- repository configuration cannot redirect the registry or run a hook,
  whatever flags a future package-manager version adds or forgets;
- a failure of any kind leaves the working tree untouched (section 6);
- a project that needs a private registry does not resolve. The operator
  passes `--npmrc <file>`, which must be outside the audited root; a
  repository `.npmrc` is used only with `--use-repo-npmrc`, named in the
  output and in the pull request text.

**b) The child process gets a reduced environment.** `PATH`, a temporary
`HOME`, proxy variables and nothing else: no `GH_TOKEN`, no `NPM_TOKEN`
unless `--npmrc` needs it, none of the CI secrets. Time limit and output
cap as for the external engines of a scan.

**c) "Untrusted" is read from the run, and from the event.** `fix` works on
a run directory, like `verify-fix`. It refuses `--apply` when that run was
scanned with `--untrusted`, and in GitHub Actions on `pull_request` and
`pull_request_target` events whatever the run says: the author of a pull
request controls the manifests. The plan (no process is started for it) is
always available.

**The alternative considered: code-audit only prints, someone else runs.**
`fix` would stop at a plan with copy-ready commands, and a script or the
Action would execute them. The npm package would then still execute
nothing. Rejected as the main design, because the valuable half is the
checking (section 4), which has to be tied to the change it checks, and
because users outside GitHub would get only a list of commands. It remains
available as what the default mode prints.

**Decision needed 1.** Confirm the shape: `code-audit fix <run>` prints the
plan; `--apply` runs the package manager on a copy outside the repository
and writes back; refused for `--untrusted` runs and pull request events.

**Decision needed 2.** MCP. Tool arguments are chosen by a model that has
read the repository. Proposal: no MCP tool can apply a fix; at most a
read-only `audit_fix_plan` later. (A new tool changes the documented tool
count, which is compared with the code.)

## 2. Each ecosystem

"Runs" names what must be executed to produce a sound result; "code it can
execute" is what the previous section has to neutralise.
The exact command lines are settled, and tested against the supported
package-manager versions, when it is built.

| Ecosystem | Files changed | Runs | Repository code it can execute | Manifest-only edit possible? |
|---|---|---|---|---|
| npm | `package-lock.json`, sometimes `package.json` | `npm install <name>@<version> --package-lock-only --ignore-scripts` (direct), a lockfile-only `npm update <name>` (transitive) | lifecycle scripts (off), `.npmrc` (not copied), git dependencies | No: integrity hashes and the new version's own dependencies come from resolution |
| pnpm | `pnpm-lock.yaml`, sometimes `package.json` or `pnpm-workspace.yaml` | `pnpm install --lockfile-only --ignore-scripts --ignore-pnpmfile` after the manifest is edited (direct), a lockfile-only `pnpm update <name>` (transitive) | as npm, plus `.pnpmfile.cjs` (not copied, and ignored) | No |
| Yarn (classic and Berry) | `yarn.lock`, `package.json` | `yarn up` / `yarn upgrade` | Berry runs the `yarnPath` binary and plugins committed to the repository: running Yarn is running repository code | No |
| Python, uv / Poetry / PDM | `uv.lock`, `poetry.lock`, `pdm.lock` | `uv lock --upgrade-package <name>`, `poetry update <name> --lock` | resolving a package that has only a source distribution builds it (`setup.py`); `uv` can refuse with `--no-build` | No |
| Python, `requirements.txt` | the file itself | nothing, when the line is an exact pin without `--hash` | none | Yes for a direct pin; transitive pins written by `pip-compile` need `pip-compile` again |
| Rust | `Cargo.lock` | `cargo update -p <name> --precise <version>` | none during `update` (no build script runs); `.cargo/config.toml` can replace the registry | No (checksums) |
| Go | `go.mod`, `go.sum` | `go get <module>@<version>`, `go mod tidy` | none (nothing is built); a `toolchain` line can make `go` download and run another toolchain unless `GOTOOLCHAIN=local` | No (`go.sum` hashes) |
| Maven | `pom.xml` | nothing | none | Yes: the version literal, the property it refers to, or a `dependencyManagement` entry for a transitive artifact |

**Transitive dependencies.** Three ways, in the order they should be tried:

1. **Refresh within the declared ranges.** The parent already allows the
   fixed version; only the lockfile pinned an older one. The lockfile
   changes and no manifest does. Cheapest, and nothing a maintainer has to
   remember later.
2. **Upgrade the direct dependency that brings it in**, to the lowest
   version whose range allows the fixed one. The manifest changes. The
   size of that upgrade is the parent's, not the child's: a patch fix of a
   transitive package can need a major upgrade of its parent (the case
   that started this proposal: vitest 3 to 4 for packages below it). It
   follows the same size limits as a direct upgrade (section 3).
3. **Force the version with `overrides` (npm), `pnpm.overrides` or
   `resolutions`.** Works when the parent has no release that allows the
   fixed version. Costs: the parent runs with a version outside the range
   its authors declared, and nothing checks that; the entry stays after
   the parent catches up and then silently holds the package back, so it
   is debt that someone must remove; a reader of `dependencies` does not
   see it. Never by default.

Which of 1 and 2 is possible is not known before resolution, and pnpm's
lockfile does not record the ranges of transitive packages. So the plan
says "transitive, will try a refresh within the declared ranges", and the
result says what happened.

**Decision needed 3.** Overrides: proposal is off by default,
`--allow-overrides` to permit them for patch and minor distances only, each
one listed in the result and in the pull request under its own heading, and
a later `fix` reports overrides whose parent no longer needs them.

**Maven and `dependency-tree.json`.** Editing `pom.xml` needs no tool, but
the committed `dependency-tree.json` then describes the old build.
Regenerating it means running Maven, which resolves and runs plugins the
pom names: repository code, and it needs a JDK. A scan already notices the
mismatch ("dependency-tree.json does not match this pom.xml") and falls
back to the direct dependencies. So after a Maven fix the tool could not
confirm that a transitive advisory is gone. Options: leave the file, say
so, print the command of [maven.md](maven.md) for a person to run, and mark
the result "changed, not verified"; or an explicit `--run-maven`. Maven is
not in the first version, so this can wait.

## 3. The first version

The maintainer's inclination (npm and pnpm, patch and minor upgrades only,
major upgrades listed and not touched) is adopted. Made precise:

- **Package managers:** npm with `package-lock.json` (lockfileVersion 2
  and 3) and pnpm with `pnpm-lock.yaml` (version 9). A lockfile the
  installed package manager would rewrite in another format is refused,
  with the versions named, so that the diff holds the fix and nothing
  else. Minimum versions of npm and pnpm are fixed when it is built and
  recorded in the result.
- **What is changed:** an advisory with a known fixed version whose
  `upgrade.kind` is `patch` or `minor` and whose `possiblyBreaking` is
  false. So a minor step of a `0.x` package counts as major, and
  `unknown` is not touched. The target is the lowest version that fixes
  every advisory of the package within that limit, the "same major"
  version of the report, not the newest release.
- **Listed, not touched:** major upgrades, packages with no fixed version,
  advisories set aside by an ignore entry or a VEX statement, packages
  from git, a tarball URL or a local path.
- **Malicious packages** (`advisoryKind: "malicious-package"`) are never
  "fixed" by an upgrade. They are listed first with the advice of the
  report: remove the package and check whether it ran.
- **Dev dependencies** are treated like runtime ones.
- **Workspaces:** one lockfile, all workspace manifests copied. A
  repository with several lockfiles is handled one lockfile at a time.

**Decision needed 4.** Confirm the scope, in particular that a `0.x` minor
step is left alone by default (an `--allow-0x-minor` could come later).

## 4. Checking the change

Done by `fix` itself, on the copy, before anything is written back:

1. **The targeted advisories are gone.** The dependency part of the scan
   runs on the changed lockfile with a fresh OSV.dev query. Every advisory
   the plan targeted must be absent for every occurrence of the package
   (the check `verify-fix` has for dependencies).
2. **Nothing new.** The set of (package, advisory) after is compared with
   the run: no advisory that was not there before, no malicious package.
   The same comparison for license findings and for names the typosquat
   check flags, limited to packages the change added.
3. **The lockfile stayed honest.** Every `resolved` URL of an added or
   changed entry is on the registry that was used; no entry changed that
   resolution of the targeted packages does not explain (reported as a
   count, with the names).
4. **Only the expected files changed**: the lockfile and the manifests
   named in the plan.

Offline, check 1 is impossible, so `--apply` is refused with `--offline`.

**The project's own tests** are what shows that an upgrade did not break
anything, and `fix` does not run them: running them needs a full install
(install scripts) and executes the repository's code, which is exactly what
the tool does not do. They run where they always run, in the project's CI
on the pull request. The result and the pull request say in so many words:
"advisories re-checked by code-audit; tests of the project not run by
code-audit".

**Decision needed 5.** No `--verify-cmd` (a command the operator names,
run after the change) in the first version.

## 5. The pull request

**Where it lives.** `code-audit fix --apply` changes the working tree and
writes two files into the run directory: `fix-result.json` (what was
targeted, changed, left and why, the commands run with the package-manager
version, the checks of section 4) and `fix-pr.md` (the text below). It does
not talk to git or to GitHub. Creating the branch and the pull request is a
separate, opt-in part of the Action (`fix: true`), written with `git` and
the `gh` CLI that hosted runners have; no third-party Action is added. For
GitLab and others, `examples/ci/` gets a job that uses the same two files.

**How many.** One pull request per run for everything that passed, on a
fixed branch (`code-audit/fix-dependencies`) that the next run updates
instead of opening a second one. Not one per advisory: one upgrade of a
package closes several advisories, and parallel pull requests that all
edit the same lockfile conflict with each other. `--group package` (one
branch per package) is possible later for projects that want to merge
selectively.

**Text.** Generated from fixed phrases and identifiers only. Advisory
summaries and anything else written by third parties are left out; package
names and versions are escaped as in the reports.

- a table: package, from, to, size, direct or transitive and how (refresh,
  parent upgraded, override), advisories closed with their severity;
- not changed and why: major upgrade needed, no fixed version, malicious
  package, resolution conflict, still affected after the change;
- the checks of section 4 with their results, and the sentence about the
  project's tests;
- what ran: package manager and version, the command line, "install
  scripts disabled, repository configuration not used" (or which
  configuration was allowed);
- code-audit version and the id of the run.

**Permissions and the token.**

- A job of its own, on `schedule`, `workflow_dispatch` or a push to the
  default branch, with `contents: write` and `pull-requests: write`. The
  scan job keeps `contents: read`. Never on pull request events.
- The repository setting "Allow GitHub Actions to create and approve pull
  requests" has to be on.
- The token reaches `gh` and `git` through the environment (`GH_TOKEN`)
  and the credential helper `gh auth setup-git` configures. It is never an
  argument, never written to `.git/config`, a file of the run or
  `fix-result.json`, never printed, and never in the environment of the
  package manager (section 1 b). `code-audit fix` itself needs no token
  and reads none.
- A pull request opened with the workflow's own `GITHUB_TOKEN` **does not
  start the project's workflows**. The tests that section 4 relies on
  would not run. The ways out: a token of a GitHub App or a fine-grained
  personal access token, stored as a secret (contents and pull requests,
  this repository only); or a maintainer closes and reopens the pull
  request.

**Decision needed 6.** One grouped pull request per run, as described.

**Decision needed 7.** The token: document the GitHub App or fine-grained
token as the recommended setup and `GITHUB_TOKEN` as the fallback with its
limitation stated in the pull request text; or support only one of them.

**Decision needed 8.** Is the pull request part of the official Action
(`fix: true`), or only an example workflow that users copy? The first is
more convenient; the second keeps write permissions out of the Action.

## 6. When it fails

Everything happens on the copy. The working tree is written only after
every check of section 4 passed, by replacing each file through a temporary
file and a rename, with the original contents kept until the last file is
in place and restored if a write fails. Nothing has to be "rolled back"
for the failures below, because nothing was written.

| What happens | Outcome |
|---|---|
| The package manager is missing, too old, or would rewrite the lockfile format | Error, exit 2, nothing changed |
| The package manager fails or times out on the whole set | Each package is retried on its own (a limit on the number of runs); those that resolve are kept, the others are `conflict` with the bounded, escaped last lines of the tool's output |
| Resolution succeeds but the package is still at an affected version (another parent holds it) | That package's change is dropped; result `still-affected`, with the parent that holds it when the lockfile names it |
| The change removes its advisories but brings a new advisory, a malicious package or a denied license | That package's change is dropped; result `rejected`, with the reason |
| OSV.dev cannot be reached for the re-check | Error, nothing changed: a change that was not checked is not written |
| The working tree has uncommitted changes in a file `fix` would write | Refused before anything runs |
| The lockfile changed between the scan and `fix` | Refused: the plan belongs to another state; scan again |

Exit codes: 0, everything the plan targeted was changed and checked (or
the plan was printed); 1, something targeted was not changed; 2, error.

**Decision needed 9.** Partial results: write the packages that passed and
report the others (proposed), or all or nothing.

## 7. What it does not do, and known limits

- It does not edit source code. An upgrade that needs code changes is
  outside it, which is why major upgrades are only listed.
- It does not run the project's tests, does not merge, and does not
  approve its own pull request.
- It does not remove malicious packages. Removing one is the easy part;
  finding out what it did is not something a tool should mark as done.
- The first version covers npm and pnpm only: no Yarn, Bun, Python, Rust,
  Go or Maven, no git or path dependencies, no private registry unless the
  operator supplies the configuration.
- "Fixed version" is what OSV.dev records. A record can be wrong or
  missing; a fixed version can be unpublished or yanked, which shows as a
  resolution conflict.
- A lockfile-only update does not prove the project installs or builds
  with the new version.
- An override that was once necessary stays until someone removes it;
  `fix` can report it, not judge it.
- The plan cannot say in advance whether a transitive package can be
  refreshed within its ranges; only the result can.
- GitHub's Dependabot security updates and Renovate do much of this for
  repositories hosted where they run. What this adds: the fix follows the
  same data, thresholds and ignore/VEX decisions as the scan; it runs
  anywhere the CLI runs (GitLab, a local checkout, an air-gapped mirror
  with its own registry); it never runs install scripts; and the result
  is checked against the scan it came from.

## The decisions in one list

1. The shape: `code-audit fix <run>` plans, `--apply` runs the package
   manager on a copy outside the repository; refused for `--untrusted`
   runs and on pull request events.
2. MCP: no tool that applies a fix; a read-only plan tool at most, later.
3. Overrides: off by default, `--allow-overrides` for patch and minor
   distances, listed separately.
4. First version: npm and pnpm, patch and minor only, a `0.x` minor step
   counted as major, malicious packages listed and never upgraded.
5. No `--verify-cmd`; the project's tests run in the project's CI.
6. One grouped pull request per run on a fixed branch.
7. Which token is recommended for opening the pull request, given that
   `GITHUB_TOKEN` does not start the project's workflows.
8. Pull request creation inside the official Action or as an example
   workflow only.
9. Partial results are written, or all or nothing.
10. Names: `fix`, `--apply`, `--allow-overrides`, `--npmrc`,
    `--use-repo-npmrc`, `fix-result.json`, `fix-pr.md`,
    `code-audit/fix-dependencies`.
