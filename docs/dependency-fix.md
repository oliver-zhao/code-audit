# Fixing dependency advisories: `code-audit fix`

**Status: EXPERIMENTAL.** Implemented for npm (`package-lock.json`,
lockfileVersion 2 and 3) and pnpm (`pnpm-lock.yaml`, version 9). The command
starts a package manager on files of the audited project; what bounds that
is described below, and what it does not bound is listed under
[Residual risks](#residual-risks). Its options, result files and refusal
codes may still change. This document started as a design proposal; every
point marked "Decision needed" in it was confirmed as proposed, and the
sections below describe what was built. Where the implementation differs
from the proposal, [What differs from the
proposal](#what-differs-from-the-proposal) says how and why.

A scan says which version of a package fixes its advisories and how large
that upgrade is (`upgrade` and `dependencyUpgrades` in findings.json,
"Recommended upgrade" in the reports). `code-audit fix` takes it from there:
one command that changes what a patch or minor upgrade fixes, checks the
result, and leaves two files from which CI can open a pull request.

```sh
code-audit scan .
code-audit fix <run>            # the plan: nothing is started, queried or written
code-audit fix <run> --apply    # run npm or pnpm on a copy, check, write back
```

Three principles are unchanged. The scanner calls no model: everything here
is deterministic. `code-audit scan` executes nothing from the audited
repository and installs nothing, and behaves exactly as before. And the
repository is untrusted input: its manifests, lockfiles and package-manager
configuration may be written to make a tool do something its operator did
not ask for.

One sentence did change. `verify-fix` said "code-audit never changes a
file"; `fix --apply` is the one command that writes to the audited project,
and the only one that starts a package manager.

## The command

```
code-audit fix <run-id|run-dir> [--root <dir>] [--apply] [--allow-overrides]
               [--npmrc <file> | --use-repo-npmrc] [--json]
```

| Option | Effect |
|---|---|
| (none) | Print the plan, computed from the run. No process is started, OSV.dev is not queried, no file is written. |
| `--apply` | Ask OSV.dev about the lockfile as it is, run the package manager on a copy outside the repository, check the result, write the changed lockfile and manifests back, write `fix-result.json` and `fix-pr.md` into the run directory. |
| `--allow-overrides` | For a transitive package whose parent does not allow the fixed version: force it with an override (`overrides` of npm, `pnpm.overrides` / `overrides` in `pnpm-workspace.yaml`). Off by default. |
| `--npmrc <file>` | Registry configuration of the operator. The file must be outside the audited root. Its proxy lines are not given to the package manager: the proxy of this command connects through the proxy they name. |
| `--use-repo-npmrc` | Use the repository's own `.npmrc`: its registry, scope-registry, credential and resolution settings only, written anew pair by pair. Named in the result and in the pull request text. The registry it names serves the metadata the versions are chosen from: this option hands that choice to the repository. |
| `--json` | The plan, or with `--apply` the content of `fix-result.json`, on standard output. |

Exit codes: **0** the plan was printed, or everything the plan targeted was
changed and checked; **1** something targeted was not changed (the rest was
written); **2** a refusal or an error, and nothing was written to the
project. A refusal ends with its code in square brackets
(`... [NON_REGISTRY]`); the codes are listed in
[section 3](#refusal-and-error-codes).

One environment variable is read: `CODE_AUDIT_FIX_TMPDIR` names the
directory the copy is made in, instead of the one the command chooses
([below](#where-the-copy-is-made)).

There is no MCP tool for it, neither for the change nor for the plan: tool
arguments are chosen by a model that has read the repository.

## 1. Why a package manager has to run, and how it is contained

A lockfile cannot be updated soundly by editing it: the new version has its
own dependencies, each entry needs the registry's integrity hash, and
deciding which versions satisfy every range is the package manager's
resolution algorithm. So fixing means running the package manager, and a
package manager run in a repository can execute that repository's code:

| What runs | Where it comes from | How it is avoided |
|---|---|---|
| Lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`) of the project and of every dependency | package.json files | `--ignore-scripts`, lockfile-only mode (nothing is unpacked into `node_modules`), and `scripts` removed from the copied manifests |
| `.pnpmfile.cjs` hooks | the repository | a project with a pnpmfile is refused; the file is never copied, and `--ignore-pnpmfile` |
| Registry and proxy settings, auth, `script-shell`, `node-options` | the repository's `.npmrc`, `.yarnrc.yml` | the files are not copied |
| pnpm settings that name a program or a file (`pnpmfile`, `configDependencies`, `patchedDependencies`, ...) | `pnpm-workspace.yaml`, the `pnpm` field of package.json | only a fixed list of data keys is copied (see below) |
| Another version of the package manager | `packageManager`, `devEngines`, Corepack, `yarnPath` | the package manager found on `PATH` (outside the repository) is used; `packageManager` and `devEngines` are removed from the copied manifests; a Corepack shim on `PATH` is refused; Corepack's network access is switched off in the environment |
| A program of the repository under the name of the package manager or of git | `node_modules/.bin/npm`, `node_modules/.bin/git` and the like, first on `PATH` under `npm exec`, `npx` and `pnpm exec` | the package manager and git are looked up outside the repository and every git work tree around it (below) |
| git, started by the package manager for a git dependency, and `prepare` of that dependency while it is packed; a download from another host; a file read from a path | a dependency spec in the lockfile, a `package.json` or `pnpm-workspace.yaml` | a spec is accepted only when it is a registry version, range or tag ([the list](#dependency-specs-that-are-accepted)); a project with any other spec is refused before anything is started |
| The same, asked for by a package the registry answers with: git (`git ls-remote`, a clone) or a download from another host | **registry metadata**: the `dependencies` of a version that the manifests name by an ordinary range and the lockfile does not hold yet (`eth-sig-util@1.4.2` depends on a git URL) | nothing in the project shows it, so the child process is confined ([below](#the-child-process-is-confined)): no git and no ssh on its `PATH`, and a proxy of this command as its only way to the network, which connects to the registries in use and to no other host |
| A runtime downloaded from another host | `engines.runtime` or `devEngines.runtime` of a `package.json` (pnpm 10.34.10 and 11.21.0 asked `nodejs.org` for it) | the copied manifests hold a list of members, and `engines` is not on it ([below](#what-a-copied-manifest-holds)); the proxy refuses the host |
| `package.json` files outside the project, loaded as workspaces | an absolute or `..` pattern in `workspaces` or in `packages` of `pnpm-workspace.yaml` | the copy names the workspace directories of the lockfile one by one, never a pattern of the repository; such a pattern is refused |
| A manifest, an `.npmrc`, a workspace file or a pnpmfile **above the copy**, which the package manager finds by walking up from its working directory | another user of the machine, in a shared temporary directory (`/tmp/package.json` with `workspaces`, `/tmp/.npmrc` with `git=<program>`, `/tmp/pnpm-workspace.yaml`) | the package manager is told not to look above the copy (npm `--prefix=.`, a `pnpm-workspace.yaml` in the copy), and the copy is made where nobody else can write above it and no such file exists ([below](#where-the-copy-is-made)) |

**The package manager never runs in the repository.** `fix --apply` copies
what resolution needs into a new directory outside the repository
([where](#where-the-copy-is-made)) and runs the package manager there:

- the root `package.json` and the `package.json` of each workspace the
  lockfile names, each read as a regular file through a path without a
  symbolic link, and written into the copy with a fixed list of members
  and nothing else ([the list](#what-a-copied-manifest-holds));
- the lockfile;
- for pnpm, `pnpm-workspace.yaml` reduced to `catalog`, `catalogs`,
  `overrides` and the settings that are plain data about resolution
  (`autoInstallPeers`, `excludeLinksFromLockfile`, `dedupePeerDependents`,
  `resolutionMode`, `linkWorkspacePackages`, `minimumReleaseAge` and the
  like), with a `packages` list that the tool writes. The copy always has
  this file, also when the project has none (`packages` is then `.`
  alone): pnpm takes the nearest `pnpm-workspace.yaml` at or above its
  working directory for the root of the workspace, and with one in the
  copy it does not look further up.

### What a copied manifest holds

The list is of what is copied, not of what is removed. A copied
`package.json` has, of the members the original has:

- `name`, `version`, `private`;
- `dependencies`, `devDependencies`, `optionalDependencies`,
  `peerDependencies`, `overrides`, `resolutions` (every spec in them was
  checked against [the list of accepted specs](#dependency-specs-that-are-accepted));
- `peerDependenciesMeta` reduced to `{name: {optional}}`, and
  `dependenciesMeta` reduced to `{name: {injected}}`: pnpm records both in
  the lockfile, so a lockfile resolved without them would not be the
  project's. Both are data about packages that are already named, and
  each is cut down to the one flag that is read;
- `bundleDependencies` / `bundledDependencies` as a list of package names
  (or a boolean);
- `publishConfig` reduced to a relative `directory` (pnpm records it for a
  workspace package);
- `workspaces`, written by the tool (below);
- the `pnpm` field reduced to `overrides`, `packageExtensions`,
  `peerDependencyRules`, `allowedDeprecatedVersions`,
  `ignoredOptionalDependencies` and `supportedArchitectures`.

Everything else is left out: `scripts`, `packageManager`, `devEngines`,
`bin`, `license`, `funding`, `main`, `exports`, `config`, and any member
this list does not name, whatever a later version of a package manager
makes of it.

- **`engines` is left out whole.** `engines.runtime` with `onFail:
  download` made pnpm fetch a runtime from `nodejs.org`; `engines.pnpm`
  and `engines.npm` can refuse the package manager the operator runs; and
  `engines.node` of the project itself decides nothing about which
  versions are locked. With `engine-strict` a package manager compares the
  `engines` of the *dependencies* with the node that runs it: that comes
  from the registry, not from this member.
- **`os`, `cpu` and `libc` are left out.** They say where the project
  itself may be installed. Which optional platform packages are locked
  does not depend on them: npm locks every optional package whatever the
  platform, and pnpm reads `supportedArchitectures`, which is copied.

npm writes some of these members into the lockfile: the entry of the
project (`packages[""]`) and of each workspace records `license`, `bin`,
`engines`, `os`, `cpu`, `funding` and, computed from `scripts`,
`hasInstallScript`. On the copy npm writes those entries without them.
Before the lockfile is compared and written back, each such member is put
back as the text the original lockfile has for it, at the place it had
there (`hasInstallScript`, `license`, `bin`, `engines`, `os`, `cpu`,
`libc`, `funding`, `acceptDependencies`, `deprecated`), so the entry of the
project changes only where a declared range changed.

### Where the copy is made

A package manager looks above its working directory: npm for a
`package.json` whose `workspaces` name the directory it runs in (it then
takes that directory for the project, with its `.npmrc`), pnpm for a
`pnpm-workspace.yaml`. A file there would take the run over, and in a
shared temporary directory another user can create one. Two things
prevent it.

*By construction.* npm is started with `--prefix=.`: the project is the
working directory, and npm does not search above it (tested with npm
9.0.0, 9.9.4, 10.9.11 and 11.19.1: without the option a
`<tmp>/package.json` with a matching `workspaces` and a `<tmp>/.npmrc`
were used, with it neither). pnpm finds the `pnpm-workspace.yaml` the tool
writes into the copy and stops there (pnpm 9.15.5, 9.15.9, 10.2.0, 10.34.10
and 11.21.0: without that file the lockfile was written next to a
`<tmp>/pnpm-workspace.yaml`, with it in the copy).

*By the place.* The copy is made in a new directory (`code-audit-fix-`
and six characters, mode 0700) inside the first of these that passes the
three conditions below:

1. `$XDG_RUNTIME_DIR`, when it is a directory of the current user with
   mode 0700 (on Linux also `/run/user/<uid>`, where systemd puts it, when
   the variable is not set);
2. a directory of this tool under the user's cache directory, created with
   mode 0700: `~/Library/Caches/code-audit` on macOS,
   `${XDG_CACHE_HOME:-~/.cache}/code-audit` elsewhere;
3. the system temporary directory.

The conditions:

- **Outside the repository.** Not inside the audited root or a git work
  tree around it, decided on the native real path and by device and inode
  as for programs (below). A `TMPDIR` that points into the checkout is
  therefore not used: the next directory is tried.
- **Nobody else can write above it.** The directory and every directory
  above it belong to the current user or to root, and none is writable by
  its group or by everyone. A sticky bit does not count: in `/tmp` everyone
  can create `/tmp/package.json`. So `/tmp` on Linux is never used, and
  `/var/folders/...` on macOS is.
- **No package-manager file above it.** Neither the directory nor one
  above it holds `package.json`, `package-lock.json`,
  `npm-shrinkwrap.json`, `pnpm-workspace.yaml`, `.pnpmfile.cjs`,
  `.pnpmfile.mjs` or `node_modules`. A `package.json` or a `node_modules`
  in the home directory therefore rules the cache directory out, because
  the home directory is above it; the command then uses the next
  directory, or stops. `.npmrc` is not on the list: an `.npmrc` that lies
  above the copy is read by neither package manager once npm runs with
  `--prefix=.` and the copy has its workspace file (tested with the nine
  versions named here, and with a registry line in such a file that
  nothing listens on), the user configuration the child reads is the
  `.npmrc` of its temporary `HOME`, and the user's own `~/.npmrc` would
  otherwise disqualify every directory below the home directory.

When none passes, `--apply` stops (`SCRATCH_DIR`) and says why each was not
used. `CODE_AUDIT_FIX_TMPDIR` names one directory instead of the three: it
is the operator's own choice, so who can write above it is not checked;
the other two conditions are, and a directory inside the repository or
below such a file is refused.

An agent's shell that confines writes to the project and the system
temporary directory (seen with a Landlock-confined shell on Linux: the
runtime and cache directories cannot be written, and `/tmp` is shared) ends
here on the first attempt. A directory of the user's own inside the
temporary directory is the way through:
`CODE_AUDIT_FIX_TMPDIR="$(mktemp -d)" code-audit fix <run> --apply`.

**Workspaces are named by the tool, not by the repository.** The copy holds
the `package.json` of every project directory the lockfile names (the
importers of `pnpm-lock.yaml`, the workspace entries of
`package-lock.json`). Those directories, each a relative path inside the
project without `..`, are what the package manager is given as its
workspaces: `packages` of the copied `pnpm-workspace.yaml` is exactly that
list (left out when the lockfile has the root alone), and `workspaces` of
the copied root `package.json` of an npm project is that list in the form
the member had (an array, or `{"packages": [...]}`). No pattern of the
repository reaches the package manager, and no other copied manifest keeps
a `workspaces` member. npm records the member in the root entry of
`package-lock.json`; the pattern of the project is put back there before
the lockfile is compared and written, so the lockfile keeps `packages/*`.
A pattern of the project that is absolute (`/abs/*`, `~/x`, `C:\x`) or has
a `..` part, a `workspaces` member that is not a list, and a workspace
directory whose name has a wildcard character (`* ? [ ] { } ( ) ! \`) are
refused (`WORKSPACE_PATTERN`).

Never copied: `.npmrc`, `.pnpmfile.cjs`, `.yarnrc*`, patches, `node_modules`,
sources, anything else.

**Programs are looked up outside the repository.** Under `npm exec`, `npx`
and `pnpm exec` the `node_modules/.bin` of the current project is the first
entry of `PATH`, so a committed `node_modules/.bin/npm` or
`node_modules/.bin/git` would be found first. "The repository" is the
audited root and every directory above it that holds a `.git` entry (a
directory or a file): the top level of each git work tree the root can
belong to, found by walking up from the root, without starting git. For
`fix` the lookup leaves out every `PATH` entry that is relative, that does
not exist, or that lies inside one of those directories; the executable
that is found is refused when it lies there after symbolic links. "Lies
inside" is decided twice: on the native real path (the spelling the file
system has), and by comparing device and inode of the entry and of each of
its parent directories with those of the repository's directories, so that
another spelling of the same directory (letter case on a case-insensitive
volume, Unicode normalisation) does not get past it. The package manager
is started by the real path of the file that was found. That lookup is for
finding it: the child process gets another `PATH` (below).

git (for the check of uncommitted changes) is looked up the same way,
before it is started for the first time, and started by its absolute path.
It is only started when a `.git` entry was found. What it then names as
the top level of the work tree must be one of the directories found;
otherwise the configuration of the repository points somewhere else
(`core.worktree`) and `--apply` stops (`GIT`). When the only npm or pnpm is
inside the repository, `--apply` stops (`MANAGER_INSIDE_ROOT`); when the
only git is, it is not started and the notice says that uncommitted
changes were not checked; a git outside that is a link to a file inside is
refused (`GIT`). The lookup that `scan` uses for its external scanners is
not changed by this.

### The child process is confined

The checks of the manifests cannot see what the registry will answer. A
`package.json` that names `"eth-sig-util": "1.4.2"` passes them, and the
metadata of that version depends on a git URL: npm and pnpm of every
supported version then ran `git ls-remote` and connected to `github.com`.
A check after the run would be too late, so the limits are on the process.

**No git, no ssh, no shell.** The `PATH` of the child is one directory
that the tool creates next to the copy, and it holds a single entry: a
link to the real `node` executable (the first `node` on the operator's
`PATH` outside the repository, else the one that runs code-audit). npm and
pnpm are scripts that start with `#!/usr/bin/env node`: `env` is an
absolute path, and node is all they need for a lockfile-only resolution
(tested with npm 9.0.0, 9.9.4, 10.9.11, 11.19.1 and pnpm 9.15.5, 9.15.9,
10.2.0, 10.34.10, 11.21.0). There is no `git` to find, and for npm the
setting `git` is pointed at a path in that directory at which nothing
exists (`npm_config_git`, which comes before any npmrc file). A resolution
that needs git therefore fails, the packages are reported
`git-dependency`, and the attempts for that lockfile end there: with
fewer packages the same manifests would ask for git again. A launcher
that needs other programs to find the real package manager (the shim of a
version manager) does not work with this `PATH`; `--apply` then stops
(`MANAGER_MISSING`) and says so. What the package manager still tries to
start, and does not find: `git` (pnpm, for a git dependency), and `ps`,
which pnpm asks for when it ends with an error (it wants to stop its own
child processes; there are none).

**Switches of the package manager against other kinds of dependency.**
Where a package manager can itself refuse a dependency that is not a
registry version, it is told to, through its environment and only the
manager that knows the name:

- npm: `allow-git`, `allow-remote`, `allow-file` and `allow-directory` are
  set to `none` (`npm_config_allow_git` and so on). npm 11.19.1 has these
  settings and then refuses a git, URL, tarball-file or directory
  dependency that registry metadata names before it fetches or reads
  anything (`EALLOWGIT`, `EALLOWREMOTE`, `EALLOWFILE`,
  `EALLOWDIRECTORY`). npm 9.0.0, 9.9.4 and 10.9.11 do not have them and
  ignore the variables without a warning.
- pnpm: `block-exotic-subdeps` is set (pnpm 10.34.10 and 11.21.0 have it;
  9.15.x and 10.2.0 ignore it), and `update-notifier` is switched off, so
  that pnpm neither asks the registry about its own newer versions nor
  prints the banner. In the runs made for this document the pnpm switch
  did not keep pnpm from reading a `file:` or `link:` path that metadata
  named; the check of the lockfile is what rejects those.

These are an addition, not what the rest relies on: see what is checked
in the lockfile ([section 4](#4-checking-the-change)) and
[Residual risks](#residual-risks).

**One way to the network: a proxy of this command.** For the time the
package manager runs, `fix --apply` listens on `127.0.0.1`, on a port the
system chooses, and gives the child that address as its proxy
(`HTTPS_PROXY`, `HTTP_PROXY`, their lower-case forms, and
`npm_config_proxy`, `npm_config_https_proxy`, `pnpm_config_proxy`,
`pnpm_config_http_proxy`, `pnpm_config_https_proxy`; the `noproxy` setting
is set to a name that does not exist). The proxy does two things:

- `CONNECT host:port`: a tunnel, when the pair is a registry in use that
  is named with `https:` (`registry.npmjs.org:443` without registry
  configuration; the registries of the operator's `--npmrc`, or of the
  filtered repository `.npmrc` with `--use-repo-npmrc`);
- a plain `http://host:port/...` request: forwarded, when the pair is a
  registry that **the operator's own file** names with `http:` (a tunnel
  to such a pair is opened as well: pnpm 11 asks for a tunnel for plain
  http too).

Everything else is refused with 403 and the pair is recorded; a refused
name is not even looked up. The first refusal stops the package manager
(it would retry for a minute and more) and ends the attempts for that
lockfile: every package of it is reported `non-registry-host` with the
host, and nothing of that lockfile is written, also what had passed
before. The version question (`npm --version`) is asked with no host
allowed.

The port accepts only requests that carry a token of this run, which is
in the proxy URL the child gets: another local user cannot use the port,
or through it the operator's upstream proxy. The token is taken out of the
output that is kept. When the proxy cannot be started, or the upstream
proxy below is not an `http:` or `https:` URL, `--apply` stops before any
package manager is started (`PROXY`).

**An upstream proxy of the operator is used by the proxy, not by the
child.** When the environment (`HTTPS_PROXY`, `HTTP_PROXY`, their
lower-case forms) or the operator's `--npmrc` (`https-proxy`, `proxy`)
names a proxy, the built-in one opens its tunnels through that one, with
the credentials of its URL, and reaches a host the operator exempts
(`NO_PROXY`, `noproxy`) directly. The order is npm's: the file before the
environment.

**A line of a configuration file does not lead around it.** In an npmrc,
`proxy=`, `https-proxy=` and `noproxy=` are read by the package manager
(pnpm 11 takes `https-proxy` of an npmrc before `HTTPS_PROXY`). So the
copy of the operator's `--npmrc` is written without those lines (every
other byte of the file stays); the keys are not on the list of what
`--use-repo-npmrc` takes; and the `npm_config_*` and `pnpm_config_*`
variables above come before any npmrc file, the system-wide one included.

**The way to the registry is tried once, before anything runs.** When an
upstream proxy applies to the registry, the command opens one tunnel
through it to the registry's `host:port` (15 seconds at most). A proxy
that is not there, or does not open the tunnel, is a refusal (`PROXY`,
exit code 2), not minutes of retries by the package manager. And when,
during a run, the proxy of the command cannot reach a registry it lets
through (the connection fails, the upstream answers with something else
than a tunnel, there is no route), the run is stopped and the attempts for
that lockfile end (`registry-unreachable`). A registry on this machine
(`localhost`, a loopback address) is connected directly, never through an
upstream proxy somewhere else.

**A dependency with `engines.runtime`.** The member is left out of the
copied manifests ([above](#what-a-copied-manifest-holds)); when a
*dependency's* metadata has it, pnpm asks `nodejs.org`, and the proxy
refuses that host like every other (`non-registry-host`).

What this does not do: it is not a sandbox of the operating system. A
program that opened a socket itself, without asking its proxy settings,
would not be stopped by it; npm and pnpm resolve through their HTTP
client, which does ask. See [Residual risks](#residual-risks).

**The rest of the environment** is a temporary `HOME` and `TMPDIR` next to
the copy, `LANG=C`, and switches that keep Corepack and update checks off
the network. No `GH_TOKEN`, `GITHUB_TOKEN`, `NPM_TOKEN`, no `PATH` entry
and no proxy variable of the caller. `code-audit fix` reads no
token itself. Each run has a time limit (5 minutes) and an output cap
(1 MiB), and is killed with everything it started on a timeout or a signal.
What is kept of the output of a failed run (the last eight lines, in
`fix-result.json` and on the terminal) is never text of a file outside
the copy: see [Residual risks](#residual-risks).
A run that hits the time limit ends the attempts for that lockfile: the
packages not done by then are reported `timed-out`, and none is tried again
on its own.

**No package name or version is ever a command-line argument.** The
argument arrays are fixed (below); what to change is written into the
copied manifests, and only names that are valid npm names and versions that
are exact SemVer versions are written there.

**Private registries.** With nothing copied from the repository, a project
that needs a private registry does not resolve. `--npmrc <file>` gives the
operator's configuration (the file becomes the `.npmrc` of the temporary
`HOME`); it is refused when it lies inside the audited root, also through a
symbolic link. It is the operator's own file and is copied as it is,
except for its proxy lines (`proxy`, `https-proxy`, `http-proxy`,
`noproxy`), which the proxy of this command acts on instead.

`--use-repo-npmrc` takes settings of the repository's `.npmrc`. **A
registry the repository chooses serves the metadata the versions are
picked from, and with this option it is trusted to do so**: it decides
which versions exist, what they depend on and which integrity hashes the
lockfile gets. The checks that follow still apply (OSV.dev is asked about
every changed entry, and entries must come from that registry over
https), but they do not tell a package from a substitute under the same
name and version. Use it for a repository whose registry you would
configure yourself, and for no other: such a registry is trusted not only
for the metadata it serves but for what the package manager does with
that metadata. It can name dependencies by a path or a link, which a
package manager without a switch against it reads from the machine before
this command rejects the result ([Residual risks](#residual-risks)). A
registry on a host that npm and pnpm know as a git host (`github.com`,
`gist.github.com`, `codeload.github.com`, `gitlab.com`, `bitbucket.org`,
`git.sr.ht`) is refused for both options (`REGISTRY_HOST`): metadata there
could name a dependency as a repository on that same host, and its
archive would be downloaded through the tunnel that is open for the
registry. Package registries on hosts of their own (`npm.pkg.github.com`)
are not affected. Hosts are compared in one spelling, lower case and
without a trailing dot: `gitlab.com.` is `gitlab.com`, and
`registry.npmjs.org.` is `registry.npmjs.org`. With `--use-repo-npmrc`
one more kind of registry is refused, for the default registry and for
scope registries alike: one that is not on the public internet by the
spelling of its host. That is `localhost` and names below it, loopback
addresses (127.0.0.0/8, `::1`), `0.0.0.0`, the private ranges (10/8,
172.16/12, 192.168/16, fc00::/7), link-local addresses (169.254/16, which
includes the metadata address 169.254.169.254 of cloud machines,
fe80::/10), the same behind an IPv4-mapped IPv6 address, every decimal,
hexadecimal or octal spelling of such an address (the URL parser writes
them as four numbers first), and a host name of a single label. The proxy
of the command would otherwise connect to a host and port inside the
operator's network that the repository chose. The operator's own
`--npmrc` may name such a registry. A name that resolves to such an
address is not detected. The file itself is never given to the package manager:
it is read into key and value pairs, and the copy gets a new file with one
`key=value` line per pair that is kept.

- A line ends at `\r`, `\n`, U+2028 or U+2029. npm's ini parser ends a line
  at a lone carriage return too, so `registry=...\rgit=/path/prog` is two
  settings, and is read as two.
- Kept keys: `registry`, `@scope:registry`, the credential keys
  `//host/path/:_authToken`, `:_auth`, `:username`, `:_password`, and the
  resolution switches `legacy-peer-deps`, `strict-peer-deps`,
  `auto-install-peers`, `resolution-mode`, `link-workspace-packages`,
  `prefer-workspace-packages`, `dedupe-peer-dependents`,
  `resolve-peers-from-workspace-root`. `script-shell`, `git`, `pnpmfile`,
  `node-options` and every other key are dropped. So are `strict-ssl`,
  `ca` and `cafile` (the repository does not switch off or redirect the
  verification of certificates) and `proxy`, `https-proxy` and `noproxy`.
- Kept values: for a registry an `http:` or `https:` URL, for a credential
  a token, for a switch `true` or `false` (or the words the setting has),
  each made of letters, digits and `. _ ~ % : / @ + = -` only. A value in
  one pair of matching quotes is taken without them. A pair whose value has
  anything else is dropped: a control character (NUL included), white
  space, a quote that is not matched, `;` or `#` (a comment for the ini
  parser), `\` (an escape), and **`$`: `${VAR}` is replaced from the
  environment by npm and pnpm; a value or a key of the repository that
  names a variable is never passed on.**
- A registry named with `http:` is not reached: the proxy forwards plain
  http only to a registry of the operator's own file, and a lockfile entry
  from such a registry is not accepted, for npm and for pnpm alike (also
  where pnpm records no download URL for the entry).
- `;` and `#` comment lines are skipped. Nothing from the first `[section]`
  header on is read: its keys are not top-level settings, and nothing after
  it is top-level again.

Because no environment variable is passed on (and a `$` is not either), a
credential written as `${NPM_TOKEN}` reaches the package manager from
neither file: the operator's `--npmrc` has to hold the value itself (in CI,
write it from a secret into a file under `$RUNNER_TEMP`).

### Dependency specs that are accepted

What a manifest asks for decides what the package manager does: ask the
registry, or start git, download a URL, read a path. The check is a list of
what is accepted, not of what is refused. A spec passes when it is

- a SemVer range as npm reads it: a version (`1.2.3`, `v1.2.3`,
  `1.2.3-rc.1`), `^` and `~`, comparators (`>=1 <2`), a hyphen range
  (`1.0.0 - 2.0.0`), x-ranges (`1.x`, `*`), alternatives with `||`, or the
  empty string;
- a dist-tag: a letter followed by letters, digits, `.`, `_` and `-`
  (`latest`, `next`);
- `npm:<package name>` or `npm:<package name>@<range or tag>`;
- `workspace:` followed by `*`, `^`, `~` or a range, never by a path;
- `catalog:` or `catalog:<name>`;

and does not end in `.tgz`, `.tar` or `.tar.gz` (npm reads such a name as a
local tarball, whatever else it looks like). Everything else is refused
with `NON_REGISTRY` before any process is started: `git@host:user/repo`,
`sourcehut:~user/repo`, `user/repo`, every `scheme:` not named above
(`git+ssh:`, `https:`, `file:`, `link:`, `jsr:`, ...), `/abs/dir`, `~/x`,
`//host/x.tgz`, `x.tgz`, `a/b/c`, `workspace:../x`. This is stricter than
"no git": a `jsr:` dependency and a tag that starts with a digit are
refused too, although they would be answered by a registry.

The check reads every place where a spec stands: `dependencies`,
`devDependencies`, `optionalDependencies` and `peerDependencies` (the names
must be package names); `overrides` of npm (nested objects, the key `.` in
a nested object; a value may also be `$name`, the spec of a direct
dependency); `resolutions`; `pnpm.overrides` and `overrides` of
`pnpm-workspace.yaml` (a value may also be `$name`, or `-` to remove a
dependency, as pnpm reads them); `pnpm.packageExtensions` and
`packageExtensions`; `catalog` and `catalogs`; and what the lockfile
records (the specs of every entry of `package-lock.json`, the specifiers of
the importers of `pnpm-lock.yaml`; an entry of `pnpm-lock.yaml` must be
`name@version` with a resolution of an integrity hash and at most a
download URL). The keys of overrides and package extensions are selectors
and are checked as such: `name` or `name@<range or tag>`, for pnpm also
`parent>child`, for `resolutions` also a Yarn pattern of package names
(`parent/child`, a leading `**`).

### What runs, exactly

| | Command | Minimum version | Tested with |
|---|---|---|---|
| npm | `npm install --package-lock-only --ignore-scripts --no-audit --no-fund --no-update-notifier --prefix=. --lockfile-version=<2 or 3>` | 9.0.0 | 9.0.0, 9.9.4, 10.9.11, 11.19.1 |
| pnpm | `pnpm install --lockfile-only --ignore-scripts --ignore-pnpmfile --no-frozen-lockfile` | 9.15.5, and in the 10 line 10.2.0 | 9.15.5, 9.15.9, 10.2.0, 10.34.10, 11.21.0 |

**Why the pnpm minimum is 9.15.5 (and 10.2.0).** It is not about a
feature. When registry metadata names a hosted git dependency
(`eth-sig-util@1.4.2` does), pnpm first asks the git host over https
whether the repository is public. Up to 9.15.4, and in 10.0.0 and 10.1.0,
that request was made without the proxy the process was given: it went to
`github.com:443` directly, past the proxy of this command. Observed at the
level of socket connections, with a hook loaded into the node that runs
pnpm: 9.0.0, 9.1.0, 9.4.0, 9.7.0, 9.10.0, 9.12.0, 9.13.0, 9.14.0, 9.15.0,
9.15.3, 9.15.4, 10.0.0 and 10.1.0 connect directly; 9.15.5, 9.15.7,
9.15.9, 10.2.0, 10.2.1, 10.3.0, 10.6.0, 10.34.10 and 11.21.0 make no
connection but to their proxy. The same observation for npm 9.0.0, 9.9.4,
10.9.11 and 11.19.1, with git URLs and with the hosted shorthands
(`github:`, `gitlab:`, `bitbucket:`, `gist:`) in metadata: no connection
but to the proxy, and git is what npm asks for (and does not find). An
older pnpm is refused (`MANAGER_TOO_OLD`), and so is a pre-release
version of either package manager (`9.15.5-0`, `10.2.0-rc.1`,
`13.0.0-alpha.0`): by its numbers it would pass, and it is not the
release that was observed. The major versions tested are npm 9, 10 and 11
and pnpm 9, 10 and 11. A release of a later major version is accepted as
it is today, and has not been tested.

`--lockfile-version` is the version the lockfile already has, so npm does
not convert it. `--prefix=.` makes the working directory the project: npm
does not look above it for a workspace root. `<manager> --version` is run
first, in an empty directory.
The command and the version are recorded in `fix-result.json` and in the
pull request text.

**Pin, then release.** Each attempt is two runs of that same command on the
copy, starting from the original lockfile:

1. *Pin.* Every targeted package is forced to its target version: an
   override with the selector `<name>@<installed version>` (so only the
   edges that resolved to the affected version are touched, not another
   major of the same package), and for npm additionally the direct
   declaration set to the exact target (npm refuses an override of a direct
   dependency).
2. *Release.* The manifests are put back, except where a declared range
   must rise (below). The package manager keeps a locked version that still
   satisfies its ranges, so what the declared ranges allow stays at the
   target, and what a parent's range does not allow falls back.

This gives at least the target version, inside the declared ranges, rather
than "the newest the range allows" for everything: a direct dependency ends
at the target exactly; a transitive package that is refreshed ends at the
target or above it, at what the ranges of its parents resolve to once the
pin is released (in the end-to-end run `follow-redirects`, planned for
1.16.0, ended at 1.16.3; `resolved` in the result has the version). It works
the same for direct and transitive packages and for both package managers,
and leaves the manifests byte for byte alone unless they have to change.

`--apply` on Windows is refused: npm and pnpm are command scripts there,
and code-audit never starts anything through a shell.

## 2. What is changed, and what is only listed

The plan (without `--apply`) is computed from the run with the data and
rules of the report (`groupVulnerablePackages`, `classifyUpgrade`): where
the report's recommended version is a patch or minor step, the target is
that version. It starts nothing and queries nothing, and its last line says
so.

`--apply` takes from the run only which package versions to look at.
Which advisories an installed version has, and which versions fix them,
comes from an OSV.dev query of the lockfile made in the same invocation
([section 4](#4-checking-the-change)): the target, what it closes and what
it leaves open are computed with the same rule from **every** advisory that
answer reports for the installed version, whether the run has it or not.
Set aside are only the advisories that the project itself sets aside: the
entries of `.code-audit-ignore` in the root and the VEX statements of the
repository (`vex.json`, `.vex/*.json`), read from the project as a scan
reads them. A file that whoever ran the scan named on its command line
(`--ignore-file`, `--vex`) is not known to `fix`, and a false-positive
verdict of the run is not taken at this point: an advisory that only one of
those set aside counts again (it can raise the target, or is listed as left
open). What they set aside is named in the result (`setAside` of the
package) and in the pull request text and on the terminal ("Set aside by
the project"), because it shaped the target: whoever can write those
files of the project can keep an advisory out of the choice. When the
target differs from the plan's, the result has both
(`target`, `plannedTarget`). An advisory that the answer reports and the
run does not have for that package version is named as such
(`reportedSinceScan` in the result, "Reported since the scan" in the pull
request text). A package for which that query reports no advisory with a
patch or minor fix (or only ones the project sets aside) is not changed
(`not-confirmed`).

**Targeted:** a package version in a supported lockfile with at least one
active advisory whose nearest fixed version is a `patch` or `minor` step
that is not `possiblyBreaking`. The target is the highest of those
per-advisory nearest fixed versions. Advisories of the package whose fix is
a larger step stay open and are listed with it ("leaves N open").

**Listed and not touched**, each with a fixed reason code:

| Code | Meaning |
|---|---|
| `malicious-package` | The package itself is malicious. Listed first; never upgraded: remove it and check whether it was installed or executed. |
| `major-upgrade` | The nearest fixed version is a major upgrade. |
| `possibly-breaking` | A minor step of a 0.x version, a patch step of a 0.0.x version, or any step from an installed pre-release. |
| `unknown-size` | The size of the step cannot be read from the versions (also: the fixed version is a pre-release). |
| `no-known-fix` | No fixed version is known. |
| `suppressed` | Every advisory of the package was set aside by an ignore entry, a VEX statement or a false-positive verdict. |
| `non-registry-source` | The package comes from git, a tarball URL or a local path. |
| `unsupported-ecosystem` | Not an npm package (PyPI, Go, Maven, Cargo, NuGet). |
| `unsupported-lockfile` | yarn.lock, bun.lock, npm-shrinkwrap.json, a `package-lock.json` of version 1, a `pnpm-lock.yaml` other than version 9, a version resolved by OSV-Scanner without a lockfile. |
| `invalid-package-name` | The installed version is not an exact version, or the name is not one npm accepts for a new package (at most 214 characters, URL-safe, no leading `.` or `_`, not `node_modules` or `favicon.ico`). Two differences are decided: capital letters are accepted, because names from before the lower-case rule are in real lockfiles (`JSONStream`); the other characters old names may have (`! ' ( ) *`) are not, because they mean something to YAML, to a glob and to a shell. |
| `not-in-lockfile` | The lockfile does not hold this version now: it changed since the scan. |

Dev dependencies are treated like runtime ones. A repository with several
lockfiles is handled one lockfile at a time; all workspace manifests of a
lockfile are copied.

**Lockfiles the scan did not read.** The scan reads files of at most 1 MiB
(1048576 bytes). A larger `package-lock.json` or `pnpm-lock.yaml` has no
finding in the run, so nothing can be planned for it; the plan, the result
and the pull request text name it instead of being silent:

| Code | Meaning |
|---|---|
| `lockfile-too-large` | The lockfile is larger than the scan reads: its packages were not checked for advisories, and nothing is planned for it. |

**Manifests.** A direct dependency's declaration is changed only when it has
to be: an exact version (`1.2.3`), `^1.2.3` or `~1.2.3` that does not admit
the target becomes the same operator with the target (`~3.1.0` to
`~3.2.0`). A range that already admits the target, and any other form
(`>=1 <3`, `1.x`, a tag, `workspace:`, `catalog:`, an `npm:` alias), is left
alone; if such a form does not admit the target, the result is
`still-affected`; when the project's own declaration is what holds the
version (an `npm:` alias that resolves to it, or a `catalog:` reference
whose catalog entry has it), the result says that instead of naming
another dependency (`still-affected-declaration`). The range and the section (`dependencies`,
`devDependencies`, `optionalDependencies`) are read from the `package.json`
that is edited, not from the lockfile's record of it. When the two disagree
about a package that would be changed (the lockfile was written from
another `package.json`, or an override of the project replaces the
declaration of a direct dependency), the lockfile is refused
(`MANIFEST_MISMATCH`). The edit is made in the text of the file: every other
byte, the key order, the indentation and `packageManager` stay as they are.
An edit that would have to add a key next to a member of the same name that
is not an object (`"overrides": "x"`) is not made (`manifest-edit`).

**Transitive packages.** Of the three ways the proposal listed, this version
does two:

1. **Refresh within the declared ranges** (always). The parent already
   allows the fixed version; only the lockfile changes.
2. *Upgrade the direct dependency that brings it in*: **not in this
   version.** When a parent's range does not allow the fixed version, the
   package is `still-affected` and the result says so.
3. **An override**, only with `--allow-overrides`, only for a package no
   manifest declares, and (like everything here) only for a patch or minor
   step. npm: `overrides` in the root package.json. pnpm: `overrides` in
   `pnpm-workspace.yaml` with pnpm 11 or later (which no longer reads the
   `pnpm` field of package.json) or when that file already has overrides;
   `pnpm.overrides` in package.json otherwise. The cost: the parent runs
   with a version outside the range its authors declared, and the entry
   stays after the parent catches up, so someone has to remove it. Each
   override is listed in the result and in the pull request under its own
   heading. A package the project already has an override for is not given
   another. `pnpm-workspace.yaml` is edited as text, like package.json: the
   lines of the override are added after the last entry of a block-style
   `overrides` mapping, or as a new `overrides` block at the end of the
   file, and every other byte stays (line endings, spacing, quoting,
   comments, folded strings, the way a number is written). The result is
   parsed and compared with the same change made on the parsed document.
   Where that minimal edit is not possible, none is made and the package
   is reported `manifest-edit`: `overrides:` without a value, as an alias
   or with an anchor, in flow style (`{...}`), a top level in flow style,
   more than one document, tabs for indentation.

## 3. Refusals

`--apply` stops with exit code 2, before any package manager is started and
without writing to the project, when:

- the run was scanned with `--untrusted` (the plan stays available);
- `GITHUB_EVENT_NAME` is `pull_request`, `pull_request_target` or another
  `pull_request_*` event: the author of a pull request controls the
  manifests;
- the run's files fail the checks of `verify-fix` (findings.json or
  lines.json no longer match the digest of the scan, a tool configuration
  file was added, removed or changed since);
- an earlier `--apply` on the same run wrote to the project
  (`fix-result.json` of the run names files that were written): the project
  is no longer the one the run describes. Scan again;
- the lockfile or a manifest is not the file the scan read (compared with
  the hash the scan recorded in lines.json; files larger than the scan
  hashes are compared by the planned package versions only, with a notice);
- a file it would write has uncommitted changes, when the root is inside a
  git work tree (determined without letting git read the files, as
  `--since` does; an untracked lockfile counts as uncommitted), or is
  ignored by git: a change to it would be in no commit;
- the lockfile records a dependency spec that is not on
  [the list of accepted specs](#dependency-specs-that-are-accepted) (git in
  any spelling, a URL, a path, another protocol), or a copied
  `package.json` has one in `dependencies`, `devDependencies`,
  `optionalDependencies`, `peerDependencies`, `overrides`, `resolutions`,
  `pnpm.overrides` or `pnpm.packageExtensions`, or `pnpm-workspace.yaml`
  has one in `overrides`, `catalog`, `catalogs` or `packageExtensions`, or
  a key there is not a package name or selector. The package manager
  decides what to fetch from these files, not from the lockfile: a git
  dependency added to `package.json` alone would be cloned in every
  attempt;
- a workspace pattern of the project is absolute or has a `..` part, or a
  workspace directory has a wildcard character in its name;
- `.code-audit-ignore` of the project cannot be read: it is a symbolic
  link, larger than 1 MiB, or not valid (the message names the position of
  a YAML error and never a line of the file);
- a pnpm project uses `patchedDependencies`, or a pnpmfile (`.pnpmfile.cjs`
  or `.pnpmfile.mjs` next to the lockfile, or `pnpmfileChecksum` in it): the
  file is not copied and not run, so the lockfile would be written without
  what its hooks do and without the checksum, and
  `pnpm install --frozen-lockfile` would fail in the project afterwards;
- `package.json` and the lockfile disagree about the declaration (range or
  section) of a package that would be changed;
- a manifest or the lockfile is a symbolic link or is reached through one;
- npm or pnpm is not on `PATH` outside the repository and the git work
  trees around it, is below the minimum version, or is a Corepack shim;
  or node is found nowhere but inside the repository;
- there is no directory for the copy that lies outside the repository,
  that nobody else can write above, and that has no package-manager file
  above it ([where the copy is made](#where-the-copy-is-made));
- the proxy the package manager is confined to cannot be started on
  `127.0.0.1`, or the operator's upstream proxy is not an `http:` or
  `https:` URL;
- the git on `PATH` is a link to a file of the repository, or names a top
  level that is not a directory above the root with a `.git` entry;
- `--npmrc` points inside the audited root, or both registry options are
  given;
- the platform is Windows.

Once the package manager can be started, it also stops (exit code 2,
nothing written) when OSV.dev cannot be reached or its answer does not
cover every package that has to be checked ([section 4](#4-checking-the-change)),
when the package manager rewrote the lockfile in another format (another
`lockfileVersion`), and when a file changed or could not be written while
the result was written back.

### Refusal and error codes

The message of a refusal or error ends with its code in square brackets.

| Code | When |
|---|---|
| `UNTRUSTED_RUN` | The run was scanned with `--untrusted`. |
| `PULL_REQUEST_EVENT` | `GITHUB_EVENT_NAME` is a `pull_request` event. |
| `RUN_FILES` | The files of the run fail the checks of `verify-fix`. |
| `ALREADY_APPLIED` | An earlier `fix --apply` on this run wrote to the project. |
| `UNSUPPORTED_PLATFORM` | Windows: npm and pnpm are command scripts there. |
| `INVALID_ARGUMENT` | `--npmrc` and `--use-repo-npmrc` together. |
| `NPMRC` | The `--npmrc` file does not exist or cannot be read as a regular file. |
| `NPMRC_INSIDE_ROOT` | The `--npmrc` file is inside the audited root. |
| `LOCKFILE` | A lockfile of the plan can no longer be read as one this command changes. |
| `FILES_CHANGED` | The lockfile or a manifest is not the file the scan read. |
| `NON_REGISTRY` | The lockfile, a `package.json` or `pnpm-workspace.yaml` names a dependency that is not a registry version, range or tag (git, a URL, a path, another protocol), or a key there is not a package name or selector. |
| `WORKSPACE_PATTERN` | A workspace pattern (`workspaces`, `packages` of `pnpm-workspace.yaml`) is absolute or has a `..` part, or a workspace directory has a wildcard character in its name. |
| `IGNORE_FILE` | `.code-audit-ignore` of the project could not be read: a symbolic link, larger than 1 MiB, not a regular file, or not valid. |
| `PATCHED_DEPENDENCIES` | pnpm `patchedDependencies`. |
| `PNPMFILE` | A pnpmfile: `.pnpmfile.cjs` in the project, or `pnpmfileChecksum` in the lockfile. |
| `MANIFEST_MISSING` | A `package.json` the lockfile names does not exist. |
| `MANIFEST_INVALID` | A `package.json` is not a JSON object, or `pnpm-workspace.yaml` is not valid YAML. |
| `MANIFEST_MISMATCH` | `package.json` and the lockfile disagree about the declaration of a package that would be changed. |
| `TOO_LARGE` | More than 2000 workspace directories in one lockfile. |
| `UNSAFE_PATH` | A file is a symbolic link, is reached through one, or is not inside the project. |
| `SCRATCH_DIR` | No directory for the copy: every candidate lies inside the repository, can be written above by another user, or has a package-manager file above it (`package.json`, `pnpm-workspace.yaml`, `node_modules`, ...). |
| `PROXY` | The proxy the package manager is confined to could not be started on `127.0.0.1`; or the operator's upstream proxy is not an `http:` or `https:` URL, or did not open a tunnel to the registry within 15 seconds. |
| `REGISTRY_HOST` | The registry of `--npmrc` or of the repository's `.npmrc` is on a host npm and pnpm know as a git host (`github.com`, `gist.github.com`, `codeload.github.com`, `gitlab.com`, `bitbucket.org`, `git.sr.ht`). |
| `CHECKED_BYTES` | A lockfile to write is not, byte for byte, the text the checks ran on. |
| `NODE_MISSING` | node was found neither on `PATH` outside the repository nor as the node that runs code-audit outside it. |
| `GIT` | The uncommitted changes of the work tree could not be determined; or the git on `PATH` is a file of the repository; or git names a top level that is not the root or a directory above it with a `.git` entry. |
| `UNCOMMITTED` | A file that would be written has uncommitted changes (an untracked file included). |
| `NOT_TRACKED` | A file that would be written is ignored by git. |
| `MANAGER_MISSING` | npm or pnpm was not found on `PATH`, or did not answer `--version` when started by its real path with a `PATH` that holds node alone. |
| `MANAGER_INSIDE_ROOT` | The npm or pnpm on `PATH` is a file of the audited repository or of a git work tree around it, or is only found through a relative `PATH` entry. |
| `MANAGER_COREPACK` | The npm or pnpm on `PATH` is a Corepack shim. |
| `MANAGER_TOO_OLD` | npm or pnpm is below the minimum version, or is a pre-release version (`9.15.5-0`, `10.2.0-rc.1`, `13.0.0-alpha.0`): pre-releases of the package manager are not accepted. |
| `LOCKFILE_FORMAT` | The package manager rewrote the lockfile in another format. |
| `OSV_UNREACHABLE` | A request to OSV.dev failed, or a batch answer had another number of results than queries. |
| `OSV_INCOMPLETE` | The answer of OSV.dev does not cover every package that has to be checked: the dependency check did not read the lockfile, a result continues on another page, or the record of an advisory is not one (another identifier, a member of another type than documented). |
| `FILE_CHANGED` | A file changed while the fix was being prepared. |
| `WRITE_FAILED` | A project file could not be written; the files already written were restored. |

## 4. Checking the change

**Before anything runs: the lockfile as it is.** The original lockfile and
manifests are copied into an empty directory and the dependency part of the
scan runs on them with a fresh OSV.dev query. That answer, not the run
directory, is what the checks below compare with, and where the targets
come from ([section 2](#2-what-is-changed-and-what-is-only-listed)). Every
targeted package version must have been sent to OSV.dev and answered; a
package for which the answer reports no advisory with a patch or minor fix
that the project does not set aside is left alone (`not-confirmed`), and
one it reports as malicious is too.

Then, on the copy the package manager ran on, before anything is written
back. **The checks run on the bytes that are written.** What npm wrote is
first brought into its final form (the members of the project's entries
put back, [above](#what-a-copied-manifest-holds)), that text is written
into the copy and read back from there, and everything below (format,
settings, references, hosts, the OSV.dev query, the size limit) is done
on it. Its SHA-256 is kept (`lockfileSha256` in the result) and compared
again with the text at the moment of writing; a difference stops the
command before the first write (`CHECKED_BYTES`).

1. **The targeted advisories are gone.** The dependency part of the scan
   runs on the changed lockfile with a second fresh OSV.dev query. The
   affected version must be absent from the lockfile, and none of the
   advisories the first query reported for it may be reported for the
   version the package moved to.
2. **Nothing new.** No lockfile entry that the change added or moved may
   have an advisory that the first query did not report for that package,
   and none may be a malicious package: that is looked at first and for the
   entry itself, so a malicious version is rejected also when the lockfile
   already had a malicious version of the same name. (An advisory
   published since the scan for an entry the change did not touch is not
   held against the change.) When the new advisories are ones of the
   version the package reached and each has a fix that is still a patch or
   minor step from the installed version, the package is tried again with
   the highest of those fixes as its target, up to three times
   (`plannedTarget` in the result keeps the first target): an exact
   `follow-redirects` 1.13.1, planned for 1.16.0, needed 1.16.1 and then
   1.16.3. The target never leaves the patch or minor step, and one new
   advisory without such a fix rejects the package at once.
3. **The lockfile stayed honest.** Every added or changed entry is
   downloaded over https from the registry in use: `registry.npmjs.org`, or
   the registry of the npmrc that was allowed. The registry of a scope
   (`@scope:registry`) is accepted for packages of that scope only. Plain
   `http:` is accepted only for a registry that the operator's own
   `--npmrc` file names with `http:`; the repository's `.npmrc` cannot
   allow it, and an entry without a download URL (pnpm records none for a
   registry's default location) does not pass when the registry of its
   name is one the repository named with `http:`. The version a package
   ended at must itself be a patch or minor step from the installed one.
   **Every reference in the lockfile is a registry version.** Registry
   metadata can name a dependency by a path, a link, git or a URL
   (`"file-child": "link:/somewhere"`), and a package manager may write
   that into the lockfile: pnpm 9, 10 and 11 wrote it into `snapshots:`
   and ended with exit code 0. So the lockfile to write is read whole:
   for pnpm the keys of `packages` and `snapshots`, every entry of
   `dependencies` and `optionalDependencies` of a snapshot (a version,
   a version with its peer suffix, `name@version` for an alias, or
   `link:` to a project directory of this lockfile), the names in
   `transitivePeerDependencies`, the importers; for npm every entry key,
   every `resolved`, and the specs in `dependencies`,
   `optionalDependencies` and `peerDependencies` of every entry. One
   reference that is something else rejects the change, ends the attempts
   for the lockfile and writes nothing of it (`non-registry-reference`,
   with the reference). The original lockfile had none (that was refused
   before anything ran). An entry whose version stays and whose
   `integrity` changes rejects the change too (`integrity-changed`): the
   same version with another hash is another package; one whose download
   URL alone changes is listed (`otherChanges.reresolved`).
4. **Only the lockfile changed in the copy.** A new file, a new directory,
   or a manifest that is no longer what was written there rejects the
   attempt. For pnpm the `settings` block of the lockfile must be the one it
   was: pnpm 9 and 10 read `auto-install-peers`,
   `exclude-links-from-lockfile` and the like from `.npmrc`, which is not
   copied, and record them in the lockfile, so a project that sets one
   there gets another block on the copy (`settings-changed`; nothing of that
   lockfile is written. `--use-repo-npmrc` takes those lines, and
   `pnpm-workspace.yaml` settings are copied).
5. **No host but the registry, and no git.** The proxy of this command
   refused no host during the runs for the lockfile
   (`non-registry-host`), and the package manager did not ask for git
   (`git-dependency`). This is recorded while the package manager runs,
   not found out afterwards: the connection was not made, and git was not
   there to start.
6. **Packages the project declares, and that are not targeted, move by a
   small step or not at all.**
   Resolution can move entries nobody asked about: the dependencies of a
   new version, or a declaration by tag (pnpm moved a dependency declared
   as `latest` from 1.1.3 to 1.3.0 in passing). Every such entry is listed
   with the size of its step, classified as the report classifies an
   upgrade (`otherChanges.moves` in the result: `patch`, `minor`, `major`,
   `unknown`, or `added` for an entry of a version or a package the
   lockfile did not have, which replaced nothing; `declared` marks a
   package the project declares itself). What happens with a major step,
   a possibly breaking one (a 0.x minor, a 0.0.x patch, from a
   pre-release) or one whose size cannot be read (a step down) depends on
   whose package it is:

   - *A package the project declares itself* (a name in `dependencies`,
     `devDependencies`, `optionalDependencies` or `peerDependencies` of
     the root or of a workspace, or the package an `npm:` alias there
     names): the project's own code uses it, and nobody asked to change
     it. The change is not written (`untargeted-step`, with the package
     and the two versions). Like every failure that belongs to no single
     package, it makes the packages be tried one at a time, so the one
     whose change brings the step is the one that is left out.
   - *A package only other packages use*: it moves because the new
     version of a package above it asks for it (`body-parser` 1.20.x
     takes `depd` from 1.1.2 to 2.0.0). That is part of the upgrade that
     was asked for and is not refused. It is listed with its size like
     every other entry, and the pull request text and the terminal name
     these again under "Larger steps among transitive packages".

**What counts as checked.** A check that reports nothing is only worth
something if the packages were really asked about. For both queries every
package version that matters (the targeted versions before, every entry the
change added or moved after) must be among the packages that were sent to
OSV.dev and answered completely: a result of its own in a batch answer with
one result per query, no `next_page_token` on it, and the detail of every
advisory it names fetched and read as the record of that advisory.
Otherwise nothing is written and the exit code is 2. This is what happens
when

- OSV.dev cannot be reached, or a request fails (`OSV_UNREACHABLE`);
- a batch answer has fewer or more results than queries, or none
  (`OSV_UNREACHABLE`);
- a result says that it continues on another page (`OSV_INCOMPLETE`; the
  next page is not fetched);
- the dependency check does not read the changed lockfile, for example
  because the change made it larger than the 1 MiB the scan reads
  (`OSV_INCOMPLETE`);
- the record OSV.dev gives for an advisory is not an object with that
  identifier, or a member that is read from it (`aliases`, `affected` with
  its packages, ranges and events, `severity`, `database_specific`,
  `references`, `summary`, `details`) is of another type than OSV.dev
  documents (`OSV_INCOMPLETE`). `scan` reads such a record as before.

A package whose change fails a check is dropped and the rest is tried again
from the original files; when a failure cannot be attributed to one package
(the package manager fails, a new dependency has an advisory), each package
is tried on its own on top of those that passed. At most 12 attempts (24
package-manager runs) are made per lockfile; what was not reached is
`not-attempted`. A failure that fewer packages would not change ends the
attempts for the lockfile at once: a run that hit the time limit
(`timed-out`) and a changed `settings` block (`settings-changed`).

**The project's own tests** are what shows that an upgrade did not break
anything, and `fix` does not run them: that needs a full install (install
scripts) and executes the repository's code. They run where they always
run, in the project's CI on the pull request. The result and the pull
request say it in these words: "Advisories were re-checked by code-audit;
the tests of the project were not run by code-audit." There is no
`--verify-cmd`.

## 5. Results

| Status | Meaning | Exit code |
|---|---|---|
| `changed` | Moved and checked. `how` is `lockfile` (inside the declared ranges), `manifest` (a declared range was raised) or `override`. `resolved` holds the version the lockfile has now. | 0 |
| `still-affected` | After the release step the package is at an affected version: another dependency holds it. | 1 |
| `rejected` | A check failed, or the package was not confirmed. | 1 |
| `conflict` | The package manager failed or ran out of time; the last lines of its output are kept, bounded, with control characters removed and secrets masked. | 1 |
| `not-attempted` | The limit on runs was reached first. | 1 |

Partial results are written: the packages that passed are changed, the
others are reported.

### `failure` values

Every targeted package that was not changed has a `failure`:

| Value | Status | Meaning |
|---|---|---|
| `still-affected` | `still-affected` | After resolution the package is still at an affected version: another dependency holds it there. |
| `still-affected-override` | `still-affected` | The same, even with the override that `--allow-overrides` permitted. |
| `still-affected-declaration` | `still-affected` | After resolution the package is still at an affected version, and the project's own declaration holds it there: an `npm:` alias that names the version, or a `catalog:` entry. Change the declaration. |
| `not-confirmed` | `rejected` | The OSV.dev query of the original lockfile reports, for the installed version, no advisory that a patch or minor upgrade fixes and that the project's ignore file or VEX statements do not set aside. Scan again. |
| `new-advisory` | `rejected` | The change would bring an advisory the lockfile did not have before (`failurePackage`, `failureAdvisory` name it). |
| `malicious-package` | `rejected` | An advisory marks the package, or a package the change would bring, as malicious. |
| `larger-step` | `rejected` | Resolution moved the package by more than a patch or minor step. |
| `foreign-registry` | `rejected` | The change would add an entry that is not downloaded from the registry in use. |
| `non-registry-host` | `rejected` | The package manager asked for a host that is no registry in use (`failurePackage` has `host:port`; registry metadata named a dependency by a URL, or a setting named another host). The connection was refused, the attempts for the lockfile ended, and nothing of it was written. |
| `non-registry-reference` | `rejected` | Registry metadata names a dependency that is not a registry version (a path, a link, git, a URL), and the package manager refused it (npm 11 `EALLOW...`, pnpm `ERR_PNPM_EXOTIC_SUBDEP`) or wrote it into the lockfile (`failurePackage` names it). The attempts for the lockfile ended and nothing of it was written. |
| `registry-unreachable` | `conflict` | The registry in use, or the operator's upstream proxy on the way to it, could not be reached (`failurePackage` has `host:port`). The attempts for the lockfile ended. |
| `integrity-changed` | `rejected` | The package manager wrote another integrity hash for a package version the lockfile already had (`failurePackage` has `name@version`). |
| `git-dependency` | `rejected` | Resolution needs git (registry metadata names a dependency by a git URL). The package manager has no git, and none was started. |
| `untargeted-step` | `rejected` | The change would move a package that the project declares itself and that is not targeted by a major step, a possibly breaking one, or one whose size cannot be read (`failurePackage` names the package and the two versions). |
| `unexpected-change` | `rejected` | The package manager changed a file other than the lockfile. |
| `manifest-edit` | `rejected` | The manifest could not be edited safely: a package.json, or a `pnpm-workspace.yaml` whose `overrides` cannot be extended by adding lines. |
| `breaks-another` | `rejected` | With this package changed, another targeted package no longer passes its checks. |
| `settings-changed` | `rejected` | pnpm wrote another `settings` block into the lockfile than it had. |
| `resolution-failed` | `conflict` | The package manager failed. |
| `timed-out` | `conflict` | The package manager did not finish within the time limit; no further attempt was made for this lockfile. |
| `run-limit` | `not-attempted` | The limit on package-manager runs was reached before this package was tried. |

### Writing back

Only after every check passed: each file is replaced through a temporary
file and a rename, and keeps the read, write and execute bits it had
(never a setuid, setgid or sticky bit). A file that
changed since it was read stops everything before the first write; if a
write fails, the files already written are put back. Then two files go into
the run directory:

- `fix-result.json` (schemaVersion 1): the options, per lockfile the
  package manager with its version, the commands run, every targeted
  package with its status, the files written, the overrides added, the
  other entries that changed, each with the size of its step
  (`otherChanges.moves`), and the hosts that were refused, when there were
  any (`refusedHosts`); what was listed and not touched; the lockfiles the
  scan did not read; the six checks; the sentence about the tests;
  `options.upstreamProxy` (`none`, `environment` or `operator-npmrc`). `target`, `closes` and `leavesOpen` of a package are what the
  OSV.dev query of that invocation gave for the installed version (every
  advisory it reports, except those the project sets aside),
  `plannedTarget` is the version of the plan when it was another one,
  `reportedSinceScan` lists the advisories among them that the run does not
  have for that package version, and `setAside` the advisories of the
  installed version that the project's ignore file or VEX statements set
  aside.
- `fix-pr.md`: the text for a pull request. Fixed phrases, package names,
  versions, advisory identifiers and severities only; advisory summaries
  and anything else written by third parties are left out. Every value
  that comes from the repository, an advisory or a registry (file paths,
  package names, versions, advisory identifiers, registry hosts, the run
  id) is a code span whose delimiter is longer than any run of backticks
  in the value. Inside a code span GitHub makes nothing of the text: an
  `@name` mentions nobody, a URL or a `www.` name is no link, `#123` and
  `owner/repo#3` reference nothing. (In a table cell a `|` of a value is
  written `\|`; in a value that also has a backslash it is shown as `¦`,
  because a code span cannot escape there.) Zero-width and bidirectional
  control characters (U+200B to U+200F, U+202A to U+202E, U+2060 to U+2069,
  U+061C, U+FEFF) are written as `<U+200B>`, here and in what `fix` prints
  on the terminal, so that a name cannot look like another one. Sections:
  Changed (with the advisories that stay open, those reported since
  the scan, and those the project set aside, with the sentence that they
  shaped the target), Overrides added (only when there are any), Targeted and not
  changed, Listed by the scan and not touched, Lockfiles the scan did not
  read (only when there are any), Checks, What ran (package manager,
  version, command line, number of runs, registry hosts, every entry of a
  package that was not targeted with the size of its step, hosts that were
  refused, how the package manager was confined, which registry
  configuration was allowed, whether overrides were allowed).
  The text is at most 60000 bytes (GitHub takes 65536 characters as the
  description of a pull request): each table and list is cut after a
  number of rows that makes the whole fit (150, then fewer), with the line
  "and N more, see fix-result.json", and a last guard drops whole lines
  from the end, so a table row or a code span is never cut in two.
  `fix-result.json` is always complete.

**A second `fix --apply` on the same run.** When the first one wrote
nothing to the project (everything failed, or nothing was targeted), the
command runs again and replaces both result files. When the first one wrote
at least one file, a second one is refused (`ALREADY_APPLIED`) and both
result files stay as they are: the project is no longer the one the run
describes. Scan again and fix the new run. The plan (without `--apply`) can
still be printed; it lists the packages that were changed as
`not-in-lockfile`.

## 6. The pull request

`code-audit fix` does not talk to git or to GitHub, and the official Action
(`action.yml`) does not either: it has no input for this and needs no write
permission. Opening the pull request is an example workflow,
[examples/ci/github-fix-dependencies.yml](../examples/ci/github-fix-dependencies.yml),
that users copy:

- **Triggers:** `schedule` and `workflow_dispatch` only. Never a pull
  request event (`fix --apply` refuses those anyway).
- **The default branch only.** Started by hand from another branch or a
  tag, the job would scan that ref and open a pull request of the whole
  branch against the default branch. Its first step compares `GITHUB_REF`
  with the default branch and fails with a message when they differ.
- **One job of its own**, with `contents: write` and `pull-requests:
  write`; the workflow's default and the project's scan workflow stay at
  `contents: read`. The checkout does not keep its credentials
  (`persist-credentials: false`), and the steps that run the scan and
  `fix --apply` have no token in their environment.
- **One pull request per run** for everything that passed, on the fixed
  branch `code-audit/fix-dependencies`, which the next run updates
  (`git push --force-with-lease`, `gh pr edit`) instead of opening a
  second one. Not one per advisory: one upgrade of a package closes
  several advisories, and parallel pull requests that edit the same
  lockfile conflict with each other.
- **The token** reaches `git` and `gh` through the environment (`GH_TOKEN`)
  of the last step only, and the credential helper `gh auth setup-git`
  configures. It is never an argument, never written to a file, and never
  in the environment of the step that runs `code-audit fix`. That step
  commits exactly the files `fix-result.json` names, with
  `GIT_LITERAL_PATHSPECS=1` so that git takes each name as a path and never
  as a pathspec pattern.
- The repository setting "Allow GitHub Actions to create and approve pull
  requests" has to be on when the workflow's own token is used.
- A pull request opened with the workflow's own `GITHUB_TOKEN` **does not
  start the project's workflows**, so the tests that section 4 relies on
  would not run. Recommended: a GitHub App token or a fine-grained personal
  access token (contents and pull requests, this repository only) stored as
  a secret. `GITHUB_TOKEN` is the fallback; then a maintainer closes and
  reopens the pull request to start the checks.

For GitLab and others the same two files are the interface: commit the
files `fix-result.json` lists and use `fix-pr.md` as the description.

## 7. What it does not do, and known limits

- It does not edit source code. An upgrade that needs code changes is
  outside it, which is why major upgrades are only listed.
- It does not run the project's tests, does not merge, and does not approve
  its own pull request.
- It does not remove malicious packages. Removing one is the easy part;
  finding out what it did is not something a tool should mark as done.
- npm and pnpm only: no Yarn, Bun, Python, Rust, Go or Maven; no git, tarball
  or path dependencies anywhere in the lockfile or the manifests; no pnpm
  `patchedDependencies` and no pnpmfile; no private registry unless the
  operator supplies the configuration; no registry over plain http unless
  the operator's file names it so; not on Windows.
- A lockfile larger than 1 MiB is not read by the scan, so nothing is
  planned for it (the plan says so), and a change that makes a lockfile
  larger than that is not written, because it could not be checked.
- A lockfile that git ignores is not changed.
- An OSV.dev result that continues on another page (`next_page_token`) is
  not followed. `fix --apply` counts such a package as not checked and
  writes nothing. `scan` reads the first page as before and does not say
  that there was more; a batch answer with another number of results than
  queries marks the scan's dependency check as degraded.
- It does not upgrade the direct dependency that brings in a transitive
  package (way 2 above).
- A range form it does not read (`>=1 <3`, `1.x`, a tag) is never edited.
  Pre-release versions are never a target.
- "Fixed version" is what OSV.dev records. A record can be wrong or
  missing; a fixed version can be unpublished, which shows as `conflict`.
- A lockfile-only update does not prove the project installs or builds
  with the new version.
- An override that was once necessary stays until someone removes it. `fix`
  does not report overrides that are no longer needed.
- The plan cannot say in advance whether a transitive package can be
  refreshed within its ranges; only the result can.
- An override is added to `pnpm-workspace.yaml` only where lines can be
  added to the text (above); otherwise the package is reported
  `manifest-edit`.
- A patch or minor upgrade can move a package that only other packages
  use by a major step (`body-parser` 1.19.0 to 1.20.x takes `depd` from
  1.1.2 to 2.0.0). That is written, and listed. A project whose code
  uses such a package without declaring it is not protected by the
  `untargeted-step` rule, which reads the manifests.
- A registry on a host that is a git host for npm and pnpm (`gitlab.com`,
  `github.com`, `bitbucket.org`, `git.sr.ht`) is not used
  (`REGISTRY_HOST`); the GitLab package registry of gitlab.com is such a
  one. A limit of this experimental version.
- A dependency that only the registry's metadata names by git or by a URL
  cannot be resolved: the packages are reported `git-dependency` or
  `non-registry-host`, and for a foreign host nothing of the lockfile is
  written. Projects that depend on such packages are outside this command.
- With a `package.json` or a `node_modules` in the home directory, the copy
  is not made under the user's cache directory. On macOS the temporary
  directory of the user (`/var/folders/...`) is then used; on Linux
  `$XDG_RUNTIME_DIR` or `/run/user/<uid>`, and where there is none (a
  container), `--apply` stops with `SCRATCH_DIR` until
  `CODE_AUDIT_FIX_TMPDIR` names a directory.
- A package manager that is started through a launcher which needs other
  programs (the shim of a version manager) does not answer with a `PATH`
  that holds node alone; put npm or pnpm itself on `PATH`.
- The entry of the project in `package-lock.json` keeps the members the
  original lockfile has (`license`, `bin`, `engines`, ...). A lockfile
  that was out of date about them stays out of date about them.
- Settings of `pnpm-workspace.yaml` and of the `pnpm` field outside the
  copied list do not take part in resolution on the copy. A project whose
  resolution depends on one of them can get a lockfile that differs in
  more than the targeted packages; the pull request names the other
  entries that changed.
- The uncommitted-changes check compares file content with `HEAD` without
  line-ending conversion: with `core.autocrlf` a clean file can count as
  changed.
- Run directories are not integrity-protected (see
  [security-model.md](security-model.md#run-files-and-verify-fix)): whoever
  can write the run directory can change the plan, that is which package
  versions `--apply` looks at. Names and versions are validated before use
  for that reason, and nothing else is taken from the run: which
  advisories an installed version has, which version fixes them, what a
  change closes and leaves open, what the lockfile had before and what it
  has after all come from OSV.dev queries made by the `--apply` invocation
  itself, and what is set aside comes from the project's own files. A
  forged run, like one that is simply older than the advisories, can make
  `--apply` skip a package version, or look at one that then has nothing
  to fix (`not-confirmed`). It can also make the result call an advisory
  "reported since the scan" that the scan did have, or not call one so
  that it did not have: that label compares with the run. It cannot choose
  the version a package is moved to, cannot limit the advisories that
  version is chosen from or that are listed as left open, and cannot make
  a new advisory or a malicious package count as known.
- The repository, for the lookup of programs, includes every directory
  above the root with a `.git` entry. When such a directory is the
  operator's home directory (dotfiles kept in git there), the npm, pnpm
  and git installed below it are left out, and `--apply` stops
  (`MANAGER_INSIDE_ROOT`) until one outside is on `PATH`.
- A spec that is not on the list of accepted ones refuses the lockfile
  also where a registry would answer it (`jsr:`, a tag that starts with a
  digit, a range node-semver reads and the list does not).
- The working directory (`code-audit-fix-XXXXXX` in the directory chosen
  [above](#where-the-copy-is-made): the copies, the directory that is the
  child's `PATH`, the temporary `HOME` with a copy of `--npmrc`, mode 0600
  in a directory of mode 0700) is removed when the command ends, also on
  SIGINT, SIGTERM and SIGHUP. A SIGKILL cannot be handled; the next
  `fix --apply` that works in the same directory removes what such a run
  left there, by the rules of the sweep of `scan` and two more: the name
  is exactly `code-audit-fix-` and six letters or digits (what `mkdtemp`
  adds), and the directory holds the marker file the command writes when
  it creates one (`.code-audit-fix`, a regular file of the current user
  with the text the tool writes). So: that name, that marker, owned by the
  current user, mode 0700, not a symbolic link, not modified for more than
  an hour (a running fix removes and creates an entry of its directory
  for every attempt, which is two package-manager runs of at most five
  minutes each). It says so in a notice. A directory someone else named
  `code-audit-fix-my-data` is not touched.
- GitHub's Dependabot security updates and Renovate do much of this for
  repositories hosted where they run. What this adds: the fix follows the
  same data, thresholds and ignore/VEX decisions as the scan; it runs
  anywhere the CLI runs (GitLab, a local checkout, a mirror with its own
  registry); it never runs install scripts; and the result is checked
  against the scan it came from.

## Residual risks

What the command relies on, and what it therefore does not protect
against. It is experimental for these reasons.

- **Resolution trusts the registry host and its metadata.** Which versions
  exist, what each depends on, and the integrity hash a lockfile entry
  gets come from the registry in use, over a connection the package
  manager verifies. A registry that answers falsely, or a package whose
  maintainers publish a harmful patch release that no advisory names yet,
  is not detected: the checks ask OSV.dev, and OSV.dev knows what has been
  reported. Nothing is installed or executed by this command, so the
  effect is a lockfile that names such a version, in a pull request that
  the project's own review and CI see.
- **The confinement of the child is by its configuration, not by the
  operating system.** No git and no ssh on `PATH`, and a proxy that
  connects to the registry hosts alone, stop what npm and pnpm do when
  metadata names a git or URL dependency (tested with the versions
  above). A package manager that started a program by an absolute path,
  or opened a socket without asking its proxy settings, would not be
  stopped. No such path is known in the supported versions for a
  lockfile-only resolution with scripts off.
- **Entries that are not targeted are checked, not chosen.** They are
  asked of OSV.dev and must come from the registry host in use, and a
  package the project declares itself must not move by a major or
  possibly breaking step. Within that, which version a dependency of a
  new version resolves to is the package manager's decision: a
  transitive package can move by a major step when the new version of a
  package above it asks for that. Such steps are listed in the result
  and named in the pull request text, not refused, and whether the
  packages above cope with them is what the project's tests show.
- **Ignore entries and VEX statements of the project shape the targets.**
  An advisory the project sets aside is not counted when a target is
  chosen. Whoever can write `.code-audit-ignore`, `vex.json` or
  `.vex/*.json` on the branch that is fixed can therefore lower a target
  or keep a package from being changed. The result, the pull request text
  and the terminal name what was set aside.
- **Registry metadata can make the package manager read a path.** A
  dependency that metadata names as `file:<path>` or `link:<path>` makes
  a package manager without a switch against it read
  `<path>/package.json` or the tarball at `<path>` on the operator's
  machine, outside the copy, while it resolves. The file is read by the
  package manager. Nothing of it is kept, printed or written by this
  command: the output of a run that deals with such a reference, or that
  reports a file it could not parse, is not kept at all (the error of npm
  and pnpm quotes the first lines of the file), and every other kept line
  that holds an absolute path outside the copy is dropped. Names and
  versions from the file may go to the registry in the requests the
  package manager makes. npm 11 refuses such a dependency before it
  reads (`allow-file`, `allow-directory`; observed: no read). npm 9.0.0
  and pnpm 9.15.5, 10.2.0, 10.34.10 and 11.21.0 were observed to read
  `<path>/package.json` and to open `<path>` as a tarball. In every case
  nothing of it is written: the lockfile is rejected (`non-registry-reference`). The
  registry that would do this is the one in use, which is trusted (first
  point); with `--use-repo-npmrc` it is one the repository chose.
- **`--use-repo-npmrc` hands the choice of the registry to the
  repository.** With it, the points above apply to a registry the
  repository names: it is trusted for the metadata it serves and for
  everything the package manager does with that metadata on the
  operator's machine, and the credential lines of the file are sent to
  it. A registry the repository names by an address or a name that is
  not public by its spelling (this machine, a private or link-local
  address, a single-label name) is refused (`REGISTRY_HOST`); a public
  host name is accepted whatever it resolves to, so with this option the
  repository can name any public host name for the proxy of the command
  to connect to.
- **The project's tests are not run.** That an upgrade is a patch or minor
  step by its version number does not make it compatible. The tests run
  in the project's CI on the pull request, and with the workflow's own
  `GITHUB_TOKEN` not even there until someone reopens it
  ([section 6](#6-the-pull-request)).
- **The run directory is not integrity-protected** (above): it selects the
  package versions that are looked at, and nothing more.
- **The operator's machine is trusted**: its `PATH` outside the
  repository, its node, its system-wide npmrc (whose proxy settings the
  environment of the child overrides, and whose registry settings apply),
  its home directory.

## The decisions, as taken

1. **Shape:** `code-audit fix <run>` plans; `--apply` runs the package
   manager on a copy outside the repository; refused for `--untrusted` runs
   and on pull request events. As proposed.
2. **MCP:** no tool. As proposed (the read-only plan tool was not added).
3. **Overrides:** off by default, `--allow-overrides` for patch and minor
   distances, listed under their own heading. As proposed, except that a
   later `fix` does not report overrides that are no longer needed.
4. **First version:** npm and pnpm, patch and minor only, a 0.x minor step
   counted as major, malicious packages listed and never upgraded. As
   proposed.
5. **No `--verify-cmd`;** the project's tests run in the project's CI. As
   proposed.
6. **One grouped pull request per run** on a fixed branch. As proposed.
7. **Token:** a GitHub App or fine-grained token is the recommended setup,
   `GITHUB_TOKEN` the fallback with its limitation stated.
8. **Pull request creation** is an example workflow only; the official
   Action is unchanged and has no write permission.
9. **Partial results** are written.
10. **Names:** `fix`, `--apply`, `--allow-overrides`, `--npmrc`,
    `--use-repo-npmrc`, `fix-result.json`, `fix-pr.md`,
    `code-audit/fix-dependencies`. As proposed.

## What differs from the proposal

| Proposal | Built | Why |
|---|---|---|
| `npm install <name>@<version>`, `npm update <name>`, `pnpm update <name>` | One fixed command per package manager, run twice (pin, release); names and versions go into the copied manifests | No package name or version is an argument, so none can be read as an option. At least the target is reached, inside the declared ranges, instead of "the newest the range allows" for everything. The manifest is not rewritten by the package manager (npm sorts dependency keys and replaces the operator of a range). |
| Transitive: refresh, then upgrade the parent, then an override | Refresh, and an override with `--allow-overrides`; no parent upgrade | Decided for this version. Choosing the parent version needs the registry's metadata of every parent release, which is a resolver of its own. |
| `NPM_TOKEN` passed on when `--npmrc` needs it | No environment variable is passed on, ever | "No token reaches the package manager" has no exception this way; the operator's file holds the credential. |
| Check 2 also compares license findings and typosquat names of added packages | Not done | Advisories and malicious packages are checked; the other two are left to the scan of the pull request. |
| The whole `pnpm-workspace.yaml` is copied | A fixed list of its keys | Since pnpm 10 that file can hold what `.npmrc` held (`pnpmfile`, `configDependencies`, ...): copying it whole would bring repository configuration back in. |
| `--apply` refused with `--offline` | There is no `--offline` for `fix` | A run scanned offline has no dependency findings, so nothing is planned; `--apply` always needs OSV.dev and stops when it cannot be reached. |
| The target is the "same major" version of the report | The highest per-advisory fix that is a patch or minor step, raised up to three times while the version reached has an advisory of its own | For 0.x packages the report's same-major version can be a possibly breaking step; and a real case during the build (lodash 4.18.0, affected by an advisory fixed in 4.18.1) showed that stopping at the first target rejects a fix that is one patch away. |
| A pull request job inside the Action (`fix: true`) or an example | Example workflow | Decision 8. |
| `fix-result.json` holds "the parent that holds it" for `still-affected` | Not recorded | pnpm's lockfile does not give it without walking the snapshots; left out for both. |
| | Refused on Windows | npm and pnpm are `.cmd` scripts there; starting them needs a shell. |
| The checks compare the changed lockfile with the findings of the run | `--apply` queries OSV.dev for the original lockfile itself and compares with that; the targets come from that answer too | The run directory is not integrity-protected, and its digest does not cover `aliases` or `fixedVersion`: an identifier added there made a new advisory count as known. |
| "OSV.dev cannot be reached" is the only way a check is not made | An answer that is cut short, empty or paged, and a changed lockfile the dependency check does not read, count as not checked too | A check that asked about nothing reports nothing. |
| The range to raise is taken from the lockfile's record of the declaration | Range and section are read from the `package.json` that is edited; a disagreement refuses the lockfile | A range other than exact, `^` and `~` in `package.json` was overwritten when the lockfile recorded another one. |
| The package manager found on `PATH` | The package manager and git found on `PATH` outside the root and every directory above it with a `.git` entry, decided on native real paths and on device and inode | Under `npm exec` the repository's `node_modules/.bin` is first on `PATH`; with the root a subdirectory, `<top>/node_modules/.bin/git` was started before the top level was known; on a case-insensitive volume another spelling of the directory passed. |
| pnpm: `.pnpmfile.cjs` is not copied and ignored | A project with a pnpmfile is refused; a changed `settings` block is not written | The rewritten lockfile lost `pnpmfileChecksum` and failed `pnpm install --frozen-lockfile`. |
| Refused for git, tarball and path dependencies in the lockfile | Also when only a manifest or `pnpm-workspace.yaml` names one; and a spec is accepted from a list (range, tag, `npm:`, `workspace:`, `catalog:`) instead of refused from one | The package manager reads the manifests: a git dependency added to `package.json` alone was cloned in every attempt. A list of refused forms missed `git@host:path`, `sourcehut:`, `~/x`, `jsr:`, absolute paths and tarball names, which made npm 11 or pnpm 11 start git, contact other hosts or read paths. |
| Workspace patterns are copied with the manifests | The copy names the workspace directories of the lockfile; absolute and `..` patterns are refused | An absolute pattern made pnpm load `package.json` files from the real checkout, which nothing had checked. |
| `--use-repo-npmrc` keeps the registry lines of the file | The settings are parsed and written anew, with a list of keys and of values each may have | npm ends a line at a lone carriage return: a kept line carried a second setting (`git=<program>`). A value with `${VAR}` would take the operator's proxy variables to a registry of the repository's choice. |
| The target is computed from the advisories of the run | From every advisory OSV.dev reports for the installed version at `--apply`, except what the project sets aside; the ones the run does not have are named | A run that left advisories out (forged, or older) moved lodash to a version with four advisories still open, and the pull request text said none stayed open. |
| `fix-pr.md` values escaped as in the Markdown report | Every value is a code span | Escaped text still mentions users, links URLs and references issues on GitHub. |
| Running `--apply` again overwrites the result files | Refused once the first one wrote to the project | The project is no longer the one the run describes, and the result of the first run would be replaced by an empty one. |
| A timed-out run is one failure among others | It ends the attempts for the lockfile | Retrying each package would wait for the time limit up to 24 times. |
| The child gets the operator's `PATH` (without the repository) and proxy variables | A `PATH` of one directory with a link to node; a proxy of the command on 127.0.0.1 as the only proxy, which connects to the registry hosts in use (through the operator's upstream proxy when there is one) | A registry version that the lockfile did not hold yet (`eth-sig-util@1.4.2`) depends on a git URL in its metadata: npm and pnpm ran `git ls-remote` and connected to `github.com`. No check of the project's files can see that, and a check after the run is too late. |
| `scripts`, `packageManager` and `devEngines` are removed from the copied manifests | A copied manifest holds a list of members; `engines` is not among them. npm's entries of the project in the lockfile get the members back that the original had | `engines.runtime` with `onFail: download` made pnpm contact `nodejs.org`. A list of what is removed misses the next such member. |
| The copy is made under the system temporary directory | In a directory nobody else can write above, outside the repository, with no package-manager file above it; npm with `--prefix=.`, pnpm with a workspace file in the copy | `/tmp/package.json` with `workspaces` and `/tmp/.npmrc` with `git=` took npm over, `/tmp/pnpm-workspace.yaml` pnpm; a `TMPDIR` inside the checkout put the copy into the repository. |
| `--npmrc` is copied as it is; `--use-repo-npmrc` keeps `strict-ssl` | The proxy lines of the operator's file are acted on by the command and not copied; `strict-ssl` is not taken from a repository; a registry a repository names with `http:` is not reached | A `proxy=` or `noproxy=` line would lead around the proxy of the command (pnpm 11 reads `https-proxy` of an npmrc before the environment). A repository must not switch off TLS verification. |
| `.code-audit-ignore` is read as the scan always read it | Read as a regular file of at most 1 MiB, never through a symbolic link; a YAML error is reported by its position. This changes `scan` too | A link to a file outside the repository was read, and the parse error printed its lines. |
| An override is added to `pnpm-workspace.yaml` through a YAML library | Lines are added to the text, or no edit is made (`manifest-edit`) | The library rewrote line endings, spacing, folded strings and numbers of the whole file, and threw on `overrides:` without a value. |
| Other entries that change are reported as a count with names | Each is listed with the size of its step, and for a package the project declares itself a major or possibly breaking step of a package that is not targeted is not written (`untargeted-step`) | pnpm moved a dependency declared by tag from 1.1.3 to 1.3.0 as an "other change". |
| A stale working directory is recognised by its name pattern | By the exact name `mkdtemp` gives and a marker file the command writes | `code-audit-fix-my-data` of the same user would have been removed. |
| Minimum versions npm 9.0.0 and pnpm 9.0.0 | pnpm 9.15.5, and 10.2.0 in the 10 line | Older pnpm asks a git host directly, without its proxy, when registry metadata names a hosted git dependency: seen at the level of connections for 9.0.0 to 9.15.4, 10.0.0 and 10.1.0. |
| The lockfile check reads the entries of `packages` | Every reference: pnpm `snapshots` too, npm dependency specs and entry keys; npm and pnpm are told to refuse such dependencies where they can (`allow-*`, `block-exotic-subdeps`) | Metadata with `link:<path>` made pnpm write `file-child: link:../../../outside/...` into `snapshots:` with exit code 0, and npm 10 and 11 were reported as "another format". |
| Any registry host the operator or the repository names | Not one on a git host of npm and pnpm (`REGISTRY_HOST`) | On gitlab.com the registry and repository archives are the same host: a `gitlab:user/repo` dependency in metadata would be fetched through the allowed tunnel. |
| The checks read the lockfile the package manager wrote | They read the text that is written back, in the copy, and its hash is compared again when it is written | The written text is the restored one (`license`, `bin`, ... of the project's entry), which was not what had been checked. |
| A proxy that is not there shows as a failed resolution after minutes | The way to the registry is tried once (`PROXY`), and a registry that cannot be reached ends the attempts (`registry-unreachable`) | `HTTPS_PROXY=http://127.0.0.1:9` ran for many minutes without a code. |
| The last lines of the package manager's output are kept, bounded and with secrets masked | No output is kept of a run that deals with a `file:` or `link:` reference or reports a parse error, nor for `non-registry-reference`, `git-dependency` and `non-registry-host`; every other kept line with an absolute path outside the copy is dropped | npm 9 and 10 and pnpm quote the first line of a file that registry metadata named by a path in their parse error; it reached fix-result.json and the terminal. |
| `--use-repo-npmrc` takes any registry host | Not one on this machine, at a private or link-local address or with a single-label name | The proxy of the command would connect to an internal host and port of the repository's choice. |
