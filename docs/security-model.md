# Security model

code-audit reads source code that may have been written by someone who wants
the audit to come out clean, or who wants to attack the person or agent
running it. This document states what the tool assumes, what it guarantees,
what it does not, and how to report a vulnerability in the tool itself.

## Threat model

**The audited repository is untrusted input.** That covers every file in it:
source, comments, file and directory names, lockfiles and manifests,
configuration files, earlier reports, a `.audit/` directory, a
`.code-audit-ignore`, a `.code-audit-baseline.json`, host adapter files, and
symbolic links.

An attacker who controls the repository may try to:

1. **Hide findings**: lower the result, suppress candidates or keep files
   away from the scan, so that a vulnerable change passes review or CI.
2. **Steer the reviewer**: plant instructions for the reviewing agent
   (prompt injection) in code, comments, file names or package metadata, or
   forge parts of the report.
3. **Abuse the tool's file access**: make it read files outside the audit
   root, or write outside the run directory, through paths, symbolic links or
   forged run files; or make the reviewing agent point the tool at another
   directory of the machine (`~/.aws`, another project).
4. **Leak secrets**: get credentials that the scan found copied in clear text
   into reports, CI logs or the agent's context.
5. **Exhaust the scan**: pathological input for the pattern engine or the
   parsers.
6. **Run code**: get a program of its choice executed by a tool the scan
   calls (git, through `.git/config` and `.gitattributes`).

**Arguments of MCP tools are untrusted too.** They are chosen by a model that
has read the repository, so anything an argument can express, a prompt
injection can ask for. The MCP server gives its arguments less room than the
command line gives a person: see "MCP base directory" below.

**Trusted:** the person or CI job that starts the tool and its command line;
the code-audit installation (code, bundled rules); the machine, Node.js and
the file system; the optional external scanners found on `PATH` and their
own behaviour; OSV.dev responses (used as advisory data only). Maven
Central is trusted for one thing: the POMs it serves for a parent or BOM
coordinate decide which version of a dependency is looked up. Their text is
parsed with the same limits as a pom of the audited tree, and a wrong POM
can change a version, not run anything.

**Not a sandbox.** code-audit runs with the privileges of the user who starts
it. It is a reader with a strict idea of where it may read and write, not an
isolation boundary. When you run an agent host on an untrusted repository,
the host's own permission model decides what the agent may do besides
calling the audit tools.

## What the tool guarantees

These hold for the built-in engines, the CLI and the MCP server, with or
without `--untrusted`. Each is covered by tests in `packages/core/test`
(`trust`, `runtrust`, `untrusted`, `path`, `seams`, `review2`,
`since-hardening`, `redos`, `credential-files`, `dismissed`) and
`packages/mcp/test` (`base`).

- **No execution.** Repository code is never executed, imported or
  evaluated; dependencies are never installed; build files and package
  scripts are never run. Files are read as text.
  The one command that starts a package manager and writes to the project
  is `code-audit fix --apply`; what it runs and how that is contained is in
  [its own section](#changing-the-project-code-audit-fix). No other command,
  and no MCP tool, does either.
- **git runs nothing from the repository.** `--since` and `--history` are
  the only features that start git (`--history` is described in
  [its own section](#git-history-scan---history)), and `.git/` is part of the
  untrusted repository. For `--since`, git is
  never asked to read, hash or convert a working-tree file - that is where
  it runs the `filter.<name>.clean` / `smudge` / `process` programs,
  `textconv` and external diff drivers that `.gitattributes` and
  `.git/config` name, and filters cannot be disabled by a wildcard. Only
  three commands are run: `git rev-parse`, `git ls-tree -r -z --full-tree
  <ref>` (the object database) and `git ls-files -z` with `--cached` or
  `--others --exclude-standard` (the index and a directory listing). The
  blob id of every working file is computed by code-audit itself
  (`sha1`/`sha256` of `"blob <size>\0"` + bytes) and compared with the tree.
  Every invocation also overrides `core.fsmonitor`, `core.hooksPath`,
  `core.pager`, `diff.external`, `core.attributesFile`, `protocol.allow`
  and - because `protocol.<name>.allow` takes precedence over
  `protocol.allow` and the repository can set it - `protocol.<name>.allow`
  for `ext`, `file`, `fd`, `ssh`, `git`, `http` and `https`, plus
  `core.useReplaceRefs=false`; and runs with `GIT_CONFIG_NOSYSTEM=1`,
  `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ATTR_NOSYSTEM=1`,
  `GIT_NO_LAZY_FETCH=1` (a partial clone never fetches a missing tree or
  blob from its promisor remote; git 2.44 and later, older git is held by
  the protocol overrides), `GIT_NO_REPLACE_OBJECTS=1` and
  `GIT_GRAFT_FILE=/dev/null` (`refs/replace/` and `info/grafts` cannot swap
  the object behind an id), and a minimal environment. Tests plant a marker program in each of `filter.*.clean`,
  `process`, `smudge`, `textconv`, `diff.external`, `core.fsmonitor`,
  `core.sshCommand`, an alias, `core.hooksPath`, `uploadpack`, pager, editor
  and credential-helper settings, and `include` / `includeIf` files; none is
  run. Consequences, by design: a file that differs from the ref only by
  line-ending conversion or by a filter counts as changed (more files in
  scope, never fewer); every file of a submodule or nested repository is in
  scope (a warning names it); and because the user and system git
  configuration is not read, a `safe.directory` entry there does not apply
  - in a repository owned by another user, `--since` fails with git's
  ownership message instead of scanning.
  `--diff-lines` (with `--since`) adds one more command, allowed in exactly
  one form: `git cat-file blob <oid>`, with the full object id that
  `ls-tree` listed for a file of the ref. It prints the object as stored -
  without `--textconv` or `--filters` git runs no textconv, filter or EOL
  conversion - under the same hardening as every other call (no lazy
  fetch, every transport refused, no replace refs or grafts). The working
  file is read by code-audit, and the line diff (Myers, `lineDiff.ts`) is
  computed in-process on lines split at `\n` (`\r\n` is the same as `\n`).
  The engines do not number lines the same way when other line breaks are
  present: the regex engine also ends a line at a lone `\r`, the YAML engine
  counts `\n` only, and external engines such as Opengrep or Semgrep number
  lines themselves. So a file whose old or new text contains a lone `\r`,
  U+2028, U+2029, U+0085, `\v` or `\f` counts as changed in full
  (`ambiguous-line-breaks` in the warning) instead of risking a finding on
  a line the diff thinks is unchanged. A file over 20,000 lines, over 16 MiB, with more than
  5,000 changed lines, or that cannot be read counts as changed in full; the
  new lines next to a pure deletion count as changed. The marker tests
  above are repeated for `--diff-lines` (filters, textconv, fsmonitor,
  external diff, an alias for `cat-file`, a blob:none partial clone whose
  promisor remote is an `ext::` program with the blob deleted, and a
  tree:0 partial clone with `protocol.ext.allow=always` in `.git/config`
  for both `--since` and `--diff-lines`), plus a `git replace` of the old
  blob.
- **No LLM.** No model is called by the scan, the CLI or the MCP server.
- **Maven dependency lists.** A `dependency-tree.json` or `lockfile.json`
  next to a `pom.xml` is read as its resolved dependencies
  ([maven.md](maven.md)). It is data of the audited repository, like a
  lockfile: nothing in it is executed, Maven is never run, and no request
  is made for it beyond the OSV.dev lookup of the coordinates it names. A
  repository can commit a list that leaves artifacts out; only its direct
  dependencies are compared with the pom, and a list that does not match
  is reported and leaves the run incomplete.
- **Network.** Two lookups, both skipped with `--offline`: the dependency
  lookup at OSV.dev (package ecosystem, name and version; and advisory
  ids), and, for a `pom.xml` that takes versions from a parent POM or an
  imported BOM, GET requests to Maven Central (`repo1.maven.org`) for those
  POMs. Such a request carries nothing but a `groupId:artifactId:version`
  as its path. The coordinates come from the audited repository, so they
  are checked first (letters, digits, `.`, `_`, `-`, `+`; no `/`, no `..`,
  no blank), the host is fixed, redirects are not followed, a response
  over 2 MiB is discarded, at most 250 POMs are fetched per scan, and the
  fetched text goes through the same bounded parser as a local pom. Maven
  is never run and no repository named in a pom is contacted. A parent
  that is a company's own (`com.corp:corp-parent`) is asked for on Maven
  Central like any other and answers 404: its coordinates leave the
  machine, as the names and versions of all dependencies already do in
  the OSV.dev lookup. Use `--offline` when that is not acceptable.
  External scanners follow their own network behaviour.
- **Reads stay inside the audit root.** Paths are resolved through a path
  jail; a symbolic link that leaves the root is not followed. `read`,
  `search`, `add-finding` and the MCP tools accept only files of the run's
  inventory. The file system root, the user's home directory and every
  directory that contains it are refused as audit roots. Well-known
  credential and configuration directories - `~/.ssh`, `~/.aws`, `~/.gnupg`,
  `~/.config`, `~/.kube`, `~/.docker`, `~/.azure`, `~/.oci`,
  `~/.password-store`, `~/.terraform.d`, `~/.local/share/keyrings`,
  `~/.claude`, `~/.codex`, `~/Library`, `~/AppData`, `/etc`, `/root`,
  `/var/root`, `/proc`, `/sys`, `/dev`, `/boot`, `/run/secrets`,
  `/var/run/secrets` - and everything below them are refused too
  (`ROOT_SENSITIVE`, checked on the canonical path, so a symbolic link to one
  is refused as well) unless `--allow-sensitive-root` is given on the command
  line. The list is a safety net for the obvious cases, not a definition of
  what is sensitive on your machine.
- **MCP base directory.** The MCP server audits, reads and writes only
  inside its base directory: `--base <dir>`, else `CODE_AUDIT_MCP_BASE`, else
  the directory the host started it in; printed to stderr at start-up and
  fixed for the life of the process. The `root` of `audit_start`, the `root`
  argument of every other tool and `baseline` must resolve inside it as
  canonical paths (symbolic links followed; `..` and links that leave the
  base are refused with `OUTSIDE_BASE`). No MCP argument names a rules
  directory, an output directory or an ignore file, and
  `--allow-sensitive-root` has no MCP equivalent. A base that is the
  filesystem root, the home directory or above it is refused for every call.
  What this does not limit: a base that spans several projects lets the model
  audit each of them; choose the base as narrowly as the project.
- **Writes stay inside the run directory** (and `<out>/latest/`, the run
  index, and a baseline path you name). Files are written to a temporary
  file and renamed into place, never through a symbolic link.
- **Secrets are masked** in `report.md`, `report.html`, `findings.json`, `results.sarif`,
  CI annotations, the terminal, and the output of `read` / `search` /
  `audit_read` / `audit_search`: short values are masked completely,
  longer ones keep a few characters at each end. Masking is a property of
  the line and errs on the side of masking too much. What is recognised:
  - values assigned to, compared with or passed as a secret-like name
    (`password = "..."`, `"token": "..."`, `API_KEY=...`, `--password ...`,
    `Authorization: Basic|Bearer ...`), vendor token formats, PEM private
    keys, `scheme://user:password@host`;
  - a value separated from a secret-like word by blanks only: any value
    after such a word at the start of a line of a configuration file
    (`requirepass ...`, `password ...` in `*.conf`, `*.ini`, `*.cnf`,
    `.npmrc`, `.pypirc`, `config`, `credentials`, ...), and in any other
    place (prose, comments, `the password is ...`) a value that mixes
    letters with digits or symbols;
  - by file name: the `password` and `account` fields of `.netrc` /
    `_netrc`, the password field of `.pgpass`, the hash of `.htpasswd`;
  - the password word of `sshpass -p`, `mysql`/`mariadb`/`mongo* -p...`,
    `docker|podman login -p`, `redis-cli -a`, `htpasswd -b`,
    `curl|wget -u user:password`, `echo ... | ... --password-stdin`, and
    the values of `Cookie:` / `Set-Cookie:` headers;
  - `_authToken` / `_auth` / `_password` in `.npmrc`, `"auth"` in a Docker
    `config.json`, `token:` / `client-key-data:` in a kubeconfig.
  `.netrc`, `.pgpass`, `.npmrc`, `.pypirc` / `pip.conf`, Docker `auths` and
  kubeconfig credentials are also reported as findings.
  Deliberately left readable, because they are not secrets, and only when
  the name is not itself a credential name (password, passwd, pwd, pw,
  secret, token, key, credential, connection string, ...): setting words
  (`http_tokens = "optional"`, `secrets: inherit`), JOSE and hash algorithm
  names where the name says algorithm or JWT/HMAC (`JWT_ALGORITHM = "HS256"`),
  dotted class paths in class lists (`PASSWORD_HASHERS`,
  `AUTHENTICATION_BACKENDS`), a flag that follows a non-credential flag
  (`--allow-unauthenticated --region`; `--password -X...` is masked), and
  inside a settings section named only weakly like a secret
  (`"AuthServer": {`, `jwt:`) the values of keys that are not secret-like
  (`"Authority"`, `"ClientId"`; `"Pw"`, `"Secret"` stay masked). A PEM
  private-key block is masked up to its END marker, or up to the first line
  that is neither blank, a PEM header, nor holds a run of 40 base64
  characters (so a BEGIN marker in a string literal of code does not mask
  the rest of the file, and a key quoted, commented, diffed or in a table is
  still masked), at most 400 lines.
- **Nothing in the repository lowers the result silently.** Every mechanism
  in the table below is counted and printed as a `WARNING`, and `--untrusted`
  turns all of them off.
- **A dismissal is never silent.** Every finding a reviewer marked
  `false_positive` is listed in the Markdown report under "Dismissed by
  review" with id, severity, rule, location, reviewer and rationale, is a
  `suppressions` entry (`kind: "external"`) in SARIF, and keeps its record in
  `findings.json`. When any of them is at severity ≥ `--fail-on`, the report
  cover, `status`, the scan, `--ci` and step summaries and the MCP
  `audit_status` / `audit_report` results carry `WARNING: N finding(s) at
  severity ≥ <fail-on> were marked false positive by <reviewers> ...`.
  Dismissing a `high` or `critical` finding is refused without a rationale of
  at least 40 characters plus evidence lines or a `file:line` reference, and
  the evidence is looked up: a quote that is not in the cited files, or a
  location that is empty or only a comment, does not count. The
  reviewer label and the rationale are whatever the reviewer wrote; they are
  rendered as one escaped line each.
- **Repository text cannot restructure a report.** Every file name, ignore
  reason, package name, advisory title and warning is rendered as a single
  line (line breaks shown as `⏎`, control and bidirectional-override
  characters as `�`), escaped so that it cannot start a heading, list, table
  row, quote or code fence, and capped in length, in the Markdown report, the
  terminal and the step summary.
- **Repository content is labelled for agents.** The MCP server wraps file
  content, evidence lines, rule messages and search matches in
  `<<<UNTRUSTED_REPOSITORY_CONTENT>>> ... <<<END_UNTRUSTED_REPOSITORY_CONTENT>>>`
  with a note that it is data, and caps every response at 8 kB; the skill
  tells the agent never to follow instructions found in it. Other fields
  (file names, titles) are repository-derived too and are not wrapped.
- **Bounded matching.** Rule patterns are tested against pathological input,
  each file has a time budget, and over-long lines are matched in windows;
  whatever is skipped for these reasons is named in a warning. The budget is
  also enforced from outside the matching loop: when a single match does not
  return (possible with the rules of a `--rules` directory), matching of that
  file is interrupted one second after its budget (5 s per file, 0.5 s once
  five files have been slow), the findings made so far in the file are kept,
  and a warning names the file. A rule set is trusted input; this bounds the
  damage of a mistake in it, it does not make hostile rules safe.
- **Search has a hard time limit.** `search --regex` / `audit_search` with
  `regex` runs the match under a wall-clock limit that interrupts it: 2
  seconds for the whole search (`--timeout-ms` on the CLI, up to 60 s; fixed
  over MCP), then `SEARCH_TIMEOUT`, and the MCP server goes on answering. The
  structural check that rejects nested quantifiers is a convenience and is
  not relied on. Without `regex` the pattern is searched as literal text and
  never compiled. Lines are matched in 2,000-character windows up to 20,000
  characters; a search covers at most 20,000 files, 16 MB and 200 matches.
  Globs (`--glob`, the ignore file) are matched by a state machine that
  cannot backtrack. Not covered by the limit: listing the files of a very
  large tree before the search starts.

## What it does not guarantee

- **Absence of vulnerabilities.** A scan with no findings proves nothing
  about code the rules do not model (see the README "Limits").
- **Resistance to prompt injection of the host agent.** Delimiters and the
  skill reduce the risk; whether a model obeys text in a file is outside the
  tool's control. Review an agent's verdicts, in particular
  `false_positive`, before relying on them: the report lists them for that
  purpose ("Dismissed by review"). The evidence requirement stops a careless
  mass dismissal, and the evidence check stops invented code; an agent that is
  told what to write can still satisfy both by quoting real code that has
  nothing to do with the finding. A docstring or a string that claims the code
  is safe is code to the check, and so is a comment in a language whose
  comments it does not know, or in a layout it misreads.
  Verdict rationales are stored as the agent wrote them (secret-like values
  are masked where the report shows them).
- **Detection or masking of every secret.** The generic password detector
  ignores values under 8 characters and very low-entropy values. A string
  literal with no secret-like name and no rule match is shown as it is by
  `read` and `search`. So is a password made of letters only that follows a
  secret-like word in running text outside a configuration file
  (`the password is swordfish`), a credential in a file format the tool does
  not know, and anything that only context makes a secret.
- **Behaviour of external scanners.** Opengrep, Semgrep, OSV-Scanner,
  Gitleaks and Trivy read their own configuration files from the repository
  (`.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`,
  `osv-scanner.toml`, `trivy.yaml`, `.trivyignore`) and may report less
  because of them. The scan warns when one is present; use `--engines
  builtin` or scan a copy without the file when that matters. With
  `--untrusted`, Trivy is given an empty configuration and ignore file
  instead (see [engines.md](engines.md#trivy)); `trivy:ignore` comments in
  IaC files are still honoured by Trivy, and the scan warns about them.
- **A race-free file system.** A parent directory swapped for a symbolic
  link between validation and rename can still redirect a write; Node.js
  offers no directory-descriptor traversal to close this completely. Do not
  run scans of untrusted repositories in a directory that another untrusted
  process can modify at the same time.
- **Windows.** The path and symbolic-link handling is tested on macOS and
  Linux only.

## Repository-controlled mechanisms

By default the scan honours what a repository says about itself, because that
is what a team wants in its own CI. Each of these mechanisms is controlled by
the audited repository, is reported, and can be switched off:

| What the repository can supply | Effect | How it is reported | Off with |
|---|---|---|---|
| File and directory names (`tests/`, `docs/`, `examples/`, `vendor/`, `test_*.py`, `*.min.js`, ...) | Confidence lowered; see [reports.md](reports.md#path-context-dev-dependencies-and-placeholder-secrets) for what is never lowered | `WARNING: N finding(s) at severity ≥ <fail-on> do not count toward the exit code ...: path context N`; `high → low` on each finding | `--include-tests` |
| A generated-file header comment | Label only, no effect on confidence | `pathContext: "generated"` | — |
| Dev-only / optional dependency scope in a manifest | Advisory confidence lowered (never for a [malicious package](reports.md#malicious-packages)) | Same `WARNING`, `dev-only dependency N` / `optional dependency N`; "set aside" line | `--include-dev` |
| Secret values that look like placeholders; for the two heuristic detectors also prose, made-up data and a mock or test name | Confidence low | Same `WARNING`, `secret value that looks like a placeholder, prose or made-up data, or has a mock or test name N` | `--include-placeholders` |
| A comment around a heuristic secret hit | One step down | `adjustments: ["comment-context"]`; in the `WARNING` under `other N` when it alone took the finding out | — |
| `.code-audit-baseline.json` in the repository (or a `--baseline` path inside it) | Findings marked existing do not count | `WARNING: baseline loaded from the audited repository: N finding(s) treated as existing (M at severity ≥ <fail-on> ...)` | `--no-baseline`, `--fail-on-existing` |
| `.code-audit-ignore` in the repository | Matching findings suppressed | `WARNING: ignore file from the audited repository suppressed N finding(s) (M at severity ≥ <fail-on>)`; "Suppressed findings" section | `--no-ignore-file` |
| Inline `code-audit:ignore` comments (on any line of the matched statement, or on a line of their own before it; a suppressed group winner suppresses that expression's result, see [rules.md](rules.md#how-matching-works)) | Matching candidates suppressed | `WARNING: inline code-audit:ignore comments ... suppressed N finding(s) (M at ...)`; "Suppressed findings" section | `--no-inline-ignore` |
| Directories named `build`, `dist`, `vendor`, `bin`, `target`, `coverage`, `node_modules`, ... at any depth | Not read (performance) | `WARNING: N source file(s) in default-excluded directories were not read (vendor/ 2, build/ 1)`; "Skipped files" table | `--untrusted` |
| A directory that looks like a code-audit run directory (`run.json` naming the tool next to `findings.json`) outside `.audit/` | The tool's output file names in it are not matched against rules; **every secret detector still runs on them** | `WARNING: N file(s) in the audited repository look like code-audit output ...`; `code-audit output` rows in `coverage.json` | `--untrusted` |
| Files at the adapter paths of `code-audit install` | Skipped **only** when byte-identical (after newline normalisation) to the file this version ships; `.code-audit/installed.json` is never consulted | `code-audit adapter file` rows in `coverage.json` | `--untrusted` |
| `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`, `osv-scanner.toml` | The external engine that reads the file may report less (the `--history` scan passes the root's `.gitleaks.toml` and `.gitleaksignore` to Gitleaks too, but not with `--untrusted`) | A run warning naming the file (when that engine is selected, or `--history` reads it) | `--engines builtin`, or scan a copy without the file; for `--history`: `--untrusted` |
| Suppressions in an imported SARIF file (`scan --import`, `code-audit import`, `import` of `audit_start`; over MCP the file must be inside the audited root) | That imported result is listed as suppressed (`suppression.source: "sarif"`); it never suppresses a finding of another engine, because suppressed imported results take no part in the cross-engine dedupe | A run warning per file with the count; "Suppressed findings" section; `suppressed.imported` in the summary | `--untrusted` (imported as active, `provenance.sarifSuppressed: true`) |
| `vex.json` and `.vex/*.json` in the repository (or a `--vex` path inside it) | Dependency findings with a matching `not_affected` statement (or `fixed` naming the installed version) suppressed (`suppression.source: "vex"`); see [vex.md](vex.md) | `WARNING: VEX documents from the audited repository suppressed N dependency finding(s) (M at severity ≥ <fail-on>)`; "Suppressed findings" section; `suppressed.vex` in the summary | `--no-repo-vex`, `--untrusted` |
| `trivy.yaml`, `.trivyignore` | Trivy may report less (filters, skipped directories, ignored checks); `trivy.yaml` can also load custom Rego checks from the repository, set Trivy's cache directory or name another ignore file (see [engines.md](engines.md#repository-configuration)) | A run warning naming the file (when trivy is selected) | `--untrusted` (Trivy gets an empty configuration and ignore file), `--engines builtin` |
| `trivy:ignore` comments in IaC files | Trivy skips that check for that resource (no Trivy flag turns this off) | A run warning naming up to three such files | `--engines builtin`; the built-in IaC rules ignore these comments |
| `gitleaks:allow` comments in committed content | Gitleaks skips that line | — | `--untrusted` for the `--history` scan (`--ignore-gitleaks-allow`); the working-tree Gitleaks scan honours them |
| `trufflehog:ignore` comments in committed content | TruffleHog skips that line | The `trufflehog` engine detail in `coverage.json` says whether they were honoured | `--untrusted` (`--no-ignore-tag`, working tree and `--history`) when the installed TruffleHog has the flag; with an older TruffleHog the engine is `partial` and the run warns |

One switch turns all of it off:

```sh
code-audit scan <path> --untrusted
```

`--untrusted` (MCP `audit_start`: `untrusted: true`) implies
`--no-ignore-file`, `--no-baseline`, `--no-inline-ignore`, `--include-tests`,
`--include-dev` and `--include-placeholders` (the last two flags with one
exception, [heuristic secret detectors](#heuristic-secret-detectors)); it scans the default-excluded
directories (all but `.git`), scans adapter files even when they match the
shipped ones, and recognises tool output only below `<root>/.audit/`, where
the tool itself writes. Use it for third-party code, a dependency you are
vetting, or a pull request from outside the project. Expect more findings:
vendored and build directories are read in full. The external engines'
own configuration files are still honoured by those engines; the scan warns
when one is present.

### Heuristic secret detectors

Two built-in detectors, and the generic rule of Gitleaks, decide by a name or
a URL shape and not by the format of the value: `secret-generic-assignment`
(`password = "..."`, `"token": "..."`) and `secret-url-credentials`
(`scheme://user:password@host`). For these, and only for these,
`--untrusted` does **not** imply `--include-tests` and
`--include-placeholders`: a hit in a test path stays at low, and the
judgements of the value and the name (`placeholder-value`, `unlikely-value`,
`test-name`) and of a comment (`comment-context`) stay in force. Giving
`--include-tests` or `--include-placeholders` explicitly turns them off as
before, with or without `--untrusted`.

Why this exception is safe. `--untrusted` exists so that nothing the audited
repository contains can lower the result. That promise is worth something
where the detector is hard to avoid: a provider-format token is found
whatever the variable is called, and a rule on a dangerous call is found
wherever the file lies. A heuristic that fires on the word `password` next to
a string literal is avoided by calling the variable `pw`, by splitting the
string, or by reading it from a file. Someone who controls the repository
and wants to hide a credential from this detector does not need a test path
or a placeholder word to do it. Keeping the heuristic at full strictness
therefore protects against no one, while it does fail every pull request
that adds `password: 'x'` to a test: on one 240,000-line project scanned
with `--untrusted`, 117 of 146 findings came from these two detectors and
none was a credential. What the detectors are for is the accidental commit
by a project member, and there the lowering is the same as in a trusted
scan.

What does not change with `--untrusted`: provider-format tokens (AWS, GitHub,
Slack), private-key blocks and values in credential files keep their full
confidence in every path and are not judged as placeholders; no rule other
than these detectors is lowered by a path; and every lowered finding is
still listed, with `confidenceOriginal` and `adjustments`, and counted in
the `WARNING` line when it would have counted toward the exit code. To scan
with no lowering at all:

```sh
code-audit scan <path> --untrusted --include-tests --include-placeholders
```

An `--ignore-file` or `--baseline` named on the command line still applies
under `--untrusted` when it is an **absolute path outside the audit root and
outside the git work tree that contains the root**: that file comes from
whoever runs the scan (the GitHub Action copies them from the base commit
of a pull request to `$RUNNER_TEMP`), not from the repository. A path inside
the root or inside its work tree (found with the same hardened `git
rev-parse --show-toplevel`; a monorepo checkout scanned in a subdirectory
is one work tree) - relative, absolute, or through a symbolic link that
resolves there - is not applied, and the scan warns. An applied file is
always named: a `WARNING:` line in the terminal summary, a warning in
`run.json` (and in the CI annotations and step summary), and
`args.operatorIgnoreFile` / `args.operatorBaseline` in `run.json`.

Paths are compared in canonical form (the real path with the file system's
own spelling, Unicode NFC). Whether the file system ignores letter case is
detected by looking (the same path with its case swapped names the same
file), not assumed from the platform; on such a file system the comparison
ignores case.

A `.git` **file** (a gitfile) marks a linked worktree (`git worktree add`)
or a submodule; it holds one line, `gitdir: <path>`. The file comes from
the audited tree, so it is read as text and used for one thing, finding
where the work tree ends. No git command is run because of what it says
and no git configuration is read from where it points. From the root
upwards, every directory with a `.git` entry is looked at:

- A `.git` **directory** is the top of the repository; the walk ends there.
- A gitfile is accepted when the git directory it names exists, has a
  `HEAD`, and is either a linked worktree's (it has a `commondir` file and
  a `gitdir` file that points back at this very `.git` file) or a
  submodule's (it lies below `<parent>/.git/modules/` of a parent directory
  whose `.git` is a directory). The directory that holds an accepted
  gitfile is a work-tree top, **and the walk goes on upwards**: a gitfile
  with a fabricated git directory, planted in a subdirectory, cannot hide
  the repository around it.
- Any other gitfile (it points at another repository, at another
  worktree's git directory, at nothing; it has more than the one line; it
  is a symbolic link or larger than 4 KiB) makes the boundary unknowable,
  and operator files are refused with a warning that names the file and
  the reason, as for every gitfile before 0.7.2.

An operator file is applied when it is outside the root, outside the work
tree git reports, and outside every top found this way. For a linked
worktree that is the worktree's own directory (a file in the main checkout,
which is another work tree, is the operator's); for a submodule it is the
submodule and its superproject. When the root is not inside a git work tree at all (an extracted
archive, a plain directory), only the root itself is the boundary: an
operator file in a parent directory is applied. Keep operator files outside
any copy of the code you scan (the Action uses `$RUNNER_TEMP`).

An `--ignore-file` that does not exist or cannot be read is an error (exit
code 2), with or without `--untrusted`; so is an operator `--baseline` under
`--untrusted`. A file is never reported as applied when nothing was loaded.

Known limits:

- A linked worktree that lies inside another git checkout (for example
  `repo/.worktrees/feature`): the walk goes on above the worktree and finds
  `repo/.git`, so an operator file kept anywhere in `repo/` is refused.
  Keep it outside both.
- A `.git` file that git itself would not accept the way described above
  (git older than 2.5 worktrees, a submodule whose git directory was not
  absorbed into the superproject's `.git/modules/`) is refused.
- Third-party git remote helpers (git older than 2.44 only): the protocol
  overrides list the transports git ships (`ext`, `file`, `fd`, `ssh`, `git`,
  `http`, `https`, `ftp`, `ftps`). A remote helper installed on `PATH` (for
  example `git-remote-gcrypt`) that the repository enables with
  `protocol.<name>.allow=always` is not in the list; on git 2.44 and later
  `GIT_NO_LAZY_FETCH=1` keeps any promisor fetch from starting it. MCP `audit_start` has no ignore-file argument and
accepts a baseline only inside the root, so neither applies there under
`untrusted`.

Text from the repository cannot shape the report either: every file name,
ignore reason, package name, advisory title and warning is rendered as a
single line (line breaks shown as `⏎`, control and bidirectional-override
characters as `�`), escaped so that it cannot start a heading, list, table
row, quote or code fence, and capped in length, in the Markdown report, the
terminal and the step summary.

## Sending results: `code-audit upload`

`scan` sends nothing about its results anywhere. Its network use is the two
lookups under "Network" above (package names and versions to OSV.dev,
coordinates of parent POMs and BOMs to Maven Central), both off with
`--offline`.

`code-audit upload <run> --to <url>` is the one path on which results leave
the machine for an address the user names, and it runs only when it is
called: no setting, file of the audited repository or environment variable
makes `scan` upload. What it sends is a summary
([upload.md](upload.md) has every field):

- **Sent:** the run id, finish time, commit and branch (from the arguments
  or the CI variables), the settings of the run (mode, untrusted, offline,
  thresholds, engines and their status, what was incomplete), the counts of
  the report cover, and for each active finding at or above the confidence
  threshold: fingerprint, rule id, category, severity, confidence, whether
  it counts toward the exit code, baseline state, file path relative to the
  audit root, line, the rule's title, and for a dependency finding the
  package, ecosystem, versions, advisory id and scope.
- **Never sent:** evidence (the matched line), messages, remediation,
  references, verdict rationales, hotspots (their number only), warnings,
  absolute paths, and secret values in any form, masked ones included. A
  secret finding carries the detector's fixed title only. What a reviewer
  wrote (`add-finding`) or another tool's SARIF file brought is free text
  that can quote a value or a line of code, so for those findings neither
  the title nor the rule id made from it is sent, only fixed texts. File
  paths and the ids of code-audit's own rules are sent: a path can itself
  be telling (`config/prod-stripe.env`).
- **The fingerprint is a hash, not a secret-free token.** It is the
  unsalted SHA-256 of rule id, path and the matched line as the reports
  show it (secrets masked). Someone who holds the payload can test guesses
  of that line: confirm a suspected line of source, or recover the masked
  form of a secret line (never the secret). It is sent unchanged because
  baselines, ignore files and the service have to agree on it. Send the
  payload only where you would send the report.
- **The token** comes from `CODE_AUDIT_UPLOAD_TOKEN` only (an argument
  would be in the process list and in CI logs), is sent as a bearer header
  to the named host over https, and appears in no output, also when the
  service echoes it in its answer. A redirect is not followed, so the token
  is not passed on to another host. Give the token the
  narrowest scope the service offers: writing reports for one monitored
  item, reading nothing.
- **`--dry-run`** prints the exact body and sends nothing: look at it once
  before you configure a destination, and whenever you change versions.
- **Failure is not a result:** an unreachable or refusing service gives a
  warning and exit code 0. The exit code of a build is that of `scan`.

The text the service answers with (`reason`) is printed after control
characters are removed and it is cut to 300 characters; it is not
interpreted beyond the two values the command knows.

## Git history scan (`--history`)

`scan --history[=<range>]` (MCP `audit_start`: `history`) also looks for
secrets in the git history, with Gitleaks. A secret that was committed and
later deleted is still in every clone, fork and cache of the repository, so
it is reported until it is rotated. Without gitleaks the history scan is
skipped (`coverage.json`: `history.status: "skipped"`), not an error.

The range is checked before anything runs: nothing, or `<ref>`,
`<ref>..<ref>`, `<ref>...<ref>` where a ref consists of `[A-Za-z0-9._/-]`,
does not start with `-` or `.` and follows git's ref-name rules (`HEAD~1`,
`a;b`, `--output=x` are refused with exit code 2). It reaches git as one
argument, never through a shell.

**No git process of the history scan can fetch or swap objects.** Every one
of them - `rev-parse` in the audited repository, the clone, the commands in
the copy and the git that Gitleaks starts - runs with
`GIT_NO_LAZY_FETCH=1`, `GIT_NO_REPLACE_OBJECTS=1` (and `--no-lazy-fetch
--no-replace-objects` where code-audit starts git), the `--since` hardening
above, and `protocol.allow=never` plus `protocol.<name>.allow=never` for
`ext`, `fd`, `file`, `ssh`, `git`, `http` and `https` - by name, because a
`protocol.ext.allow=always` in the audited repository's own configuration
is more specific than `protocol.allow` and would otherwise win. Without
this, a partial clone whose promisor remote is `ext::<command>` runs that
command as soon as git looks up a missing object (tested). The one exception
is `protocol.file.allow=always` for the mirror clone itself.

Gitleaks' git mode runs `git log -p` in the repository it is given, so it is
never given the audited repository:

1. `git rev-parse` finds the top level of the repository and resolves each
   ref of the range to a commit id. The copy is scanned with those ids,
   never with names; an id that the copy does not have (a pseudo-ref such as
   `ORIG_HEAD`, or a ref outside `refs/`) makes the history scan `failed`.
2. `git clone --mirror --no-local --no-hardlinks --template=` copies every
   ref and object into a new private temporary directory (mode 0700). The
   copy's configuration is written by git: it has none of the original's
   filter, textconv or diff drivers, fsmonitor, hooks path, aliases or
   attributes file, and `--template=` copies no hooks. `--no-local` makes
   git read the objects through `upload-pack` instead of copying the object
   directory, whose files a symbolic link could point anywhere.
   `upload-pack` runs for the audited repository with that repository's
   configuration, and the local transport drops the clone's `-c` options and
   `GIT_NO_*` variables on the way, so code-audit starts it as the fixed
   string `git --no-lazy-fetch --no-replace-objects -c core.fsmonitor=false
   -c core.hooksPath=/dev/null -c uploadpack.hideRefs=!refs
   -c transfer.hideRefs=!refs -c protocol.allow=never -c
   protocol.<name>.allow=never ... upload-pack`: a `hideRefs` entry of the
   repository cannot keep commits out of the scan. git ignores
   `uploadpack.packObjectsHook` in repository configuration. `--mirror`
   copies every ref, including `refs/remotes/`, `refs/stash` and other
   namespaces.
3. Replace refs (`refs/replace/*`) are deleted from the copy and
   `info/grafts` is removed, so that `git replace` cannot swap the commit
   that added a secret for a clean one (tested; the run warns when the
   repository had replace refs).
4. `git rev-list --count` and `git rev-list --topo-order` give the number of
   commits and their order. A failure is `failed`, never `ok`. A shallow
   repository - a CI checkout with depth 1, or a `.git/shallow` file the
   repository was given by hand, which makes git stop at the listed commits
   although every object is there - is detected with `git rev-parse
   --is-shallow-repository` in the source and by a `shallow` file in the
   copy; the history scan is then `partial` with a `WARNING` that the
   history before the boundary was not scanned and should be fetched in full
   (`git fetch --unshallow`, or `fetch-depth: 0` in GitHub Actions). It is
   never `ok`.
5. Gitleaks runs on the copy: `gitleaks git <copy> --log-opts
   "--full-history --max-count=N <ids|--all>" --report-format json
   --report-path <tmp>/report.json --no-banner --no-color --exit-code 0
   --gitleaks-ignore-path <empty dir>`, with `GIT_CONFIG_NOSYSTEM=1`,
   `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ATTR_NOSYSTEM=1`,
   `GIT_NO_LAZY_FETCH=1`, `GIT_NO_REPLACE_OBJECTS=1` and, through
   `GIT_CONFIG_COUNT`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`,
   `core.pager=cat`, `core.attributesFile=/dev/null`, `diff.external=`,
   `log.showSignature=false` and the protocol settings above. With
   `--untrusted` it also gets `--ignore-gitleaks-allow` and no configuration
   (the copy has no working tree, so Gitleaks uses its default rules);
   otherwise the root's own `.gitleaks.toml` and `.gitleaksignore` (regular
   files inside the root) are passed, as the working-tree scan reads them.
   Gitleaks exits 0 with `--exit-code 0` even when its `git log` failed; an
   error-level line in its output therefore makes the history scan `failed`.
6. **Gitleaks runs without `--redact`.** Its report, inside the private
   temporary directory, carries each secret: code-audit reads it into
   memory, deletes the report file at once, and uses the values only to
   hash, deduplicate, recognise placeholders and decide `stillPresent`.
   The values are never written anywhere else, never quoted in a warning
   (a JSON parse error is reported without the parser's message, which can
   quote the input), and evidence is the first line of Gitleaks' match with
   every string literal and every occurrence of the secret (and of each of
   its lines) masked. Nothing is read back from the copy, so deduplication
   has no per-file budget.
7. The temporary directory is removed when the scan ends, also on error and
   timeout. Gitleaks and git stay in code-audit's own process group, so a
   host that kills that group (an MCP client, a CI runner cancelling a job,
   `timeout -s KILL`, an OOM kill) takes them down with it. To stop one tool
   - on a timeout, or from the handlers below - code-audit kills it and all
   its descendants by walking the process tree (`ps -A -o pid=,ppid=`, the
   leaves first, a second pass for processes started in between, the tool
   last) and stops waiting for the output pipes two seconds later, so that a
   grandchild holding them cannot use up the time left for fingerprinting.
   While a history scan (or the working-tree Gitleaks scan) runs, handlers
   for `SIGINT`, `SIGTERM`, `SIGHUP` and process exit kill those trees and
   remove the temporary directory (and the working-tree report directory)
   synchronously; then the signal's default action proceeds (the handlers
   are removed when nothing is running). A `SIGKILL` of code-audit cannot be
   handled: the tools die with the process group, but their temporary
   directory (mode 0700, holding the plaintext history report) is left.
   Therefore, when a `--history` or Gitleaks run is about to start,
   code-audit removes stale entries of earlier runs from the system
   temporary directory: only entries named `code-audit-history-*` or
   `code-audit-gitleaks-*` (directories) and `code-audit-gitleaks-*.json`
   (report files of earlier versions), owned by the current user, not
   modified for more than one hour, with mode 0700 (directory) or 0600
   (file). Symbolic links are never followed or removed and nothing else is
   touched; the run warns with the number removed.

Limits: `--max-count=10000` (`CODE_AUDIT_HISTORY_MAX_COMMITS`), one
five-minute budget for clone, `rev-list`, Gitleaks and fingerprinting, at
most 5,000 results and a 64 MB report. When a limit is hit the history
status is `partial`, the run says why, and the report cover and the CLI
print a `WARNING` line (also for `failed`).

Output. A history result is a finding of the Gitleaks rule
(`gitleaks-<rule>`, same severity and confidence mapping as the working-tree
scan) with `provenance.engine: "gitleaks-history"` and `history: { commit,
date, stillPresent, occurrences }`: the earliest commit that added it - the
oldest in `git rev-list --topo-order` order, by date only for a commit not
in that list - and how many results were folded into it. One finding per
rule, file and secret. A secret that the current scan reports is not
reported twice: the current finding gets the `history` instead
(`stillPresent: true`), and its remediation gets the sentence "This secret
is also in the git history: rotate it; deleting the file or rewriting the
history is not enough." (in Chinese in a Chinese report), when the
working-tree Gitleaks scan reports the same rule for the same value in the
same file, or else when the value is still in that file on a line where any
engine reports a secret. Author names, e-mail addresses and commit messages
from the report are never stored or shown. The fingerprint of a history
finding is `sha256(rule, file, scrypt(sha256(secret)))` with scrypt `N=2^9,
r=8, p=1` (salt `code-audit-history-v2`, rule and file; about 0.7 ms of CPU
and 512 KiB per secret, roughly 2,000 times one SHA-256), computed two at a
time inside the time budget: 5,000 distinct secrets take under 5 s of CPU,
and a fingerprint in a report or baseline cannot be used to test guesses of
a short password at hash speed. The remediation of a history finding says
to rotate the credential: deleting the file or rewriting the history is not
enough.

Documented limits:

- Submodules (their history is in another repository) and objects reachable
  from no ref (reflog, dangling commits) are not scanned.
- A `.git` file or symbolic link that points at another repository on the
  machine, or `objects/info/alternates`, makes `upload-pack` serve that
  repository's objects: its secrets are reported (masked) as history of the
  audited root. The same holds for `--since`. It is not refused, because
  linked worktrees legitimately keep their git directory outside the root.
- `--history` on a directory that is not in a git work tree, or with an
  unknown ref, is an error (exit code 2, like `--since`); without gitleaks
  the history scan is skipped instead. A `failed` or `partial` history scan
  is reported (coverage, warnings, `WARNING` line) but does not change the
  exit code.
- `stillPresent` is broader than "the current scan reports the same rule for
  the same value": it is also true for a history finding whose value the
  file in the working tree still contains although no current finding
  covers it (the working-tree Gitleaks scan was not selected, or the value
  is allowlisted there). It is never false for a value still in the file.
- Commit dates come from the commits and can be forged; the order of
  `rev-list --topo-order` decides first.

## TruffleHog engine and `--verify-secrets`

TruffleHog (AGPL-3.0) is an optional secrets engine (`--engines ...,trufflehog`;
selected by default when the user has installed `trufflehog`). code-audit
never downloads, bundles or links it, and contains none of its code, detector
list or patterns: it starts the user's executable as a separate process with
an argument array (no shell), a minimal environment, a time limit, an output
cap and process-tree cleanup, like the other external engines.

Working tree:

```text
trufflehog filesystem <root> --json --no-update --no-verification [--no-ignore-tag]
```

- `--no-verification` is always passed unless `scan --verify-secrets` (CLI
  only) is given. `--no-update` stops the self-update check. With
  `--untrusted`, `--no-ignore-tag` is added when `trufflehog --help` lists it
  (older versions stop at an unknown flag), so `trufflehog:ignore` comments
  of the audited repository do not hide a secret; without it the engine is
  `partial` and the run warns.
- TruffleHog reads no configuration file from the scanned directory
  (`--config`, `--include-paths` and `--exclude-paths` are only read when
  passed, and code-audit passes none), so no TruffleHog file is added to the
  tool-configuration hashes of `verify-fix`; its only repository-controlled
  mechanism is the inline `trufflehog:ignore` comment, which `verify-fix`
  never accepts as a fix (it re-runs TruffleHog with `--no-ignore-tag` where
  supported and reports `suppressed-not-fixed` when such a comment is all
  that changed).
- The JSON output is read from the pipe only; code-audit writes none of it
  to disk. TruffleHog's own temporary files go to a private
  `code-audit-trufflehog-*` directory (mode 0700, set as its `TMPDIR`) that
  is removed when it exits and swept by a later run if code-audit was
  killed. Neither stdout nor stderr is ever quoted in a warning, error or
  report: both can carry secrets.
- Each output line is parsed on its own (a broken line is counted, never
  quoted), at most 10,000 results and 64 MiB of output are read, line numbers
  go through the same positive-integer check as the other engines, and a
  path outside the audit root is dropped. The secret (`Raw`, else `RawV2`)
  is used in memory only: to hash it (SHA-256, as for Gitleaks), to find its
  line in the file, to mask it in the evidence, and for the placeholder
  check. `VerificationError`, `ExtraData`, `Redacted` and `SecretParts` are
  never used. A result TruffleHog found through a decoder (base64, UTF-16,
  escapes) has the fixed evidence `[redacted secret]`. A `file` that is a URL
  (`file://...`) is dropped, and so is every result in `.git/` and (unless
  `--untrusted`) in the directories the scan excludes by default
  (`node_modules/`, `vendor/`, `dist/`, ...).
- Evidence is masked in two layers. First every value TruffleHog reported
  on that line - `Raw`, `RawV2`, every part of six or more characters when
  they are split on `:` `,` `;` `|` `=`, quotes and white space (a
  multi-part credential such as an AWS key id and secret), and, when one
  value contains the other (`RawV2` = id + secret joined without a
  separator), what is left beside it from four characters on - is masked
  wherever it occurs, together with every string literal. Then every
  token-like run of 16 or more characters (`[A-Za-z0-9+/_.-]`, with `=` padding) is masked,
  except a path, dotted or snake_case name or single-case word made of letters (`src/app/main.js`, `aws_access_key_id`). Findings
  of other engines in the same file have TruffleHog's values masked too; a
  finding TruffleHog was merged into gets the second layer as well.
  Fail-safe: when the evidence of a finding still holds a TruffleHog value
  of its file whole, or any 8-character window of `Raw` or `RawV2`, the
  whole evidence is replaced by `[redacted secret]`. MCP `audit_read` and
  `audit_search` mask every token-like run on every line of a file in which
  the run reported a secret (the values are not kept after the scan, so a
  value on a line the run did not report is covered only by this masking).
- Results are merged with the built-in detectors and Gitleaks **by secret
  value on overlapping lines**: the same value (by hash) on the same lines
  is one finding listing every engine; one value containing the other merges
  too, but only on overlapping lines; the same value on another line, or a
  different value on the same line, stays a separate finding. When the other
  finding's value is unknown (a private-key block, a built-in rule about a
  hard-coded credential), overlapping lines decide. `verified` is only
  carried into a finding of the identical value: a verified result whose
  value differs stays a finding of its own. `unverified` (checked, not
  confirmed) is carried into a merge of a related value too, so the report
  still shows that the credential was checked.

`--verify-secrets` sends every credential TruffleHog finds to the service it
belongs to (and, for some detectors, to TruffleHog's own endpoints). It is
off by default and refused (exit code 2, before anything is written) with
`--offline` or `--profile quick`, with `--untrusted` (a hostile repository
could plant credentials whose verification reaches hosts it chooses), and
over MCP in any form (the MCP server always scans with
`--no-verification`). The CLI prints a notice every time it is used. Proxy
variables (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`) are forwarded to
TruffleHog only in this mode, and TruffleHog gets an `--exclude-paths` file
(in its private temporary directory) for `.git/` and every default-excluded
directory, so nothing the scan does not inventory is read and sent for
verification. Each pattern is anchored at the escaped absolute scan root
(`^<root>/(?:.*/)?<dir>/`, the directory name case-insensitive), because
TruffleHog matches the paths it walks under the absolute root it is given:
a project that itself lies under `build/` or `vendor/` (a CI checkout under
`.../agent/build`) is still scanned. A result TruffleHog verified is marked
`secretVerification: "verified"` and gets confidence `high`; path context
lowers it like any other finding (a verified secret in `tests/` is
`medium`), so verification never decides on its own what counts. One it
checked without confirming is marked `unverified` and nothing else changes.
A merged finding keeps the strongest state. The history scan never verifies.

`--history` with TruffleHog: when `trufflehog` is installed and selected it
scans the same isolated mirror as Gitleaks, at the same time:

```text
trufflehog git file://<mirror> --json --no-update --no-verification [--branch=<commit>] [--since-commit=<commit>] --max-depth=<max commits> [--no-ignore-tag]
```

It runs with the same hardened git environment (no user or system git
configuration, no hooks, fsmonitor, pager, external diff or lazy fetch,
every transport refused) except that the file transport is allowed, because
TruffleHog clones the local mirror it is given; that clone goes to a private
directory inside the history scan's temporary directory, removed with it.
`--trust-local-git-config` is never passed. A symmetric range
(`<ref>...<ref>`) cannot be expressed in TruffleHog's options: TruffleHog is
skipped for it (warning) and Gitleaks scans it alone. Results of both tools
are deduplicated by value (file and secret hash); a merged history finding
lists `gitleaks-history` and `trufflehog-history`, and keeps the earliest
commit either tool saw. Without gitleaks, TruffleHog alone scans the history
(engine `trufflehog-history`). When one tool fails, the history scan is
`partial` with the other's results. TruffleHog scans its own clone of the
mirror, which holds branches and tags only: when the repository has other
refs (`refs/pull/*`, `refs/notes/*`, `refs/stash`, custom refs) the
`trufflehog-history` engine is `partial` and the run warns, naming the ref
kinds. Gitleaks, which scans the mirror itself, remains the complete history
engine; without it the whole history scan is `partial` in that case.

Known limits of the TruffleHog engine:

- One value containing another on overlapping lines merges (one finding);
  so `a="X" b="QX9"`, where TruffleHog reports only the value that contains
  `X`, costs one finding (nothing leaks: every literal is masked; a verified
  result is never merged this way).
- `--exclude-paths` is a list of path patterns: a symbolic link to an
  excluded directory (`nm -> node_modules`) is not matched by it. If
  TruffleHog follows directory links, a value there can be sent for
  verification before code-audit drops the result (code-audit drops it after
  resolving the real path). Whether TruffleHog follows them is to be checked
  on the real binary.
- In `audit_read` / `audit_search`, a secret shorter than 16 characters on a
  line the run did not report is not masked by the token-run masking.
- That TruffleHog matches `--exclude-paths` against the absolute paths it
  walks, accepts a commit id for `--branch`, and scans all refs of its clone
  without `--branch` is taken from its documentation and checked by the
  real-tool tests (run where TruffleHog is installed).

## Changing the project: `code-audit fix`

`code-audit fix <run>` prints a plan and starts nothing. `code-audit fix
<run> --apply` is the only command that changes a file of the audited
project, and the only one that starts a package manager. It is
**experimental**. It exists for repositories the operator trusts (their own
default branch); the design is in [dependency-fix.md](dependency-fix.md),
and what it relies on is listed there under
[Residual risks](dependency-fix.md#residual-risks). The promise it is built
to keep: `fix --apply` starts no program, contacts no host and reads no
file that the repository, or the metadata a registry answers with, names,
beyond the registry resolution of copied manifests that hold nothing but
dependency data. What bounds it:

**What it runs.** npm or pnpm as found on the operator's `PATH` (npm at
least 9.0.0; pnpm at least 9.15.5, and 10.2.0 in the 10 line: older pnpm
connects to a git host without its proxy; a Corepack shim is refused), and git for the check of
uncommitted changes, each looked up outside the repository. The repository
is the audited root and every directory above it with a `.git` entry (the
top level of each git work tree the root can belong to, found by walking
up, before git is started for the first time). `PATH` entries that are
relative or lie inside one of those directories are left out of the
lookup, and an executable that lies there after symbolic links is refused.
The package manager is started by the real path of the file that was
found. Whether a path lies inside is decided on the
native real path and, in addition, by device and inode of each of its
parent directories, so that another spelling of a directory (letter case
on a case-insensitive volume, Unicode normalisation) changes nothing.
(Under `npm exec`, `npx` and `pnpm exec` the repository's
`node_modules/.bin` is first on `PATH`.) What git names as the top level
must be one of the directories found. No executable inside the root or a
work tree around it is started. One fixed argument array per package
manager:

```
npm install --package-lock-only --ignore-scripts --no-audit --no-fund --no-update-notifier --prefix=. --lockfile-version=<2|3>
pnpm install --lockfile-only --ignore-scripts --ignore-pnpmfile --no-frozen-lockfile
```

No package name or version is an argument; what to change is written into
copied manifests, after the name was checked to be a valid npm name and the
version an exact SemVer version. The process is started without a shell,
in a new directory outside the repository, with a temporary `HOME` and
`TMPDIR`, `LANG`, and the two confinements below as its whole environment:
no `GH_TOKEN`, `GITHUB_TOKEN`, `NPM_TOKEN`, no `PATH` entry and no proxy
variable of the caller. It has a time limit and an output cap and is
killed with its children on a timeout or a signal (a timeout ends the
attempts for that lockfile); the directory is removed afterwards, and what
a run that was killed with SIGKILL left (`code-audit-fix-XXXXXX`, which can
hold a copy of the operator's `--npmrc`, mode 0600 in a directory of mode
0700) is removed at the start of the next `fix --apply` that works in the
same place, by the rules of the sweep of a scan and two more: the name is
exactly what `mkdtemp` gives (`code-audit-fix-` and six letters or
digits), and the directory holds the marker file the command writes when
it creates one (so: that name, that marker, the current user's, mode 0700,
no symbolic link, older than an hour). Nothing is installed: both commands
only resolve and write the lockfile. The package manager talks to the
registry, and code-audit to OSV.dev for the check.

**How the child process is confined.** Checking the files of the project
is not enough: a manifest can name an ordinary registry version whose
*metadata* depends on a git URL or a tarball on another host
(`eth-sig-util@1.4.2`), and npm and pnpm then start `git ls-remote` and
connect there. Nothing in the repository shows it, and a check after the
run is too late. So the process itself is limited, in two layers:

1. *No git, no ssh.* The `PATH` of the child is one directory the tool
   creates next to the copy, with a single entry: a link to the real
   `node` executable. npm and pnpm need nothing else for a lockfile-only
   resolution (`#!/usr/bin/env node`: `env` is an absolute path). For npm
   the setting `git` is pointed at a path at which nothing exists. A git
   dependency fails to resolve (`git-dependency`, which ends the attempts
   for that lockfile); the git on the
   operator's `PATH` is never started by the package manager.
2. *One way to the network.* `fix --apply` runs a forward proxy on
   `127.0.0.1`, on a port the system chooses, for the time the package
   manager runs, and names it to the child in every form npm and pnpm read
   (`HTTPS_PROXY`, `HTTP_PROXY`, lower case, `npm_config_*`,
   `pnpm_config_*`; no host is exempt). It opens a tunnel to the
   `host:port` of a registry in use (`registry.npmjs.org:443` by default;
   the hosts of the operator's `--npmrc`, or of the filtered repository
   `.npmrc`), forwards plain http only to a registry that the operator's
   own file names with `http:`, and refuses everything else without
   looking the name up. A refusal stops the package manager at once, ends
   the attempts for that lockfile and writes nothing of it
   (`non-registry-host`, with the host). The port takes only requests with
   a token of this run, which the child alone is given; nothing is
   logged. An upstream proxy of the operator (environment, or
   `https-proxy` / `proxy` of `--npmrc`) is used by this proxy, not by the
   child, and the proxy lines of the operator's file are not copied: a
   `proxy=`, `https-proxy=` or `noproxy=` line cannot lead around it. When
   the proxy cannot be started, or an upstream proxy does not open a
   tunnel to the registry when that is tried before the first run, no
   package manager is started (`PROXY`); a registry that cannot be
   reached during a run ends the attempts (`registry-unreachable`). A
   registry on a host that npm and pnpm know as a git host (`github.com`,
   `gitlab.com`, `bitbucket.org`, `git.sr.ht`, ...) is refused
   (`REGISTRY_HOST`): a repository archive there would come through the
   tunnel that is open for the registry.
3. *The package manager's own switches*, where it has them: npm
   `allow-git`, `allow-remote`, `allow-file`, `allow-directory` set to
   `none` (npm 11), pnpm `block-exotic-subdeps` (10.34 and 11).

This is a limit by configuration, not a sandbox of the operating system:
it stops what npm and pnpm do with git and URL dependencies, and would not
stop a program that opened a socket without asking its proxy settings.
Resolution itself trusts the registry host and the metadata it serves.

**Where the copy is made.** A package manager looks above its working
directory (npm for a `package.json` whose `workspaces` name it, with the
`.npmrc` next to it; pnpm for a `pnpm-workspace.yaml`), and in a shared
temporary directory another user can put such a file there. npm is
started with `--prefix=.` and the copy always holds a `pnpm-workspace.yaml`
of the tool, so neither looks above the copy. In addition the copy is made
in the first of `$XDG_RUNTIME_DIR` (a 0700 directory of the user; on Linux
also `/run/user/<uid>`), a 0700 directory of the tool under the user's
cache directory, and the system temporary directory, that lies outside the repository (a `TMPDIR` inside
the checkout is not used), that nobody but the user and root can write or
write above (group- and world-writable ancestors are refused, a sticky bit
does not count: `/tmp` on Linux is never used), and above which no
`package.json`, `package-lock.json`, `npm-shrinkwrap.json`,
`pnpm-workspace.yaml`, `.pnpmfile.cjs`, `.pnpmfile.mjs` or `node_modules`
exists. (`.npmrc` is not on that list: with `--prefix=.` and the
workspace file neither package manager reads one above the copy, and the
user configuration of the child is the `.npmrc` of its temporary `HOME`.)
When none qualifies, `--apply` stops
(`SCRATCH_DIR`).
`CODE_AUDIT_FIX_TMPDIR` names the directory instead; then who can write
above it is the operator's responsibility, and the other two conditions
still hold.

**What it copies.** The `package.json` of the project and of each workspace
the lockfile names, the lockfile, and for pnpm a `pnpm-workspace.yaml`
reduced to a fixed list of data keys. Each is read as a regular file whose
path contains no symbolic link. A copied manifest holds a fixed list of
members and nothing else: `name`, `version`, `private`, the dependency
sections, `overrides`, `resolutions`, `peerDependenciesMeta` and
`dependenciesMeta` cut down to one flag each, `bundleDependencies` as
names, a relative `publishConfig.directory`, `workspaces` as written by
the tool, and the `pnpm` field reduced to data keys. `scripts`,
`packageManager`, `devEngines` and `engines` are not on the list
(`engines.runtime` made pnpm fetch a runtime from `nodejs.org`), nor is
any member the list does not name. What npm records of the left-out
members in the lockfile (`license`, `bin`, `engines`, ... of the entry of
the project) is put back from the original lockfile before it is compared
and written. The workspaces of the copy are written by the tool:
`packages` of the copied `pnpm-workspace.yaml` and `workspaces` of the
copied root `package.json` are exactly the project directories of the
lockfile, each a relative path inside the project; no pattern of the
repository is given to the package manager, so it loads no `package.json`
that was not copied and checked.

**What it never copies.** `.npmrc`, `.pnpmfile.cjs`, `.yarnrc` and
`.yarnrc.yml`, patch files, `node_modules`, sources, and any key of
`pnpm-workspace.yaml` or of the `pnpm` field that names a program or a
file (`pnpmfile`, `configDependencies`, `patchedDependencies`, ...). So the
repository cannot redirect the registry, add a hook or select another
package-manager version. `--npmrc <file>` gives the operator's registry
configuration and must point outside the audited root.
Its proxy lines are acted on by the proxy of the command and are not in
the copy the package manager reads.
`--use-repo-npmrc` is the explicit exception: it takes the registry,
scope-registry and credential settings and a few resolution switches of
the repository's `.npmrc`, and is named in the result. A registry the
repository chooses then serves the metadata the versions are picked from,
and is trusted to: the option hands that choice to the repository.
`strict-ssl` is not taken (a repository does not switch off TLS
verification), no proxy key is, and a registry it names with `http:` is
not reached. The file is not
passed on: it is cut into lines where npm's ini parser cuts it (at a lone
carriage return too, and at U+2028 and U+2029), and a new file is written
with one `key=value` line per pair whose key is on the list and whose
value is one that key may have. A value with a control character, white
space, an unmatched quote, `;`, `#`, `\` or `$` is dropped (`${VAR}` would
be replaced from the child's environment), and so are every other key and
everything from a `[section]` header on.

**What it refuses** (exit code 2, nothing written): a run scanned with
`--untrusted`; a `pull_request` or `pull_request_target` event
(`GITHUB_EVENT_NAME`); run files that fail the checks of `verify-fix`; a
run that an earlier `--apply` already wrote to the project from; a
lockfile or manifest that is not what the scan read; uncommitted changes in
a file it would write, or a file that git ignores; a dependency spec that
is not a registry version, range or tag in the lockfile, in any section,
`overrides` or `resolutions` of a copied `package.json`, or in
`pnpm-workspace.yaml`, read before any process is started. That check is a
list of what is accepted (a SemVer range, a dist-tag, `npm:<name>@<range or
tag>`, `workspace:` with `*`, `^`, `~` or a range, `catalog:`), not of what
is refused: every other form (git in any spelling, a URL, a path, a tarball
name, `jsr:` and any other protocol) can make the package manager start
git, contact another host or read a file outside the copy, and resolving a
git dependency can run its `prepare` script. Also refused: a workspace
pattern that is absolute or has a `..` part; pnpm `patchedDependencies` or
a pnpmfile; a `package.json` that
declares a package to be changed differently from the lockfile; a manifest
or lockfile behind a symbolic link; a `.code-audit-ignore` that is a
symbolic link, larger than 1 MiB or not valid; a missing or too old
package manager, one inside the repository or a git work tree around it,
or one that rewrites the lockfile in another format; no directory for the
copy that qualifies (above); a proxy that cannot be started, or an
upstream proxy that is not http or https; a git that is a file of the
repository, or that names another top level than a directory found above
the root; `--npmrc` inside the audited root; Windows. Each refusal ends with
its code; the list is in
[dependency-fix.md](dependency-fix.md#refusal-and-error-codes).

**What it checks before writing.** First it asks OSV.dev about the
original lockfile: which advisories the installed versions have and which
versions fix them is taken from that answer, never from the run directory.
The version a package is moved to, and what is listed as closed and as
left open, are computed from every advisory the answer reports for the
installed version, except those the project's own `.code-audit-ignore` and
VEX files set aside; a package for which that leaves nothing a patch or
minor upgrade fixes is left alone.
Then, on the copy: the targeted advisories are gone and no changed entry
has an advisory the original lockfile did not have or is a malicious
package (a second OSV.dev query; a changed entry that is a malicious
version is rejected whatever the lockfile had under that name before); changed entries are downloaded over https
from the registry in use, a scope registry only for packages of its scope,
plain http only when the operator's own `--npmrc` names the registry so;
only the lockfile changed in the copy, and for pnpm its `settings` block is
the one it was; every reference of the lockfile that is written is a
registry version (pnpm `snapshots` and npm dependency specs included: a
path, a link, git or a URL that registry metadata asked for rejects it,
`non-registry-reference`), and no version that stays got another
integrity hash; the proxy refused no host and the package manager asked
for no git; and no package the project declares itself moved by a major
or possibly breaking step without being targeted (every entry that moved
is listed with the size of its step; such a step of a package only other
packages use is listed and named in the pull request text, not refused). The advisories the project's own ignore file and VEX statements
set aside are named in the result and the pull request text, with the
sentence that they shaped the target. All of this is done on the text that is written back: it is put into the
copy and read from there, and its hash is compared again at the moment
of writing (`CHECKED_BYTES`). A check counts only when every package version it is about
was sent to OSV.dev and answered completely: when OSV.dev cannot be
reached, when a batch answer is cut short, empty or continues on another
page, when the record of an advisory is not one (another identifier, a
member of another type than documented), or when the dependency check does
not read the changed lockfile (it grew over 1 MiB), nothing is written.
Then each project file is replaced through a temporary file and a rename
and keeps its read, write and execute bits (no setuid, setgid or sticky
bit); a file
that changed in the meantime stops the write, and a failed write restores
the files already written.

**What it does not protect against.**

- The package manager itself, the registry host and the metadata it
  serves are trusted for resolution, as they are when the operator runs
  `npm install`. A registry that serves a malicious version of a package
  under the fixed version number is outside what a lockfile-only update
  can see; no code of it runs here, but the pull request brings it in.
  With `--use-repo-npmrc` that registry is one the repository chose, and
  it is trusted for what the package manager does with its metadata too.
- Metadata that names a dependency as `file:<path>` or `link:<path>`
  makes npm before 11 and pnpm read a `package.json` or a tarball at
  that path on the operator's machine while resolving (npm 11 refuses
  first; pnpm's `block-exotic-subdeps` did not prevent the read). Nothing
  of the file is kept, printed or written by this command (the output of
  such a run is not kept); names from it can go to the registry in the
  requests of the package manager.
- With `--use-repo-npmrc` a registry on this machine, at a private or
  link-local address or with a single-label name is refused; a public
  host name is accepted whatever it resolves to.
- The confinement of the child is by its `PATH` and its proxy settings,
  not by the operating system (above).
- The project's `.code-audit-ignore` and VEX files shape the targets:
  whoever can write them on the branch that is fixed can keep an advisory
  out of the choice. What they set aside is named in the result.
- The plan comes from the run directory, which is not integrity-protected
  (below), and whose digest does not cover every field of a finding
  (`aliases`, `fixedVersion`). `--apply` therefore takes from it only which
  package versions to look at. A forged run (or one that is older than the
  advisories of today) can make it skip a package version, or look at one
  for which OSV.dev then reports nothing to fix. It can also change which
  advisories the result labels "reported since the scan", because that
  label compares the answer of OSV.dev with the run. It cannot put text on
  a command line, cannot choose the version a package is moved to, cannot
  limit the advisories that version is chosen from or that are listed as
  left open, cannot set an advisory aside (only `.code-audit-ignore` and
  the VEX files of the project do, read from the project; a verdict of the
  run does not), and cannot make a new advisory or a malicious package
  count as known: all of that comes from the OSV.dev queries of the same
  invocation.
- OSV.dev is trusted for what it answers. A result that continues on
  another page is not followed (`fix --apply` then writes nothing; `scan`
  reads the first page).
- `fix-pr.md` holds fixed phrases, package names, versions and advisory
  identifiers; no advisory text. Every value from the repository, an
  advisory or a registry is a code span that the value cannot close, so it
  cannot mention a user, link a URL or reference an issue in a pull
  request; zero-width and bidirectional control characters in a value are
  written as `<U+200B>`, there and on the terminal. The text is at most
  60000 bytes, cut between rows only. A package name is still chosen by
  whoever publishes the package.
- A project whose `.code-audit-ignore` or VEX files set an advisory aside
  is believed, as it is by `scan`: `fix --apply` is refused for runs
  scanned with `--untrusted`, and is meant for repositories the operator
  trusts.
- It does not run the project's tests. Whether the upgrade breaks the
  project is shown by the project's own CI on the pull request.

`scan` is not changed by any of this: it starts no package manager and
writes only its run directory.

## Run directories are not trusted

`.audit/`, a run directory and every file in it are part of the repository
being audited. Later commands therefore take nothing on trust from them:

- A run id is resolved only as `<root>/.audit/<run-id>` of the current
  directory or of `--root <dir>` (MCP: the `root` argument, the root of the
  `audit_start` call, or the base directory - all inside the base). A run
  directory that is a symbolic link leaving
  `<root>/.audit` is refused; the MCP tools accept ids only, never paths.
- The audit root is the directory that contains `.audit`, not the root
  written in `run.json`. For a run directory elsewhere (`--out`, a copy),
  `read`, `search` and `add-finding` need `--root <dir>` naming the root
  recorded in the run; `baseline` needs `--output <file>`.
- Rules come from the bundled rule set, or from `--rules <dir>` on that
  command line. A `rulesDir` in `run.json` is not loaded; a warning says when
  the rule set in use differs from the one recorded (by hash) at scan time.
- Every JSON file is validated before use. An invalid `.audit/index.json` is
  rebuilt with a warning; an invalid run file ends the command with exit 2.
- Files are written to a new temporary file and renamed into place, so a
  symbolic link planted at `report.md`, `latest/report.md`, `index.json` or a
  baseline path is replaced, never written through. A scan refuses to write
  when `.audit`, an `--out` inside the root, or `latest/` is a link that
  leaves the root.
- The entry inventory and its ledger (`surface.json`, `surface-ledger.json`,
  `read-receipts.json`; see [surface.md](surface.md)) are display only: no
  count, exit code, SARIF result or upload field is computed from them, so a
  forged one can make the "Entry coverage" lines of a report wrong and
  nothing else. A ledger or receipts file that is not valid, is a symbolic
  link or belongs to another run is not used (every entry is then
  unexamined). A ledger with valid, hand-written records cannot be told from
  a real one: it is a working record, not proof. Entry paths and handler
  names are repository text: masked, with control characters made visible,
  and wrapped as untrusted content by the MCP tools.

## The tool's own files inside the project

Earlier reports are not audited. Besides `.audit/`, the inventory skips the
tool's output files in any directory it recognises as one of its run
directories by content (a `run.json` that names this tool next to a
`findings.json`; the `latest/` copies; the `state.json` of an unfinished
run), so `--out reports/` inside the project is safe to reuse. The marker is
data in the audited repository, so it decides little: only the fixed output
file names (`run.json`, `findings.json`, `coverage.json`, `state.json`,
`report.md`, `report.html`, `results.sarif`, `verdicts.json`, `agent-findings.json`) are
exempt from rule matching (a report quotes vulnerable code), each one is
listed in `coverage.json` with the reason `code-audit output`, and any other
file in such a directory is scanned as usual. The exempt files still go
through every secret detector: genuine output holds secrets only in masked
form (masked values are passed over), so a credential next to a planted
`run.json` is found. The cover carries a `WARNING` with the number of such
files.

Files that `code-audit install` writes verbatim (the skill and command files:
`.claude/skills/code-audit/SKILL.md`, `.claude/commands/audit.md`,
`.opencode/skills/code-audit/SKILL.md`, `.opencode/commands/audit.md`,
`.dsh/skills/code-audit/SKILL.md`, `.agents/skills/code-audit/SKILL.md`) are
skipped (reason `code-audit adapter file`) only when their content is
identical to what this version of the tool ships; a copy with one changed
byte is audited like any agent instruction file. `.code-audit/installed.json`
lives in the project and decides nothing. Files the installer merges its
entry into (`.mcp.json`, `AGENTS.md`, `opencode.json` / `opencode.jsonc`,
`.codex/config.toml`, `dsh/cordis.patch.yml`) hold user content and are
always scanned in full; the tool's own entry in them produces no finding.

## Host adapter installation

`code-audit install` writes into a project that may have been prepared by
someone else. It plans first and writes second (a refusal changes nothing),
takes the MCP command only from the command line or the default (never from
a file in the project), refuses symbolic links at target paths and
directories that lead out of the project, leaves entries it did not write
alone unless `--force` is given, and keeps one backup of every replaced file
under `.code-audit/backups/`. It never writes to user-level configuration
(`~/.claude`, `~/.codex`, `~/.config/opencode`). Details per host are in
`adapters/<host>/README.md`.

## Reporting a vulnerability

Report vulnerabilities in code-audit privately through GitHub security
advisories: open the repository's **Security** tab and choose **Report a
vulnerability**
(<https://github.com/oliver-zhao/code-audit/security/advisories/new>). Do
not open a public issue for them. See [SECURITY.md](../SECURITY.md) for what
to include and what counts as a vulnerability.

### Run files and `verify-fix`

Run directories are not integrity-protected. `verify-fix` refuses to check
(`inconclusive`, `run-files-modified`) when findings.json or lines.json no
longer match the digest the scan wrote into run.json (and the first check
copied into verdicts.json), but whoever can write the run directory can
rewrite all of them consistently. A `not_detected` result is never proof of
a fix; see [reports.md](reports.md#fix-verification).
