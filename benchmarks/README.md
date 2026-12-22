# Benchmarks

Small, realistic projects with known answers. They measure how many real
vulnerabilities the built-in rules find (recall) and how many of the reported
findings are right (precision), and CI fails when either drops.

The projects are **data**: they are scanned, never built or run. Do not
install their dependencies, do not run their scripts, do not deploy their
configuration. Everything here was written for code-audit and is licensed
like the rest of the repository (Apache-2.0); no code was copied from OWASP
Benchmark, Juliet, DVWA or other test suites.

| Project | Language / framework | What it is |
|---|---|---|
| `python-flask-notes` | Python, Flask, Jinja | Team notes service: search, attachments, imports, login |
| `node-express-shop` | JavaScript, Express, pg, MongoDB | Shop API: orders, products, accounts, admin tools |
| `java-spring-library` | Java, Spring Boot | Library catalogue API, security configuration, properties |
| `go-nethttp-files` | Go, net/http | File sharing daemon |
| `csharp-aspnet-tickets` | C#, ASP.NET Core, Razor | Ticket desk API, views and settings |
| `rust-axum-links` | Rust, axum, sqlx | URL shortener |
| `c-logd` | C, POSIX sockets, OpenSSL | UDP log collector with a TLS forwarder |
| `infra-terraform-k8s` | Terraform (AWS), Kubernetes, Dockerfile, Compose | Infrastructure of a small web service |
| `github-actions-ci` | GitHub Actions | CI, release, triage and bot workflows |
| `agent-skill-pack` | Claude Code skills, commands, agents, hooks, MCP config | An agent pack with useful and malicious parts |
| `mcp-server-tools` | TypeScript, MCP SDK | MCP server with workspace, tracker, database and utility tools |

The current numbers are in [RESULTS.md](RESULTS.md) (machine-readable:
[results.json](results.json)).

The same projects and answers are used to measure an AI agent with and
without code-audit: see [docs/agent-benchmark.md](../docs/agent-benchmark.md)
(a manual tool that calls a model; not part of CI).

## Layout

    benchmarks/<project>/
      code/            the project; scanned as its own root
      expected.json    the answers

`code/` is scanned on its own (`scan benchmarks/<project>/code`), so the
paths in `expected.json` are relative to `code/` and the directory names
`benchmarks/` and `code/` play no part in path classification.

## expected.json

```json
{
  "project": "node-express-shop",
  "language": "javascript",
  "framework": "Express",
  "description": "...",
  "findings": [
    { "file": "src/lib/db.js", "line": 21, "cwe": "CWE-89", "kind": "finding",
      "note": "status concatenated into SQL", "snippet": "const sql = \"SELECT id, total ..." },
    { "file": "src/routes/orders.js", "line": 35, "cwe": "CWE-22", "kind": "finding",
      "note": "query value joined into the file path", "snippet": "res.sendFile(file);", "lines": [34, 35] }
  ],
  "mustNotReport": [
    { "file": "src/lib/db.js", "line": 27, "reason": "parameterized query", "snippet": "const result = await pool.query(..." }
  ],
  "dependencies": [
    { "file": "package.json", "line": 20, "package": "node-serialize", "advisories": ["CVE-2017-5941"],
      "note": "unserialize() runs embedded functions; no fixed version", "snippet": "\"node-serialize\": \"0.0.4\"," }
  ]
}
```

- `findings` are real vulnerabilities. `cwe` is one CWE or a list of
  acceptable ones; `ruleId` may be given instead or as well (a finding of that
  rule matches whatever its CWE). `kind` is `finding` (default) or `hotspot`.
  `line` is the line of the flaw. `lines: [start, end]` (inclusive, must
  contain `line`) is the accepted range where one flaw spans several lines:
  the `path.join` line before the `sendFile` line, a Terraform block whose
  scanner anchor is the `ingress {` line, a multi-line statement. One
  vulnerability is one entry; a line with two different flaws (a password and
  `sslmode=disable` in one connection string) has two entries.
- `mustNotReport` are safe look-alikes: parameterized queries next to the
  concatenated ones, argument vectors next to shell strings, checked paths
  next to unchecked ones, and so on. `reason` says why the line is safe. A
  `mustNotReport` line may not lie inside the `lines` of a finding.
- `dependencies` are packages with known advisories in the manifests
  (`kind` "sca"). They are scored separately and only by an online run
  (`--online`, see below); the offline CI run lists their number as "not
  scored". The manifests keep their vulnerable pins on purpose: two of them
  (`node-serialize`, `libxmljs`) have no fixed version, and the code calls
  the vulnerable function.
- `snippet` is the start of the text of `line`. `scripts/benchmark.mjs`
  refuses to score when a line no longer starts with its snippet, so edits
  that move lines cannot silently shift the answers. Update the line numbers
  (and snippets) together with the code.

## Scoring

`node scripts/benchmark.mjs` (after `pnpm build`) scans every project with

    code-audit scan benchmarks/<project>/code --untrusted --engines builtin --no-ignore-file \
      --no-baseline --offline --no-external --format json

`--untrusted` makes sure that nothing inside a project changes its own score:
inline `code-audit:ignore` comments, ignore files and baselines are not
honoured, default-excluded directories are read and path context does not
lower findings. `benchmark.test.ts` also refuses any `code-audit:ignore`
comment, `.code-audit-ignore` or `.code-audit-baseline.json` under
`benchmarks/`.

and compares `findings.json` with `expected.json`:

- **Reported** means a finding (kind `finding`) at confidence `medium` or
  `high` that is not suppressed (an inline `code-audit:ignore` keeps a
  finding in `findings.json` with status `suppressed`; it does not count).
  Low-confidence candidates and hotspots are not reported findings.
  Dependency advisories (category `sca`) are scored separately.
- **Duplicates** count once: reports with the same file, start line and CWE
  family (one rule twice, or two rules for the same flaw) are one report.
- A report **matches** an expected entry when it is in the same file, its
  **start line** is the entry's `line` or inside its `lines` range, and its
  CWE is in the same CWE family as one of the entry's CWEs (or its rule id
  equals `ruleId`). The end line of a report plays no part. The families are
  listed in `scripts/benchmark-score.mjs` (`CWE_FAMILIES`): CWEs that name
  the same weakness at different levels of the hierarchy, such as CWE-77/78
  (command injection) or CWE-327/328/916 (weak hash or cipher). Process
  privileges (CWE-250/269) and resource permissions (CWE-732/276/552) are
  separate families; entries that are both (an IAM policy or RBAC role that
  grants everything) list both CWEs.
- A report answers **at most one** entry: the matching entry whose `line`
  is its start line, else the nearest. A report whose start line is a
  `mustNotReport` line is a false positive, whatever else it matches.
- **TP** (recall side): expected entries answered by at least one reported
  finding. An entry of kind `hotspot` is also found by a hotspot or a
  low-confidence finding. **FN**: the other entries; the subset that a
  hotspot or a low-confidence finding with the right CWE pointed at is shown
  as "missed, seen as hotspot/low".
- **FP** (precision side): reported findings that answer no expected entry,
  on a `mustNotReport` line or on an unannotated line. The annotations are
  meant to be complete for the real vulnerabilities in the code, so an
  unannotated report is a false positive. If you find a real flaw that is
  not annotated, annotate it.
- **Recall** = TP / (TP + FN); **precision** = matching reports /
  (matching reports + FP); "safe lines reported" is the number of
  `mustNotReport` lines on which a reported finding starts.
- **Classes**: each expected entry belongs to the CWE family of its first
  CWE. RESULTS.md lists the ten classes with the lowest recall among those
  with at least three entries, and the smaller classes where nothing was
  found.

The scan is offline and uses only the built-in engines, so the result is
deterministic: the same code and rules give the same `results.json`.

Other runs, not used by CI:

- `--engines builtin,opengrep` scores a run with Opengrep as well (when it is
  installed) and writes `results.builtin+opengrep.json` /
  `RESULTS.builtin+opengrep.md`.
- `--online` drops `--offline`, so dependency advisories are looked up on
  OSV.dev, and also scores `dependencies` (a package counts as found when an
  `sca` finding names it in the same manifest; advisories for packages not
  annotated are counted as unexpected). It writes `results.online.json` /
  `RESULTS.online.md`. The result depends on the advisory database of the
  day, which is why CI does not use it.
- `--rules <dir>` scans with another rule directory. It cannot be combined
  with `--update`; it exists to try the gate against a modified rule set.

**A note on CWE choices.** Where a weakness has several reasonable CWEs, the
annotations mostly use the one the built-in rules use (for example CWE-1021
for a skill that asks to be used for every task, CWE-552 for a filesystem
MCP server rooted at `/`, CWE-320 for disabled key rotation). Another
scanner that files the same flaw under a different CWE outside the family is
scored as a miss plus a false positive; compare such runs by the missed and
false-positive lists in RESULTS.md, not only by the percentages.

## CI gate

The `Node 24 on ubuntu-latest` job runs

    node scripts/benchmark.mjs --check

It compares the run with the committed `results.json` entry by entry and
fails when

- an expected finding that the baseline found is missed now, or its
  annotation was removed or changed;
- a project finds fewer expected findings than in the baseline (including a
  project that disappeared);
- a reported finding starts on a `mustNotReport` line where the baseline had
  none;
- overall recall or precision is more than 2 percentage points below the
  baseline (an additional check; it also catches many new unannotated false
  positives, which are otherwise listed but do not fail);
- `RESULTS.md` is not the rendering of `results.json`.

Every lost or new entry and every new or removed false positive is printed.
Changes that only improve the result pass and print a reminder to update the
baseline:

    pnpm build && node scripts/benchmark.mjs --update

and commit `benchmarks/results.json` and `benchmarks/RESULTS.md`. Accepting a
loss works the same way: `--update` records it, and the diff of RESULTS.md in
the same change shows which findings were lost. Review that diff like code.

## Exclusions

- The repository's own scan skips this directory through an entry in
  `.code-audit-ignore` (`benchmarks/**`, with its reason). The findings stay
  listed as suppressed in that report.
- `.gitattributes` marks `benchmarks/**` as `linguist-vendored`, so the
  projects do not count in the repository's language statistics. GitHub's
  dependency graph still reads the manifests; alerts for them are expected
  (see SECURITY.md).
- The rule tests use `fixtures/` only. `pnpm test` reads `benchmarks/` in
  one file, `packages/core/test/benchmark.test.ts`: it validates every
  `expected.json` against its code, checks the scoring code, scans
  `python-flask-notes` with the built CLI and applies the gate's rules to it
  (a lost finding or a new finding on a safe line fails `pnpm test` too;
  improvements pass), and runs `--check` with `js-path-traversal-request`
  removed from a copy of the rules to prove that the gate fails.
- No project contains a lockfile.

## Adding a project or an annotation

1. Write the code under `benchmarks/<name>/code/` in the normal style of the
   framework. Avoid directory names that the scanner treats as tests,
   examples or docs (`test/`, `tests/`, `examples/`, `example/`, `docs/`,
   `fixtures/`, `vendor/`, ...) unless that is what you want to measure:
   findings there are lowered by path context.
2. Mix real flaws with safe code that looks similar. Annotate every real
   flaw, including ones the scanner does not find, and add `mustNotReport`
   entries for the safe look-alikes.
3. Do not adapt the code or the annotations to what the scanner reports. The
   point is to measure the rules, and a low number is the input for the next
   rule change.
4. Run `node scripts/benchmark.mjs --update` and commit the result.
