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
  "project": "python-flask-notes",
  "language": "python",
  "framework": "Flask",
  "description": "...",
  "findings": [
    { "file": "notes/app.py", "line": 86, "cwe": "CWE-89", "kind": "finding",
      "note": "search term formatted into SQL", "snippet": "cur.execute(f\"SELECT id, title ..." },
    { "file": "src/routes/orders.js", "line": 35, "cwe": "CWE-22", "kind": "finding",
      "note": "query value joined into the file path", "snippet": "res.sendFile(file);", "lines": [34] }
  ],
  "mustNotReport": [
    { "file": "notes/app.py", "line": 104, "reason": "bound parameters", "snippet": "cur.execute(\"SELECT * ..." }
  ]
}
```

- `findings` are real vulnerabilities. `cwe` is one CWE or a list of
  acceptable ones; `ruleId` may be given instead or as well (a finding of that
  rule matches whatever its CWE). `kind` is `finding` (default) or `hotspot`.
  `line` is the line of the flaw; `lines` lists other lines of the *same*
  flaw that a scanner may reasonably point at (the line that builds the path
  that the next line opens, the first line of a multi-line statement). One
  vulnerability is one entry.
- `mustNotReport` are safe look-alikes: parameterized queries next to the
  concatenated ones, argument vectors next to shell strings, checked paths
  next to unchecked ones, and so on. `reason` says why the line is safe.
- `snippet` is the start of the line's text. `scripts/benchmark.mjs` refuses
  to score when a line no longer starts with its snippet, so edits that move
  lines cannot silently shift the answers. Update the line numbers (and
  snippets) together with the code.

## Scoring

`node scripts/benchmark.mjs` (after `pnpm build`) scans every project with

    code-audit scan benchmarks/<project>/code --offline --no-external --engines builtin \
      --no-ignore-file --no-baseline --format json

and compares `findings.json` with `expected.json`:

- **Reported** means a finding (kind `finding`) at confidence `medium` or
  `high`, the set the report counts by default. Low-confidence candidates and
  hotspots are not reported findings.
- A report **matches** an expected entry when it is in the same file, its line
  range covers `line` (or one of `lines`), and its CWE is in the same CWE
  family as one of the entry's CWEs (or its rule id equals `ruleId`). The
  families are listed in `scripts/benchmark-score.mjs` (`CWE_FAMILIES`): CWEs
  that name the same weakness at different levels of the hierarchy, such as
  CWE-77/78 (command injection) or CWE-327/328/916 (weak hash or cipher).
- **TP** (recall side): expected entries matched by at least one reported
  finding. An entry of kind `hotspot` is also found by a hotspot or a
  low-confidence finding. **FN**: the other entries; the subset that a
  hotspot or a low-confidence finding with the right CWE pointed at is shown
  as "missed, seen as hotspot/low".
- **FP** (precision side): reported findings that match no expected entry,
  whether they fall on a `mustNotReport` line or on an unannotated line. The
  annotations are meant to be complete for the real vulnerabilities in the
  code, so an unannotated report is a false positive. Precision counts
  reports: two rules reporting the same flaw are two correct reports.
- **Recall** = TP / (TP + FN); **precision** = matching reports /
  (matching reports + FP); "safe lines reported" is the number of
  `mustNotReport` lines with a reported finding.
- **Classes**: each expected entry belongs to the CWE family of its first
  CWE. RESULTS.md lists the ten classes with the lowest recall among those
  with at least three entries, and the smaller classes where nothing was
  found.

The scan is offline and uses only the built-in engines, so the result is
deterministic: the same code and rules give the same `results.json`.
`node scripts/benchmark.mjs --engines builtin,opengrep` scores a run with
Opengrep as well (when it is installed) and writes `results.builtin+opengrep.json`
/ `RESULTS.builtin+opengrep.md`; CI uses only the built-in run.

## CI gate

The `Node 24 on ubuntu-latest` job runs

    node scripts/benchmark.mjs --check

which fails when overall recall or precision is more than 2 percentage points
below the committed `results.json`. Improvements pass and print a reminder
to update the baseline:

    pnpm build && node scripts/benchmark.mjs --update

and commit `benchmarks/results.json` and `benchmarks/RESULTS.md`. Update the
baseline in the same change as the rule change that moved it, so the diff of
RESULTS.md shows which findings were gained or lost.

## Exclusions

- The repository's own scan skips this directory through an entry in
  `.code-audit-ignore` (`benchmarks/**`, with its reason). The findings stay
  listed as suppressed in that report.
- The rule tests use `fixtures/` only; nothing under `benchmarks/` is read by
  `pnpm test` except `packages/core/test/benchmark.test.ts`, which checks the
  annotation files and the scoring code.
- No project contains a lockfile, so dependency advisory scans have nothing
  to resolve here.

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
