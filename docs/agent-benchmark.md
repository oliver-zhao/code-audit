# Agent benchmark

`scripts/agent-benchmark.mjs` measures how many of the known vulnerabilities
in [benchmarks/](../benchmarks/README.md) an AI agent finds, with and without
code-audit. It is a developer tool: it is not part of the scan engine, it is
never run in CI, and the arms with an agent **call a model and cost money**.
The scan engine itself still calls no model.

## Arms

| Arm | What runs | Model |
|---|---|---|
| A0 | The rules alone: `scripts/benchmark.mjs`, the CI scoring, unchanged | none |
| A1 | An agent with its own read and search tools, no code-audit | yes |
| A2 | An agent with the skill text of release 0.9.2 and the code-audit MCP server | yes |
| A3 | A2 plus the method guide (`audit_guide`) | yes; skipped until the server has the tool |
| A4 | A3 plus the entry inventory (`audit_surface`, `audit_cover`) | yes; skipped until the server has the tools |

An arm below a step does not get that step's tools even when the server has
them, so that A2 stays the same baseline after later releases.

The agent runs on one of two hosts, chosen with `--host`: the Claude Code
CLI (`claude`, the default) or the Codex CLI (`codex`). Each host has its own
adapter file (`scripts/agent-benchmark-claude.mjs`,
`scripts/agent-benchmark-codex.mjs`); results of two hosts are two
experiments and go to two output directories.

Each agent arm runs every project at least 3 times (`--repeats`, default 3).
The report gives recall as mean, minimum and maximum over the repetitions and
a Wilson 95% interval. **A difference seen in one run is not a result.**

## Running it

```bash
pnpm build
```

No model, no cost:

```bash
node scripts/agent-benchmark.mjs --arms A0
```

```bash
node scripts/agent-benchmark.mjs --replay packages/core/test/recorded/agent-benchmark
```

```bash
node scripts/agent-benchmark.mjs --arms A1,A2 --project node-express-shop --dry-run
```

`--replay <dir>` scores recorded runs again (after a change to the scoring,
or to look at an old run); it starts nothing. `--dry-run` prints the planned
runs, the command line and the cost ceiling, and starts nothing.

With a model (costs money; nothing starts without `--yes-spend`):

```bash
node scripts/agent-benchmark.mjs --arms A1,A2 --project node-express-shop --yes-spend
```

- `--max-budget-usd` (default 1.5) is the hard cap of **one** run, enforced by
  the agent CLI. `--total-budget-usd` stops the script from starting a run
  whose cap could take the sum past it; a run that reports no cost is charged
  its whole cap. The ceiling of a plan is runs x cap, printed by `--dry-run`.
- `--timeout-min` (default 20) is the wall-clock limit of one run, and
  `--max-tool-calls` (default 200) stops a run that keeps calling tools.
- **On a subscription there is no dollar cap.** With `--auth login`, and
  always on Codex, the run is paid from the account's subscription: the
  limits are the number of runs, the time limit and the tool-call cap. When a
  run ends on the account's usage limit the script stops and retries nothing.
- `--model` (default `claude-sonnet-5-5`, on Codex `gpt-6-luna`) is the model of the agent. Results
  of different models are different experiments; do not mix them in one
  output directory.
- The credential comes from `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`
  (`claude setup-token` prints one for a subscription). With `--auth login`
  the agent CLI uses your own login and so your own configuration directory;
  see "Isolation" for what that changes.

Results go to `.audit/agent-benchmark/<time>/` (git-ignored) or `--out`:

    SUMMARY.md, summary.json          the report
    A0/result.json                    the rule scores
    A1/<project>/run-<n>/stream.jsonl the event stream of the agent (every tool call)
    A1/<project>/run-<n>/meta.json    arm, model, command line (prompt shortened, environment as names only)
    A2/<project>/run-<n>/audit-findings.json  findings.json of the scan the agent drove

Keep the directory of a paid run: `--replay` can score it again for free.

## Scoring

By program; no judge model.

A reported finding answers an expected entry of `expected.json` when it is in
the same file, in the same CWE family (the families of
`scripts/benchmark-score.mjs`), and its line is inside the entry's accepted
lines or within 5 lines of them (`--tolerance`). An agent rarely anchors a
finding on the line a rule does; the tolerance is for this benchmark only and
the CI scoring keeps its exact lines. A0 is scored by the CI scoring.

Each report is decided in this order: an exact answer; else a
`mustNotReport` line (a **false positive**); else an answer within the
tolerance; else **unverified**. One report answers one entry, the nearest.

The annotations do not claim to list every flaw of a project, so a report
outside them is "to be checked by a person", not a false positive. Precision
is therefore two numbers: the lower bound counts every unverified report as
wrong, the upper bound counts every one as right. The unverified reports are
listed in `SUMMARY.md`; checking them by hand narrows the bounds (and may add
an annotation).

What counts as reported:

- A1: the `findings` of the JSON block that ends the agent's last message.
- A2 and later: that block, plus the scan's own findings that the default
  report shows (kind finding, confidence medium or high) unless the agent's
  last verdict on one is `false_positive`, plus hotspots and low-confidence
  findings whose last verdict is `confirmed` or `likely`, plus what the agent
  added with `audit_add_finding`. Dependency advisories are not scored.

### Where a miss was lost

Every missed entry is put into one of five stages, read from the tool-call
log of the run, without a model. A miss gets the latest stage the run reached:

1. **Entry never listed**: the file never came up in a listing, a search or
   the scan.
2. **Listed, but the code was never read**: the file came up; no read or
   search hit covered the entry's lines.
3. **Read, but no conclusion**: the lines were shown to the agent; there is
   no finding and no dismissal near them.
4. **Concluded, but dismissed as a false positive**: an `audit_verdict`
   `false_positive`, or an item of the answer's `dismissed` list, within the
   tolerance of the entry.
5. **Reported at the wrong place or with the wrong type**: an unmatched
   report in the file with the right lines and another CWE family, or with
   the right family outside the tolerance.

The stages say what to improve next: 1 and 2 are a coverage problem (step
four), 3 and 4 a method problem (step three), 5 mostly a problem of the
answers or the matcher and worth a look by hand.

## Isolation

What a run gets, and how:

| Rule | How |
|---|---|
| The agent never sees the answers | Only `benchmarks/<project>/code/` is copied to a new temporary directory; that copy is the working directory |
| No command execution, no network tool | `--restricted` and `--tools Read,Grep,Glob`: no Bash, no WebFetch, no WebSearch; file tools confined to the working directory |
| No other MCP server | `--strict-mcp-config` with a configuration written for the run: empty for A1, the code-audit server for A2 and later |
| No skills, commands or hooks of the user | `--disable-slash-commands`; `--restricted` ignores user, project and local settings |
| The user's global configuration is not loaded | The CLI gets an empty configuration directory (`CLAUDE_CONFIG_DIR`) and an empty `HOME`; its environment is built from nothing (`PATH`, the credential, and switches that turn telemetry and updates off) |
| Nothing is asked, nothing is approved | `--permission-mode dontAsk --permission-prompts none`: what is not allowed is denied |
| The scan cannot reach the network | The MCP server process is started with `scripts/agent-benchmark-nonet.mjs`, which makes `fetch` and TCP connections fail, whatever `offline` value the agent passes |
| Cost | `--max-budget-usd` per run, a total cap in the script, a time limit |
| No trace in the user's sessions | `--no-session-persistence`; the temporary directory is removed after the run |

After a run the script checks the session's own tool list. A run whose
session had any tool the arm does not allow, or an MCP arm whose server was
not connected, is **not counted** and is named in the report.

The model API itself is, of course, reached: the prompt, the benchmark code
the agent reads and the skill text go to the model provider. Do not point
this script at code that must not leave the machine.

With `--auth login` the CLI reads your own configuration directory to find
the login. `--restricted` still ignores the settings files and
`--strict-mcp-config` your MCP servers, but this mode was not exercised (see
below); prefer a token in the environment. Whatever the mode, a session that
had another MCP server or another tool is not counted.

### Codex

Codex has no read and search tools: the agent reads files with shell
commands, so "no command execution" cannot hold on this host. What holds
instead:

| Rule | How |
|---|---|
| The shell can read the working directory and nothing of yours | A permission profile given on the command line (`default_permissions`, `permissions.bench.filesystem`): read access to the copy of `code/` and to the minimal system paths a shell needs; no home directory, no repository |
| No write, no network | The same profile: Codex runs every command in its sandbox |
| Nothing is asked | `approval_policy="never"`: what the sandbox refuses stays refused |
| The user's configuration is not loaded | `--ignore-user-config` (no `config.toml`, so none of your MCP servers), `--ignore-rules`, `--no-read-memories`, `project_doc_max_bytes=0` (no `AGENTS.md`), `--ephemeral` |
| No other tools | `--web-search disabled`, `--no-subagents`, and the features `apps`, `plugins`, `browser_use`, `computer_use`, `image_generation`, `hooks`, `goals` disabled |
| The code-audit server | Given with `-c mcp_servers.code-audit...` for A2 and later only, started with the same no-network preload |

Differences from the Claude Code runs that a reader of the numbers must know:

- **The login stays where it is.** Codex keeps it in `~/.codex`, and a copy
  could log you out when the token is renewed, so the run uses your Codex
  directory. With it comes the list of *names* of the skills installed there
  (the sandbox does not let the agent read the skill files). If a code-audit
  skill is installed for Codex, an A1 run sees that name.
- **The skill text is in the task**, not in the system prompt: Codex has no
  flag for the latter.
- **Codex prints no list of the tools it offered.** The check after a run
  judges what the run *did*: anything other than shell commands and calls of
  the code-audit server, or a command that names `expected.json` or the
  repository, and the run is not counted.
- **The read trace is a heuristic.** Which lines the agent saw is worked out
  from the commands (`cat`, `nl`, `sed -n 'a,bp'`, `head`, search hits). A
  file printed another way (awk, a script) is not seen as read, which moves a
  miss from stage 3 to stage 2. Each run reports how many commands the trace
  could not read.
- `--effort high` is passed: at the default effort a run ends after the scan,
  before any review.

### What the isolation was checked against

The flags were taken from `claude --help` of Claude Code 2.1.332 and then
exercised with the CLI talking to a local stand-in for the model API (no
model, no cost), with these results: the session's tools were exactly `Read`,
`Grep`, `Glob` (plus the code-audit tools in A2); a `Bash` call and a read of
`/etc/hosts` were refused; a `CLAUDE.md` in the configuration directory and
one in the working directory did not reach the request; the code-audit
server connected and its tools ran; the script's A1 and A2 paths ran end to
end. `--safe-mode` was tried and rejected: it also drops the server given
with `--mcp-config`.

For Codex the flags were taken from `codex exec --help` of codex-cli
0.180.0-alpha.5. `codex sandbox` with the profile above refused a write, a
network request, a listing of the home directory and a read of the
repository, and allowed reading the working directory. The script's A1 and
A2 paths then ran end to end against a local stand-in for the model API with
an empty Codex directory: the request offered the shell tools only (A1) or
those plus the ten code-audit tools (A2), the scan ran with the network taken
away, and a scripted command that named `expected.json` got the run thrown
out. `disabled_tools` for the tools of later steps is not checked: those
tools do not exist yet.

With a real login (a small run on each host that asked the session what it
could reach): Claude Code with `--auth login` had `Read`, `Grep`, `Glob` and
the ten code-audit tools, one MCP server, no skill and no memory or
`CLAUDE.md` of the user; reads outside the working directory were refused.
The account's email address is in the session's context. Codex with
`gpt-6-luna` could not read the answers, reach the network or write a file,
and had no app or connector of the account. It does not call its tools
directly: it writes a script for a wrapper tool (`tool_call` items named
`exec` and `wait` in the stream), and the commands and MCP calls made inside
are items of their own, which the adapter judges. Switching the wrapper off
leaves the model without tools. The script itself is not in the stream; the
model reported no file or network access from inside it, which is its word
and not a proof.

A new version of the agent CLI can change any of this. Run `--dry-run`, and
read `meta.json` and the first line of `stream.jsonl` of a run, before you
trust a result. Another agent host needs its own adapter file with the three
exports of `scripts/agent-benchmark-claude.mjs`.

## What the benchmark does not prove

- **The public projects may be in a model's training data.** `benchmarks/` is
  in a public repository, with the answers next to the code. A model that has
  seen them can "find" a flaw it would miss in unseen code. A high A1 number
  on the public projects is weak evidence.
- **Holdout projects are the remedy, and are not here.** The plan asks for 2
  to 3 small private projects in the same layout
  (`_private/benchmarks/<project>/code` and `expected.json`; `_private/` is
  git-ignored and never pushed), written for this purpose and never published,
  reported separately from the public ones. They do not exist yet, and the
  script has no option for another benchmark directory yet. Until they do,
  read every number as "on code the model may have seen".
- **The projects are small.** A few hundred lines fit into one context. The
  result says little about a repository where the hard part is finding the
  place to look; stage 1 and 2 misses will be rare here and common there.
- **The answers are not complete.** That is why precision is a pair of
  bounds. Recall is exact only for the annotated flaws.
- **The interval is too narrow.** The Wilson interval pools every entry of
  every run. Runs on the same entries are not independent trials, and entries
  of one project are not independent either. Use the minimum and maximum over
  the repetitions, and the "found in every run / in some runs / never" table,
  alongside it.
- **One model, one host, one prompt.** A2 against A1 compares one skill text
  and one task wording on one agent CLI. Another model, host or wording is
  another experiment.
- **Seeded flaws are easier than real ones.** The projects were written to
  contain known weaknesses of common classes. Logic flaws that need an
  understanding of a business rule are few.
- **A2 starts ahead by design.** The scan's findings count as reported unless
  the agent dismisses them, so A2 is at least A0 minus the dismissals. The
  question A2 answers is whether the agent adds to the rules (and how many
  right findings it dismisses), not whether it could have found them alone;
  A1 answers that.

## Tests

`packages/core/test/agent-benchmark.test.ts` covers the matcher, the
intervals, the miss classification, the stream parsers, the command lines of
both adapters, the limits and the replay of the recorded fixtures
(`packages/core/test/recorded/agent-benchmark/` and `agent-benchmark-codex/`,
made-up runs that cover every case). No test starts an agent or calls a model.
