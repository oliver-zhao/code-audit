# `code-audit upload`: a run's summary for a monitoring service

`upload` sends the summary of one finished run to a URL you name, so that a
monitoring service can show the state of a repository over time. It is the
only command that sends results of a scan anywhere; `scan` never does (see
[security-model.md](security-model.md#sending-results-code-audit-upload)).

```sh
export CODE_AUDIT_UPLOAD_TOKEN=...            # from the service; never an argument
code-audit upload <run-id|run-dir> --to https://monitor.example.com/api/runs
code-audit upload <run> --dry-run             # print what would be sent; nothing is sent
```

In a CI job the run id is not known in advance. Scan with `--latest-link`
and name `<out>/latest`:

```sh
code=0
code-audit scan . --ci --out audit-out --latest-link || code=$?
# 0 and 1 are a finished scan; 2 is a scan that did not complete.
if [ "$code" -lt 2 ]; then
  code-audit upload audit-out/latest --to https://monitor.example.com/api/runs
fi
exit "$code"
```

Upload only after a scan that completed: after a failed one, `latest` is
still the copy of an earlier run, or a directory that came with the
checkout. An `--out` directory that the job creates empty avoids both.

| Argument | Meaning |
|---|---|
| `<run-id\|run-dir>` | The run, as for `report` and `baseline`. Verdicts recorded for the run are applied first, as in the reports. |
| `<out>/latest` | Also accepted: the directory `scan --latest-link` writes. It holds copies of the reports only, so `upload` reads the run id from `latest/findings.json` and reports the run directory of that id next to it (`<out>/<run-id>/`); the `runId` sent is that run's. `latest` is as new as the last scan that used `--latest-link`. When `latest` does not exist, is not a directory or is a symbolic link, names no run, or the run directory next to it is missing or has no `run.json` of that run, the command exits 2 and says which. |
| `--to <url>` | Where to POST. `https` only; `http` is accepted for `localhost` and `127.0.0.1` (tests). No `user:password@` in the URL. A query string is sent as it is and never printed; do not put the token there. A redirect is not followed: it counts as a refusal. |
| `--commit <sha>`, `--branch <name>` | Recorded in the payload. Without them: `GITHUB_SHA` / `GITHUB_REF_NAME` (the branch only when `GITHUB_REF_TYPE` is `branch` or unset: a tag is not a branch), else `CI_COMMIT_SHA` / `CI_COMMIT_BRANCH`, else the fields are left out. An empty variable counts as unset. git is not run for this. |
| `--dry-run` | Print the JSON body to standard output (indented; the request sends the same value without the indentation). No network, no token needed. |
| `--root <dir>` | The project the run id belongs to, as for the other run commands. |

**The token** is read from the environment variable `CODE_AUDIT_UPLOAD_TOKEN`
and sent as `Authorization: Bearer <token>`. There is no flag for it
(`--token` is refused with an error): a command line is visible in the
process list and in CI logs. No output of
the command contains the token.

**Request:** one `POST` with `Content-Type: application/json`, 30 seconds per
attempt. A network error, a timeout and a 5xx answer are tried again twice
(after 1 and 3 seconds); a 4xx answer is final.

| Answer | Meaning | Output | Exit code |
|---|---|---|---|
| 2xx except 202 | Stored. | `upload: run <id>: N finding(s) sent to <url>` | 0 |
| 202 | Received and not stored (for example a branch the service does not watch). | `... received by <url> but not stored: <reason>` | 0 |
| 400 with `"reason": "unsupported_schema"` | The service does not know this `schemaVersion`. | A warning that says to update code-audit or the service. | 0 |
| another 4xx (408 and 429 too), a 3xx redirect | Refused; not tried again. | A warning with the status and the service's `reason`. | 0 |
| 5xx, timeout, network error after three attempts | Not reachable. | A warning. | 0 |
| bad arguments, a run that does not exist, no token (without `--dry-run`) | Nothing was attempted. | An error. | 2 |

A monitoring service that is down must not fail a build, so every outcome
of the request itself is exit code 0. The `reason` of an answer is read from
a JSON body (`{"reason": "..."}`; at most the first 8 kB of the answer are
read), cut to 300 characters and printed without control characters; should
the service echo the token, it is replaced by `[token]`. A run whose
`coverage.json` is missing or not valid is uploaded with a warning and an
empty `engines` list.

## The payload (`schemaVersion` 1)

```json
{
  "schemaVersion": 1,
  "tool": { "name": "code-audit", "version": "0.10.0" },
  "run": {
    "runId": "20261208T101500Z-1a2b3c4d",
    "finishedAt": "2026-12-08T10:15:07.412Z",
    "commit": "3f2c...",
    "branch": "main",
    "mode": "full",
    "untrusted": true,
    "offline": false,
    "thresholds": { "failOn": "high", "minConfidence": "medium", "newOnly": false },
    "exitCode": 1,
    "engines": [ { "name": "builtin-rules", "status": "ok" }, { "name": "gitleaks", "status": "disabled" } ],
    "incomplete": [ "deps_unresolved" ]
  },
  "counts": {
    "bySeverity": { "critical": 1, "high": 3, "medium": 0, "low": 1, "info": 0 },
    "byCategory": { "code": 1, "secrets": 2, "config": 2, "dependencies": 0 },
    "countingTowardExit": 4,
    "baseline": { "new": 1, "existing": 4, "fixed": 0 },
    "suppressed": 0,
    "hotspots": 7,
    "lowConfidence": 2
  },
  "truncated": false,
  "findings": [
    {
      "fingerprint": "<64 hex>",
      "ruleId": "py-command-injection",
      "category": "code",
      "severity": "critical",
      "confidence": "medium",
      "countsTowardExit": true,
      "baselineState": "new",
      "file": "app/server.py",
      "line": 5,
      "title": "Python shell command built with string formatting"
    }
  ]
}
```

| Field | Content |
|---|---|
| `tool.version` | The version that wrote the run. |
| `run.commit`, `run.branch` | Optional; see the arguments. |
| `run.mode` | `diff` when the scan used `--since`, else `full`. |
| `run.thresholds` | `--fail-on`, `--min-confidence`, and `newOnly`: a baseline was in force without `--fail-on-existing`. |
| `run.exitCode` | 0 or 1, the exit code the run's findings give with its thresholds (with verdicts applied). |
| `run.engines[].status` | `ok` (ran; also an engine that reported only a part of its results: see `engine_partial` below. No fifth value is sent), `failed`, `timeout`, `disabled` (not selected, not installed or skipped). |
| `run.incomplete` | A list of these values (a later version may add one, as 0.8.1 did; a receiver should accept a value it does not know and treat the run as incomplete): `osv_offline` (`--offline`, or an OSV.dev query failed), `engine_failed`, `engine_timeout` (an external engine), `engine_partial` (since 0.8.1: at least one engine, built-in or external, completed only a part of its work, for example a scanner that reported some of its input or an import that dropped results; once, however many engines; the findings that are missing from this run must not be taken as fixed. Also sent when the secret scan of the git history as a whole was cut short. It is sent for every partial engine, including two cases in which no finding of the list can be missing: Trivy whose license scan failed, and TruffleHog under `--untrusted` in a version without `--no-ignore-tag`), `deps_unresolved` (the dependencies were resolved only in part: a dependency file was not resolved, for example a `pom.xml` without a resolved dependency list, see [maven.md](maven.md), or entries had no version to check. It is about the dependency advisories only: the rule findings and the secret detection of the run are not affected and are complete as far as this value goes), `shallow_history` (`--history` on a shallow clone). |
| `counts` | The numbers of the report cover, from the same computation as `run.summary` in `findings.json`: `bySeverity` and `byCategory` are the findings at or above `minConfidence`; `countingTowardExit` those of the list that decide the exit code; `baseline` is present only when a baseline was used (the numbers of the baseline comparison of the scan: all records, also those below the confidence threshold; in diff mode `fixed` includes findings that are merely out of scope); `suppressed` counts ignored findings; `hotspots` and `lowConfidence` are counts only. |
| `counts.licensePolicy` | Optional, not in the first draft of this schema: `{ "countingTowardExit": n }`, present only when license-policy findings count toward the exit code (`--fail-on-license`). License findings are never in `findings` and never in the other counts, so with this field `run.exitCode` can be 1 while `countingTowardExit` is 0. |
| `truncated` | `true` when the list below is shorter than the headline number. The counts are always whole. |
| `findings[]` | Active findings (not suppressed, not marked false positive) at or above `minConfidence`, most severe first and then by fingerprint, at most 1000. |
| `findings[].category` | `code`, `secrets`, `config`, `dependencies`. |
| `findings[].baselineState` | `new` or `existing`; present only when a baseline was used. |
| `findings[].ruleId` | The rule id. For a finding a reviewer added: always `agent-finding`; for a result imported from another tool's SARIF file: `import:<tool>`. Their own ids are made from free text (a title, the other tool's rule id) and are not sent. |
| `findings[].title` | The rule's title. For a secret finding of the built-in detectors: the detector's fixed title. For a finding a reviewer added or another tool's SARIF file brought: a fixed text (`Finding added by a reviewer`, `Finding imported from another tool`, `Credential detected`), never what was written. Any other title in which the redaction helper finds something to mask, or that holds a masked value, is replaced by a fixed text. |
| `package`, `ecosystem`, `installedVersion`, `fixedVersion`, `advisoryId`, `dependencyScope` | Dependency findings only; `dependencyScope` is `runtime`, `dev`, `optional` or `unknown`. |

**Never in the payload:** `evidence`, `message`, `remediation`, `references`,
verdict rationales, hotspots (only their number), warnings, absolute paths,
and a secret value in any form, masked ones included.

**What `fingerprint` gives away.** The fingerprint is the SHA-256 of the
rule id, the file path and the matched line as the reports show it (a
secret in it masked: its first two and last two characters and its length
for a long value, nothing but the length for a short one). It is not
salted. Whoever holds the payload can therefore test a guess of that line:
for a code finding, confirm a line of source they already suspect; for a
secret finding, recover the masked form by trying line shapes, which is as
much as `report.md` shows and never the secret itself. The fingerprint is
sent as it is because the service needs the same value that baselines and
ignore files use. Treat the payload as you treat the report: send it only
to a service you would show the report to.

**Limits:** `title` 300 characters, `file` 500, every other string 128 (a
cut never splits a character); control characters and characters that
reorder or hide text are replaced by a blank. In `file` nothing else is
changed; in the other strings runs of blanks are closed up. The body
is at most 512 kB: beyond 1000 findings or that size, findings are dropped
from the end of the list (the least severe) and `truncated` is `true`.

`--dry-run` prints the body that would be sent. Use it to see what
leaves the machine before you configure a destination.

## In the GitHub Action

See [github-action.md](github-action.md#reporting-to-a-monitoring-service):
inputs `report-to` and `report-token`, sent on `push`, `schedule` and
`workflow_dispatch` only.
