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

| Argument | Meaning |
|---|---|
| `<run-id\|run-dir>` | The run, as for `report` and `baseline`. Verdicts recorded for the run are applied first, as in the reports. |
| `--to <url>` | Where to POST. `https` only; `http` is accepted for `localhost` and `127.0.0.1` (tests). No credentials in the URL. Redirects are not followed. |
| `--commit <sha>`, `--branch <name>` | Recorded in the payload. Without them: `GITHUB_SHA` / `GITHUB_REF_NAME`, else `CI_COMMIT_SHA` / `CI_COMMIT_BRANCH`, else the fields are left out. git is not run for this. |
| `--dry-run` | Print the JSON body to standard output. No network, no token needed. |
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
| another 4xx | Refused. | A warning with the status and the service's `reason`. | 0 |
| 5xx, timeout, network error after three attempts | Not reachable. | A warning. | 0 |
| bad arguments, a run that does not exist, no token (without `--dry-run`) | Nothing was attempted. | An error. | 2 |

A monitoring service that is down must not fail a build, so every outcome
of the request itself is exit code 0. The `reason` of an answer is read from
a JSON body (`{"reason": "..."}`), cut to 300 characters and printed without
control characters.

## The payload (`schemaVersion` 1)

```json
{
  "schemaVersion": 1,
  "tool": { "name": "code-audit", "version": "0.8.0" },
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
| `run.engines[].status` | `ok` (ran; also an engine that ran with a limitation), `failed`, `timeout`, `disabled` (not selected, not installed or skipped). |
| `run.incomplete` | A closed list: `osv_offline` (`--offline`, or an OSV.dev query failed), `engine_failed`, `engine_timeout` (an external engine), `deps_unresolved` (a dependency file was not resolved, or entries had no version to check), `shallow_history` (`--history` on a shallow clone). |
| `counts` | The numbers of the report cover, from the same computation as `run.summary` in `findings.json`: `bySeverity` and `byCategory` are the findings at or above `minConfidence`; `countingTowardExit` those that decide the exit code; `baseline` is present only when a baseline was used; `suppressed` counts ignored findings; `hotspots` and `lowConfidence` are counts only. License-policy findings are not part of these numbers. |
| `truncated` | `true` when the list below is shorter than the headline number. The counts are always whole. |
| `findings[]` | Active findings (not suppressed, not marked false positive) at or above `minConfidence`, most severe first and then by fingerprint, at most 1000. |
| `findings[].category` | `code`, `secrets`, `config`, `dependencies`. |
| `findings[].baselineState` | `new` or `existing`; present only when a baseline was used. |
| `findings[].title` | The rule's title. For a secret finding of the built-in detectors: the detector's fixed title. A title that a reviewer or an imported SARIF file wrote for a secret finding, and any title in which the redaction helper finds something to mask, is replaced by a fixed text. |
| `package`, `ecosystem`, `installedVersion`, `fixedVersion`, `advisoryId`, `dependencyScope` | Dependency findings only; `dependencyScope` is `runtime`, `dev`, `optional` or `unknown`. |

**Never in the payload:** `evidence`, `message`, `remediation`, `references`,
verdict rationales, hotspots (only their number), warnings, absolute paths,
and a secret value in any form, masked ones included.

**Limits:** `title` 300 characters, `file` 500, every other string 128;
control characters and characters that reorder text are removed. The body
is at most 512 kB: beyond 1000 findings or that size, findings are dropped
from the end of the list (the least severe) and `truncated` is `true`.

`--dry-run` prints exactly the body that would be sent. Use it to see what
leaves the machine before you configure a destination.

## In the GitHub Action

See [github-action.md](github-action.md#reporting-to-a-monitoring-service):
inputs `report-to` and `report-token`, sent on `push`, `schedule` and
`workflow_dispatch` only.
