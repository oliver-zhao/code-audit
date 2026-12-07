#!/usr/bin/env bash
# The "Report to the monitoring service" step of the code-audit Action:
# `code-audit upload` of the finished run, on events whose result describes
# the repository. Nothing here can fail the job: every path ends with exit 0
# (the step has continue-on-error as well).
#
# Inputs, all from the environment (never interpolated into this script):
#   REPORT_TO                 the URL of the service (input report-to)
#   CODE_AUDIT_UPLOAD_TOKEN   the token (input report-token); read by the CLI
#   REPORT_DIR                the run directory (with run.json; not `latest`)
#   EVENT_NAME                github.event_name
#   SRC                       the built copy of code-audit
set -uo pipefail

notice() { printf '::notice::code-audit - %s\n' "$1"; }

REPORT_TO="${REPORT_TO:-}"
if [ -z "$REPORT_TO" ] && [ -z "${CODE_AUDIT_UPLOAD_TOKEN:-}" ]; then
  exit 0
fi
if [ -z "$REPORT_TO" ]; then
  notice "report-token is set but report-to is empty: nothing was reported."
  exit 0
fi
if [ -z "${CODE_AUDIT_UPLOAD_TOKEN:-}" ]; then
  notice "report-to is set but report-token is empty (a secret that is not available to this run, for example on a pull request from a fork?): nothing was reported."
  exit 0
fi
case "${EVENT_NAME:-}" in
  push|schedule|workflow_dispatch) ;;
  pull_request|pull_request_target)
    notice "the result of a ${EVENT_NAME} event is not reported to the monitoring service: a pull request is scanned in diff mode and does not describe the state of the repository. Reports are sent on push, schedule and workflow_dispatch."
    exit 0
    ;;
  *)
    notice "the result of a ${EVENT_NAME:-unknown} event is not reported to the monitoring service. Reports are sent on push, schedule and workflow_dispatch, whose result describes the state of a branch."
    exit 0
    ;;
esac
if [ -z "${REPORT_DIR:-}" ] || [ ! -f "$REPORT_DIR/run.json" ] || [ -z "${SRC:-}" ]; then
  notice "the scan did not complete, so there is nothing to report."
  exit 0
fi
# The CLI prints where the upload went and warns when it could not be sent;
# its exit code is 0 in both cases and 2 for a bad URL.
node "$SRC/packages/cli/dist/index.js" upload "$REPORT_DIR" --to "$REPORT_TO" || \
  printf '::warning::code-audit - the report could not be sent (see the lines above); the result of the scan is not affected.\n'
exit 0
