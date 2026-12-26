import {
  HumanDecisionError,
  confirmHumanDecision,
  readTerminalLine,
  CONFIDENCES,
  SEVERITIES,
  VERDICT_STATUSES,
  VERDICT_ROLES,
  INDEPENDENCE_KINDS,
  CHECK_AREAS,
  COVER_CONCLUSIONS,
  PROJECT_AREAS,
  PROJECT_ENTRY,
  addFinding,
  addSurfaceEntry,
  filterSurfaceCoverage,
  queryRunFindings,
  recordCoverage,
  recordReadReceipts,
  surfaceCoverage,
  readSnippet,
  recordVerdict,
  renderRunReport,
  renderRunScopeText,
  renderSummaryText,
  runStatus,
  searchCode,
  verifyFix,
  fixDependencies,
  renderFixPlanText,
  renderFixResultText,
  writeFileAtomicNoFollow,
  type Confidence,
  type FindingsFilter,
  type ReportOutputFormat,
  type ResolveRunOptions,
  type Severity,
  type TraceStep,
} from "@s2stech/code-audit-core";

class QueryError extends Error {}


/** `file:line`, or for a version an engine resolved from a manifest `file (resolved by <engine>)`: it has no line. */
function locationOf(item: { file: string; startLine: number; resolvedBy?: string }): string {
  return item.resolvedBy ? `${item.file} (resolved by ${item.resolvedBy})` : `${item.file}:${item.startLine}`;
}

function takeValue(args: string[], index: number, flag: string): string {
  const value = args[index];
  if (!value || value.startsWith("--")) {
    throw new QueryError(`${flag} requires a value`);
  }
  return value;
}

function parseInteger(value: string, flag: string): number {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new QueryError(`${flag} requires a non-negative integer`);
  }
  return parsed;
}

function assertChoice<T extends string>(
  value: string,
  allowed: readonly T[],
  flag: string,
): T {
  if (!(allowed as readonly string[]).includes(value)) {
    throw new QueryError(
      `${flag} supports ${allowed.join("|")}, received ${value}`,
    );
  }
  return value as T;
}

function printJson(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

interface ParsedRunCommand {
  ref: string;
  json: boolean;
  positionals: string[];
  flags: Map<string, string[]>;
}

function parseRunCommand(
  args: string[],
  allowedFlags: string[],
  positionalCount: number,
  command: string,
  booleanFlags: string[] = [],
): ParsedRunCommand {
  const positionals: string[] = [];
  const flags = new Map<string, string[]>();
  let json = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--json") {
      json = true;
    } else if (arg === "--help" || arg === "-h") {
      throw new QueryError(`${command}: see code-audit --help`);
    } else if (arg.startsWith("--")) {
      const name = arg.slice(2);
      if (!allowedFlags.includes(name) && !COMMON_FLAGS.includes(name)) {
        throw new QueryError(`${command} unknown flag: --${name}`);
      }
      if (booleanFlags.includes(name) || COMMON_BOOLEAN_FLAGS.includes(name)) {
        flags.set(name, ["true"]);
        continue;
      }
      const value = takeValue(args, index + 1, arg);
      index += 1;
      const list = flags.get(name) ?? [];
      list.push(value);
      flags.set(name, list);
    } else if (arg.startsWith("-")) {
      throw new QueryError(`${command} unknown argument: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }
  if (positionals.length !== positionalCount) {
    throw new QueryError(
      `${command} expects ${positionalCount} positional argument(s), received ${positionals.length}`,
    );
  }
  return { ref: positionals[0] ?? "", json, positionals, flags };
}

function single(
  flags: Map<string, string[]>,
  name: string,
): string | undefined {
  return flags.get(name)?.[0];
}

/**
 * Flags every run command accepts. `--root <dir>` names the audit root on
 * this command line: its `.audit` is searched for the run id, and it confirms
 * the root of a run directory that is not at `<root>/.audit/<run-id>`.
 * `--rules <dir>` chooses the rule set for this command; without it the
 * bundled rules are used, never a directory named inside the run.
 */
const COMMON_FLAGS = ["root", "rules", "allow-sensitive-root"];
const COMMON_BOOLEAN_FLAGS = ["allow-sensitive-root"];

function runOptions(parsed: ParsedRunCommand): ResolveRunOptions {
  const root = single(parsed.flags, "root");
  const rulesDir = single(parsed.flags, "rules");
  return {
    ...(root !== undefined ? { root } : {}),
    ...(rulesDir !== undefined ? { rulesDir } : {}),
    ...(parsed.flags.has("allow-sensitive-root") ? { allowSensitiveRoot: true } : {}),
  };
}

function printNotices(notices: readonly string[] | undefined): void {
  for (const notice of new Set(notices ?? [])) {
    process.stderr.write(`warning: ${notice}\n`);
  }
}

/** What the user is looking at: the run directory and how its root is known. */
function locationLines(run: {
  runDir: string;
  root?: string | null;
  rootSource?: string | null;
}): string[] {
  const root =
    run.root === undefined || run.root === null
      ? "not established (the run directory is not at <root>/.audit/<run-id>; pass --root <dir> to confirm it)"
      : run.rootSource === "confirmed"
        ? `${run.root} (confirmed with --root)`
        : run.rootSource === "recorded-inside"
          ? `${run.root} (the audited directory, inside the one that contains this run)`
          : `${run.root} (the directory that contains this run)`;
  return [`Directory: ${run.runDir}`, `Root: ${root}`];
}

function runStatusCommand(args: string[], command: string): number {
  const parsed = parseRunCommand(args, [], 1, command);
  const status = runStatus(parsed.ref, runOptions(parsed));
  printNotices(status.notices);
  if (parsed.json) {
    printJson(status);
    return 0;
  }
  process.stdout.write(
    [
      // First, so it is clear which directory these numbers were read from.
      ...locationLines(status),
      `Run: ${status.runId}`,
      `Phase: ${status.phase}`,
      `Started: ${status.startedAt ?? "?"}`,
      `Finished: ${status.finishedAt ?? "?"}`,
      ...renderRunScopeText(status),
      // The same lines as the scan printed, recomputed with the recorded
      // thresholds and the verdicts recorded since.
      ...renderSummaryText(status.summary),
      `Records: ${status.records.findings} findings, ${status.records.hotspots} hotspots (every status, any confidence)`,
      `Reviewed: ${status.reviewed} / ${status.records.findings + status.records.hotspots}`,
      ...(status.error ? [`Error: ${status.error}`] : []),
      "",
    ].join("\n"),
  );
  return 0;
}

function buildFindingsFilter(parsed: ParsedRunCommand): FindingsFilter {
  const filter: FindingsFilter = {};
  const kind = single(parsed.flags, "kind");
  if (kind) {
    filter.kind = assertChoice(
      kind,
      ["finding", "hotspot", "all"] as const,
      "--kind",
    );
  }
  const severity = single(parsed.flags, "severity");
  if (severity) {
    filter.severity = assertChoice(
      severity,
      SEVERITIES,
      "--severity",
    ) as Severity;
  }
  const language = single(parsed.flags, "language");
  if (language) filter.language = language;
  const status = single(parsed.flags, "status");
  if (status) filter.status = status;
  const minConfidence = single(parsed.flags, "min-confidence");
  if (minConfidence) {
    filter.minConfidence = assertChoice(
      minConfidence,
      CONFIDENCES,
      "--min-confidence",
    ) as Confidence;
  }
  return filter;
}

function runFindingsCommand(args: string[]): number {
  const parsed = parseRunCommand(
    args,
    [
      "kind",
      "severity",
      "status",
      "language",
      "min-confidence",
      "limit",
      "cursor",
    ],
    1,
    "findings",
  );
  const limitValue = single(parsed.flags, "limit");
  const result = queryRunFindings(
    parsed.ref,
    buildFindingsFilter(parsed),
    single(parsed.flags, "cursor"),
    limitValue ? parseInteger(limitValue, "--limit") : 20,
    runOptions(parsed),
  );
  if (parsed.json) {
    printJson({
      run_id: parsed.ref,
      total: result.total,
      next_cursor: result.nextCursor,
      items: result.items,
    });
    return 0;
  }
  for (const item of result.items) {
    process.stdout.write(
      `${item.id} ${item.kind} ${item.severity} ${item.confidence} ${item.status} ${item.ruleId} ${locationOf(item)}\n`,
    );
  }
  process.stdout.write(
    `total ${result.total}; next cursor ${result.nextCursor ?? "none"}\n`,
  );
  return 0;
}

function runReadCommand(args: string[]): number {
  const parsed = parseRunCommand(
    args,
    ["start", "end"],
    2,
    "read",
  );
  const startValue = single(parsed.flags, "start");
  const endValue = single(parsed.flags, "end");
  const snippet = readSnippet(
    parsed.ref,
    parsed.positionals[1] ?? "",
    startValue ? parseInteger(startValue, "--start") || 1 : 1,
    endValue ? parseInteger(endValue, "--end") || undefined : undefined,
    runOptions(parsed),
  );
  // Read receipt (see `cover`): what the tool handed out in this run.
  recordReadReceipts(parsed.ref, [{ file: snippet.file, startLine: snippet.startLine, endLine: snippet.endLine }], runOptions(parsed));
  printNotices(snippet.notices);
  if (parsed.json) {
    printJson(snippet);
    return 0;
  }
  process.stdout.write(
    `--- ${snippet.file}:${snippet.startLine}-${snippet.endLine} of ${snippet.totalLines}${snippet.truncated ? " (truncated)" : ""} ---\n`,
  );
  for (const line of snippet.lines) {
    process.stdout.write(`${String(line.number).padStart(6)} | ${line.text}\n`);
  }
  process.stdout.write("--- end ---\n");
  return 0;
}

function runSearchCommand(args: string[]): number {
  const parsed = parseRunCommand(
    args,
    ["glob", "max-results", "regex", "timeout-ms"],
    2,
    "search",
    ["regex"],
  );
  const maxValue = single(parsed.flags, "max-results");
  const timeoutValue = single(parsed.flags, "timeout-ms");
  const result = searchCode(
    parsed.ref,
    {
      pattern: parsed.positionals[1] ?? "",
      glob: single(parsed.flags, "glob"),
      regex: parsed.flags.has("regex"),
      maxResults: maxValue ? parseInteger(maxValue, "--max-results") || 1 : 50,
      ...(timeoutValue ? { timeoutMs: parseInteger(timeoutValue, "--timeout-ms") || 1 } : {}),
    },
    runOptions(parsed),
  );
  recordReadReceipts(
    parsed.ref,
    result.matches.map((match) => ({ file: match.file, startLine: match.line, endLine: match.line })),
    runOptions(parsed),
  );
  printNotices(result.notices);
  if (parsed.json) {
    printJson({
      run_id: parsed.ref,
      total: result.total,
      truncated: result.truncated,
      pattern: result.pattern,
      matches: result.matches,
    });
    return 0;
  }
  for (const match of result.matches) {
    process.stdout.write(
      `${match.file}:${match.line}:${match.column}: ${match.text}\n`,
    );
  }
  process.stdout.write(
    `${result.total} match(es) in ${result.searchedFiles} file(s)${result.truncated ? " (truncated)" : ""}\n`,
  );
  return 0;
}

/** `--trace file:line:role[:note]`: the file may hold colons, the role ends it. */
function parseTraceFlag(value: string): TraceStep {
  const match = /^(.+?):(\d+):(source|propagation|sink)(?::([\s\S]*))?$/.exec(value);
  if (!match) {
    throw new QueryError(
      `--trace ${value}: expected <file>:<line>:<role>[:<note>] with role source, propagation or sink, for example src/db.py:40:sink:cursor.execute(sql)`,
    );
  }
  return {
    file: match[1] as string,
    line: Number(match[2]),
    role: match[3] as TraceStep["role"],
    ...(match[4] ? { note: match[4] } : {}),
  };
}

/** `--control file:line:note`. */
function parseControlFlag(value: string): { file: string; line: number; note: string } {
  const match = /^(.+?):(\d+)(?::([\s\S]*))?$/.exec(value);
  if (!match) {
    throw new QueryError(`--control ${value}: expected <file>:<line>:<note>, for example src/db.py:38:bound parameter`);
  }
  return { file: match[1] as string, line: Number(match[2]), note: match[3] ?? "" };
}

function runVerdictCommand(args: string[]): number {
  const parsed = parseRunCommand(
    args,
    [
      "status",
      "rationale",
      "evidence-line",
      "actor",
      "reviewer",
      "role",
      "independence",
      "replace",
      "trace",
      "control",
      "missing",
      "cwe",
    ],
    2,
    "verdict",
    ["replace"],
  );
  const statusValue = single(parsed.flags, "status");
  if (!statusValue) throw new QueryError("verdict requires --status");
  const rationale = single(parsed.flags, "rationale");
  if (!rationale) throw new QueryError("verdict requires --rationale");
  let humanConfirmed = false;
  if (single(parsed.flags, "role") === "human") {
    try {
      confirmHumanDecision({
        finding: parsed.positionals[1] ?? "",
        env: process.env,
        stdinIsTTY: process.stdin.isTTY === true,
        stdoutIsTTY: process.stdout.isTTY === true,
        write: (text) => process.stdout.write(text),
        readLine: readTerminalLine,
      });
    } catch (error) {
      if (error instanceof HumanDecisionError) throw new QueryError(`${error.code}: ${error.message}`);
      throw error;
    }
    humanConfirmed = true;
  }
  const result = recordVerdict(
    parsed.ref,
    parsed.positionals[1] ?? "",
    {
      status: assertChoice(statusValue, VERDICT_STATUSES, "--status"),
      rationale,
      evidenceLines: parsed.flags.get("evidence-line"),
      actor: single(parsed.flags, "actor"),
      reviewer: single(parsed.flags, "reviewer"),
      ...(single(parsed.flags, "role")
        ? { role: assertChoice(single(parsed.flags, "role") as string, VERDICT_ROLES, "--role") }
        : {}),
      ...(single(parsed.flags, "independence")
        ? { independence: assertChoice(single(parsed.flags, "independence") as string, INDEPENDENCE_KINDS, "--independence") }
        : {}),
      ...(parsed.flags.has("replace") ? { replace: true } : {}),
      ...(parsed.flags.has("trace") ? { trace: (parsed.flags.get("trace") ?? []).map(parseTraceFlag) } : {}),
      ...(single(parsed.flags, "control") ? { control: parseControlFlag(single(parsed.flags, "control") as string) } : {}),
      ...(single(parsed.flags, "missing") ? { missing: single(parsed.flags, "missing") } : {}),
      ...(single(parsed.flags, "cwe") ? { cwe: single(parsed.flags, "cwe") } : {}),
    },
    runOptions(parsed),
    // Only a person at a terminal who typed the finding id back may record
    // role human (see humanGate.ts); everything else is an ordinary call.
    { cli: true, human: humanConfirmed },
  );
  printNotices(result.notices);
  if (parsed.json) {
    printJson(result);
    return 0;
  }
  process.stdout.write(
    `Verdict recorded for ${result.findingId} (${result.status}); reviewed ${result.reviewed}/${result.total}\n`,
  );
  if (result.dismissedWarning) process.stderr.write(`${result.dismissedWarning}\n`);
  return 0;
}

function runAddFindingCommand(args: string[]): number {
  const parsed = parseRunCommand(
    args,
    [
      "file",
      "start",
      "end",
      "title",
      "severity",
      "cwe",
      "confidence",
      "rationale",
      "source",
      "promote",
      "rule-id",
      "reviewer",
    ],
    1,
    "add-finding",
  );
  const rationale = single(parsed.flags, "rationale");
  if (!rationale) throw new QueryError("add-finding requires --rationale");
  const startValue = single(parsed.flags, "start");
  const endValue = single(parsed.flags, "end");
  const severity = single(parsed.flags, "severity");
  const confidence = single(parsed.flags, "confidence");
  const result = addFinding(parsed.ref, {
    rationale,
    hotspotId: single(parsed.flags, "promote"),
    file: single(parsed.flags, "file"),
    startLine: startValue ? parseInteger(startValue, "--start") : undefined,
    endLine: endValue ? parseInteger(endValue, "--end") : undefined,
    title: single(parsed.flags, "title"),
    severity: severity
      ? (assertChoice(severity, SEVERITIES, "--severity") as Severity)
      : undefined,
    cwe: single(parsed.flags, "cwe"),
    confidence: confidence
      ? (assertChoice(confidence, CONFIDENCES, "--confidence") as Confidence)
      : undefined,
    source: single(parsed.flags, "source"),
    ruleId: single(parsed.flags, "rule-id"),
    reviewer: single(parsed.flags, "reviewer"),
  }, runOptions(parsed));
  printNotices(result.notices);
  if (parsed.json) {
    printJson(result);
    return 0;
  }
  process.stdout.write(
    `${result.promoted ? "Promoted hotspot to" : "Added"} ${result.finding.id} ${result.finding.severity} ${result.finding.file}:${result.finding.startLine}\n`,
  );
  return 0;
}

function runReportCommand(args: string[]): number {
  const parsed = parseRunCommand(args, ["format", "output"], 1, "report");
  const formatValue = single(parsed.flags, "format") ?? "summary";
  const format = assertChoice(
    formatValue,
    ["md", "json", "sarif", "html", "summary"] as const,
    "--format",
  ) as ReportOutputFormat;
  const report = renderRunReport(parsed.ref, format, runOptions(parsed));
  printNotices(report.notices);
  // The report itself goes to stdout or a file; what was read goes to stderr.
  for (const line of locationLines(report)) process.stderr.write(`${line}\n`);
  if (report.dismissedWarning) process.stderr.write(`${report.dismissedWarning}\n`);
  const output = single(parsed.flags, "output");
  if (output) {
    // A path the user named: its directory is followed, a symbolic link at
    // the file itself is replaced, not written through.
    writeFileAtomicNoFollow(output, report.text);
    process.stdout.write(`report written to ${output}\n`);
    return 0;
  }
  process.stdout.write(report.text);
  if (!report.text.endsWith("\n")) process.stdout.write("\n");
  return 0;
}

/**
 * `code-audit verify-fix <run> <finding-id>` or `--all`: run the engine that
 * reported a finding again on the working tree. Exit code 0 only when every
 * check is not_detected and has no residue warning, 1 otherwise. A
 * not_detected result is not proof of a fix.
 */
export async function runVerifyFixCommand(args: string[]): Promise<number> {
  const all = args.includes("--all");
  const booleans = ["all", "offline", "allow-rules-change"];
  const parsed = parseRunCommand(args, booleans, all ? 1 : 2, "verify-fix", booleans);
  const result = await verifyFix(parsed.ref, all ? undefined : parsed.positionals[1], {
    ...runOptions(parsed),
    all,
    ...(parsed.flags.has("offline") ? { offline: true } : {}),
    ...(parsed.flags.has("allow-rules-change") ? { allowRulesChange: true } : {}),
  });
  printNotices(result.notices);
  if (parsed.json) {
    printJson(result);
  } else {
    for (const check of result.checks) {
      process.stdout.write(
        `${check.findingId} ${check.result} (${check.reason})${check.residue?.length ? " RESIDUE" : ""} ${check.ruleId} ${locationOf(check)}\n  ${check.detail}\n`,
      );
    }
    if (result.hint) process.stdout.write(`${result.hint}\n`);
    process.stdout.write(
      `Checked ${result.checks.length}: ${result.summary.not_detected} not detected (${result.summary.residue} with residue), ${result.summary.still_vulnerable} still vulnerable, ${result.summary.inconclusive} inconclusive; recorded in verdicts.json: ${result.recorded}\n` +
        "not_detected means the scanner no longer finds it; it is not proof of a fix. Read the change and say what it changed.\n",
    );
  }
  return result.passed ? 0 : 1;
}

/**
 * `code-audit fix <run>`: the dependency advisories of a run that a patch or
 * minor upgrade closes. Without `--apply` the plan is printed and nothing is
 * started. Exit code 0 when the plan was printed or everything targeted was
 * changed and checked, 1 when something targeted was not changed; a refusal
 * or an error is exit code 2 with nothing written to the project.
 */
export async function runFixCommand(args: string[]): Promise<number> {
  const booleans = ["apply", "allow-overrides", "use-repo-npmrc"];
  const parsed = parseRunCommand(args, ["apply", "allow-overrides", "npmrc", "use-repo-npmrc"], 1, "fix", booleans);
  const npmrc = single(parsed.flags, "npmrc");
  const outcome = await fixDependencies(parsed.ref, {
    ...runOptions(parsed),
    ...(parsed.flags.has("apply") ? { apply: true } : {}),
    ...(parsed.flags.has("allow-overrides") ? { allowOverrides: true } : {}),
    ...(parsed.flags.has("use-repo-npmrc") ? { useRepoNpmrc: true } : {}),
    ...(npmrc !== undefined ? { npmrc } : {}),
  });
  printNotices(outcome.notices);
  if (parsed.json) {
    printJson(outcome.result ?? { runId: outcome.runId, plan: outcome.plan });
    return outcome.exitCode;
  }
  const lines = outcome.result ? renderFixResultText(outcome.result) : renderFixPlanText(outcome.plan);
  if (outcome.result) {
    for (const file of outcome.resultFiles) lines.push(`Written: ${file}`);
  } else {
    lines.push("", "Nothing was started or changed. --apply runs the package manager on a copy outside the repository, checks the result and writes it back.");
  }
  process.stdout.write(`${lines.join("\n")}\n`);
  return outcome.exitCode;
}

/** `surface`: the entries of a run and what was concluded about them. */
function runSurfaceCommand(args: string[]): number {
  const parsed = parseRunCommand(
    args,
    ["state", "kind", "file", "without-hint", "entry", "add-file", "add-line", "add-path", "add-method", "add-kind", "add-handler", "note", "reviewer"],
    1,
    "surface",
    ["without-hint"],
  );
  const options = runOptions(parsed);
  const addFile = single(parsed.flags, "add-file");
  let addedId: string | undefined;
  if (addFile !== undefined) {
    const addPath = single(parsed.flags, "add-path");
    const addLine = single(parsed.flags, "add-line");
    if (addPath === undefined || addLine === undefined) throw new QueryError("surface --add-file needs --add-line and --add-path");
    const added = addSurfaceEntry(
      parsed.ref,
      {
        file: addFile,
        line: parseInteger(addLine, "--add-line"),
        path: addPath,
        kind: single(parsed.flags, "add-kind"),
        method: single(parsed.flags, "add-method"),
        handler: single(parsed.flags, "add-handler"),
        note: single(parsed.flags, "note"),
        reviewer: single(parsed.flags, "reviewer"),
      },
      options,
    );
    addedId = added.entry.id;
  }
  const coverage = surfaceCoverage(parsed.ref, options);
  const stateValue = single(parsed.flags, "state");
  const wanted = single(parsed.flags, "entry");
  const items =
    wanted !== undefined
      ? wanted === PROJECT_ENTRY
        ? [coverage.project]
        : coverage.entries.filter((item) => item.entry.id === wanted)
      : filterSurfaceCoverage(coverage, {
          state: stateValue ? assertChoice(stateValue, ["all", "open", "unexamined", "self_reported"] as const, "--state") : "all",
          ...(single(parsed.flags, "kind") ? { kind: single(parsed.flags, "kind") } : {}),
          ...(single(parsed.flags, "file") ? { file: single(parsed.flags, "file") } : {}),
          ...(parsed.flags.has("without-hint") ? { withoutHint: true } : {}),
        });
  if (wanted !== undefined && items.length === 0) throw new QueryError(`surface: unknown entry ${wanted}`);
  printNotices([...coverage.notices, ...(coverage.scanWarnings ?? [])]);
  if (parsed.json) {
    printJson({
      run_id: parsed.ref,
      ...(addedId ? { added: addedId } : {}),
      available: coverage.available,
      summary: coverage.summary,
      project: coverage.project,
      languages: coverage.languages,
      unrecognised: coverage.unrecognised,
      unsupportedLanguages: coverage.unsupportedLanguages,
      ...(coverage.truncated ? { truncated: coverage.truncated } : {}),
      total: items.length,
      entries: items,
    });
    return 0;
  }
  const out = (text: string): void => void process.stdout.write(`${text}\n`);
  if (addedId) out(`Added entry ${addedId}`);
  if (!coverage.available) {
    out("This run has no entry inventory (made by a version without one, or the file is not usable).");
  }
  const summary = coverage.summary;
  out(
    `Entries: ${summary.entries} (fully examined ${summary.complete}, partly ${summary.partial}, unexamined ${summary.unexamined}; ` +
      `self-reported ${summary.selfReported}, follow-up ${summary.followUp}, added by a reviewer ${summary.addedByReviewer})`,
  );
  if (coverage.available && summary.entries === 0) {
    out("No entry was recognised. That does not mean the project has none: its frameworks may not be supported.");
  }
  if (coverage.unrecognised.length > 0) out(`Not recognised (source files, no entry): ${coverage.unrecognised.join(", ")}`);
  if (coverage.unsupportedLanguages.length > 0) out(`No entry rules for: ${coverage.unsupportedLanguages.join(", ")}`);
  if (coverage.truncated) {
    out(`Incomplete (${coverage.truncated.reason}): ${coverage.truncated.droppedEntries} entr(ies) left out, ${coverage.truncated.unreadFiles} file(s) not read`);
  }
  const stateText = (item: (typeof items)[number]): string =>
    item.areas
      .map((area) => `${area.area}=${area.state === "no_issue" && area.selfReported ? "no_issue(self-reported)" : area.state}${area.finding ? `:${area.finding}` : ""}`)
      .join(" ");
  if (wanted === undefined) out(`${PROJECT_ENTRY}: ${stateText(coverage.project)}`);
  for (const item of items) {
    const entry = item.entry;
    if (entry.id === PROJECT_ENTRY) {
      out(`${PROJECT_ENTRY}: ${stateText(item)}`);
    } else {
      out(
        `${entry.id} ${entry.kind} ${entry.method ?? ""} ${entry.path ?? ""}  ${entry.file}:${entry.line}` +
          `${entry.handler ? ` -> ${entry.handler}` : ""}${entry.origin === "reviewer" ? " [added by a reviewer]" : ""}`,
      );
      if (entry.authHints && entry.authHints.length > 0) out(`    access hints (not proof of protection): ${entry.authHints.join("; ")}`);
      out(`    ${item.status}: ${stateText(item)}`);
    }
    if (wanted !== undefined) {
      for (const area of item.areas) {
        if (area.note) out(`    ${area.area}: ${area.note}${area.location ? ` (${area.location.file}:${area.location.line})` : ""}${area.reviewer ? ` [${area.reviewer}]` : ""}`);
      }
    }
  }
  out("An entry or area without a recorded conclusion is unexamined, not free of problems.");
  return 0;
}

/** `cover`: record a conclusion for an entry and check areas. */
function runCoverCommand(args: string[]): number {
  const parsed = parseRunCommand(args, ["area", "conclusion", "note", "finding", "file", "line", "reviewer"], 2, "cover");
  const areas = (parsed.flags.get("area") ?? []).flatMap((value) => value.split(",")).map((value) => value.trim()).filter(Boolean);
  if (areas.length === 0) {
    throw new QueryError(`cover requires --area: ${CHECK_AREAS.join(", ")} (for ${PROJECT_ENTRY}: ${PROJECT_AREAS.join(", ")}), or all`);
  }
  const conclusion = single(parsed.flags, "conclusion");
  if (!conclusion) throw new QueryError(`cover requires --conclusion ${COVER_CONCLUSIONS.join("|")}`);
  const lineValue = single(parsed.flags, "line");
  const result = recordCoverage(
    parsed.ref,
    [
      {
        entry: parsed.positionals[1] ?? "",
        areas,
        conclusion: assertChoice(conclusion, COVER_CONCLUSIONS, "--conclusion"),
        ...(single(parsed.flags, "note") !== undefined ? { note: single(parsed.flags, "note") } : {}),
        ...(single(parsed.flags, "finding") !== undefined ? { finding: single(parsed.flags, "finding") } : {}),
        ...(single(parsed.flags, "file") !== undefined ? { file: single(parsed.flags, "file") } : {}),
        ...(lineValue !== undefined ? { line: parseInteger(lineValue, "--line") } : {}),
      },
    ],
    { ...(single(parsed.flags, "reviewer") !== undefined ? { reviewer: single(parsed.flags, "reviewer") } : {}) },
    runOptions(parsed),
  );
  printNotices(result.notices);
  if (parsed.json) {
    printJson(result);
    return 0;
  }
  for (const row of result.recorded) {
    process.stdout.write(
      `Recorded ${row.entry} ${row.areas.join(",")}: ${row.conclusion}${row.basis === "self_reported" ? " (self-reported)" : ""}${row.finding ? ` ${row.finding}` : ""}\n`,
    );
  }
  for (const line of result.selfReported) process.stderr.write(`note: ${line}\n`);
  const summary = result.summary;
  process.stdout.write(
    `Entries: ${summary.entries} (fully examined ${summary.complete}, partly ${summary.partial}, unexamined ${summary.unexamined})\n`,
  );
  return 0;
}

export function isQueryCommand(command: string): boolean {
  return [
    "status",
    "findings",
    "read",
    "search",
    "verdict",
    "add-finding",
    "report",
    "surface",
    "cover",
  ].includes(command);
}

export function runQueryCommand(command: string, args: string[]): number {
  switch (command) {
    case "status":
      return runStatusCommand(args, command);
    case "findings":
      return runFindingsCommand(args);
    case "read":
      return runReadCommand(args);
    case "search":
      return runSearchCommand(args);
    case "verdict":
      return runVerdictCommand(args);
    case "add-finding":
      return runAddFindingCommand(args);
    case "report":
      return runReportCommand(args);
    case "surface":
      return runSurfaceCommand(args);
    case "cover":
      return runCoverCommand(args);
    default:
      throw new QueryError(`unknown command: ${command}`);
  }
}
