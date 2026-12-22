// Scoring for the agent benchmark (scripts/agent-benchmark.mjs, see
// docs/agent-benchmark.md).
//
// Pure functions only: no file system, no process, no model. The matcher is
// looser than the CI scoring in benchmark-score.mjs (an agent rarely anchors
// a finding on the line a rule does) and is used for the agent benchmark
// only; the CI gate keeps its own, exact scoring.

import { classOf, entryKey, entryRange, familyOf, isReported, normalizeCwe } from "./benchmark-score.mjs";

/** Lines before and after the accepted lines of an answer that still count. */
export const AGENT_LINE_TOLERANCE = 5;

/**
 * Where a missed answer was lost, from the earliest stage to the latest.
 * A miss gets the latest stage the run reached for it.
 */
export const MISS_STAGES = [
  { id: "not_listed", text: "entry never listed" },
  { id: "listed_not_read", text: "listed, but the code was never read" },
  { id: "read_no_conclusion", text: "read, but no conclusion" },
  { id: "dismissed", text: "concluded, but dismissed as a false positive" },
  { id: "misreported", text: "reported at the wrong place or with the wrong type" },
];

/** Stand-in for "to the end of the file" in a read range (JSON has no Infinity). */
export const END_OF_FILE = 1_000_000_000;

function cwesOf(value) {
  const list = Array.isArray(value) ? value : value === undefined || value === null ? [] : [value];
  return [...new Set(list.map(normalizeCwe).filter((cwe) => cwe !== undefined))];
}

/**
 * Path of a report as expected.json writes it: POSIX, relative to the audited
 * directory. `roots` are absolute paths of that directory (an agent often
 * answers with the absolute path it read). Returns undefined for a path that
 * is empty or leaves the directory.
 */
export function normalizeFile(file, roots = []) {
  if (typeof file !== "string") return undefined;
  let value = file.trim().replace(/\\/g, "/");
  for (const root of roots) {
    const prefix = String(root).replace(/\\/g, "/").replace(/\/+$/, "") + "/";
    if (value.startsWith(prefix)) {
      value = value.slice(prefix.length);
      break;
    }
  }
  value = value.replace(/^(\.\/)+/, "");
  if (value.length === 0 || value.startsWith("/") || /^[A-Za-z]:\//.test(value)) return undefined;
  if (value.split("/").some((part) => part === "..")) return undefined;
  return value;
}

/**
 * Reports of a run in one shape: `{ file, line, cwes, ruleId?, title?, source? }`.
 * Accepts what an agent writes (`line` or `startLine` or `start_line`, `cwe`
 * as one value or a list). Items without a usable file or line are returned
 * in `invalid` and take no part in the score.
 */
export function normalizeReports(raw, roots = []) {
  const reports = [];
  const invalid = [];
  for (const item of Array.isArray(raw) ? raw : []) {
    const file = normalizeFile(item?.file ?? item?.path, roots);
    const line = Number(item?.line ?? item?.startLine ?? item?.start_line);
    if (!file || !Number.isInteger(line) || line < 1) {
      invalid.push(item);
      continue;
    }
    const report = { file, line, cwes: cwesOf(item.cwe ?? item.cwes) };
    if (typeof item.ruleId === "string") report.ruleId = item.ruleId;
    if (typeof item.title === "string") report.title = item.title.slice(0, 200);
    if (typeof item.reason === "string") report.reason = item.reason.slice(0, 300);
    if (typeof item.source === "string") report.source = item.source;
    reports.push(report);
  }
  return { reports, invalid };
}

/** True when a report names the weakness of an answer: same CWE, same CWE family, or the same rule. */
export function sameWeakness(report, entry) {
  if (typeof entry.ruleId === "string" && entry.ruleId === report.ruleId) return true;
  const wanted = cwesOf(entry.cwe);
  return report.cwes.some((cwe) => wanted.some((other) => other === cwe || familyOf(other) === familyOf(cwe)));
}

/** Distance in lines between a line and the accepted lines of an answer (0 inside them). */
export function lineDistance(line, entry) {
  const [from, to] = entryRange(entry);
  if (line < from) return from - line;
  if (line > to) return line - to;
  return 0;
}

/**
 * How a report answers an expected entry: "exact" (same file, same weakness,
 * line inside the accepted lines), "near" (within `tolerance` lines of them)
 * or undefined.
 */
export function matchKind(report, entry, tolerance = AGENT_LINE_TOLERANCE) {
  if (report.file !== entry.file || !sameWeakness(report, entry)) return undefined;
  const distance = lineDistance(report.line, entry);
  if (distance === 0) return "exact";
  return distance <= tolerance ? "near" : undefined;
}

function nearest(report, entries, kind, tolerance) {
  let best;
  let bestDistance = Infinity;
  for (const entry of entries) {
    if (matchKind(report, entry, tolerance) !== kind) continue;
    const distance = Math.abs(entry.line - report.line);
    if (distance < bestDistance) {
      best = entry;
      bestDistance = distance;
    }
  }
  return best;
}

/** One report per file, line and set of CWE families. */
export function dedupeAgentReports(reports) {
  const seen = new Set();
  const out = [];
  for (const report of reports) {
    const what = report.cwes.length > 0 ? [...new Set(report.cwes.map(familyOf))].sort().join("|") : `rule:${report.ruleId ?? ""}`;
    const key = `${report.file}\u0000${report.line}\u0000${what}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(report);
  }
  return out;
}

function ratio(numerator, denominator) {
  return denominator === 0 ? null : numerator / denominator;
}

/**
 * Score the reports of one run against one project's expected.json.
 *
 * Each report is decided in this order:
 *  1. it answers an entry exactly (line inside the accepted lines): matched;
 *  2. its line is a `mustNotReport` line: false positive;
 *  3. it answers an entry within the line tolerance: matched;
 *  4. otherwise: unverified, to be checked by a person. The annotations do not
 *     claim to list every flaw of a project, so this is not a false positive.
 *
 * Precision is therefore a pair of bounds: `precisionLower` counts every
 * unverified report as wrong, `precisionUpper` counts every one as right.
 */
export function scoreAgentRun(expected, reports, options = {}) {
  const tolerance = options.tolerance ?? AGENT_LINE_TOLERANCE;
  const unique = dedupeAgentReports(reports);
  const answeredBy = new Map();
  const falsePositives = [];
  const unverified = [];
  let matchedReports = 0;
  let nearMatches = 0;
  const onSafeLine = (report) =>
    expected.mustNotReport.find((entry) => entry.file === report.file && entry.line === report.line);
  for (const report of unique) {
    let entry = nearest(report, expected.findings, "exact", tolerance);
    let how = "exact";
    const safe = entry ? undefined : onSafeLine(report);
    if (!entry && !safe) {
      entry = nearest(report, expected.findings, "near", tolerance);
      how = "near";
    }
    if (entry) {
      matchedReports += 1;
      if (how === "near") nearMatches += 1;
      answeredBy.set(entry, [...(answeredBy.get(entry) ?? []), { ...report, match: how }]);
    } else if (safe) {
      falsePositives.push({ ...report, reason: safe.reason });
    } else {
      unverified.push(report);
    }
  }
  const entries = expected.findings.map((entry) => {
    const answers = answeredBy.get(entry) ?? [];
    return {
      key: entryKey(entry),
      file: entry.file,
      line: entry.line,
      lines: entryRange(entry),
      cwe: entry.cwe,
      class: classOf(entry),
      note: entry.note,
      found: answers.length > 0,
      match: answers.some((answer) => answer.match === "exact") ? "exact" : answers.length > 0 ? "near" : undefined,
    };
  });
  const tp = entries.filter((entry) => entry.found).length;
  const byPlace = (a, b) => a.file.localeCompare(b.file) || a.line - b.line;
  return {
    expected: entries.length,
    tp,
    fn: entries.length - tp,
    reports: unique.length,
    matchedReports,
    nearMatches,
    falsePositives: falsePositives.sort(byPlace),
    unverified: unverified.sort(byPlace),
    recall: ratio(tp, entries.length),
    precisionLower: ratio(matchedReports, unique.length),
    precisionUpper: ratio(matchedReports + unverified.length, unique.length),
    entries,
  };
}

/** Wilson score interval of a proportion (default 95%). Null when there are no trials. */
export function wilson(successes, trials, z = 1.959964) {
  if (!Number.isFinite(trials) || trials <= 0) return null;
  const p = successes / trials;
  const z2 = z * z;
  const denominator = 1 + z2 / trials;
  const centre = (p + z2 / (2 * trials)) / denominator;
  const half = (z * Math.sqrt((p * (1 - p)) / trials + z2 / (4 * trials * trials))) / denominator;
  // The ends are exact at 0 and at all successes; rounding must not move them.
  return { low: successes <= 0 ? 0 : Math.max(0, centre - half), high: successes >= trials ? 1 : Math.min(1, centre + half) };
}

function spread(values) {
  const present = values.filter((value) => value !== null && value !== undefined);
  if (present.length === 0) return { mean: null, min: null, max: null };
  return {
    mean: present.reduce((sum, value) => sum + value, 0) / present.length,
    min: Math.min(...present),
    max: Math.max(...present),
  };
}

/**
 * Summary of one arm.
 *
 * `runs`: `[{ project, repeat, score, costUsd? }]`, where `score` is a result
 * of scoreAgentRun. Runs with the same `repeat` number form one repetition of
 * the arm over the projects; recall and the precision bounds are computed per
 * repetition and then given as mean, min and max. The Wilson interval is over
 * all pooled trials (answers x repetitions for recall, reports for precision).
 * Repetitions on the same answers are not independent trials, so the interval
 * is narrower than the truth; see docs/agent-benchmark.md.
 */
export function summarizeArm(runs) {
  const repeats = new Map();
  for (const run of runs) repeats.set(run.repeat, [...(repeats.get(run.repeat) ?? []), run]);
  const sum = (list, pick) => list.reduce((total, run) => total + pick(run), 0);
  const perRepeat = [...repeats.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([repeat, list]) => {
      const expected = sum(list, (run) => run.score.expected);
      const tp = sum(list, (run) => run.score.tp);
      const reports = sum(list, (run) => run.score.reports);
      const matched = sum(list, (run) => run.score.matchedReports);
      const unverified = sum(list, (run) => run.score.unverified.length);
      const falsePositives = sum(list, (run) => run.score.falsePositives.length);
      return {
        repeat,
        projects: list.map((run) => run.project).sort(),
        expected,
        tp,
        reports,
        matchedReports: matched,
        unverified,
        falsePositives,
        recall: ratio(tp, expected),
        precisionLower: ratio(matched, reports),
        precisionUpper: ratio(matched + unverified, reports),
        costUsd: list.some((run) => typeof run.costUsd === "number") ? sum(list, (run) => run.costUsd ?? 0) : null,
      };
    });
  const projectSets = new Set(perRepeat.map((item) => item.projects.join(",")));
  const pooled = (key) => perRepeat.reduce((total, item) => total + item[key], 0);
  // How often each answer was found: an answer found in 1 of 3 runs is luck, not ability.
  const stability = new Map();
  for (const run of runs) {
    for (const entry of run.score.entries) {
      const key = `${run.project}\u0000${entry.key}`;
      const item = stability.get(key) ?? { project: run.project, key: entry.key, file: entry.file, line: entry.line, cwe: entry.cwe, class: entry.class, note: entry.note, found: 0, runs: 0 };
      item.runs += 1;
      if (entry.found) item.found += 1;
      stability.set(key, item);
    }
  }
  const entries = [...stability.values()];
  const costs = perRepeat.map((item) => item.costUsd).filter((value) => value !== null);
  return {
    repeats: perRepeat.length,
    // Repetitions that did not cover the same projects cannot be averaged fairly.
    comparable: projectSets.size <= 1,
    recall: { ...spread(perRepeat.map((item) => item.recall)), wilson: wilson(pooled("tp"), pooled("expected")), tp: pooled("tp"), trials: pooled("expected") },
    precisionLower: { ...spread(perRepeat.map((item) => item.precisionLower)), wilson: wilson(pooled("matchedReports"), pooled("reports")) },
    precisionUpper: { ...spread(perRepeat.map((item) => item.precisionUpper)), wilson: wilson(pooled("matchedReports") + pooled("unverified"), pooled("reports")) },
    reports: pooled("reports"),
    matchedReports: pooled("matchedReports"),
    unverified: pooled("unverified"),
    falsePositives: pooled("falsePositives"),
    costUsd: costs.length > 0 ? { total: costs.reduce((a, b) => a + b, 0), ...spread(costs) } : null,
    foundAlways: entries.filter((item) => item.found === item.runs).length,
    foundSometimes: entries.filter((item) => item.found > 0 && item.found < item.runs).length,
    foundNever: entries.filter((item) => item.found === 0).length,
    perRepeat,
    entries,
  };
}

/**
 * Where one run lost each answer it missed.
 *
 * `score`: result of scoreAgentRun. `trace`: what the run did, as the adapter
 * read it from the tool-call log:
 *   listed    `[{ file, line? }]`      files (and lines) that a listing, a search or the scan showed
 *   reads     `[{ file, from, to }]`   lines of code the agent was shown
 *   dismissed `[{ file, line, cwes }]` conclusions "not a vulnerability"
 * Reports that answered nothing (`score.unverified`, `score.falsePositives`)
 * are the candidates for "wrong place or type". A report at the wrong place is
 * charged to the nearest missed answer of its weakness in the file only.
 *
 * Returns `[{ key, file, line, stage, detail }]`, one item per missed answer.
 */
export function classifyMisses(score, trace, options = {}) {
  const tolerance = options.tolerance ?? AGENT_LINE_TOLERANCE;
  const missed = score.entries.filter((entry) => !entry.found);
  const stray = [...score.unverified, ...score.falsePositives];
  const asEntry = (entry) => ({ file: entry.file, line: entry.line, lines: entry.lines, cwe: entry.cwe });
  // Wrong place: same file and weakness, line outside the tolerance.
  const wrongPlace = new Map();
  for (const report of stray) {
    let best;
    let bestDistance = Infinity;
    for (const entry of missed) {
      if (entry.file !== report.file || !sameWeakness(report, asEntry(entry))) continue;
      const distance = lineDistance(report.line, asEntry(entry));
      if (distance <= tolerance) continue;
      if (distance < bestDistance) {
        best = entry;
        bestDistance = distance;
      }
    }
    if (best && !wrongPlace.has(best)) wrongPlace.set(best, report);
  }
  const listed = trace.listed ?? [];
  const reads = trace.reads ?? [];
  const dismissed = trace.dismissed ?? [];
  return missed.map((entry) => {
    const item = { key: entry.key, file: entry.file, line: entry.line, cwe: entry.cwe, class: entry.class, note: entry.note };
    const plain = asEntry(entry);
    const [from, to] = entry.lines;
    const wrongType = stray.find(
      (report) => report.file === entry.file && lineDistance(report.line, plain) <= tolerance && !sameWeakness(report, plain),
    );
    if (wrongType) {
      return { ...item, stage: "misreported", detail: `wrong type: reported as ${wrongType.cwes.join("/") || "no CWE"} at line ${wrongType.line}` };
    }
    const moved = wrongPlace.get(entry);
    if (moved) return { ...item, stage: "misreported", detail: `wrong place: reported at line ${moved.line}` };
    const verdict = dismissed.find((other) => other.file === entry.file && lineDistance(other.line, plain) <= tolerance);
    if (verdict) return { ...item, stage: "dismissed", detail: `dismissed at line ${verdict.line}${verdict.reason ? `: ${verdict.reason}` : ""}` };
    if (reads.some((read) => read.file === entry.file && read.from <= to && read.to >= from)) {
      return { ...item, stage: "read_no_conclusion", detail: "the lines were shown to the agent; no finding and no dismissal near them" };
    }
    if (listed.some((other) => other.file === entry.file) || reads.some((read) => read.file === entry.file)) {
      return { ...item, stage: "listed_not_read", detail: "the file came up in a listing, a search or the scan; these lines were never read" };
    }
    return { ...item, stage: "not_listed", detail: "the file never came up in any tool result" };
  });
}

/** Number of misses per stage, in the order of MISS_STAGES. */
export function countStages(misses) {
  return MISS_STAGES.map((stage) => ({ ...stage, count: misses.filter((miss) => miss.stage === stage.id).length }));
}

/**
 * The JSON answer of an agent: the last fenced block (or, failing that, the
 * last brace-balanced object) in `text` that parses to an object with a
 * `findings` array. Returns `{ ok, findings, dismissed }`.
 */
export function extractAnswer(text) {
  const empty = { ok: false, findings: [], dismissed: [] };
  if (typeof text !== "string") return empty;
  const candidates = [];
  for (const match of text.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)) candidates.push(match[1]);
  // Unfenced: every top-level {...} of the text, scanned with string awareness.
  let depth = 0;
  let start = -1;
  let inString = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inString) {
      if (ch === "\\") i += 1;
      else if (ch === '"') inString = false;
    } else if (ch === '"' && depth > 0) inString = true;
    else if (ch === "{") {
      if (depth === 0) start = i;
      depth += 1;
    } else if (ch === "}" && depth > 0) {
      depth -= 1;
      if (depth === 0) candidates.push(text.slice(start, i + 1));
    }
  }
  let answer;
  for (const candidate of candidates) {
    try {
      const value = JSON.parse(candidate);
      if (value && typeof value === "object" && Array.isArray(value.findings)) answer = value;
    } catch {
      // not JSON: try the next candidate
    }
  }
  if (!answer) return empty;
  return { ok: true, findings: answer.findings, dismissed: Array.isArray(answer.dismissed) ? answer.dismissed : [] };
}

/**
 * Reports and dismissals of one run, from everything it left behind.
 *
 *  - `answer`: the agent's final JSON (extractAnswer);
 *  - `auditFindings`: findings.json of the code-audit run the agent drove
 *    (arms with the MCP server), or undefined;
 *  - `trace.verdicts`: `[{ finding, status }]`, accepted audit_verdict calls
 *    in order; the last verdict on a finding counts.
 *
 * Of the scan, a record counts as reported when it is a finding the default
 * report shows (kind finding, confidence medium or high, not a dependency
 * advisory) and the agent did not dismiss it, or when the agent's last
 * verdict on it (hotspots and low-confidence findings included) is confirmed
 * or likely. A record whose last verdict is false_positive is a dismissal.
 */
export function collectReports({ answer, auditFindings, trace, roots = [] }) {
  const raw = (answer?.findings ?? []).map((item) => ({ ...item, source: "answer" }));
  const rawDismissed = (answer?.dismissed ?? []).map((item) => ({ ...item, source: "answer" }));
  if (auditFindings) {
    const last = new Map();
    for (const verdict of trace?.verdicts ?? []) last.set(verdict.finding, verdict.status);
    const records = [...(auditFindings.findings ?? []), ...(auditFindings.hotspots ?? [])];
    for (const record of records) {
      if (record.category === "sca") continue;
      const status = last.get(record.id) ?? last.get(record.fingerprint);
      const item = { file: record.file, line: record.startLine, cwe: record.cwe, ruleId: record.ruleId, title: record.title };
      if (status === "false_positive") rawDismissed.push({ ...item, source: "verdict" });
      else if (isReported(record) || status === "confirmed" || status === "likely") {
        raw.push({ ...item, source: record.provenance?.engine === "agent" ? "agent" : "scan" });
      }
    }
  }
  const reported = normalizeReports(raw, roots);
  const dismissed = normalizeReports(rawDismissed, roots);
  return { reports: reported.reports, dismissed: dismissed.reports, invalid: reported.invalid.length + dismissed.invalid.length };
}

/** Percentage points, rounded to 0.1; null stays null. */
export function pct(value) {
  return value === null || value === undefined ? null : Math.round(value * 1000) / 10;
}
