// Scoring for the benchmark projects in benchmarks/ (see benchmarks/README.md).
//
// Pure functions only: no file system, no process. scripts/benchmark.mjs
// runs the scans and calls these; packages/core/test/benchmark.test.ts tests
// them.

/**
 * CWE families: CWEs that name the same weakness at different levels of the
 * CWE hierarchy, or that scanners use for one another (OS command injection
 * is filed as CWE-77 or CWE-78). An expected entry is matched by a finding
 * whose CWE is in the same family as one of the entry's CWEs. The list is
 * kept short on purpose; an entry that accepts a less obvious CWE lists it
 * itself (`"cwe": ["CWE-1336", "CWE-94"]`).
 */
export const CWE_FAMILIES = [
  { name: "OS command injection", cwes: ["CWE-78", "CWE-77", "CWE-88"] },
  { name: "Code injection / eval", cwes: ["CWE-94", "CWE-95"] },
  { name: "Server-side template injection", cwes: ["CWE-1336"] },
  { name: "SQL injection", cwes: ["CWE-89", "CWE-564"] },
  { name: "NoSQL / query injection", cwes: ["CWE-943"] },
  { name: "Cross-site scripting", cwes: ["CWE-79", "CWE-80", "CWE-116"] },
  { name: "Path traversal", cwes: ["CWE-22", "CWE-23", "CWE-36", "CWE-73"] },
  { name: "Unsafe deserialization", cwes: ["CWE-502"] },
  { name: "XML external entities", cwes: ["CWE-611", "CWE-776", "CWE-827"] },
  { name: "Server-side request forgery", cwes: ["CWE-918"] },
  { name: "Open redirect", cwes: ["CWE-601"] },
  { name: "Hard-coded credentials", cwes: ["CWE-798", "CWE-259", "CWE-321", "CWE-547"] },
  { name: "Weak hash / cipher", cwes: ["CWE-327", "CWE-328", "CWE-916", "CWE-326", "CWE-759", "CWE-760"] },
  { name: "Insecure randomness", cwes: ["CWE-338", "CWE-330", "CWE-335", "CWE-337"] },
  { name: "TLS certificate validation", cwes: ["CWE-295", "CWE-297", "CWE-599"] },
  { name: "Signature / token verification", cwes: ["CWE-347", "CWE-345"] },
  { name: "Missing authentication / authorization", cwes: ["CWE-284", "CWE-285", "CWE-862", "CWE-863", "CWE-306", "CWE-287"] },
  // Over-broad rights: of a process or container (250, 269) or on a resource (732, 276, 552).
  { name: "Excessive privileges / permissions", cwes: ["CWE-250", "CWE-269", "CWE-272", "CWE-732", "CWE-276", "CWE-552"] },
  { name: "Information exposure", cwes: ["CWE-200", "CWE-209", "CWE-532", "CWE-359", "CWE-538"] },
  { name: "Debug features enabled", cwes: ["CWE-489", "CWE-215"] },
  { name: "Cleartext transmission / storage", cwes: ["CWE-319", "CWE-311", "CWE-312"] },
  { name: "Untrusted code or download", cwes: ["CWE-829", "CWE-494"] },
  { name: "Malicious or hidden behaviour", cwes: ["CWE-506"] },
  { name: "CORS / origin validation", cwes: ["CWE-942", "CWE-346"] },
  { name: "Cookie flags", cwes: ["CWE-614", "CWE-1004", "CWE-1275"] },
  { name: "Cross-site request forgery", cwes: ["CWE-352"] },
  { name: "Memory safety (buffer)", cwes: ["CWE-120", "CWE-119", "CWE-121", "CWE-122", "CWE-787", "CWE-125", "CWE-242", "CWE-676"] },
  { name: "Format string", cwes: ["CWE-134"] },
  { name: "Integer overflow", cwes: ["CWE-190", "CWE-680"] },
  { name: "Use after free / double free", cwes: ["CWE-416", "CWE-415"] },
  { name: "Race condition / TOCTOU", cwes: ["CWE-367", "CWE-362", "CWE-377"] },
  { name: "Resource exhaustion / ReDoS", cwes: ["CWE-400", "CWE-770", "CWE-1333", "CWE-409"] },
  { name: "LDAP injection", cwes: ["CWE-90"] },
  { name: "XPath injection", cwes: ["CWE-643"] },
  { name: "Expression language injection", cwes: ["CWE-917"] },
  { name: "Unsafe reflection", cwes: ["CWE-470"] },
  { name: "Mass assignment / prototype pollution", cwes: ["CWE-915", "CWE-1321"] },
  { name: "Prompt / tool-description injection", cwes: ["CWE-1007", "CWE-451", "CWE-1021"] },
  { name: "Credential exposure", cwes: ["CWE-522", "CWE-256"] },
  { name: "Unpinned / unmaintained component", cwes: ["CWE-1104", "CWE-1357", "CWE-1395"] },
  { name: "Resource exposure to wrong sphere", cwes: ["CWE-668"] },
  { name: "Missing security headers / clickjacking", cwes: ["CWE-693"] },
];

const FAMILY_OF = new Map();
for (const family of CWE_FAMILIES) for (const cwe of family.cwes) FAMILY_OF.set(cwe, family.name);

/** Upper-case `CWE-<n>` or undefined. */
export function normalizeCwe(value) {
  if (typeof value !== "string") return undefined;
  const match = /^\s*(?:cwe)?[-\s:]*(\d{1,5})\s*$/i.exec(value);
  return match ? `CWE-${Number(match[1])}` : undefined;
}

/** Family name of a CWE; a CWE outside every family is its own family. */
export function familyOf(cwe) {
  const normal = normalizeCwe(cwe);
  if (!normal) return "Unclassified";
  return FAMILY_OF.get(normal) ?? normal;
}

function expectedCwes(entry) {
  const list = Array.isArray(entry.cwe) ? entry.cwe : entry.cwe === undefined ? [] : [entry.cwe];
  return list.map(normalizeCwe).filter((cwe) => cwe !== undefined);
}

/** Problem class of an expected entry: the family of its first CWE, else its rule id. */
export function classOf(entry) {
  if (typeof entry.class === "string" && entry.class.length > 0) return entry.class;
  const cwes = expectedCwes(entry);
  if (cwes.length > 0) return familyOf(cwes[0]);
  return typeof entry.ruleId === "string" ? `rule ${entry.ruleId}` : "Unclassified";
}

function coversLine(report, line) {
  const start = Number(report.startLine);
  const end = Math.max(start, Number(report.endLine ?? start));
  return Number.isFinite(start) && line >= start && line <= end;
}

/** Lines an expected entry may be reported on: `line`, plus `lines` (the other lines of the same flaw, such as the line that builds a path that the next line opens). */
export function entryLines(entry) {
  return Array.isArray(entry.lines) ? [entry.line, ...entry.lines] : [entry.line];
}

/** True when `report` (a finding or hotspot from findings.json) answers expected `entry`. */
export function reportMatches(report, entry) {
  if (report.file !== entry.file || !entryLines(entry).some((line) => coversLine(report, line))) return false;
  if (typeof entry.ruleId === "string" && entry.ruleId === report.ruleId) return true;
  const reported = normalizeCwe(report.cwe);
  if (!reported) return false;
  return expectedCwes(entry).some((cwe) => cwe === reported || familyOf(cwe) === familyOf(reported));
}

/** Findings that count as "reported": kind finding at confidence medium or high (the default report). */
export function isReported(report) {
  return (report.kind ?? "finding") === "finding" && (report.confidence === "high" || report.confidence === "medium");
}

/**
 * Validate an expected.json document against the project's files.
 * `readLines(file)` returns the file's lines or undefined when it is missing.
 * Returns a list of problems (empty when valid).
 */
export function validateExpected(expected, readLines) {
  const problems = [];
  if (!expected || typeof expected !== "object") return ["expected.json is not an object"];
  if (!Array.isArray(expected.findings)) problems.push("findings is not an array");
  if (!Array.isArray(expected.mustNotReport)) problems.push("mustNotReport is not an array");
  if (problems.length > 0) return problems;
  const check = (entry, where) => {
    if (typeof entry.file !== "string" || !Number.isInteger(entry.line) || entry.line < 1) {
      problems.push(`${where}: needs file and a positive integer line`);
      return;
    }
    const lines = readLines(entry.file);
    if (!lines) {
      problems.push(`${where}: ${entry.file} does not exist`);
      return;
    }
    const text = lines[entry.line - 1];
    if (text === undefined) {
      problems.push(`${where}: ${entry.file} has no line ${entry.line}`);
      return;
    }
    if (typeof entry.snippet === "string" && !text.trim().startsWith(entry.snippet)) {
      problems.push(`${where}: ${entry.file}:${entry.line} no longer starts with the recorded snippet (${JSON.stringify(entry.snippet)})`);
    }
    if (entry.lines !== undefined) {
      const ok = Array.isArray(entry.lines) && entry.lines.every((line) => Number.isInteger(line) && line >= 1 && line <= lines.length);
      if (!ok) problems.push(`${where}: lines must list line numbers of ${entry.file}`);
    }
  };
  expected.findings.forEach((entry, index) => {
    const where = `findings[${index}]`;
    check(entry, where);
    if (expectedCwes(entry).length === 0 && typeof entry.ruleId !== "string") problems.push(`${where}: needs cwe or ruleId`);
    if (entry.kind !== undefined && entry.kind !== "finding" && entry.kind !== "hotspot") {
      problems.push(`${where}: kind must be finding or hotspot`);
    }
  });
  expected.mustNotReport.forEach((entry, index) => {
    const where = `mustNotReport[${index}]`;
    check(entry, where);
    if (typeof entry.reason !== "string" || entry.reason.length === 0) problems.push(`${where}: needs a reason`);
  });
  const seen = new Set(expected.findings.map((entry) => `${entry.file}:${entry.line}`));
  for (const entry of expected.mustNotReport) {
    if (seen.has(`${entry.file}:${entry.line}`)) problems.push(`${entry.file}:${entry.line} is both a finding and mustNotReport`);
  }
  return problems;
}

function ratio(numerator, denominator) {
  return denominator === 0 ? null : numerator / denominator;
}

/**
 * Score one project.
 * `expected`: parsed expected.json; `findings`, `hotspots`: arrays from findings.json.
 */
export function scoreProject(expected, findings, hotspots = []) {
  const reported = findings.filter(isReported);
  const weak = findings.filter((report) => !isReported(report)).concat(hotspots);
  const entries = expected.findings.map((entry) => {
    const kind = entry.kind ?? "finding";
    const strong = reported.filter((report) => reportMatches(report, entry));
    const lesser = weak.filter((report) => reportMatches(report, entry));
    const found = strong.length > 0 || (kind === "hotspot" && lesser.length > 0);
    return {
      file: entry.file,
      line: entry.line,
      cwe: entry.cwe,
      kind,
      class: classOf(entry),
      note: entry.note,
      found,
      // Missed by the default report but pointed at by a hotspot or a
      // low-confidence finding with the right CWE.
      weakOnly: !found && lesser.length > 0,
      ruleIds: [...new Set(strong.concat(lesser).map((report) => report.ruleId))].sort(),
    };
  });
  const mustNot = expected.mustNotReport;
  const onMustNot = (report) =>
    mustNot.some((entry) => entry.file === report.file && coversLine(report, entry.line));
  const falsePositives = [];
  let matchedReports = 0;
  for (const report of reported) {
    if (expected.findings.some((entry) => reportMatches(report, entry))) {
      matchedReports += 1;
      continue;
    }
    falsePositives.push({
      file: report.file,
      line: report.startLine,
      ruleId: report.ruleId,
      cwe: report.cwe,
      confidence: report.confidence,
      reason: onMustNot(report) ? "mustNotReport" : "unannotated",
    });
  }
  const tp = entries.filter((entry) => entry.found).length;
  const fn = entries.length - tp;
  const mustNotHit = mustNot.filter((entry) =>
    reported.some((report) => report.file === entry.file && coversLine(report, entry.line)),
  ).length;
  const mustNotWeak = mustNot.filter((entry) =>
    weak.some((report) => report.file === entry.file && coversLine(report, entry.line)),
  ).length;
  return {
    expected: entries.length,
    mustNotReport: mustNot.length,
    tp,
    fn,
    fp: falsePositives.length,
    matchedReports,
    weakOnly: entries.filter((entry) => entry.weakOnly).length,
    recall: ratio(tp, entries.length),
    precision: ratio(matchedReports, matchedReports + falsePositives.length),
    mustNotReported: mustNotHit,
    mustNotWeak,
    entries,
    falsePositives: falsePositives.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || String(a.ruleId).localeCompare(String(b.ruleId))),
  };
}

/** Sum project scores into the overall score. */
export function totalScore(projectScores) {
  const sum = (key) => projectScores.reduce((total, score) => total + score[key], 0);
  const tp = sum("tp");
  const fn = sum("fn");
  const fp = sum("fp");
  const matchedReports = sum("matchedReports");
  return {
    expected: sum("expected"),
    mustNotReport: sum("mustNotReport"),
    tp,
    fn,
    fp,
    matchedReports,
    weakOnly: sum("weakOnly"),
    recall: ratio(tp, tp + fn),
    precision: ratio(matchedReports, matchedReports + fp),
    mustNotReported: sum("mustNotReported"),
    mustNotWeak: sum("mustNotWeak"),
  };
}

/** Recall per problem class over all projects, weakest first. */
export function classScores(projectScores) {
  const classes = new Map();
  for (const score of projectScores) {
    for (const entry of score.entries) {
      const item = classes.get(entry.class) ?? { class: entry.class, expected: 0, tp: 0, weakOnly: 0 };
      item.expected += 1;
      if (entry.found) item.tp += 1;
      if (entry.weakOnly) item.weakOnly += 1;
      classes.set(entry.class, item);
    }
  }
  return [...classes.values()]
    .map((item) => ({ ...item, recall: ratio(item.tp, item.expected) }))
    .sort((a, b) => a.recall - b.recall || b.expected - a.expected || a.class.localeCompare(b.class));
}

/** Percentage points, rounded to 0.1. */
export function pct(value) {
  return value === null || value === undefined ? null : Math.round(value * 1000) / 10;
}

/**
 * Compare a current overall score with the committed baseline.
 * Fails when recall or precision drops by more than `tolerancePp` percentage points.
 */
export function compareWithBaseline(baseline, current, tolerancePp = 2) {
  const failures = [];
  const notes = [];
  for (const metric of ["recall", "precision"]) {
    const before = pct(baseline[metric]) ?? 0;
    const after = pct(current[metric]) ?? 0;
    const drop = Math.round((before - after) * 10) / 10;
    if (drop > tolerancePp) failures.push(`${metric} dropped from ${before}% to ${after}% (-${drop} pp, tolerance ${tolerancePp} pp)`);
    else if (after > before) notes.push(`${metric} improved from ${before}% to ${after}%`);
  }
  if (current.tp > baseline.tp) notes.push(`${current.tp - baseline.tp} more expected findings are found than in the baseline`);
  if (current.fp < baseline.fp) notes.push(`${baseline.fp - current.fp} fewer false positives than in the baseline`);
  return { ok: failures.length === 0, failures, notes };
}
