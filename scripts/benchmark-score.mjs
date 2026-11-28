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
  { name: "Missing authentication / authorization", cwes: ["CWE-284", "CWE-285", "CWE-862", "CWE-863", "CWE-639", "CWE-306", "CWE-287"] },
  // Rights of a process, container or token ...
  { name: "Excessive privileges", cwes: ["CWE-250", "CWE-269", "CWE-272"] },
  // ... and rights on a resource (file mode, bucket ACL, exposed directory).
  { name: "Insecure permissions", cwes: ["CWE-732", "CWE-276", "CWE-552"] },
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
  { name: "Race condition / temp file / link following", cwes: ["CWE-367", "CWE-362", "CWE-377", "CWE-59"] },
  { name: "Resource exhaustion / ReDoS", cwes: ["CWE-400", "CWE-770", "CWE-1333", "CWE-409"] },
  { name: "LDAP injection", cwes: ["CWE-90"] },
  { name: "XPath injection", cwes: ["CWE-643"] },
  { name: "Expression language injection", cwes: ["CWE-917"] },
  { name: "Unsafe reflection", cwes: ["CWE-470"] },
  { name: "Mass assignment / prototype pollution", cwes: ["CWE-915", "CWE-1321"] },
  { name: "Prompt / tool-description injection", cwes: ["CWE-1007", "CWE-451"] },
  { name: "Credential exposure", cwes: ["CWE-522", "CWE-256"] },
  { name: "Unpinned / unmaintained component", cwes: ["CWE-1104", "CWE-1357", "CWE-1395"] },
  { name: "Resource exposure to wrong sphere", cwes: ["CWE-668"] },
  { name: "Protection mechanism failure", cwes: ["CWE-693", "CWE-1021"] },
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

/** Stable identity of an expected entry, used by the baseline comparison. */
export function entryKey(entry) {
  const what = expectedCwes(entry).join("/") || `rule:${entry.ruleId}`;
  return `${entry.file}:${entry.line}:${what}`;
}

/**
 * Accepted lines of an entry: `lines: [start, end]` (inclusive, used where a
 * flaw spans a block, for example a resource whose bad setting is a few lines
 * below the line a scanner anchors on), else `line` alone.
 */
export function entryRange(entry) {
  if (Array.isArray(entry.lines) && entry.lines.length === 2) return [entry.lines[0], entry.lines[1]];
  return [entry.line, entry.line];
}

function startOf(report) {
  return Number(report.startLine);
}

function cweMatches(report, entry) {
  if (typeof entry.ruleId === "string" && entry.ruleId === report.ruleId) return true;
  const reported = normalizeCwe(report.cwe);
  if (!reported) return false;
  return expectedCwes(entry).some((cwe) => cwe === reported || familyOf(cwe) === familyOf(reported));
}

/**
 * True when `report` (a finding or hotspot from findings.json) can answer
 * expected `entry`: same file, the report's START line inside the entry's
 * accepted lines, and the CWE in the same family (or the same rule id). The
 * end line of a report plays no part, so one report spanning a whole
 * function does not answer every entry in it.
 */
export function reportMatches(report, entry) {
  if (report.file !== entry.file) return false;
  const start = startOf(report);
  const [from, to] = entryRange(entry);
  return Number.isFinite(start) && start >= from && start <= to && cweMatches(report, entry);
}

/**
 * The one entry a report answers: among the entries it matches, the one whose
 * `line` is its start line, else the nearest; the first on a tie.
 */
export function assignReport(report, entries) {
  let best;
  let bestDistance = Infinity;
  for (const entry of entries) {
    if (!reportMatches(report, entry)) continue;
    const distance = Math.abs(entry.line - startOf(report));
    if (distance < bestDistance) {
      best = entry;
      bestDistance = distance;
    }
  }
  return best;
}

/**
 * Findings that count as "reported": kind finding at confidence medium or
 * high (the default report) and not suppressed. Dependency advisories
 * (category `sca`) are scored separately.
 */
export function isReported(report) {
  return (
    (report.kind ?? "finding") === "finding" &&
    (report.confidence === "high" || report.confidence === "medium") &&
    report.status !== "suppressed" &&
    report.category !== "sca"
  );
}

/** One report per file, start line and CWE family: duplicates of one rule or of two rules count once. */
export function dedupeReports(reports) {
  const seen = new Set();
  const out = [];
  for (const report of reports) {
    const what = normalizeCwe(report.cwe) ? familyOf(report.cwe) : `rule:${report.ruleId}`;
    const key = `${report.file}\u0000${startOf(report)}\u0000${what}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(report);
  }
  return out;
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
  if (expected.dependencies !== undefined && !Array.isArray(expected.dependencies)) problems.push("dependencies is not an array");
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
      const ok =
        Array.isArray(entry.lines) &&
        entry.lines.length === 2 &&
        entry.lines.every((line) => Number.isInteger(line) && line >= 1 && line <= lines.length) &&
        entry.lines[0] <= entry.line &&
        entry.line <= entry.lines[1];
      if (!ok) problems.push(`${where}: lines must be [start, end] of ${entry.file} around line ${entry.line}`);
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
    for (const finding of expected.findings) {
      const [from, to] = entryRange(finding);
      if (finding.file === entry.file && entry.line >= from && entry.line <= to) {
        problems.push(`${entry.file}:${entry.line} is mustNotReport but inside the lines of the finding at line ${finding.line}`);
      }
    }
  });
  (expected.dependencies ?? []).forEach((entry, index) => {
    const where = `dependencies[${index}]`;
    check(entry, where);
    if (typeof entry.package !== "string" || entry.package.length === 0) problems.push(`${where}: needs package`);
  });
  const keys = new Set();
  for (const entry of expected.findings) {
    const key = entryKey(entry);
    if (keys.has(key)) problems.push(`two findings with the key ${key}`);
    keys.add(key);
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
  const reported = dedupeReports(findings.filter(isReported));
  const weak = findings.filter((report) => !isReported(report) && report.category !== "sca").concat(hotspots);
  const strongOf = new Map();
  const weakOf = new Map();
  const mustNotLine = (report) =>
    expected.mustNotReport.some((entry) => entry.file === report.file && entry.line === startOf(report));
  const falsePositives = [];
  let matchedReports = 0;
  for (const report of reported) {
    const entry = mustNotLine(report) ? undefined : assignReport(report, expected.findings);
    if (entry) {
      matchedReports += 1;
      strongOf.set(entry, [...(strongOf.get(entry) ?? []), report]);
      continue;
    }
    falsePositives.push({
      file: report.file,
      line: startOf(report),
      ruleId: report.ruleId,
      cwe: report.cwe,
      confidence: report.confidence,
      reason: mustNotLine(report) ? "mustNotReport" : "unannotated",
    });
  }
  for (const report of weak) {
    if (mustNotLine(report)) continue;
    const entry = assignReport(report, expected.findings);
    if (entry) weakOf.set(entry, [...(weakOf.get(entry) ?? []), report]);
  }
  const entries = expected.findings.map((entry) => {
    const kind = entry.kind ?? "finding";
    const strong = strongOf.get(entry) ?? [];
    const lesser = weakOf.get(entry) ?? [];
    const found = strong.length > 0 || (kind === "hotspot" && lesser.length > 0);
    return {
      key: entryKey(entry),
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
  const startsOn = (list, entry) => list.some((report) => report.file === entry.file && startOf(report) === entry.line);
  const tp = entries.filter((entry) => entry.found).length;
  return {
    expected: entries.length,
    mustNotReport: expected.mustNotReport.length,
    tp,
    fn: entries.length - tp,
    fp: falsePositives.length,
    matchedReports,
    weakOnly: entries.filter((entry) => entry.weakOnly).length,
    recall: ratio(tp, entries.length),
    precision: ratio(matchedReports, matchedReports + falsePositives.length),
    mustNotReported: expected.mustNotReport.filter((entry) => startsOn(reported, entry)).length,
    mustNotWeak: expected.mustNotReport.filter((entry) => startsOn(weak, entry)).length,
    entries,
    falsePositives: falsePositives.sort(
      (a, b) => a.file.localeCompare(b.file) || a.line - b.line || String(a.ruleId).localeCompare(String(b.ruleId)),
    ),
  };
}

/**
 * Score the dependency advisories of a project (`expected.dependencies`)
 * against the `sca` findings of an online scan. A package counts once.
 */
export function scoreDependencies(expected, findings) {
  const wanted = expected.dependencies ?? [];
  const advisories = findings.filter((report) => report.category === "sca");
  const name = (value) => String(value ?? "").toLowerCase();
  const entries = wanted.map((entry) => ({
    file: entry.file,
    package: entry.package,
    found: advisories.some((report) => report.file === entry.file && name(report.package) === name(entry.package)),
  }));
  const unexpected = [
    ...new Set(
      advisories
        .filter((report) => !wanted.some((entry) => entry.file === report.file && name(entry.package) === name(report.package)))
        .map((report) => `${report.file}:${report.package}`),
    ),
  ].sort();
  const tp = entries.filter((entry) => entry.found).length;
  return { expected: entries.length, tp, fn: entries.length - tp, fp: unexpected.length, entries, unexpected };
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

const fpKey = (fp) => `${fp.file}:${fp.line}:${fp.ruleId}`;

/**
 * Compare a benchmark result with the committed baseline (both in the
 * results.json shape: `total` and `projects[]` with `score`, `found`,
 * `missed`, `falsePositives`; percentages in points).
 *
 * Fails when
 * - an entry that the baseline found is missed now, or was removed or changed
 *   in expected.json (re-record the baseline in the same change),
 * - a project of the baseline is missing, or finds fewer entries,
 * - a reported finding appears on a mustNotReport line that the baseline did
 *   not report,
 * - overall recall or precision drops by more than `tolerancePp` points.
 * Everything else that changed is listed in `notes`.
 */
export function compareResults(baseline, current, tolerancePp = 2) {
  const failures = [];
  const notes = [];
  const currentByName = new Map(current.projects.map((project) => [project.name, project]));
  for (const before of baseline.projects) {
    const after = currentByName.get(before.name);
    if (!after) {
      failures.push(`${before.name}: project missing`);
      continue;
    }
    const afterFound = new Set(after.found);
    const afterMissed = new Map(after.missed.map((entry) => [entry.key, entry]));
    for (const key of before.found) {
      if (afterFound.has(key)) continue;
      const entry = afterMissed.get(key);
      if (entry) failures.push(`${before.name}: lost ${entry.file}:${entry.line} ${[entry.cwe].flat().join("/")} (${entry.note ?? ""})`);
      else failures.push(`${before.name}: annotation ${key} was found in the baseline and no longer exists`);
    }
    if (after.score.tp < before.score.tp) failures.push(`${before.name}: TP ${before.score.tp} -> ${after.score.tp}`);
    const beforeFound = new Set(before.found);
    for (const key of after.found) if (!beforeFound.has(key)) notes.push(`${after.name}: newly found ${key}`);
    const beforeFp = new Set(before.falsePositives.map(fpKey));
    const afterFp = new Set(after.falsePositives.map(fpKey));
    for (const fp of after.falsePositives) {
      if (beforeFp.has(fpKey(fp))) continue;
      const text = `${after.name}: new false positive ${fp.file}:${fp.line} ${fp.ruleId} (${fp.cwe ?? "no CWE"})`;
      if (fp.reason === "mustNotReport") failures.push(`${text} on a mustNotReport line`);
      else notes.push(`${text} on an unannotated line`);
    }
    for (const fp of before.falsePositives) if (!afterFp.has(fpKey(fp))) notes.push(`${after.name}: false positive gone ${fpKey(fp)}`);
  }
  const baselineNames = new Set(baseline.projects.map((project) => project.name));
  for (const project of current.projects) if (!baselineNames.has(project.name)) notes.push(`${project.name}: new project, not in the baseline`);
  for (const metric of ["recall", "precision"]) {
    const before = baseline.total[metric] ?? 0;
    const after = current.total[metric] ?? 0;
    const drop = Math.round((before - after) * 10) / 10;
    if (drop > tolerancePp) failures.push(`overall ${metric} dropped from ${before}% to ${after}% (-${drop} pp, tolerance ${tolerancePp} pp)`);
    else if (after !== before) notes.push(`overall ${metric} ${before}% -> ${after}%`);
  }
  return { ok: failures.length === 0, failures, notes };
}
