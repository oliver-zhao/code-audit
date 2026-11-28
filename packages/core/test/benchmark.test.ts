import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { classifyPath } from "../src/pathContext.js";
import { CLI, REPO_ROOT } from "./helpers.js";
// Plain JavaScript module shared with scripts/benchmark.mjs.
import {
  CWE_FAMILIES,
  assignReport,
  classOf,
  classScores,
  compareResults,
  dedupeReports,
  entryKey,
  familyOf,
  isReported,
  normalizeCwe,
  pct,
  reportMatches,
  scoreDependencies,
  scoreProject,
  totalScore,
  validateExpected,
} from "../../../scripts/benchmark-score.mjs";

const BENCH = path.join(REPO_ROOT, "benchmarks");
const SCRIPT = path.join(REPO_ROOT, "scripts", "benchmark.mjs");

interface Entry {
  file: string;
  line: number;
  lines?: number[];
  cwe?: string | string[];
  ruleId?: string;
  kind?: string;
  note?: string;
  reason?: string;
  snippet?: string;
}

interface Expected {
  project: string;
  findings: Entry[];
  mustNotReport: Entry[];
  dependencies?: Entry[];
}

function report(file: string, line: number, cwe: string, extra: Record<string, unknown> = {}) {
  return { file, startLine: line, endLine: line, cwe, ruleId: "r", kind: "finding", confidence: "high", status: "candidate", ...extra };
}

function projects(): string[] {
  return fs
    .readdirSync(BENCH, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
}

function readExpected(name: string): Expected {
  return JSON.parse(fs.readFileSync(path.join(BENCH, name, "expected.json"), "utf8")) as Expected;
}

function filesBelow(dir: string): string[] {
  const out: string[] = [];
  const stack = [dir];
  while (stack.length > 0) {
    const current = stack.pop() as string;
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else out.push(full);
    }
  }
  return out.sort();
}

/** A results.json-shaped object for compareResults. */
function result(projectsList: Array<{ name: string; tp: number; found: string[]; missed?: Array<Record<string, unknown>>; fps?: Array<Record<string, unknown>> }>, recall = 50, precision = 90) {
  return {
    total: { recall, precision },
    projects: projectsList.map((p) => ({
      name: p.name,
      score: { tp: p.tp },
      found: p.found,
      missed: p.missed ?? [],
      falsePositives: p.fps ?? [],
    })),
  };
}

describe("benchmark scoring", () => {
  it("normalizes CWE ids and groups them into families", () => {
    expect(normalizeCwe("cwe-078")).toBe("CWE-78");
    expect(normalizeCwe("CWE-89")).toBe("CWE-89");
    expect(normalizeCwe("89")).toBe("CWE-89");
    expect(normalizeCwe("SQL")).toBeUndefined();
    expect(normalizeCwe(undefined)).toBeUndefined();
    expect(familyOf("CWE-77")).toBe(familyOf("CWE-78"));
    expect(familyOf("CWE-916")).toBe(familyOf("CWE-327"));
    expect(familyOf("CWE-89")).not.toBe(familyOf("CWE-78"));
    // Process privileges and resource permissions are different families.
    expect(familyOf("CWE-250")).not.toBe(familyOf("CWE-732"));
    expect(familyOf("CWE-4242")).toBe("CWE-4242");
    // A CWE belongs to one family only, or matching would depend on list order.
    const all = CWE_FAMILIES.flatMap((family: { cwes: string[] }) => family.cwes);
    expect(new Set(all).size).toBe(all.length);
  });

  it("matches a report by file, start line inside the accepted range and CWE family, or by rule id", () => {
    const entry = { file: "a.py", line: 10, cwe: "CWE-78" };
    expect(reportMatches(report("a.py", 10, "CWE-77"), entry)).toBe(true);
    // Only the start line counts: a report from 9 to 11 does not answer line 10.
    expect(reportMatches(report("a.py", 9, "CWE-78", { endLine: 11 }), entry)).toBe(false);
    expect(reportMatches(report("a.py", 11, "CWE-78"), entry)).toBe(false);
    expect(reportMatches(report("b.py", 10, "CWE-78"), entry)).toBe(false);
    expect(reportMatches(report("a.py", 10, "CWE-89"), entry)).toBe(false);
    expect(reportMatches(report("a.py", 8, "CWE-78"), { ...entry, lines: [8, 10] })).toBe(true);
    expect(reportMatches(report("a.py", 11, "CWE-78"), { ...entry, lines: [8, 10] })).toBe(false);
    expect(reportMatches(report("a.py", 10, "CWE-1"), { ...entry, cwe: ["CWE-89", "CWE-1"] })).toBe(true);
    expect(reportMatches(report("a.py", 10, "CWE-1", { ruleId: "x-rule" }), { file: "a.py", line: 10, ruleId: "x-rule" })).toBe(true);
    expect(reportMatches(report("a.py", 10, "CWE-732"), { file: "a.py", line: 10, cwe: "CWE-250" })).toBe(false);
  });

  it("lets one report answer one entry only, the nearest", () => {
    const entries = [
      { file: "a.py", line: 10, cwe: "CWE-89", lines: [5, 12] },
      { file: "a.py", line: 12, cwe: "CWE-89" },
    ];
    expect(assignReport(report("a.py", 12, "CWE-89"), entries)).toBe(entries[1]);
    expect(assignReport(report("a.py", 6, "CWE-89"), entries)).toBe(entries[0]);
    expect(assignReport(report("a.py", 13, "CWE-89"), entries)).toBeUndefined();
    // A report spanning three entries scores one of them, not all three.
    const spread = {
      findings: [10, 20, 30].map((line) => ({ file: "a.py", line, cwe: "CWE-89" })),
      mustNotReport: [{ file: "a.py", line: 25, reason: "safe" }],
    };
    const score = scoreProject(spread, [report("a.py", 10, "CWE-89", { endLine: 40 })], []);
    expect(score.tp).toBe(1);
    expect(score.fn).toBe(2);
  });

  it("counts only medium and high confidence, unsuppressed code findings as reported", () => {
    expect(isReported({ kind: "finding", confidence: "high" })).toBe(true);
    expect(isReported({ kind: "finding", confidence: "medium" })).toBe(true);
    expect(isReported({ kind: "finding", confidence: "low" })).toBe(false);
    expect(isReported({ kind: "hotspot", confidence: "high" })).toBe(false);
    expect(isReported({ kind: "finding", confidence: "high", status: "suppressed" })).toBe(false);
    expect(isReported({ kind: "finding", confidence: "high", category: "sca" })).toBe(false);
    const suppressed = scoreProject(
      { findings: [{ file: "a.py", line: 1, cwe: "CWE-89" }], mustNotReport: [] },
      [report("a.py", 1, "CWE-89", { status: "suppressed" })],
      [],
    );
    expect(suppressed.tp).toBe(0);
  });

  it("counts duplicate reports on one line once", () => {
    const reports = [
      report("a.py", 1, "CWE-89"),
      report("a.py", 1, "CWE-89", { ruleId: "other" }),
      report("a.py", 1, "CWE-564"),
      report("a.py", 1, "CWE-78"),
      report("a.py", 2, "CWE-89"),
    ];
    expect(dedupeReports(reports)).toHaveLength(3);
    const score = scoreProject(
      { findings: [{ file: "a.py", line: 1, cwe: "CWE-89" }], mustNotReport: [] },
      [report("a.py", 1, "CWE-89"), report("a.py", 1, "CWE-89", { ruleId: "dup" }), report("a.py", 3, "CWE-79")],
      [],
    );
    expect(score.matchedReports).toBe(1);
    expect(score.precision).toBe(0.5);
  });

  it("scores TP, FN, FP, weak matches and safe lines", () => {
    const expected = {
      findings: [
        { file: "a.py", line: 1, cwe: "CWE-89" },
        { file: "a.py", line: 2, cwe: "CWE-78" },
        { file: "a.py", line: 3, cwe: "CWE-22" },
        { file: "a.py", line: 4, cwe: "CWE-22", kind: "hotspot" },
      ],
      mustNotReport: [{ file: "a.py", line: 5, reason: "safe" }],
    };
    const findings = [
      report("a.py", 1, "CWE-89"),
      report("a.py", 2, "CWE-78", { confidence: "low" }),
      report("a.py", 5, "CWE-89"),
      report("a.py", 6, "CWE-79", { confidence: "medium" }),
      report("a.py", 7, "CWE-79", { confidence: "low" }),
    ];
    const hotspots = [report("a.py", 4, "CWE-22", { kind: "hotspot", confidence: "low" })];
    const score = scoreProject(expected, findings, hotspots);
    expect(score.tp).toBe(2);
    expect(score.fn).toBe(2);
    expect(score.weakOnly).toBe(1);
    expect(score.matchedReports).toBe(1);
    expect(score.fp).toBe(2);
    expect(score.falsePositives.map((fp: { line: number; reason: string }) => [fp.line, fp.reason])).toEqual([
      [5, "mustNotReport"],
      [6, "unannotated"],
    ]);
    expect(score.recall).toBe(0.5);
    expect(score.precision).toBe(1 / 3);
    expect(score.mustNotReported).toBe(1);
    expect(score.entries.find((entry: { line: number }) => entry.line === 2)?.ruleIds).toEqual(["r"]);
    expect(score.entries[0].key).toBe(entryKey(expected.findings[0]));

    const total = totalScore([score, scoreProject({ findings: [], mustNotReport: [] }, [], [])]);
    expect(total.tp).toBe(2);
    expect(total.recall).toBe(0.5);
    expect(scoreProject({ findings: [], mustNotReport: [] }, [], []).precision).toBeNull();
  });

  it("scores dependency advisories by package, separately", () => {
    const expected = {
      findings: [],
      mustNotReport: [],
      dependencies: [
        { file: "package.json", line: 3, package: "node-serialize" },
        { file: "package.json", line: 4, package: "axios" },
      ],
    };
    const sca = (pkg: string) => ({ file: "package.json", startLine: 1, category: "sca", package: pkg, kind: "finding", confidence: "high" });
    const score = scoreDependencies(expected, [sca("node-serialize"), sca("node-serialize"), sca("lodash")]);
    expect([score.tp, score.fn, score.fp]).toEqual([1, 1, 1]);
    // Advisories never count in the code score.
    expect(scoreProject(expected, [sca("lodash")], []).fp).toBe(0);
  });

  it("ranks classes by recall, then by size", () => {
    const entries = (cls: string, found: boolean[]) => found.map((f) => ({ class: cls, found: f, weakOnly: false }));
    const classes = classScores([
      { entries: [...entries("A", [true, true]), ...entries("B", [false, true, false]), ...entries("C", [false])] },
    ]);
    expect(classes.map((item: { class: string }) => item.class)).toEqual(["C", "B", "A"]);
    expect(classOf({ cwe: ["CWE-95", "CWE-94"] })).toBe(familyOf("CWE-94"));
    expect(classOf({ ruleId: "x" })).toBe("rule x");
    expect(pct(0.12345)).toBe(12.3);
    expect(pct(null)).toBeNull();
  });

  it("fails the gate on a lost entry, a TP drop, a removed annotation or a new finding on a safe line", () => {
    const base = result([{ name: "p", tp: 2, found: ["a.py:1:CWE-89", "a.py:2:CWE-78"] }]);
    expect(compareResults(base, base).ok).toBe(true);

    const lost = compareResults(
      base,
      result([{ name: "p", tp: 2, found: ["a.py:1:CWE-89", "a.py:9:CWE-22"], missed: [{ key: "a.py:2:CWE-78", file: "a.py", line: 2, cwe: "CWE-78", note: "shell" }] }]),
    );
    // One lost and one gained: the total is unchanged, the gate still fails.
    expect(lost.ok).toBe(false);
    expect(lost.failures.join("\n")).toContain("lost a.py:2 CWE-78");
    expect(lost.notes.join("\n")).toContain("newly found a.py:9:CWE-22");

    const removed = compareResults(base, result([{ name: "p", tp: 1, found: ["a.py:1:CWE-89"] }]));
    expect(removed.failures.join("\n")).toContain("no longer exists");
    expect(removed.failures.join("\n")).toContain("TP 2 -> 1");

    const fp = { file: "a.py", line: 5, ruleId: "x", cwe: "CWE-89", reason: "mustNotReport" };
    const unannotated = { ...fp, line: 6, reason: "unannotated" };
    const safeLine = compareResults(base, result([{ name: "p", tp: 2, found: ["a.py:1:CWE-89", "a.py:2:CWE-78"], fps: [fp, unannotated] }]));
    expect(safeLine.ok).toBe(false);
    expect(safeLine.failures.join("\n")).toContain("a.py:5 x");
    expect(safeLine.failures.join("\n")).not.toContain("a.py:6");
    expect(safeLine.notes.join("\n")).toContain("a.py:6 x");

    const missing = compareResults(base, result([]));
    expect(missing.failures.join("\n")).toContain("project missing");

    // The overall tolerance stays as an additional check.
    expect(compareResults(base, result([{ name: "p", tp: 2, found: ["a.py:1:CWE-89", "a.py:2:CWE-78"] }], 48)).ok).toBe(true);
    expect(compareResults(base, result([{ name: "p", tp: 2, found: ["a.py:1:CWE-89", "a.py:2:CWE-78"] }], 47.9)).ok).toBe(false);
    expect(compareResults(base, result([{ name: "p", tp: 2, found: ["a.py:1:CWE-89", "a.py:2:CWE-78"] }], 50, 87)).ok).toBe(false);
    const better = compareResults(base, result([{ name: "p", tp: 3, found: ["a.py:1:CWE-89", "a.py:2:CWE-78", "a.py:3:CWE-22"] }, { name: "q", tp: 0, found: [] }], 60));
    expect(better.ok).toBe(true);
    expect(better.notes.join("\n")).toContain("q: new project");
  });

  it("refuses annotations that drifted from the code", () => {
    const lines = ["first line", "  second line", "third", "fourth"];
    const read = (file: string) => (file === "a.txt" ? lines : undefined);
    expect(validateExpected({ findings: [{ file: "a.txt", line: 2, cwe: "CWE-1", snippet: "second", lines: [1, 3] }], mustNotReport: [] }, read)).toEqual([]);
    const problems = validateExpected(
      {
        findings: [
          { file: "a.txt", line: 2, cwe: "CWE-1", snippet: "third" },
          { file: "a.txt", line: 9, cwe: "CWE-1" },
          { file: "b.txt", line: 1, cwe: "CWE-1" },
          { file: "a.txt", line: 1 },
          { file: "a.txt", line: 3, cwe: "CWE-1", lines: [7, 8] },
          { file: "a.txt", line: 3, cwe: "CWE-2", lines: [1, 3] },
          { file: "a.txt", line: 3, cwe: "CWE-2" },
        ],
        mustNotReport: [{ file: "a.txt", line: 1, reason: "" }],
        dependencies: [{ file: "a.txt", line: 4 }],
      },
      read,
    );
    const text = problems.join("\n");
    expect(text).toMatch(/snippet/);
    expect(text).toMatch(/no line 9/);
    expect(text).toMatch(/b\.txt does not exist/);
    expect(text).toMatch(/needs cwe or ruleId/);
    expect(text).toMatch(/lines must be \[start, end\]/);
    expect(text).toMatch(/needs a reason/);
    expect(text).toMatch(/inside the lines of the finding at line 3/);
    expect(text).toMatch(/two findings with the key a\.txt:3:CWE-2/);
    expect(text).toMatch(/dependencies\[0\]: needs package/);
  });
});

describe("benchmark projects", () => {
  const names = projects();

  it("has at least 11 projects with at least 150 findings and 150 safe lines in all", () => {
    expect(names.length).toBeGreaterThanOrEqual(11);
    const all = names.map(readExpected);
    expect(all.reduce((n, e) => n + e.findings.length, 0)).toBeGreaterThanOrEqual(150);
    expect(all.reduce((n, e) => n + e.mustNotReport.length, 0)).toBeGreaterThanOrEqual(150);
  });

  it.each(names)("%s: annotations match the code", (name) => {
    const codeDir = path.join(BENCH, name, "code");
    const expected = readExpected(name);
    expect(expected.project).toBe(name);
    const readLines = (file: string) => {
      const full = path.join(codeDir, file);
      return fs.existsSync(full) ? fs.readFileSync(full, "utf8").split("\n") : undefined;
    };
    expect(validateExpected(expected, readLines)).toEqual([]);
    // Every entry has a snippet, so moved lines are detected.
    for (const entry of [...expected.findings, ...expected.mustNotReport]) expect(typeof entry.snippet).toBe("string");
    // 150 to 600 lines of project code (spec F8.1).
    const total = filesBelow(codeDir).reduce((n, file) => n + fs.readFileSync(file, "utf8").split("\n").length, 0);
    expect(total).toBeGreaterThanOrEqual(150);
    expect(total).toBeLessThanOrEqual(600);
  });

  it.each(names)("%s: no path is lowered by path context and no lockfile is present", (name) => {
    const codeDir = path.join(BENCH, name, "code");
    for (const file of filesBelow(codeDir)) {
      const rel = path.relative(codeDir, file).split(path.sep).join("/");
      // Every *.md is "docs" by name; agent instruction files are exempt from path context.
      if (rel.endsWith(".md")) continue;
      expect(classifyPath(rel), rel).toBeUndefined();
      expect(path.basename(rel)).not.toMatch(/^(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|Cargo\.lock|go\.sum|poetry\.lock|packages\.lock\.json)$/);
    }
  });

  it("contains nothing that could take a finding out of its own score", () => {
    for (const file of filesBelow(BENCH)) {
      const rel = path.relative(BENCH, file).split(path.sep).join("/");
      expect(path.basename(rel), rel).not.toMatch(/^\.code-audit-(?:ignore|baseline\.json)$/i);
      if (!rel.includes("/code/")) continue;
      expect(fs.readFileSync(file, "utf8").toLowerCase().includes("code-audit:ignore"), `${rel} has a code-audit:ignore comment`).toBe(false);
    }
    // And the scan would not honour them anyway.
    const script = fs.readFileSync(SCRIPT, "utf8");
    expect(script).toContain('"--untrusted"');
    expect(script).toContain('"--no-ignore-file"');
    expect(script).toContain('"--no-baseline"');
  });

  it("is excluded from the repository self-scan and scored in the committed baseline", () => {
    const ignore = fs.readFileSync(path.join(REPO_ROOT, ".code-audit-ignore"), "utf8");
    expect(ignore).toContain('- paths: ["benchmarks/**"]');
    const results = JSON.parse(fs.readFileSync(path.join(BENCH, "results.json"), "utf8"));
    expect(results.schemaVersion).toBe(2);
    expect(results.engines).toBe("builtin");
    expect(results.online).toBe(false);
    const markdown = fs.readFileSync(path.join(BENCH, "RESULTS.md"), "utf8");
    expect(markdown).toContain(`| **Total** | **${results.total.expected}** | **${results.total.tp}** |`);
    expect(results.projects.map((project: { name: string }) => project.name)).toEqual(names);
    const sum = (key: string) => results.projects.reduce((n: number, project: { score: Record<string, number> }) => n + project.score[key], 0);
    expect(results.total.tp).toBe(sum("tp"));
    expect(results.total.fp).toBe(sum("fp"));
    expect(results.total.expected).toBe(names.map(readExpected).reduce((n, e) => n + e.findings.length, 0));
    expect(results.weakestClasses.length).toBeLessThanOrEqual(10);
    const ci = fs.readFileSync(path.join(REPO_ROOT, ".github", "workflows", "ci.yml"), "utf8");
    expect(ci).toContain("node scripts/benchmark.mjs --check");
  });

  it(
    "scores one project end to end with the built CLI without losing what the baseline found",
    () => {
      expect(fs.existsSync(CLI)).toBe(true);
      const run = spawnSync(process.execPath, [SCRIPT, "--project", "python-flask-notes", "--json"], {
        cwd: REPO_ROOT,
        encoding: "utf8",
        timeout: 120_000,
      });
      expect(run.status, run.stderr).toBe(0);
      const current = JSON.parse(run.stdout).projects[0];
      const committed = JSON.parse(fs.readFileSync(path.join(BENCH, "results.json"), "utf8"));
      const baseline = committed.projects.find((item: { name: string }) => item.name === "python-flask-notes");
      // The same rule as the CI gate: improvements pass, losses fail.
      const verdict = compareResults({ total: baseline.score, projects: [baseline] }, { total: current.score, projects: [current] });
      expect(verdict.failures).toEqual([]);
      // The scan wrote nothing into the project.
      expect(fs.existsSync(path.join(BENCH, "python-flask-notes", "code", ".audit"))).toBe(false);
    },
    150_000,
  );

  it(
    "fails --check and names the lost entries when a rule is deleted",
    () => {
      const rules = fs.mkdtempSync(path.join(os.tmpdir(), "bench-rules-"));
      try {
        fs.cpSync(path.join(REPO_ROOT, "rules"), rules, { recursive: true });
        const file = path.join(rules, "sast", "javascript.yml");
        const text = fs.readFileSync(file, "utf8");
        const start = text.indexOf("  - id: js-path-traversal-request\n");
        expect(start).toBeGreaterThan(0);
        const next = text.indexOf("\n  - id: ", start + 1);
        fs.writeFileSync(file, text.slice(0, start) + (next < 0 ? "" : text.slice(next + 1)));
        const run = spawnSync(process.execPath, [SCRIPT, "--check", "--rules", rules], {
          cwd: REPO_ROOT,
          encoding: "utf8",
          timeout: 300_000,
        });
        expect(run.status, run.stdout + run.stderr).toBe(1);
        expect(run.stderr).toContain("FAIL: node-express-shop: lost src/routes/orders.js:35 CWE-22");
        expect(run.stderr).toContain("node-express-shop: TP ");
        // The overall drop alone stays under the 2-point tolerance; the per-entry check catches it.
        expect(run.stderr).not.toContain("overall recall dropped");
      } finally {
        fs.rmSync(rules, { recursive: true, force: true });
      }
    },
    300_000,
  );

  it("rejects bad arguments", () => {
    const opts = { cwd: REPO_ROOT, encoding: "utf8" as const };
    expect(spawnSync(process.execPath, [SCRIPT, "--project", "x", "--update"], opts).status).toBe(2);
    expect(spawnSync(process.execPath, [SCRIPT, "--engines", "builtin;rm"], opts).status).toBe(2);
    // --project is confined to the directories of benchmarks/.
    const outside = spawnSync(process.execPath, [SCRIPT, "--project", "../.."], opts);
    expect(outside.status).toBe(2);
    expect(outside.stderr).toContain("--project must name a directory of benchmarks/");
    expect(spawnSync(process.execPath, [SCRIPT, "--project", "no-such-project"], opts).status).toBe(2);
    expect(spawnSync(process.execPath, [SCRIPT, "--update", "--rules", REPO_ROOT], opts).status).toBe(2);
  });

  it("keeps the benchmark out of GitHub language and dependency statistics", () => {
    const attributes = fs.readFileSync(path.join(REPO_ROOT, ".gitattributes"), "utf8");
    expect(attributes).toMatch(/^benchmarks\/\*\* linguist-vendored$/m);
  });
});
