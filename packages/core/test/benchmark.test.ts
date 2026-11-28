import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { classifyPath } from "../src/pathContext.js";
import { CLI, REPO_ROOT } from "./helpers.js";
// Plain JavaScript module shared with scripts/benchmark.mjs.
import {
  CWE_FAMILIES,
  classOf,
  classScores,
  compareWithBaseline,
  familyOf,
  isReported,
  normalizeCwe,
  pct,
  reportMatches,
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
}

function report(file: string, line: number, cwe: string, extra: Record<string, unknown> = {}) {
  return { file, startLine: line, endLine: line, cwe, ruleId: "r", kind: "finding", confidence: "high", ...extra };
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
    expect(familyOf("CWE-4242")).toBe("CWE-4242");
    // A CWE belongs to one family only, or matching would depend on list order.
    const all = CWE_FAMILIES.flatMap((family: { cwes: string[] }) => family.cwes);
    expect(new Set(all).size).toBe(all.length);
  });

  it("matches a report by file, line range and CWE family, or by rule id", () => {
    const entry = { file: "a.py", line: 10, cwe: "CWE-78" };
    expect(reportMatches(report("a.py", 10, "CWE-77"), entry)).toBe(true);
    expect(reportMatches(report("a.py", 9, "CWE-78", { endLine: 11 }), entry)).toBe(true);
    expect(reportMatches(report("a.py", 11, "CWE-78"), entry)).toBe(false);
    expect(reportMatches(report("b.py", 10, "CWE-78"), entry)).toBe(false);
    expect(reportMatches(report("a.py", 10, "CWE-89"), entry)).toBe(false);
    expect(reportMatches(report("a.py", 11, "CWE-78"), { ...entry, lines: [11] })).toBe(true);
    expect(reportMatches(report("a.py", 10, "CWE-1"), { ...entry, cwe: ["CWE-89", "CWE-1"] })).toBe(true);
    expect(reportMatches(report("a.py", 10, "CWE-1", { ruleId: "x-rule" }), { file: "a.py", line: 10, ruleId: "x-rule" })).toBe(true);
  });

  it("counts only medium and high confidence findings as reported", () => {
    expect(isReported({ kind: "finding", confidence: "high" })).toBe(true);
    expect(isReported({ kind: "finding", confidence: "medium" })).toBe(true);
    expect(isReported({ kind: "finding", confidence: "low" })).toBe(false);
    expect(isReported({ kind: "hotspot", confidence: "high" })).toBe(false);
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
      report("a.py", 1, "CWE-89", { ruleId: "second" }),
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
    expect(score.matchedReports).toBe(2);
    expect(score.fp).toBe(2);
    expect(score.falsePositives.map((fp: { line: number; reason: string }) => [fp.line, fp.reason])).toEqual([
      [5, "mustNotReport"],
      [6, "unannotated"],
    ]);
    expect(score.recall).toBe(0.5);
    expect(score.precision).toBe(0.5);
    expect(score.mustNotReported).toBe(1);
    expect(score.entries.find((entry: { line: number }) => entry.line === 2)?.ruleIds).toEqual(["r"]);

    const total = totalScore([score, scoreProject({ findings: [], mustNotReport: [] }, [], [])]);
    expect(total.tp).toBe(2);
    expect(total.recall).toBe(0.5);
    expect(scoreProject({ findings: [], mustNotReport: [] }, [], []).precision).toBeNull();
  });

  it("ranks classes by recall, then by size", () => {
    const entries = (cls: string, found: boolean[]) => found.map((f) => ({ class: cls, found: f, weakOnly: false }));
    const classes = classScores([
      { entries: [...entries("A", [true, true]), ...entries("B", [false, true, false]), ...entries("C", [false])] },
    ]);
    expect(classes.map((item: { class: string }) => item.class)).toEqual(["C", "B", "A"]);
    expect(classOf({ cwe: ["CWE-95", "CWE-94"] })).toBe(familyOf("CWE-94"));
    expect(classOf({ ruleId: "x" })).toBe("rule x");
  });

  it("fails the gate only on a drop above the tolerance", () => {
    const base = { recall: 0.5, precision: 0.9, tp: 10, fp: 2 };
    expect(compareWithBaseline(base, { ...base }).ok).toBe(true);
    expect(compareWithBaseline(base, { ...base, recall: 0.48 }).ok).toBe(true);
    const drop = compareWithBaseline(base, { ...base, recall: 0.479 });
    expect(drop.ok).toBe(false);
    expect(drop.failures[0]).toContain("recall");
    expect(compareWithBaseline(base, { ...base, precision: 0.87 }).ok).toBe(false);
    const better = compareWithBaseline(base, { ...base, recall: 0.6, tp: 12 });
    expect(better.ok).toBe(true);
    expect(better.notes.join(" ")).toContain("2 more expected findings");
    expect(pct(0.12345)).toBe(12.3);
    expect(pct(null)).toBeNull();
  });

  it("refuses annotations that drifted from the code", () => {
    const lines = ["first line", "  second line", "third"];
    const read = (file: string) => (file === "a.txt" ? lines : undefined);
    expect(validateExpected({ findings: [{ file: "a.txt", line: 2, cwe: "CWE-1", snippet: "second" }], mustNotReport: [] }, read)).toEqual([]);
    const problems = validateExpected(
      {
        findings: [
          { file: "a.txt", line: 2, cwe: "CWE-1", snippet: "third" },
          { file: "a.txt", line: 9, cwe: "CWE-1" },
          { file: "b.txt", line: 1, cwe: "CWE-1" },
          { file: "a.txt", line: 1 },
          { file: "a.txt", line: 3, cwe: "CWE-1", lines: [7] },
        ],
        mustNotReport: [{ file: "a.txt", line: 3, reason: "" }],
      },
      read,
    );
    expect(problems.join("\n")).toMatch(/snippet/);
    expect(problems.join("\n")).toMatch(/no line 9/);
    expect(problems.join("\n")).toMatch(/b\.txt does not exist/);
    expect(problems.join("\n")).toMatch(/needs cwe or ruleId/);
    expect(problems.join("\n")).toMatch(/lines must list/);
    expect(problems.join("\n")).toMatch(/needs a reason/);
    expect(problems.join("\n")).toMatch(/both a finding and mustNotReport/);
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
    // 150 to 600 lines of project code.
    const total = filesBelow(codeDir).reduce((n, file) => n + fs.readFileSync(file, "utf8").split("\n").length, 0);
    expect(total).toBeGreaterThanOrEqual(150);
    expect(total).toBeLessThanOrEqual(650);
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

  it("is excluded from the repository self-scan and scored in the committed baseline", () => {
    const ignore = fs.readFileSync(path.join(REPO_ROOT, ".code-audit-ignore"), "utf8");
    expect(ignore).toContain('- paths: ["benchmarks/**"]');
    const results = JSON.parse(fs.readFileSync(path.join(BENCH, "results.json"), "utf8"));
    expect(results.engines).toBe("builtin");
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
    "scores one project end to end with the built CLI, matching the committed baseline",
    () => {
      expect(fs.existsSync(CLI)).toBe(true);
      const run = spawnSync(process.execPath, [SCRIPT, "--project", "python-flask-notes", "--json"], {
        cwd: REPO_ROOT,
        encoding: "utf8",
        timeout: 120_000,
      });
      expect(run.status, run.stderr).toBe(0);
      const result = JSON.parse(run.stdout);
      const committed = JSON.parse(fs.readFileSync(path.join(BENCH, "results.json"), "utf8"));
      const project = committed.projects.find((item: { name: string }) => item.name === "python-flask-notes");
      expect(result.projects[0].score).toEqual(project.score);
      // The scan wrote nothing into the project.
      expect(fs.existsSync(path.join(BENCH, "python-flask-notes", "code", ".audit"))).toBe(false);
    },
    150_000,
  );

  it("rejects bad arguments", () => {
    const run = spawnSync(process.execPath, [SCRIPT, "--project", "x", "--update"], { cwd: REPO_ROOT, encoding: "utf8" });
    expect(run.status).toBe(2);
    const bad = spawnSync(process.execPath, [SCRIPT, "--engines", "builtin;rm"], { cwd: REPO_ROOT, encoding: "utf8" });
    expect(bad.status).toBe(2);
  });
});
