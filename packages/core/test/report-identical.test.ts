import fs from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { createFinding, identicalResultKey, markIdenticalFiles, type Finding } from "../src/finding.js";
import { scanProject } from "../src/scan.js";
import { VULNERABLE, cleanup, makeTempDir, writeFile } from "./helpers.js";

// The same file kept twice in a repository (scripts/agent.py and
// public/agent/agent.py): every result was listed twice. The records stay
// one per file, with their fingerprints; the reports list a result once.

const temp = makeTempDir("report-identical");
afterAll(() => cleanup(temp));

const SCRIPT = ["import os", "", "def run(cmd):", "    os.system(cmd)", "", "def q(c, name):", '    c.execute(f"SELECT * FROM t WHERE n = \'{name}\'")', ""].join("\n");

function project(name: string, files: Record<string, string>): string {
  const root = path.join(temp, name);
  for (const [rel, text] of Object.entries(files)) writeFile(root, rel, text);
  return root;
}

const scan = (root: string, name: string, extra: Record<string, unknown> = {}) =>
  scanProject({ root, out: path.join(temp, `out-${name}`), offline: true, engines: ["builtin"], ...extra });

describe("the same result in files with identical content", () => {
  it("keeps one record per file, each naming the other, with the fingerprints of a scan of one copy", async () => {
    const root = project("two", {
      "scripts/server-agent.py": SCRIPT,
      "code/frontend/public/agent/server-agent.py": SCRIPT,
      // Same lines at the top, other content: not a copy.
      "other/x.py": `${SCRIPT}# differs\n`,
    });
    const run = await scan(root, "two");
    const records = [...run.findings, ...run.hotspots].map((record) => [record.file, record.startLine, record.ruleId, record.identicalFiles]);
    expect(records).toEqual([
      ["code/frontend/public/agent/server-agent.py", 7, "py-sql-injection", ["scripts/server-agent.py"]],
      ["other/x.py", 7, "py-sql-injection", undefined],
      ["scripts/server-agent.py", 7, "py-sql-injection", ["code/frontend/public/agent/server-agent.py"]],
      ["code/frontend/public/agent/server-agent.py", 4, "py-os-system-api", ["scripts/server-agent.py"]],
      ["other/x.py", 4, "py-os-system-api", undefined],
      ["scripts/server-agent.py", 4, "py-os-system-api", ["code/frontend/public/agent/server-agent.py"]],
    ]);
    // Counts are per file, as before.
    expect(run.summary.headline.total).toBe(3);
    expect(run.summary.hotspots).toBe(3);
    // Fingerprints do not depend on the copy: a project with one of the
    // files gives the same fingerprint for it.
    const single = await scan(project("one", { "scripts/server-agent.py": SCRIPT }), "one");
    const fingerprintOf = (result: typeof run, file: string, rule: string): string | undefined =>
      [...result.findings, ...result.hotspots].find((record) => record.file === file && record.ruleId === rule)?.fingerprint;
    for (const rule of ["py-sql-injection", "py-os-system-api"]) {
      expect(fingerprintOf(run, "scripts/server-agent.py", rule)).toBe(fingerprintOf(single, "scripts/server-agent.py", rule));
    }
    expect(single.findings.every((record) => record.identicalFiles === undefined)).toBe(true);
    expect(fs.readFileSync(path.join(single.runDir, "report.md"), "utf8")).not.toMatch(/identical file|byte-identical/);

    const markdown = fs.readFileSync(path.join(run.runDir, "report.md"), "utf8");
    // The summary says so.
    expect(markdown).toContain(
      "- 4 of the results are in 2 files that have a byte-identical copy in the scan: each is counted per file and listed once, with every path",
    );
    // Listed once, with the other path and the id of its record; the group
    // still says how many records there are.
    expect(markdown).toContain("**CRITICAL** · Code · CWE-89 · A03:2021 · 3 locations");
    const detail = markdown.split("\n").filter((line) => line.startsWith("**AUD-"));
    expect(detail.map((line) => line.split(" · ").slice(0, 2).join(" · "))).toEqual([
      "**AUD-2026-0001** · code/frontend/public/agent/server-agent.py:7 (identical file: scripts/server-agent.py AUD-2026-0003)",
      "**AUD-2026-0002** · other/x.py:7",
    ]);
    const hotspotRow = markdown.split("\n").find((line) => line.includes("| py-os-system-api |")) as string;
    expect(hotspotRow).toContain("| 3 | code/frontend/public/agent/server-agent.py:4 (identical file: scripts/server-agent.py HOT-2026-0003); other/x.py:4 |");
    // The HTML report is made from the same text.
    expect(fs.readFileSync(path.join(run.runDir, "report.html"), "utf8")).toContain("identical file: scripts/server-agent.py AUD-2026-0003");
    // SARIF and findings.json keep every record.
    const sarif = JSON.parse(fs.readFileSync(path.join(run.runDir, "results.sarif"), "utf8")) as { runs: Array<{ results: unknown[] }> };
    expect(sarif.runs[0]?.results.length).toBe(6);
    const zh = await scan(root, "two-zh", { lang: "zh" });
    const zhMarkdown = fs.readFileSync(path.join(zh.runDir, "report.md"), "utf8");
    expect(zhMarkdown).toContain("（内容相同的文件: scripts/server-agent.py AUD-2026-0003）".replace("（", "(").replace("）", ")"));
    expect(zhMarkdown).toContain("有 4 条结果位于 2 个在本次扫描中存在完全相同副本的文件里");
  });

  it("lists copies apart when they are not in the same state", async () => {
    // One copy is in a test path: the records differ in their path context
    // (and, for most rules, in confidence), so both are listed.
    const root = project("states", { "src/agent.py": SCRIPT, "tests/agent.py": SCRIPT });
    const run = await scan(root, "states");
    const injection = run.findings.filter((record) => record.ruleId === "py-sql-injection");
    expect(injection.map((record) => [record.file, record.confidence, record.identicalFiles])).toEqual([
      ["src/agent.py", "high", ["tests/agent.py"]],
      // Critical at high confidence: a test path does not lower it.
      ["tests/agent.py", "high", ["src/agent.py"]],
    ]);
    const detail = fs
      .readFileSync(path.join(run.runDir, "report.md"), "utf8")
      .split("\n")
      .filter((line) => line.startsWith("**AUD-"))
      .map((line) => line.split(" · ")[1]);
    expect(detail).toEqual(["src/agent.py:7", "tests/agent.py:7 `test`"]);
  });

  it("counts every copy where the report counts, and carries nothing from one render to the next", async () => {
    // Both copies in example paths: "2 locations (2 in ... paths)".
    const root = project("examples", { "examples/a/x.py": SCRIPT, "examples/b/x.py": SCRIPT });
    const run = await scan(root, "examples");
    const markdown = fs.readFileSync(path.join(run.runDir, "report.md"), "utf8");
    expect(markdown).toMatch(/· 2 locations \(2 in test, docs, example, vendored or generated paths\)/);
    expect(markdown).toContain("(identical file: examples/b/x.py");
    // A render of the same findings without the field has no trace of it.
    const { renderMarkdown, buildReportContext } = await import("../src/report.js");
    const { loadRules } = await import("../src/rules.js");
    const { RULES_DIR } = await import("./helpers.js");
    const strip = <T extends { identicalFiles?: string[] }>(record: T): T => {
      const { identicalFiles: _gone, ...rest } = record;
      return rest as T;
    };
    const plain = renderMarkdown(
      buildReportContext(run.run, {
        rules: loadRules(RULES_DIR).rules,
        findings: run.findings.map(strip),
        hotspots: run.hotspots.map(strip),
        coverage: run.coverage,
      }),
    );
    expect(plain).not.toMatch(/identical file|byte-identical/);
    expect(plain.split("\n").filter((line) => line.startsWith("**AUD-")).length).toBe(2);
  });

  it("finds the fixture pair", async () => {
    const run = await scan(path.join(VULNERABLE, "duplicates"), "fixture");
    expect(run.findings.map((record) => [record.file, record.ruleId, record.identicalFiles])).toEqual([
      ["public/agent/agent.py", "py-command-injection", ["scripts/agent.py"]],
      ["scripts/agent.py", "py-command-injection", ["public/agent/agent.py"]],
    ]);
  });

  it("marks only records with the same rule, lines and evidence in files with the same hash", () => {
    const record = (file: string, line: number, extra: Partial<Parameters<typeof createFinding>[0]> = {}): Finding =>
      createFinding({
        ruleId: "r",
        title: "t",
        category: "sast",
        severity: "high",
        confidence: "high",
        file,
        startLine: line,
        evidence: "e",
        remediation: "x",
        provenance: { engine: "builtin-rules" },
        ...extra,
      });
    const hashes: Record<string, string> = { "a.py": "1", "b.py": "1", "c.py": "2", "d.py": "1", "l1/package-lock.json": "9", "l2/package-lock.json": "9" };
    const asked: string[] = [];
    const records = [
      record("a.py", 1),
      record("b.py", 1),
      record("c.py", 1), // same key, other content
      record("d.py", 2), // same content, other line
      record("a.py", 3), // only in a.py
      record("big.py", 1), // not hashed
      record("l1/package-lock.json", 1, { category: "sca" }),
      record("l2/package-lock.json", 1, { category: "sca" }),
    ];
    const marked = markIdenticalFiles(records, (file) => {
      asked.push(file);
      return hashes[file];
    });
    expect(records.map((entry) => marked.get(entry))).toEqual([["b.py"], ["a.py"], undefined, undefined, undefined, undefined, undefined, undefined]);
    // Hashed once each, and only where a second file has the same key.
    expect(asked.sort()).toEqual(["a.py", "b.py", "big.py", "c.py"]);
    expect(identicalResultKey(records[0] as Finding)).toBe(identicalResultKey(records[1] as Finding));
    // Many copies: at most 50 paths are named.
    const many = Array.from({ length: 80 }, (_, index) => record(`copy/${String(index).padStart(2, "0")}.py`, 1));
    const all = markIdenticalFiles(many, () => "same");
    expect(all.get(many[0] as Finding)?.length).toBe(50);
  });
});
