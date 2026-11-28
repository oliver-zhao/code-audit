/**
 * Real-host test of 0.5.0 (items 2 and 6): the merge of an imported result is
 * visible in every output, and the imported SARIF files are not scanned.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { importIntoRun, runStatus, scanProject } from "../src/index.js";
import { CLI, FIXTURES, cleanup, makeTempDir } from "./helpers.js";

const SARIF_DIR = path.join(FIXTURES, "sarif");
const temps: string[] = [];
afterEach(() => {
  while (temps.length > 0) cleanup(temps.pop() as string);
});

/** The sample project with the CodeQL SARIF file inside it, as a host would have it. */
function project(): string {
  const root = makeTempDir("sarif-visible");
  temps.push(root);
  fs.cpSync(path.join(SARIF_DIR, "project"), root, { recursive: true });
  fs.copyFileSync(path.join(SARIF_DIR, "codeql.sarif"), path.join(root, "codeql.sarif"));
  return root;
}

describe("item 6: the imported SARIF file is not scanned as source", () => {
  it("is skipped by path, and only that file", async () => {
    const root = project();
    const plain = await scanProject({ root, offline: true, engines: ["builtin"], noBaseline: true });
    const sarif = path.join(root, "codeql.sarif");
    const imported = await scanProject({ root, offline: true, engines: ["builtin"], noBaseline: true, imports: [sarif] });
    expect(imported.coverage.stats.scannedFiles).toBe(plain.coverage.stats.scannedFiles - 1);
    const skipped = (imported.coverage as unknown as { skipped?: Array<{ relPath?: string; path?: string; reason: string }> }).skipped ?? [];
    expect(JSON.stringify(skipped)).toContain("imported SARIF file");
    expect(imported.findings.every((finding) => finding.file !== "codeql.sarif")).toBe(true);
    // The same file named by a relative path is excluded too.
    const cwd = process.cwd();
    try {
      process.chdir(root);
      const relative = await scanProject({ root: ".", offline: true, engines: ["builtin"], noBaseline: true, imports: ["codeql.sarif"] });
      expect(relative.coverage.stats.scannedFiles).toBe(plain.coverage.stats.scannedFiles - 1);
    } finally {
      process.chdir(cwd);
    }
  }, 60_000);
});

describe("item 2: merged imported results are visible", () => {
  it("in the report, the SARIF output, the summary and status (scan --import)", async () => {
    const root = project();
    const result = await scanProject({ root, offline: true, engines: ["builtin"], noBaseline: true, imports: [path.join(root, "codeql.sarif")] });
    const merged = result.findings.find((finding) => finding.file === "src/db.js");
    expect(merged?.provenance.engines).toEqual(["builtin-rules", "import:codeql"]);
    const markdown = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    expect(markdown).toContain("Engines: builtin-rules + import:codeql");
    const sarif = JSON.parse(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8")) as {
      runs: Array<{ results: Array<{ properties: { engines?: string[] }; locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }> }> }>;
    };
    const entry = sarif.runs[0]?.results.find((item) => item.locations[0]?.physicalLocation.artifactLocation.uri === "src/db.js");
    expect(entry?.properties.engines).toEqual(["builtin-rules", "import:codeql"]);
    expect(result.summary.imports).toEqual({ results: 2, findings: 2, merged: 1, standalone: 1 });
    expect(runStatus(result.runId, { root }).imports).toEqual({ results: 2, findings: 2, merged: 1, standalone: 1 });
  }, 60_000);

  it("after import --into, and in the CLI summary", () => {
    const root = project();
    const scan = spawnSync(process.execPath, [CLI, "scan", root, "--offline", "--no-external"], { encoding: "utf8" });
    const runId = /scan completed: (\S+)/.exec(scan.stdout)?.[1] as string;
    expect(scan.stdout).not.toContain("Imported SARIF");
    importIntoRun(runId, [path.join(root, "codeql.sarif")], { root });
    const status = spawnSync(process.execPath, [CLI, "status", runId, "--root", root], { encoding: "utf8" });
    expect(status.stdout).toContain("Imported SARIF: 2 result(s) in 2 finding(s): 1 merged into code-audit findings, 1 standalone");
    const withImport = spawnSync(process.execPath, [CLI, "scan", root, "--offline", "--no-external", "--import", path.join(root, "codeql.sarif")], {
      encoding: "utf8",
    });
    expect(withImport.stdout).toContain("Imported SARIF: 2 result(s) in 2 finding(s): 1 merged into code-audit findings, 1 standalone");
  }, 60_000);
});
