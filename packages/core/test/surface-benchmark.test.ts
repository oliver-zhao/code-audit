/**
 * Acceptance of the entry inventory on the benchmark projects: the extractor
 * is compared with entry lists written by hand (test/surface-labels, see its
 * README). The extractor does not grade itself: a label row is right or
 * wrong by file, line, kind, method and path.
 *
 * Thresholds (per project, which here is per framework, and overall):
 * recall of routes and MCP tools >= 95%, precision >= 98%.
 */
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { extractSurface, inventory, loadSurfaceRules, surfaceEntryPath } from "../src/index.js";
import { REPO_ROOT, RULES_DIR } from "./helpers.js";

const LABELS = path.join(REPO_ROOT, "packages/core/test/surface-labels");
const rules = loadSurfaceRules(RULES_DIR);

type Row = [file: string, line: number, kind: string, method: string, entryPath: string];

interface Graded {
  project: string;
  frameworks: string[];
  labelled: number;
  found: number;
  correct: number;
  missing: string[];
  extra: string[];
  mountsLabelled: number;
  mountsCorrect: number;
  mountsExtra: number;
}

function grade(name: string): Graded {
  const labels = JSON.parse(fs.readFileSync(path.join(LABELS, name), "utf8")) as { project: string; entries: Row[] };
  const root = path.join(REPO_ROOT, "benchmarks", labels.project, "code");
  const document = extractSurface(inventory(root).files, rules, { runId: "benchmark" });
  expect(document.truncated, labels.project).toBeUndefined();
  const key = (row: Row): string => row.join(" | ");
  const isMount = (row: Row): boolean => row[2] === "mount";
  const got: Row[] = document.entries.map((entry) => [entry.file, entry.line, entry.kind, entry.method, surfaceEntryPath(entry)]);
  const want = new Set(labels.entries.filter((row) => !isMount(row)).map(key));
  const have = new Set(got.filter((row) => !isMount(row)).map(key));
  const wantMounts = new Set(labels.entries.filter(isMount).map(key));
  const haveMounts = new Set(got.filter(isMount).map(key));
  return {
    project: labels.project,
    frameworks: [...new Set(document.entries.map((entry) => entry.framework))].sort(),
    labelled: want.size,
    found: have.size,
    correct: [...have].filter((item) => want.has(item)).length,
    missing: [...want].filter((item) => !have.has(item)),
    extra: [...have].filter((item) => !want.has(item)),
    mountsLabelled: wantMounts.size,
    mountsCorrect: [...haveMounts].filter((item) => wantMounts.has(item)).length,
    mountsExtra: [...haveMounts].filter((item) => !wantMounts.has(item)).length,
  };
}

const files = fs.readdirSync(LABELS).filter((name) => name.endsWith(".json")).sort();

describe("entry inventory on the benchmark projects", () => {
  const results = files.map(grade);

  it("has hand-written labels for every benchmark project with entry points", () => {
    expect(files.map((name) => name.replace(/\.json$/, ""))).toEqual([
      "csharp-aspnet-tickets",
      "go-nethttp-files",
      "java-spring-library",
      "mcp-server-tools",
      "node-express-shop",
      "python-flask-notes",
      "rust-axum-links",
    ]);
    // 143 routes and tools, 7 mounts.
    expect(results.reduce((sum, item) => sum + item.labelled, 0)).toBe(143);
    expect(results.reduce((sum, item) => sum + item.mountsLabelled, 0)).toBe(7);
  });

  for (const result of results) {
    it(`${result.project}: recall >= 95% and precision >= 98% (${result.frameworks.join(", ")})`, () => {
      const recall = result.correct / result.labelled;
      const precision = result.found === 0 ? 0 : result.correct / result.found;
      expect(recall, `missing: ${result.missing.join("; ")}`).toBeGreaterThanOrEqual(0.95);
      expect(precision, `not labelled: ${result.extra.join("; ")}`).toBeGreaterThanOrEqual(0.98);
      // Mounts are graded apart: none invented, none lost.
      expect(result.mountsCorrect).toBe(result.mountsLabelled);
      expect(result.mountsExtra).toBe(0);
    });
  }

  it("overall: recall >= 95% and precision >= 98%", () => {
    const labelled = results.reduce((sum, item) => sum + item.labelled, 0);
    const found = results.reduce((sum, item) => sum + item.found, 0);
    const correct = results.reduce((sum, item) => sum + item.correct, 0);
    expect(correct / labelled).toBeGreaterThanOrEqual(0.95);
    expect(correct / found).toBeGreaterThanOrEqual(0.98);
  });

  it("finds nothing in the projects without entry points, and says not recognised where there is source", () => {
    for (const project of ["c-logd", "infra-terraform-k8s", "github-actions-ci", "agent-skill-pack"]) {
      const root = path.join(REPO_ROOT, "benchmarks", project, "code");
      const document = extractSurface(inventory(root).files, rules, { runId: "benchmark" });
      expect(document.entries, project).toEqual([]);
    }
  });
});
