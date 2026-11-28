#!/usr/bin/env node
// Benchmark: scan every project in benchmarks/ and score the result against
// its expected.json (see benchmarks/README.md).
//
//   node scripts/benchmark.mjs             print the scores
//   node scripts/benchmark.mjs --update    also write benchmarks/RESULTS.md and results.json
//   node scripts/benchmark.mjs --check     compare with benchmarks/results.json; exit 1 when
//                                          recall or precision drops by more than 2 points
//   options: --engines <list>  engines for the scan (default builtin, the CI gate); any
//                              other set is written to results.<engines>.json / RESULTS.<engines>.md
//            --project <name>  score one project only (no --update / --check)
//            --json            print the full score as JSON
//            --tolerance <pp>  allowed drop for --check (default 2)
//
// The benchmark code is data: it is scanned, never run. Run `pnpm build` first.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  classScores,
  compareWithBaseline,
  pct,
  scoreProject,
  totalScore,
  validateExpected,
} from "./benchmark-score.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BENCH = path.join(ROOT, "benchmarks");
const CLI = path.join(ROOT, "packages", "cli", "dist", "index.js");

function parseArgs(argv) {
  const options = { update: false, check: false, json: false, engines: "builtin", project: undefined, tolerance: 2 };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--update") options.update = true;
    else if (arg === "--check") options.check = true;
    else if (arg === "--json") options.json = true;
    else if (arg === "--engines") options.engines = argv[++i];
    else if (arg === "--project") options.project = argv[++i];
    else if (arg === "--tolerance") options.tolerance = Number(argv[++i]);
    else if (arg === "--help" || arg === "-h") {
      console.log(fs.readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").slice(1, 16).map((l) => l.replace(/^\/\/ ?/, "")).join("\n"));
      process.exit(0);
    } else {
      console.error(`benchmark: unknown argument ${arg}`);
      process.exit(2);
    }
  }
  if (!options.engines || !/^[a-z,-]+$/.test(options.engines)) {
    console.error("benchmark: --engines needs a comma-separated list");
    process.exit(2);
  }
  if (!Number.isFinite(options.tolerance) || options.tolerance < 0) {
    console.error("benchmark: --tolerance needs a non-negative number");
    process.exit(2);
  }
  if (options.project && (options.update || options.check)) {
    console.error("benchmark: --project cannot be combined with --update or --check");
    process.exit(2);
  }
  return options;
}

function listProjects() {
  return fs
    .readdirSync(BENCH, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && fs.existsSync(path.join(BENCH, entry.name, "expected.json")))
    .map((entry) => entry.name)
    .sort();
}

function readLinesOf(codeDir) {
  return (file) => {
    const full = path.join(codeDir, file);
    if (!full.startsWith(codeDir + path.sep) || !fs.existsSync(full)) return undefined;
    return fs.readFileSync(full, "utf8").split("\n");
  };
}

function scan(codeDir, engines, outDir) {
  const args = [
    CLI,
    "scan",
    codeDir,
    "--offline",
    "--no-external",
    "--engines",
    engines,
    "--no-ignore-file",
    "--no-baseline",
    "--format",
    "json",
    "--lang",
    "en",
    "--out",
    outDir,
  ];
  // --no-external keeps the default run to the built-in engines; an explicit
  // --engines list with an external tool needs it dropped.
  if (engines.split(",").some((engine) => engine !== "builtin")) args.splice(args.indexOf("--no-external"), 1);
  // The bundled rules, whatever the caller's environment says.
  const env = { ...process.env, NO_COLOR: "1" };
  delete env.CODE_AUDIT_RULES_DIR;
  const result = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 300_000, env });
  if (result.error) throw result.error;
  const runs = fs.existsSync(outDir) ? fs.readdirSync(outDir).filter((name) => fs.existsSync(path.join(outDir, name, "findings.json"))) : [];
  if (runs.length !== 1) {
    throw new Error(`scan of ${codeDir} produced no findings.json (exit ${result.status}):\n${result.stderr}${result.stdout}`);
  }
  const data = JSON.parse(fs.readFileSync(path.join(outDir, runs[0], "findings.json"), "utf8"));
  return { findings: data.findings ?? [], hotspots: data.hotspots ?? [], version: data.run?.toolVersion ?? data.run?.version };
}

function summaryOf(score) {
  return {
    expected: score.expected,
    mustNotReport: score.mustNotReport,
    tp: score.tp,
    fn: score.fn,
    fp: score.fp,
    matchedReports: score.matchedReports,
    weakOnly: score.weakOnly,
    recall: pct(score.recall),
    precision: pct(score.precision),
    mustNotReported: score.mustNotReported,
    mustNotWeak: score.mustNotWeak,
  };
}

function renderMarkdown(result) {
  const lines = [];
  lines.push("# Benchmark results");
  lines.push("");
  lines.push("Generated by `node scripts/benchmark.mjs --update`; do not edit by hand.");
  lines.push(`Engines: \`${result.engines}\` (scan \`--offline${result.engines === "builtin" ? " --no-external" : ""} --no-ignore-file\`). Definitions: [README.md](README.md#scoring).`);
  lines.push("");
  lines.push("| Project | Expected | TP | FN | FP | Recall | Precision | Missed, seen as hotspot/low | Safe lines reported |");
  lines.push("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
  for (const project of result.projects) {
    const s = project.score;
    lines.push(
      `| ${project.name} | ${s.expected} | ${s.tp} | ${s.fn} | ${s.fp} | ${fmtPct(s.recall)} | ${fmtPct(s.precision)} | ${s.weakOnly} | ${s.mustNotReported} / ${s.mustNotReport} |`,
    );
  }
  const t = result.total;
  lines.push(
    `| **Total** | **${t.expected}** | **${t.tp}** | **${t.fn}** | **${t.fp}** | **${fmtPct(t.recall)}** | **${fmtPct(t.precision)}** | **${t.weakOnly}** | **${t.mustNotReported} / ${t.mustNotReport}** |`,
  );
  lines.push("");
  lines.push("## Weakest problem classes (by recall)");
  lines.push("");
  lines.push(`The ten classes with the lowest recall among those with at least ${MIN_CLASS_SUPPORT} annotated findings:`);
  lines.push("");
  lines.push("| Class | Expected | Found | Recall | Missed, seen as hotspot/low |");
  lines.push("|---|---:|---:|---:|---:|");
  for (const item of weakestClasses(result.classes)) {
    lines.push(`| ${item.class} | ${item.expected} | ${item.tp} | ${fmtPct(item.recall)} | ${item.weakOnly} |`);
  }
  lines.push("");
  const rare = result.classes.filter((item) => item.expected < MIN_CLASS_SUPPORT && item.tp === 0);
  if (rare.length > 0) {
    lines.push(`Classes with fewer annotations and nothing found: ${rare.map((item) => `${item.class} (${item.expected})`).join(", ")}.`);
    lines.push("");
  }
  lines.push("<details><summary>All classes</summary>");
  lines.push("");
  lines.push("| Class | Expected | Found | Recall |");
  lines.push("|---|---:|---:|---:|");
  for (const item of result.classes) lines.push(`| ${item.class} | ${item.expected} | ${item.tp} | ${fmtPct(item.recall)} |`);
  lines.push("");
  lines.push("</details>");
  lines.push("");
  lines.push("## Missed findings");
  lines.push("");
  for (const project of result.projects) {
    const missed = project.missed;
    if (missed.length === 0) continue;
    lines.push(`### ${project.name}`);
    lines.push("");
    for (const entry of missed) {
      const cwe = Array.isArray(entry.cwe) ? entry.cwe.join("/") : entry.cwe;
      const weak = entry.weakOnly ? ` (seen as hotspot/low: ${entry.ruleIds.join(", ")})` : "";
      lines.push(`- \`${entry.file}:${entry.line}\` ${cwe}: ${entry.note ?? ""}${weak}`);
    }
    lines.push("");
  }
  lines.push("## False positives");
  lines.push("");
  for (const project of result.projects) {
    if (project.falsePositives.length === 0) continue;
    lines.push(`### ${project.name}`);
    lines.push("");
    for (const fp of project.falsePositives) {
      lines.push(`- \`${fp.file}:${fp.line}\` ${fp.ruleId} (${fp.cwe ?? "no CWE"}, ${fp.confidence}) - ${fp.reason === "mustNotReport" ? "on a mustNotReport line" : "not annotated"}`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

/** Classes need this many annotations to be ranked; smaller ones are listed apart. */
const MIN_CLASS_SUPPORT = 3;

function weakestClasses(classes) {
  return classes.filter((item) => item.expected >= MIN_CLASS_SUPPORT).slice(0, 10);
}

function fmtPct(value) {
  return value === null ? "n/a" : `${value.toFixed(1)}%`;
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(CLI)) {
    console.error("benchmark: packages/cli/dist/index.js is missing; run `pnpm build` first");
    process.exit(2);
  }
  const names = options.project ? [options.project] : listProjects();
  if (names.length === 0) {
    console.error("benchmark: no projects in benchmarks/");
    process.exit(2);
  }
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-bench-"));
  const projects = [];
  const problems = [];
  try {
    for (const name of names) {
      const dir = path.join(BENCH, name);
      const codeDir = path.join(dir, "code");
      if (!fs.existsSync(path.join(dir, "expected.json")) || !fs.existsSync(codeDir)) {
        problems.push(`${name}: needs expected.json and code/`);
        continue;
      }
      const expected = JSON.parse(fs.readFileSync(path.join(dir, "expected.json"), "utf8"));
      for (const problem of validateExpected(expected, readLinesOf(codeDir))) problems.push(`${name}: ${problem}`);
      const scanned = scan(codeDir, options.engines, path.join(temp, name));
      const score = scoreProject(expected, scanned.findings, scanned.hotspots);
      projects.push({
        name,
        language: expected.language,
        score: summaryOf(score),
        missed: score.entries.filter((entry) => !entry.found),
        falsePositives: score.falsePositives,
        entries: score.entries,
      });
    }
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
  if (problems.length > 0) {
    console.error("benchmark: invalid annotations:");
    for (const problem of problems) console.error(`  ${problem}`);
    process.exit(2);
  }
  const fullScores = projects.map((project) => ({
    ...project.score,
    entries: project.entries,
  }));
  const rawTotal = totalScore(
    projects.map((project) => ({
      ...project.score,
      recall: null,
      precision: null,
    })),
  );
  const total = summaryOf(rawTotal);
  const classes = classScores(fullScores).map((item) => ({ ...item, recall: pct(item.recall) }));
  const result = {
    schemaVersion: 1,
    engines: options.engines,
    total,
    weakestClasses: weakestClasses(classes).map((item) => item.class),
    classes,
    projects: projects.map(({ entries: _entries, ...rest }) => rest),
  };

  if (options.json) console.log(JSON.stringify(result, null, 2));
  else {
    for (const project of result.projects) {
      const s = project.score;
      console.log(
        `${project.name.padEnd(28)} recall ${fmtPct(s.recall).padStart(6)} (${s.tp}/${s.expected})  precision ${fmtPct(s.precision).padStart(6)} (FP ${s.fp})`,
      );
    }
    console.log(`${"TOTAL".padEnd(28)} recall ${fmtPct(total.recall).padStart(6)} (${total.tp}/${total.expected})  precision ${fmtPct(total.precision).padStart(6)} (FP ${total.fp})`);
  }

  const suffix = options.engines === "builtin" ? "" : `.${options.engines.replace(/,/g, "+")}`;
  const resultsFile = path.join(BENCH, `results${suffix}.json`);
  if (options.update) {
    fs.writeFileSync(resultsFile, JSON.stringify(result, null, 2) + "\n");
    fs.writeFileSync(path.join(BENCH, `RESULTS${suffix}.md`), renderMarkdown(result) + "\n");
    console.log(`benchmark: wrote ${path.relative(ROOT, resultsFile)} and RESULTS${suffix}.md`);
  }
  if (options.check) {
    if (!fs.existsSync(resultsFile)) {
      console.error(`benchmark: ${path.relative(ROOT, resultsFile)} is missing; run with --update first`);
      process.exit(2);
    }
    const baseline = JSON.parse(fs.readFileSync(resultsFile, "utf8"));
    const toFraction = (summary) => ({ ...summary, recall: (summary.recall ?? 0) / 100, precision: (summary.precision ?? 0) / 100 });
    const verdict = compareWithBaseline(toFraction(baseline.total), toFraction(total), options.tolerance);
    for (const project of result.projects) {
      const before = baseline.projects?.find((item) => item.name === project.name)?.score;
      if (!before) {
        console.log(`benchmark: new project ${project.name} (not in the baseline)`);
        continue;
      }
      const after = project.score;
      if (before.recall !== after.recall || before.precision !== after.precision) {
        console.log(
          `benchmark: ${project.name}: recall ${fmtPct(before.recall)} -> ${fmtPct(after.recall)}, precision ${fmtPct(before.precision)} -> ${fmtPct(after.precision)}`,
        );
      }
    }
    for (const note of verdict.notes) console.log(`benchmark: ${note}`);
    if (verdict.notes.length > 0 && verdict.ok) {
      console.log("benchmark: the baseline is out of date; run `node scripts/benchmark.mjs --update` and commit benchmarks/results.json and RESULTS.md");
    }
    if (!verdict.ok) {
      for (const failure of verdict.failures) console.error(`benchmark: FAIL: ${failure}`);
      process.exit(1);
    }
    console.log("benchmark: OK (no drop above the tolerance)");
  }
}

main();
