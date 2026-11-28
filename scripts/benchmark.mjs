#!/usr/bin/env node
// Benchmark: scan every project in benchmarks/ and score the result against
// its expected.json (see benchmarks/README.md).
//
//   node scripts/benchmark.mjs             print the scores
//   node scripts/benchmark.mjs --update    also write benchmarks/RESULTS.md and results.json
//   node scripts/benchmark.mjs --check     compare with benchmarks/results.json (the CI gate);
//                                          exit 1 when a found entry is lost, a project finds
//                                          fewer, a mustNotReport line gets a new finding, or
//                                          overall recall or precision drops by more than 2 points
//   options: --engines <list>  engines for the scan (default builtin, the CI gate); any
//                              other set is written to results.<engines>.json / RESULTS.<engines>.md
//            --online          scan without --offline and also score the dependency advisories
//                              (expected.json "dependencies"); written to results[.<engines>].online.json
//            --project <name>  score one project only (no --update / --check)
//            --rules <dir>     scan with another rule directory (no --update; for testing the gate)
//            --json            print the full score as JSON
//            --tolerance <pp>  allowed overall drop for --check (default 2)
//
// The benchmark code is data: it is scanned, never run. Run `pnpm build` first.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  classScores,
  compareResults,
  pct,
  scoreDependencies,
  scoreProject,
  totalScore,
  validateExpected,
} from "./benchmark-score.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BENCH = path.join(ROOT, "benchmarks");
const CLI = path.join(ROOT, "packages", "cli", "dist", "index.js");
const PROJECT_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;

function fail(message) {
  console.error(`benchmark: ${message}`);
  process.exit(2);
}

function parseArgs(argv) {
  const options = {
    update: false,
    check: false,
    json: false,
    online: false,
    engines: "builtin",
    project: undefined,
    rules: undefined,
    tolerance: 2,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--update") options.update = true;
    else if (arg === "--check") options.check = true;
    else if (arg === "--json") options.json = true;
    else if (arg === "--online") options.online = true;
    else if (arg === "--engines") options.engines = argv[++i];
    else if (arg === "--project") options.project = argv[++i];
    else if (arg === "--rules") options.rules = argv[++i];
    else if (arg === "--tolerance") options.tolerance = Number(argv[++i]);
    else if (arg === "--help" || arg === "-h") {
      const header = fs.readFileSync(fileURLToPath(import.meta.url), "utf8").split("\n").slice(1, 20);
      console.log(header.map((line) => line.replace(/^\/\/ ?/, "")).join("\n"));
      process.exit(0);
    } else fail(`unknown argument ${arg}`);
  }
  if (!options.engines || !/^[a-z,-]+$/.test(options.engines)) fail("--engines needs a comma-separated list");
  if (!Number.isFinite(options.tolerance) || options.tolerance < 0) fail("--tolerance needs a non-negative number");
  if (options.project !== undefined) {
    if (options.update || options.check) fail("--project cannot be combined with --update or --check");
    if (!PROJECT_NAME.test(options.project) || !listProjects().includes(options.project)) {
      fail(`--project must name a directory of benchmarks/ (${listProjects().join(", ")})`);
    }
  }
  if (options.rules !== undefined) {
    if (options.update) fail("--rules cannot be combined with --update (the baseline uses the bundled rules)");
    if (!fs.existsSync(options.rules) || !fs.statSync(options.rules).isDirectory()) fail("--rules needs a directory");
    options.rules = path.resolve(options.rules);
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
    const full = path.resolve(codeDir, file);
    if (!full.startsWith(codeDir + path.sep) || !fs.existsSync(full)) return undefined;
    return fs.readFileSync(full, "utf8").split("\n");
  };
}

function scan(codeDir, options, outDir) {
  // --untrusted: inline code-audit:ignore comments, ignore files, baselines,
  // default exclusions and path-context lowering all stay off, so nothing in a
  // project can take a finding out of its own score.
  const args = [CLI, "scan", codeDir, "--untrusted", "--engines", options.engines, "--no-ignore-file", "--no-baseline"];
  if (!options.online) args.push("--offline");
  // --no-external keeps the default run to the built-in engines; an explicit
  // --engines list with an external tool needs it dropped.
  if (options.engines.split(",").every((engine) => engine === "builtin")) args.push("--no-external");
  if (options.rules) args.push("--rules", options.rules);
  args.push("--format", "json", "--lang", "en", "--out", outDir);
  // The bundled rules, whatever the caller's environment says.
  const env = { ...process.env, NO_COLOR: "1" };
  delete env.CODE_AUDIT_RULES_DIR;
  const result = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 300_000, env });
  if (result.error) throw result.error;
  const runs = fs.existsSync(outDir)
    ? fs.readdirSync(outDir).filter((name) => fs.existsSync(path.join(outDir, name, "findings.json")))
    : [];
  if (runs.length !== 1) {
    throw new Error(`scan of ${codeDir} produced no findings.json (exit ${result.status}):\n${result.stderr}${result.stdout}`);
  }
  const data = JSON.parse(fs.readFileSync(path.join(outDir, runs[0], "findings.json"), "utf8"));
  return { findings: data.findings ?? [], hotspots: data.hotspots ?? [] };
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

function fmtPct(value) {
  return value === null || value === undefined ? "n/a" : `${value.toFixed(1)}%`;
}

/** Classes need this many annotations to be ranked; smaller ones are listed apart. */
const MIN_CLASS_SUPPORT = 3;

function weakestClasses(classes) {
  return classes.filter((item) => item.expected >= MIN_CLASS_SUPPORT).slice(0, 10);
}

function renderMarkdown(result) {
  const lines = [];
  lines.push("# Benchmark results");
  lines.push("");
  lines.push("Generated by `node scripts/benchmark.mjs --update`; do not edit by hand (`--check` compares it with results.json).");
  lines.push(
    `Engines: \`${result.engines}\` (scan \`--untrusted ${result.online ? "" : "--offline "}--no-ignore-file\`). Definitions: [README.md](README.md#scoring).`,
  );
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
  if (result.dependencies) {
    const d = result.dependencies;
    lines.push(
      d.scored
        ? `Dependency advisories (online scan): ${d.tp} of ${d.expected} annotated packages reported, ${d.fp} unannotated.`
        : `Dependency advisories: ${d.expected} annotated packages, not scored (offline scan; see README.md).`,
    );
    lines.push("");
  }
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
    if (project.missed.length === 0) continue;
    lines.push(`### ${project.name}`);
    lines.push("");
    for (const entry of project.missed) {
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
      const where = fp.reason === "mustNotReport" ? "on a mustNotReport line" : "not annotated";
      lines.push(`- \`${fp.file}:${fp.line}\` ${fp.ruleId} (${fp.cwe ?? "no CWE"}, ${fp.confidence}) - ${where}`);
    }
    lines.push("");
  }
  return lines.join("\n") + "\n";
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(CLI)) fail("packages/cli/dist/index.js is missing; run `pnpm build` first");
  const names = options.project ? [options.project] : listProjects();
  if (names.length === 0) fail("no projects in benchmarks/");
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-bench-"));
  const projects = [];
  const problems = [];
  const fullScores = [];
  const dependencyScores = [];
  try {
    for (const name of names) {
      const dir = path.join(BENCH, name);
      const codeDir = path.join(dir, "code");
      if (!fs.existsSync(codeDir)) {
        problems.push(`${name}: needs expected.json and code/`);
        continue;
      }
      const expected = JSON.parse(fs.readFileSync(path.join(dir, "expected.json"), "utf8"));
      for (const problem of validateExpected(expected, readLinesOf(codeDir))) problems.push(`${name}: ${problem}`);
      const scanned = scan(codeDir, options, path.join(temp, name));
      const score = scoreProject(expected, scanned.findings, scanned.hotspots);
      fullScores.push(score);
      if (options.online) dependencyScores.push(scoreDependencies(expected, scanned.findings));
      else dependencyScores.push({ expected: (expected.dependencies ?? []).length });
      projects.push({
        name,
        language: expected.language,
        score: summaryOf(score),
        found: score.entries.filter((entry) => entry.found).map((entry) => entry.key),
        missed: score.entries.filter((entry) => !entry.found),
        falsePositives: score.falsePositives,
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
  const total = summaryOf(totalScore(fullScores));
  const classes = classScores(fullScores).map((item) => ({ ...item, recall: pct(item.recall) }));
  const depSum = (key) => dependencyScores.reduce((n, item) => n + (item[key] ?? 0), 0);
  const result = {
    schemaVersion: 2,
    engines: options.engines,
    online: options.online,
    total,
    dependencies: options.online
      ? { scored: true, expected: depSum("expected"), tp: depSum("tp"), fn: depSum("fn"), fp: depSum("fp") }
      : { scored: false, expected: depSum("expected") },
    weakestClasses: weakestClasses(classes).map((item) => item.class),
    classes,
    projects,
  };

  if (options.json) console.log(JSON.stringify(result, null, 2));
  else {
    for (const project of result.projects) {
      const s = project.score;
      console.log(
        `${project.name.padEnd(28)} recall ${fmtPct(s.recall).padStart(6)} (${s.tp}/${s.expected})  precision ${fmtPct(s.precision).padStart(6)} (FP ${s.fp})`,
      );
    }
    console.log(
      `${"TOTAL".padEnd(28)} recall ${fmtPct(total.recall).padStart(6)} (${total.tp}/${total.expected})  precision ${fmtPct(total.precision).padStart(6)} (FP ${total.fp})`,
    );
  }

  const suffix = `${options.engines === "builtin" ? "" : `.${options.engines.replace(/,/g, "+")}`}${options.online ? ".online" : ""}`;
  const resultsFile = path.join(BENCH, `results${suffix}.json`);
  const markdownFile = path.join(BENCH, `RESULTS${suffix}.md`);
  if (options.update) {
    fs.writeFileSync(resultsFile, JSON.stringify(result, null, 2) + "\n");
    fs.writeFileSync(markdownFile, renderMarkdown(result));
    console.log(`benchmark: wrote ${path.relative(ROOT, resultsFile)} and ${path.relative(ROOT, markdownFile)}`);
  }
  if (options.check) {
    if (!fs.existsSync(resultsFile)) fail(`${path.relative(ROOT, resultsFile)} is missing; run with --update first`);
    const baseline = JSON.parse(fs.readFileSync(resultsFile, "utf8"));
    if (baseline.schemaVersion !== 2) fail(`${path.relative(ROOT, resultsFile)} has an old format; run with --update`);
    const verdict = compareResults(baseline, result, options.tolerance);
    if (!fs.existsSync(markdownFile) || fs.readFileSync(markdownFile, "utf8") !== renderMarkdown(baseline)) {
      verdict.ok = false;
      verdict.failures.push(`${path.relative(ROOT, markdownFile)} does not match ${path.relative(ROOT, resultsFile)}; run with --update`);
    }
    for (const note of verdict.notes) console.log(`benchmark: ${note}`);
    if (!verdict.ok) {
      for (const failure of verdict.failures) console.error(`benchmark: FAIL: ${failure}`);
      console.error("benchmark: if the change is intended, run `node scripts/benchmark.mjs --update` and commit benchmarks/results.json and RESULTS.md with it");
      process.exit(1);
    }
    if (verdict.notes.length > 0) {
      console.log("benchmark: the baseline is out of date; run `node scripts/benchmark.mjs --update` and commit benchmarks/results.json and RESULTS.md");
    }
    console.log("benchmark: OK (no lost finding, no new finding on a safe line, no overall drop above the tolerance)");
  }
}

main();
