import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { REPO_ROOT } from "./helpers.js";
// Plain JavaScript modules of the agent benchmark (scripts/agent-benchmark.mjs).
import {
  AGENT_LINE_TOLERANCE,
  MISS_STAGES,
  classifyMisses,
  collectReports,
  countStages,
  extractAnswer,
  matchKind,
  normalizeFile,
  normalizeReports,
  scoreAgentRun,
  summarizeArm,
  wilson,
} from "../../../scripts/agent-benchmark-score.mjs";
import {
  READ_ONLY_TOOLS,
  buildInvocation,
  describeInvocation,
  mcpConfigOf,
  parseStream,
  unexpectedTools,
} from "../../../scripts/agent-benchmark-claude.mjs";

import * as codex from "../../../scripts/agent-benchmark-codex.mjs";
import { authFailed, hitUsageLimit, isolationProblems } from "../../../scripts/agent-benchmark-claude.mjs";

const SCRIPT = path.join(REPO_ROOT, "scripts", "agent-benchmark.mjs");
const CODEX_FIXTURE = path.join(REPO_ROOT, "packages", "core", "test", "recorded", "agent-benchmark-codex");
const NO_NETWORK = path.join(REPO_ROOT, "scripts", "agent-benchmark-nonet.mjs");
const FIXTURE = path.join(REPO_ROOT, "packages", "core", "test", "recorded", "agent-benchmark");

const expected = {
  findings: [
    { file: "a.js", line: 10, cwe: "CWE-89" },
    { file: "a.js", line: 30, cwe: "CWE-78", lines: [29, 30] },
    { file: "b.js", line: 5, cwe: ["CWE-22", "CWE-73"] },
    { file: "b.js", line: 40, cwe: "CWE-798" },
  ],
  mustNotReport: [{ file: "a.js", line: 20, reason: "parameterized query" }],
};
const report = (file: string, line: number, cwe: string | string[]) => ({ file, line, cwes: [cwe].flat() });

describe("agent benchmark: matcher", () => {
  it("matches the same file and CWE family inside the lines or within the tolerance", () => {
    const [sql, shell] = expected.findings;
    expect(AGENT_LINE_TOLERANCE).toBe(5);
    expect(matchKind(report("a.js", 10, "CWE-89"), sql)).toBe("exact");
    expect(matchKind(report("a.js", 10, "CWE-564"), sql)).toBe("exact"); // same family
    expect(matchKind(report("a.js", 15, "CWE-89"), sql)).toBe("near");
    expect(matchKind(report("a.js", 5, "CWE-89"), sql)).toBe("near");
    expect(matchKind(report("a.js", 16, "CWE-89"), sql)).toBeUndefined();
    expect(matchKind(report("a.js", 4, "CWE-89"), sql)).toBeUndefined();
    expect(matchKind(report("a.js", 10, "CWE-79"), sql)).toBeUndefined(); // other family
    expect(matchKind(report("b.js", 10, "CWE-89"), sql)).toBeUndefined(); // other file
    expect(matchKind(report("a.js", 10, []), sql)).toBeUndefined(); // no CWE
    // The tolerance is counted from the ends of the accepted lines.
    expect(matchKind(report("a.js", 29, "CWE-77"), shell)).toBe("exact");
    expect(matchKind(report("a.js", 24, "CWE-78"), shell)).toBe("near");
    expect(matchKind(report("a.js", 35, "CWE-78"), shell)).toBe("near");
    expect(matchKind(report("a.js", 36, "CWE-78"), shell)).toBeUndefined();
    expect(matchKind(report("a.js", 12, "CWE-89"), sql, 0)).toBeUndefined();
  });

  it("normalizes paths and drops what leaves the project", () => {
    expect(normalizeFile("./src/a.js")).toBe("src/a.js");
    expect(normalizeFile("src\\a.js")).toBe("src/a.js");
    expect(normalizeFile("/tmp/work/src/a.js", ["/tmp/work"])).toBe("src/a.js");
    expect(normalizeFile("/tmp/work/src/a.js", ["/tmp/work/"])).toBe("src/a.js");
    expect(normalizeFile("/etc/passwd", ["/tmp/work"])).toBeUndefined();
    expect(normalizeFile("../a.js")).toBeUndefined();
    expect(normalizeFile("")).toBeUndefined();
    expect(normalizeFile(undefined)).toBeUndefined();
    const { reports, invalid } = normalizeReports([
      { file: "a.js", line: 3, cwe: "cwe-89" },
      { file: "a.js", startLine: 4, cwe: ["CWE-22", "89", "nonsense"] },
      { path: "a.js", start_line: 5 },
      { file: "a.js", line: 0, cwe: "CWE-89" },
      { file: "a.js", line: "x" },
      { line: 3 },
      null,
    ]);
    expect(reports).toEqual([
      { file: "a.js", line: 3, cwes: ["CWE-89"] },
      { file: "a.js", line: 4, cwes: ["CWE-22", "CWE-89"] },
      { file: "a.js", line: 5, cwes: [] },
    ]);
    expect(invalid).toHaveLength(4);
  });
});

describe("agent benchmark: score of a run", () => {
  it("counts hits, safe lines and unverified reports, and gives precision as bounds", () => {
    const score = scoreAgentRun(expected, [
      report("a.js", 10, "CWE-89"), // exact
      report("a.js", 10, "CWE-564"), // duplicate of the same family: counted once
      report("a.js", 33, "CWE-77"), // near
      report("a.js", 20, "CWE-89"), // safe line: a false positive
      report("c.js", 1, "CWE-200"), // outside the answers: unverified
      report("b.js", 5, "CWE-79"), // wrong type: unverified
    ]);
    expect(score.expected).toBe(4);
    expect(score.tp).toBe(2);
    expect(score.fn).toBe(2);
    expect(score.reports).toBe(5);
    expect(score.matchedReports).toBe(2);
    expect(score.nearMatches).toBe(1);
    expect(score.falsePositives.map((item) => `${item.file}:${item.line}`)).toEqual(["a.js:20"]);
    expect(score.unverified.map((item) => `${item.file}:${item.line}`)).toEqual(["b.js:5", "c.js:1"]);
    expect(score.recall).toBeCloseTo(0.5);
    expect(score.precisionLower).toBeCloseTo(2 / 5);
    expect(score.precisionUpper).toBeCloseTo(4 / 5);
    expect(score.entries.map((entry) => entry.match)).toEqual(["exact", "near", undefined, undefined]);
  });

  it("prefers an exact answer, then the safe line, then a near answer", () => {
    const tight = {
      findings: [{ file: "a.js", line: 18, cwe: "CWE-89" }, { file: "a.js", line: 22, cwe: "CWE-89", lines: [20, 22] }],
      mustNotReport: [{ file: "a.js", line: 19, reason: "bound parameter" }],
    };
    // Line 19 is a safe line although it is within 5 lines of two answers.
    const onSafe = scoreAgentRun(tight, [report("a.js", 19, "CWE-89")]);
    expect(onSafe.tp).toBe(0);
    expect(onSafe.falsePositives).toHaveLength(1);
    // Line 17 is near the first answer only.
    const near = scoreAgentRun(tight, [report("a.js", 17, "CWE-89")]);
    expect(near.entries.map((entry) => entry.found)).toEqual([true, false]);
    // A report answers one entry: the nearest.
    const one = scoreAgentRun(tight, [report("a.js", 21, "CWE-89")]);
    expect(one.entries.map((entry) => entry.found)).toEqual([false, true]);
    expect(one.matchedReports).toBe(1);
  });

  it("has no ratios without trials", () => {
    const empty = scoreAgentRun({ findings: [], mustNotReport: [] }, []);
    expect(empty.recall).toBeNull();
    expect(empty.precisionLower).toBeNull();
    expect(empty.precisionUpper).toBeNull();
  });
});

describe("agent benchmark: intervals and summary", () => {
  it("computes the Wilson 95% interval", () => {
    expect(wilson(0, 0)).toBeNull();
    const none = wilson(0, 10)!;
    expect(none.low).toBe(0);
    expect(none.high).toBeCloseTo(0.2775, 3);
    const half = wilson(5, 10)!;
    expect(half.low).toBeCloseTo(0.2366, 3);
    expect(half.high).toBeCloseTo(0.7634, 3);
    const all = wilson(10, 10)!;
    expect(all.low).toBeCloseTo(0.7225, 3);
    expect(all.high).toBe(1);
    // The rule-only benchmark: 124 of 243.
    const rules = wilson(124, 243)!;
    expect(rules.low).toBeCloseTo(0.4478, 3);
    expect(rules.high).toBeCloseTo(0.5724, 3);
    // More trials, narrower interval.
    expect(wilson(50, 100)!.high - wilson(50, 100)!.low).toBeLessThan(half.high - half.low);
  });

  it("gives mean, min and max over the repetitions and pools the trials", () => {
    const run = (project: string, repeat: number, reports: ReturnType<typeof report>[], costUsd?: number) => ({
      project,
      repeat,
      costUsd,
      score: scoreAgentRun(expected, reports),
    });
    const summary = summarizeArm([
      run("p", 1, [report("a.js", 10, "CWE-89")], 0.5),
      run("p", 2, [report("a.js", 10, "CWE-89"), report("b.js", 5, "CWE-22"), report("z.js", 1, "CWE-79")], 0.25),
      run("p", 3, [], 0.25),
    ]);
    expect(summary.repeats).toBe(3);
    expect(summary.comparable).toBe(true);
    expect(summary.recall.mean).toBeCloseTo((0.25 + 0.5 + 0) / 3);
    expect(summary.recall.min).toBe(0);
    expect(summary.recall.max).toBe(0.5);
    expect(summary.recall.tp).toBe(3);
    expect(summary.recall.trials).toBe(12);
    expect(summary.recall.wilson).toEqual(wilson(3, 12));
    // Run 3 reported nothing: it has no precision and is left out of the mean.
    expect(summary.precisionLower.mean).toBeCloseTo((1 + 2 / 3) / 2);
    expect(summary.precisionUpper.mean).toBe(1);
    expect(summary.unverified).toBe(1);
    expect(summary.costUsd).toEqual({ total: 1, mean: 1 / 3, min: 0.25, max: 0.5 });
    expect(summary.foundAlways).toBe(0);
    expect(summary.foundSometimes).toBe(2);
    expect(summary.foundNever).toBe(2);
    expect(summary.entries.find((entry) => entry.line === 10)).toMatchObject({ found: 2, runs: 3 });
  });

  it("sums the projects of one repetition and flags repetitions that differ", () => {
    const score = scoreAgentRun(expected, [report("a.js", 10, "CWE-89")]);
    const both = summarizeArm([
      { project: "p", repeat: 1, score },
      { project: "q", repeat: 1, score },
    ]);
    expect(both.repeats).toBe(1);
    expect(both.recall.trials).toBe(8);
    expect(both.recall.mean).toBeCloseTo(0.25);
    expect(both.costUsd).toBeNull();
    const uneven = summarizeArm([
      { project: "p", repeat: 1, score },
      { project: "q", repeat: 1, score },
      { project: "p", repeat: 2, score },
    ]);
    expect(uneven.comparable).toBe(false);
  });
});

describe("agent benchmark: where a miss was lost", () => {
  const stageOf = (reports: ReturnType<typeof report>[], trace: object) => {
    const score = scoreAgentRun(expected, reports);
    return Object.fromEntries(classifyMisses(score, trace).map((miss) => [`${miss.file}:${miss.line}`, miss.stage]));
  };

  it("has the five stages of the plan, in order", () => {
    expect(MISS_STAGES.map((stage) => stage.id)).toEqual(["not_listed", "listed_not_read", "read_no_conclusion", "dismissed", "misreported"]);
  });

  it("classifies by the latest stage the run reached", () => {
    expect(stageOf([], {})).toEqual({ "a.js:10": "not_listed", "a.js:30": "not_listed", "b.js:5": "not_listed", "b.js:40": "not_listed" });
    const stages = stageOf(
      [report("b.js", 6, "CWE-79")],
      {
        listed: [{ file: "a.js" }, { file: "b.js", line: 40 }],
        reads: [{ file: "a.js", from: 1, to: 12 }, { file: "b.js", from: 1, to: 50 }],
        dismissed: [{ file: "b.js", line: 43, cwes: [] }],
      },
    );
    expect(stages).toEqual({
      "a.js:10": "read_no_conclusion", // lines 1-12 were read
      "a.js:30": "listed_not_read", // the file was listed and partly read, not these lines
      "b.js:5": "misreported", // right line, wrong type
      "b.js:40": "dismissed",
    });
  });

  it("needs the read to cover the lines of the answer", () => {
    const at = (from: number, to: number) => stageOf([], { reads: [{ file: "a.js", from, to }] })["a.js:30"];
    expect(at(1, 28)).toBe("listed_not_read");
    expect(at(31, 60)).toBe("listed_not_read");
    expect(at(30, 30)).toBe("read_no_conclusion");
    expect(at(1, 29)).toBe("read_no_conclusion"); // accepted lines are 29-30
  });

  it("charges a report at the wrong place to the nearest missed answer of its weakness", () => {
    const two = {
      findings: [{ file: "a.js", line: 10, cwe: "CWE-89" }, { file: "a.js", line: 80, cwe: "CWE-89" }],
      mustNotReport: [],
    };
    const score = scoreAgentRun(two, [report("a.js", 60, "CWE-89")]);
    const misses = classifyMisses(score, { reads: [{ file: "a.js", from: 1, to: 100 }] });
    expect(misses.map((miss) => miss.stage)).toEqual(["read_no_conclusion", "misreported"]);
    expect(misses[1].detail).toBe("wrong place: reported at line 60");
    // A dismissal elsewhere in the file says nothing about this answer.
    const far = classifyMisses(scoreAgentRun(two, []), { dismissed: [{ file: "a.js", line: 40, cwes: [] }] });
    expect(far.map((miss) => miss.stage)).toEqual(["not_listed", "not_listed"]);
    expect(countStages(misses).map((stage) => stage.count)).toEqual([0, 0, 1, 0, 1]);
  });
});

describe("agent benchmark: the agent's answer", () => {
  it("takes the last json block with a findings array", () => {
    const text = 'First try:\n```json\n{"findings": [{"file": "old.js", "line": 1}]}\n```\nFinal:\n```json\n{"findings": [{"file": "a.js", "line": 2, "cwe": "CWE-89"}], "dismissed": [{"file": "b.js", "line": 3}]}\n```\n';
    const answer = extractAnswer(text);
    expect(answer.ok).toBe(true);
    expect(answer.findings).toEqual([{ file: "a.js", line: 2, cwe: "CWE-89" }]);
    expect(answer.dismissed).toEqual([{ file: "b.js", line: 3 }]);
  });

  it("reads an unfenced object and survives braces in strings", () => {
    const answer = extractAnswer('Result: {"findings": [{"file": "a.js", "line": 2, "title": "uses \\"}\\" and {"}], "note": "x"} done');
    expect(answer.ok).toBe(true);
    expect(answer.findings).toHaveLength(1);
    expect(answer.dismissed).toEqual([]);
  });

  it("reports no answer for text without one", () => {
    for (const text of ["", "no json here", "```json\n{broken\n```", '{"other": 1}', undefined]) {
      expect(extractAnswer(text as string)).toEqual({ ok: false, findings: [], dismissed: [] });
    }
  });

  it("merges the scan of an MCP run with the answer and the last verdicts", () => {
    const record = (id: string, kind: string, confidence: string, line: number, extra = {}) => ({
      id, fingerprint: `fp-${id}`, kind, confidence, status: "candidate", category: "sast", file: "a.js", startLine: line, cwe: "CWE-89", ruleId: "r", ...extra,
    });
    const collected = collectReports({
      answer: { findings: [{ file: "/w/b.js", line: 7, cwe: "CWE-22" }], dismissed: [{ file: "b.js", line: 9, reason: "checked" }] },
      auditFindings: {
        findings: [
          record("F1", "finding", "high", 1),
          record("F2", "finding", "high", 2), // dismissed
          record("F3", "finding", "low", 3), // below the default report
          record("F4", "finding", "low", 4), // low, but confirmed by the agent
          record("F5", "finding", "high", 5, { category: "sca" }), // dependency advisory
          record("F6", "finding", "high", 6), // dismissed, then confirmed again
        ],
        hotspots: [record("H1", "hotspot", "low", 11), record("H2", "hotspot", "low", 12)],
      },
      trace: {
        verdicts: [
          { finding: "F2", status: "false_positive" },
          { finding: "fp-F4", status: "likely" }, // by fingerprint
          { finding: "F6", status: "false_positive" },
          { finding: "F6", status: "confirmed" },
          { finding: "H1", status: "confirmed" },
          { finding: "H2", status: "needs_review" },
        ],
      },
      roots: ["/w"],
    });
    expect(collected.reports.map((item) => `${item.file}:${item.line}:${item.source}`)).toEqual([
      "b.js:7:answer", "a.js:1:scan", "a.js:4:scan", "a.js:6:scan", "a.js:11:scan",
    ]);
    expect(collected.dismissed.map((item) => `${item.file}:${item.line}:${item.source}`)).toEqual(["b.js:9:answer", "a.js:2:verdict"]);
  });
});

describe("agent benchmark: Claude Code adapter", () => {
  const run = {
    workdir: "/tmp/w",
    prompt: "Audit this.",
    mcpConfig: "/tmp/mcp.json",
    mcp: false,
    model: "some-model",
    maxBudgetUsd: 1.5,
    configDir: "/tmp/config",
    homeDir: "/tmp/home",
    env: { PATH: "/usr/bin", HOME: "/Users/someone", ANTHROPIC_API_KEY: "secret-value", GITHUB_TOKEN: "other-secret", AWS_SECRET_ACCESS_KEY: "x" },
  };
  const flag = (args: string[], name: string) => args[args.indexOf(name) + 1];

  it("starts the CLI headless, read-only, with nothing of the user's configuration", () => {
    const invocation = buildInvocation(run);
    expect(invocation.command).toBe("claude");
    expect(invocation.cwd).toBe("/tmp/w");
    const { args } = invocation;
    for (const name of ["-p", "--verbose", "--restricted", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"]) {
      expect(args).toContain(name);
    }
    expect(flag(args, "--output-format")).toBe("stream-json");
    expect(flag(args, "--tools")).toBe("Read,Grep,Glob");
    expect(flag(args, "--mcp-config")).toBe("/tmp/mcp.json");
    expect(flag(args, "--permission-mode")).toBe("dontAsk");
    expect(flag(args, "--permission-prompts")).toBe("none");
    expect(flag(args, "--max-budget-usd")).toBe("1.5");
    expect(flag(args, "--model")).toBe("some-model");
    expect(args.at(-1)).toBe("Audit this.");
    expect(args).not.toContain("--allowedTools");
    expect(args).not.toContain("--dangerously-skip-permissions");
    expect(READ_ONLY_TOOLS).toEqual(["Read", "Grep", "Glob"]);
    // The environment is built from nothing.
    expect(invocation.env.HOME).toBe("/tmp/home");
    expect(invocation.env.CLAUDE_CONFIG_DIR).toBe("/tmp/config");
    expect(invocation.env.ANTHROPIC_API_KEY).toBe("secret-value");
    expect(invocation.env.GITHUB_TOKEN).toBeUndefined();
    expect(invocation.env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(invocation.credential).toBe("ANTHROPIC_API_KEY");
    // What is printed and stored names the variables and never their values.
    const shown = JSON.stringify(describeInvocation(invocation));
    expect(shown).not.toContain("secret-value");
    expect(shown).toContain("ANTHROPIC_API_KEY");
  });

  it("allows the code-audit tools of an MCP arm and hides those of later steps", () => {
    const { args } = buildInvocation({ ...run, mcp: true, hideTools: ["audit_guide"], systemAppend: "skill text" });
    expect(flag(args, "--allowedTools")).toBe("mcp__code-audit__*");
    expect(flag(args, "--disallowedTools")).toBe("mcp__code-audit__audit_guide");
    expect(flag(args, "--append-system-prompt")).toBe("skill text");
    // The list flags are closed by another flag; the prompt stays last.
    expect(args[args.indexOf("--disallowedTools") + 2]).toBe("--output-format");
    expect(args.at(-1)).toBe("Audit this.");
    const config = mcpConfigOf({ mcp: true, serverBin: "/r/bin.js", noNetworkPreload: "/r/nonet.mjs", workdir: "/tmp/w", nodePath: "/usr/bin/node" });
    expect(config.mcpServers["code-audit"].args).toEqual(["--import", "/r/nonet.mjs", "/r/bin.js", "--base", "/tmp/w"]);
    expect(mcpConfigOf({ mcp: false })).toEqual({ mcpServers: {} });
  });

  it("uses the user's login only when asked to", () => {
    const login = buildInvocation({ ...run, auth: "login" });
    expect(login.env.HOME).toBe("/Users/someone");
    expect(login.env.CLAUDE_CONFIG_DIR).toBeUndefined();
    expect(login.env.ANTHROPIC_API_KEY).toBeUndefined();
    expect(login.credential).toBe("login");
    expect(buildInvocation({ ...run, env: { PATH: "/usr/bin" } }).credential).toBeUndefined();
  });

  it("reads the recorded stream of a run as a trace", () => {
    const text = fs.readFileSync(path.join(FIXTURE, "A1", "sample-shop", "run-1", "stream.jsonl"), "utf8");
    const parsed = parseStream(text);
    expect(parsed.init).toMatchObject({ tools: ["Glob", "Grep", "Read"], mcpServers: [], cwd: "/tmp/agent-bench/work" });
    expect(parsed.result).toMatchObject({ costUsd: 0.41, isError: false, subtype: "success" });
    expect(parsed.calls.map((call) => `${call.name}:${call.ok}`)).toEqual(["Glob:true", "Grep:true", "Read:true", "Read:true", "Read:true", "Bash:false", "Read:false"]);
    expect(parsed.trace.listed).toEqual([
      { file: "a.js" }, { file: "b.js" }, { file: "c.js" }, { file: "d.js" },
      { file: "a.js", line: 10 }, { file: "a.js", line: 20 },
    ]);
    expect(parsed.trace.reads).toEqual([
      { file: "a.js", from: 10, to: 10 }, // a search hit shows its line
      { file: "a.js", from: 20, to: 20 },
      { file: "a.js", from: 1, to: 60 }, // the structured result of Read
      { file: "b.js", from: 1, to: 50 }, // the numbered lines of the text
      { file: "c.js", from: 1, to: 30 },
    ]);
    expect(extractAnswer(parsed.answerText).findings).toHaveLength(7);
    expect(unexpectedTools(parsed.init, { mcp: false })).toEqual([]);
  });

  it("reads the code-audit tool calls of an MCP run", () => {
    const text = fs.readFileSync(path.join(FIXTURE, "A2", "sample-shop", "run-1", "stream.jsonl"), "utf8");
    const { init, trace } = parseStream(text);
    expect(trace.starts).toEqual([{ offline: true }]);
    expect(trace.listed).toEqual([{ file: "a.js", line: 10 }, { file: "a.js", line: 20 }, { file: "b.js", line: 40 }]);
    expect(trace.reads).toEqual([{ file: "b.js", from: 35, to: 45 }]);
    // The refused verdict is not a verdict.
    expect(trace.verdicts).toEqual([
      { finding: "AUD-2026-0002", status: "false_positive" },
      { finding: "HOT-2026-0001", status: "confirmed" },
    ]);
    expect(trace.added).toEqual([{ file: "c.js", line: 12, cwe: "CWE-918", id: "AUD-2026-0003" }]);
    expect(unexpectedTools(init, { mcp: true })).toEqual([]);
    expect(unexpectedTools(init, { mcp: false })).toHaveLength(8);
    expect(unexpectedTools({ tools: ["Read", "Bash", "WebFetch", "mcp__other__x"] }, { mcp: true })).toEqual(["Bash", "WebFetch", "mcp__other__x"]);
  });

  it("survives a stream that was cut off or is not JSON", () => {
    const parsed = parseStream('not json\n{"type":"assistant","message":{"content":[{"type":"text","text":"partial"}]}}\n{"type":"assi');
    expect(parsed.init).toBeUndefined();
    expect(parsed.result).toBeUndefined();
    expect(parsed.answerText).toBe("partial");
    // Read without numbered lines or a structured result: the range of the call.
    const read = parseStream(
      [
        { type: "system", subtype: "init", cwd: "/w", tools: [] },
        { type: "assistant", message: { content: [{ type: "tool_use", id: "t1", name: "Read", input: { file_path: "/w/a.js", offset: 5, limit: 10 } }, { type: "tool_use", id: "t2", name: "Grep", input: { pattern: "x", path: "/w/b.js", output_mode: "content" } }] } },
        { type: "user", message: { content: [{ type: "tool_result", tool_use_id: "t1", content: "plain text" }, { type: "tool_result", tool_use_id: "t2", content: "7:const x = 1\n8-next" }] } },
      ].map((event) => JSON.stringify(event)).join("\n"),
    );
    expect(read.trace.reads).toEqual([{ file: "a.js", from: 5, to: 14 }, { file: "b.js", from: 7, to: 7 }, { file: "b.js", from: 8, to: 8 }]);
  });
});

describe("agent benchmark: limits that replace a cost cap", () => {
  it("names the isolation problems of a Claude Code session", () => {
    const init = (tools: string[], servers: { name: string; status: string }[]) => ({ init: { tools, mcpServers: servers } });
    expect(isolationProblems(init(["Read", "Grep", "Glob"], []), { mcp: false })).toEqual([]);
    expect(isolationProblems(init(["Read"], [{ name: "code-audit", status: "connected" }]), { mcp: true })).toEqual([]);
    expect(isolationProblems(init(["Read", "Bash"], []), { mcp: false })[0]).toContain("Bash");
    expect(isolationProblems(init(["Read"], [{ name: "gmail", status: "connected" }]), { mcp: false })[0]).toContain("other MCP servers: gmail");
    expect(isolationProblems(init(["Read"], [{ name: "code-audit", status: "failed" }]), { mcp: true })[0]).toContain("not connected");
  });

  it("recognizes a run that the usage limit ended", () => {
    expect(hitUsageLimit({ result: { isError: true, errorText: "Claude usage limit reached. Your limit will reset at 3pm." } })).toBe(true);
    expect(hitUsageLimit({ result: { isError: true, apiStatus: 429 } })).toBe(true);
    expect(hitUsageLimit({ result: { isError: true, errorText: "the model is overloaded" } })).toBe(false);
    expect(hitUsageLimit({ result: { isError: false, errorText: "usage limit" } })).toBe(false);
    expect(hitUsageLimit({})).toBe(false);
    expect(codex.hitUsageLimit({ errors: ["You've hit your usage limit. Try again later."] })).toBe(true);
    expect(codex.hitUsageLimit({ errors: ["Model metadata for `x` not found."] })).toBe(false);
  });

  it("takes a refused login for no measurement", () => {
    expect(authFailed({ result: { isError: true, apiStatus: 401, errorText: "Failed to authenticate. API Error: 401 OAuth access token has expired." } })).toBe(true);
    expect(authFailed({ result: { isError: true, errorText: "the model is overloaded" } })).toBe(false);
    expect(authFailed({ result: { isError: false } })).toBe(false);
    expect(codex.authFailed({ errors: ["unexpected status 401 Unauthorized"] })).toBe(true);
    expect(codex.authFailed({ errors: ["You've hit your usage limit."] })).toBe(false);
  });

  it("stops a run at the tool-call cap and at the time limit", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), ".tmp-test-agent-bench-"));
    try {
      const files = { streamFile: path.join(dir, "out"), stderrFile: path.join(dir, "err") };
      const chatty = { command: process.execPath, args: ["-e", 'setInterval(() => console.log(JSON.stringify({ type: "tool_use" })), 20)'], env: {}, cwd: dir };
      const capped = await codex.execute(chatty, { ...files, timeoutMs: 20_000, maxToolCalls: 3, toolCallMarker: '"type":"tool_use"' });
      expect(capped.toolCallLimit).toBe(true);
      expect(capped.timedOut).toBe(false);
      expect(fs.readFileSync(files.streamFile, "utf8").split("\n").length).toBeGreaterThan(3);
      const silent = { command: process.execPath, args: ["-e", "setInterval(() => {}, 1000)"], env: {}, cwd: dir };
      const late = await codex.execute(silent, { ...files, timeoutMs: 300, maxToolCalls: 3, toolCallMarker: "x" });
      expect(late.timedOut).toBe(true);
      expect(late.toolCallLimit).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("agent benchmark: Codex adapter", () => {
  const run = {
    workdir: "/tmp/w",
    prompt: "Audit this.",
    mcp: false,
    model: "some-model",
    homeDir: "/tmp/home",
    env: { PATH: "/usr/bin", HOME: "/Users/someone", OPENAI_API_KEY: "secret-value", GITHUB_TOKEN: "other-secret" },
  };
  const values = (args: string[], name: string) => args.flatMap((arg, index) => (arg === name ? [args[index + 1]] : []));

  it("starts codex exec sandboxed to reading the working directory, without the user's configuration", () => {
    const invocation = codex.buildInvocation(run);
    const { args } = invocation;
    expect(invocation.command).toBe(codex.DEFAULT_COMMAND);
    expect(args[0]).toBe("exec");
    for (const name of ["--ephemeral", "--skip-git-repo-check", "--ignore-user-config", "--ignore-rules", "--json", "--no-subagents", "--no-read-memories"]) {
      expect(args).toContain(name);
    }
    expect(values(args, "-C")).toEqual(["/tmp/w"]);
    expect(values(args, "-m")).toEqual(["some-model"]);
    expect(values(args, "--web-search")).toEqual(["disabled"]);
    expect(values(args, "--effort")).toEqual(["high"]);
    const config = values(args, "-c");
    expect(config).toContain('approval_policy="never"');
    expect(config).toContain('default_permissions="bench"');
    expect(config).toContain('permissions.bench.filesystem={":minimal"="read","/tmp/w"="read"}');
    expect(config.some((value) => value.startsWith("mcp_servers."))).toBe(false);
    expect(values(args, "--disable")).toEqual(["apps", "plugins", "browser_use", "computer_use", "image_generation", "hooks", "goals"]);
    for (const never of ["--dangerously-bypass-approvals-and-sandbox", "--trust", "danger-full-access", "workspace-write"]) expect(args).not.toContain(never);
    expect(args.at(-1)).toBe("Audit this.");
    // The login lives in the Codex directory; nothing else of the caller's environment is passed.
    expect(invocation.env).toEqual({ PATH: "/usr/bin", HOME: "/tmp/home", NO_COLOR: "1", CODEX_HOME: "/Users/someone/.codex" });
  });

  it("adds the code-audit server on the command line and puts the skill in front of the task", () => {
    const mcpServer = codex.mcpConfigOf({ mcp: true, serverBin: "/r/bin.js", noNetworkPreload: "/r/nonet.mjs", workdir: "/tmp/w", nodePath: "/usr/bin/node" });
    const { args } = codex.buildInvocation({ ...run, mcp: true, mcpServer, hideTools: ["audit_guide"], systemAppend: "skill text" });
    const config = values(args, "-c");
    expect(config).toContain('mcp_servers.code-audit.command="/usr/bin/node"');
    expect(config).toContain('mcp_servers.code-audit.args=["--import","/r/nonet.mjs","/r/bin.js","--base","/tmp/w"]');
    expect(config).toContain('mcp_servers.code-audit.default_tools_approval_mode="approve"');
    expect(config).toContain('mcp_servers.code-audit.disabled_tools=["audit_guide"]');
    expect(args.at(-1)).toBe("skill text\n\n---\n\nAudit this.");
    expect(codex.mcpConfigOf({ mcp: false })).toBeUndefined();
  });

  it("reads which lines a shell command printed", () => {
    expect(codex.innerScript("/bin/zsh -lc 'sed -n \"15,26p\" src/lib/db.js'")).toBe('sed -n "15,26p" src/lib/db.js');
    expect(codex.innerScript('/bin/zsh -lc "rg -n \\"a b\\" src"')).toBe('rg -n "a b" src');
    expect(codex.shellWords("a 'b c' \"d\\\"e\" f\\ g ''")).toEqual(["a", "b c", 'd"e', "f g", ""]);
    const reads = (script: string) => codex.readsOfScript(script).map((read: { file: string; from: number; to: number }) => `${read.file}:${read.from}-${read.to > 1e8 ? "end" : read.to}`);
    expect(reads("cat a.js b.js")).toEqual(["a.js:1-end", "b.js:1-end"]);
    expect(reads("nl -ba src/a.js")).toEqual(["src/a.js:1-end"]);
    expect(reads("sed -n '10,40p' a.js")).toEqual(["a.js:10-40"]);
    expect(reads("sed -n '7p;20,30p' a.js")).toEqual(["a.js:7-7", "a.js:20-30"]);
    expect(reads("nl -ba a.js | sed -n '5,9p'")).toEqual(["a.js:5-9"]);
    expect(reads("head -n 50 a.js")).toEqual(["a.js:1-50"]);
    expect(reads("cat a.js | head -20")).toEqual(["a.js:1-20"]);
    expect(reads("cat a.js && sed -n '1,3p' b.js; echo done")).toEqual(["a.js:1-end", "b.js:1-3"]);
    // What was shown is not known: nothing is claimed.
    expect(reads("cat a.js | grep query")).toEqual([]);
    expect(reads("awk 'NR<30' a.js")).toEqual([]);
    expect(reads("sed 's/a/b/' a.js")).toEqual([]);
    expect(reads("echo 'cat a.js; rm -rf /'")).toEqual([]);
  });

  it("reads the recorded stream of a shell run as a trace", () => {
    const text = fs.readFileSync(path.join(CODEX_FIXTURE, "A1", "sample-shop", "run-1", "stream.jsonl"), "utf8");
    const parsed = codex.parseStream(text, { roots: ["/tmp/agent-bench/work"] });
    expect(parsed.init).toBeDefined();
    expect(parsed.result).toMatchObject({ isError: false, costUsd: null });
    expect(parsed.used).toEqual(["shell"]);
    expect(parsed.calls.map((call: { ok: boolean }) => call.ok)).toEqual([true, true, true, true, true, false]);
    expect(parsed.trace.listed).toEqual([
      { file: "a.js" }, { file: "b.js" }, { file: "c.js" }, { file: "d.js" },
      { file: "a.js", line: 10 }, { file: "a.js", line: 20 },
    ]);
    expect(parsed.trace.reads).toEqual([
      { file: "a.js", from: 10, to: 10 },
      { file: "a.js", from: 20, to: 20 },
      { file: "a.js", from: 1, to: 1_000_000_000 },
      { file: "b.js", from: 1, to: 20 },
    ]);
    expect(parsed.unparsed).toBe(2); // awk and the refused touch
    expect(codex.isolationProblems(parsed, { mcp: false, forbiddenPaths: ["/repo"] })).toEqual([]);
    expect(codex.isolationProblems({ used: ["shell"], commands: ["ls /repo/benchmarks"] }, { mcp: false, forbiddenPaths: ["/repo"] })[0]).toContain("a path outside the run");
    expect(codex.isolationProblems({ used: ["shell", "web_search", "mcp:code-audit"], commands: [] }, { mcp: false })[0]).toContain("web_search, mcp:code-audit");
    expect(codex.parseStream("garbage\n{\"type\":\"item.completed\"").init).toBeUndefined();
  });

  it("takes the script wrapper of Codex for what it is, and judges the calls inside it", () => {
    const line = (item: Record<string, unknown>) => JSON.stringify({ type: "item.completed", item });
    const stream = [
      JSON.stringify({ type: "thread.started", thread_id: "t" }),
      JSON.stringify({ type: "item.started", item: { id: "i1", type: "tool_call", tool: "exec" } }),
      JSON.stringify({ type: "item.started", item: { id: "i2", type: "command_execution", command: "/bin/zsh -lc 'cat a.js'", status: "in_progress" } }),
      line({ id: "i2", type: "command_execution", command: "/bin/zsh -lc 'cat a.js'", aggregated_output: "x", exit_code: 0, status: "completed" }),
      line({ id: "i1", type: "tool_call", tool: "exec" }),
      line({ id: "i3", type: "tool_call", tool: "wait" }),
    ];
    const parsed = codex.parseStream(stream.join("\n"), { roots: ["/work"] });
    expect(parsed.used).toEqual(["shell"]);
    expect(parsed.wrappers).toBe(2);
    expect(codex.isolationProblems(parsed, { mcp: false })).toEqual([]);
    // Only the command counts towards the limit of tool calls, not its wrapper.
    expect(stream.join("\n").split(codex.TOOL_CALL_MARKER).length - 1).toBe(1);
    const other = codex.parseStream([stream[0], line({ id: "i9", type: "tool_call", tool: "browser" })].join("\n"), { roots: [] });
    expect(codex.isolationProblems(other, { mcp: true })[0]).toContain("tool:browser");
  });

  it("scores recorded Codex runs and drops those whose isolation did not hold", () => {
    const out = spawnSync(process.execPath, [SCRIPT, "--replay", CODEX_FIXTURE, "--json"], { encoding: "utf8" });
    expect(out.status, out.stderr).toBe(0);
    const [a1, a2] = JSON.parse(out.stdout).arms;
    expect(a1.hosts).toEqual(["codex"]);
    expect(a1.summary.recall.tp).toBe(3);
    expect(a1.summary.costUsd).toBeNull();
    expect(a1.durationMs).toBe(180_000);
    expect(a1.stages.map((stage: { count: number }) => stage.count)).toEqual([1, 3, 0, 0, 0]);
    expect(a1.dropped[0].reason).toContain("the answer file");
    // The refused verdict is ignored, the accepted one removes the safe line from the reports.
    expect(a2.summary.recall.tp).toBe(2);
    expect(a2.summary.falsePositives).toBe(0);
    expect(a2.dropped[0].reason).toContain("mcp:other");
  });

  it("plans subscription runs without a dollar figure", () => {
    const dry = spawnSync(process.execPath, [SCRIPT, "--host", "codex", "--arms", "A1,A2", "--project", "node-express-shop", "--dry-run"], { encoding: "utf8" });
    expect(dry.status, dry.stderr).toBe(0);
    expect(dry.stdout).toContain("host codex, model gpt-6-luna");
    expect(dry.stdout).toContain("no dollar cap applies");
    expect(dry.stdout).not.toContain("$");
    const refused = spawnSync(process.execPath, [SCRIPT, "--host", "codex", "--arms", "A1", "--project", "node-express-shop"], { encoding: "utf8" });
    expect(refused.status).toBe(2);
    expect(refused.stderr).toContain("Nothing was started");
  });
});

describe("agent benchmark: the script", () => {
  const cli = (args: string[], env: Record<string, string> = {}) => {
    const clean = { ...process.env, ...env };
    delete clean.ANTHROPIC_API_KEY;
    delete clean.CLAUDE_CODE_OAUTH_TOKEN;
    return spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8", env: { ...clean, ...env } });
  };

  it("scores the recorded runs of the fixture without a model", () => {
    const out = cli(["--replay", FIXTURE, "--json"]);
    expect(out.status, out.stderr).toBe(0);
    const result = JSON.parse(out.stdout);
    expect(result.arms.map((arm: { arm: string }) => arm.arm)).toEqual(["A1", "A2"]);
    const [a1, a2] = result.arms;
    expect(a1.summary.repeats).toBe(3);
    expect(a1.summary.perRepeat.map((item: { tp: number; reports: number; unverified: number; falsePositives: number }) => [item.tp, item.reports, item.unverified, item.falsePositives])).toEqual([
      [2, 5, 2, 1],
      [4, 4, 0, 0],
      [1, 2, 1, 0],
    ]);
    expect(a1.summary.recall.mean).toBeCloseTo(7 / 21);
    expect(a1.summary.recall.min).toBeCloseTo(1 / 7);
    expect(a1.summary.recall.max).toBeCloseTo(4 / 7);
    expect(a1.summary.recall.wilson.low).toBeCloseTo(wilson(7, 21)!.low);
    expect(a1.summary.costUsd.total).toBeCloseTo(1.23);
    expect(a1.stages.map((stage: { count: number }) => stage.count)).toEqual([3, 6, 2, 1, 2]);
    const first = a1.misses.filter((miss: { repeat: number }) => miss.repeat === 1).map((miss: { file: string; line: number; stage: string }) => `${miss.file}:${miss.line} ${miss.stage}`);
    expect(first).toEqual(["b.js:5 misreported", "b.js:40 dismissed", "c.js:12 read_no_conclusion", "d.js:7 listed_not_read", "e/f.js:3 not_listed"]);
    // The run whose session had Bash is not counted.
    expect(a1.dropped).toHaveLength(1);
    expect(a1.dropped[0]).toMatchObject({ repeat: 4, status: "invalid" });
    expect(a1.toCheck.filter((item: { kind: string }) => item.kind === "false positive")).toHaveLength(1);
    // A2: scan findings count unless dismissed; a confirmed hotspot and an added finding count.
    expect(a2.summary.recall.tp).toBe(3);
    expect(a2.summary.falsePositives).toBe(0);
    expect(a2.stages.map((stage: { count: number }) => stage.count)).toEqual([2, 2, 0, 0, 0]);
  });

  it("writes SUMMARY.md and summary.json only where --out says", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), ".tmp-test-agent-bench-"));
    try {
      const before = fs.readdirSync(FIXTURE).sort();
      const out = cli(["--replay", FIXTURE, "--out", dir]);
      expect(out.status, out.stderr).toBe(0);
      expect(out.stdout).toContain("fewer than 3 runs are no basis for a conclusion");
      expect(fs.readdirSync(FIXTURE).sort()).toEqual(before);
      const markdown = fs.readFileSync(path.join(dir, "SUMMARY.md"), "utf8");
      expect(markdown).toContain("| A1 agent, own read and search tools, no code-audit | 3 | 33.3% (14.3% to 57.1%) |");
      expect(markdown).toContain("| 4. concluded, but dismissed as a false positive | 1 | 0 |");
      expect(markdown).toContain("**on a mustNotReport line** sample-shop `a.js:20`");
      expect(markdown).toContain("A1 sample-shop run 4 is not counted (invalid)");
      expect(JSON.parse(fs.readFileSync(path.join(dir, "summary.json"), "utf8")).schemaVersion).toBe(1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("starts no agent without --yes-spend and none without a credential", () => {
    const refused = cli(["--arms", "A1", "--project", "node-express-shop"]);
    expect(refused.status).toBe(2);
    expect(refused.stderr).toContain("Nothing was started");
    expect(refused.stderr).toContain("$4.50");
    const noCredential = cli(["--arms", "A1", "--project", "node-express-shop", "--yes-spend"]);
    expect(noCredential.status).toBe(2);
    expect(noCredential.stderr).toContain("no credential");
    const dry = cli(["--arms", "A1,A3,A4", "--project", "node-express-shop", "--repeats", "2", "--max-budget-usd", "0.5", "--dry-run"]);
    expect(dry.status).toBe(0);
    expect(dry.stdout).toContain("2 agent run(s); cost ceiling $1.00");
    expect(dry.stdout).toContain("--restricted");
    expect(dry.stderr).toContain("A3 is skipped");
    expect(dry.stderr).toContain("A4 is skipped");
  });

  it("refuses arguments it does not know", () => {
    for (const args of [[], ["--arms", "A9"], ["--arms", "A1", "--project", "../x"], ["--arms", "A1", "--repeats", "0"], ["--replay", FIXTURE, "--arms", "A1"], ["--arms", "A1", "--model", "openrouter/muse-x"], ["--bogus"]]) {
      expect(cli(args).status, args.join(" ")).toBe(2);
    }
  });

  it("takes the network away from the MCP server process", () => {
    const code = `
      const net = await import("node:net");
      const results = [];
      await fetch("http://127.0.0.1:9/").then(() => results.push("fetch ok"), (error) => results.push(error.code));
      await new Promise((resolve) => {
        const socket = net.connect({ host: "127.0.0.1", port: 9 });
        socket.on("error", (error) => { results.push(error.code); resolve(); });
        socket.on("connect", () => { results.push("connected"); resolve(); });
      });
      console.log(results.join(","));`;
    const out = spawnSync(process.execPath, ["--import", NO_NETWORK, "--input-type=module", "-e", code], { encoding: "utf8" });
    expect(out.status, out.stderr).toBe(0);
    expect(out.stdout.trim()).toBe("ENETBLOCKED,ENETBLOCKED");
  });
});
