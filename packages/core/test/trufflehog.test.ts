import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import {
  historyCandidatesFromReport,
  locateTrufflehogResult,
  mergeSecretsByValue,
  parseTrufflehogOutput,
  resetTrufflehogProbeCache,
  runTrufflehog,
  sweepStaleTempEntries,
  trufflehogEvidence,
  trufflehogExcludePatterns,
  trufflehogFindings,
  holdsSecretWindow,
  connectionPassword,
  isLockfileHash,
  trufflehogRangeArgs,
  trufflehogRuleSlug,
  verifySecretsRefusal,
  TRUFFLEHOG_HISTORY_ENGINE,
  HISTORY_ENGINE,
  type TrufflehogRecord,
} from "../src/external/index.js";
import { createFinding, type Finding } from "../src/finding.js";
import { scanProject } from "../src/scan.js";
import { verifyFix } from "../src/fixVerify.js";
import { cleanup, makeTempDir, readAllOutputFiles } from "./helpers.js";
import { FAKE_KEY_1, commitAll, git, newRepo, write } from "./historyRepo.js";

const temp = makeTempDir("trufflehog");
afterAll(() => cleanup(temp));
beforeEach(() => resetTrufflehogProbeCache());

const RECORDED = path.join(path.dirname(new URL(import.meta.url).pathname), "recorded");

// Synthetic values, built at run time (never one string in the source).
const AWS_SECRET = ["k9Qz", "Lm2P", "x7Rw", "4Kd6", "Tq1V", "b8Nc", "3Hs5", "Jy0F", "e2Ga"].join("");
const GH_TOKEN = ["ghp", "_", "Zq8Lk2Mv9Xw3Pn7Rt4Bc6Hd1Fs5Gj0Ky2Ue"].join("");
const B64_TOKEN = ["ghp", "_", "Wm5Yt8Ce1Ra6Vu3Io9Px2Ln4Ks7Jb0Qd4Hf"].join("");
const OUTSIDE_TOKEN = ["ghp", "_", "Oq4Lk2Mv9Xw3Pn7Rt4Bc6Hd1Fs5Gj0Ky2Ub"].join("");
const OTHER_VALUE = ["Vv7", "Pq2", "Zr8", "Lm4", "Xk9", "Tn3"].join("");
const ALL_SECRETS = [FAKE_KEY_1, AWS_SECRET, GH_TOKEN, B64_TOKEN, OUTSIDE_TOKEN];

function recordedFilesystem(root: string, verified = false): string {
  return fs
    .readFileSync(path.join(RECORDED, "trufflehog-filesystem.jsonl"), "utf8")
    .split("@@ROOT@@").join(root)
    .split("@@AWS_KEY@@").join(FAKE_KEY_1)
    .split("@@AWS_SECRET@@").join(AWS_SECRET)
    .split("@@GH_TOKEN@@").join(GH_TOKEN)
    .split("@@B64_TOKEN@@").join(B64_TOKEN)
    .split("@@OUTSIDE_TOKEN@@").join(OUTSIDE_TOKEN)
    .split("@@GH_VERIFIED@@").join(verified ? "true" : "false");
}

/** The project the recorded filesystem output is about. */
function makeProject(name: string): string {
  const root = path.join(temp, name);
  fs.mkdirSync(path.join(root, "config"), { recursive: true });
  fs.mkdirSync(path.join(root, "src"), { recursive: true });
  fs.mkdirSync(path.join(root, "docs"), { recursive: true });
  // TruffleHog reports line 2; the key is on line 3 (an off-by-one tool).
  fs.writeFileSync(
    path.join(root, "config", "app.env"),
    `# settings\nREGION=eu-west-1\nAWS_ACCESS_KEY_ID=${FAKE_KEY_1}\n`,
  );
  fs.writeFileSync(
    path.join(root, "src", "client.js"),
    `// client\nconst a = 1;\nconst b = 2;\nconst token = "${GH_TOKEN}"; const other = "${OTHER_VALUE}";\n`,
  );
  fs.writeFileSync(path.join(root, "docs", "blob.txt"), `${Buffer.from(B64_TOKEN).toString("base64")}\n`);
  return fs.realpathSync(root);
}

/**
 * A fake `trufflehog`: answers --version and --help, records its arguments
 * and environment into `<dir>/calls.jsonl`, and prints `output` (a file) for
 * the filesystem and git commands.
 */
function fakeTrufflehog(
  dir: string,
  options: { output?: string; exitCode?: number; noIgnoreTag?: boolean; gitOutput?: string } = {},
): string {
  fs.mkdirSync(dir, { recursive: true });
  const calls = path.join(dir, "calls.jsonl");
  const target = path.join(dir, "trufflehog");
  const help = options.noIgnoreTag === false ? "--[no-]json  Output in JSON format." : "--[no-]json  Output in JSON format.\n      --[no-]no-ignore-tag  Report findings on lines marked with an ignore comment.";
  // The test directory is inside an ES module package: the script is
  // CommonJS (.cjs) behind a shell wrapper with the tool's name.
  fs.writeFileSync(target, `#!/bin/sh\nexec node ${JSON.stringify(`${target}.cjs`)} "$@"\n`, "utf8");
  fs.writeFileSync(
    `${target}.cjs`,
    `const fs = require("node:fs");
const args = process.argv.slice(2);
if (args[0] === "--version") { process.stderr.write("trufflehog 3.90.0\\n"); process.exit(0); }
if (args[0] === "--help") { process.stdout.write(${JSON.stringify(help)} + "\\n"); process.exit(0); }
fs.appendFileSync(${JSON.stringify(calls)}, JSON.stringify({ args, tmpdir: process.env.TMPDIR, tmpExists: fs.existsSync(process.env.TMPDIR || "/nonexistent"), proxy: process.env.HTTPS_PROXY || null, gitConfigCount: process.env.GIT_CONFIG_COUNT || null }) + "\\n");
const exitCode = ${options.exitCode ?? 0};
const file = args[0] === "git" ? ${JSON.stringify(options.gitOutput ?? "")} : ${JSON.stringify(options.output ?? "")};
if (file) {
  let text = fs.readFileSync(file, "utf8");
  if (args[0] === "git") text = text.split("@@MIRROR@@").join(args[1].replace(/^file:\\/\\//, ""));
  process.stdout.write(text);
}
process.stderr.write("2025-01-01T00:00:00Z\\tinfo-0\\ttrufflehog\\tfinished scanning\\n");
process.exit(exitCode);
`,
    "utf8",
  );
  fs.chmodSync(target, 0o755);
  return target;
}

function readCalls(dir: string): Array<{ args: string[]; tmpdir?: string; tmpExists: boolean; proxy: string | null; gitConfigCount: string | null }> {
  const file = path.join(dir, "calls.jsonl");
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function writeOutput(name: string, text: string): string {
  const file = path.join(temp, `${name}.jsonl`);
  fs.writeFileSync(file, text);
  return file;
}

function expectNoSecret(text: string): void {
  for (const secret of ALL_SECRETS) expect(text.includes(secret)).toBe(false);
}

describe("TruffleHog output parsing", () => {
  it("reads results line by line, prefers Raw, counts broken lines without quoting them", () => {
    const parsed = parseTrufflehogOutput(recordedFilesystem("/r"), "filesystem");
    expect(parsed.results).toBe(5);
    expect(parsed.malformed).toBe(1);
    expect(parsed.truncated).toBe(false);
    const aws = parsed.records[0] as TrufflehogRecord;
    expect(aws.detector).toBe("AWS");
    expect(aws.file).toBe("/r/config/app.env");
    expect(aws.line).toBe(2);
    expect(aws.secret).toBe(FAKE_KEY_1);
    expect(aws.secretAlt).toBe(`${FAKE_KEY_1}:${AWS_SECRET}`);
    expect(parsed.records[2]?.verificationError).toBe(true);
    expect(parsed.records[3]?.decoder).toBe("BASE64");
  });

  it("caps the number of results and rejects unusable line numbers", () => {
    const line = (n: unknown) =>
      JSON.stringify({ SourceMetadata: { Data: { Filesystem: { file: "/r/a", line: n } } }, DetectorName: "X", Raw: "abcdefgh" });
    const parsed = parseTrufflehogOutput([line(1), line(1e309), line(-3), line("7")].join("\n"), "filesystem", 3);
    expect(parsed.results).toBe(4);
    expect(parsed.truncated).toBe(true);
    expect(parsed.records.map((record) => record.line)).toEqual([1, undefined, undefined]);
  });

  it("reads the git source", () => {
    const text = JSON.stringify({
      SourceMetadata: { Data: { Git: { commit: "A".repeat(40), file: "x.env", timestamp: "2025-01-01 00:00:00 +0000", line: 3 } } },
      DetectorName: "AWS",
      Raw: FAKE_KEY_1,
    });
    const parsed = parseTrufflehogOutput(text, "git");
    expect(parsed.records[0]?.commit).toBe("a".repeat(40));
    expect(parsed.records[0]?.line).toBe(3);
    // A filesystem parse of git output finds no result.
    expect(parseTrufflehogOutput(text, "filesystem").results).toBe(0);
  });

  it("makes rule ids from detector names", () => {
    expect(trufflehogRuleSlug("AWS")).toBe("aws");
    expect(trufflehogRuleSlug("GitHub OAuth2 / App")).toBe("github-oauth2-app");
    expect(trufflehogRuleSlug("$$$")).toBe("detector");
    expect(trufflehogRuleSlug("x".repeat(200)).length).toBeLessThanOrEqual(64);
  });
});

describe("TruffleHog findings", () => {
  it("places results on the line of the value, masks evidence, drops paths outside the root", () => {
    const root = makeProject("findings");
    const parsed = parseTrufflehogOutput(recordedFilesystem(root), "filesystem");
    const result = trufflehogFindings(parsed.records, { root, version: "3.90.0", verify: false });
    expect(result.warnings.some((warning) => /outside the audit root/.test(warning))).toBe(true);
    const aws = result.findings.find((finding) => finding.ruleId === "trufflehog-aws") as Finding;
    expect(aws.file).toBe("config/app.env");
    expect(aws.startLine).toBe(3);
    expect(aws.provenance.engine).toBe("trufflehog");
    expect(aws.secretVerification).toBeUndefined();
    expect(aws.confidence).toBe("medium");
    // Two detectors, one value in one file: one finding listing both rules.
    const github = result.findings.filter((finding) => finding.file === "src/client.js");
    expect(github).toHaveLength(1);
    expect((github[0]?.provenance as { rules?: string[] }).rules?.sort()).toEqual(["genericsynthetictoken", "github"]);
    // A decoded value is not on the line as such: fixed evidence.
    const decoded = result.findings.find((finding) => finding.file === "docs/blob.txt") as Finding;
    expect(decoded.evidence).toBe("[redacted secret]");
    expectNoSecret(JSON.stringify(result.findings));
    // The verification error text is never used.
    expect(JSON.stringify(result.findings)).not.toContain("synthetic verification error");
    // Values stay in memory for hashing.
    expect(result.secretValues.get(aws)).toBe(FAKE_KEY_1);
  });

  it("marks verified and unverified results only when verification ran", () => {
    const root = makeProject("verified");
    const parsed = parseTrufflehogOutput(recordedFilesystem(root, true), "filesystem");
    const result = trufflehogFindings(parsed.records, { root, verify: true });
    const github = result.findings.find((finding) => finding.file === "src/client.js") as Finding;
    expect(github.secretVerification).toBe("verified");
    expect(github.confidence).toBe("high");
    const aws = result.findings.find((finding) => finding.ruleId === "trufflehog-aws") as Finding;
    expect(aws.secretVerification).toBe("unverified");
    expect(aws.confidence).toBe("medium");
  });

  it("lowers an obvious placeholder", () => {
    const root = path.join(temp, "placeholder");
    fs.mkdirSync(root, { recursive: true });
    fs.writeFileSync(path.join(root, "a.env"), "KEY=AKIAIOSFODNN7EXAMPLE\n");
    const real = fs.realpathSync(root);
    const result = trufflehogFindings(
      [{ detector: "AWS", decoder: "PLAIN", file: path.join(real, "a.env"), line: 1, verified: false, verificationError: false, secret: "AKIAIOSFODNN7EXAMPLE" }],
      { root: real, verify: false },
    );
    expect(result.findings[0]?.confidence).toBe("low");
    expect(result.findings[0]?.adjustments).toContain("placeholder-value");
  });

  it("locates a value near the reported line, or keeps the line", () => {
    const lines = ["a", "b token=abcdefgh1234", "c", "token=abcdefgh1234"];
    const record = (line: number | undefined, secret?: string): TrufflehogRecord => ({
      detector: "X", decoder: "PLAIN", file: "f", line, verified: false, verificationError: false, ...(secret ? { secret } : {}),
    });
    expect(locateTrufflehogResult(record(4, "abcdefgh1234"), lines).startLine).toBe(4);
    expect(locateTrufflehogResult(record(3, "abcdefgh1234"), lines).startLine).toBe(2);
    expect(locateTrufflehogResult(record(3, "zzzzzzzz"), lines)).toEqual({ startLine: 3, endLine: 3, located: false });
    expect(locateTrufflehogResult(record(99), lines).startLine).toBe(1);
  });
});

describe("merging TruffleHog with the other secret engines by value", () => {
  const make = (file: string, line: number, engine: string, ruleId: string): Finding =>
    createFinding({
      ruleId,
      title: "t",
      category: "secrets",
      severity: "high",
      confidence: "medium",
      cwe: "CWE-798",
      file,
      startLine: line,
      evidence: `x ${ruleId} ${line}`,
      remediation: "r",
      provenance: { engine },
    });

  it("merges the same value, a contained value and an unknown value on overlapping lines only; keeps the rest apart", () => {
    const builtin = make("a.js", 3, "builtin-secrets", "secret-a");
    const gitleaks = make("a.js", 3, "gitleaks", "gitleaks-b");
    const key = make("k.pem", 1, "builtin-secrets", "secret-private-key");
    const values = new Map<Finding, string>([
      [builtin, "abcdefgh12345678"],
      [gitleaks, "zzzzzzzz99999999"],
    ]);
    const extra = (file: string, line: number, value?: string, verification?: "verified" | "unverified") => ({
      finding: { ...make(file, line, "trufflehog", "trufflehog-x"), ...(verification ? { secretVerification: verification } : {}) },
      ...(value ? { value } : {}),
    });
    const result = mergeSecretsByValue([builtin, gitleaks, key], (finding) => values.get(finding), [
      extra("a.js", 3, "abcdefgh12345678", "verified"), // same value, same line: merged, verified carried
      extra("a.js", 9, "abcdefgh12345678"), // same value, another line: its own finding
      extra("a.js", 3, "https://u:zzzzzzzz99999999@h", "unverified"), // contains the Gitleaks value, same line
      extra("k.pem", 1, "-----BEGIN KEY-----"), // the other value is unknown, same line
      extra("a.js", 3, "qqqqqqqq77777777"), // a different value on the same line
      extra("b.js", 3, "abcdefgh12345678"), // the same value in another file
    ]);
    expect(result.merged).toBe(3);
    expect(result.unmatched.map((entry) => `${entry.finding.file}:${entry.finding.startLine}`)).toEqual(["a.js:9", "a.js:3", "b.js:3"]);
    const merged = result.findings[0] as Finding;
    expect(merged.provenance.engines?.sort()).toEqual(["builtin-secrets", "trufflehog"]);
    expect(merged.secretVerification).toBe("verified");
    expect(merged.confidence).toBe("high");
    // Containment: merged; only "unverified" (checked, not confirmed) is
    // carried over (0.6.1 LOW-6), never "verified".
    expect(result.findings[1]?.provenance.engines?.sort()).toEqual(["gitleaks", "trufflehog"]);
    expect(result.findings[1]?.secretVerification).toBe("unverified");
    expect(result.findings[2]?.provenance.engines?.sort()).toEqual(["builtin-secrets", "trufflehog"]);
  });

  it("never carries a verified state into a finding of another value (reviewer input: line 2 / line 10)", () => {
    const token = ["ghp", "_", "Zq8Lk2Mv9Xw3Pn7Rt4Bc6Hd1Fs5Gj0Ky2Ue"].join("");
    const builtinLine2 = make("src/a.js", 2, "builtin-secrets", "secret-github-token");
    const thLine10 = { ...make("src/a.js", 10, "trufflehog", "trufflehog-genericapikey"), secretVerification: "verified" as const };
    const result = mergeSecretsByValue([builtinLine2], () => token, [{ finding: thLine10, value: `Q9${token}Q9` }]);
    expect(result.merged).toBe(0);
    expect(result.findings[0]?.secretVerification).toBeUndefined();
    expect(result.unmatched[0]?.finding.startLine).toBe(10);
    // Same line, contained value, verified: still not merged.
    const sameLine = { ...thLine10, startLine: 2, endLine: 2 };
    const again = mergeSecretsByValue([builtinLine2], () => token, [{ finding: sameLine, value: `Q9${token}Q9` }]);
    expect(again.merged).toBe(0);
    expect(again.findings[0]?.secretVerification).toBeUndefined();
  });

  it("keeps the strongest verification state", () => {
    const a = { ...make("a.js", 1, "gitleaks", "g"), secretVerification: "unverified" as const };
    const b = make("a.js", 1, "trufflehog", "t");
    const result = mergeSecretsByValue([a], () => "abcdefgh12345678", [{ finding: b, value: "abcdefgh12345678" }]);
    expect(result.findings[0]?.secretVerification).toBe("unverified");
  });
});

describe("runTrufflehog", () => {
  it("runs filesystem with --json --no-update --no-verification in a private temporary directory", async () => {
    const root = makeProject("run-default");
    const dir = path.join(temp, "bin-default");
    const tool = fakeTrufflehog(dir, { output: writeOutput("run-default", recordedFilesystem(root)) });
    const result = await runTrufflehog({ root, toolPath: tool, version: "3.90.0" });
    expect(result.status).toBe("ok");
    const calls = readCalls(dir);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.args).toEqual(["filesystem", root, "--json", "--no-update", "--no-verification"]);
    expect(path.basename(calls[0]?.tmpdir ?? "")).toMatch(/^code-audit-trufflehog-/);
    expect(calls[0]?.tmpExists).toBe(true);
    // Removed when TruffleHog has exited.
    expect(fs.existsSync(calls[0]?.tmpdir as string)).toBe(false);
    expect(result.findings.length).toBe(3);
    expect(result.results).toBe(5);
    expect(result.warnings.some((warning) => /could not be read/.test(warning))).toBe(true);
    expectNoSecret(JSON.stringify({ findings: result.findings, warnings: result.warnings, detail: result.detail, outcome: result.outcome }));
  });

  it("with --untrusted passes --no-ignore-tag when the version has it", async () => {
    const root = makeProject("run-untrusted");
    const dir = path.join(temp, "bin-untrusted");
    const tool = fakeTrufflehog(dir, { output: writeOutput("run-untrusted", recordedFilesystem(root)) });
    const result = await runTrufflehog({ root, toolPath: tool, untrusted: true });
    expect(readCalls(dir)[0]?.args).toContain("--no-ignore-tag");
    expect(result.ignoreTagsOff).toBe(true);
    expect(result.status).toBe("ok");
  });

  it("with --untrusted and an old version: honoured ignore comments make the run partial", async () => {
    const root = makeProject("run-old");
    const dir = path.join(temp, "bin-old");
    const tool = fakeTrufflehog(dir, { output: writeOutput("run-old", recordedFilesystem(root)), noIgnoreTag: false });
    const result = await runTrufflehog({ root, toolPath: tool, untrusted: true });
    expect(readCalls(dir)[0]?.args).not.toContain("--no-ignore-tag");
    expect(result.status).toBe("partial");
    expect(result.warnings.some((warning) => /does not support --no-ignore-tag/.test(warning))).toBe(true);
  });

  it("verifies only when asked, and forwards proxy settings only then", async () => {
    const root = makeProject("run-verify");
    const dir = path.join(temp, "bin-verify");
    const tool = fakeTrufflehog(dir, { output: writeOutput("run-verify", recordedFilesystem(root, true)) });
    const before = process.env.HTTPS_PROXY;
    process.env.HTTPS_PROXY = "http://proxy.example.invalid:3128";
    try {
      await runTrufflehog({ root, toolPath: tool });
      const result = await runTrufflehog({ root, toolPath: tool, verify: true });
      const calls = readCalls(dir);
      expect(calls[0]?.args).toContain("--no-verification");
      expect(calls[0]?.proxy).toBeNull();
      expect(calls[1]?.args).not.toContain("--no-verification");
      expect(calls[1]?.proxy).toBe("http://proxy.example.invalid:3128");
      expect(result.findings.some((finding) => finding.secretVerification === "verified")).toBe(true);
    } finally {
      if (before === undefined) delete process.env.HTTPS_PROXY;
      else process.env.HTTPS_PROXY = before;
    }
  });

  it("reports a failing run without quoting its output", async () => {
    const root = makeProject("run-fail");
    const dir = path.join(temp, "bin-fail");
    const tool = fakeTrufflehog(dir, { output: writeOutput("run-fail", recordedFilesystem(root)), exitCode: 1 });
    const result = await runTrufflehog({ root, toolPath: tool });
    expect(result.status).toBe("failed");
    expect(result.detail).toBe("exit code 1");
    expect(result.findings).toEqual([]);
  });

  it("is swept like the other temporary directories when a run was killed", () => {
    const dir = path.join(temp, "sweep");
    fs.mkdirSync(dir, { recursive: true });
    const stale = path.join(dir, "code-audit-trufflehog-abc123");
    fs.mkdirSync(stale, { mode: 0o700 });
    fs.chmodSync(stale, 0o700);
    const old = new Date(Date.now() - 2 * 60 * 60 * 1000);
    fs.utimesSync(stale, old, old);
    expect(sweepStaleTempEntries({ dir })).toBe(1);
    expect(fs.existsSync(stale)).toBe(false);
  });
});

describe("--verify-secrets refusals", () => {
  it("refuses offline, untrusted and MCP", async () => {
    expect(verifySecretsRefusal({})).toBeUndefined();
    expect(verifySecretsRefusal({ offline: true })).toMatch(/--offline/);
    expect(verifySecretsRefusal({ untrusted: true })).toMatch(/--untrusted/);
    expect(verifySecretsRefusal({ mcp: true })).toMatch(/MCP/);
    const root = makeProject("refusals");
    await expect(scanProject({ root, verifySecrets: true, offline: true, engines: ["builtin"] })).rejects.toThrow(/--offline/);
    await expect(scanProject({ root, verifySecrets: true, profile: "quick" })).rejects.toThrow(/--offline/);
    await expect(scanProject({ root, verifySecrets: true, untrusted: true, engines: ["builtin"] })).rejects.toThrow(/--untrusted/);
    await expect(scanProject({ root, verifySecrets: true, mcp: true, engines: ["builtin"] })).rejects.toThrow(/MCP/);
    // Nothing was written.
    expect(fs.existsSync(path.join(root, ".audit"))).toBe(false);
  });
});

describe("scan with the trufflehog engine", () => {
  it("merges with the built-in detectors by value and never writes a secret", async () => {
    const root = makeProject("scan-merge");
    const dir = path.join(temp, "bin-scan");
    fakeTrufflehog(dir, { output: writeOutput("scan-merge", recordedFilesystem(root)) });
    const result = await scanProject({
      root,
      offline: true,
      engines: ["builtin", "trufflehog"],
      pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
      now: () => new Date("2026-11-29T00:00:00Z"),
    });
    const engine = result.coverage.engines.find((entry) => entry.name === "trufflehog");
    expect(engine?.status).toBe("ok");
    expect(engine?.detail).toMatch(/no verification/);
    const findings = result.findings;
    // The AWS key: the built-in detector and TruffleHog, one finding.
    const aws = findings.filter((finding) => finding.file === "config/app.env");
    expect(aws).toHaveLength(1);
    expect(aws[0]?.provenance.engines).toEqual(expect.arrayContaining(["builtin-secrets", "trufflehog"]));
    // The GitHub token merges with the built-in finding of the same value
    // (two TruffleHog detectors and the built-in assignment detector).
    const client = findings.filter((finding) => finding.file === "src/client.js" && finding.category === "secrets");
    expect(client).toHaveLength(1);
    expect(client[0]?.provenance.engines).toEqual(expect.arrayContaining(["builtin-secrets", "trufflehog"]));
    // The decoded value only TruffleHog saw: its own finding (docs path: lowered).
    const decoded = findings.filter((finding) => finding.file === "docs/blob.txt");
    expect(decoded.map((finding) => finding.provenance.engine)).toEqual(["trufflehog"]);
    expect(findings).toHaveLength(3);
    // Nothing of the run holds a secret.
    expectNoSecret(readAllOutputFiles(result.runDir));
    expect(readAllOutputFiles(result.runDir)).not.toContain("synthetic verification error");
    // No temporary directory of TruffleHog is left behind.
    const left = fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith("code-audit-trufflehog-"));
    for (const name of left) {
      expect(fs.statSync(path.join(os.tmpdir(), name)).mtimeMs).toBeLessThan(Date.now() - 60_000);
    }
  });

  it("with --verify-secrets marks a verified secret; path context still lowers it; shown in the reports", async () => {
    const root = makeProject("scan-verify");
    fs.mkdirSync(path.join(root, "test"), { recursive: true });
    fs.renameSync(path.join(root, "src", "client.js"), path.join(root, "test", "client.js"));
    const output = recordedFilesystem(root, true).split(`${root}/src/client.js`).join(`${root}/test/client.js`);
    const dir = path.join(temp, "bin-scan-verify");
    fakeTrufflehog(dir, { output: writeOutput("scan-verify", output) });
    const result = await scanProject({
      root,
      engines: ["builtin", "trufflehog"],
      verifySecrets: true,
      pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
      http: { postJson: async () => ({ results: [] }), getJson: async () => ({}) },
    });
    const calls = readCalls(dir);
    expect(calls[0]?.args).not.toContain("--no-verification");
    const verified = result.findings.find((finding) => finding.secretVerification === "verified");
    expect(verified?.file).toBe("test/client.js");
    // High from the verification, one step down for the test path, as any
    // other finding there: verification does not change what counts.
    expect(verified?.confidenceOriginal).toBe("high");
    expect(verified?.confidence).toBe("medium");
    expect(verified?.pathContext).toBe("test");
    const run = JSON.parse(fs.readFileSync(path.join(result.runDir, "run.json"), "utf8")) as { args: { verifySecrets?: boolean } };
    expect(run.args.verifySecrets).toBe(true);
    const md = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    expect(md).toContain("verified live by TruffleHog");
    const sarif = fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8");
    expect(sarif).toContain('"secretVerification": "verified"');
    expectNoSecret(readAllOutputFiles(result.runDir));
  });

  it("is skipped (not an error) when trufflehog is not installed", async () => {
    const root = makeProject("scan-missing");
    const result = await scanProject({ root, offline: true, engines: ["builtin", "trufflehog"], pathEnv: path.join(temp, "empty-bin") });
    const engine = result.coverage.engines.find((entry) => entry.name === "trufflehog");
    expect(engine?.status).toBe("missing");
    expect(result.coverage.warnings).toContain("external tool not found: trufflehog (skipped)");
  });

  it("a failing trufflehog does not affect the other engines", async () => {
    const root = makeProject("scan-failing");
    const dir = path.join(temp, "bin-scan-failing");
    fakeTrufflehog(dir, { exitCode: 1 });
    const result = await scanProject({
      root,
      offline: true,
      engines: ["builtin", "trufflehog"],
      pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
    });
    expect(result.coverage.engines.find((entry) => entry.name === "trufflehog")?.status).toBe("failed");
    expect(result.findings.some((finding) => finding.file === "config/app.env")).toBe(true);
  });
});

describe("TruffleHog in the history scan", () => {
  it("maps ranges to TruffleHog options", () => {
    const a = "a".repeat(40);
    const b = "b".repeat(40);
    expect(trufflehogRangeArgs(null)).toEqual([]);
    expect(trufflehogRangeArgs(b)).toEqual([`--branch=${b}`]);
    expect(trufflehogRangeArgs(`${a}..${b}`)).toEqual([`--since-commit=${a}`, `--branch=${b}`]);
    expect(trufflehogRangeArgs(`${a}...${b}`)).toBeUndefined();
  });

  it("deduplicates TruffleHog and Gitleaks results of the same value", async () => {
    const old = "1".repeat(40);
    const newer = "2".repeat(40);
    const gitleaksReport = [
      { RuleID: "aws-access-token", Description: "AWS", File: "config/old.env", StartLine: 1, EndLine: 1, Commit: newer, Date: "2025-02-02T03:04:05Z", Secret: FAKE_KEY_1, Match: `KEY=${FAKE_KEY_1}` },
    ];
    const truffle = parseTrufflehogOutput(
      fs
        .readFileSync(path.join(RECORDED, "trufflehog-git.jsonl"), "utf8")
        .split("@@COMMIT_OLD@@").join(old)
        .split("@@COMMIT_NEW@@").join(newer)
        .split("@@PREFIX@@").join("")
        .split("@@AWS_KEY@@").join(FAKE_KEY_1),
      "git",
    );
    expect(truffle.results).toBe(4);
    const parsed = await historyCandidatesFromReport(gitleaksReport, {
      prefix: "",
      readWorkingFile: () => undefined,
      commitOrder: [newer, old],
      trufflehogRecords: truffle.records,
    });
    expect(parsed.candidates).toHaveLength(1);
    const candidate = parsed.candidates[0];
    expect(candidate?.finding.ruleId).toBe("gitleaks-aws-access-token");
    expect(candidate?.finding.provenance.engines).toEqual([HISTORY_ENGINE, TRUFFLEHOG_HISTORY_ENGINE]);
    // The earliest commit of either tool.
    expect(candidate?.history.commit).toBe(old);
    expect(candidate?.history.occurrences).toBe(3);
    expect(candidate?.valueKey?.startsWith("config/old.env\0")).toBe(true);
    expect(parsed.warnings.some((warning) => /valid commit id/.test(warning))).toBe(true);
    expect(parsed.warnings.some((warning) => /unusable file path/.test(warning))).toBe(true);
    expectNoSecret(JSON.stringify(parsed.candidates.map((entry) => entry.finding)));

    const alone = await historyCandidatesFromReport([], {
      prefix: "",
      readWorkingFile: () => undefined,
      trufflehogRecords: truffle.records,
    });
    expect(alone.candidates).toHaveLength(1);
    expect(alone.candidates[0]?.finding.provenance.engine).toBe(TRUFFLEHOG_HISTORY_ENGINE);
    expect(alone.candidates[0]?.finding.ruleId).toBe("trufflehog-aws");
    expect(alone.candidates[0]?.finding.title).toMatch(/^TruffleHog \(git history\)/);
  });

  it(
    "scans the isolated copy with trufflehog git (no gitleaks installed)",
    async () => {
      const repo = newRepo(temp, "history-repo");
      write(repo, "config/old.env", `KEY=${FAKE_KEY_1}\n`);
      const first = commitAll(repo, "add");
      fs.rmSync(path.join(repo, "config/old.env"));
      write(repo, "README.md", "clean\n");
      const second = commitAll(repo, "remove");
      const gitOutput = writeOutput(
        "history-git",
        fs
          .readFileSync(path.join(RECORDED, "trufflehog-git.jsonl"), "utf8")
          .split("@@COMMIT_OLD@@").join(first)
          .split("@@COMMIT_NEW@@").join(second)
          .split("@@PREFIX@@").join("")
          .split("@@AWS_KEY@@").join(FAKE_KEY_1),
      );
      const dir = path.join(temp, "bin-history");
      fakeTrufflehog(dir, { gitOutput });
      const result = await scanProject({
        root: repo,
        offline: true,
        engines: ["builtin", "trufflehog"],
        history: true,
        pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
      });
      const calls = readCalls(dir);
      const gitCall = calls.find((call) => call.args[0] === "git");
      expect(gitCall).toBeDefined();
      expect(gitCall?.args[1]).toMatch(/^file:\/\/.*code-audit-history-[^/]+\/repo\.git$/);
      expect(gitCall?.args).toEqual(expect.arrayContaining(["--json", "--no-update", "--no-verification", "--max-depth=10000"]));
      expect(gitCall?.args.some((arg) => arg.startsWith("--branch"))).toBe(false);
      expect(gitCall?.tmpdir).toMatch(/code-audit-history-[^/]+\/trufflehog-tmp$/);
      expect(Number(gitCall?.gitConfigCount)).toBeGreaterThan(0);
      // The copy is gone.
      expect(fs.existsSync(path.dirname(gitCall?.tmpdir as string))).toBe(false);
      const historyEngine = result.coverage.engines.find((entry) => entry.name === TRUFFLEHOG_HISTORY_ENGINE);
      expect(historyEngine?.status).toBe("ok");
      expect(result.coverage.engines.some((entry) => entry.name === HISTORY_ENGINE)).toBe(false);
      const finding = result.findings.find((entry) => entry.provenance.engine === TRUFFLEHOG_HISTORY_ENGINE);
      expect(finding?.file).toBe("config/old.env");
      expect(finding?.history?.commit).toBe(first);
      expect(finding?.history?.stillPresent).toBe(false);
      expectNoSecret(readAllOutputFiles(result.runDir));
      git(["log", "--oneline"], repo);
    },
    60_000,
  );

  it(
    "skips TruffleHog for a symmetric range, and with no other scanner the history scan fails",
    async () => {
      const repo = newRepo(temp, "history-symmetric");
      write(repo, "a.txt", "one\n");
      const first = commitAll(repo, "one");
      write(repo, "a.txt", "two\n");
      const second = commitAll(repo, "two");
      const dir = path.join(temp, "bin-history-symmetric");
      fakeTrufflehog(dir, {});
      const result = await scanProject({
        root: repo,
        offline: true,
        engines: ["builtin", "trufflehog"],
        history: `${first}...${second}`,
        pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
      });
      expect(readCalls(dir).some((call) => call.args[0] === "git")).toBe(false);
      expect(result.coverage.history?.status).toBe("failed");
      expect(result.coverage.history?.detail).toMatch(/symmetric range/);
    },
    60_000,
  );
});

describe("verify-fix of a TruffleHog finding", () => {
  it("re-runs trufflehog without verification and with --no-ignore-tag", async () => {
    const root = makeProject("verify-fix");
    const output = writeOutput("verify-fix", recordedFilesystem(root));
    const dir = path.join(temp, "bin-verify-fix");
    fakeTrufflehog(dir, { output });
    const pathEnv = [dir, process.env.PATH ?? ""].join(path.delimiter);
    const result = await scanProject({ root, offline: true, engines: ["builtin", "trufflehog"], pathEnv, noBaseline: true });
    const finding = result.findings.find((candidate) => candidate.file === "docs/blob.txt");
    expect(finding?.provenance.engine).toBe("trufflehog");
    const before = await verifyFix(result.runId, finding?.id as string, { root, pathEnv });
    expect(before.checks[0]).toMatchObject({ result: "still_vulnerable" });
    // The value is removed; TruffleHog no longer reports it.
    fs.writeFileSync(path.join(root, "docs", "blob.txt"), "nothing here\n");
    fs.writeFileSync(output, recordedFilesystem(root).split("\n").filter((line) => !line.includes("blob.txt")).join("\n"));
    const after = await verifyFix(result.runId, finding?.id as string, { root, pathEnv });
    expect(after.checks[0]).toMatchObject({ result: "not_detected", engine: "trufflehog" });
    // A trufflehog:ignore comment is not a fix.
    fs.writeFileSync(path.join(root, "docs", "blob.txt"), "nothing here # trufflehog:ignore\n");
    const ignored = await verifyFix(result.runId, finding?.id as string, { root, pathEnv });
    expect(ignored.checks[0]?.result).not.toBe("not_detected");
    const calls = readCalls(dir).filter((call) => call.args[0] === "filesystem");
    for (const call of calls.slice(1)) {
      expect(call.args).toContain("--no-verification");
      expect(call.args).toContain("--no-ignore-tag");
    }
    expectNoSecret(readAllOutputFiles(result.runDir));
  }, 60_000);
});

// ---------------------------------------------------------------------------
// Review inputs (F11 review): synthetic credentials, built at run time.

const R_KEYID = ["AKIA", "ZQ7RM2XW9PLK4TN3"].join("");
const R_SECRET = ["zq8Fk2Lm", "Vx9Wc3Rt", "Bn6Hy1Ju", "Ki7Ol4Pe", "Ds5Ga0Qw"].join("");
const R_KEYID2 = ["AKIA", "YP3QN8VB2MC6XZ1L"].join("");
const R_SECRET2 = ["Hx4Tj9Ka", "Wq2Zm7Lp", "Ec5Rv0Nb", "Uy8Io3Gf", "Sd6Kj1Xa"].join("");
const R_SID = ["AC", "7f3e9a1c5b2d8f4e6a0c9b3d7e1f5a2c"].join("");
const R_TWKEY = ["Rq7Tn", "2Wx9Lk", "4Vm8Bc", "1Zp6Hd3Ys5Ju"].join("");
const R_TOK_A = ["Zx9Qw", "2Er7Ty", "4Ui1Op", "8As3Df"].join("");
const R_TOK_B = ["Mn5Bv", "8Cx2Za", "6Lk9Jh", "3Gf7Ds"].join("");
const REVIEW_SECRETS = [R_KEYID, R_SECRET, R_KEYID2, R_SECRET2, R_SID, R_TWKEY, R_TOK_A, R_TOK_B];

/** Every 8-character piece of every review secret. */
function fragments(values: readonly string[]): string[] {
  const out = new Set<string>();
  for (const value of values) for (let at = 0; at + 8 <= value.length; at += 1) out.add(value.slice(at, at + 8));
  return [...out];
}

function expectNoFragment(text: string, label: string): void {
  const leaked = fragments(REVIEW_SECRETS).filter((fragment) => text.includes(fragment));
  expect(leaked, label).toEqual([]);
}

function thLine(file: string, line: number, detector: string, raw: string, rawV2 = "", extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    SourceMetadata: { Data: { Filesystem: { file, line } } },
    DetectorName: detector,
    DecoderName: "PLAIN",
    Verified: false,
    Raw: raw,
    RawV2: rawV2,
    ...extra,
  });
}

/** The review's project: multi-part credentials, CSV, two tokens on a line, JSON. */
function makeReviewProject(name: string): { root: string; output: string } {
  const root = path.join(temp, name);
  fs.mkdirSync(path.join(root, "config"), { recursive: true });
  fs.mkdirSync(path.join(root, "src"), { recursive: true });
  fs.writeFileSync(path.join(root, "config", "creds.csv"), `profile,key,secret\ndefault,${R_KEYID},${R_SECRET}\n`);
  fs.writeFileSync(path.join(root, "src", "tw.txt"), `twilio ${R_SID} ${R_TWKEY}\n`);
  fs.writeFileSync(path.join(root, "src", "two.txt"), `k ${R_TOK_A} ${R_TOK_B}\n`);
  fs.writeFileSync(path.join(root, "config", "aws.json"), `{"id":"${R_KEYID2}","secret":"${R_SECRET2}"}\n`);
  const real = fs.realpathSync(root);
  const output = [
    thLine(`${real}/config/creds.csv`, 2, "AWS", R_KEYID, `${R_KEYID}:${R_SECRET}`),
    thLine(`${real}/src/tw.txt`, 1, "Twilio", R_SID, `${R_SID}${R_TWKEY}`),
    thLine(`${real}/src/two.txt`, 1, "GenericToken", R_TOK_A),
    thLine(`${real}/src/two.txt`, 1, "GenericToken", R_TOK_B),
    thLine(`${real}/config/aws.json`, 1, "AWS", R_KEYID2, `${R_KEYID2}${R_SECRET2}`),
  ].join("\n");
  return { root: real, output: writeOutput(`${name}-output`, `${output}\n`) };
}

describe("review HIGH-1: no fragment of any secret in any output", () => {
  for (const engines of [["trufflehog"], ["builtin", "trufflehog"]] as const) {
    it(`engines ${engines.join(",")}: findings.json, report.md, results.sarif`, async () => {
      const { root, output } = makeReviewProject(`leak-${engines.length}`);
      const dir = path.join(temp, `bin-leak-${engines.length}`);
      fakeTrufflehog(dir, { output });
      const result = await scanProject({
        root,
        offline: true,
        engines: [...engines],
        pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
      });
      const th = result.findings.filter(
        (finding) => finding.provenance.engine === "trufflehog" || finding.provenance.engines?.includes("trufflehog"),
      );
      // Every reported value is a finding (two tokens on one line: two).
      expect(th.filter((finding) => finding.file === "src/two.txt").length).toBeGreaterThanOrEqual(engines.length === 1 ? 2 : 1);
      for (const name of ["findings.json", "report.md", "results.sarif"]) {
        expectNoFragment(fs.readFileSync(path.join(result.runDir, name), "utf8"), name);
      }
      expectNoFragment(readAllOutputFiles(result.runDir), "run directory");
    });
  }

  it("masks a multi-part credential's other part, and any long token, on the evidence line", () => {
    const record: TrufflehogRecord = {
      detector: "AWS", decoder: "PLAIN", file: "f", line: 1, verified: false, verificationError: false,
      secret: R_KEYID, secretAlt: `${R_KEYID}${R_SECRET}`,
    };
    // RawV2 joined without a separator: the second layer masks the secret part.
    const evidence = trufflehogEvidence(record, `default,${R_KEYID},${R_SECRET} other=${R_TOK_A}`, "creds.csv");
    expectNoFragment(evidence, "evidence");
    // A path or dotted name stays readable.
    expect(trufflehogEvidence(record, `x=${R_KEYID} file=src/components/button-group.js`, "a.txt")).toContain("src/components/button-group.js");
  });
});

describe("review MEDIUM-1: a different value on another line stays its own finding", () => {
  it("line 2 (built-in) and line 10 (TruffleHog, verified, containing it) are two findings; only line 10 is verified", async () => {
    const token = ["ghp", "_", "Zq8Lk2Mv9Xw3Pn7Rt4Bc6Hd1Fs5Gj0Ky2Ue"].join("");
    const root = path.join(temp, "contain");
    fs.mkdirSync(path.join(root, "src"), { recursive: true });
    const lines = ["// a", `const token = "${token}";`, ...Array.from({ length: 7 }, (_, index) => `// ${index}`), `const other = "Q9${token}Q9";`];
    fs.writeFileSync(path.join(root, "src", "a.js"), `${lines.join("\n")}\n`);
    const real = fs.realpathSync(root);
    const output = writeOutput("contain-output", `${thLine(`${real}/src/a.js`, 10, "GenericApiKey", `Q9${token}Q9`, "", { Verified: true })}\n`);
    const dir = path.join(temp, "bin-contain");
    fakeTrufflehog(dir, { output });
    const result = await scanProject({
      root: real,
      engines: ["builtin", "trufflehog"],
      verifySecrets: true,
      pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
      http: { postJson: async () => ({ results: [] }), getJson: async () => ({}) },
    });
    const inFile = result.findings.filter((finding) => finding.file === "src/a.js");
    const line10 = inFile.find((finding) => finding.startLine === 10);
    expect(line10?.secretVerification).toBe("verified");
    for (const finding of inFile.filter((candidate) => candidate.startLine !== 10)) {
      expect(finding.secretVerification).toBeUndefined();
    }
    expect(inFile.some((finding) => finding.startLine === 2)).toBe(true);
    expect(readAllOutputFiles(result.runDir)).not.toContain(token);
  });
});

describe("review LOW findings", () => {
  it("LOW-1/LOW-2: drops file:// paths and results in .git/ and default-excluded directories (kept with --untrusted, except .git/)", () => {
    const root = path.join(temp, "low12");
    for (const dir of [".git", "node_modules/pkg", "src"]) fs.mkdirSync(path.join(root, dir), { recursive: true });
    for (const file of [".git/config", "node_modules/pkg/index.js", "src/a.js"]) fs.writeFileSync(path.join(root, file), `x = "${R_TOK_A}"\n`);
    const real = fs.realpathSync(root);
    const records = parseTrufflehogOutput(
      [
        thLine(`file://${real}/src/a.js`, 1, "T", R_TOK_A),
        thLine(`${real}/.git/config`, 1, "T", R_TOK_A),
        thLine(`${real}/node_modules/pkg/index.js`, 1, "T", R_TOK_A),
        thLine(`${real}/src/a.js`, 1, "T", R_TOK_A),
      ].join("\n"),
      "filesystem",
    ).records;
    const normal = trufflehogFindings(records, { root: real, verify: false });
    expect(normal.findings.map((finding) => finding.file)).toEqual(["src/a.js"]);
    expect(normal.warnings.join("\n")).toMatch(/unusable file path/);
    expect(normal.warnings.join("\n")).toMatch(/\.git\/ or in directories the scan excludes/);
    const untrusted = trufflehogFindings(records, { root: real, verify: false, untrusted: true });
    expect(untrusted.findings.map((finding) => finding.file).sort()).toEqual(["node_modules/pkg/index.js", "src/a.js"]);
  });

  it("LOW-2: with --verify-secrets TruffleHog gets an exclude file for .git/ and the default-excluded directories", async () => {
    const root = makeProject("low2-verify");
    const dir = path.join(temp, "bin-low2");
    const tool = fakeTrufflehog(dir, { output: writeOutput("low2", recordedFilesystem(root)) });
    // The fake copies the exclude file next to its call log before it is removed.
    const source = fs.readFileSync(`${tool}.cjs`, "utf8").replace(
      "const exitCode =",
      `const ex = args.find((a) => a.startsWith("--exclude-paths=")); if (ex) fs.copyFileSync(ex.slice(16), ${JSON.stringify(path.join(dir, "exclude-copy.txt"))});\nconst exitCode =`,
    );
    fs.writeFileSync(`${tool}.cjs`, source);
    await runTrufflehog({ root, toolPath: tool });
    expect(readCalls(dir)[0]?.args.some((arg) => arg.startsWith("--exclude-paths"))).toBe(false);
    await runTrufflehog({ root, toolPath: tool, verify: true });
    const call = readCalls(dir)[1];
    const flag = call?.args.find((arg) => arg.startsWith("--exclude-paths=")) as string;
    expect(path.dirname(flag.slice("--exclude-paths=".length))).toBe(call?.tmpdir);
    const patterns = fs.readFileSync(path.join(dir, "exclude-copy.txt"), "utf8").split("\n").filter(Boolean);
    const matches = (file: string) => patterns.some((pattern) => goRegex(pattern).test(file));
    expect(matches(`${root}/.git/config`)).toBe(true);
    expect(matches(`${root}/node_modules/pkg/index.js`)).toBe(true);
    expect(matches(`${root}/src/client.js`)).toBe(false);
  });

  it("LOW-3: two values of one detector on one line keep their own values (no whole-value hash taken from the other)", async () => {
    const { root, output } = makeReviewProject("low3");
    const dir = path.join(temp, "bin-low3");
    fakeTrufflehog(dir, { output });
    const result = await scanProject({ root, offline: true, engines: ["trufflehog"], pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter) });
    const two = result.findings.filter((finding) => finding.file === "src/two.txt");
    expect(two).toHaveLength(2);
    const snapshot = JSON.parse(fs.readFileSync(path.join(result.runDir, "lines.json"), "utf8")) as {
      secrets?: Record<string, string>;
      fragments?: Record<string, string>;
    };
    for (const finding of two) {
      expect(snapshot.secrets?.[finding.fingerprint]).toBeUndefined();
      expect(snapshot.fragments?.[finding.fingerprint]).toBeDefined();
    }
    // A line with one value keeps its whole-value hash.
    const csv = result.findings.find((finding) => finding.file === "config/creds.csv");
    expect(snapshot.secrets?.[csv?.fingerprint as string]).toBeDefined();
  });

  it(
    "LOW-4: refs other than branches and tags make the TruffleHog history part partial, naming them",
    async () => {
      const repo = newRepo(temp, "history-refs");
      write(repo, "a.txt", "one\n");
      const first = commitAll(repo, "one");
      git(["update-ref", "refs/pull/1/head", first], repo);
      git(["update-ref", "refs/notes/commits", first], repo);
      const dir = path.join(temp, "bin-history-refs");
      fakeTrufflehog(dir, {});
      const result = await scanProject({
        root: repo,
        offline: true,
        engines: ["builtin", "trufflehog"],
        history: true,
        pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
      });
      const engine = result.coverage.engines.find((entry) => entry.name === TRUFFLEHOG_HISTORY_ENGINE);
      expect(engine?.status).toBe("partial");
      expect(engine?.detail).toMatch(/refs\/notes\/\*.*refs\/pull\/\*/);
      expect(result.coverage.history?.status).toBe("partial");
      expect(result.coverage.warnings.join("\n")).toMatch(/refs other than branches and tags \(refs\/notes\/\*, refs\/pull\/\*\)/);
    },
    60_000,
  );

  it("LOW-5: unverified changes nothing; verified only sets high before path context", () => {
    const root = makeProject("low5");
    const records = parseTrufflehogOutput(recordedFilesystem(root, false), "filesystem").records;
    const off = trufflehogFindings(records, { root, verify: false });
    const on = trufflehogFindings(records, { root, verify: true });
    expect(on.findings.map((finding) => finding.confidence)).toEqual(off.findings.map((finding) => finding.confidence));
    expect(on.findings.every((finding) => finding.secretVerification === "unverified")).toBe(true);
  });
});

/** A Go-style pattern of the exclude file as a JavaScript RegExp (`(?i:x)` -> case-insensitive group). */
function goRegex(pattern: string): RegExp {
  return new RegExp(pattern.replace(/\(\?i:([^)]*)\)/g, (_all, body: string) =>
    `(?:${body.replace(/[A-Za-z]/g, (c) => `[${c.toLowerCase()}${c.toUpperCase()}]`)})`));
}

describe("re-verification NEW-M1: the rest of RawV2 beside Raw is masked; fail-safe", () => {
  const keyid = ["AKIA", "RV3QX8WB2NC6ZY1K"].join("");
  const cases = [
    ["Sh0rt", "S3cr3t9"].join(""),
    ["zz_fake", "_snake_secret_value"].join(""),
    ["zzFAKEletterOnly", "/BaseSixtyFour/SecretValueX"].join(""),
  ];
  for (const secret of cases) {
    it(`id + ${secret.length}-character secret joined without a separator`, () => {
      const record: TrufflehogRecord = {
        detector: "AWS", decoder: "PLAIN", file: "f", line: 1, verified: false, verificationError: false,
        secret: keyid, secretAlt: `${keyid}${secret}`,
      };
      const evidence = trufflehogEvidence(record, `creds ${keyid} ${secret}`, "attack.txt");
      for (const value of [keyid, secret]) {
        for (let at = 0; at + 8 <= value.length; at += 1) expect(evidence).not.toContain(value.slice(at, at + 8));
      }
      expect(evidence).not.toContain(secret);
    });
  }

  it("scan output carries no fragment of the three secrets (with and without builtin)", async () => {
    const root = path.join(temp, "m1-scan");
    fs.mkdirSync(root, { recursive: true });
    const body = cases.map((secret, index) => `creds ${keyid}${index} ${secret}`).join("\n");
    fs.writeFileSync(path.join(root, "attack.txt"), `${body}\n`);
    const real = fs.realpathSync(root);
    const output = writeOutput(
      "m1-output",
      `${cases.map((secret, index) => thLine(`${real}/attack.txt`, index + 1, "AWS", `${keyid}${index}`, `${keyid}${index}${secret}`)).join("\n")}\n`,
    );
    for (const engines of [["trufflehog"], ["builtin", "trufflehog"]] as const) {
      const dir = path.join(temp, `bin-m1-${engines.length}`);
      fakeTrufflehog(dir, { output });
      const result = await scanProject({ root: real, offline: true, engines: [...engines], pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter) });
      const text = readAllOutputFiles(result.runDir);
      for (const secret of cases) {
        for (let at = 0; at + 8 <= secret.length; at += 1) expect(text, secret).not.toContain(secret.slice(at, at + 8));
      }
    }
  });

  it("holdsSecretWindow sees a value whole or any 8-character window of it", () => {
    expect(holdsSecretWindow("x Sh0rtS3c y", ["Sh0rtS3cr3t9"])).toBe(true);
    expect(holdsSecretWindow("x abcd y", ["abcd"])).toBe(true);
    expect(holdsSecretWindow("x Sh****t9 y", ["Sh0rtS3cr3t9"])).toBe(false);
  });
});

describe("re-verification NEW-M2: exclude patterns are anchored at the scan root", () => {
  it("a project under /x/build/proj is scanned; its own build/, node_modules/ and .git/ are not", () => {
    const patterns = trufflehogExcludePatterns("/x/build/proj").split("\n").filter(Boolean);
    const excluded = (file: string) => patterns.some((pattern) => goRegex(pattern).test(file));
    expect(excluded("/x/build/proj/src/app.js")).toBe(false);
    expect(excluded("/x/build/proj/attack.txt")).toBe(false);
    expect(excluded("/x/build/proj/build/out.js")).toBe(true);
    expect(excluded("/x/build/proj/src/node_modules/pkg/a.js")).toBe(true);
    expect(excluded("/x/build/proj/.git/config")).toBe(true);
    expect(excluded("/x/build/proj/Node_Modules/pkg/a.js")).toBe(true);
    // Outside the root: never matched by the absolute form.
    expect(excluded("/other/node_modules/a.js")).toBe(false);
    // The root is a literal (dots and brackets escaped).
    const dotted = trufflehogExcludePatterns("/x/a.b[1]/proj").split("\n").filter(Boolean);
    expect(dotted.some((pattern) => goRegex(pattern).test("/x/aXb11/proj/node_modules/a.js"))).toBe(false);
    expect(dotted.some((pattern) => goRegex(pattern).test("/x/a.b[1]/proj/node_modules/a.js"))).toBe(true);
  });
});

describe("0.6.1: TruffleHog against the real 3.100.1 binary", () => {
  // Synthetic values in the shape of what TruffleHog 3.100.1 reported on
  // wrongsecrets, terragoat and kubernetes-goat (never one string in the source).
  const PASSWORD = ["Fake", "Passw0rd", "2024", "!"].join("");
  const HOST = ["db", "example", "invalid"].join(".");
  const PG_URL = `postgresql://dbadmin:${PASSWORD}@${HOST}:5432`;
  const JDBC_URL = `jdbc:postgresql://${HOST}:5432/userdb?user=dbadmin&password=${PASSWORD}&ssl=true`;
  const INTEGRITY = ["sha512-", "Qm9ndXNJbnRlZ3JpdHlIYXNo", "Rm9yQ29kZUF1ZGl0VGVzdHMw", "MTIzNDU2Nzg5MGFiY2RlZmdo", "aWprbG1ub3BxcnN0dXZ3eHl6", "QUJDREVGR0g=="].join("");
  const BOX_KEY = INTEGRITY.slice(20, 52);
  const URI_PASSWORD = ["not", "-re", "%40l"].join("");
  const URI_RAW = `https://deploybot:${URI_PASSWORD}@git.acme-corp.lan`;
  const SECRETS = [PASSWORD, PG_URL, JDBC_URL, BOX_KEY, URI_PASSWORD];

  function project(name: string): string {
    const root = path.join(temp, name);
    fs.mkdirSync(path.join(root, "src"), { recursive: true });
    fs.mkdirSync(path.join(root, "registry"), { recursive: true });
    fs.writeFileSync(path.join(root, "src", "Db.java"), `class Db {\n  String url = "${JDBC_URL}";\n}\n`);
    const lock = [
      "{",
      '  "name": "demo",',
      '  "version": "1.0.0",',
      '  "lockfileVersion": 3,',
      '  "requires": true,',
      '  "packages": {',
      '    "": { "name": "demo", "version": "1.0.0", "dependencies": { "left-pad": "1.3.0" } },',
      '    "node_modules/left-pad": {',
      '      "version": "1.3.0",',
      '      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",',
      `      "integrity": "${INTEGRITY}"`,
      "    }",
      "  }",
      "}",
      "",
    ].join("\n");
    fs.writeFileSync(path.join(root, "package-lock.json"), lock);
    fs.writeFileSync(path.join(root, "registry", "v2.tar.gz"), zlib.gzipSync(Buffer.from(`${"x\n".repeat(300)}url = ${URI_RAW}\n`)));
    return fs.realpathSync(root);
  }

  function recorded(root: string): string {
    return fs
      .readFileSync(path.join(RECORDED, "trufflehog-filesystem-3.100.jsonl"), "utf8")
      .split("@@ROOT@@").join(root)
      .split("@@PG_URL@@").join(PG_URL)
      .split("@@JDBC_URL@@").join(JDBC_URL)
      .split("@@BOX_KEY@@").join(BOX_KEY)
      .split("@@URI_RAW@@").join(URI_RAW)
      .split("@@URI_RAWV2@@").join(`${URI_RAW}/repo.git`)
      .split("@@URI_PASSWORD@@").join(URI_PASSWORD)
      .split("@@HOST@@").join(HOST);
  }

  function shellTool(dir: string, body: string): string {
    fs.mkdirSync(dir, { recursive: true });
    const exe = path.join(dir, "trufflehog");
    fs.writeFileSync(
      exe,
      `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "trufflehog 3.100.1"; exit 0; fi\necho "${PASSWORD} printed on stderr" >&2\n${body}\n`,
    );
    fs.chmodSync(exe, 0o755);
    return exe;
  }

  it("MEDIUM-2: a failing, crashing or slow TruffleHog gives a warning, without quoting its output", async () => {
    const root = project("th-fail");
    const failed = await runTrufflehog({ root, toolPath: shellTool(path.join(temp, "th-exit1"), "exit 1") });
    expect(failed).toMatchObject({ status: "failed", detail: "exit code 1" });
    expect(failed.warnings).toEqual(["trufflehog exited with code 1; its results were not used"]);
    const crashed = await runTrufflehog({ root, toolPath: shellTool(path.join(temp, "th-segv"), "kill -SEGV $$") });
    expect(crashed).toMatchObject({ status: "failed", detail: "killed by signal SIGSEGV" });
    expect(crashed.warnings).toEqual(["trufflehog was killed by signal SIGSEGV; its results were not used"]);
    const slow = await runTrufflehog({ root, toolPath: shellTool(path.join(temp, "th-slow"), "sleep 20"), timeoutMs: 500 });
    expect(slow).toMatchObject({ status: "timeout" });
    expect(slow.warnings).toEqual(["trufflehog timed out; its results were not used"]);
    for (const result of [failed, crashed, slow]) expect(result.warnings.join("\n")).not.toContain(PASSWORD);
  }, 30_000);

  it("MEDIUM-2: the warning reaches the scan's warnings and run.json", async () => {
    const root = project("th-fail-scan");
    const dir = path.join(temp, "th-exit1-scan");
    shellTool(dir, "exit 1");
    const result = await scanProject({
      root,
      offline: true,
      engines: ["builtin", "trufflehog"],
      pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
    });
    expect(result.coverage.engines.find((entry) => entry.name === "trufflehog")).toMatchObject({ status: "failed", detail: "exit code 1" });
    expect(result.coverage.warnings).toContain("trufflehog exited with code 1; its results were not used");
    const run = JSON.parse(fs.readFileSync(path.join(result.runDir, "run.json"), "utf8")) as { warnings: string[] };
    expect(run.warnings).toContain("trufflehog exited with code 1; its results were not used");
    expect(readAllOutputFiles(result.runDir)).not.toContain(PASSWORD);
  }, 60_000);

  it("LOW-1/LOW-2/LOW-3: lockfile hashes go to low, archive results to line 1, JDBC and Postgres of one URL are one finding", async () => {
    const root = project("th-lows");
    const dir = path.join(temp, "th-lows-bin");
    fakeTrufflehog(dir, { output: writeOutput("th-lows", recorded(root)) });
    const result = await scanProject({
      root,
      offline: true,
      engines: ["trufflehog"],
      pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter),
    });
    expect(result.coverage.engines.find((entry) => entry.name === "trufflehog")?.detail).toMatch(/^3 results, version 3\.90\.0,/);
    const db = result.findings.filter((finding) => finding.file === "src/Db.java");
    expect(db).toHaveLength(1);
    expect((db[0]?.provenance as { rules?: string[] }).rules?.sort()).toEqual(["jdbc", "postgres"]);
    expect(db[0]?.startLine).toBe(2);
    const lock = result.findings.find((finding) => finding.file === "package-lock.json") as Finding;
    expect(lock).toMatchObject({ ruleId: "trufflehog-box", startLine: 11, confidence: "low", confidenceOriginal: "medium" });
    expect(lock.adjustments).toContain("generated-lockfile");
    const archive = result.findings.find((finding) => finding.file === "registry/v2.tar.gz") as Finding;
    // TruffleHog said line 287 (of the decompressed member).
    // Only the line moves; the confidence stays (review round 1, MEDIUM-2).
    expect(archive).toMatchObject({ ruleId: "trufflehog-uri", startLine: 1, endLine: 1, confidence: "medium", evidence: "[redacted secret]" });
    expect(archive.adjustments).toBeUndefined();
    expect(archive.message).toContain("inside an archive or binary file");
    const outputs = readAllOutputFiles(result.runDir);
    for (const secret of SECRETS) expect(outputs.includes(secret), secret.length.toString()).toBe(false);
  }, 60_000);

  it("LOW-3: one password, two forms; different passwords on one line stay apart; never with a verified result", () => {
    expect(connectionPassword(PG_URL)).toBe(PASSWORD);
    expect(connectionPassword(JDBC_URL)).toBe(PASSWORD);
    expect(connectionPassword(`${JDBC_URL}\``)).toBe(PASSWORD);
    expect(connectionPassword("https://example.invalid/x")).toBeUndefined();
    const root = project("th-low3");
    const file = path.join(root, "src", "Db.java");
    const record = (detector: string, secret: string, verified = false): TrufflehogRecord => ({
      detector, decoder: "PLAIN", file, line: 2, verified, verificationError: false, secret,
    });
    const other = PG_URL.replace(PASSWORD, "AnotherFakePassw0rd");
    fs.writeFileSync(file, `class Db {\n  String url = "${JDBC_URL}"; String b = "${other}";\n}\n`);
    const apart = trufflehogFindings([record("JDBC", JDBC_URL), record("Postgres", other)], { root, verify: false });
    expect(apart.findings).toHaveLength(2);
    const verified = trufflehogFindings([record("JDBC", JDBC_URL), record("Postgres", PG_URL, true)], { root, verify: true });
    expect(verified.findings).toHaveLength(2);
    const one = trufflehogFindings([record("Postgres", PG_URL), record("JDBC", JDBC_URL)], { root, verify: false });
    expect(one.findings).toHaveLength(1);
    // The longer value is kept for the merge with the other engines.
    expect(one.secretValues.get(one.findings[0] as Finding)).toBe(JDBC_URL);
  });
});

describe("0.6.1 review round 1: TruffleHog", () => {
  const KEY = ["sk", "_live_", "51Hq8Zr2Lm4Xk9Tn3Vv7Pq2", "Wb6Yc1Ud5Ae0Rf"].join("");
  const record = (file: string, line: number, verified = false, detector = "Stripe"): string =>
    JSON.stringify({
      SourceMetadata: { Data: { Filesystem: { file, line } } },
      DetectorName: detector,
      DecoderName: "PLAIN",
      Verified: verified,
      Raw: KEY,
    });

  it("MEDIUM-2: a secret in a file with a NUL byte, a binary name, or over the size limit with binary content still counts", async () => {
    for (const untrusted of [false, true]) {
      const root = fs.realpathSync(fs.mkdtempSync(path.join(temp, "th-nul-")));
      fs.writeFileSync(path.join(root, "settings.env"), `\0\nA=1\nSTRIPE_KEY=${KEY}\n`);
      fs.writeFileSync(path.join(root, "notes.png"), `STRIPE_KEY=${KEY}\n`);
      // Over the inventory's 1 MiB limit, starting with a NUL byte: only the
      // binary check of the scan looks into it (review round 1, LOW-3).
      fs.writeFileSync(path.join(root, "tool.bin"), Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0]), Buffer.alloc(1_100_000, 0x41), Buffer.from(`\nK=${KEY}\n`)]));
      fs.writeFileSync(path.join(root, "clean.env"), `A=1\nSTRIPE_KEY=${KEY}\n`);
      const output = writeOutput(
        `th-nul-${untrusted}`,
        [record(path.join(root, "settings.env"), 3), record(path.join(root, "notes.png"), 1), record(path.join(root, "tool.bin"), 2), record(path.join(root, "clean.env"), 2)].join("\n"),
      );
      const dir = path.join(temp, `th-nul-bin-${untrusted}`);
      fakeTrufflehog(dir, { output });
      const result = await scanProject({ root, offline: true, untrusted, engines: ["trufflehog"], pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter) });
      const byFile = new Map(result.findings.map((finding) => [finding.file, finding]));
      expect(byFile.get("clean.env")).toMatchObject({ startLine: 2, confidence: "medium" });
      for (const file of ["settings.env", "notes.png", "tool.bin"]) {
        const finding = byFile.get(file) as Finding;
        expect(finding, `${file} ${untrusted}`).toMatchObject({ startLine: 1, confidence: "medium" });
        expect(finding.adjustments).toBeUndefined();
        expect(finding.message).toContain("inside an archive or binary file");
      }
      // All four count at the default --min-confidence medium.
      expect(result.findings.filter((finding) => finding.confidence !== "low")).toHaveLength(4);
      expectNoSecret(readAllOutputFiles(result.runDir));
      expect(readAllOutputFiles(result.runDir).includes(KEY)).toBe(false);
    }
  }, 60_000);

  it("LOW-1 narrowed: only an unverified package hash in a generated lockfile is lowered", () => {
    const integrity = ["sha512-", "Qm9ndXNJbnRlZ3JpdHlIYXNo", "Rm9yQ29kZUF1ZGl0VGVzdHMw", "MTIzNDU2Nzg5MGFiY2RlZmdo"].join("");
    const hashPart = integrity.slice(10, 42);
    expect(isLockfileHash(`      "integrity": "${integrity}"`, hashPart)).toBe(true);
    expect(isLockfileHash(`  checksum ${"ab12".repeat(16)}`, "ab12".repeat(8))).toBe(true);
    expect(isLockfileHash(`      "resolved": "https://u:${KEY}@registry.example/x.tgz"`, KEY)).toBe(false);
    expect(isLockfileHash(`      "integrity": "${integrity}"`, KEY)).toBe(false);
    // Review round 2 (probe8): a 40-hex token in URL userinfo is never a hash,
    // with or without a password, even beside a `#<sha>` fragment.
    const token = ["4f9c1e2b7a6d", "3c8e0f1a2b3c", "4d5e6f7a8b9c0d1e"].join("");
    const sha = "0123456789abcdef0123456789abcdef01234567";
    expect(isLockfileHash(`      "resolved": "git+https://${token}@github.com/acme/private.git#${sha}",`, token)).toBe(false);
    expect(isLockfileHash(`      "resolved": "git+https://${token}:x-oauth-basic@github.com/acme/private.git#${sha}",`, token)).toBe(false);
    expect(isLockfileHash(`      "resolved": "https://codeload.github.com/acme/p/tar.gz/${sha}#${sha}",`, sha)).toBe(true);
    expect(isLockfileHash(`      "note": "${sha}",`, sha)).toBe(false);
    // The anchored forms of the other lockfiles.
    expect(isLockfileHash(`  checksum: ${"ab12".repeat(32)}`, "ab12".repeat(8))).toBe(true);
    expect(isLockfileHash(`checksum = "${"cd34".repeat(16)}"`, "cd34".repeat(8))).toBe(true);
    expect(isLockfileHash(`    {file = "x-1.0.whl", hash = "sha256:${"ef56".repeat(16)}"},`, "ef56".repeat(8))).toBe(true);
    expect(isLockfileHash(`                "sha256:${"ef56".repeat(16)}",`, "ef56".repeat(8))).toBe(true);
    expect(isLockfileHash(`golang.org/x/net v0.1.0 h1:${"Ab3d".repeat(10)}=`, "Ab3d".repeat(6))).toBe(true);
    expect(isLockfileHash(`  resolution: {integrity: ${integrity}}`, hashPart)).toBe(true);
    const root = fs.realpathSync(fs.mkdtempSync(path.join(temp, "th-lock-")));
    const lock = path.join(root, "package-lock.json");
    fs.writeFileSync(lock, `{\n  "integrity": "${integrity}",\n  "resolved": "https://u:${KEY}@registry.example/x.tgz"\n}\n`);
    const rec = (secret: string, line: number, verified: boolean): TrufflehogRecord => ({
      detector: "Box", decoder: "PLAIN", file: lock, line, verified, verificationError: false, secret,
    });
    const fileKind = (relative: string) => (relative === "package-lock.json" ? ("lockfile" as const) : undefined);
    const result = trufflehogFindings([rec(hashPart, 2, false), rec(KEY, 3, false)], { root, verify: false, fileKind });
    expect(result.findings.find((finding) => finding.startLine === 2)).toMatchObject({ confidence: "low", adjustments: ["generated-lockfile"] });
    expect(result.findings.find((finding) => finding.startLine === 3)).toMatchObject({ confidence: "medium" });
    expect(result.findings.find((finding) => finding.startLine === 3)?.adjustments).toBeUndefined();
    // A verified result is never lowered, not even a hash-shaped one.
    const verified = trufflehogFindings([rec(hashPart, 2, true)], { root, verify: true, fileKind });
    expect(verified.findings[0]).toMatchObject({ confidence: "high", secretVerification: "verified" });
    expect(verified.findings[0]?.adjustments).toBeUndefined();
  });
});

describe("0.6.1 review round 2: TruffleHog", () => {
  it("MEDIUM-R2-2 (probe8): a token in a lockfile URL is never lowered and counts", async () => {
    const token = ["4f9c1e2b7a6d", "3c8e0f1a2b3c", "4d5e6f7a8b9c0d1e"].join("");
    const sha = "0123456789abcdef0123456789abcdef01234567";
    const root = fs.realpathSync(fs.mkdtempSync(path.join(temp, "th-lock-url-")));
    fs.writeFileSync(
      path.join(root, "package-lock.json"),
      `{\n  "name": "d",\n  "lockfileVersion": 3,\n  "packages": {\n    "node_modules/p": {\n      "version": "1.0.0",\n      "resolved": "git+https://${token}@github.com/acme/private.git#${sha}",\n      "integrity": "sha512-AAAA"\n    }\n  }\n}\n`,
    );
    const output = writeOutput(
      "th-lock-url",
      JSON.stringify({ SourceMetadata: { Data: { Filesystem: { file: path.join(root, "package-lock.json"), line: 7 } } }, DetectorName: "Github", DecoderName: "PLAIN", Verified: false, Raw: token }),
    );
    const dir = path.join(temp, "th-lock-url-bin");
    fakeTrufflehog(dir, { output });
    const result = await scanProject({ root, offline: true, engines: ["builtin", "trufflehog"], pathEnv: [dir, process.env.PATH ?? ""].join(path.delimiter) });
    const github = result.findings.find((finding) => finding.ruleId === "trufflehog-github") as Finding;
    expect(github).toMatchObject({ startLine: 7, confidence: "medium" });
    expect(github.adjustments).toBeUndefined();
    expect(readAllOutputFiles(result.runDir).includes(token)).toBe(false);
  }, 60_000);
});
