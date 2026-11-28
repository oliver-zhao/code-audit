import fs from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { verifyFix } from "../src/fixVerify.js";
import { hashLines, mapLineRange, LINE_SNAPSHOT_FILE } from "../src/lineSnapshot.js";
import { lineMatches } from "../src/lineDiff.js";
import { addFinding, loadRun, readVerdicts, recordVerdict, runStatus } from "../src/runstore.js";
import { scanProject } from "../src/scan.js";
import type { HttpClient } from "../src/sca.js";
import { spawnSync } from "node:child_process";
import { CLI, cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("verify-fix");
afterAll(() => cleanup(temp));

let counter = 0;
function project(files: Record<string, string>): string {
  counter += 1;
  const root = path.join(temp, `p${counter}`);
  for (const [name, content] of Object.entries(files)) writeFile(root, name, content);
  return root;
}

async function scan(root: string, extra: Partial<Parameters<typeof scanProject>[0]> = {}) {
  return scanProject({ root, offline: true, engines: ["builtin"], noBaseline: true, ...extra });
}

function findingOf(result: Awaited<ReturnType<typeof scan>>, ruleId: string) {
  const finding = [...result.findings, ...result.hotspots].find((candidate) => candidate.ruleId === ruleId);
  if (!finding) throw new Error(`no ${ruleId} in ${[...result.findings, ...result.hotspots].map((f) => f.ruleId).join(", ")}`);
  return finding;
}

const filler = (n: number): string => Array.from({ length: n }, (_, i) => `value_${i} = ${i}`).join("\n");

const TLS_APP = `import requests\n\n\ndef fetch(url):\n    return requests.get(url, verify=False)\n`;
const YAML_APP = `import yaml\n\n\ndef load(data):\n    return yaml.load(data)\n`;

describe("line mapping", () => {
  it("maps old lines to their new positions with the line diff", () => {
    const old = hashLines("a\nb\nc\nd\ne\n", "s");
    const moved = hashLines("x\ny\na\nb\nc\nd\ne\n", "s");
    expect(mapLineRange(old, moved, 3, 3)).toEqual({ from: 5, to: 5, exact: true });
    const changed = hashLines("a\nb\nC\nd\ne\n", "s");
    expect(mapLineRange(old, changed, 3, 3)).toEqual({ from: 3, to: 3, exact: false });
    const deleted = hashLines("a\nb\nd\ne\n", "s");
    expect(mapLineRange(old, deleted, 3, 3)).toMatchObject({ from: 2, to: 3 });
    expect(Array.from(lineMatches(["a", "b", "c"], ["b", "c", "a"]) ?? [])).toEqual([-1, 0, 1]);
    expect(lineMatches(["a"], ["b"], { maxLines: 0 })).toBeUndefined();
  });

  it("writes a line snapshot of the files with findings, without source text", async () => {
    const root = project({ "app.py": TLS_APP, "clean.py": "x = 1\n" });
    const result = await scan(root);
    const snapshot = JSON.parse(fs.readFileSync(path.join(result.runDir, LINE_SNAPSHOT_FILE), "utf8"));
    expect(Object.keys(snapshot.files)).toEqual(["app.py"]);
    expect(snapshot.files["app.py"].lineCount).toBe(5);
    expect(snapshot.files["app.py"].hashes).toHaveLength(5 * 12);
    expect(JSON.stringify(snapshot)).not.toContain("verify");
  });
});

describe("verify-fix with the built-in rules", () => {
  it("reports fixed after the patch and records it without changing the verdict", async () => {
    const root = project({ "app.py": TLS_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-tls-disabled");
    recordVerdict(result.runId, finding.id, { status: "confirmed", rationale: "verify=False on an outbound call", reviewer: "a" }, { root });
    fs.writeFileSync(path.join(root, "app.py"), TLS_APP.replace("verify=False", "verify=True"));
    const check = await verifyFix(result.runId, finding.id, { root });
    expect(check.checks[0]).toMatchObject({ result: "fixed", reason: "no-match", engine: "builtin-rules" });
    expect(check.recorded).toBe(1);
    const document = readVerdicts(result.runDir);
    expect(document.entries).toHaveLength(1);
    expect(document.fixes?.[0]).toMatchObject({ type: "fix", fingerprint: finding.fingerprint, result: "fixed" });
    const run = loadRun(result.runId, { root });
    expect(run.verdicts[finding.fingerprint]?.status).toBe("confirmed");
    // The report, findings.json and SARIF show it.
    expect(fs.readFileSync(path.join(result.runDir, "report.md"), "utf8")).toContain("## ");
    expect(fs.readFileSync(path.join(result.runDir, "report.md"), "utf8")).toContain("Fix verification");
    const findingsJson = JSON.parse(fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8"));
    expect(findingsJson.findings[0].fixVerification).toMatchObject({ result: "fixed", checks: 1 });
    const sarif = JSON.parse(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8"));
    expect(sarif.runs[0].results[0].properties.fixVerification).toMatchObject({ result: "fixed", engine: "builtin-rules" });
    // A later verdict keeps the fix records.
    recordVerdict(result.runId, finding.id, { status: "likely", rationale: "still think so", reviewer: "a" }, { root });
    expect(readVerdicts(result.runDir).fixes).toHaveLength(1);
    expect(runStatus(result.runId, { root }).phase).toBe("complete");
  });

  it("is still_vulnerable when nothing changed, when the line moved, or when only a variable was renamed", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({
      result: "still_vulnerable",
      reason: "same-fingerprint",
    });
    fs.writeFileSync(path.join(root, "app.py"), `${filler(40)}\n${YAML_APP}`);
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({
      result: "still_vulnerable",
      reason: "same-fingerprint",
    });
    fs.writeFileSync(path.join(root, "app.py"), `${filler(40)}\n${YAML_APP.replace(/data/g, "payload")}`);
    const renamed = (await verifyFix(result.runId, finding.id, { root })).checks[0];
    expect(renamed).toMatchObject({ result: "still_vulnerable", reason: "nearby-match" });
    expect(renamed?.newFingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(renamed?.newFingerprint).not.toBe(finding.fingerprint);
    expect(readVerdicts(result.runDir).fixes).toHaveLength(3);
  });

  it("does not count a suppression comment as a fix", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "app.py"), YAML_APP.replace("yaml.load(data)", "yaml.load(data)  # code-audit:ignore py-yaml-load -- reviewed"));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({
      result: "inconclusive",
      reason: "suppressed-not-fixed",
    });
  });

  it("reports a removed file as removed, and code moved to another file as still vulnerable", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.rmSync(path.join(root, "app.py"));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "inconclusive", reason: "removed" });
    writeFile(root, "lib/other.py", YAML_APP);
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({
      result: "still_vulnerable",
      reason: "moved",
    });
    // Also when the original file stays and only loses the call.
    writeFile(root, "app.py", YAML_APP.replace("yaml.load(data)", "yaml.safe_load(data)"));
    const check = (await verifyFix(result.runId, finding.id, { root })).checks[0];
    expect(check).toMatchObject({ result: "still_vulnerable", reason: "moved" });
    expect(check?.detail).toContain("lib/other.py");
  });

  it("is inconclusive when the fix adds the same kind of vulnerability elsewhere in the file", async () => {
    const root = project({ "app.py": `${YAML_APP}${filler(80)}\n` });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    const patched = `${YAML_APP.replace("yaml.load(data)", "yaml.safe_load(data)")}${filler(80)}\ndef other(blob):\n    return yaml.load(blob)\n`;
    fs.writeFileSync(path.join(root, "app.py"), patched);
    const check = (await verifyFix(result.runId, finding.id, { root })).checks[0];
    expect(check).toMatchObject({ result: "inconclusive", reason: "same-rule-elsewhere" });
    expect(check?.detail).toContain("app.py:87");
  });

  it("is inconclusive when another rule of the group still matches near the original lines", async () => {
    const source = "import subprocess\n\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n";
    const root = project({ "app.py": source });
    const result = await scan(root);
    const finding = findingOf(result, "py-subprocess-shell");
    fs.writeFileSync(path.join(root, "app.py"), source.replace("cmd, shell=True", '"make clean", shell=True'));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({
      result: "inconclusive",
      reason: "group-rule-nearby",
    });
    fs.writeFileSync(path.join(root, "app.py"), source.replace("cmd, shell=True", "[cmd], shell=False"));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "fixed" });
  });

  it("refuses a symbolic link, a binary file and an oversized file", async () => {
    const root = project({ "app.py": YAML_APP, "clean.py": "x = 1\n" });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.rmSync(path.join(root, "app.py"));
    fs.symlinkSync(path.join(root, "clean.py"), path.join(root, "app.py"));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "inconclusive", reason: "symlink" });
    fs.rmSync(path.join(root, "app.py"));
    fs.writeFileSync(path.join(root, "app.py"), Buffer.from([0x70, 0, 0, 1, 2]));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "inconclusive", reason: "binary" });
    fs.writeFileSync(path.join(root, "app.py"), `${"#".repeat(1024 * 1024 + 10)}\n`);
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "inconclusive", reason: "too-large" });
  });

  it("does not take a file-level condition of the rule for a fix", async () => {
    // py-yaml-load does not apply to a file that mentions ruamel (fileAbsentPattern).
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "app.py"), `# uses ruamel\n${YAML_APP}`);
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({
      result: "inconclusive",
      reason: "rule-no-longer-applies",
    });
  });

  it("checks every confirmed or likely finding with all, and needs one finding or all", async () => {
    const root = project({ "a.py": TLS_APP, "b.py": YAML_APP });
    const result = await scan(root);
    const tls = findingOf(result, "py-tls-disabled");
    const yaml = findingOf(result, "py-yaml-load");
    recordVerdict(result.runId, tls.id, { status: "confirmed", rationale: "r", reviewer: "a" }, { root });
    recordVerdict(result.runId, yaml.id, { status: "likely", rationale: "r", reviewer: "a" }, { root });
    fs.writeFileSync(path.join(root, "a.py"), TLS_APP.replace("verify=False", "verify=True"));
    const all = await verifyFix(result.runId, undefined, { root, all: true });
    expect(all.checks.map((check) => `${check.ruleId}:${check.result}`).sort()).toEqual([
      "py-tls-disabled:fixed",
      "py-yaml-load:still_vulnerable",
    ]);
    expect(all.summary).toEqual({ fixed: 1, still_vulnerable: 1, inconclusive: 0 });
    await expect(verifyFix(result.runId, undefined, { root })).rejects.toThrow(/one finding id, or pass --all/);
    await expect(verifyFix(result.runId, tls.id, { root, all: true })).rejects.toThrow(/not both/);
    await expect(verifyFix(result.runId, "AUD-0000-9999", { root })).rejects.toThrow(/not found/);
  });

  it("is inconclusive for an agent finding without a rule and works without a line snapshot", async () => {
    const root = project({ "app.py": `${YAML_APP}x = 1\n` });
    const result = await scan(root);
    const added = addFinding(
      result.runId,
      { file: "app.py", startLine: 6, title: "Odd", severity: "high", cwe: "CWE-20", rationale: "manual" },
      { root },
    );
    expect((await verifyFix(result.runId, added.finding.id, { root })).checks[0]).toMatchObject({ result: "inconclusive", reason: "no-engine" });
    fs.rmSync(path.join(result.runDir, LINE_SNAPSHOT_FILE));
    const finding = findingOf(result, "py-yaml-load");
    const check = await verifyFix(result.runId, finding.id, { root });
    expect(check.checks[0]).toMatchObject({ result: "still_vulnerable" });
    expect(check.notices.join("\n")).toContain("no lines.json");
  });

  it("keeps at most 50 records per finding", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    for (let index = 0; index < 50; index += 1) {
      await verifyFix(result.runId, finding.id, { root, noRecord: false });
    }
    const last = await verifyFix(result.runId, finding.id, { root });
    expect(last.recorded).toBe(0);
    expect(last.notices.join("\n")).toContain("not stored");
    expect(readVerdicts(result.runDir).fixes).toHaveLength(50);
  }, 60_000);
});

describe("verify-fix with the secret detectors and the dependency check", () => {
  it("re-runs the built-in secret detectors on the file", async () => {
    const key = `AKIA${"Q7RT2KLM9WXZB4HN"}`;
    const root = project({ "config.py": `import os\n\nAWS_ACCESS_KEY_ID = "${key}"\n` });
    const result = await scan(root);
    const finding = result.findings.find((candidate) => candidate.category === "secrets");
    expect(finding).toBeDefined();
    if (!finding) return;
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "still_vulnerable" });
    fs.writeFileSync(path.join(root, "config.py"), 'import os\n\nAWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n');
    const fixed = (await verifyFix(result.runId, finding.id, { root })).checks[0];
    expect(fixed).toMatchObject({ result: "fixed", engine: "builtin-secrets" });
    expect(fixed?.detail).toContain("rotate");
    expect(JSON.stringify(readVerdicts(result.runDir))).not.toContain(key);
  });

  it("re-queries the dependency file, and is inconclusive offline", async () => {
    const lock = (version: string): string =>
      JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "app", version: "1.0.0" }, "node_modules/lodash": { version } } });
    const root = project({ "package-lock.json": lock("4.17.15"), "package.json": '{"name":"app","version":"1.0.0"}' });
    const http = (vulnerable: (version: string) => boolean): HttpClient => ({
      async postJson(_url, body) {
        const queries = (body as { queries: Array<{ version?: string }> }).queries;
        return { results: queries.map((query) => (vulnerable(query.version ?? "") ? { vulns: [{ id: "GHSA-test-0001" }] } : {})) };
      },
      async getJson() {
        return {
          id: "GHSA-test-0001",
          summary: "Prototype pollution",
          affected: [{ ranges: [{ events: [{ fixed: "4.17.19" }] }] }],
          database_specific: { severity: "HIGH" },
        };
      },
    });
    const result = await scanProject({ root, engines: ["builtin"], noBaseline: true, http: http((v) => v === "4.17.15") });
    const finding = result.findings.find((candidate) => candidate.category === "sca");
    expect(finding).toBeDefined();
    if (!finding) return;
    expect((await verifyFix(result.runId, finding.id, { root, offline: true })).checks[0]).toMatchObject({ result: "inconclusive", reason: "offline" });
    const vulnerable = http((v) => v === "4.17.15");
    expect((await verifyFix(result.runId, finding.id, { root, http: vulnerable })).checks[0]).toMatchObject({ result: "still_vulnerable" });
    fs.writeFileSync(path.join(root, "package-lock.json"), lock("4.17.21"));
    expect((await verifyFix(result.runId, finding.id, { root, http: vulnerable })).checks[0]).toMatchObject({ result: "fixed", engine: "osv" });
  });

  it("is inconclusive for an external engine that is not installed", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    const findingsPath = path.join(result.runDir, "findings.json");
    const document = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
    document.findings[0].provenance.engine = "opengrep";
    fs.writeFileSync(findingsPath, JSON.stringify(document));
    expect((await verifyFix(result.runId, finding.id, { root, pathEnv: path.join(temp, "no-tools") })).checks[0]).toMatchObject({
      result: "inconclusive",
      reason: "engine-unavailable",
    });
    document.findings[0].provenance.engine = "sarif-import";
    fs.writeFileSync(findingsPath, JSON.stringify(document));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "inconclusive", reason: "no-engine" });
    document.findings[0].provenance.engine = "gitleaks-history";
    fs.writeFileSync(findingsPath, JSON.stringify(document));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "inconclusive", reason: "history-finding" });
  });

  it("inherits --untrusted: a finding in a default-excluded directory is checked", async () => {
    const root = project({ "dist/app.py": YAML_APP });
    const result = await scan(root, { untrusted: true });
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "dist/app.py"), YAML_APP.replace("yaml.load(data)", "yaml.safe_load(data)"));
    expect((await verifyFix(result.runId, finding.id, { root })).checks[0]).toMatchObject({ result: "fixed" });
  });
});

describe("verify-fix with Opengrep (fake executable)", () => {
  // A fake opengrep: prints its arguments to args.log and reports one hit of
  // py-opengrep-eval when the scanned file still contains "eval(".
  function fakeOpengrep(dir: string): void {
    fs.mkdirSync(dir, { recursive: true });
    // The repository's package.json says "type": "module"; the fake is CommonJS.
    fs.writeFileSync(path.join(dir, "package.json"), '{"type":"commonjs"}\n');
    const target = path.join(dir, "opengrep");
    fs.writeFileSync(
      target,
      [
        `#!${process.execPath}`,
        "const fs = require('fs'); const path = require('path');",
        "const args = process.argv.slice(2);",
        "if (args.includes('--version')) { process.stdout.write('1.0.0\\n'); process.exit(0); }",
        "fs.appendFileSync(path.join(__dirname, 'args.log'), JSON.stringify(args) + '\\n');",
        "const last = args[args.length - 1];",
        "const file = last.endsWith('.py') ? last : path.join(last, 'app.py');",
        "const text = fs.readFileSync(file, 'utf8');",
        "const lines = text.split('\\n');",
        "const index = lines.findIndex((line) => line.includes('eval('));",
        "const results = index < 0 ? [] : [{ check_id: 'x.py-opengrep-eval', path: last.endsWith('.py') ? last : 'app.py', start: { line: index + 1 }, end: { line: index + 1 }, extra: { severity: 'ERROR', lines: lines[index], message: 'eval', metadata: { confidence: 'HIGH' } } }];",
        "fs.writeSync(1, JSON.stringify({ results, errors: [] }));",
        "process.exit(results.length ? 1 : 0);",
        "",
      ].join("\n"),
    );
    fs.chmodSync(target, 0o755);
  }

  it("runs only the finding's rule on only the finding's file", async () => {
    const bin = path.join(temp, "fake-opengrep");
    fakeOpengrep(bin);
    const source = "def run(user_input):\n    return eval(user_input)\n";
    const root = project({ "app.py": source });
    const result = await scanProject({ root, offline: true, engines: ["opengrep"], noBaseline: true, pathEnv: bin });
    const finding = result.findings.find((candidate) => candidate.ruleId === "py-opengrep-eval");
    expect(finding?.provenance.engine, JSON.stringify(result.warnings) + JSON.stringify(result.coverage.engines)).toBe("opengrep");
    if (!finding) return;
    expect((await verifyFix(result.runId, finding.id, { root, pathEnv: bin })).checks[0]).toMatchObject({ result: "still_vulnerable" });
    const calls = fs.readFileSync(path.join(bin, "args.log"), "utf8").trim().split("\n").map((line) => JSON.parse(line) as string[]);
    const last = calls[calls.length - 1] as string[];
    expect(last[last.length - 1]).toBe(fs.realpathSync(path.join(root, "app.py")));
    const config = last[last.indexOf("--config") + 1] as string;
    expect(path.basename(config)).toMatch(/^code-audit-verify-/);
    expect(fs.existsSync(config)).toBe(false);
    fs.writeFileSync(path.join(root, "app.py"), "def run(user_input):\n    return int(user_input)\n");
    expect((await verifyFix(result.runId, finding.id, { root, pathEnv: bin })).checks[0]).toMatchObject({ result: "fixed", engine: "opengrep" });
    fs.writeFileSync(path.join(root, "app.py"), "def run(user_input):\n    return int(user_input)  # nosemgrep\n");
    expect((await verifyFix(result.runId, finding.id, { root, pathEnv: bin })).checks[0]).toMatchObject({
      result: "inconclusive",
      reason: "suppressed-not-fixed",
    });
  });
});

describe("code-audit verify-fix (CLI)", () => {
  it("prints the result, exits 0 only when every check is fixed, and refuses bad arguments", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    const cli = (args: string[]) => spawnSync(process.execPath, [CLI, ...args], { cwd: root, encoding: "utf8", timeout: 60_000 });
    const before = cli(["verify-fix", result.runId, finding.id]);
    expect(before.status).toBe(1);
    expect(before.stdout).toContain(`${finding.id} still_vulnerable (same-fingerprint) py-yaml-load app.py:5`);
    fs.writeFileSync(path.join(root, "app.py"), YAML_APP.replace("yaml.load(data)", "yaml.safe_load(data)"));
    const after = cli(["verify-fix", result.runId, finding.id, "--json"]);
    expect(after.status).toBe(0);
    const parsed = JSON.parse(after.stdout) as { summary: Record<string, number>; checks: Array<{ result: string }> };
    expect(parsed.summary.fixed).toBe(1);
    expect(cli(["verify-fix", result.runId]).status).toBe(2);
    expect(cli(["verify-fix", result.runId, finding.id, "--all"]).status).toBe(2);
    const all = cli(["verify-fix", result.runId, "--all"]);
    expect(all.status).toBe(1);
    expect(all.stdout).toContain("Checked 0");
  });
});
