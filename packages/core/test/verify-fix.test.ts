import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it } from "vitest";
import { verifyFix, type FixCheck } from "../src/fixVerify.js";
import { hashLines, mapLineRange, recordsDigest, LINE_SNAPSHOT_FILE } from "../src/lineSnapshot.js";
import { lineMatches } from "../src/lineDiff.js";
import { addFinding, loadRun, readVerdicts, recordVerdict, renderRunReport, runStatus } from "../src/runstore.js";
import { scanProject } from "../src/scan.js";
import type { HttpClient } from "../src/sca.js";
import { CLI, RULES_DIR, cleanup, makeTempDir, writeFile } from "./helpers.js";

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

async function check(runId: string, id: string, root: string, extra: Parameters<typeof verifyFix>[2] = {}): Promise<FixCheck> {
  return (await verifyFix(runId, id, { root, ...extra })).checks[0] as FixCheck;
}

/** Edit run files of a test run and record the digest again, as if the scan had written them. */
function reseal(runDir: string, root: string): void {
  const runPath = path.join(runDir, "run.json");
  const record = JSON.parse(fs.readFileSync(runPath, "utf8"));
  const run = loadRun(path.basename(runDir), { root });
  record.integrity.records = recordsDigest([...run.findings, ...run.hotspots]);
  fs.writeFileSync(runPath, JSON.stringify(record));
  const verdictsPath = path.join(runDir, "verdicts.json");
  if (fs.existsSync(verdictsPath)) {
    const verdicts = JSON.parse(fs.readFileSync(verdictsPath, "utf8"));
    delete verdicts.runFiles;
    fs.writeFileSync(verdictsPath, JSON.stringify(verdicts));
  }
}

const filler = (n: number): string => Array.from({ length: n }, (_, i) => `value_${i} = ${i}`).join("\n");

const TLS_APP = `import requests\n\n\ndef fetch(url):\n    return requests.get(url, verify=False)\n`;
const YAML_APP = `import yaml\n\n\ndef load(data):\n    return yaml.load(data)\n`;
const OS_APP = `import os\n\n\ndef run(cmd):\n    return os.system(cmd)\n`;
const SHELL_APP = "import subprocess\n\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n";
// Fake GitHub token (not a real credential): ghp_ plus 36 letters and digits.
const GH_TOKEN = ["ghp_", "R8x2Kq7Lm3Np9Vt4", "Wz6Yb1Cd5Fg0Hj2Ue8Ai"].join("");

describe("line mapping", () => {
  it("maps old lines to their new positions with the line diff", () => {
    const old = hashLines("a\nb\nc\nd\ne\n", "s");
    expect(mapLineRange(old, hashLines("x\ny\na\nb\nc\nd\ne\n", "s"), 3, 3)).toEqual({ from: 5, to: 5, exact: true });
    expect(mapLineRange(old, hashLines("a\nb\nC\nd\ne\n", "s"), 3, 3)).toEqual({ from: 3, to: 3, exact: false });
    expect(mapLineRange(old, hashLines("a\nb\nd\ne\n", "s"), 3, 3)).toMatchObject({ from: 2, to: 3 });
    expect(Array.from(lineMatches(["a", "b", "c"], ["b", "c", "a"]) ?? [])).toEqual([-1, 0, 1]);
    expect(lineMatches(["a"], ["b"], { maxLines: 0 })).toBeUndefined();
  });

  it("writes a line snapshot without source text, the tool configuration and a digest into run.json", async () => {
    const root = project({ "app.py": TLS_APP, "clean.py": "x = 1\n", "conf.py": `TOKEN = "${GH_TOKEN}"\n` });
    const result = await scan(root);
    const text = fs.readFileSync(path.join(result.runDir, LINE_SNAPSHOT_FILE), "utf8");
    const snapshot = JSON.parse(text);
    expect(Object.keys(snapshot.files).sort()).toEqual(["app.py", "conf.py"]);
    expect(snapshot.files["app.py"].hashes).toHaveLength(5 * 12);
    expect(Object.values(snapshot.secrets ?? {})).toHaveLength(1);
    expect(text).not.toContain("verify");
    expect(text).not.toContain(GH_TOKEN);
    const run = JSON.parse(fs.readFileSync(path.join(result.runDir, "run.json"), "utf8"));
    expect(run.toolConfig[".gitleaks.toml"]).toBeNull();
    expect(run.integrity.records).toMatch(/^[a-f0-9]{64}$/);
  });
});

describe("verify-fix with the built-in rules", () => {
  it("reports not_detected after the patch, never 'fixed', and records it without changing the verdict", async () => {
    const root = project({ "app.py": TLS_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-tls-disabled");
    recordVerdict(result.runId, finding.id, { status: "confirmed", rationale: "verify=False on an outbound call", reviewer: "a" }, { root });
    fs.writeFileSync(path.join(root, "app.py"), TLS_APP.replace("    return requests.get(url, verify=False)", "    return requests.get(url)"));
    const outcome = await verifyFix(result.runId, finding.id, { root });
    expect(outcome.checks[0]).toMatchObject({ result: "not_detected", reason: "no-match", engine: "builtin-rules", passed: true });
    expect(outcome.checks[0]?.fileSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(outcome.passed).toBe(true);
    const document = readVerdicts(result.runDir);
    expect(document.entries).toHaveLength(1);
    expect(document.fixes?.[0]).toMatchObject({ type: "fix", fingerprint: finding.fingerprint, result: "not_detected" });
    expect(document.runFiles?.records).toMatch(/^[a-f0-9]{64}$/);
    expect(loadRun(result.runId, { root }).verdicts[finding.fingerprint]?.status).toBe("confirmed");
    const report = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    expect(report).toContain("Fix verification");
    expect(report).toContain("NOT proof of a fix");
    const sarif = JSON.parse(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8"));
    expect(sarif.runs[0].columnKind).toBe("utf16CodeUnits");
    expect(sarif.runs[0].results[0].properties.fixVerification).toMatchObject({ result: "not_detected" });
    const all = [report, JSON.stringify(sarif), fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8"), JSON.stringify(outcome)].join("\n");
    expect(all).not.toMatch(/"fixed"|\*\*fixed\*\*/);
    recordVerdict(result.runId, finding.id, { status: "likely", rationale: "still think so", reviewer: "a" }, { root });
    expect(readVerdicts(result.runDir).fixes).toHaveLength(1);
    expect(runStatus(result.runId, { root }).phase).toBe("complete");
  });

  it("passes the rule's own safe form (residueSafe) and warns about residue for anything else", async () => {
    const root = project({ "app.py": TLS_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-tls-disabled");
    fs.writeFileSync(path.join(root, "app.py"), TLS_APP.replace("verify=False", "verify=True"));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "not_detected", passed: true });
    fs.writeFileSync(path.join(root, "app.py"), TLS_APP.replace("verify=False", "verify=CHECK"));
    const outcome = await check(result.runId, finding.id, root);
    expect(outcome).toMatchObject({ result: "not_detected", passed: false });
    expect(outcome.residue?.[0]).toMatchObject({ kind: "token", token: "verify", line: 5 });
  });

  it("is still_vulnerable when nothing changed, when the line moved, or when only a variable was renamed", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "still_vulnerable", reason: "same-fingerprint" });
    fs.writeFileSync(path.join(root, "app.py"), `${filler(40)}\n${YAML_APP}`);
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "still_vulnerable", reason: "same-fingerprint" });
    fs.writeFileSync(path.join(root, "app.py"), `${filler(40)}\n${YAML_APP.replace(/data/g, "payload")}`);
    const renamed = await check(result.runId, finding.id, root);
    expect(renamed).toMatchObject({ result: "still_vulnerable", reason: "nearby-match" });
    expect(renamed.newFingerprint).not.toBe(finding.fingerprint);
  });

  it("does not count a suppression comment as a fix", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "app.py"), YAML_APP.replace("yaml.load(data)", "yaml.load(data)  # code-audit:ignore py-yaml-load -- reviewed"));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "suppressed-not-fixed" });
  });

  it("is still_vulnerable when the fix adds the same kind of vulnerability elsewhere in the file", async () => {
    const root = project({ "app.py": `${YAML_APP}${filler(80)}\n` });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(
      path.join(root, "app.py"),
      `${YAML_APP.replace("yaml.load(data)", "yaml.safe_load(data)")}${filler(80)}\ndef other(blob):\n    return yaml.load(blob)\n`,
    );
    const outcome = await check(result.runId, finding.id, root);
    expect(outcome).toMatchObject({ result: "still_vulnerable", reason: "moved-or-new" });
    expect(outcome.detail).toContain("app.py:87");
  });

  it("is still_vulnerable when another rule of the group now matches the same code", async () => {
    const root = project({ "app.py": SHELL_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-subprocess-shell");
    fs.writeFileSync(path.join(root, "app.py"), SHELL_APP.replace("cmd, shell=True", '"make clean", shell=True'));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "still_vulnerable", reason: "nearby-match" });
    fs.writeFileSync(path.join(root, "app.py"), SHELL_APP.replace("cmd, shell=True", "[cmd]"));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "not_detected" });
  });

  it("refuses a symbolic link, a binary file and an oversized file, and a removed file is not not_detected", async () => {
    const root = project({ "app.py": YAML_APP, "clean.py": "x = 1\n" });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.rmSync(path.join(root, "app.py"));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "removed" });
    fs.symlinkSync(path.join(root, "clean.py"), path.join(root, "app.py"));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "symlink" });
    fs.rmSync(path.join(root, "app.py"));
    fs.writeFileSync(path.join(root, "app.py"), Buffer.from([0x70, 0, 0, 1, 2]));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "binary" });
    fs.writeFileSync(path.join(root, "app.py"), `${"#".repeat(1024 * 1024 + 10)}\n`);
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "too-large" });
  });

  it("does not take a file-level condition of the rule for a fix", async () => {
    // py-yaml-load does not apply to a file that mentions ruamel (fileAbsentPattern).
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "app.py"), `# uses ruamel\n${YAML_APP}`);
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "rule-no-longer-applies" });
  });

  it("checks every confirmed or likely finding with all, and needs one finding or all", async () => {
    const root = project({ "a.py": TLS_APP, "b.py": YAML_APP });
    const result = await scan(root);
    const tls = findingOf(result, "py-tls-disabled");
    const yaml = findingOf(result, "py-yaml-load");
    recordVerdict(result.runId, tls.id, { status: "confirmed", rationale: "r", reviewer: "a" }, { root });
    recordVerdict(result.runId, yaml.id, { status: "likely", rationale: "r", reviewer: "a" }, { root });
    fs.writeFileSync(path.join(root, "a.py"), "import requests\n");
    const all = await verifyFix(result.runId, undefined, { root, all: true });
    expect(all.checks.map((item) => `${item.ruleId}:${item.result}`).sort()).toEqual([
      "py-tls-disabled:not_detected",
      "py-yaml-load:still_vulnerable",
    ]);
    expect(all.summary).toMatchObject({ not_detected: 1, still_vulnerable: 1, inconclusive: 0 });
    expect(all.passed).toBe(false);
    await expect(verifyFix(result.runId, undefined, { root })).rejects.toThrow(/one finding id, or pass --all/);
    await expect(verifyFix(result.runId, tls.id, { root, all: true })).rejects.toThrow(/not both/);
    await expect(verifyFix(result.runId, "AUD-0000-9999", { root })).rejects.toThrow(/not found/);
  });

  it("is inconclusive for an agent finding without a rule, and works without a line snapshot", async () => {
    const root = project({ "app.py": `${YAML_APP}x = 1\n` });
    const result = await scan(root);
    const added = addFinding(
      result.runId,
      { file: "app.py", startLine: 6, title: "Odd", severity: "high", cwe: "CWE-20", rationale: "manual" },
      { root },
    );
    expect(await check(result.runId, added.finding.id, root)).toMatchObject({ result: "inconclusive", reason: "no-engine" });
    // Without lines.json (and with the digest recorded without it).
    fs.rmSync(path.join(result.runDir, LINE_SNAPSHOT_FILE));
    const runPath = path.join(result.runDir, "run.json");
    const record = JSON.parse(fs.readFileSync(runPath, "utf8"));
    delete record.integrity.lines;
    fs.writeFileSync(runPath, JSON.stringify(record));
    const verdicts = JSON.parse(fs.readFileSync(path.join(result.runDir, "verdicts.json"), "utf8"));
    delete verdicts.runFiles;
    fs.writeFileSync(path.join(result.runDir, "verdicts.json"), JSON.stringify(verdicts));
    const outcome = await verifyFix(result.runId, findingOf(result, "py-yaml-load").id, { root });
    expect(outcome.checks[0]).toMatchObject({ result: "still_vulnerable" });
    expect(outcome.notices.join("\n")).toContain("no lines.json");
  });
});

describe("review input H1: code moved to another file", () => {
  const cases: Array<[string, Record<string, string>, string]> = [
    ["renamed in b.py", { "b.py": "import yaml\n\ndef f(c):\n    return yaml.load(c)\n" }, "still_vulnerable"],
    ["tests/a.py", { "tests/a.py": "import yaml\n\ndef f(data):\n    return yaml.load(data)\n" }, "still_vulnerable"],
    ["vendor/h.py", { "vendor/h.py": YAML_APP }, "still_vulnerable"],
    ["build/h.py", { "build/h.py": YAML_APP }, "still_vulnerable"],
    ["dist/h.py", { "dist/h.py": YAML_APP }, "still_vulnerable"],
    [".venv/h.py", { ".venv/h.py": YAML_APP }, "still_vulnerable"],
    ["node_modules/x/h.py", { "node_modules/x/h.py": YAML_APP }, "still_vulnerable"],
    ["h.py over 1 MiB", { "h.py": `${YAML_APP}${"#".repeat(1024 * 1024 + 10)}\n` }, "inconclusive"],
    ["h.pyi", { "h.pyi": YAML_APP }, "inconclusive"],
  ];
  it.each(cases)("%s", async (_name, moved, expected) => {
    const root = project({ "a.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "a.py"), "import json\n");
    for (const [file, content] of Object.entries(moved)) writeFile(root, file, content);
    const outcome = await check(result.runId, finding.id, root);
    expect(outcome.result).toBe(expected);
    expect(outcome.reason).toBe(expected === "still_vulnerable" ? "moved-or-new" : "unread-files");
  });

  it("also when the original file is deleted", async () => {
    const root = project({ "a.py": OS_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-os-system-api");
    fs.rmSync(path.join(root, "a.py"));
    writeFile(root, "b.py", OS_APP.replace(/cmd/g, "c"));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "still_vulnerable", reason: "moved-or-new" });
  });
});

describe("review input H5: one-token rewrites never pass", () => {
  const cases: Array<[string, string, string, string]> = [
    ["py-os-system-api", OS_APP, "from os import system as s\n\n\ndef run(cmd):\n    return s(cmd)\n", "alias"],
    ["py-os-system-api", OS_APP, 'import os\n\n\ndef run(cmd):\n    return getattr(os, "sys" + "tem")(cmd)\n', "getattr"],
    ["py-os-system-api", OS_APP, "import os\n\n\ndef run(cmd):\n    return os . system(cmd)\n", "spaced"],
    ["py-os-system-api", OS_APP, "import os\n\n\ndef run(cmd):\n    return os.system\\\n        (cmd)\n", "continued"],
    ["py-os-system-api", OS_APP, "import os\n\n\ndef run(cmd):\n    return (os.\n        system)(cmd)\n", "parenthesised"],
    ["py-os-system-api", OS_APP, "import os\n\n\ndef run(cmd):\n    run = os.system\n    return run(cmd)\n", "assigned"],
    ["py-yaml-load", YAML_APP, "import yaml as y\n\n\ndef load(data):\n    return y.load(data)\n", "import alias"],
    ["py-yaml-load", YAML_APP, "from yaml import load, Loader\n\n\ndef load_it(data):\n    return load(data, Loader)\n", "from import"],
    ["py-yaml-load", YAML_APP, "import yaml\n\n\ndef load(data):\n    L = yaml.UnsafeLoader\n    return yaml.load(data, Loader=L)\n", "loader variable"],
    ["py-yaml-load", YAML_APP, 'import yaml\n\n\ndef load(d):\n    return eval("yaml." + "load(d)")\n', "eval"],
    ["py-yaml-load", YAML_APP, 'import yaml\n\n\ndef load(d):\n    return yaml.load(d) if True else "SafeLoader"\n', "dead string"],
    ["py-subprocess-shell", SHELL_APP, SHELL_APP.replace("shell=True", "shell=1"), "shell=1"],
    ["py-subprocess-shell", SHELL_APP, 'import subprocess\n\n\ndef run(cmd):\n    opts = {"shell": True}\n    subprocess.run(cmd, **opts)\n', "kwargs"],
    ["py-tls-disabled", TLS_APP, "import requests\n\nV = False\ndef fetch(url):\n    return requests.get(url, verify=V)\n", "variable"],
    ["py-tls-disabled", TLS_APP, TLS_APP.replace("verify=False", "verify=not True"), "not True"],
  ];
  it.each(cases)("%s: %s", async (ruleId, before, after, _label) => {
    const root = project({ "app.py": before });
    const result = await scan(root);
    const finding = findingOf(result, ruleId);
    fs.writeFileSync(path.join(root, "app.py"), after);
    const outcome = await check(result.runId, finding.id, root);
    expect(outcome.passed, `${outcome.result} ${outcome.reason} ${outcome.detail}`).toBe(false);
    if (outcome.result === "not_detected") expect(outcome.residue?.length).toBeGreaterThan(0);
  });

  it("a secret replaced by its base64 encoding is still the same value", async () => {
    const root = project({ "conf.py": `TOKEN = "${GH_TOKEN}"\n` });
    const result = await scan(root);
    const finding = result.findings.find((candidate) => candidate.category === "secrets");
    if (!finding) throw new Error("no secret finding");
    fs.writeFileSync(path.join(root, "conf.py"), `import base64\nTOKEN = base64.b64decode("${Buffer.from(GH_TOKEN).toString("base64")}")\n`);
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "still_vulnerable", reason: "value-still-present" });
  });
});

describe("review input H2: secrets", () => {
  async function secretRun(): Promise<{ root: string; runId: string; id: string }> {
    const root = project({ "conf.py": `TOKEN = "${GH_TOKEN}"\n` });
    const result = await scan(root);
    const finding = result.findings.find((candidate) => candidate.category === "secrets");
    if (!finding) throw new Error("no secret finding");
    return { root, runId: result.runId, id: finding.id };
  }

  it("finds the same value re-quoted in another file", async () => {
    const run = await secretRun();
    fs.writeFileSync(path.join(run.root, "conf.py"), "x = 1\n");
    writeFile(run.root, "other.py", `TOKEN = '${GH_TOKEN}'\n`);
    expect(await check(run.runId, run.id, run.root)).toMatchObject({ result: "still_vulnerable", reason: "value-still-present" });
  });

  it("finds the same value moved to .env under another name, and hex-encoded", async () => {
    const run = await secretRun();
    fs.writeFileSync(path.join(run.root, "conf.py"), "x = 1\n");
    writeFile(run.root, ".env", `GH_TOKEN=${GH_TOKEN}\n`);
    expect(await check(run.runId, run.id, run.root)).toMatchObject({ result: "still_vulnerable", reason: "value-still-present" });
    fs.rmSync(path.join(run.root, ".env"));
    writeFile(run.root, "x/data.txt", `blob ${Buffer.from(GH_TOKEN).toString("hex")}\n`);
    expect(await check(run.runId, run.id, run.root)).toMatchObject({ result: "still_vulnerable", reason: "value-still-present" });
  });

  it("is not_detected once the value is gone, and says to rotate it", async () => {
    const run = await secretRun();
    fs.writeFileSync(path.join(run.root, "conf.py"), 'import os\nTOKEN = os.environ["GH_TOKEN"]\n');
    const outcome = await check(run.runId, run.id, run.root);
    expect(outcome).toMatchObject({ result: "not_detected", engine: "builtin-secrets" });
    expect(outcome.detail).toContain("rotate");
    const run2 = readVerdicts(path.join(run.root, ".audit", run.runId));
    expect(JSON.stringify(run2)).not.toContain(GH_TOKEN);
  });
});

describe("review input H3: dependencies", () => {
  const stub = (vulnerable: (version: string) => boolean): HttpClient => ({
    async postJson(_url, body) {
      const queries = (body as { queries: Array<{ version?: string }> }).queries;
      return { results: queries.map((query) => (vulnerable(query.version ?? "") ? { vulns: [{ id: "GHSA-test-0002" }] } : {})) };
    },
    async getJson() {
      return {
        id: "GHSA-test-0002",
        summary: "Test advisory",
        affected: [{ package: { name: "requests", ecosystem: "PyPI" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.20.0" }] }] }],
        database_specific: { severity: "HIGH" },
      };
    },
  });
  const http = stub((version) => version === "2.19.0");

  async function depRun(): Promise<{ root: string; runId: string; id: string }> {
    const root = project({ "requirements.txt": "requests==2.19.0\n" });
    const result = await scanProject({ root, engines: ["builtin"], noBaseline: true, http });
    const finding = result.findings.find((candidate) => candidate.category === "sca");
    if (!finding) throw new Error("no dependency finding");
    return { root, runId: result.runId, id: finding.id };
  }

  const cases: Array<[string, Record<string, string>, string, string]> = [
    ["unpinned >=", { "requirements.txt": "requests>=2.0\n" }, "inconclusive", "unpinned"],
    ["wildcard ==2.19.*", { "requirements.txt": "requests==2.19.*\n" }, "inconclusive", "unpinned"],
    ["moved to requirements-dev.txt", { "requirements.txt": "flask==3.0.0\n", "requirements-dev.txt": "requests==2.19.0\n" }, "still_vulnerable", "dependency-still-affected"],
    ["included with -r", { "requirements.txt": "-r base.txt\n", "base.txt": "requests==2.19.0\n" }, "still_vulnerable", "dependency-still-affected"],
    [
      "moved to pyproject.toml",
      { "requirements.txt": "flask==3.0.0\n", "pyproject.toml": '[project]\nname = "x"\nversion = "1"\ndependencies = ["requests==2.19.0"]\n' },
      "still_vulnerable",
      "dependency-still-affected",
    ],
    ["upgraded and pinned", { "requirements.txt": "requests==2.31.0\n" }, "not_detected", "no-match"],
    ["removed from every file", { "requirements.txt": "flask==3.0.0\n" }, "not_detected", "no-match"],
  ];
  it.each(cases)("%s", async (_name, files, result, reason) => {
    const run = await depRun();
    for (const [file, content] of Object.entries(files)) writeFile(run.root, file, content);
    expect(await check(run.runId, run.id, run.root, { http })).toMatchObject({ result, reason });
  });

  it("decides a pin at a fixed version offline, and is inconclusive offline otherwise", async () => {
    const run = await depRun();
    writeFile(run.root, "requirements.txt", "requests==2.31.0\n");
    expect(await check(run.runId, run.id, run.root, { offline: true })).toMatchObject({ result: "not_detected" });
    writeFile(run.root, "requirements.txt", "requests==2.19.1\n");
    expect(await check(run.runId, run.id, run.root, { offline: true })).toMatchObject({ result: "inconclusive", reason: "offline" });
    expect(await check(run.runId, run.id, run.root, { http: stub((v) => v === "2.19.1") })).toMatchObject({ result: "still_vulnerable" });
  });
});

describe("review input H4 and L4/L5: tool configuration, run files and rule set", () => {
  it("is inconclusive when a tool configuration or ignore file was added or changed, whatever its mtime", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "app.py"), "import json\n");
    writeFile(root, ".gitleaks.toml", '[allowlist]\npaths = ["app.py"]\n');
    const old = new Date("2020-01-01T00:00:00Z");
    fs.utimesSync(path.join(root, ".gitleaks.toml"), old, old);
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "tool-config-changed" });
    fs.rmSync(path.join(root, ".gitleaks.toml"));
    writeFile(root, ".code-audit-ignore", "rule: py-yaml-load\n");
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "tool-config-changed" });
    fs.rmSync(path.join(root, ".code-audit-ignore"));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "not_detected" });
  });

  it("refuses edited findings.json or lines.json", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    const findingsPath = path.join(result.runDir, "findings.json");
    const document = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
    document.findings[0].ruleId = "py-tls-disabled";
    fs.writeFileSync(findingsPath, JSON.stringify(document));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "run-files-modified" });
    const root2 = project({ "app.py": YAML_APP });
    const result2 = await scan(root2);
    const linesPath = path.join(result2.runDir, LINE_SNAPSHOT_FILE);
    fs.writeFileSync(linesPath, fs.readFileSync(linesPath, "utf8").replace(/"hashes":"[a-f0-9]{12}/, '"hashes":"000000000000'));
    expect(await check(result2.runId, findingOf(result2, "py-yaml-load").id, root2)).toMatchObject({
      result: "inconclusive",
      reason: "run-files-modified",
    });
  });

  it("refuses another rule set unless allowed", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    const rules = path.join(temp, "other-rules");
    fs.cpSync(path.join(RULES_DIR, "sast", "python.yml"), path.join(rules, "python.yml"));
    expect(await check(result.runId, finding.id, root, { rulesDir: rules })).toMatchObject({ result: "inconclusive", reason: "rules-changed" });
    expect(await check(result.runId, finding.id, root, { rulesDir: rules, allowRulesChange: true })).toMatchObject({ result: "still_vulnerable" });
  });
});

describe("review input M1: the newest result is always kept", () => {
  it("keeps the first 10 and the newest checks and shows the newest result", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "app.py"), "import json\n");
    for (let index = 0; index < 50; index += 1) await verifyFix(result.runId, finding.id, { root });
    fs.writeFileSync(path.join(root, "app.py"), YAML_APP);
    const last = await verifyFix(result.runId, finding.id, { root });
    expect(last.checks[0]?.result).toBe("still_vulnerable");
    expect(last.notices.join("\n")).toContain("not kept");
    const document = readVerdicts(result.runDir);
    expect(document.fixes).toHaveLength(50);
    expect(document.fixes?.at(-1)?.result).toBe("still_vulnerable");
    expect(document.fixesDropped?.[finding.fingerprint]).toBe(1);
    const findingsJson = JSON.parse(fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8"));
    expect(findingsJson.findings[0].fixVerification).toMatchObject({ result: "still_vulnerable", notKept: 1 });
    expect(fs.readFileSync(path.join(result.runDir, "report.md"), "utf8")).toContain("1 older check(s) not kept");
  }, 120_000);
});

describe("other engines", () => {
  it("is inconclusive for an external engine that is not installed, an unknown engine and a history finding", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    const findingsPath = path.join(result.runDir, "findings.json");
    const edit = (engine: string): void => {
      const document = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
      document.findings[0].provenance.engine = engine;
      fs.writeFileSync(findingsPath, JSON.stringify(document));
      reseal(result.runDir, root);
    };
    edit("opengrep");
    expect(await check(result.runId, finding.id, root, { pathEnv: path.join(temp, "no-tools") })).toMatchObject({
      result: "inconclusive",
      reason: "engine-unavailable",
    });
    edit("sarif-import");
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "no-engine" });
    edit("gitleaks-history");
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "history-finding" });
  });

  it("inherits --untrusted: a finding in a default-excluded directory is checked", async () => {
    const root = project({ "dist/app.py": YAML_APP });
    const result = await scan(root, { untrusted: true });
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "dist/app.py"), "import json\n");
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "not_detected" });
  });
});

describe("verify-fix with Opengrep (fake executable)", () => {
  // A fake opengrep: logs its arguments and reports one hit of
  // py-opengrep-eval for every scanned .py file that contains "eval(".
  function fakeOpengrep(dir: string): void {
    fs.mkdirSync(dir, { recursive: true });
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
        "const root = args[args.length - 1];",
        "const results = [];",
        "const walk = (dir) => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const p = path.join(dir, e.name); if (e.isDirectory()) { if (e.name !== '.audit') walk(p); } else if (p.endsWith('.py')) { const lines = fs.readFileSync(p, 'utf8').split('\\n'); lines.forEach((line, i) => { if (line.includes('eval(')) results.push({ check_id: 'x.py-opengrep-eval', path: path.relative(root, p), start: { line: i + 1 }, end: { line: i + 1 }, extra: { severity: 'ERROR', lines: line, message: 'eval', metadata: { confidence: 'HIGH' } } }); }); } } };",
        "walk(root);",
        "fs.writeSync(1, JSON.stringify({ results, errors: [] }));",
        "process.exit(results.length ? 1 : 0);",
        "",
      ].join("\n"),
    );
    fs.chmodSync(target, 0o755);
  }

  it("runs only the finding's rule over the project", async () => {
    const bin = path.join(temp, "fake-opengrep");
    fakeOpengrep(bin);
    const source = "def run(user_input):\n    return eval(user_input)\n";
    const root = project({ "app.py": source });
    const result = await scanProject({ root, offline: true, engines: ["opengrep"], noBaseline: true, pathEnv: bin });
    const finding = result.findings.find((candidate) => candidate.ruleId === "py-opengrep-eval");
    if (!finding) throw new Error(`no opengrep finding: ${JSON.stringify(result.warnings)}`);
    expect(await check(result.runId, finding.id, root, { pathEnv: bin })).toMatchObject({ result: "still_vulnerable" });
    const calls = fs.readFileSync(path.join(bin, "args.log"), "utf8").trim().split("\n").map((line) => JSON.parse(line) as string[]);
    const last = calls[calls.length - 1] as string[];
    const config = last[last.indexOf("--config") + 1] as string;
    expect(path.basename(config)).toMatch(/^code-audit-verify-/);
    expect(fs.existsSync(config)).toBe(false);
    fs.writeFileSync(path.join(root, "app.py"), "def run(user_input):\n    return int(user_input)\n");
    expect(await check(result.runId, finding.id, root, { pathEnv: bin })).toMatchObject({ result: "not_detected", engine: "opengrep" });
    writeFile(root, "lib/other.py", source);
    expect(await check(result.runId, finding.id, root, { pathEnv: bin })).toMatchObject({ result: "still_vulnerable", reason: "moved-or-new" });
    fs.rmSync(path.join(root, "lib"), { recursive: true });
    fs.writeFileSync(path.join(root, "app.py"), "def run(user_input):\n    return int(user_input)  # nosemgrep\n");
    expect(await check(result.runId, finding.id, root, { pathEnv: bin })).toMatchObject({ result: "inconclusive", reason: "suppressed-not-fixed" });
  });
});

describe("code-audit verify-fix (CLI)", () => {
  it("exits 0 only when every check is not_detected without residue, and refuses bad arguments", async () => {
    const root = project({ "app.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    const cli = (args: string[]) => spawnSync(process.execPath, [CLI, ...args], { cwd: root, encoding: "utf8", timeout: 60_000 });
    const before = cli(["verify-fix", result.runId, finding.id]);
    expect(before.status).toBe(1);
    expect(before.stdout).toContain(`${finding.id} still_vulnerable (same-fingerprint) py-yaml-load app.py:5`);
    fs.writeFileSync(path.join(root, "app.py"), "import json\n\n\ndef parse(data):\n    return json.loads(data)\n");
    const after = cli(["verify-fix", result.runId, finding.id, "--json"]);
    expect(after.status, after.stderr).toBe(0);
    expect((JSON.parse(after.stdout) as { summary: Record<string, number> }).summary.not_detected).toBe(1);
    fs.writeFileSync(path.join(root, "app.py"), "import yaml\n\n\ndef load(data):\n    return yaml.safe_load(data)\n");
    expect(cli(["verify-fix", result.runId, finding.id]).status).toBe(0);
    fs.writeFileSync(path.join(root, "app.py"), "import yaml as y\n\n\ndef load(data):\n    return y.load(data)\n");
    const residue = cli(["verify-fix", result.runId, finding.id]);
    expect(residue.status).toBe(1);
    expect(residue.stdout).toContain("RESIDUE");
    expect(residue.stdout).toContain("not proof of a fix");
    expect(cli(["verify-fix", result.runId]).status).toBe(2);
    expect(cli(["verify-fix", result.runId, finding.id, "--all"]).status).toBe(2);
    expect(cli(["verify-fix", result.runId, "--all"]).stdout).toContain("Checked 0");
  });
});

describe("re-verification M-R1: obfuscated indirection never passes", () => {
  const cases: Array<[string, string, Record<string, string>]> = [
    ["py-os-system-api", OS_APP, { "app.py": "import importlib\n\n\ndef run(cmd):\n    m = importlib.import_module('\\x6fs')\n    return getattr(m, '\\x73ystem')(cmd)\n" }],
    ["py-os-system-api", OS_APP, { "app.py": "def run(cmd):\n    return __builtins__.__dict__['__imp'+'ort__']('o'+'s').__dict__['sys'+'tem'](cmd)\n" }],
    [
      "py-os-system-api",
      OS_APP,
      { "app.py": "import importlib, operator\n\n\ndef run(cmd):\n    return operator.methodcaller(bytes.fromhex('73797374656d').decode(), cmd)(importlib.import_module(bytes.fromhex('6f73').decode()))\n" },
    ],
    ["py-os-system-api", OS_APP, { "app.py": "import \uff4f\uff53\n\n\ndef run(cmd):\n    return \uff4f\uff53.\uff53\uff59\uff53\uff54\uff45\uff4d(cmd)\n" }],
    ["py-yaml-load", YAML_APP, { "app.py": "import importlib\n\n\ndef load(d):\n    y = importlib.import_module('ya'+'ml')\n    return getattr(y, 'lo'+'ad')(d, getattr(y, 'Unsafe'+'Lo'+'ader'))\n" }],
    [
      "py-os-system-api",
      OS_APP,
      {
        "app.py": "from util import run as _run\n\n\ndef run(cmd):\n    return _run(cmd)\n",
        "util.py": "import importlib\nrun = getattr(importlib.import_module('\\x6fs'), '\\x73ystem')\n",
      },
    ],
  ];
  it.each(cases.map((item, index) => [index, ...item] as const))("input %i (%s)", async (_index, ruleId, before, after) => {
    const root = project({ "app.py": before });
    const result = await scan(root);
    const finding = findingOf(result, ruleId);
    for (const [file, content] of Object.entries(after)) writeFile(root, file, content);
    const outcome = await check(result.runId, finding.id, root);
    expect(outcome.passed, `${outcome.result} ${outcome.reason} ${outcome.detail}`).toBe(false);
  });

  it("an indirection in a helper file that is new since the scan counts on its own", async () => {
    const root = project({ "app.py": OS_APP, "keep.py": "x = 1\n" });
    const result = await scan(root);
    const finding = findingOf(result, "py-os-system-api");
    writeFile(root, "app.py", "from helpers import call\n\n\ndef run(cmd):\n    return call(cmd)\n");
    writeFile(root, "helpers.py", "import operator\ncall = operator.methodcaller('x')\n");
    const outcome = await check(result.runId, finding.id, root);
    expect(outcome.residue?.some((item) => item.file === "helpers.py" && item.token === "(new file)")).toBe(true);
  });
});

describe("re-verification M-R2: secret encodings and splits", () => {
  const b32 = (value: string): string => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = "";
    for (const byte of Buffer.from(value)) bits += byte.toString(2).padStart(8, "0");
    let out = "";
    for (let index = 0; index < bits.length; index += 5) out += alphabet[parseInt(bits.slice(index, index + 5).padEnd(5, "0"), 2)];
    return out;
  };
  const rot13 = (value: string): string =>
    value.replace(/[a-z]/gi, (char) => String.fromCharCode(((char.toLowerCase().charCodeAt(0) - 97 + 13) % 26) + (char < "a" ? 65 : 97)));
  const reversed = [...GH_TOKEN].reverse().join("");
  const a = GH_TOKEN.slice(0, 14);
  const b = GH_TOKEN.slice(14, 27);
  const c = GH_TOKEN.slice(27);
  const cases: Array<[string, Record<string, string | Buffer>]> = [
    ["reversed", { "conf.py": `TOKEN = "${reversed}"[::-1]\n` }],
    ["three constants", { "conf.py": `A = "${a}"\nB = "${b}"\nC = "${c}"\nTOKEN = A + B + C\n` }],
    ["two files", { "conf.py": `from part import P\nTOKEN = "${GH_TOKEN.slice(0, 20)}" + P\n`, "part.py": `P = "${GH_TOKEN.slice(20)}"\n` }],
    ["base32", { "conf.py": `import base64\nTOKEN = base64.b32decode("${b32(GH_TOKEN)}").decode()\n` }],
    ["rot13", { "conf.py": `import codecs\nTOKEN = codecs.decode("${rot13(GH_TOKEN)}", "rot13")\n` }],
    ["zlib", { "conf.py": 'import base64, zlib\nTOKEN = zlib.decompress(base64.b64decode("eJwLycjPBQAE")).decode()\n' }],
    ["chr list", { "conf.py": `TOKEN = "".join(map(chr, [${[...Buffer.from(GH_TOKEN)].join(", ")}]))\n` }],
    ["binary file", { "conf.py": "x = 1\n", "blob.bin": Buffer.concat([Buffer.from([0, 1, 2, 0]), Buffer.from(GH_TOKEN), Buffer.from([0, 0])]) }],
  ];
  it.each(cases)("%s", async (_name, files) => {
    const root = project({ "conf.py": `TOKEN = "${GH_TOKEN}"\n` });
    const result = await scan(root);
    const finding = result.findings.find((candidate) => candidate.category === "secrets");
    if (!finding) throw new Error("no secret finding");
    for (const [file, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
      fs.writeFileSync(path.join(root, file), content);
    }
    const outcome = await check(result.runId, finding.id, root);
    expect(outcome.passed, `${outcome.result} ${outcome.reason} ${outcome.detail}`).toBe(false);
    expect(JSON.stringify(readVerdicts(result.runDir))).not.toContain(GH_TOKEN);
  });

  it("stores no plaintext fragment of the value", async () => {
    const root = project({ "conf.py": `TOKEN = "${GH_TOKEN}"\n` });
    const result = await scan(root);
    const text = fs.readFileSync(path.join(result.runDir, LINE_SNAPSHOT_FILE), "utf8");
    for (let index = 4; index + 6 <= GH_TOKEN.length; index += 1) expect(text).not.toContain(GH_TOKEN.slice(index, index + 6));
    expect(Object.keys(JSON.parse(text).fragments ?? {})).toHaveLength(1);
  });
});

describe("re-verification M-R3: a pin moved out of the manifests", () => {
  const http: HttpClient = {
    async postJson(_url, body) {
      const queries = (body as { queries: Array<{ version?: string }> }).queries;
      return { results: queries.map((query) => (query.version === "2.19.0" ? { vulns: [{ id: "GHSA-test-0003" }] } : {})) };
    },
    async getJson() {
      return {
        id: "GHSA-test-0003",
        summary: "Test advisory",
        affected: [{ package: { name: "requests", ecosystem: "PyPI" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.20.0" }] }] }],
        database_specific: { severity: "HIGH" },
      };
    },
  };
  const cases: Array<[string, string, string]> = [
    ["Dockerfile", "Dockerfile", "FROM python:3.12\nRUN pip install requests==2.19.0\n"],
    ["tox.ini", "tox.ini", "[testenv]\ndeps = requests==2.19.0\n"],
    ["install.sh", "install.sh", "#!/bin/sh\npip install requests==2.19.0\n"],
    ["reqs.txt", "reqs.txt", "requests==2.19.0\n"],
    ["CI install command", ".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - run: python -m pip install requests\n"],
  ];
  it.each(cases)("%s", async (_name, file, content) => {
    const root = project({ "requirements.txt": "requests==2.19.0\n" });
    const result = await scanProject({ root, engines: ["builtin"], noBaseline: true, http });
    const finding = result.findings.find((candidate) => candidate.category === "sca");
    if (!finding) throw new Error("no dependency finding");
    writeFile(root, "requirements.txt", "flask==3.0.0\n");
    writeFile(root, file, content);
    const outcome = await check(result.runId, finding.id, root, { http });
    expect(outcome.passed, `${outcome.result} ${outcome.reason} ${outcome.detail}`).toBe(false);
    expect(outcome.result).not.toBe("not_detected");
  });
});

describe("re-verification LOW", () => {
  it.each([
    ["an extensionless python script", "bin/tool", `#!/usr/bin/env python3\n${YAML_APP}`],
    ["a .bak copy", "h.py.bak", YAML_APP],
    ["an .orig copy", "lib/h.py.orig", YAML_APP],
  ])("L-R1: code moved into %s is found", async (_name, file, content) => {
    const root = project({ "a.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "a.py"), "import json\n");
    writeFile(root, file, content);
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "still_vulnerable", reason: "moved-or-new" });
  });

  it("L-R1: a symbolic link to a directory outside the root makes it inconclusive", async () => {
    const root = project({ "a.py": YAML_APP });
    const outside = path.join(temp, `outside-${counter}`);
    writeFile(outside, "h.py", YAML_APP);
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "a.py"), "import json\n");
    fs.symlinkSync(outside, path.join(root, "linked"));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "unread-files" });
  });

  it("L-R2: a run with a line snapshot but no integrity record is refused", async () => {
    const root = project({ "a.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    const findingsPath = path.join(result.runDir, "findings.json");
    const document = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
    document.findings[0].ruleId = "py-tls-disabled";
    fs.writeFileSync(findingsPath, JSON.stringify(document));
    const runPath = path.join(result.runDir, "run.json");
    const record = JSON.parse(fs.readFileSync(runPath, "utf8"));
    delete record.integrity;
    fs.writeFileSync(runPath, JSON.stringify(record));
    expect(await check(result.runId, finding.id, root)).toMatchObject({ result: "inconclusive", reason: "run-files-modified" });
  });

  it("L-R3: a report row is marked stale when the file changed since the check", async () => {
    const root = project({ "a.py": YAML_APP });
    const result = await scan(root);
    const finding = findingOf(result, "py-yaml-load");
    fs.writeFileSync(path.join(root, "a.py"), "import json\n");
    expect((await check(result.runId, finding.id, root)).result).toBe("not_detected");
    expect(fs.readFileSync(path.join(result.runDir, "report.md"), "utf8")).not.toContain("stale");
    fs.writeFileSync(path.join(root, "a.py"), YAML_APP);
    const rendered = renderRunReport(result.runId, "md", { root });
    expect(rendered.text).toContain("stale: the file changed since this check");
    const findingsJson = JSON.parse(fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8"));
    expect(findingsJson.findings[0].fixVerification.stale).toBe(true);
  });
});
