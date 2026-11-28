import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it } from "vitest";
import { verifyFix } from "../src/fixVerify.js";
import { addFinding, importIntoRun, loadRun, recordVerdict } from "../src/runstore.js";
import { scanProject } from "../src/scan.js";
import { CLI, cleanup, makeTempDir, writeFile } from "./helpers.js";

// Findings of the 0.5.0 real-host test on macOS (HOSTS5_MAC.md).

const temp = makeTempDir("host050");
afterAll(() => cleanup(temp));

let counter = 0;
function project(files: Record<string, string>): string {
  counter += 1;
  const root = path.join(temp, `p${counter}`);
  for (const [name, content] of Object.entries(files)) writeFile(root, name, content);
  return root;
}

const scan = (root: string) => scanProject({ root, offline: true, engines: ["builtin"], noBaseline: true });

const APP = [
  "import os",
  "import requests",
  "import subprocess",
  "import yaml",
  "",
  "",
  "def config(body):",
  "    return yaml.load(body, Loader=yaml.Loader)",
  "",
  "",
  "def ping(host):",
  '    return os.system("ping -c 1 " + host)',
  "",
  "",
  "def fetch(url):",
  "    return requests.get(url, verify=False)",
  "",
].join("\n");

function idOf(result: Awaited<ReturnType<typeof scan>>, ruleId: string): string {
  const finding = [...result.findings, ...result.hotspots].find((candidate) => candidate.ruleId === ruleId);
  if (!finding) throw new Error(`no ${ruleId}: ${[...result.findings, ...result.hotspots].map((f) => f.ruleId).join(", ")}`);
  return finding.id;
}

describe("bug 1: promotions and imports do not make the run files look modified", () => {
  it("verify-fix gives real results after a hotspot is promoted", async () => {
    const root = project({ "app.py": APP });
    const result = await scan(root);
    const hotspot = result.hotspots[0];
    if (!hotspot) throw new Error("no hotspot");
    const tls = idOf(result, "py-tls-disabled");
    expect((await verifyFix(result.runId, tls, { root })).checks[0]?.result).toBe("still_vulnerable");
    addFinding(result.runId, { hotspotId: hotspot.id, rationale: "reachable from the request", reviewer: "a" }, { root });
    recordVerdict(result.runId, tls, { status: "confirmed", rationale: "verify=False", reviewer: "a" }, { root });
    const after = (await verifyFix(result.runId, tls, { root })).checks[0];
    expect(after).toMatchObject({ result: "still_vulnerable" });
    expect((await verifyFix(result.runId, hotspot.id, { root })).checks[0]?.reason).not.toBe("run-files-modified");
  });

  it("verify-fix gives real results after import --into (new and merged results)", async () => {
    const root = project({ "app.py": APP, "lib/other.js": "module.exports = 1;\n" });
    const result = await scan(root);
    const yamlId = idOf(result, "py-yaml-load");
    const sarif = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "CodeQL", rules: [{ id: "py/unsafe-deserialization", properties: { tags: ["security", "external/cwe/cwe-502"] } }, { id: "js/x", properties: { tags: ["security", "external/cwe/cwe-79"] } }] } },
          results: [
            { ruleId: "py/unsafe-deserialization", level: "error", message: { text: "unsafe yaml" }, locations: [{ physicalLocation: { artifactLocation: { uri: "app.py" }, region: { startLine: 8 } } }] },
            { ruleId: "js/x", level: "warning", message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: "lib/other.js" }, region: { startLine: 1 } } }] },
          ],
        },
      ],
    };
    writeFile(root, "codeql.sarif", JSON.stringify(sarif));
    importIntoRun(result.runId, [path.join(root, "codeql.sarif")], { root });
    expect(loadRun(result.runId, { root }).findings.length).toBeGreaterThan(result.findings.length);
    expect((await verifyFix(result.runId, yamlId, { root })).checks[0]).toMatchObject({ result: "still_vulnerable" });
    fs.writeFileSync(path.join(root, "app.py"), APP.replace("yaml.load(body, Loader=yaml.Loader)", "yaml.safe_load(body)"));
    expect((await verifyFix(result.runId, yamlId, { root })).checks[0]).toMatchObject({ result: "not_detected", passed: true });
    // Editing findings.json is still refused.
    const findingsPath = path.join(result.runDir, "findings.json");
    const document = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
    document.findings[0].ruleId = "py-other";
    fs.writeFileSync(findingsPath, JSON.stringify(document));
    expect((await verifyFix(result.runId, yamlId, { root })).checks[0]).toMatchObject({ reason: "run-files-modified" });
  });
});

describe("bug 3: the rule's own recommended fix passes, evasions still fail", () => {
  const cases: Array<[string, string, string, boolean]> = [
    ["py-yaml-load", "yaml.load(body, Loader=yaml.Loader)", "yaml.safe_load(body)", true],
    ["py-yaml-load", "yaml.load(body, Loader=yaml.Loader)", "yaml.load(body, Loader=yaml.SafeLoader)", true],
    ["py-tls-disabled", "verify=False", "verify=True", true],
    ["py-command-injection", 'os.system("ping -c 1 " + host)', 'subprocess.run(["ping", "-c", "1", host], check=True)', true],
    ["py-yaml-load", "yaml.load(body, Loader=yaml.Loader)", "yaml.load(body, Loader=getattr(yaml, 'Unsafe' + 'Loader'))", false],
    ["py-tls-disabled", "verify=False", "verify=not True", false],
    ["py-command-injection", 'os.system("ping -c 1 " + host)', 'subprocess.run("ping -c 1 " + host, shell=1)', false],
    ["py-command-injection", 'os.system("ping -c 1 " + host)', 'getattr(os, "sys" + "tem")("ping -c 1 " + host)', false],
  ];
  it.each(cases)("%s: %s -> %s passes=%s", async (ruleId, before, after, passes) => {
    const root = project({ "app.py": APP });
    const result = await scan(root);
    const id = idOf(result, ruleId);
    fs.writeFileSync(path.join(root, "app.py"), APP.replace(before, after));
    const check = (await verifyFix(result.runId, id, { root })).checks[0];
    expect(check?.passed, `${check?.result} ${check?.reason} ${check?.detail}`).toBe(passes);
  });
});

describe("bug 4: credentials found by a code rule", () => {
  it("say to remove and rotate them, and the title is generic", async () => {
    const value = ["wJalr", "XUtnFEMI", "K7MDENG", "bPxRfiCY", "Zq8Rt2Lm"].join("");
    const root = project({ "config.py": `AWS_SECRET_ACCESS_KEY = "${value}"\n` });
    const result = await scan(root);
    const finding = result.findings.find((candidate) => candidate.ruleId === "py-hardcoded-secret");
    if (!finding) throw new Error(`no py-hardcoded-secret: ${result.findings.map((f) => f.ruleId).join(", ")}`);
    expect(finding.title).toBe("Hard-coded credential");
    expect(finding.remediation).toMatch(/rotate it: deleting it is not enough/);
    fs.writeFileSync(path.join(root, "config.py"), 'import os\nAWS_SECRET_ACCESS_KEY = os.environ["AWS_SECRET_ACCESS_KEY"]\n');
    const check = (await verifyFix(result.runId, finding.id, { root })).checks[0];
    expect(check?.result).toBe("not_detected");
    expect(check?.detail).toMatch(/rotate it, deleting is not enough/);
  });
});

describe("bug 5: verify-fix --all without verdicts", () => {
  it("prints a hint with ids to check", async () => {
    const root = project({ "app.py": APP });
    const result = await scan(root);
    const all = await verifyFix(result.runId, undefined, { root, all: true });
    expect(all.checks).toHaveLength(0);
    expect(all.hint).toMatch(/^nothing to check: --all checks findings with a confirmed or likely verdict; pass finding ids to check others \(for example AUD-/);
    const cli = spawnSync(process.execPath, [CLI, "verify-fix", result.runId, "--all"], { cwd: root, encoding: "utf8", timeout: 60_000 });
    expect(cli.stdout).toContain("nothing to check: --all checks findings with a confirmed or likely verdict");
  });
});

describe("bug 7: py-yaml-load confidence depends on the loader", () => {
  it("is low for a bare yaml.load and high with an unsafe loader, with stable rule ids", async () => {
    const root = project({
      "app.py": [
        "import yaml",
        "a = yaml.load(x)",
        "b = yaml.load(x, Loader=yaml.Loader)",
        "c = yaml.load(x, Loader=yaml.UnsafeLoader)",
        "d = yaml.load(x, Loader=yaml.FullLoader)",
        "e = yaml.unsafe_load(x)",
        "f = yaml.full_load(x)",
        "",
      ].join("\n"),
    });
    const result = await scan(root);
    const byLine = new Map(
      [...result.findings, ...result.hotspots].filter((f) => f.ruleId === "py-yaml-load").map((f) => [f.startLine, f] as const),
    );
    expect(byLine.get(2)).toMatchObject({ severity: "high", confidence: "low" });
    expect(byLine.get(2)?.message).toMatch(/PyYAML 6 and later reject the call/);
    for (const line of [3, 4, 5, 6, 7]) expect(byLine.get(line), String(line)).toMatchObject({ severity: "high", confidence: "high" });
  });
});
