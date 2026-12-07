import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createFinding, type Finding } from "../src/finding.js";
import { SHALLOW_HISTORY_DETAIL } from "../src/external/gitleaksHistory.js";
import { maskSecret } from "../src/redact.js";
import { effectiveFindings, effectiveHotspots, loadRun } from "../src/runstore.js";
import { scanProject } from "../src/scan.js";
import {
  UPLOAD_MAX_BYTES,
  UPLOAD_MAX_FINDINGS,
  UploadUsageError,
  buildUploadPayload,
  parseUploadUrl,
  sendUpload,
  uploadContext,
  uploadPath,
  uploadRuleId,
  uploadText,
  uploadTitle,
  uploadToken,
  type UploadPayload,
} from "../src/upload.js";
import { CLI, REPO_ROOT, VULNERABLE, cleanup, makeTempDir, writeFile } from "./helpers.js";

// `code-audit upload`: the summary of a run for a monitoring service. The
// receiver implements the same specification, so field names and meanings
// here are a contract.

const temp = makeTempDir("upload");
afterAll(() => cleanup(temp));

const TOKEN = "tok_Zq7Lm20xWbQr77Pq81mmLpx0";

interface CliResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** The built CLI, without blocking the test's own HTTP server. */
function cli(args: string[], env: Record<string, string | undefined> = {}): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const cleanEnv: NodeJS.ProcessEnv = { ...process.env };
    for (const name of ["CODE_AUDIT_UPLOAD_TOKEN", "GITHUB_SHA", "GITHUB_REF_NAME", "CI_COMMIT_SHA", "CI_COMMIT_BRANCH"]) delete cleanEnv[name];
    for (const [name, value] of Object.entries(env)) {
      if (value === undefined) delete cleanEnv[name];
      else cleanEnv[name] = value;
    }
    const child = spawn(process.execPath, [CLI, ...args], { env: cleanEnv });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

interface Received {
  method: string | undefined;
  url: string | undefined;
  authorization: string | undefined;
  contentType: string | undefined;
  body: string;
}

/** A local service: `answer` decides each response by the number of the request. */
async function service(answer: (count: number) => { status: number; body?: unknown; hang?: boolean }) {
  const received: Received[] = [];
  const server = http.createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      received.push({
        method: request.method,
        url: request.url,
        authorization: request.headers.authorization,
        contentType: request.headers["content-type"],
        body: Buffer.concat(chunks).toString("utf8"),
      });
      const reply = answer(received.length);
      if (reply.hang) return; // never answers
      response.statusCode = reply.status;
      response.setHeader("content-type", "application/json");
      response.end(reply.body === undefined ? "" : JSON.stringify(reply.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}/api/v1/runs`,
    received,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/** A small project with one finding of each kind that matters here. */
function smallProject(name: string): string {
  const root = path.join(temp, name);
  writeFile(root, "app/server.py", ["import os", "from flask import request", "", "def run():", "    os.system(request.args['c'])", ""].join("\n"));
  writeFile(root, "config/prod.env", "AWS_ACCESS_KEY_ID=AKIAFAKEFIXTURE00002\n");
  writeFile(root, "src/settings.ts", 'export const password = "Xk29fjq0LmZq";\n');
  writeFile(root, "Dockerfile", "FROM node:latest\nUSER root\n");
  return root;
}

let smallRun: Awaited<ReturnType<typeof scanProject>>;
let fixtureRun: Awaited<ReturnType<typeof scanProject>>;
beforeAll(async () => {
  smallRun = await scanProject({ root: smallProject("small"), out: path.join(temp, "out-small"), offline: true, engines: ["builtin"] });
  fixtureRun = await scanProject({ root: VULNERABLE, out: path.join(temp, "out-fixture"), offline: true, engines: ["builtin"] });
}, 120_000);

function payloadOf(run: Awaited<ReturnType<typeof scanProject>>, context = {}): UploadPayload {
  const loaded = loadRun(run.runDir);
  return buildUploadPayload(
    { runId: loaded.runId, run: loaded.run, findings: effectiveFindings(loaded), hotspots: effectiveHotspots(loaded), coverage: loaded.coverage },
    context,
  ).payload;
}

describe("the payload (schemaVersion 1)", () => {
  it("is exactly this for a small run", async () => {
    const result = await cli(["upload", smallRun.runDir, "--dry-run", "--commit", "0123abc", "--branch", "main"]);
    expect(result.status).toBe(0);
    expect(result.stderr).toBe("");
    const payload = JSON.parse(result.stdout) as UploadPayload;
    const fingerprints = payload.findings.map((finding) => finding.fingerprint);
    expect(fingerprints.every((fingerprint) => /^[0-9a-f]{64}$/.test(fingerprint))).toBe(true);
    expect({
      ...payload,
      tool: { ...payload.tool, version: "<version>" },
      run: { ...payload.run, runId: "<run>", finishedAt: "<time>" },
      findings: payload.findings.map((finding) => ({ ...finding, fingerprint: "<fingerprint>" })).sort((a, b) => (a.ruleId < b.ruleId ? -1 : 1)),
    }).toEqual({
      schemaVersion: 1,
      tool: { name: "code-audit", version: "<version>" },
      run: {
        runId: "<run>",
        finishedAt: "<time>",
        commit: "0123abc",
        branch: "main",
        mode: "full",
        untrusted: false,
        offline: true,
        thresholds: { failOn: "high", minConfidence: "medium", newOnly: false },
        exitCode: 1,
        engines: [
          { name: "builtin-rules", status: "ok" },
          { name: "builtin-secrets", status: "ok" },
          { name: "opengrep", status: "disabled" },
          { name: "osv-scanner", status: "disabled" },
          { name: "gitleaks", status: "disabled" },
          { name: "trivy", status: "disabled" },
          { name: "trufflehog", status: "disabled" },
          { name: "typosquat", status: "ok" },
          { name: "osv", status: "disabled" },
        ],
        incomplete: ["osv_offline"],
      },
      counts: {
        bySeverity: { critical: 1, high: 3, medium: 0, low: 1, info: 0 },
        byCategory: { code: 1, secrets: 2, config: 2, dependencies: 0 },
        countingTowardExit: 4,
        suppressed: 0,
        hotspots: 0,
        lowConfidence: 0,
      },
      truncated: false,
      findings: [
        { fingerprint: "<fingerprint>", ruleId: "dockerfile-latest-tag", category: "config", severity: "low", confidence: "high", countsTowardExit: false, file: "Dockerfile", line: 1, title: "Dockerfile uses the :latest base image tag" },
        { fingerprint: "<fingerprint>", ruleId: "dockerfile-user-root", category: "config", severity: "high", confidence: "high", countsTowardExit: true, file: "Dockerfile", line: 2, title: "Dockerfile explicitly runs as root" },
        { fingerprint: "<fingerprint>", ruleId: "py-command-injection", category: "code", severity: "critical", confidence: "medium", countsTowardExit: true, file: "app/server.py", line: 5, title: "Python shell command built with string formatting" },
        { fingerprint: "<fingerprint>", ruleId: "secret-aws-access-key", category: "secrets", severity: "high", confidence: "high", countsTowardExit: true, file: "config/prod.env", line: 1, title: "Hardcoded AWS access key" },
        { fingerprint: "<fingerprint>", ruleId: "secret-generic-assignment", category: "secrets", severity: "high", confidence: "high", countsTowardExit: true, file: "src/settings.ts", line: 1, title: "Possible hardcoded password or API key assignment" },
      ],
    });
    // Sorted most severe first, then by fingerprint; the same every time.
    const order = payload.findings.map((finding) => finding.severity);
    expect(order).toEqual(["critical", "high", "high", "high", "low"]);
    const again = await cli(["upload", smallRun.runDir, "--dry-run", "--commit", "0123abc", "--branch", "main"]);
    expect(again.stdout).toBe(result.stdout);
  });

  it("holds no evidence, no message and no secret value of the fixtures, masked or not", async () => {
    const result = await cli(["upload", fixtureRun.runDir, "--dry-run"]);
    expect(result.status).toBe(0);
    const text = result.stdout;
    const payload = JSON.parse(text) as UploadPayload;
    // Field names: only those of the specification.
    const allowed = new Set([
      "fingerprint", "ruleId", "category", "severity", "confidence", "countsTowardExit", "baselineState", "file", "line", "title",
      "package", "ecosystem", "installedVersion", "fixedVersion", "advisoryId", "dependencyScope",
    ]);
    for (const finding of payload.findings) {
      for (const key of Object.keys(finding)) expect([key, allowed.has(key)]).toEqual([key, true]);
    }
    expect(text).not.toMatch(/"(?:evidence|message|remediation|references|rationale|warnings|review|identicalFiles)"\s*:/);
    // `hotspots` is a count, never a list.
    expect(typeof payload.counts.hotspots).toBe("number");
    // Every quoted or assigned value of the secret fixtures, raw and as the
    // reports mask it.
    const secretsDir = path.join(VULNERABLE, "secrets");
    const values = new Set<string>();
    for (const name of fs.readdirSync(secretsDir)) {
      const content = fs.readFileSync(path.join(secretsDir, name), "utf8");
      for (const match of content.matchAll(/["']([^"'\n]{8,})["']|=\s*([^\s"']{8,})|:\/\/[^:\s/]+:([^@\s]{6,})@|(AKIA[0-9A-Z]{16})|(-----BEGIN [A-Z ]+-----)/g)) {
        const value = match[1] ?? match[2] ?? match[3] ?? match[4] ?? match[5];
        if (value) values.add(value);
      }
    }
    expect(values.size).toBeGreaterThan(8);
    for (const value of values) {
      expect([value, text.includes(value)]).toEqual([value, false]);
      expect([`masked ${value}`, text.includes(maskSecret(value))]).toEqual([`masked ${value}`, false]);
    }
    // No masked value of any kind, and no private key text.
    expect(text).not.toMatch(/\*{4,}/);
    expect(text).not.toMatch(/redacted/i);
    expect(text).not.toContain("PRIVATE KEY");
    // The secret findings are there, with the detector's fixed title.
    const secrets = payload.findings.filter((finding) => finding.category === "secrets");
    expect(secrets.length).toBeGreaterThan(5);
    const titles = new Set(secrets.map((finding) => finding.title));
    for (const title of titles) expect(title).toMatch(/^(?:Hardcoded |Possible hardcoded |Private key block |Credentials embedded |Password in |Registry credential |Cluster credential |Package index password )/);
  });

  it("has the counts of the run summary, and a list cut at 1000 in a fixed order", () => {
    const payload = payloadOf(fixtureRun);
    const stored = (JSON.parse(fs.readFileSync(path.join(fixtureRun.runDir, "findings.json"), "utf8")) as { run: { summary: typeof fixtureRun.summary } }).run.summary;
    expect(payload.counts).toEqual({
      bySeverity: stored.headline.bySeverity,
      byCategory: stored.headline.byCategory,
      countingTowardExit: stored.exitCode.counting,
      suppressed: stored.suppressed.total,
      hotspots: stored.hotspots,
      lowConfidence: stored.lowConfidence.total,
    });
    expect(payload.run.exitCode).toBe(stored.exitCode.code);
    expect(stored.headline.total).toBeGreaterThan(UPLOAD_MAX_FINDINGS);
    expect(payload.truncated).toBe(true);
    expect(payload.findings.length).toBe(UPLOAD_MAX_FINDINGS);
    // Most severe first, then by fingerprint.
    const rank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 } as const;
    for (let index = 1; index < payload.findings.length; index += 1) {
      const before = payload.findings[index - 1] as UploadPayload["findings"][number];
      const here = payload.findings[index] as UploadPayload["findings"][number];
      const ordered = rank[before.severity] > rank[here.severity] || (before.severity === here.severity && before.fingerprint < here.fingerprint);
      expect([index, ordered]).toEqual([index, true]);
    }
    // What is cut is the least severe: every critical finding is listed.
    expect(payload.findings.filter((finding) => finding.severity === "critical").length).toBe(stored.headline.bySeverity.critical);
    expect(JSON.stringify(payloadOf(fixtureRun))).toBe(JSON.stringify(payload));
    expect(payload.run.incomplete).toEqual(["osv_offline", "deps_unresolved"]);
  });

  const record = (index: number, extra: Partial<Parameters<typeof createFinding>[0]> = {}): Finding =>
    createFinding({
      ruleId: "r",
      title: "A rule title",
      category: "sast",
      severity: "high",
      confidence: "high",
      file: `src/${index}.py`,
      startLine: index + 1,
      evidence: `e${index}`,
      remediation: "x",
      provenance: { engine: "builtin-rules" },
      ...extra,
    });
  const source = (findings: Finding[], run: Record<string, unknown> = {}, hotspots: Finding[] = []) => ({
    runId: "run-1",
    run: { finishedAt: "2026-12-08T00:00:00.000Z", tool: { version: "9.9.9" }, args: {}, ...run },
    findings,
    hotspots,
    coverage: { engines: [] },
  });

  it("lists only active findings at or above the confidence threshold", () => {
    const findings = [
      record(1),
      record(2, { confidence: "low" }),
      { ...record(3), status: "suppressed" as const },
      { ...record(4), status: "false_positive" as const },
      record(5, { category: "license" }),
      record(6, { severity: "low" }),
    ];
    const { payload, summary } = buildUploadPayload(source(findings, {}, [{ ...record(7), kind: "hotspot" as const }]));
    expect(payload.findings.map((finding) => [finding.file, finding.countsTowardExit])).toEqual([
      ["src/1.py", true],
      ["src/6.py", false],
    ]);
    expect(payload.counts.suppressed).toBe(1);
    expect(payload.counts.hotspots).toBe(1);
    expect(payload.counts.lowConfidence).toBe(1);
    expect(payload.counts.countingTowardExit).toBe(1);
    expect(payload.counts).not.toHaveProperty("baseline");
    expect(payload.findings[0]).not.toHaveProperty("baselineState");
    expect(summary.headline.total).toBe(payload.findings.length);
    expect(payload.tool.version).toBe("9.9.9");
  });

  it("says diff mode, baseline counts and states, and what was incomplete", () => {
    const findings = [record(1), { ...record(2), baselineState: "existing" as const }];
    const { payload } = buildUploadPayload({
      ...source(findings, {
        scope: { since: "abc" },
        baselineUsed: true,
        baseline: { new: 1, existing: 1, fixed: 3 },
        args: { untrusted: true, offline: false, history: true },
        sca: { degraded: true, unresolvedManifests: [], unchecked: [{ file: "pom.xml", count: 1, kind: "maven-unresolved" }] },
      }),
      coverage: {
        engines: [
          { name: "builtin-rules", enabled: true, status: "ok" },
          { name: "opengrep", enabled: true, status: "failed" },
          { name: "trivy", enabled: true, status: "timeout" },
          { name: "gitleaks", enabled: false, status: "missing" },
          { name: "trufflehog", enabled: true, status: "partial" },
          { name: "osv-scanner", enabled: true, status: "something-new" },
          { name: "gitleaks-history", enabled: true, status: "partial", detail: `120 commits; ${SHALLOW_HISTORY_DETAIL}` },
        ],
      },
    });
    expect(payload.run.mode).toBe("diff");
    expect(payload.run.untrusted).toBe(true);
    expect(payload.run.thresholds).toEqual({ failOn: "high", minConfidence: "medium", newOnly: true });
    expect(payload.counts.baseline).toEqual({ new: 1, existing: 1, fixed: 3 });
    expect(payload.findings.map((finding) => [finding.baselineState, finding.countsTowardExit])).toEqual(
      expect.arrayContaining([
        ["new", true],
        ["existing", false],
      ]),
    );
    expect(payload.run.engines).toEqual([
      { name: "builtin-rules", status: "ok" },
      { name: "opengrep", status: "failed" },
      { name: "trivy", status: "timeout" },
      { name: "gitleaks", status: "disabled" },
      { name: "trufflehog", status: "ok" },
      { name: "osv-scanner", status: "disabled" },
      { name: "gitleaks-history", status: "ok" },
    ]);
    expect(payload.run.incomplete).toEqual(["osv_offline", "engine_failed", "engine_timeout", "engine_partial", "deps_unresolved", "shallow_history"]);
    // The words in a warning (a path of the audited tree can hold them) or
    // in a run without --history say nothing.
    const forged = buildUploadPayload(
      source([record(1)], { args: {}, warnings: ["the repository is a shallow clone/package.json: no matching lockfile found"] }),
    ).payload;
    expect(forged.run.incomplete).toEqual([]);
  });

  it("says engine_partial once when an engine reported only a part, and keeps its status ok", () => {
    // A receiver that takes this run for a complete one would count every
    // finding that is not in it as fixed.
    const incomplete = (engines: Array<Record<string, unknown>>) => {
      const { payload } = buildUploadPayload({ ...source([record(1)], { args: {} }), coverage: { engines } });
      return { incomplete: payload.run.incomplete, statuses: payload.run.engines.map((engine) => engine.status) };
    };
    expect(
      incomplete([
        { name: "builtin-rules", enabled: true, status: "ok" },
        { name: "trufflehog", enabled: true, status: "partial" },
      ]),
    ).toEqual({ incomplete: ["engine_partial"], statuses: ["ok", "ok"] });
    // Several engines: one entry. A built-in engine counts as well.
    expect(
      incomplete([
        { name: "builtin-rules", enabled: true, status: "partial" },
        { name: "trivy", enabled: true, status: "partial" },
        { name: "import:semgrep", enabled: true, status: "partial" },
      ]),
    ).toEqual({ incomplete: ["engine_partial"], statuses: ["ok", "ok", "ok"] });
    // Next to a failure, both are said.
    expect(
      incomplete([
        { name: "opengrep", enabled: true, status: "failed" },
        { name: "trivy", enabled: true, status: "partial" },
      ]).incomplete,
    ).toEqual(["engine_failed", "engine_partial"]);
    // Every engine ok, or the partial one not enabled: nothing.
    expect(
      incomplete([
        { name: "builtin-rules", enabled: true, status: "ok" },
        { name: "trivy", enabled: true, status: "ok" },
        { name: "gitleaks", enabled: false, status: "partial" },
      ]),
    ).toEqual({ incomplete: [], statuses: ["ok", "ok", "disabled"] });
    // Two history tools: each entry is its own tool's status, the limit of
    // the whole scan is in `history`.
    const both = buildUploadPayload({
      ...source([record(1)], { args: { history: true } }),
      coverage: {
        engines: [
          { name: "gitleaks-history", enabled: true, status: "ok", detail: "120 commits" },
          { name: "trufflehog-history", enabled: true, status: "ok", detail: "120 commits" },
        ],
        history: { status: "partial", detail: `120 commits; ${SHALLOW_HISTORY_DETAIL}` },
      },
    }).payload;
    expect(both.run.incomplete).toEqual(["engine_partial", "shallow_history"]);
    expect(both.run.engines.map((engine) => engine.status)).toEqual(["ok", "ok"]);
    // No value outside the four of the specification is ever sent.
    for (const status of ["partial", "skipped", "missing", 7, null]) {
      expect(["ok", "failed", "timeout", "disabled"]).toContain(incomplete([{ name: "x", enabled: true, status }]).statuses[0]);
    }
  });

  it("sends the package fields of a dependency finding and nothing else of it", () => {
    const sca = record(1, {
      category: "sca",
      ruleId: "sca-ghsa-xxxx",
      title: "lodash 4.17.20: prototype pollution",
      package: "lodash",
      ecosystem: "npm",
      installedVersion: "4.17.20",
      fixedVersion: "4.17.21",
      advisoryId: "GHSA-xxxx",
      dependencyScope: "dev",
      provenance: { engine: "osv" },
    });
    const { payload } = buildUploadPayload(source([sca]));
    expect(payload.findings[0]).toMatchObject({
      category: "dependencies",
      package: "lodash",
      ecosystem: "npm",
      installedVersion: "4.17.20",
      fixedVersion: "4.17.21",
      advisoryId: "GHSA-xxxx",
      dependencyScope: "dev",
    });
    expect(buildUploadPayload(source([record(2)])).payload.findings[0]).not.toHaveProperty("package");
    // --fail-on-license: license findings decide the exit code but are not
    // in the list; they are counted apart so that the numbers add up.
    const license = record(3, { category: "license", ruleId: "license-denied", provenance: { engine: "license" } });
    const withLicense = buildUploadPayload(source([record(4), license], { failOnLicense: true })).payload;
    expect(withLicense.findings.length).toBe(1);
    expect(withLicense.counts.countingTowardExit).toBe(1);
    expect(withLicense.counts.licensePolicy).toEqual({ countingTowardExit: 1 });
    expect(withLicense.run.exitCode).toBe(1);
    expect(buildUploadPayload(source([record(4), license])).payload.counts).not.toHaveProperty("licensePolicy");
  });

  it("limits and cleans every string, and withholds a title that is not a rule's text", () => {
    expect(uploadText("a\u0000b‮c\nd", 10)).toBe("a b c d");
    expect(uploadText("x".repeat(400), 300)).toHaveLength(300);
    expect(uploadText(42, 10)).toBe("");
    const long = record(1, { file: `src/${"d/".repeat(400)}a.py`, title: "T".repeat(500), ruleId: "r".repeat(300) });
    const cut = buildUploadPayload(source([long])).payload.findings[0] as UploadPayload["findings"][number];
    expect([cut.file.length, cut.title.length, cut.ruleId.length]).toEqual([500, 300, 128]);
    // A secret finding a reviewer or an imported file wrote: a fixed title.
    const agentSecret = record(2, { category: "secrets", title: "the key Zx81mmLpx0WbQr77Pq81 is real", provenance: { engine: "agent" } });
    const imported = record(3, { category: "secrets", title: "password=Xk29fjq0LmZq found", provenance: { engine: "import:semgrep" } });
    expect(uploadTitle(agentSecret)).toBe("Credential detected");
    expect(uploadTitle(imported)).toBe("Credential detected");
    // A built-in secret finding: the detector's title whatever the record says.
    const tampered = record(4, { category: "secrets", ruleId: "secret-aws-access-key", title: "AKIAIOSFODNN7EXAMPLE", provenance: { engine: "builtin-secrets" } });
    expect(uploadTitle(tampered)).toBe("Hardcoded AWS access key");
    // What a reviewer or another tool wrote is never sent, in any category:
    // neither the title (stored masked, or quoting code) nor the rule id
    // made from it.
    const withheld = "Finding (title withheld: it is not a rule's fixed text)";
    for (const title of ['password = "Su******************x9" is live in prod', 'os.system("ls %s" % user) reachable', "admin login is Winter2024admin"]) {
      const agent = record(5, { title, ruleId: "agent-password-sup3rs3cretpassw0rd-x9-is-live", provenance: { engine: "agent" } });
      const sent = buildUploadPayload(source([agent])).payload.findings[0] as UploadPayload["findings"][number];
      expect([sent.title, sent.ruleId]).toEqual(["Finding added by a reviewer", "agent-finding"]);
    }
    const other = record(6, { title: "othertool: akiaz7qw3rt9xyplmn4k", ruleId: "import:othertool:akiaz7qw3rt9xyplmn4k", provenance: { engine: "import:othertool" } });
    const sentOther = buildUploadPayload(source([other])).payload.findings[0] as UploadPayload["findings"][number];
    expect([sentOther.title, sentOther.ruleId]).toEqual(["Finding imported from another tool", "import:othertool"]);
    expect(uploadRuleId(record(7, { ruleId: "x", provenance: { engine: "import:Bad Tool/../x" } }))).toBe("import");
    // A rule's title that holds a value, raw or masked, is not a rule's title.
    expect(uploadTitle(record(8, { title: 'calls login(password = "Xk29fjq0LmZq")' }))).toBe(withheld);
    expect(uploadTitle(record(9, { title: "key ab************yz found" }))).toBe(withheld);
    expect(uploadTitle(record(10, { title: "" }))).toBe(withheld);
    expect(uploadRuleId(record(11, { ruleId: "AKIAIOSFODNN7EXAMPLE" }))).toBe("rule");
    // A cut never leaves half a character, and a path keeps its blanks.
    expect(uploadText(`${"a".repeat(499)}😀.py`, 500)).toBe("a".repeat(499));
    expect(uploadText("x\ud83d", 10)).toBe("x");
    expect(uploadText("x\ud83dy\udc00z", 10)).toBe("x\ufffdy\ufffdz");
    expect(uploadText("a\u061cb\u00adc", 10)).toBe("a b c");
    expect(uploadPath("dir/a  b\t.py ", 500)).toBe("dir/a  b .py ");
  });

  it("cuts the list further when the body would pass 512 kB", () => {
    const findings = Array.from({ length: 1500 }, (_, index) =>
      record(index, { file: `${"deep/".repeat(90)}${index}.py`, title: "A long rule title ".repeat(15), severity: index < 5 ? "critical" : "high" }),
    );
    const { payload, summary } = buildUploadPayload(source(findings));
    const size = Buffer.byteLength(JSON.stringify(payload), "utf8");
    expect(size).toBeLessThanOrEqual(UPLOAD_MAX_BYTES);
    expect(size).toBeGreaterThan(UPLOAD_MAX_BYTES * 0.9);
    expect(payload.truncated).toBe(true);
    expect(payload.findings.length).toBeLessThan(UPLOAD_MAX_FINDINGS);
    // The counts are whole and the most severe are kept.
    expect(payload.counts.bySeverity.high + payload.counts.bySeverity.critical).toBe(1500);
    expect(summary.headline.total).toBe(1500);
    expect(payload.findings.slice(0, 5).every((finding) => finding.severity === "critical")).toBe(true);
  });
});

describe("where it goes and with which token", () => {
  it("accepts https, and http for this machine only", () => {
    expect(parseUploadUrl("https://monitor.example.com/api/runs?item=7").href).toBe("https://monitor.example.com/api/runs?item=7");
    expect(parseUploadUrl("http://localhost:8080/x").hostname).toBe("localhost");
    expect(parseUploadUrl("http://127.0.0.1/x").hostname).toBe("127.0.0.1");
    for (const bad of ["http://monitor.example.com/x", "ftp://localhost/x", "monitor.example.com", "", "https://user:pw@monitor.example.com/x", "http://localhost.evil.example/x", "file:///etc/passwd"]) {
      expect(() => parseUploadUrl(bad), bad).toThrow(UploadUsageError);
    }
  });

  it("reads the token from the environment only and refuses one that is not a header value", () => {
    expect(uploadToken({ CODE_AUDIT_UPLOAD_TOKEN: ` ${TOKEN}\n` })).toBe(TOKEN);
    for (const env of [{}, { CODE_AUDIT_UPLOAD_TOKEN: "" }, { CODE_AUDIT_UPLOAD_TOKEN: "a b" }, { CODE_AUDIT_UPLOAD_TOKEN: "a\r\nX-Evil: 1" }, { CODE_AUDIT_UPLOAD_TOKEN: "töken" }]) {
      expect(() => uploadToken(env)).toThrow(UploadUsageError);
    }
  });

  it("takes commit and branch from the arguments, else from the CI variables, else leaves them out", () => {
    expect(uploadContext({ commit: "a1", branch: "b1" }, { GITHUB_SHA: "g", GITHUB_REF_NAME: "gb" })).toEqual({ commit: "a1", branch: "b1" });
    expect(uploadContext({}, { GITHUB_SHA: "g", GITHUB_REF_NAME: "gb", CI_COMMIT_SHA: "c", CI_COMMIT_BRANCH: "cb" })).toEqual({ commit: "g", branch: "gb" });
    expect(uploadContext({}, { CI_COMMIT_SHA: "c", CI_COMMIT_BRANCH: "cb" })).toEqual({ commit: "c", branch: "cb" });
    expect(uploadContext({}, {})).toEqual({});
    expect(uploadContext({ commit: "x\u0000y" }, {})).toEqual({ commit: "x y" });
    // An empty variable does not hide the next one; a tag is not a branch.
    expect(uploadContext({}, { GITHUB_SHA: "", GITHUB_REF_NAME: " ", CI_COMMIT_SHA: "c", CI_COMMIT_BRANCH: "cb" })).toEqual({ commit: "c", branch: "cb" });
    expect(uploadContext({}, { GITHUB_SHA: "g", GITHUB_REF_NAME: "v1.2.3", GITHUB_REF_TYPE: "tag" })).toEqual({ commit: "g" });
    expect(uploadContext({}, { GITHUB_SHA: "g", GITHUB_REF_NAME: "main", GITHUB_REF_TYPE: "branch" })).toEqual({ commit: "g", branch: "main" });
  });
});

describe("the request", () => {
  const payload = (): UploadPayload => payloadOf(smallRun);
  const noSleep = { sleep: async () => undefined };

  it("retries a 5xx answer and a network error twice, with a growing pause, and gives up", async () => {
    const down = await service(() => ({ status: 500, body: { reason: "boom" } }));
    const pauses: number[] = [];
    const outcome = await sendUpload(payload(), { url: new URL(down.url), token: TOKEN, sleep: async (ms) => void pauses.push(ms) });
    await down.close();
    expect(outcome).toEqual({ kind: "failed", reason: "the service answered HTTP 500", attempts: 3 });
    expect(down.received.length).toBe(3);
    expect(pauses).toEqual([1000, 3000]);
    // Nothing listens: a network error, three attempts.
    const gone = await sendUpload(payload(), { url: new URL(down.url), token: TOKEN, ...noSleep });
    expect(gone).toEqual({ kind: "failed", reason: "the request could not be sent (network error)", attempts: 3 });
  });

  it("recovers when a retry succeeds", async () => {
    const flaky = await service((count) => (count < 3 ? { status: 503 } : { status: 200, body: { ok: true } }));
    const outcome = await sendUpload(payload(), { url: new URL(flaky.url), token: TOKEN, ...noSleep });
    await flaky.close();
    expect(outcome).toEqual({ kind: "stored", status: 200 });
    expect(flaky.received.length).toBe(3);
  });

  it("gives up on a service that does not answer in time", async () => {
    const silent = await service(() => ({ status: 200, hang: true }));
    const started = Date.now();
    const outcome = await sendUpload(payload(), { url: new URL(silent.url), token: TOKEN, timeoutMs: 150, ...noSleep });
    await silent.close();
    expect(outcome).toEqual({ kind: "failed", reason: "the request timed out", attempts: 3 });
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it("does not retry a 4xx answer and does not follow a redirect", async () => {
    const forbidden = await service(() => ({ status: 403, body: { reason: "token\u0000 revoked\n" } }));
    const outcome = await sendUpload(payload(), { url: new URL(forbidden.url), token: TOKEN, ...noSleep });
    await forbidden.close();
    expect(outcome).toEqual({ kind: "rejected", status: 403, reason: "token revoked" });
    expect(forbidden.received.length).toBe(1);
    const other = await service(() => ({ status: 200 }));
    const redirecting = http.createServer((_request, response) => {
      response.statusCode = 307;
      response.setHeader("location", other.url);
      response.end();
    });
    await new Promise<void>((resolve) => redirecting.listen(0, "127.0.0.1", resolve));
    const from = `http://127.0.0.1:${(redirecting.address() as AddressInfo).port}/x`;
    const redirected = await sendUpload(payload(), { url: new URL(from), token: TOKEN, ...noSleep });
    redirecting.closeAllConnections();
    await new Promise<void>((resolve) => redirecting.close(() => resolve()));
    await other.close();
    // A redirect is an answer: not followed (the token went to the host
    // that was named and to no other) and not tried again.
    expect(redirected).toEqual({ kind: "rejected", status: 307, reason: "the service answered with a redirect, which is not followed: give the final URL" });
    expect(other.received).toEqual([]);

    // A service that echoes what it was sent does not get the token printed.
    const echo = await service(() => ({ status: 401, body: { reason: `invalid token ${TOKEN} (Bearer ${TOKEN})` } }));
    const echoed = await sendUpload(payload(), { url: new URL(echo.url), token: TOKEN, ...noSleep });
    await echo.close();
    expect(echoed).toEqual({ kind: "rejected", status: 401, reason: "invalid token [token] (Bearer [token])" });

    // A huge answer is not read to its end.
    const flood = http.createServer((_request, response) => {
      response.statusCode = 400;
      response.setHeader("content-type", "application/json");
      const chunk = Buffer.alloc(1024 * 1024, 0x20);
      let sent = 0;
      const pump = (): void => {
        while (sent < 200 && response.write(chunk)) sent += 1;
        if (sent < 200) response.once("drain", pump);
        else response.end();
      };
      response.on("error", () => undefined);
      pump();
    });
    await new Promise<void>((resolve) => flood.listen(0, "127.0.0.1", resolve));
    const before = process.memoryUsage().rss;
    const flooded = await sendUpload(payload(), { url: new URL(`http://127.0.0.1:${(flood.address() as AddressInfo).port}/x`), token: TOKEN, ...noSleep });
    flood.closeAllConnections();
    await new Promise<void>((resolve) => flood.close(() => resolve()));
    expect(flooded).toEqual({ kind: "rejected", status: 400, reason: "" });
    expect(process.memoryUsage().rss - before).toBeLessThan(120 * 1024 * 1024);
  });
});

describe("the command", () => {
  const everything = (result: CliResult): string => `${result.stdout}\n${result.stderr}`;

  it("sends the payload with the token in a header, and says where it went", async () => {
    const ok = await service(() => ({ status: 200, body: { stored: true } }));
    const result = await cli(["upload", smallRun.runDir, "--to", `${ok.url}?item=42`], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN, GITHUB_SHA: "f00d", GITHUB_REF_NAME: "main" });
    await ok.close();
    expect(result.status).toBe(0);
    expect(result.stderr).toBe("");
    expect(result.stdout).toMatch(/^upload: run \S+: 5 finding\(s\) sent to http:\/\/127\.0\.0\.1:\d+\/api\/v1\/runs\n$/);
    expect(ok.received.length).toBe(1);
    const request = ok.received[0] as Received;
    expect([request.method, request.url, request.authorization, request.contentType]).toEqual(["POST", "/api/v1/runs?item=42", `Bearer ${TOKEN}`, "application/json"]);
    const sent = JSON.parse(request.body) as UploadPayload;
    expect(sent.run).toMatchObject({ commit: "f00d", branch: "main" });
    // What was sent is what --dry-run prints.
    const dry = await cli(["upload", smallRun.runDir, "--dry-run"], { GITHUB_SHA: "f00d", GITHUB_REF_NAME: "main" });
    expect(JSON.parse(dry.stdout)).toEqual(sent);
    expect(everything(result)).not.toContain(TOKEN);
  });

  it("treats 202 as received and prints the reason", async () => {
    const later = await service(() => ({ status: 202, body: { reason: "branch_not_watched" } }));
    const result = await cli(["upload", smallRun.runDir, "--to", later.url], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    await later.close();
    expect(result.status).toBe(0);
    expect(result.stderr).toBe("");
    expect(result.stdout).toMatch(/received by http:\/\/127\.0\.0\.1:\d+\/api\/v1\/runs but not stored: branch_not_watched\n$/);
  });

  it("says to update one side when the schema is not supported, and exits 0", async () => {
    const old = await service(() => ({ status: 400, body: { reason: "unsupported_schema" } }));
    const result = await cli(["upload", smallRun.runDir, "--to", old.url], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    await old.close();
    expect(result.status).toBe(0);
    expect(old.received.length).toBe(1);
    expect(result.stderr).toMatch(/^warning: upload: .* does not accept schemaVersion 1 of code-audit \S+ \(unsupported_schema\); update code-audit or the monitoring service/);
    expect(everything(result)).not.toContain(TOKEN);
  });

  it("warns and exits 0 for any other refusal, without a retry", async () => {
    const refused = await service(() => ({ status: 401, body: { reason: `bad token ${TOKEN}` } }));
    const result = await cli(["upload", smallRun.runDir, "--to", refused.url], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    await refused.close();
    expect(result.status).toBe(0);
    expect(refused.received.length).toBe(1);
    expect(result.stderr).toMatch(/^warning: upload: .* refused the upload \(HTTP 401, /);
    expect(result.stdout).toBe("");
  });

  it("warns and exits 0 when the service is down, after three attempts", async () => {
    const down = await service(() => ({ status: 500 }));
    const result = await cli(["upload", smallRun.runDir, "--to", down.url], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    await down.close();
    expect(result.status).toBe(0);
    expect(down.received.length).toBe(3);
    expect(result.stdout).toBe("");
    expect(result.stderr).toMatch(/^warning: upload: http:\/\/127\.0\.0\.1:\d+\/api\/v1\/runs could not be reached after 3 attempts \(the service answered HTTP 500\)\. Nothing was stored; the scan result is not affected\.\n$/);
    expect(everything(result)).not.toContain(TOKEN);
  }, 30_000);

  it("exits 2 for what the user has to fix, and never prints the token", async () => {
    const cases: Array<[string[], Record<string, string>, RegExp]> = [
      [["upload", smallRun.runDir, "--to", "https://monitor.example.com/x"], {}, /CODE_AUDIT_UPLOAD_TOKEN is not set/],
      [["upload", smallRun.runDir, "--to", "http://monitor.example.com/x"], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN }, /--to must be an https URL/],
      [["upload", smallRun.runDir], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN }, /upload requires --to <url>/],
      [["upload", "--to", "https://monitor.example.com/x"], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN }, /upload requires a run id or run directory/],
      [["upload", path.join(temp, "no-such-run"), "--dry-run"], {}, /code-audit: /],
      [["upload", smallRun.runDir, "--to", "https://monitor.example.com/x", "--token", TOKEN], {}, /does not take the token as an argument/],
      [["upload", smallRun.runDir, "--to", "https://monitor.example.com/x", "--frobnicate"], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN }, /upload unknown argument: --frobnicate/],
      [["upload", smallRun.runDir, "--to", `https://u:${TOKEN}@monitor.example.com/x`], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN }, /--to must not hold credentials/],
    ];
    for (const [args, env, message] of cases) {
      const result = await cli(args, env);
      expect([args.slice(1).join(" ").replace(TOKEN, "<token>"), result.status]).toEqual([args.slice(1).join(" ").replace(TOKEN, "<token>"), 2]);
      expect(result.stderr).toMatch(message);
      // The usage text may follow; the token never does, not even when it
      // was (wrongly) given on the command line.
      expect(result.stderr.split("\n")[0]).not.toContain(TOKEN);
      expect(result.stdout).not.toContain(TOKEN);
    }
    // --dry-run needs no token and no --to, and prints none.
    const dry = await cli(["upload", smallRun.runDir, "--dry-run"], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    expect(dry.status).toBe(0);
    expect(everything(dry)).not.toContain(TOKEN);
  });

  it("sends engine_partial for a run with a partial engine, the same as --dry-run prints", async () => {
    // The stored run of a scan, with one engine recorded as partial.
    const runDir = path.join(temp, "out-partial", path.basename(smallRun.runDir));
    fs.cpSync(smallRun.runDir, runDir, { recursive: true });
    const coveragePath = path.join(runDir, "coverage.json");
    const coverage = JSON.parse(fs.readFileSync(coveragePath, "utf8")) as { engines: Array<Record<string, unknown>> };
    expect(coverage.engines.length).toBeGreaterThan(0);
    const whole = JSON.parse((await cli(["upload", runDir, "--dry-run"])).stdout) as UploadPayload;
    expect(whole.run.incomplete).not.toContain("engine_partial");
    const engine = coverage.engines.find((item) => item.name === "trufflehog") as Record<string, unknown>;
    expect(engine).toBeDefined();
    Object.assign(engine, { enabled: true, status: "partial", detail: "2 of 5 chunks" });
    fs.writeFileSync(coveragePath, JSON.stringify(coverage));
    const monitor = await service(() => ({ status: 200 }));
    const result = await cli(["upload", runDir, "--to", monitor.url], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    await monitor.close();
    expect([result.status, result.stderr, monitor.received.length]).toEqual([0, "", 1]);
    const sent = JSON.parse((monitor.received[0] as Received).body) as UploadPayload;
    expect(sent.run.incomplete).toContain("engine_partial");
    expect(sent.run.incomplete.filter((item) => item === "engine_partial").length).toBe(1);
    expect(sent.run.engines.find((engine) => engine.name === "trufflehog")).toEqual({ name: "trufflehog", status: "ok" });
    expect(sent.schemaVersion).toBe(1);
    const dry = await cli(["upload", runDir, "--dry-run"]);
    expect(JSON.parse(dry.stdout)).toEqual(sent);
  });

  it("takes <out>/latest of scan --latest-link and reports the run it is a copy of", async () => {
    const out = path.join(temp, "out-latest");
    const scanned = await cli(["scan", smallProject("latest"), "--ci", "--latest-link", "--out", out, "--format", "md,json", "--offline", "--engines", "builtin"]);
    expect(scanned.status).toBe(1);
    const latest = path.join(out, "latest");
    expect(fs.existsSync(path.join(latest, "run.json"))).toBe(false);
    const runIds = fs.readdirSync(out).filter((name) => name !== "latest");
    expect(runIds.length).toBe(1);
    const runId = runIds[0] as string;
    const monitor = await service(() => ({ status: 200 }));
    const result = await cli(["upload", latest, "--to", monitor.url], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    // A relative path with a trailing slash, as a CI script writes it.
    const relative = await cli(["upload", `${path.relative(process.cwd(), latest)}/`, "--to", monitor.url], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    await monitor.close();
    expect([result.status, result.stderr, relative.status, monitor.received.length]).toEqual([0, "", 0, 2]);
    expect(result.stdout).toContain(`upload: run ${runId}: `);
    const sent = JSON.parse((monitor.received[0] as Received).body) as UploadPayload;
    expect(sent.run.runId).toBe(runId);
    expect(JSON.parse((monitor.received[1] as Received).body)).toEqual(sent);
    // The same as for the run directory itself, sent or printed.
    for (const ref of [latest, path.join(out, runId)]) {
      const dry = await cli(["upload", ref, "--dry-run"]);
      expect([dry.status, JSON.parse(dry.stdout)]).toEqual([0, sent]);
    }

    // A second scan into the same directory: `latest` follows it.
    const again = await cli(["scan", smallProject("latest"), "--ci", "--latest-link", "--out", out, "--format", "md,json", "--offline", "--engines", "builtin"]);
    expect(again.status).toBe(1);
    const second = fs.readdirSync(out).filter((name) => name !== "latest" && name !== runId);
    expect(second.length).toBe(1);
    expect((JSON.parse((await cli(["upload", latest, "--dry-run"])).stdout) as UploadPayload).run.runId).toBe(second[0]);
  }, 120_000);

  it("exits 2 with the reason when latest is missing or its run directory is not complete", async () => {
    const out = path.join(temp, "out-latest-broken");
    const scanned = await cli(["scan", smallProject("latest-broken"), "--ci", "--latest-link", "--out", out, "--format", "md,json", "--offline", "--engines", "builtin"]);
    expect(scanned.status).toBe(1);
    const latest = path.join(out, "latest");
    const runId = fs.readdirSync(out).filter((name) => name !== "latest")[0] as string;
    const runDir = path.join(out, runId);
    const monitor = await service(() => ({ status: 200 }));
    const refused = async (ref: string, message: RegExp): Promise<void> => {
      for (const args of [["upload", ref, "--to", monitor.url], ["upload", ref, "--dry-run"]]) {
        const result = await cli(args, { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
        expect([args[2], result.status, result.stdout]).toEqual([args[2], 2, ""]);
        expect(result.stderr).toMatch(message);
        expect(result.stderr).not.toContain(TOKEN);
      }
    };
    // No latest at all (a scan without --latest-link).
    await refused(path.join(temp, "out-small", "latest"), /latest does not exist \(scan with --out <dir> --latest-link writes <dir>\/latest\)/);
    // run.json of the run is gone.
    fs.renameSync(path.join(runDir, "run.json"), path.join(runDir, "run.json.away"));
    await refused(latest, /is a copy of run \S+, and the run directory next to it is not complete/);
    // run.json of another run.
    const record = JSON.parse(fs.readFileSync(path.join(runDir, "run.json.away"), "utf8")) as Record<string, unknown>;
    fs.writeFileSync(path.join(runDir, "run.json"), JSON.stringify({ ...record, runId: "another-run" }));
    await refused(latest, /the run directory next to it is not complete/);
    fs.renameSync(path.join(runDir, "run.json.away"), path.join(runDir, "run.json"));
    expect((await cli(["upload", latest, "--dry-run"])).status).toBe(0);
    // The run directory is gone, or is a link to another place.
    fs.renameSync(runDir, path.join(out, "moved-away"));
    await refused(latest, /its run directory is not next to it/);
    fs.symlinkSync(path.join(out, "moved-away"), runDir);
    await refused(latest, /its run directory is not next to it/);
    fs.unlinkSync(runDir);
    fs.renameSync(path.join(out, "moved-away"), runDir);
    // latest names a run id that is a path, or none: never followed.
    const findingsPath = path.join(latest, "findings.json");
    const envelope = JSON.parse(fs.readFileSync(findingsPath, "utf8")) as { run: Record<string, unknown> };
    fs.writeFileSync(findingsPath, JSON.stringify({ ...envelope, run: { ...envelope.run, runId: `../${path.basename(out)}/${runId}` } }));
    await refused(latest, /findings\.json names no run id|findings\.json cannot be read/);
    fs.rmSync(findingsPath);
    await refused(latest, /holds no findings\.json/);
    // latest is a file, or a link.
    fs.rmSync(latest, { recursive: true });
    fs.writeFileSync(latest, "x");
    await refused(latest, /latest is not a directory/);
    fs.rmSync(latest);
    fs.symlinkSync(runDir, latest);
    await refused(latest, /is a symbolic link/);
    await monitor.close();
    expect(monitor.received).toEqual([]);
  }, 120_000);

  it("does not make scan send anything: only upload names the destination", async () => {
    const watcher = await service(() => ({ status: 200 }));
    const root = smallProject("scan-only");
    const result = await cli(["scan", root, "--offline", "--no-external", "--out", path.join(temp, "out-scan-only")], { CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    await watcher.close();
    expect(result.status).toBe(1);
    expect(watcher.received).toEqual([]);
    expect(everything(result)).not.toContain(TOKEN);
  });
});

describe("the report step of the GitHub Action", () => {
  /** scripts/action/report.sh as the step runs it. */
  function step(env: Record<string, string>): Promise<CliResult> {
    return new Promise((resolve, reject) => {
      const base: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: process.env.HOME };
      const child = spawn("bash", [path.join(REPO_ROOT, "scripts/action/report.sh")], {
        env: { ...base, SRC: REPO_ROOT, REPORT_DIR: smallRun.runDir, GITHUB_SHA: "c0ffee", GITHUB_REF_NAME: "main", ...env },
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
      child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
      child.on("error", reject);
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
  }

  it("declares the inputs, passes the token through the environment and cannot fail the job", () => {
    const action = fs.readFileSync(path.join(REPO_ROOT, "action.yml"), "utf8");
    for (const input of ["report-to", "report-token"]) expect(action).toMatch(new RegExp(`^  ${input}:`, "m"));
    const stepText = action.slice(action.indexOf("- name: Report to the monitoring service"), action.indexOf("- name: Result\n"));
    expect(stepText).toContain("CODE_AUDIT_UPLOAD_TOKEN: ${{ inputs.report-token }}");
    expect(stepText).toContain("REPORT_TO: ${{ inputs.report-to }}");
    expect(stepText).toMatch(/continue-on-error: true/);
    // Inputs reach the shell as environment variables only.
    expect(stepText).toMatch(/run: bash "\$ACTION_PATH\/scripts\/action\/report\.sh"/);
    expect(stepText.split("run:")[1]).not.toContain("${{");
    const script = fs.readFileSync(path.join(REPO_ROOT, "scripts/action/report.sh"), "utf8");
    expect(script).not.toMatch(/--token/);
    expect(script.trimEnd().endsWith("exit 0")).toBe(true);
  });

  it("works on the directory the Action's own scan writes", async () => {
    // The Action's flags. `latest` holds the reports only, so the step is
    // given the run directory that the Scan step finds.
    const root = smallProject("action-flags");
    const out = path.join(temp, "out-action-flags");
    const scanned = await cli(["scan", root, "--untrusted", "--ci", "--latest-link", "--out", out, "--format", "md,json,sarif,html", "--offline", "--engines", "builtin"]);
    expect(scanned.status).toBe(1);
    expect(fs.existsSync(path.join(out, "latest", "run.json"))).toBe(false);
    const action = fs.readFileSync(path.join(REPO_ROOT, "action.yml"), "utf8");
    expect(action).toContain('run_dir="$(find "$OUT" -mindepth 2 -maxdepth 2 -name run.json -print 2>/dev/null | sort | tail -n 1)"');
    expect(action).toContain("REPORT_DIR: ${{ steps.scan.outputs.run-dir }}");
    const runDirs = fs.readdirSync(out).filter((name) => name !== "latest" && fs.existsSync(path.join(out, name, "run.json")));
    expect(runDirs.length).toBe(1);
    const monitor = await service(() => ({ status: 200 }));
    const sent = await step({ EVENT_NAME: "push", REPORT_TO: monitor.url, CODE_AUDIT_UPLOAD_TOKEN: TOKEN, REPORT_DIR: path.join(out, runDirs[0] as string) });
    const notRun = await step({ EVENT_NAME: "push", REPORT_TO: monitor.url, CODE_AUDIT_UPLOAD_TOKEN: TOKEN, REPORT_DIR: path.join(out, "latest") });
    await monitor.close();
    expect([sent.status, monitor.received.length]).toEqual([0, 1]);
    expect((JSON.parse((monitor.received[0] as Received).body) as UploadPayload).run.untrusted).toBe(true);
    expect(notRun.stdout).toMatch(/the scan did not complete, so there is nothing to report/);
  });

  it("reports on push, schedule and workflow_dispatch", async () => {
    for (const event of ["push", "schedule", "workflow_dispatch"]) {
      const monitor = await service(() => ({ status: 200 }));
      const result = await step({ EVENT_NAME: event, REPORT_TO: monitor.url, CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
      await monitor.close();
      expect([event, result.status, monitor.received.length]).toEqual([event, 0, 1]);
      const sent = JSON.parse((monitor.received[0] as Received).body) as UploadPayload;
      expect(sent.run).toMatchObject({ commit: "c0ffee", branch: "main", mode: "full" });
      expect((monitor.received[0] as Received).authorization).toBe(`Bearer ${TOKEN}`);
      expect(`${result.stdout}${result.stderr}`).not.toContain(TOKEN);
    }
  });

  it("does not report a pull request, and says why", async () => {
    const monitor = await service(() => ({ status: 200 }));
    for (const event of ["pull_request", "pull_request_target"]) {
      const result = await step({ EVENT_NAME: event, REPORT_TO: monitor.url, CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
      expect([event, result.status]).toEqual([event, 0]);
      expect(result.stdout).toMatch(/^::notice::code-audit - the result of a \S+ event is not reported to the monitoring service: a pull request is scanned in diff mode/);
    }
    for (const event of ["merge_group", "release", "workflow_run", ""]) {
      const result = await step({ EVENT_NAME: event, REPORT_TO: monitor.url, CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
      expect([event, result.status]).toEqual([event, 0]);
      expect(result.stdout).toMatch(/^::notice::code-audit - the result of a \S+ event is not reported to the monitoring service\. Reports are sent on push, schedule and workflow_dispatch/);
    }
    await monitor.close();
    expect(monitor.received).toEqual([]);
  });

  it("reports nothing without both inputs, without a finished scan, and never fails", async () => {
    const monitor = await service(() => ({ status: 200 }));
    const silent = await step({ EVENT_NAME: "push" });
    expect([silent.status, silent.stdout, silent.stderr]).toEqual([0, "", ""]);
    const noToken = await step({ EVENT_NAME: "push", REPORT_TO: monitor.url });
    expect([noToken.status, noToken.stdout]).toEqual([0, expect.stringMatching(/^::notice::code-audit - report-to is set but report-token is empty/)]);
    const noUrl = await step({ EVENT_NAME: "push", CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    expect([noUrl.status, noUrl.stdout]).toEqual([0, expect.stringMatching(/^::notice::code-audit - report-token is set but report-to is empty/)]);
    const noRun = await step({ EVENT_NAME: "push", REPORT_TO: monitor.url, CODE_AUDIT_UPLOAD_TOKEN: TOKEN, REPORT_DIR: "" });
    expect([noRun.status, noRun.stdout]).toEqual([0, expect.stringMatching(/the scan did not complete/)]);
    await monitor.close();
    expect(monitor.received).toEqual([]);
    // A bad URL (the CLI exits 2) and a refusing service: still exit 0.
    const badUrl = await step({ EVENT_NAME: "push", REPORT_TO: "http://monitor.example.com/x", CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    expect(badUrl.status).toBe(0);
    expect(badUrl.stdout).toContain("::warning::code-audit - the report could not be sent");
    const refusing = await service(() => ({ status: 403, body: { reason: "nope" } }));
    const refused = await step({ EVENT_NAME: "push", REPORT_TO: refusing.url, CODE_AUDIT_UPLOAD_TOKEN: TOKEN });
    await refusing.close();
    expect(refused.status).toBe(0);
    expect(refused.stderr).toMatch(/warning: upload: .* refused the upload \(HTTP 403, nope\)/);
    for (const result of [noToken, noUrl, noRun, badUrl, refused]) expect(`${result.stdout}${result.stderr}`).not.toContain(TOKEN);
  });
});
