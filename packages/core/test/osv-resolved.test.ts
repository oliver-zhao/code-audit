/**
 * 0.6.1 host-fix review round 2: records of dependency versions osv-scanner
 * resolved from a manifest (`resolvedBy`). Modelled on the reviewer's probe
 * `m1`: a pom.xml (Maven transitive: tomcat), a requirements.txt (floating
 * PyPI transitive: certifi) and a requirements-dev.txt that pins certifi.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it } from "vitest";
import { scanProject } from "../src/scan.js";
import { verifyFix } from "../src/fixVerify.js";
import { CLI, cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("osv-resolved");
afterAll(() => cleanup(temp));

const POM =
  '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>demo</artifactId>\n  <version>1.0.0</version>\n  <dependencies>\n    <dependency>\n      <groupId>org.springframework.boot</groupId>\n      <artifactId>spring-boot-starter-web</artifactId>\n      <version>2.5.0</version>\n    </dependency>\n  </dependencies>\n</project>\n';

/**
 * A fake osv-scanner on PATH. `state.json` next to it says which resolved
 * packages it still reports (the scanner's environment is minimal, so a file
 * stands in for environment variables).
 */
interface FakeState {
  tomcat: boolean;
  certifi: boolean;
  /** Further resolved Maven packages (org.example:lib<i>). */
  extra?: number;
}

function fakeTool(name: string, initial: FakeState = { tomcat: true, certifi: true }): {
  bin: string;
  setState: (state: FakeState) => void;
  invocations: () => string[][];
} {
  const bin = path.join(temp, name);
  fs.mkdirSync(bin, { recursive: true });
  const script = path.join(bin, "osv-scanner.cjs");
  fs.writeFileSync(
    script,
    [
      "const fs = require('fs'), path = require('path');",
      "const args = process.argv.slice(2);",
      "if (args.includes('--version')) { console.log('osv-scanner version: 2.7.1'); process.exit(0); }",
      "fs.appendFileSync(path.join(__dirname, 'argv.jsonl'), JSON.stringify(args) + '\\n');",
      "const state = JSON.parse(fs.readFileSync(path.join(__dirname, 'state.json'), 'utf8'));",
      "const root = args[args.length - 1];",
      "const vuln = (id, name, eco, fixed) => ({ id, summary: id + ' summary', aliases: [], affected: [{ package: { name, ecosystem: eco }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }], database_specific: { severity: 'HIGH' } });",
      "const pkg = (name, version, eco, v) => ({ package: { name, version, ecosystem: eco }, vulnerabilities: [v], groups: [{ ids: [v.id], max_severity: '8.1' }] });",
      "const T = vuln('GHSA-aaaa-bbbb-cccc', 'org.apache.tomcat.embed:tomcat-embed-core', 'Maven', '9.0.99');",
      "const C = vuln('GHSA-dddd-eeee-ffff', 'certifi', 'PyPI', '2099.1.1');",
      "const results = [];",
      "const has = (file) => fs.existsSync(path.join(root, file));",
      "const extra = Array.from({ length: state.extra || 0 }, (_, i) => pkg('org.example:lib' + i, '1.0.0', 'Maven', vuln('GHSA-lib' + i, 'org.example:lib' + i, 'Maven', '2.0.0')));",
      // Like the real tool (checked with 2.7.1): a source with nothing vulnerable is
      // left out, unless --all-packages lists it with its clean packages.
      "const all = args.includes('--all-packages');",
      "const clean = (name, version, eco) => ({ package: { name, version, ecosystem: eco }, vulnerabilities: [], groups: [] });",
      "const add = (file, type, vulnerable, cleanPkgs) => { if (vulnerable.length > 0 || all) results.push({ source: { path: path.join(root, file), type }, packages: [...vulnerable, ...(all ? cleanPkgs : [])] }); };",
      "if (has('pom.xml')) add('pom.xml', 'unknown', [...(state.tomcat ? [pkg('org.apache.tomcat.embed:tomcat-embed-core', '9.0.46', 'Maven', T)] : []), ...extra], [clean('org.apache.tomcat.embed:tomcat-embed-core', '9.0.99', 'Maven')]);",
      "if (has('requirements.txt')) add('requirements.txt', 'unknown', state.certifi ? [pkg('certifi', '2026.7.22', 'PyPI', C)] : [], [clean('certifi', '2099.1.1', 'PyPI')]);",
      "if (has('requirements-dev.txt') && fs.readFileSync(path.join(root, 'requirements-dev.txt'), 'utf8').includes('certifi')) results.push({ source: { path: path.join(root, 'requirements-dev.txt'), type: 'lockfile' }, packages: [pkg('certifi', '2026.7.22', 'PyPI', C)] });",
      "process.stdout.write(JSON.stringify({ results }));",
      "process.exit(1);",
    ].join("\n"),
  );
  fs.writeFileSync(path.join(bin, "osv-scanner"), `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(script)} "$@"\n`, { mode: 0o755 });
  const setState = (state: FakeState) => fs.writeFileSync(path.join(bin, "state.json"), JSON.stringify(state));
  setState(initial);
  const invocations = () => {
    const log = path.join(bin, "argv.jsonl");
    return fs.existsSync(log)
      ? fs.readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as string[])
      : [];
  };
  return { bin, setState, invocations };
}

/** No OSV.dev answer for the built-in check: the scan runs online without the network. */
const NO_OSV = {
  async postJson(_url: string, body: unknown) {
    return { results: (body as { queries: unknown[] }).queries.map(() => ({ vulns: [] })) };
  },
  async getJson(): Promise<unknown> {
    throw new Error("not used");
  },
};

async function project(name: string, devPin: boolean, options: { offline?: boolean; state?: FakeState } = {}) {
  const root = path.join(temp, name);
  writeFile(root, "pom.xml", POM);
  writeFile(root, "requirements.txt", "flask==3.0.3\n");
  if (devPin) writeFile(root, "requirements-dev.txt", "certifi==2026.7.22\n");
  const tool = fakeTool(`${name}-bin`, options.state);
  const pathEnv = `${tool.bin}${path.delimiter}${path.dirname(process.execPath)}${path.delimiter}/usr/bin${path.delimiter}/bin`;
  const result = await scanProject({
    root,
    engines: ["builtin", "osv-scanner"],
    formats: ["md", "json"],
    ...(options.offline ? { offline: true } : { http: NO_OSV }),
    pathEnv,
  });
  return { root, result, pathEnv, tool };
}

describe("resolved dependency records", () => {
  it("verify-fix re-runs osv-scanner for a resolved record and never says 'no longer listed' (probe m1)", async () => {
    const { root, result, pathEnv, tool } = await project("verify", false);
    const tomcat = result.findings.find((finding) => finding.package === "org.apache.tomcat.embed:tomcat-embed-core");
    const certifi = result.findings.find((finding) => finding.package === "certifi");
    expect(tomcat).toMatchObject({ resolvedBy: "osv-scanner", confidence: "medium" });
    expect(certifi).toMatchObject({ resolvedBy: "osv-scanner", confidence: "low" });
    const check = async (id: string, options: { offline?: boolean; pathEnv?: string } = {}) =>
      (await verifyFix(result.runId, id, { cwd: root, noRecord: true, pathEnv, http: NO_OSV, ...options })).checks[0];

    // Offline, or without osv-scanner: inconclusive, with the reason.
    expect(await check(tomcat?.id as string, { offline: true })).toMatchObject({ result: "inconclusive", reason: "offline" });
    const missing = await check(tomcat?.id as string, { pathEnv: "/nonexistent" });
    expect(missing).toMatchObject({ result: "inconclusive", reason: "engine-unavailable" });
    expect(missing?.detail).toMatch(/resolved by osv-scanner from pom\.xml/);
    // Unchanged tree: still resolved, still affected.
    const unchanged = await check(tomcat?.id as string);
    expect(unchanged).toMatchObject({ result: "still_vulnerable", reason: "dependency-still-affected", resolvedBy: "osv-scanner" });
    // The fix (a dependencyManagement override, say): osv-scanner no longer resolves an affected tomcat.
    tool.setState({ tomcat: false, certifi: false });
    const fixed = await check(tomcat?.id as string);
    expect(fixed).toMatchObject({ result: "not_detected", reason: "no-match" });
    // Nothing vulnerable is left in pom.xml: the real tool lists it only with --all-packages.
    expect(fixed?.detail).toBe("osv-scanner resolved pom.xml again and reports nothing vulnerable");
    expect(tool.invocations().at(-1)).toContain("--all-packages");
    expect(fixed?.detail).not.toMatch(/no longer listed/);
    // A floating PyPI version is never not_detected.
    const floating = await check(certifi?.id as string);
    expect(floating).toMatchObject({ result: "inconclusive", reason: "unpinned" });

    // CLI output prints no line for them (R2-L2).
    const cli = spawnSync(process.execPath, [CLI, "verify-fix", result.runId, tomcat?.id as string, "--offline"], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, PATH: pathEnv },
    });
    expect(cli.stdout).toContain("pom.xml (resolved by osv-scanner)");
    expect(cli.stdout).not.toMatch(/pom\.xml:1\b/);
    const listed = spawnSync(process.execPath, [CLI, "findings", result.runId, "--kind", "all"], { cwd: root, encoding: "utf8" });
    expect(listed.status, listed.stderr).toBe(0);
    expect(listed.stdout).toContain("pom.xml (resolved by osv-scanner)");
    expect(listed.stdout).not.toMatch(/(pom|requirements)\.xml?:1\b|requirements\.txt:1\b.*certifi/);
  }, 60_000);

  it("a version pinned in another project file is not reported as resolved (R2-L1)", async () => {
    const { result } = await project("devpin", true);
    const certifi = result.findings.filter((finding) => finding.package === "certifi");
    expect(certifi).toHaveLength(1);
    expect(certifi[0]).toMatchObject({ file: "requirements-dev.txt", startLine: 1, confidence: "high" });
    expect(certifi[0]?.resolvedBy).toBeUndefined();
    expect(result.warnings.join("\n")).not.toMatch(/from requirements\.txt that the project does not pin/);
  });

  it("qualifies the built-in Maven warning when osv-scanner resolved the pom (R2-L3)", async () => {
    const { result } = await project("warnings", false);
    const maven = result.warnings.filter((warning) => warning.startsWith("pom.xml: "));
    expect(maven.length).toBeGreaterThan(0);
    for (const warning of maven) {
      if (/Maven has no lockfile/.test(warning)) {
        expect(warning).toMatch(/osv-scanner resolved the transitive dependencies of pom\.xml/);
      }
    }
    // The pom still says that the built-in parser read it alone (0.8.1 said
    // so with "no matching lockfile found", which Maven never has).
    expect(maven.filter((warning) => /Maven has no lockfile/.test(warning))).toHaveLength(1);
    expect(result.warnings.some((warning) => warning.includes("no matching lockfile found") && warning.startsWith("pom.xml"))).toBe(false);
  });

  // Review round 3, M1 (probe m3): one osv-scanner run decides every record.
  it("runs osv-scanner once per verify-fix call for 20 resolved records", async () => {
    const { root, result, pathEnv, tool } = await project("once", false, { state: { tomcat: false, certifi: false, extra: 20 } });
    const resolved = result.findings.filter((finding) => finding.resolvedBy);
    expect(resolved).toHaveLength(20);
    const before = tool.invocations().length;
    const ids = resolved.map((finding) => finding.id);
    const { recordVerdict } = await import("../src/runstore.js");
    for (const id of ids) {
      recordVerdict(result.runId, id, { status: "confirmed", rationale: "pulled in through pom.xml:9", reviewer: "probe" }, { cwd: root });
    }
    const checked = await verifyFix(result.runId, undefined, { cwd: root, all: true, noRecord: true, pathEnv, http: NO_OSV });
    expect(checked.checks.filter((check) => check.resolvedBy)).toHaveLength(20);
    expect(checked.checks.every((check) => check.result === "still_vulnerable")).toBe(true);
    expect(tool.invocations().length - before).toBe(1);
  }, 60_000);

  // Review round 3, L1: an offline scan is verified offline.
  it("verifies a run scanned offline offline, and never starts osv-scanner for it", async () => {
    const { root, result, pathEnv, tool } = await project("offline", false, { offline: true });
    const tomcat = result.findings.find((finding) => finding.resolvedBy && finding.ecosystem === "Maven");
    const before = tool.invocations().length;
    const checked = await verifyFix(result.runId, tomcat?.id, { cwd: root, noRecord: true, pathEnv });
    expect(checked.checks[0]).toMatchObject({ result: "inconclusive", reason: "offline" });
    expect(checked.notices.join("\n")).toMatch(/the run was scanned offline, so this check runs offline too/);
    expect(tool.invocations().length).toBe(before);
  });
  it("a verdict never raises a floating resolved record into the counts; a Maven one is raised (0.6.1 host re-run N1)", async () => {
    const { root, result } = await project("verdict", false);
    const { recordVerdict, loadRun, runSummary, renderRunReport } = await import("../src/runstore.js");
    const { applyVerdictConfidence } = await import("../src/report.js");
    const certifi = result.findings.find((finding) => finding.package === "certifi");
    const tomcat = result.findings.find((finding) => finding.package === "org.apache.tomcat.embed:tomcat-embed-core");
    const before = runSummary(loadRun(result.runId, { cwd: root }));
    for (const status of ["likely", "confirmed"] as const) {
      const recorded = recordVerdict(
        result.runId,
        certifi?.id as string,
        { status, rationale: "requests calls TLS through this bundle (requirements.txt:1)", reviewer: "probe" },
        { cwd: root },
      );
      expect(recorded.notices.join("\n")).toMatch(/certifi 2026\.7\.22 is a version osv-scanner resolved.*does not pin.*stays a low-confidence candidate/s);
      const run = loadRun(result.runId, { cwd: root });
      const after = runSummary(run);
      expect(after.total).toBe(before.total);
      expect(after.lowConfidence.total).toBe(before.lowConfidence.total);
      const stored = run.findings.find((finding) => finding.id === certifi?.id);
      expect(applyVerdictConfidence({ ...(stored as NonNullable<typeof stored>), status }).confidence).toBe("low");
    }
    // The report keeps the record a low-confidence one, with its status, and the scan warning stays true.
    const report = renderRunReport(result.runId, "md", { cwd: root }).text;
    expect(report).toMatch(/certifi \| 2026\.7\.22 .*all low confidence.*confirmed/);
    expect(report).toMatch(/outside the headline and the exit code/);
    // Maven: the POM determines the version, so a confirmed verdict raises it like any other finding.
    const maven = recordVerdict(
      result.runId,
      tomcat?.id as string,
      { status: "confirmed", rationale: "pulled in through pom.xml:9", reviewer: "probe" },
      { cwd: root },
    );
    expect(maven.notices.join("\n")).not.toMatch(/does not pin/);
    const run = loadRun(result.runId, { cwd: root });
    const stored = run.findings.find((finding) => finding.id === tomcat?.id);
    expect(applyVerdictConfidence({ ...(stored as NonNullable<typeof stored>), status: "confirmed" }).confidence).toBe("high");
  }, 60_000);

  it("isFloatingResolved: only unpinned versions of ecosystems that float", async () => {
    const { isFloatingResolved } = await import("../src/finding.js");
    expect(isFloatingResolved({ resolvedBy: "osv-scanner", ecosystem: "PyPI" })).toBe(true);
    expect(isFloatingResolved({ resolvedBy: "osv-scanner" })).toBe(true);
    expect(isFloatingResolved({ resolvedBy: "osv-scanner", ecosystem: "Maven" })).toBe(false);
    expect(isFloatingResolved({ ecosystem: "PyPI" })).toBe(false);
  });
  it("a confirmed verdict on a suppressed floating record overrides the suppression without claiming it counts (review M1)", async () => {
    const root = path.join(temp, "suppressed-floating");
    writeFile(root, ".code-audit-ignore", 'version: 1\nignore:\n  - advisory: "GHSA-dddd-eeee-ffff"\n    reason: "accepted for the test"\n');
    const { result } = await project("suppressed-floating", false);
    const { recordVerdict, loadRun, runSummary, renderRunReport } = await import("../src/runstore.js");
    const certifi = result.findings.find((finding) => finding.package === "certifi");
    expect(certifi).toMatchObject({ status: "suppressed", resolvedBy: "osv-scanner" });
    const recorded = recordVerdict(
      result.runId,
      certifi?.id as string,
      { status: "confirmed", rationale: "requests uses this bundle (requirements.txt:1)", reviewer: "probe" },
      { cwd: root },
    );
    const notice = recorded.notices.join("\n");
    expect(notice).toMatch(/overrides the suppression \(it stays on record\), but certifi 2026\.7\.22 is a version osv-scanner resolved/);
    expect(notice).not.toMatch(/it counts again/);
    const summary = runSummary(loadRun(result.runId, { cwd: root }));
    expect(summary.reductions.suppressionOverridden).toMatchObject({ total: 1, notCounted: [certifi?.id] });
    const report = renderRunReport(result.runId, "md", { cwd: root }).text;
    expect(report).toMatch(/overrode the suppression of 1 finding\(s\) on a version the project does not pin/);
    expect(report).not.toMatch(/which count again/);
    expect(report).toMatch(/overridden by review: confirmed; the project does not pin this version/);
    expect(report).not.toMatch(/confirmed, counted again/);
  }, 60_000);
});
