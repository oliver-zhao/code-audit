/**
 * 0.6.1 B1: a verdict on a suppressed finding (here: a repository VEX
 * statement) must not wipe the suppression from the report. Any verdict but
 * confirmed is kept as the reviewer's assessment next to the suppression;
 * confirmed counts the finding again and is shown as "overridden by review",
 * and the repository-VEX warning never goes away.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it } from "vitest";
import { scanProject } from "../src/scan.js";
import { loadRun, recordVerdict, reviewStats, runSummary, scanTimeCounts } from "../src/runstore.js";
import { reductionWarnings } from "../src/report.js";
import { CLI, cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("vex-verdict");
afterAll(() => cleanup(temp));

const OSV = { id: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"] };
const http = {
  async postJson(_url: string, body: unknown) {
    const queries = (body as { queries: Array<{ package: { name: string } }> }).queries;
    return { results: queries.map((query) => ({ vulns: query.package.name === "lodash" ? [{ id: OSV.id }] : [] })) };
  },
  async getJson() {
    return {
      id: OSV.id,
      aliases: OSV.aliases,
      summary: "advisory for lodash",
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" }],
      affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "99.0.0" }] }] }],
    };
  },
};

const VEX = JSON.stringify({
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/1",
  author: "test",
  timestamp: "2026-11-29T09:00:00Z",
  version: 1,
  statements: [
    {
      vulnerability: { name: "CVE-2021-23337" },
      products: [{ "@id": "pkg:npm/lodash@4.17.20" }],
      status: "not_affected",
      justification: "vulnerable_code_not_in_execute_path",
      impact_statement: "template() is never called.",
    },
  ],
});

async function vexRun(name: string) {
  const root = path.join(temp, name);
  writeFile(root, "package.json", JSON.stringify({ name: "demo", version: "1.0.0", dependencies: { lodash: "4.17.20" } }));
  writeFile(
    root,
    "package-lock.json",
    JSON.stringify({
      name: "demo",
      lockfileVersion: 3,
      packages: { "": { name: "demo", version: "1.0.0", dependencies: { lodash: "4.17.20" } }, "node_modules/lodash": { version: "4.17.20" } },
    }),
  );
  writeFile(root, "vex.json", VEX);
  const result = await scanProject({ root, engines: ["builtin"], formats: ["md", "json", "sarif"], http, now: () => new Date("2026-11-29T12:00:00Z") });
  const suppressed = result.findings.find((finding) => finding.status === "suppressed");
  expect(suppressed).toMatchObject({ suppression: { source: "vex" }, vex: { origin: "repository" } });
  return { root, runId: result.runId, runDir: result.runDir, id: (suppressed as { id: string }).id, options: { cwd: root } };
}

const md = (runDir: string) => fs.readFileSync(path.join(runDir, "report.md"), "utf8");
/** The text of the report section whose heading names `title`, up to the next one. */
function sectionOf(text: string, title: string): string {
  const start = text.search(new RegExp(`^## \\d+\\. ${title}`, "m"));
  expect(start).toBeGreaterThanOrEqual(0);
  const rest = text.slice(start + 3);
  const end = rest.search(/^## /m);
  return end < 0 ? rest : rest.slice(0, end);
}

describe("verdicts on a VEX-suppressed finding", () => {
  it("false_positive keeps the suppression, its count and the repository-VEX warning (CLI)", async () => {
    const ctx = await vexRun("cli-fp");
    const verdict = spawnSync(
      process.execPath,
      [CLI, "verdict", ctx.runId, ctx.id, "--status", "false_positive", "--reviewer", "probe", "--rationale", "agrees with the VEX statement: template() is never called (checked package-lock.json:1 and every source file)"],
      { cwd: ctx.root, encoding: "utf8" },
    );
    expect(verdict.status, verdict.stderr).toBe(0);
    expect(verdict.stderr + verdict.stdout).toMatch(/suppressed by a VEX statement of the audited repository \(vex\.json\).*the suppression, which stays/);
    const report = spawnSync(process.execPath, [CLI, "report", ctx.runId, "--format", "md"], { cwd: ctx.root, encoding: "utf8" });
    expect(report.status, report.stderr).toBe(0);
    const text = md(ctx.runDir);
    expect(text).toMatch(/VEX documents from the audited repository suppressed 1 dependency finding/);
    expect(text).toMatch(/1 suppressed \(ignore file 0, inline comments 0, VEX statements 1\) · 0 marked false positive/);
    // Section 7 lists it, with the verdict as the reviewer's assessment.
    const section = sectionOf(text, "Suppressed findings");
    expect(section).toContain(ctx.id);
    expect(section).toMatch(/\| Review \|/);
    expect(section).toMatch(/false\\_positive \(probe\): agrees with the VEX statement/);
    // Not shown as the reviewer's own dismissal.
    const dismissed = sectionOf(text, "Dismissed by review");
    expect(dismissed).not.toContain(ctx.id);

    const run = loadRun(ctx.runId, ctx.options);
    const summary = runSummary(run);
    expect(summary.suppressed).toMatchObject({ total: 1, vex: 1 });
    expect(summary.suppressed.overridden).toBeUndefined();
    expect(summary.falsePositives).toBe(0);
    expect(summary.reductions.vex).toMatchObject({ suppressed: 1, fromRepository: 1 });
    expect(reviewStats(run).falsePositive).toBe(0);
    const findings = JSON.parse(fs.readFileSync(path.join(ctx.runDir, "findings.json"), "utf8")) as {
      findings: Array<{ id: string; status: string; review?: { status: string } }>;
    };
    expect(findings.findings.find((finding) => finding.id === ctx.id)).toMatchObject({ status: "suppressed", review: { status: "false_positive" } });
  }, 60_000);

  it("needs_review, likely and proof_gap leave it suppressed too", async () => {
    const ctx = await vexRun("others");
    for (const [status, extra] of [
      ["needs_review", {}],
      ["likely", {}],
      ["proof_gap", { missing: "whether template() is reachable from a request" }],
    ] as const) {
      const result = recordVerdict(ctx.runId, ctx.id, { status, rationale: `checked: ${status}`, reviewer: "probe", ...extra }, ctx.options);
      expect(result.notices.join("\n")).toMatch(/Only a confirmed verdict overrides a suppression/);
      const summary = runSummary(loadRun(ctx.runId, ctx.options));
      expect(summary.suppressed.total).toBe(1);
      expect(summary.active.total).toBe(0);
      expect(reviewStats(loadRun(ctx.runId, ctx.options)).open).toBe(0);
    }
  });

  it("confirmed counts it again, shown as overridden by review, and the warning stays", async () => {
    const ctx = await vexRun("confirmed");
    const result = recordVerdict(
      ctx.runId,
      ctx.id,
      { status: "confirmed", rationale: "lib/render.js:3 calls _.template with request data", reviewer: "probe" },
      ctx.options,
    );
    expect(result.status).toBe("confirmed");
    expect(result.notices.join("\n")).toMatch(/your confirmed verdict overrides the suppression: it counts again/);
    const run = loadRun(ctx.runId, ctx.options);
    const summary = runSummary(run);
    expect(summary.suppressed).toMatchObject({ total: 0, overridden: 1 });
    expect(summary.active.total).toBe(1);
    expect(summary.reductions.vex).toMatchObject({ suppressed: 0, fromRepository: 0, overriddenFromRepository: 1 });
    expect(summary.reductions.suppressionOverridden).toEqual({ total: 1, ids: [ctx.id] });
    const warnings = reductionWarnings(summary).join("\n");
    // Review round 1, L4: the severity count includes the overridden record.
    expect(warnings).toMatch(
      /VEX documents from the audited repository suppressed 1 dependency finding\(s\) \(1 at severity ≥ high\); a confirmed review counted 1 of them again/,
    );
    expect(warnings).toMatch(new RegExp(`a confirmed review overrode the suppression of 1 finding\\(s\\), which count again: ${ctx.id}`));
    // The scan-time view a blind reviewer gets still has it suppressed.
    expect(scanTimeCounts(ctx.runId, ctx.options).findings).toBe(0);

    const text = md(ctx.runDir);
    const section = sectionOf(text, "Suppressed findings");
    expect(section).toContain(ctx.id);
    expect(section).toMatch(/overridden by review: confirmed, counted again \(probe\)/);
    expect(section).toMatch(/Rows marked “overridden by review” are the exception/);
    const sarif = JSON.parse(fs.readFileSync(path.join(ctx.runDir, "results.sarif"), "utf8")) as {
      runs: Array<{ results: Array<{ ruleId: string; suppressions: Array<{ status: string; justification: string }> }> }>;
    };
    const entry = sarif.runs[0]?.results.find((item) => item.ruleId === "sca-ghsa-35jh-r3h4-6jhm");
    expect(entry?.suppressions[0]).toMatchObject({ status: "rejected" });
    expect(entry?.suppressions[0]?.justification).toMatch(/rejected by a confirmed review/);

    // A later verdict of another status puts the suppression back.
    recordVerdict(ctx.runId, ctx.id, { status: "needs_review", rationale: "not sure after all", reviewer: "probe" }, ctx.options);
    const again = runSummary(loadRun(ctx.runId, ctx.options));
    expect(again.suppressed).toMatchObject({ total: 1, vex: 1 });
    expect(again.reductions.suppressionOverridden).toBeUndefined();
  });

  // Review round 1, L3: a hotspot never counts, so its override says so.
  it("a confirmed verdict on a suppressed hotspot puts it back in the hotspot list, not in the counts", async () => {
    const root = path.join(temp, "hotspot");
    writeFile(root, "package.json", JSON.stringify({ name: "demo", version: "1.0.0", dependencies: { lodahs: "1.0.0" } }, null, 2));
    writeFile(root, ".code-audit-ignore", "version: 1\nignore:\n  - rule: dep-typosquat\n    reason: reviewed\n");
    const result = await scanProject({ root, engines: ["builtin"], formats: ["md"], offline: true });
    const hotspot = result.hotspots.find((item) => item.ruleId === "dep-typosquat");
    expect(hotspot).toMatchObject({ status: "suppressed", suppression: { source: "ignore-file" } });
    const before = runSummary(loadRun(result.runId, { cwd: root }));
    const hotspotsBefore = before.hotspots;
    const verdict = recordVerdict(
      result.runId,
      (hotspot as { id: string }).id,
      { status: "confirmed", rationale: "lodahs is a look-alike of lodash, see package.json:1", reviewer: "probe" },
      { cwd: root },
    );
    expect(verdict.notices.filter((notice) => notice.includes((hotspot as { id: string }).id))).toHaveLength(1);
    expect(verdict.notices.join("\n")).toMatch(/back in the hotspot list/);
    expect(verdict.notices.join("\n")).not.toMatch(/counts again/);
    const summary = runSummary(loadRun(result.runId, { cwd: root }));
    expect(summary.suppressed.overridden).toBeUndefined();
    expect(summary.reductions.suppressionOverridden).toBeUndefined();
    expect(summary.hotspots).toBe(hotspotsBefore + 1);
    expect(summary.headline.total).toBe(before.headline.total);
    expect(summary.exitCode.counting).toBe(before.exitCode.counting);
    const section = sectionOf(md(result.runDir), "Suppressed findings");
    expect(section).toMatch(/back in the hotspot list \(hotspots are not counted\)/);
    expect(section).not.toMatch(/counted again/);
  });
  it("the report's review numbers use one ledger: license records in, suppressed records named apart (0.6.1 host re-run N3)", async () => {
    const root = path.join(temp, "ledger");
    writeFile(root, "package.json", JSON.stringify({ name: "demo", version: "1.0.0", dependencies: { lodash: "4.17.20", gplpkg: "1.0.0" } }));
    writeFile(
      root,
      "package-lock.json",
      JSON.stringify({
        name: "demo",
        lockfileVersion: 3,
        packages: {
          "": { name: "demo", version: "1.0.0", dependencies: { lodash: "4.17.20", gplpkg: "1.0.0" } },
          "node_modules/lodash": { version: "4.17.20", license: "MIT" },
          "node_modules/gplpkg": { version: "1.0.0", license: "GPL-3.0-only" },
        },
      }),
    );
    writeFile(root, "vex.json", VEX);
    writeFile(root, ".code-audit-license.yml", "deny: [GPL-*]\n");
    writeFile(root, "app.py", "import subprocess\nfrom flask import request\n\n\ndef run():\n    return subprocess.check_output('cat ' + request.args.get('n'), shell=True)\n");
    const result = await scanProject({ root, engines: ["builtin"], formats: ["md", "json"], http, now: () => new Date("2026-11-29T12:00:00Z") });
    const license = result.findings.filter((finding) => finding.category === "license");
    const security = result.findings.filter((finding) => finding.category !== "license" && finding.status !== "suppressed");
    expect(license.length).toBeGreaterThan(0);
    expect(security.length).toBeGreaterThan(0);
    expect(result.findings.filter((finding) => finding.status === "suppressed")).toHaveLength(1);
    // Review every security finding and hotspot, leave the license record and the suppressed one alone.
    for (const finding of [...security, ...result.hotspots]) {
      recordVerdict(result.runId, finding.id, { status: "needs_review", rationale: "looked at it", reviewer: "probe" }, { cwd: root });
    }
    const { renderRunReport } = await import("../src/runstore.js");
    const text = renderRunReport(result.runId, "md", { cwd: root }).text;
    const note = /Review progress: (\d+) reviewed \/ (\d+) unreviewed · 1 suppressed, not in these numbers/.exec(text);
    const banner = /Review incomplete: (\d+) of (\d+) finding\(s\) and (\d+) of (\d+) hotspot\(s\) have no verdict/.exec(text);
    expect(note, text.slice(0, 600)).not.toBeNull();
    expect(banner, text.slice(0, 600)).not.toBeNull();
    const [reviewed, unreviewed] = [Number(note?.[1]), Number(note?.[2])];
    expect(reviewed).toBe(security.length + result.hotspots.length);
    expect(unreviewed).toBe(license.length);
    expect(Number(banner?.[1]) + Number(banner?.[3])).toBe(unreviewed);
    expect(Number(banner?.[2])).toBe(security.length + license.length);
    expect(Number(banner?.[4])).toBe(result.hotspots.length);
    // The same numbers in the run details line and in the review coverage section.
    expect(text).toContain(`- Review progress: ${reviewed} reviewed / ${unreviewed} unreviewed · 1 suppressed, not in these numbers`);
    expect(text).toMatch(new RegExp(`Findings: ${security.length + license.length} · with a verdict ${security.length} · not reviewed ${license.length}`));
    // With a verdict on the suppressed record nothing changes: it is not part of the ledger.
    const suppressed = result.findings.find((finding) => finding.status === "suppressed");
    recordVerdict(result.runId, suppressed?.id as string, { status: "needs_review", rationale: "checked the VEX claim", reviewer: "probe" }, { cwd: root });
    const again = renderRunReport(result.runId, "md", { cwd: root }).text;
    expect(again).toContain(`Review progress: ${reviewed} reviewed / ${unreviewed} unreviewed · 1 suppressed, not in these numbers`);
  }, 60_000);
  it("a verdict on the suppressed record alone keeps the report 'not reviewed' (review M2)", async () => {
    const ctx = await vexRun("only-suppressed");
    writeFile(ctx.root, "app.py", "import subprocess\nfrom flask import request\n\n\ndef run():\n    return subprocess.check_output('cat ' + request.args.get('n'), shell=True)\n");
    const result = await scanProject({ root: ctx.root, engines: ["builtin"], formats: ["md", "json"], http, now: () => new Date("2026-11-29T12:30:00Z") });
    const suppressed = result.findings.find((finding) => finding.status === "suppressed");
    expect(result.findings.some((finding) => finding.status !== "suppressed")).toBe(true);
    recordVerdict(result.runId, suppressed?.id as string, { status: "needs_review", rationale: "checked the VEX claim", reviewer: "probe" }, { cwd: ctx.root });
    const { renderRunReport } = await import("../src/runstore.js");
    const text = renderRunReport(result.runId, "md", { cwd: ctx.root }).text;
    expect(text).toMatch(/not reviewed \(unverified\)/);
    expect(text).not.toMatch(/^> Review progress:/m);
    expect(text).toMatch(/- Review progress: 0 reviewed \/ \d+ unreviewed · 1 suppressed, not in these numbers/);
  }, 60_000);
});
