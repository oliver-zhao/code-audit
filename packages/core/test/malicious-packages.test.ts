import fs from "node:fs";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { renderAnnotations } from "../src/ci.js";
import { FindingSchema, type Finding } from "../src/finding.js";
import { matchIgnoreEntry } from "../src/ignore.js";
import { inventory } from "../src/inventory.js";
import {
  groupVulnerablePackages,
  isMaliciousPackageFinding,
  renderMarkdown,
  type ReportContext,
} from "../src/report.js";
import { renderHtml } from "../src/reportHtml.js";
import { effectiveFindings, effectiveHotspots, loadRun, renderRunReport } from "../src/runstore.js";
import {
  buildScaFinding,
  extractFixedVersion,
  isMaliciousAdvisoryGroup,
  maliciousRemediation,
  runSca,
  summarizeAdvisoryGroup,
  type HttpClient,
  type OsvDetail,
} from "../src/sca.js";
import { scanProject, type ScanResult } from "../src/scan.js";
import { buildUploadPayload } from "../src/upload.js";
import { mergeScaFindings } from "../src/external/merge.js";
import { runOsvScanner } from "../src/external/osvScanner.js";
import { REPO_ROOT, cleanup, makeTempDir, writeFile } from "./helpers.js";

/**
 * Answers of OSV.dev recorded on 2026-12-26: `batch.json` is the `querybatch`
 * response for the six packages of `QUERY_ORDER`, the other files are the
 * `/v1/vulns/<id>` records it names, unchanged except that `credits` (the
 * finder's contact) is left out. No test here uses the network.
 */
const RECORDED = path.join(REPO_ROOT, "packages/core/test/recorded/osv-malicious");
const QUERY_ORDER = [
  "crossenv@6.1.1",
  "event-stream@3.3.6",
  "ua-parser-js@0.7.29",
  "ctx@0.1.2",
  "lodahs@0.0.1-security",
  "chalk@5.6.1",
];

function recorded(name: string): OsvDetail {
  return JSON.parse(fs.readFileSync(path.join(RECORDED, `${name}.json`), "utf8")) as OsvDetail;
}

const batch = JSON.parse(fs.readFileSync(path.join(RECORDED, "batch.json"), "utf8")) as {
  results: unknown[];
};

/** Replays the recorded answers; anything not recorded has no advisory. */
function recordedHttp(extra: Record<string, { ids: string[]; details: OsvDetail[] }> = {}): HttpClient {
  return {
    async postJson(_url, body) {
      const queries = (body as { queries: Array<{ package: { name: string }; version: string }> })
        .queries;
      return {
        results: queries.map((query) => {
          const key = `${query.package.name}@${query.version}`;
          const own = extra[key];
          if (own) return { vulns: own.ids.map((id) => ({ id })) };
          return batch.results[QUERY_ORDER.indexOf(key)] ?? {};
        }),
      };
    },
    async getJson(url) {
      const id = decodeURIComponent(url.split("/").pop() ?? "");
      for (const entry of Object.values(extra)) {
        const detail = entry.details.find((item) => item.id === id);
        if (detail) return detail;
      }
      return recorded(id);
    },
  };
}

const temp = makeTempDir("malicious");

afterAll(() => cleanup(temp));

function npmProject(
  root: string,
  runtime: Record<string, string>,
  dev: Record<string, string> = {},
): void {
  const packages: Record<string, unknown> = {
    "": { name: "app", version: "1.0.0", dependencies: runtime, devDependencies: dev },
  };
  for (const [name, version] of Object.entries(runtime)) {
    packages[`node_modules/${name}`] = { version };
  }
  for (const [name, version] of Object.entries(dev)) {
    packages[`node_modules/${name}`] = { version, dev: true };
  }
  writeFile(
    root,
    "package.json",
    JSON.stringify({ name: "app", version: "1.0.0", dependencies: runtime, devDependencies: dev }),
  );
  writeFile(root, "package-lock.json", JSON.stringify({ lockfileVersion: 3, packages }, null, 2));
}

const pkg = (name: string, version = "1.0.0", ecosystem = "npm") => ({ name, version, ecosystem });

describe("recognising a malicious-package advisory", () => {
  it("accepts a MAL- id, in any letter case", () => {
    expect(isMaliciousAdvisoryGroup([{ id: "MAL-2025-25502" }], pkg("lodahs"))).toBe(true);
    expect(isMaliciousAdvisoryGroup([{ id: "mal-2025-25502" }], pkg("lodahs"))).toBe(true);
  });

  it("accepts MAL- when it appears only in an alias", () => {
    const entry = { id: "GHSA-2v46-p5h4-248w", detail: { aliases: ["MAL-2025-46969"] } };
    expect(isMaliciousAdvisoryGroup([entry], pkg("chalk"))).toBe(true);
    // Aliases a scanner gives for the group count too.
    expect(isMaliciousAdvisoryGroup([{ id: "GHSA-2v46-p5h4-248w" }], pkg("chalk"), ["MAL-2025-46969"])).toBe(true);
  });

  it("accepts CWE-506 in database_specific.cwe_ids and in affected[].database_specific.cwes", () => {
    expect(
      isMaliciousAdvisoryGroup(
        [{ id: "GHSA-mh6f-8j2x-4483", detail: recorded("GHSA-mh6f-8j2x-4483") }],
        pkg("event-stream", "3.3.6"),
      ),
    ).toBe(true);
    const perAffected: OsvDetail = {
      id: "GHSA-aaaa-bbbb-cccc",
      affected: [
        { package: { name: "chalk", ecosystem: "npm" }, database_specific: { cwes: [{ cweId: "CWE-506" }] } },
      ],
    };
    expect(isMaliciousAdvisoryGroup([{ id: "GHSA-aaaa-bbbb-cccc", detail: perAffected }], pkg("chalk"))).toBe(true);
    // The CWE of an entry about another package says nothing about this one.
    expect(isMaliciousAdvisoryGroup([{ id: "GHSA-aaaa-bbbb-cccc", detail: perAffected }], pkg("debug"))).toBe(false);
  });

  it("does not accept CWE-912 alone, a name or a text", () => {
    const ctx = recorded("GHSA-4g82-3jcr-q52w");
    expect(ctx.summary).toBe("Malware in ctx");
    expect(ctx.database_specific?.cwe_ids).toEqual(["CWE-912"]);
    expect(isMaliciousAdvisoryGroup([{ id: "GHSA-4g82-3jcr-q52w", detail: ctx }], pkg("ctx", "0.1.2", "PyPI"))).toBe(false);
    expect(
      isMaliciousAdvisoryGroup(
        [{ id: "GHSA-aaaa-bbbb-cccc", detail: { summary: "Malicious code in MAL-ware", details: "MAL-2025-1 CWE-506" } }],
        pkg("MAL-package"),
      ),
    ).toBe(false);
    // Not at the start of the id, and not a longer CWE number.
    expect(isMaliciousAdvisoryGroup([{ id: "GHSA-MAL-1" }, { id: "XMAL-1" }], pkg("a"))).toBe(false);
    expect(
      isMaliciousAdvisoryGroup([{ id: "GHSA-1", detail: { database_specific: { cwe_ids: ["CWE-5060"] } } }], pkg("a")),
    ).toBe(false);
  });

  it("survives records of the wrong shape", () => {
    const hostile = {
      aliases: "MAL-1",
      database_specific: { cwe_ids: { 0: "CWE-506" } },
      affected: [null, 7, { database_specific: { cwes: "CWE-506" } }, { database_specific: { cwes: [null, { cweId: 506 }] } }],
    } as unknown as OsvDetail;
    expect(isMaliciousAdvisoryGroup([{ id: "GHSA-1", detail: hostile }], pkg("a"))).toBe(false);
    expect(isMaliciousAdvisoryGroup([{ id: "GHSA-1", detail: "MAL-1" as unknown as OsvDetail }], pkg("a"), [null, 5])).toBe(false);
    // A package name or ecosystem that is not a string, ranges and events of
    // other types: nothing throws, and the fixed version is still found.
    const odd = {
      id: "GHSA-1",
      affected: [
        null,
        { package: { name: 7, ecosystem: 5 }, database_specific: { cwes: [{ cweId: "CWE-506" }] } },
        { package: { name: ["a"], ecosystem: {} }, ranges: "x" },
        { package: { name: "a", ecosystem: 5 }, ranges: [null, { type: 3, events: "x" }, { type: "SEMVER", events: [null, { fixed: 9 }, { fixed: "1.0.1" }] }] },
      ],
    } as unknown as OsvDetail;
    expect(isMaliciousAdvisoryGroup([{ id: "GHSA-1", detail: odd }], pkg("a"))).toBe(true);
    expect(extractFixedVersion(odd, pkg("a"))).toBe("1.0.1");
    const summary = summarizeAdvisoryGroup([{ id: "GHSA-1", detail: odd }], pkg("a"));
    expect(summary).toMatchObject({ malicious: true, severity: "critical", fixedVersion: "1.0.1" });
  });

  it("makes a group malicious when one member is, and keeps the GHSA id", () => {
    const ordinary: OsvDetail = {
      id: "GHSA-2v46-p5h4-248w",
      summary: "chalk 5.6.1 was compromised",
      database_specific: { severity: "LOW" },
      affected: [
        { package: { name: "chalk", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "5.6.1" }, { fixed: "5.6.2" }] }] },
      ],
    };
    const summary = summarizeAdvisoryGroup(
      [
        { id: "MAL-2025-46969", detail: recorded("MAL-2025-46969") },
        { id: "GHSA-2v46-p5h4-248w", detail: ordinary },
      ],
      pkg("chalk", "5.6.1"),
    );
    expect(summary.malicious).toBe(true);
    expect(summary.advisoryId).toBe("GHSA-2v46-p5h4-248w");
    expect(summary.severity).toBe("critical");
    expect(summary.cwe).toBe("CWE-506");
    expect(summary.fixedVersion).toBe("5.6.2");
    expect(summary.aliases).toEqual(["MAL-2025-46969"]);
  });

  it("leaves an ordinary advisory as it was", () => {
    const ordinary: OsvDetail = { id: "GHSA-1", summary: "x", database_specific: { cwe_ids: ["CWE-79"], severity: "LOW" } };
    const summary = summarizeAdvisoryGroup([{ id: "GHSA-1", detail: ordinary }], pkg("a"));
    expect(summary.malicious).toBeUndefined();
    expect(summary.severity).toBe("low");
    expect(summary.cwe).toBe("CWE-79");
    const none = summarizeAdvisoryGroup([{ id: "GHSA-2", detail: { id: "GHSA-2" } }], pkg("a"));
    expect(none.cwe).toBe("CWE-1104");
    expect(none.severity).toBe("medium");
  });
});

describe("findings for the recorded OSV.dev answers", () => {
  let findings: Map<string, Finding>;

  beforeAll(async () => {
    const root = path.join(temp, "recorded");
    npmProject(
      root,
      { "event-stream": "3.3.6", "ua-parser-js": "0.7.29", lodahs: "0.0.1-security" },
      { chalk: "5.6.1", crossenv: "6.1.1" },
    );
    writeFile(root, "requirements.txt", "ctx==0.1.2\n");
    const result = await runSca({ root, inventory: inventory(root), http: recordedHttp() });
    expect(result.warnings).toEqual([]);
    findings = new Map(result.findings.map((finding) => [finding.package as string, finding]));
  });

  it("reports a MAL- record without a severity as a critical malicious package", () => {
    const lodahs = findings.get("lodahs") as Finding;
    expect(lodahs).toMatchObject({
      ruleId: "sca-mal-2025-25502",
      advisoryId: "MAL-2025-25502",
      advisoryKind: "malicious-package",
      category: "sca",
      severity: "critical",
      confidence: "high",
      cwe: "CWE-506",
      title: "Malicious package: lodahs@0.0.1-security: Malicious code in lodahs (npm)",
    });
    expect(lodahs.fixedVersion).toBeUndefined();
    expect(lodahs.remediation).toBe(
      "Remove lodahs@0.0.1-security: the package is malicious, so installing it is already the compromise. " +
        "Check whether it was already installed or executed (lockfiles, CI runs, developer machines) " +
        "and rotate every credential it could reach.",
    );
    expect(lodahs.remediation).not.toMatch(/upgrade/i);

    const chalk = findings.get("chalk") as Finding;
    expect(chalk).toMatchObject({
      ruleId: "sca-mal-2025-46969",
      advisoryKind: "malicious-package",
      severity: "critical",
      confidence: "high",
      cwe: "CWE-506",
      aliases: ["GHSA-2v46-p5h4-248w"],
      dependencyScope: "dev",
    });
    expect(chalk.title.startsWith("Malicious package: chalk@5.6.1: ")).toBe(true);
  });

  it("keeps the fixed version of a compromised release as data, after the removal advice", () => {
    const ua = findings.get("ua-parser-js") as Finding;
    expect(ua).toMatchObject({
      ruleId: "sca-ghsa-pjwm-rvh2-c87w",
      advisoryKind: "malicious-package",
      // The record says HIGH (CVSS 8.8): a malicious package is critical anyway.
      severity: "critical",
      cvss: 8.8,
      cwe: "CWE-506",
      fixedVersion: "0.7.30",
      aliases: ["CVE-2021-4229"],
    });
    expect(ua.remediation).toBe(
      "Remove ua-parser-js@0.7.29: the package is malicious, so installing it is already the compromise. " +
        "Check whether it was already installed or executed (lockfiles, CI runs, developer machines) " +
        "and rotate every credential it could reach. " +
        "OSV lists 0.7.30 as the first version without the malicious code.",
    );
    expect(ua.remediation).not.toMatch(/upgrade/i);

    const eventStream = findings.get("event-stream") as Finding;
    expect(eventStream).toMatchObject({
      ruleId: "sca-ghsa-mh6f-8j2x-4483",
      advisoryKind: "malicious-package",
      severity: "critical",
      fixedVersion: "4.0.0",
    });
  });

  it("known limit: CWE-912 alone (ctx) stays an ordinary advisory", () => {
    const ctx = findings.get("ctx") as Finding;
    expect(ctx.ruleId).toBe("sca-ghsa-4g82-3jcr-q52w");
    expect(ctx.advisoryKind).toBeUndefined();
    expect(ctx.cwe).toBe("CWE-912");
    expect(ctx.title).toBe("ctx@0.1.2: Malware in ctx");
    expect(ctx.remediation).toMatch(/^Upgrade ctx to the latest stable/);
    expect("advisoryKind" in ctx).toBe(false);
  });

  it("reports nothing for a version OSV.dev has no record of", () => {
    expect(findings.has("crossenv")).toBe(false);
  });

  it("keeps rule ids and fingerprints of the release before", () => {
    // Values produced by 0.10.0 for the same project.
    expect([...findings.values()].map((finding) => finding.ruleId).sort()).toEqual([
      "sca-ghsa-4g82-3jcr-q52w",
      "sca-ghsa-mh6f-8j2x-4483",
      "sca-ghsa-pjwm-rvh2-c87w",
      "sca-mal-2025-25502",
      "sca-mal-2025-46969",
    ]);
    for (const finding of findings.values()) {
      expect(FindingSchema.parse(finding)).toEqual(finding);
      expect(finding.category).toBe("sca");
      expect(finding.evidence).toBe(`${finding.package}@${finding.installedVersion}`);
    }
  });

  it("is still matched by an ignore entry for its rule id or alias", () => {
    const chalk = findings.get("chalk") as Finding;
    for (const rule of ["sca-mal-2025-46969", "sca-ghsa-2v46-p5h4-248w"]) {
      expect(
        matchIgnoreEntry(
          [{ rule, reason: "accepted" }],
          {
            fingerprint: chalk.fingerprint,
            ruleId: chalk.ruleId,
            file: chalk.file,
            advisoryId: chalk.advisoryId,
            aliases: chalk.aliases,
            packageName: chalk.package,
          },
          "2026-01-01",
        ),
        rule,
      ).toMatchObject({ source: "ignore-file" });
    }
  });
});

describe("remediation text", () => {
  it("never says only to upgrade", () => {
    expect(maliciousRemediation("a", "1.0.0", undefined)).not.toMatch(/upgrade/i);
    expect(maliciousRemediation("a", "1.0.0", "1.0.1")).not.toMatch(/upgrade/i);
    expect(maliciousRemediation("a", undefined, undefined)).toMatch(/^Remove a: /);
  });
});

describe("a whole scan", () => {
  let result: ScanResult;
  let markdown: string;
  let markdownZh: string;
  let html: string;
  let json: { findings: Finding[] };

  const ordinary: OsvDetail = {
    id: "GHSA-dddd-eeee-ffff",
    summary: "Prototype pollution in devtool",
    database_specific: { severity: "HIGH", cwe_ids: ["CWE-1321"] },
    affected: [
      { package: { name: "devtool", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] },
    ],
  };
  const http = recordedHttp({
    "devtool@1.0.0": { ids: [ordinary.id as string], details: [ordinary] },
  });

  beforeAll(async () => {
    const root = path.join(temp, "scan");
    npmProject(
      root,
      { "ua-parser-js": "0.7.29", lodahs: "0.0.1-security" },
      { chalk: "5.6.1", devtool: "1.0.0" },
    );
    result = await scanProject({
      root,
      out: path.join(temp, "scan-out"),
      formats: ["md", "json", "html", "sarif"],
      engines: ["builtin"],
      http,
    });
    markdown = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    html = fs.readFileSync(path.join(result.runDir, "report.html"), "utf8");
    json = JSON.parse(fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8")) as {
      findings: Finding[];
    };
    const zh = await scanProject({
      root,
      out: path.join(temp, "scan-out-zh"),
      formats: ["md"],
      engines: ["builtin"],
      lang: "zh",
      http,
    });
    markdownZh = fs.readFileSync(path.join(zh.runDir, "report.md"), "utf8");
  });

  const sca = (name: string): Finding =>
    result.findings.find((finding) => finding.category === "sca" && finding.package === name) as Finding;

  it("does not lower a malicious dev dependency, and still lowers an ordinary one", () => {
    const chalk = sca("chalk");
    expect(chalk.dependencyScope).toBe("dev");
    expect(chalk.advisoryKind).toBe("malicious-package");
    expect(chalk.confidence).toBe("high");
    expect(chalk.adjustments).toBeUndefined();
    expect(chalk.confidenceOriginal).toBeUndefined();

    const devtool = sca("devtool");
    expect(devtool.dependencyScope).toBe("dev");
    expect(devtool.advisoryKind).toBeUndefined();
    expect(devtool.confidence).toBe("low");
    expect(devtool.adjustments).toEqual(["dev-dependency"]);
  });

  it("says in the look-alike hotspot that the package is also reported as malicious", () => {
    const hotspot = result.hotspots.find(
      (entry) => entry.ruleId === "dep-typosquat" && entry.package === "lodahs",
    ) as Finding;
    expect(hotspot).toBeDefined();
    expect(sca("lodahs").advisoryKind).toBe("malicious-package");
    expect(hotspot.message).toMatch(/reports lodahs as a malicious package \(.*MAL-2025-25502/);
    expect(hotspot.remediation).toMatch(/^Remove lodahs/);
    expect(hotspot.confidence).toBe("high");
    expect(hotspot.tags).toContain("known-malicious");
    // Only the look-alike that is malicious is marked.
    for (const other of result.hotspots.filter((entry) => entry !== hotspot)) {
      expect(other.tags ?? []).not.toContain("known-malicious");
    }
  });

  it("writes advisoryKind to findings.json for malicious packages only", () => {
    const byPackage = new Map(json.findings.filter((f) => f.category === "sca").map((f) => [f.package, f]));
    expect(byPackage.get("chalk")?.advisoryKind).toBe("malicious-package");
    expect(byPackage.get("lodahs")?.advisoryKind).toBe("malicious-package");
    expect(byPackage.get("devtool")).toBeDefined();
    expect("advisoryKind" in (byPackage.get("devtool") as Finding)).toBe(false);
    for (const finding of json.findings) {
      if (finding.category !== "sca") expect("advisoryKind" in finding).toBe(false);
    }
  });

  it("lists malicious packages in their own block at the top of the dependency section", () => {
    const block = markdown.indexOf("### Malicious packages");
    const runtime = markdown.indexOf("### Runtime and unknown-scope dependencies");
    expect(block).toBeGreaterThan(0);
    expect(block).toBeLessThan(runtime);
    const section = markdown.slice(block, runtime);
    expect(section).toContain("| Package | Installed | Scope | Advisory IDs | Lockfile | What to do |");
    expect(section).toMatch(/\| lodahs \| 0\.0\.1-security \| runtime \| MAL-2025-25502 \| package-lock\.json:\d+ \| Remove \|/);
    expect(section).toMatch(/\| chalk \| 5\.6\.1 \| dev \| MAL-2025-46969 \| package-lock\.json:\d+ \| Remove \|/);
    expect(section).toMatch(/\| ua-parser-js \| 0\.7\.29 \| runtime \| GHSA-pjwm-rvh2-c87w \| package-lock\.json:\d+ \| Remove; OSV lists 0\.7\.30 as the first version without the malicious code \|/);
    // What to do is said once, in the note of the block.
    expect(section.split("check whether it was already installed or executed")).toHaveLength(2);
    expect(section).toContain("rotate every credential it could reach");
    // An ordinary advisory is not in the block.
    expect(section).not.toContain("devtool");
  });

  it("tells to remove the package where an upgrade would be named", () => {
    const row = (name: string): string =>
      markdown.split("\n").filter((line) => line.startsWith(`| ${name} | `) && line.includes("| critical |") )[0] ?? "";
    expect(row("ua-parser-js")).toContain("| Remove the package (malicious) |");
    expect(row("ua-parser-js")).not.toContain("0.7.30");
    expect(row("chalk")).toContain("| Remove the package (malicious) |");
    expect(markdown).toMatch(/\| devtool \| 1\.0\.0 \| dev \|.*\| 1\.0\.1/);
    // Top risks: no "upgrade to" for a malicious package.
    const top = markdown.split("\n").filter((line) => /^\d+\. \*\*CRITICAL\*\*/.test(line));
    expect(top.length).toBeGreaterThan(0);
    for (const line of top.filter((item) => /ua-parser-js|lodahs|chalk/.test(item))) {
      expect(line).toContain("malicious package, remove it");
      expect(line).not.toMatch(/upgrade to/i);
    }
    expect(top.some((line) => line.includes("ua-parser-js"))).toBe(true);
    // The per-advisory detail does not say "fixed in".
    const detail = markdown.split("\n").find((line) => line.startsWith("- **CRITICAL** GHSA-pjwm-rvh2-c87w")) ?? "";
    expect(detail).toContain("malicious package: remove it");
    expect(detail).toContain("Embedded malware in ua-parser-js");
    expect(detail).not.toContain("Malicious package: ua-parser-js@");
    expect(detail).not.toContain("fixed in");
  });

  it("shows the block in the HTML report", () => {
    expect(html).toMatch(/<h3[^>]*>Malicious packages<\/h3>/);
    expect(html).toContain("Remove the package (malicious)");
    expect(html).toContain("<td>Remove; OSV lists 0.7.30 as the first version without the malicious code</td>");
    expect(html).toContain("<td>Remove</td>");
    expect(html.split("check whether it was already installed or executed")).toHaveLength(2);
  });

  it("has the block and the cell in Chinese", () => {
    expect(markdownZh).toContain("### 恶意包");
        expect(markdownZh).toContain("移除该包（恶意包）");
    expect(markdownZh).toContain("| 移除；OSV 把 0.7.30 列为第一个不含恶意代码的版本 |");
    expect(markdownZh).toContain("| 移除 |");
    expect(markdownZh.split("检查它是否已被安装或执行过")).toHaveLength(2);
    expect(markdownZh).toContain("恶意包，请移除");
    expect(markdownZh).not.toContain("Malicious packages");
  });

  it("does not suggest an upgrade in the CI annotation", () => {
    const lines = renderAnnotations(result.findings, { env: { GITHUB_ACTIONS: "true" } });
    const ua = lines.find((line) => line.includes("title=ua-parser-js@0.7.29")) ?? "";
    expect(ua.startsWith("::error ")).toBe(true);
    expect(ua).toContain("Malicious package: remove it, and check whether it was already installed or executed.");
    expect(ua).not.toMatch(/Recommended upgrade|No fixed version/);
    // The dev dependency counts: its confidence was not lowered.
    expect(lines.some((line) => line.includes("title=chalk@5.6.1"))).toBe(true);
    expect(lines.some((line) => line.includes("title=devtool@1.0.0"))).toBe(false);
  });

  it("does not put the new field into the upload payload", () => {
    const run = loadRun(result.runDir);
    const { payload } = buildUploadPayload({
      runId: result.runId,
      run: run.run,
      findings: effectiveFindings(run),
      hotspots: effectiveHotspots(run),
      coverage: run.coverage as unknown as Record<string, unknown>,
    });
    const text = JSON.stringify(payload);
    expect(payload.schemaVersion).toBe(1);
    expect(text).not.toContain("advisoryKind");
    expect(text).not.toContain("malicious-package");
    const chalk = payload.findings.find((finding) => finding.package === "chalk");
    expect(chalk).toMatchObject({ category: "dependencies", severity: "critical", ruleId: "sca-mal-2025-46969" });
  });
});

describe("a kind this release does not know", () => {
  it("is kept, is not malicious, and the stored run still renders", async () => {
    const root = path.join(temp, "other-kind");
    npmProject(root, { lodahs: "0.0.1-security" });
    const result = await scanProject({
      root,
      out: path.join(temp, "other-kind-out"),
      formats: ["md", "json"],
      engines: ["builtin"],
      http: recordedHttp(),
    });
    const file = path.join(result.runDir, "findings.json");
    const document = JSON.parse(fs.readFileSync(file, "utf8")) as { findings: Finding[] };
    expect(document.findings[0]?.advisoryKind).toBe("malicious-package");
    // As a later release might write it.
    (document.findings[0] as Finding).advisoryKind = "protestware";
    fs.writeFileSync(file, `${JSON.stringify(document, null, 2)}\n`);
    const stored = loadRun(result.runDir);
    const finding = effectiveFindings(stored)[0] as Finding;
    expect(finding.advisoryKind).toBe("protestware");
    expect(isMaliciousPackageFinding(finding)).toBe(false);
    expect(groupVulnerablePackages([finding])[0]?.malicious).toBe(false);
    renderRunReport(result.runDir, "md");
    const markdown = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    expect(markdown).toContain("| lodahs | 0.0.1-security |");
    expect(markdown).not.toContain("### Malicious packages");
    expect(FindingSchema.safeParse({ ...finding, advisoryKind: "x".repeat(101) }).success).toBe(false);
  });
});

describe("grouping for the reports", () => {
  it("recommends no upgrade for a package with a malicious advisory, whatever else it has", () => {
    const build = (advisory: Parameters<typeof buildScaFinding>[0]["advisory"]): Finding =>
      buildScaFinding({
        advisory,
        name: "chalk",
        version: "5.6.1",
        ecosystem: "npm",
        file: "package-lock.json",
        line: 3,
        dependencyPath: "npm direct dependency",
        scope: "runtime",
        provenance: { engine: "osv" },
      });
    const malicious = build(
      summarizeAdvisoryGroup([{ id: "MAL-2025-46969", detail: recorded("MAL-2025-46969") }], pkg("chalk", "5.6.1")),
    );
    const ordinary = build(
      summarizeAdvisoryGroup(
        [
          {
            id: "GHSA-1111-2222-3333",
            detail: {
              id: "GHSA-1111-2222-3333",
              summary: "ReDoS",
              affected: [{ package: { name: "chalk", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "5.7.0" }] }] }],
            },
          },
        ],
        pkg("chalk", "5.6.1"),
      ),
    );
    expect(isMaliciousPackageFinding(malicious)).toBe(true);
    expect(isMaliciousPackageFinding(ordinary)).toBe(false);
    const [group] = groupVulnerablePackages([ordinary, malicious]);
    expect(group).toMatchObject({
      malicious: true,
      maliciousIds: ["MAL-2025-46969"],
      recommendedUpgrade: "—",
      maxSeverity: "critical",
    });
    expect(group?.maliciousCleanVersion).toBeUndefined();
    const [plain] = groupVulnerablePackages([ordinary]);
    expect(plain).toMatchObject({ malicious: false, maliciousIds: [], recommendedUpgrade: "5.7.0" });
  });
});

describe("hostile names and versions", () => {
  // Package names and versions come from files of the audited repository,
  // advisory text from the network: all of it is untrusted.
  const name = "evil|pkg<img src=x onerror=alert(1)>`[x](javascript:alert(1))\n## Injected";
  const version = "1.0.0</td><script>alert(2)</script>|\u202e";
  const fixed = "9.9.9|<b>[y](javascript:1)";
  const detail: OsvDetail = {
    id: "MAL-2099-1",
    summary: "Malicious code | <script>alert(3)</script>",
    affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed }] }] }],
  };
  const finding = buildScaFinding({
    advisory: summarizeAdvisoryGroup([{ id: "MAL-2099-1", detail }], { name, version, ecosystem: "npm" }),
    name,
    version,
    ecosystem: "npm",
    file: "package-lock.json",
    line: 3,
    dependencyPath: "npm direct dependency",
    scope: "runtime",
    provenance: { engine: "osv" },
  });
  const context = (lang: "en" | "zh"): ReportContext => ({
    runId: "r",
    target: "/repo",
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: "2026-01-01T00:00:01.000Z",
    durationMs: 1,
    toolVersion: "0.10.0",
    nodeVersion: "v24.0.0",
    profile: "standard",
    offline: false,
    lang,
    rules: [],
    findings: [{ ...finding, id: "F-0001" }],
    hotspots: [],
    coverage: {
      root: "/repo",
      stats: { files: 0, scannedFiles: 0, skippedFiles: 0, loc: 0 },
      languages: {},
      scannedFiles: [],
      skipped: [],
      manifests: [],
      engines: [],
      rulesCount: 0,
      warnings: [],
      suppressed: [],
    },
    warnings: [],
  });

  it("is a malicious-package finding with the fixed version kept", () => {
    expect(finding.advisoryKind).toBe("malicious-package");
    expect(finding.fixedVersion).toBe(fixed);
  });

  it("cannot break out of the Markdown block, table or lists", () => {
    for (const lang of ["en", "zh"] as const) {
      const markdown = renderMarkdown(context(lang));
      expect(markdown).toContain(lang === "en" ? "### Malicious packages" : "### 恶意包");
      expect(markdown).not.toContain("<img");
      expect(markdown).not.toContain("<script");
      expect(markdown).not.toContain("<b>");
      expect(markdown).not.toContain("</td>");
      // A `<summary>` line is raw HTML (entity-encoded, not Markdown).
      const outsideSummary = markdown.split("\n").filter((line) => !line.startsWith("<summary>")).join("\n");
      expect(outsideSummary).not.toContain("](javascript:");
      expect(markdown).not.toContain("\u202e");
      expect(markdown).not.toMatch(/^## Injected/m);
      // Every row of the block has exactly its six cells.
      const start = markdown.indexOf(lang === "en" ? "### Malicious packages" : "### 恶意包");
      const rows = markdown.slice(start).split("\n").filter((line) => line.startsWith("| evil"));
      expect(rows.length).toBeGreaterThan(0);
      const cells = (rows[0] as string).replace(/\\\|/g, "").split("|").length - 2;
      expect(cells).toBe(6);
      expect(rows[0]).toContain("9.9.9\\|&lt;b&gt;");
    }
  });

  it("cannot put a tag or a link into the HTML report", () => {
    const html = renderHtml(context("en"));
    expect(html).toMatch(/<h3[^>]*>Malicious packages<\/h3>/);
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("<b>");
    expect(html).not.toMatch(/href="(?!#)/);
    expect(html).not.toContain("\u202e");
    expect(html).toContain("evil|pkg&lt;img src=x onerror=alert(1)&gt;");
  });

  it("cannot start a second workflow command in the CI annotation", () => {
    const lines = renderAnnotations([finding], { env: { GITHUB_ACTIONS: "true" } });
    expect(lines).toHaveLength(1);
    expect(lines[0]).not.toContain("\n");
    expect(lines[0]).toContain("Malicious package: remove it");
  });
});

describe("OSV-Scanner results", () => {
  it("reports a malicious package through the same functions", async () => {
    const root = path.join(temp, "osv-scanner");
    npmProject(root, { lodahs: "0.0.1-security" }, { chalk: "5.6.1" });
    const toolDir = path.join(temp, "osv-scanner-bin");
    fs.mkdirSync(toolDir, { recursive: true });
    const chalk = recorded("MAL-2025-46969");
    fs.writeFileSync(
      path.join(toolDir, "report.json"),
      JSON.stringify({
        results: [
          {
            source: { path: path.join(root, "package-lock.json"), type: "lockfile" },
            packages: [
              {
                package: { name: "chalk", version: "5.6.1", ecosystem: "npm" },
                vulnerabilities: [chalk],
                groups: [{ ids: ["MAL-2025-46969"], aliases: ["GHSA-2v46-p5h4-248w", "MAL-2025-46969"] }],
              },
              {
                // Only the group's alias list says MAL-.
                package: { name: "lodahs", version: "0.0.1-security", ecosystem: "npm" },
                vulnerabilities: [{ id: "GHSA-9999-8888-7777", summary: "Malware in lodahs" }],
                groups: [{ ids: ["GHSA-9999-8888-7777"], aliases: ["MAL-2025-25502"], max_severity: "5.0" }],
              },
            ],
          },
        ],
      }),
    );
    const tool = path.join(toolDir, "osv-scanner.cjs");
    fs.writeFileSync(
      tool,
      [
        "#!/usr/bin/env node",
        "const fs = require('fs');",
        "const path = require('path');",
        "fs.writeSync(1, fs.readFileSync(path.join(__dirname, 'report.json')));",
        "process.exit(1);",
        "",
      ].join("\n"),
    );
    fs.chmodSync(tool, 0o755);

    const external = await runOsvScanner({ root, toolPath: tool, timeoutMs: 10_000 });
    expect(external.ok).toBe(true);
    const byPackage = new Map(external.findings.map((finding) => [finding.package, finding]));
    expect(byPackage.get("chalk")).toMatchObject({
      ruleId: "sca-mal-2025-46969",
      advisoryKind: "malicious-package",
      severity: "critical",
      cwe: "CWE-506",
      dependencyScope: "dev",
    });
    expect(byPackage.get("chalk")?.remediation).toMatch(/^Remove chalk@5\.6\.1: /);
    expect(byPackage.get("lodahs")).toMatchObject({
      ruleId: "sca-ghsa-9999-8888-7777",
      advisoryKind: "malicious-package",
      severity: "critical",
      cwe: "CWE-506",
    });

    // Merged with the built-in result: still malicious, both engines listed.
    const builtin = await runSca({ root, inventory: inventory(root), http: recordedHttp() });
    const merged = mergeScaFindings(builtin.findings, external.findings);
    const chalkMerged = merged.find((finding) => finding.package === "chalk") as Finding;
    expect(chalkMerged.advisoryKind).toBe("malicious-package");
    expect(chalkMerged.severity).toBe("critical");
    expect(chalkMerged.provenance.engines).toEqual(expect.arrayContaining(["osv", "osv-scanner"]));
  });

  it("keeps a merged finding malicious when only one engine saw the malicious record", () => {
    const build = (id: string, detail: OsvDetail, engine: string): Finding =>
      buildScaFinding({
        advisory: summarizeAdvisoryGroup([{ id, detail }], pkg("chalk", "5.6.1")),
        name: "chalk",
        version: "5.6.1",
        ecosystem: "npm",
        file: "package-lock.json",
        line: 3,
        dependencyPath: "npm direct dependency",
        scope: "runtime",
        provenance: { engine },
      });
    const malicious = build("MAL-2025-46969", recorded("MAL-2025-46969"), "osv");
    const ordinary = build(
      "GHSA-2v46-p5h4-248w",
      {
        id: "GHSA-2v46-p5h4-248w",
        summary: "chalk compromised",
        database_specific: { severity: "HIGH" },
        affected: [{ package: { name: "chalk", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "5.6.1" }, { fixed: "5.6.2" }] }] }],
      },
      "osv-scanner",
    );
    expect(ordinary.advisoryKind).toBeUndefined();
    for (const [first, second] of [[malicious, ordinary], [ordinary, malicious]] as const) {
      const merged = mergeScaFindings([first], [second]);
      expect(merged).toHaveLength(1);
      expect(merged[0]).toMatchObject({
        // The GHSA id is preferred, as before.
        ruleId: "sca-ghsa-2v46-p5h4-248w",
        advisoryKind: "malicious-package",
        severity: "critical",
        cwe: "CWE-506",
        fixedVersion: "5.6.2",
      });
      expect(merged[0]?.title.startsWith("Malicious package: chalk@5.6.1: ")).toBe(true);
      expect(merged[0]?.remediation).toMatch(/^Remove chalk@5\.6\.1: .* OSV lists 5\.6\.2 as the first version without the malicious code\.$/);
    }
  });
});
