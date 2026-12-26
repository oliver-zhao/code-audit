import fs from "node:fs";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { computeFingerprint, createFinding, type Finding } from "../src/finding.js";
import {
  dependencyUpgrades,
  groupVulnerablePackages,
  planUpgrade,
  recommendUpgrade,
  renderFindingsJson,
  renderMarkdown,
  type DependencyUpgrade,
  type ReportContext,
} from "../src/report.js";
import { renderHtml } from "../src/reportHtml.js";
import { effectiveFindings, effectiveHotspots, loadRun, renderRunReport } from "../src/runstore.js";
import type { HttpClient, OsvDetail } from "../src/sca.js";
import { scanProject, type ScanResult } from "../src/scan.js";
import { buildUploadPayload } from "../src/upload.js";
import { REPO_ROOT, cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("upgrade-report");

afterAll(() => cleanup(temp));

const RECORDED = path.join(REPO_ROOT, "packages/core/test/recorded/osv-malicious");

/** An advisory record in the shape OSV.dev returns. */
function advisory(
  id: string,
  name: string,
  ecosystem: string,
  fixed: string | undefined,
  severity = "HIGH",
): OsvDetail {
  return {
    id,
    summary: `Advisory ${id} in ${name}`,
    database_specific: { severity, cwe_ids: ["CWE-20"] },
    affected: [
      {
        package: { name, ecosystem },
        ranges: [
          {
            type: ecosystem === "npm" ? "SEMVER" : "ECOSYSTEM",
            events: fixed ? [{ introduced: "0" }, { fixed }] : [{ introduced: "0" }, { last_affected: "99.0.0" }],
          },
        ],
      },
    ],
  };
}

const ADVISORIES: Record<string, OsvDetail[]> = {
  "minimist@1.2.5": [advisory("GHSA-aaaa-0000-0001", "minimist", "npm", "1.2.6", "CRITICAL")],
  // Two advisories with different fixed versions and one without a fix.
  "axios@0.21.0": [
    advisory("GHSA-aaaa-0000-0002", "axios", "npm", "0.21.2"),
    advisory("GHSA-aaaa-0000-0003", "axios", "npm", "0.28.0"),
    advisory("GHSA-aaaa-0000-0004", "axios", "npm", undefined, "MODERATE"),
  ],
  "express@3.2.0": [
    advisory("GHSA-aaaa-0000-0005", "express", "npm", "3.2.25"),
    advisory("GHSA-aaaa-0000-0006", "express", "npm", "5.2.17"),
  ],
  "vitest@3.2.6": [advisory("GHSA-aaaa-0000-0007", "vitest", "npm", "4.1.12", "CRITICAL")],
  // A Go pseudo-version: the size of the step cannot be read.
  "example.com/mod@v0.0.0-20210101000000-abcdefabcdef": [
    advisory("GO-2026-0001", "example.com/mod", "Go", "0.5.0"),
  ],
  // Recorded: a compromised release, reported as a malicious package.
  "ua-parser-js@0.7.29": [
    JSON.parse(fs.readFileSync(path.join(RECORDED, "GHSA-pjwm-rvh2-c87w.json"), "utf8")) as OsvDetail,
  ],
};

const http: HttpClient = {
  async postJson(_url, body) {
    const queries = (body as { queries: Array<{ package: { name: string }; version: string }> })
      .queries;
    return {
      results: queries.map((query) => {
        const list = ADVISORIES[`${query.package.name}@${query.version}`];
        return list ? { vulns: list.map((item) => ({ id: item.id })) } : {};
      }),
    };
  },
  async getJson(url) {
    const id = decodeURIComponent(url.split("/").pop() ?? "");
    const found = Object.values(ADVISORIES).flat().find((item) => item.id === id);
    if (!found) throw new Error(`not recorded: ${id}`);
    return found;
  },
};

function project(root: string): void {
  const runtime = { minimist: "1.2.5", axios: "0.21.0", express: "3.2.0", "ua-parser-js": "0.7.29" };
  const dev = { vitest: "3.2.6" };
  const packages: Record<string, unknown> = {
    "": { name: "app", version: "1.0.0", dependencies: runtime, devDependencies: dev },
  };
  for (const [name, version] of Object.entries(runtime)) packages[`node_modules/${name}`] = { version };
  for (const [name, version] of Object.entries(dev)) packages[`node_modules/${name}`] = { version, dev: true };
  writeFile(root, "package.json", JSON.stringify({ name: "app", version: "1.0.0", dependencies: runtime, devDependencies: dev }));
  writeFile(root, "package-lock.json", JSON.stringify({ lockfileVersion: 3, packages }, null, 2));
  writeFile(
    root,
    "go.mod",
    "module example.com/app\n\ngo 1.22\n\nrequire example.com/mod v0.0.0-20210101000000-abcdefabcdef\n",
  );
}

describe("planUpgrade", () => {
  const fixes = (entries: Record<string, string>): Map<string, string> => new Map(Object.entries(entries));

  it("says which version was chosen and why", () => {
    expect(planUpgrade("1.2.5", fixes({ A: "1.2.6" }), ["A"], "npm")).toEqual({
      recommended: {
        version: "1.2.6",
        kind: "patch",
        possiblyBreaking: false,
        reason: "chosen 1.2.6: nearest fixed version of the only advisory with a known fix; an advisory with several affected ranges can still affect it, a scan after the upgrade confirms",
      },
      noKnownFix: [],
    });
    expect(planUpgrade("0.21.0", fixes({ A: "0.21.2", B: "0.28.0" }), ["A", "B", "C"], "npm")).toEqual({
      recommended: {
        version: "0.28.0",
        kind: "minor",
        possiblyBreaking: true,
        reason:
          "chosen 0.28.0: highest of the per-advisory nearest fixed versions, at or above the nearest fixed version of all 2 advisories with a known fix; an advisory with several affected ranges can still affect it, a scan after the upgrade confirms",
      },
      noKnownFix: ["C"],
    });
  });

  it("offers the same-major version too, with the advisories it leaves open", () => {
    expect(planUpgrade("3.2.0", fixes({ A: "3.2.25", B: "5.2.17", C: "3.1.0", D: "4.0.1" }), ["A", "B", "C", "D"], "npm")).toEqual({
      recommended: {
        version: "5.2.17",
        kind: "major",
        possiblyBreaking: true,
        reason:
          "chosen 5.2.17: highest of the per-advisory nearest fixed versions, at or above the nearest fixed version of all 4 advisories with a known fix; an advisory with several affected ranges can still affect it, a scan after the upgrade confirms",
      },
      sameMajor: {
        version: "3.2.25",
        kind: "patch",
        possiblyBreaking: false,
        reason:
          "chosen 3.2.25: highest of the per-advisory nearest fixed versions inside the installed major version, at or above the nearest fixed version of 2 of 4 advisories with a known fix; an advisory with several affected ranges can still affect it, a scan after the upgrade confirms",
        leavesOpen: ["B", "D"],
      },
      noKnownFix: [],
    });
  });

  it("marks a major upgrade without a same-major fix, and a package without any fix", () => {
    const major = planUpgrade("3.2.6", fixes({ A: "4.1.12" }), ["A"], "npm");
    expect(major.noSameMajorFix).toBe(true);
    expect(major.sameMajor).toBeUndefined();
    expect(major.recommended).toMatchObject({ version: "4.1.12", kind: "major", possiblyBreaking: true });
    expect(planUpgrade("1.0.0", fixes({}), ["A", "B"], "npm")).toEqual({ noKnownFix: ["A", "B"] });
    // A fixed version that is not a version is not a known fix.
    expect(planUpgrade("1.0.0", fixes({ A: "latest" }), ["A"], "npm")).toEqual({ noKnownFix: ["A"] });
  });

  it("agrees with recommendUpgrade on the versions", () => {
    const cases: Array<[string, Record<string, string>, string | undefined]> = [
      ["4.17.15", { A: "4.17.19", B: "4.17.21" }, undefined],
      ["3.2.0", { A: "3.2.25", B: "5.2.17" }, "PyPI"],
      ["3.2.0", { A: "5.2.17" }, "npm"],
      ["2.0.dev0", { A: "2.0.dev1", B: "2.0a1" }, "PyPI"],
      ["1.0.0", {}, "npm"],
    ];
    for (const [installed, map, ecosystem] of cases) {
      const text = recommendUpgrade(installed, Object.values(map), ecosystem);
      const plan = planUpgrade(installed, fixes(map), Object.keys(map), ecosystem);
      if (!plan.recommended) {
        expect(text).toBe("—");
      } else if (plan.sameMajor) {
        expect(text).toBe(
          `${plan.sameMajor.version} (same major, ${plan.sameMajor.leavesOpen.length} open) / ${plan.recommended.version} (fixes all)`,
        );
      } else if (plan.noSameMajorFix) {
        expect(text).toBe(`${plan.recommended.version} (fixes all; no same-major fix)`);
      } else {
        expect(text).toBe(plan.recommended.version);
      }
    }
  });
});

describe("a scan with upgrades of every size", () => {
  let result: ScanResult;
  let markdown: string;
  let markdownZh: string;
  let html: string;
  let sarif: string;
  let jsonText: string;
  let json: { findings: Array<Finding & { upgrade?: unknown }>; dependencyUpgrades: DependencyUpgrade[]; run: { summary: unknown }; hotspots: unknown[] };

  beforeAll(async () => {
    const root = path.join(temp, "project");
    project(root);
    result = await scanProject({
      root,
      out: path.join(temp, "out"),
      formats: ["md", "json", "html", "sarif"],
      engines: ["builtin"],
      includeDev: true,
      http,
    });
    const read = (name: string): string => fs.readFileSync(path.join(result.runDir, name), "utf8");
    markdown = read("report.md");
    html = read("report.html");
    sarif = read("results.sarif");
    jsonText = read("findings.json");
    json = JSON.parse(jsonText) as typeof json;
    const zh = await scanProject({
      root,
      out: path.join(temp, "out-zh"),
      formats: ["md"],
      engines: ["builtin"],
      includeDev: true,
      lang: "zh",
      http,
    });
    markdownZh = fs.readFileSync(path.join(zh.runDir, "report.md"), "utf8");
  });

  const cell = (text: string, name: string): string => {
    const row = text.split("\n").find((line) => line.startsWith(`| ${name} | `) && line.split(" | ").length === 9) ?? "";
    return row.split(" | ")[6] ?? "";
  };

  it("shows the size after every recommended version", () => {
    expect(cell(markdown, "minimist")).toBe("1.2.6 (patch)");
    expect(cell(markdown, "axios")).toBe("0.28.0 (minor, 0.x: may be incompatible)");
    expect(cell(markdown, "express")).toBe("3.2.25 (patch, same major, 1 with a fix above it) / 5.2.17 (major, at or above every known fix)");
    expect(cell(markdown, "vitest")).toBe("4.1.12 (major, at or above every known fix; no fix in the same major)");
    expect(cell(markdown, "example.com/mod")).toBe("0.5.0 (size unknown)");
    expect(cell(markdown, "ua-parser-js")).toBe("Remove the package (malicious)");
  });

  it("shows it in the top risks and the per-advisory detail", () => {
    const top = markdown.split("\n").filter((line) => /^\d+\. \*\*/.test(line));
    expect(top.find((line) => line.includes("minimist"))).toContain(", upgrade to 1.2.6 (patch) — package-lock.json");
    expect(top.find((line) => line.includes("vitest"))).toContain("upgrade to 4.1.12 (major, at or above every known fix; no fix in the same major)");
    expect(top.find((line) => line.includes("ua-parser-js"))).not.toMatch(/upgrade to/);
    const detail = markdown.split("\n").filter((line) => line.startsWith("- **"));
    expect(detail.find((line) => line.includes("GHSA-aaaa-0000-0001"))).toContain("fixed in 1.2.6 (patch)");
    expect(detail.find((line) => line.includes("GHSA-aaaa-0000-0003"))).toContain("fixed in 0.28.0 (minor, 0.x: may be incompatible)");
    expect(detail.find((line) => line.includes("GHSA-aaaa-0000-0006"))).toContain("fixed in 5.2.17 (major)");
  });

  it("explains below the tables how the version is chosen, without claiming a check", () => {
    const notes = markdown.split("\n").filter((line) => line.includes("Recommended upgrade: each advisory"));
    expect(notes).toHaveLength(1);
    const note = notes[0] as string;
    // In the note that closes the dependency section: no line of its own.
    expect(note.startsWith("> Advisory findings: ")).toBe(true);
    expect(markdown.indexOf(note)).toBeGreaterThan(markdown.indexOf("### Development and optional dependencies"));
    expect(note).toContain("the highest of these is recommended");
    expect(note).toContain("at or above the nearest fixed version of every advisory of the package with a known fix");
    expect(note).toContain("An advisory with several affected ranges can still affect that version, so scan again after the upgrade to confirm");
    expect(note).toContain("“size unknown” means the two versions could not be compared, not that the upgrade is safe");
    expect(markdown).not.toMatch(/fixes (all|every)/i);
    expect(markdownZh).not.toContain("修复全部");
  });

  it("has Chinese labels", () => {
    expect(cell(markdownZh, "minimist")).toBe("1.2.6（补丁）");
    expect(cell(markdownZh, "axios")).toBe("0.28.0（小版本，0.x，可能不兼容）");
    expect(cell(markdownZh, "express")).toBe("3.2.25（补丁，同一大版本，有 1 条公告的修复版本高于它） / 5.2.17（大版本，不低于每条公告的已知修复版本）");
    expect(cell(markdownZh, "vitest")).toBe("4.1.12（大版本，不低于每条公告的已知修复版本；同一大版本内没有修复版本）");
    expect(cell(markdownZh, "example.com/mod")).toBe("0.5.0（升级幅度未知）");
    expect(markdownZh).toContain("建议升级版本：每条公告取高于当前版本的最近修复版本");
    expect(markdownZh).toContain("一条公告如果有多个受影响区间，仍可能影响这个版本，升级后请重新扫描确认");
    expect(markdownZh).toContain("修复版本 1.2.6（补丁）");
  });

  it("carries the same text into the HTML report", () => {
    expect(html).toContain("<td>1.2.6 (patch)</td>");
    expect(html).toContain("<td>0.28.0 (minor, 0.x: may be incompatible)</td>");
    expect(html).toContain("3.2.25 (patch, same major, 1 with a fix above it) / 5.2.17 (major, at or above every known fix)");
    expect(html).toContain("0.5.0 (size unknown)");
    expect(html).toContain("Recommended upgrade: each advisory contributes its nearest fixed version");
  });

  it("adds upgrade to dependency findings with a fixed version, and to nothing else", () => {
    const byId = new Map(json.findings.map((finding) => [finding.advisoryId, finding]));
    expect(byId.get("GHSA-aaaa-0000-0001")?.upgrade).toEqual({ to: "1.2.6", kind: "patch", possiblyBreaking: false });
    expect(byId.get("GHSA-aaaa-0000-0002")?.upgrade).toEqual({ to: "0.21.2", kind: "patch", possiblyBreaking: false });
    expect(byId.get("GHSA-aaaa-0000-0003")?.upgrade).toEqual({ to: "0.28.0", kind: "minor", possiblyBreaking: true });
    expect(byId.get("GHSA-aaaa-0000-0006")?.upgrade).toEqual({ to: "5.2.17", kind: "major", possiblyBreaking: true });
    expect(byId.get("GO-2026-0001")?.upgrade).toEqual({ to: "0.5.0", kind: "unknown", possiblyBreaking: false });
    // No fixed version, and a malicious package (its fixed version is data only).
    expect("upgrade" in (byId.get("GHSA-aaaa-0000-0004") as object)).toBe(false);
    const malicious = byId.get("GHSA-pjwm-rvh2-c87w") as Finding;
    expect(malicious.fixedVersion).toBe("0.7.30");
    expect("upgrade" in malicious).toBe(false);
    for (const finding of json.findings) {
      if (finding.category !== "sca") expect("upgrade" in finding).toBe(false);
      else if ("upgrade" in finding) expect((finding.upgrade as { to: string }).to).toBe(finding.fixedVersion);
    }
  });

  it("lists dependencyUpgrades, one entry per package version per file", () => {
    expect(Object.keys(JSON.parse(jsonText) as object)).toEqual([
      "schemaVersion",
      "run",
      "findings",
      "hotspots",
      "dependencyUpgrades",
    ]);
    const byPackage = new Map(json.dependencyUpgrades.map((entry) => [entry.package, entry]));
    expect(json.dependencyUpgrades).toHaveLength(6);
    expect(byPackage.get("axios")).toEqual({
      package: "axios",
      ecosystem: "npm",
      installed: "0.21.0",
      file: "package-lock.json",
      scope: "runtime",
      advisories: ["GHSA-aaaa-0000-0002", "GHSA-aaaa-0000-0003", "GHSA-aaaa-0000-0004"],
      recommended: {
        version: "0.28.0",
        kind: "minor",
        possiblyBreaking: true,
        reason:
          "chosen 0.28.0: highest of the per-advisory nearest fixed versions, at or above the nearest fixed version of all 2 advisories with a known fix; an advisory with several affected ranges can still affect it, a scan after the upgrade confirms",
      },
      noKnownFix: ["GHSA-aaaa-0000-0004"],
    });
    expect(byPackage.get("express")).toMatchObject({
      recommended: { version: "5.2.17", kind: "major", possiblyBreaking: true },
      sameMajor: { version: "3.2.25", kind: "patch", possiblyBreaking: false, leavesOpen: ["GHSA-aaaa-0000-0006"] },
      noKnownFix: [],
    });
    expect(byPackage.get("example.com/mod")).toMatchObject({
      ecosystem: "Go",
      file: "go.mod",
      recommended: { version: "0.5.0", kind: "unknown", possiblyBreaking: false },
    });
    expect(byPackage.get("ua-parser-js")).toEqual({
      package: "ua-parser-js",
      ecosystem: "npm",
      installed: "0.7.29",
      file: "package-lock.json",
      scope: "runtime",
      advisories: ["GHSA-pjwm-rvh2-c87w"],
      malicious: true,
      noKnownFix: [],
    });
    expect(byPackage.get("vitest")).toMatchObject({ scope: "dev", noSameMajorFix: true, recommended: { version: "4.1.12", kind: "major" } });
    expect(byPackage.get("example.com/mod")?.scope).toBe("unknown");
    expect("noSameMajorFix" in (byPackage.get("axios") as object)).toBe(false);
    expect("noSameMajorFix" in (byPackage.get("express") as object)).toBe(false);
    // The same recommendation as the report rows.
    expect(json.dependencyUpgrades).toEqual(dependencyUpgrades(result.findings));
    expect(json.dependencyUpgrades.map((entry) => entry.package)).toEqual(
      groupVulnerablePackages(result.findings).map((pkg) => pkg.package),
    );
  });

  it("leaves suppressed findings out of dependencyUpgrades", () => {
    const suppressed = result.findings.map((finding) =>
      finding.package === "minimist" ? { ...finding, status: "suppressed" as const } : finding,
    );
    expect(dependencyUpgrades(suppressed).map((entry) => entry.package)).not.toContain("minimist");
    expect(dependencyUpgrades([])).toEqual([]);
  });

  it("changes no count, no fingerprint and no stored finding", () => {
    expect(json.run.summary).toEqual(JSON.parse(JSON.stringify(result.summary)));
    for (const finding of result.findings) {
      // In memory (what SARIF, the upload and the MCP tools read): no new field.
      expect("upgrade" in finding).toBe(false);
      expect(finding.fingerprint).toBe(computeFingerprint(finding.ruleId, finding.file, finding.evidence));
    }
    for (const finding of json.findings) {
      const { upgrade: _upgrade, ...stored } = finding;
      const original = result.findings.find((item) => item.fingerprint === finding.fingerprint) as Finding;
      expect(stored).toEqual(JSON.parse(JSON.stringify(original)));
    }
  });

  it("renders SARIF and findings.json byte for byte the same from the stored run", () => {
    // The stored findings now carry `upgrade`; every file is rendered again.
    const stored = loadRun(result.runDir);
    expect(effectiveFindings(stored).some((finding) => "upgrade" in finding)).toBe(true);
    renderRunReport(result.runDir, "sarif");
    expect(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8")).toBe(sarif);
    // findings.json: a rendering from the store adds `run.review`, nothing else.
    const again = fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8");
    const { run: runAgain, ...restAgain } = JSON.parse(again) as { run: Record<string, unknown> };
    const { run: runFirst, ...restFirst } = JSON.parse(jsonText) as { run: Record<string, unknown> };
    expect(restAgain).toEqual(restFirst);
    expect({ ...runAgain, review: undefined }).toEqual({ ...runFirst, review: undefined });
    renderRunReport(result.runDir, "md");
    expect(fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8")).toBe(again);
    expect(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8")).toBe(sarif);
    expect(sarif).not.toContain("possiblyBreaking");
    expect(sarif).not.toContain("dependencyUpgrades");
    expect(sarif).not.toContain("size unknown");
  });

  it("builds the same upload payload with and without the new fields", () => {
    const stored = loadRun(result.runDir);
    const source = {
      runId: result.runId,
      run: stored.run,
      findings: effectiveFindings(stored),
      hotspots: effectiveHotspots(stored),
      coverage: stored.coverage as unknown as Record<string, unknown>,
    };
    const withFields = buildUploadPayload(source).payload;
    const without = buildUploadPayload({
      ...source,
      findings: source.findings.map((finding) => {
        const { upgrade: _upgrade, ...rest } = finding as Finding & { upgrade?: unknown };
        return rest as Finding;
      }),
    }).payload;
    const strip = (payload: typeof withFields): string =>
      JSON.stringify({ ...payload, generatedAt: undefined, uploadedAt: undefined });
    expect(strip(withFields)).toBe(strip(without));
    expect(withFields.schemaVersion).toBe(1);
    const text = JSON.stringify(withFields);
    expect(text).not.toContain("possiblyBreaking");
    expect(text).not.toContain("dependencyUpgrades");
    expect(text).not.toContain('"upgrade"');
    expect(withFields.findings.find((finding) => finding.package === "minimist")?.fixedVersion).toBe("1.2.6");
  });

  it("replaces a stored upgrade value instead of trusting it", () => {
    const tampered = result.findings.map((finding) => ({
      ...finding,
      upgrade: { to: "0.0.0", kind: "patch", possiblyBreaking: false },
    })) as Finding[];
    const rendered = JSON.parse(renderFindingsJson(stored(result), tampered, [])) as typeof json;
    const byId = new Map(rendered.findings.map((finding) => [finding.advisoryId, finding]));
    expect(byId.get("GHSA-aaaa-0000-0006")?.upgrade).toEqual({ to: "5.2.17", kind: "major", possiblyBreaking: true });
    expect("upgrade" in (byId.get("GHSA-aaaa-0000-0004") as object)).toBe(false);
    expect("upgrade" in (byId.get("GHSA-pjwm-rvh2-c87w") as object)).toBe(false);
  });
});

function stored(result: ScanResult): Record<string, unknown> {
  return (JSON.parse(fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8")) as { run: Record<string, unknown> }).run;
}

describe("what a recommendation does not claim", () => {
  const sca = (name: string, installed: string, id: string, fixed: string | undefined, extra: Record<string, unknown> = {}): Finding => ({
    ...createFinding({
      ruleId: `sca-${id.toLowerCase()}`,
      title: `${name}@${installed}: Advisory ${id}`,
      category: "sca",
      severity: "high",
      confidence: "high",
      file: "package-lock.json",
      startLine: 3,
      evidence: `${name}@${installed}`,
      remediation: "Upgrade.",
      provenance: { engine: "osv" },
      package: name,
      ecosystem: "npm",
      installedVersion: installed,
      ...(fixed ? { fixedVersion: fixed } : {}),
      advisoryId: id,
      dependencyScope: "runtime",
      dependencyPath: "npm direct dependency",
      ...extra,
    }),
    id: `F-${id}`,
  });
  const context = (findings: Finding[], lang: "en" | "zh" = "en"): ReportContext => ({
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
    findings,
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

  it("does not say that the version fixes an advisory with several affected ranges", () => {
    // Advisory C affects [0, 4.2.11); advisory D affects [3.2.0, 3.2.25) and
    // [4.2.0, 4.2.16). Installed 3.2.10: the nearest fixes are 4.2.11 and
    // 3.2.25, the recommendation is 4.2.11, which lies in D's second range.
    const findings = [sca("django", "3.2.10", "GHSA-cccc-0000-0001", "4.2.11"), sca("django", "3.2.10", "GHSA-dddd-0000-0001", "3.2.25")];
    const [group] = groupVulnerablePackages(findings);
    // The choice itself is as before.
    expect(group?.recommendedUpgrade).toBe("3.2.25 (same major, 1 open) / 4.2.11 (fixes all)");
    expect(group?.upgrade?.recommended?.version).toBe("4.2.11");
    expect(group?.upgrade?.recommended?.reason).toBe(
      "chosen 4.2.11: highest of the per-advisory nearest fixed versions, at or above the nearest fixed version of all 2 advisories with a known fix; an advisory with several affected ranges can still affect it, a scan after the upgrade confirms",
    );
    expect(group?.upgrade?.sameMajor?.reason).toContain("at or above the nearest fixed version of 1 of 2 advisories with a known fix");
    for (const lang of ["en", "zh"] as const) {
      const markdown = renderMarkdown(context(findings, lang));
      const row = markdown.split("\n").find((line) => line.startsWith("| django | ")) ?? "";
      expect(row).toContain(
        lang === "en"
          ? "3.2.25 (patch, same major, 1 with a fix above it) / 4.2.11 (major, at or above every known fix)"
          : "3.2.25（补丁，同一大版本，有 1 条公告的修复版本高于它） / 4.2.11（大版本，不低于每条公告的已知修复版本）",
      );
      expect(markdown).not.toMatch(/fixes (all|every)/i);
      expect(markdown).not.toContain("修复全部");
      expect(markdown).toContain(lang === "en" ? "can still affect that version, so scan again after the upgrade" : "仍可能影响这个版本，升级后请重新扫描确认");
    }
    const text = renderFindingsJson({}, findings, []);
    expect(text).not.toMatch(/fixes (all|every)/i);
  });

  it("offers no upgrade for any advisory of a package that is also malicious", () => {
    const findings = [
      sca("b", "1.0.0", "MAL-2026-1", undefined, {
        advisoryKind: "malicious-package",
        severity: "critical",
        title: "Malicious package: b@1.0.0: Malicious code in b (npm)",
      }),
      sca("b", "1.0.0", "GHSA-bbbb-0000-0001", "1.0.5"),
      // Another package, and the same package in another file: not affected.
      sca("c", "1.0.0", "GHSA-cccc-0000-0002", "1.0.5"),
      sca("b", "1.0.0", "GHSA-bbbb-0000-0001", "1.0.5", { file: "other/package-lock.json" }),
    ];
    const json = JSON.parse(renderFindingsJson({}, findings, [])) as {
      findings: Array<Finding & { upgrade?: unknown }>;
      dependencyUpgrades: DependencyUpgrade[];
    };
    const inLock = json.findings.filter((finding) => finding.file === "package-lock.json");
    expect(inLock.map((finding) => [finding.advisoryId, "upgrade" in finding])).toEqual([
      ["MAL-2026-1", false],
      ["GHSA-bbbb-0000-0001", false],
      ["GHSA-cccc-0000-0002", true],
    ]);
    // The fixed version stays as data.
    expect(inLock[1]?.fixedVersion).toBe("1.0.5");
    expect(json.findings[3]?.upgrade).toEqual({ to: "1.0.5", kind: "patch", possiblyBreaking: false });
    expect(json.dependencyUpgrades.find((entry) => entry.package === "b" && entry.file === "package-lock.json")).toEqual({
      package: "b",
      ecosystem: "npm",
      installed: "1.0.0",
      file: "package-lock.json",
      scope: "runtime",
      advisories: ["MAL-2026-1", "GHSA-bbbb-0000-0001"],
      malicious: true,
      noKnownFix: [],
    });
    for (const lang of ["en", "zh"] as const) {
      const markdown = renderMarkdown(context(findings, lang));
      const detail = markdown.split("\n").filter((line) => line.startsWith("- **"));
      const ordinary = detail.find((line) => line.includes("GHSA-bbbb-0000-0001") && line.includes("F-GHSA-bbbb-0000-0001")) ?? "";
      const lines = detail.filter((line) => line.includes("GHSA-bbbb-0000-0001"));
      expect(lines).toHaveLength(2);
      // In the malicious group: remove, no size. In the other file: the size.
      expect(lines[0]).toContain(lang === "en" ? "malicious package: remove it" : "恶意包：请移除");
      expect(lines[0]).not.toContain("1.0.5");
      expect(lines[1]).toContain(lang === "en" ? "fixed in 1.0.5 (patch)" : "修复版本 1.0.5（补丁）");
      expect(ordinary).not.toBe("");
    }
    // A suppressed malicious finding no longer makes the group malicious.
    const suppressed = findings.map((finding) => (finding.advisoryId === "MAL-2026-1" ? { ...finding, status: "suppressed" as const } : finding));
    const again = JSON.parse(renderFindingsJson({}, suppressed, [])) as { findings: Array<Finding & { upgrade?: unknown }> };
    expect(again.findings[1]?.upgrade).toEqual({ to: "1.0.5", kind: "patch", possiblyBreaking: false });
  });

  it("says so when the installed version is a pre-release", () => {
    const findings = [sca("pre", "2.0.0-beta.1", "GHSA-eeee-0000-0001", "2.0.1")];
    expect(renderMarkdown(context(findings))).toContain("| 2.0.1 (patch, from a pre-release: may be incompatible) |");
    expect(renderMarkdown(context(findings, "zh"))).toContain("| 2.0.1（补丁，当前是预发布版本，可能不兼容） |");
    const json = JSON.parse(renderFindingsJson({}, findings, [])) as { findings: Array<{ upgrade: unknown }> };
    expect(json.findings[0]?.upgrade).toEqual({ to: "2.0.1", kind: "patch", possiblyBreaking: true, fromPrerelease: true });
  });
});

describe("hostile versions in the upgrade text", () => {
  const sca = (id: string, installed: string, fixed: string, ecosystem = "npm"): Finding => ({
    ...createFinding({
      ruleId: `sca-${id.toLowerCase()}`,
      title: `pkg@${installed}: Advisory ${id}`,
      category: "sca",
      severity: "high",
      confidence: "high",
      file: "package-lock.json",
      startLine: 3,
      evidence: `pkg@${installed}`,
      remediation: "Upgrade pkg.",
      provenance: { engine: "osv" },
      package: "pkg",
      ecosystem,
      installedVersion: installed,
      fixedVersion: fixed,
      advisoryId: id,
      dependencyScope: "runtime",
      dependencyPath: "npm direct dependency",
    }),
    id: `F-${id}`,
  });
  const context = (findings: Finding[], lang: "en" | "zh" = "en"): ReportContext => ({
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
    findings,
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

  it("escapes Markdown and HTML metacharacters and control characters in a fixed version", () => {
    const fixed = "2.0.0|<img src=x onerror=alert(1)>`[x](javascript:alert(1))\n## Injected\u202e";
    const findings = [sca("GHSA-1", "1.0.0", fixed)];
    for (const lang of ["en", "zh"] as const) {
      const markdown = renderMarkdown(context(findings, lang));
      const outsideSummary = markdown.split("\n").filter((line) => !line.startsWith("<summary>")).join("\n");
      expect(markdown).not.toContain("<img");
      expect(markdown).not.toContain("\u202e");
      expect(markdown).not.toMatch(/^## Injected/m);
      expect(outsideSummary).not.toContain("](javascript:");
      expect(markdown).toContain(lang === "en" ? "(size unknown" : "（升级幅度未知");
      const row = markdown.split("\n").find((line) => line.startsWith("| pkg | ")) ?? "";
      expect(row.replace(/\\\|/g, "").split("|").length - 2).toBe(9);
    }
    const html = renderHtml(context(findings));
    expect(html).not.toContain("<img");
    expect(html).not.toMatch(/href="(?!#)/);
    const json = JSON.parse(renderFindingsJson({}, findings, [])) as { findings: Array<{ upgrade: unknown }>; dependencyUpgrades: DependencyUpgrade[] };
    expect(json.findings[0]?.upgrade).toEqual({ to: fixed, kind: "unknown", possiblyBreaking: false });
    expect(json.dependencyUpgrades[0]?.recommended?.kind).toBe("unknown");
  });

  it("caps a very long version in the report and classifies it as unknown", () => {
    const fixed = `2.0.0-${"a".repeat(5000)}`;
    const findings = [sca("GHSA-1", "1.0.0", fixed)];
    const markdown = renderMarkdown(context(findings));
    const row = markdown.split("\n").find((line) => line.startsWith("| pkg | ")) ?? "";
    expect(row.length).toBeLessThan(600);
    expect(row).toContain("… (size unknown, at or above every known fix; no fix in the same major)");
    const json = JSON.parse(renderFindingsJson({}, findings, [])) as { findings: Array<{ upgrade: { kind: string } }> };
    expect(json.findings[0]?.upgrade.kind).toBe("unknown");
  });
});
