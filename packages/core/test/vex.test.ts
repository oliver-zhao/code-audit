import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { scanProject } from "../src/scan.js";
import { createFinding, type Finding } from "../src/finding.js";
import { summarizeRun } from "../src/report.js";
import { toolConfigHashes } from "../src/lineSnapshot.js";
import {
  OPENVEX_CONTEXT,
  VEX_LIMITS,
  applyVex,
  loadVexFiles,
  parsePurl,
  parseVexDocument,
  parseVers,
  repositoryVexFiles,
  versContains,
  type VexStatement,
} from "../src/vex.js";
import { buildScaFinding, summarizeAdvisoryGroup, type AdvisoryEntry } from "../src/sca.js";
import { mergeScaFindings } from "../src/external/merge.js";
import { cleanup, makeTempDir, writeFile } from "./helpers.js";
import { git } from "./historyRepo.js";

const SAMPLES = path.join(path.dirname(new URL(import.meta.url).pathname), "vex-samples");
const OPENVEX_SAMPLE = fs.readFileSync(path.join(SAMPLES, "openvex-project.json"), "utf8");
const CYCLONEDX_SAMPLE = fs.readFileSync(path.join(SAMPLES, "cyclonedx-vex.json"), "utf8");

const temp = makeTempDir("vex");
const outsideTemp = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-vex-"));
afterAll(() => {
  cleanup(temp);
  fs.rmSync(outsideTemp, { recursive: true, force: true });
});

function scaFinding(overrides: Partial<Finding> & { package: string; installedVersion: string; advisoryId: string }): Finding {
  return createFinding({
    ruleId: `sca-${overrides.advisoryId.toLowerCase()}`,
    title: `${overrides.package}@${overrides.installedVersion}`,
    category: "sca",
    severity: "high",
    confidence: "high",
    file: "package-lock.json",
    startLine: 1,
    evidence: `${overrides.package}@${overrides.installedVersion}`,
    remediation: "upgrade",
    ecosystem: "npm",
    aliases: [],
    provenance: { engine: "osv" },
    ...overrides,
  } as Parameters<typeof createFinding>[0]);
}

function openvex(statements: unknown[], extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    "@context": OPENVEX_CONTEXT,
    "@id": "https://example.invalid/vex/1",
    author: "Test",
    timestamp: "2026-11-01T00:00:00Z",
    version: 1,
    statements,
    ...extra,
  });
}

function parseOne(text: string, origin: "repository" | "operator" = "operator") {
  return parseVexDocument(text, { file: "x.json", origin });
}

describe("package URLs", () => {
  it("splits npm, scoped npm, Maven, Go and PyPI purls", () => {
    expect(parsePurl("pkg:npm/lodash@4.17.20")).toEqual({ type: "npm", ecosystem: "npm", name: "lodash", version: "4.17.20" });
    expect(parsePurl("pkg:npm/%40babel/core@7.0.0")).toMatchObject({ name: "@babel/core", version: "7.0.0" });
    expect(parsePurl("pkg:npm/@babel/core")).toMatchObject({ name: "@babel/core" });
    expect(parsePurl("pkg:npm/@babel/core")?.version).toBeUndefined();
    expect(parsePurl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")).toMatchObject({
      ecosystem: "Maven",
      name: "org.apache.logging.log4j:log4j-core",
      version: "2.14.1",
    });
    expect(parsePurl("pkg:golang/github.com/gin-gonic/gin@v1.6.0")).toMatchObject({
      ecosystem: "Go",
      name: "github.com/gin-gonic/gin",
      version: "v1.6.0",
    });
    expect(parsePurl("pkg:pypi/Django@3.2.0?repository_url=x#sub")).toMatchObject({ ecosystem: "PyPI", name: "Django", version: "3.2.0" });
    expect(parsePurl("pkg:cargo/time@0.1.0")).toMatchObject({ ecosystem: "crates.io" });
  });

  it("rejects what is not a purl", () => {
    for (const bad of ["npm/lodash", "pkg:", "pkg:npm", "pkg:npm/", "pkg:maven/onlyname@1", "pkg:npm/%E0%A4%A", "pkg:npm/../x", `pkg:npm/${"a".repeat(5000)}`]) {
      expect(parsePurl(bad)).toBeUndefined();
    }
  });
});

describe("vers ranges", () => {
  it("parses and evaluates ranges", () => {
    expect(parseVers("vers:npm/*")).toEqual({ scheme: "npm", any: true, constraints: [] });
    expect(parseVers("npm/>=1")).toBeUndefined();
    expect(parseVers("vers:npm/>=1.0.0||<2")).toBeUndefined();
    const range = "vers:npm/>=1.0.0|<2.0.0";
    expect(versContains(range, "1.5.0", "npm")).toBe(true);
    expect(versContains(range, "1.0.0", "npm")).toBe(true);
    expect(versContains(range, "2.0.0", "npm")).toBe(false);
    expect(versContains(range, "0.9.9", "npm")).toBe(false);
    expect(versContains("vers:npm/<1.0.0", "0.1.0", "npm")).toBe(true);
    expect(versContains("vers:npm/>=3.0.0", "3.1.0", "npm")).toBe(true);
    expect(versContains("vers:npm/1.2.3|2.0.0", "2.0.0", "npm")).toBe(true);
    expect(versContains("vers:npm/1.2.3|2.0.0", "2.0.1", "npm")).toBe(false);
    expect(versContains("vers:npm/>=1.0.0|!=1.5.0|<2.0.0", "1.5.0", "npm")).toBe(false);
    // Two intervals with a gap between them.
    const gaps = "vers:npm/>=1.0.0|<1.2.0|>=2.0.0|<2.1.0";
    expect(versContains(gaps, "1.5.0", "npm")).toBe(false);
    expect(versContains(gaps, "2.0.5", "npm")).toBe(true);
    // PEP 440 order for PyPI.
    expect(versContains("vers:pypi/>=1.0|<2.0", "1.10", "PyPI")).toBe(true);
    expect(versContains("vers:pypi/<2.0", "2.0rc1", "PyPI")).toBe(true);
  });
});

describe("OpenVEX v0.2.0 documents", () => {
  it("reads the sample and skips the invalid not_affected statement", () => {
    const parsed = parseOne(OPENVEX_SAMPLE);
    expect(parsed.summary).toMatchObject({ format: "openvex", statements: 4, invalid: 1 });
    expect(parsed.warnings.some((w) => /statements\[4\].*not_affected needs a justification or an impact_statement/.test(w))).toBe(true);
    const first = parsed.statements[0] as VexStatement;
    expect(first.status).toBe("not_affected");
    expect(first.justification).toBe("vulnerable_code_not_in_execute_path");
    expect(first.products.map((p) => `${p.purl.name}@${p.version ?? ""}`)).toContain("lodash@4.17.20");
    expect(first.timestamp).toBe("2026-11-01T10:00:00.000Z");
    // Aliases written in the VEX file are not used for matching.
    expect(parsed.statements[1]?.ids).toEqual(["GHSA-XVCH-5GV4-984H"]);
  });

  it("refuses documents of another version or without required fields", () => {
    expect(() => parseOne(OPENVEX_SAMPLE.replace("v0.2.0", "v0.0.1"))).toThrow(/not supported/);
    expect(() => parseOne(JSON.stringify({ "@context": OPENVEX_CONTEXT, statements: [] }))).toThrow(/@id is missing.*author.*timestamp.*version/);
    expect(() => parseOne("{ not json")).toThrow(/not valid JSON/);
    expect(() => parseOne(JSON.stringify({ hello: 1 }))).toThrow(/neither OpenVEX/);
  });

  it("checks each statement strictly", () => {
    const base = { vulnerability: { name: "CVE-1" }, products: [{ "@id": "pkg:npm/a@1.0.0" }], status: "not_affected", justification: "component_not_present" };
    const cases: Array<[unknown, RegExp]> = [
      [{ ...base, vulnerability: "CVE-1" }, /vulnerability must be an object/],
      [{ ...base, vulnerability: {} }, /vulnerability.name is missing/],
      [{ ...base, status: "maybe" }, /status must be/],
      [{ ...base, justification: "trust_me" }, /justification is not an OpenVEX justification/],
      [{ ...base, products: [] }, /products must name at least one product/],
      [{ ...base, products: ["pkg:npm/a"] }, /a product is not an object/],
      [{ ...base, status: "affected", justification: undefined }, /affected needs an action_statement/],
      [{ ...base, timestamp: "yesterday" }, /timestamp is not an ISO 8601/],
      [{ ...base, impact_statement: 5 }, /must be strings/],
      [{ ...base, vulnerability: { name: "CVE-1", aliases: "CVE-2" } }, /aliases must be a list/],
    ];
    for (const [statement, pattern] of cases) {
      const parsed = parseOne(openvex([statement]));
      expect(parsed.statements).toHaveLength(0);
      expect(parsed.warnings.join("\n")).toMatch(pattern);
    }
    // impact_statement alone is enough for not_affected.
    const ok = parseOne(openvex([{ ...base, justification: undefined, impact_statement: "not used" }]));
    expect(ok.statements).toHaveLength(1);
  });

  it("caps products, text and warnings", () => {
    const many = Array.from({ length: VEX_LIMITS.maxProductsPerStatement + 1 }, (_, i) => ({ "@id": `pkg:npm/p${i}@1.0.0` }));
    const parsed = parseOne(
      openvex([{ vulnerability: { name: "CVE-1" }, products: many, status: "not_affected", justification: "component_not_present" }]),
    );
    expect(parsed.statements).toHaveLength(0);
    const longText = `${"word ".repeat(1000)}\nsecond line\u202e`;
    const text = parseOne(
      openvex([{ vulnerability: { name: "CVE-1" }, products: [{ "@id": "pkg:npm/a" }], status: "not_affected", impact_statement: longText }]),
    );
    const impact = text.statements[0]?.impact ?? "";
    expect(impact.length).toBeLessThanOrEqual(VEX_LIMITS.maxTextChars + 1);
    expect(impact).not.toMatch(/[\n\u202e]/);
    const invalid = Array.from({ length: 30 }, () => ({ status: "x" }));
    const noisy = parseOne(openvex(invalid));
    expect(noisy.warnings.length).toBeLessThanOrEqual(6);
    expect(noisy.warnings.join("\n")).toMatch(/30 statements in all are invalid/);
  });
});

describe("CycloneDX VEX documents", () => {
  it("reads the sample: bom-refs, nested components and BOM-Links", () => {
    const parsed = parseOne(CYCLONEDX_SAMPLE);
    expect(parsed.summary).toMatchObject({ format: "cyclonedx", statements: 2, invalid: 1 });
    expect(parsed.warnings.join("\n")).toMatch(/vulnerabilities\[2\].*false_positive needs analysis.justification or analysis.detail/);
    const semver = parsed.statements[0] as VexStatement;
    expect(semver.status).toBe("not_affected");
    expect(semver.ids).toEqual(["CVE-2022-25883"]);
    expect(semver.products[0]).toMatchObject({ range: "vers:npm/>=5.0.0|<5.7.2", versionStatus: "affected" });
    const qs = parsed.statements[1] as VexStatement;
    expect(qs.status).toBe("affected");
    expect(qs.products[0]?.purl.name).toBe("qs");
    expect(qs.timestamp).toBe("2026-10-15T08:30:00.000Z");
  });

  it("maps every analysis state and validates entries", () => {
    const doc = (analysis: Record<string, unknown>, affects: unknown = [{ ref: "a" }]) =>
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.5",
        components: [{ "bom-ref": "a", purl: "pkg:npm/a@1.0.0" }, { "bom-ref": "a-any", purl: "pkg:npm/a" }],
        vulnerabilities: [{ id: "CVE-1", analysis, affects }],
      });
    const status = (state: string) => parseOne(doc({ state, detail: "why" })).statements[0]?.status;
    expect(status("not_affected")).toBe("not_affected");
    expect(status("false_positive")).toBe("not_affected");
    expect(status("exploitable")).toBe("affected");
    expect(status("in_triage")).toBe("under_investigation");
    expect(status("resolved")).toBe("fixed");
    expect(status("resolved_with_pedigree")).toBe("fixed");
    expect(parseOne(doc({ state: "unknown" })).warnings.join()).toMatch(/analysis.state/);
    expect(parseOne(doc({ state: "not_affected", justification: "because" })).warnings.join()).toMatch(/not a CycloneDX justification/);
    expect(parseOne(doc({ state: "in_triage" }, [{ ref: "pkg:npm/a", versions: [{ version: "1", range: "vers:npm/*" }] }].map((a) => ({ ...a, ref: "a-any" })))).warnings.join()).toMatch(/exactly one of version and range/);
    expect(parseOne(doc({ state: "in_triage" }, [{ ref: "a-any", versions: [{ range: ">=1" }] }])).warnings.join()).toMatch(/not a vers: range/);
    expect(parseOne(doc({ state: "in_triage" }, [{ ref: "unknown-ref" }])).warnings.join()).toMatch(/no affects ref resolves/);
    expect(() => parseOne(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.3", vulnerabilities: [] }))).toThrow(/specVersion/);
    // A BOM without any analysis is not a VEX.
    const plain = parseOne(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", vulnerabilities: [{ id: "CVE-1", affects: [{ ref: "x" }] }] }));
    expect(plain.statements).toHaveLength(0);
    expect(plain.warnings.join()).toMatch(/without an analysis/);
  });
});

describe("applying statements", () => {
  const lodash = scaFinding({ package: "lodash", installedVersion: "4.17.20", advisoryId: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"] });
  const statementsOf = (text: string): VexStatement[] => parseOne(text).statements;
  const notAffected = (purl: string, extra: Record<string, unknown> = {}) => ({
    vulnerability: { name: "CVE-2021-23337" },
    products: [{ "@id": purl }],
    status: "not_affected",
    justification: "vulnerable_code_not_present",
    ...extra,
  });

  it("suppresses by alias and exact version, and records why and where", () => {
    const result = applyVex([lodash], statementsOf(openvex([notAffected("pkg:npm/lodash@4.17.20")])));
    const finding = result.findings[0] as Finding;
    expect(finding.status).toBe("suppressed");
    expect(finding.suppression?.source).toBe("vex");
    expect(finding.suppression?.reason).toMatch(/vulnerable_code_not_present.*x\.json statements\[0\]/);
    expect(finding.vex).toMatchObject({ status: "not_affected", origin: "operator", statement: "statements[0]", suppressed: true });
    expect(result.suppressed).toBe(1);
  });

  it("does not match another version, package, ecosystem or vulnerability", () => {
    for (const statement of [
      notAffected("pkg:npm/lodash@4.17.21"),
      notAffected("pkg:npm/lodash-es@4.17.20"),
      notAffected("pkg:pypi/lodash@4.17.20"),
      { ...notAffected("pkg:npm/lodash"), vulnerability: { name: "CVE-2020-8203" } },
    ]) {
      const result = applyVex([lodash], statementsOf(openvex([statement])));
      expect(result.findings[0]?.status).not.toBe("suppressed");
      expect(result.findings[0]?.vex).toBeUndefined();
    }
    // Without a version (or an empty one) not_affected applies to no version...
    for (const purl of ["pkg:npm/lodash", "pkg:npm/lodash@"]) {
      const parsed = parseOne(openvex([notAffected(purl)]));
      expect(parsed.warnings.join()).toMatch(/without a version or version_range; they suppress nothing/);
      expect(applyVex([lodash], parsed.statements).findings[0]?.status).not.toBe("suppressed");
    }
    // ...unless an explicit version_range covers the installed version, in the package's own scheme.
    const ranged = (range: string) => ({ ...notAffected("pkg:npm/lodash"), products: [{ "@id": "pkg:npm/lodash", version_range: range }] });
    expect(applyVex([lodash], statementsOf(openvex([ranged("vers:npm/>=4.0.0|<5.0.0")]))).findings[0]?.status).toBe("suppressed");
    expect(applyVex([lodash], statementsOf(openvex([ranged("vers:npm/>=5.0.0")]))).findings[0]?.status).not.toBe("suppressed");
    const wrongScheme = parseOne(openvex([ranged("vers:pypi/*")]));
    expect(wrongScheme.statements).toHaveLength(0);
    expect(versContains("vers:pypi/*", "4.17.20", "npm")).toBe(false);
  });

  it("leaves non-dependency and already suppressed findings alone", () => {
    const sast = { ...lodash, category: "sast" as const };
    const already = { ...lodash, status: "suppressed" as const, suppression: { source: "inline" as const, reason: "x" } };
    const result = applyVex([sast, already], statementsOf(openvex([notAffected("pkg:npm/lodash@4.17.20")])));
    expect(result.findings[0]?.vex).toBeUndefined();
    expect(result.findings[1]?.suppression?.source).toBe("inline");
  });

  it("fixed: suppresses only when the installed version is named, warns otherwise", () => {
    const fixed = (purl: string) => ({ vulnerability: { name: "CVE-2021-23337" }, products: [{ "@id": purl }], status: "fixed" });
    expect(applyVex([lodash], statementsOf(openvex([fixed("pkg:npm/lodash@4.17.20")]))).findings[0]?.status).toBe("suppressed");
    for (const purl of ["pkg:npm/lodash@4.17.21", "pkg:npm/lodash"]) {
      const result = applyVex([lodash], statementsOf(openvex([fixed(purl)])));
      expect(result.findings[0]?.status).not.toBe("suppressed");
      expect(result.findings[0]?.vex?.status).toBe("fixed");
      expect(result.warnings.join()).toMatch(/VEX says fixed but installed version is affected: lodash@4.17.20/);
    }
    // CycloneDX: a resolved analysis with the installed version listed as unaffected.
    const cdx = (status: string) =>
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [{ "bom-ref": "lodash", purl: "pkg:npm/lodash" }],
        vulnerabilities: [
          { id: "CVE-2021-23337", analysis: { state: "resolved" }, affects: [{ ref: "lodash", versions: [{ version: "4.17.20", status }] }] },
        ],
      });
    expect(applyVex([lodash], statementsOf(cdx("unaffected"))).findings[0]?.status).toBe("suppressed");
    expect(applyVex([lodash], statementsOf(cdx("affected"))).findings[0]?.status).not.toBe("suppressed");
  });

  it("affected and under_investigation keep the finding active and annotated", () => {
    for (const [status, extra] of [["affected", { action_statement: "upgrade" }], ["under_investigation", {}]] as const) {
      const result = applyVex([lodash], statementsOf(openvex([{ vulnerability: { name: "CVE-2021-23337" }, products: [{ "@id": "pkg:npm/lodash" }], status, ...extra }])));
      expect(result.findings[0]?.status).not.toBe("suppressed");
      expect(result.findings[0]?.vex).toMatchObject({ status, suppressed: false });
    }
  });

  it("the newest statement decides; on a tie the most cautious one wins", () => {
    const st = (status: string, timestamp: string, extra: Record<string, unknown> = {}) => ({
      vulnerability: { name: "CVE-2021-23337" },
      products: [{ "@id": "pkg:npm/lodash@4.17.20" }],
      status,
      timestamp,
      ...extra,
    });
    const later = applyVex(
      [lodash],
      statementsOf(openvex([st("under_investigation", "2026-01-01T00:00:00Z"), st("not_affected", "2026-02-01T00:00:00Z", { justification: "component_not_present" })])),
    );
    expect(later.findings[0]?.status).toBe("suppressed");
    const tie = applyVex(
      [lodash],
      statementsOf(openvex([st("not_affected", "2026-02-01T00:00:00Z", { justification: "component_not_present" }), st("affected", "2026-02-01T00:00:00Z", { action_statement: "upgrade" })])),
    );
    expect(tie.findings[0]?.status).not.toBe("suppressed");
    expect(tie.warnings.join()).toMatch(/conflicting statements/);
  });

  it("redacts secrets quoted in a statement", () => {
    const token = `ghp_${"Ab1Cd2Ef3Gh4".repeat(3)}`;
    const result = applyVex(
      [lodash],
      statementsOf(openvex([{ ...notAffected("pkg:npm/lodash@4.17.20"), impact_statement: `token=${token} is only in tests` }])),
    );
    expect(JSON.stringify(result.findings)).not.toContain(token);
  });
});

describe("loading VEX files", () => {
  it("reports unreadable, oversized and linked files without throwing", () => {
    const dir = path.join(temp, "load");
    fs.mkdirSync(dir, { recursive: true });
    const big = path.join(dir, "big.json");
    fs.writeFileSync(big, " ".repeat(VEX_LIMITS.maxFileBytes + 1));
    const good = path.join(dir, "good.json");
    fs.writeFileSync(good, OPENVEX_SAMPLE);
    const link = path.join(dir, "link.json");
    fs.symlinkSync(good, link);
    const loaded = loadVexFiles([
      { abs: path.join(dir, "missing.json"), display: "missing.json", origin: "operator" },
      { abs: big, display: "big.json", origin: "operator" },
      { abs: link, display: "link.json", origin: "operator" },
      { abs: good, display: "good.json", origin: "operator" },
    ], { now: new Date("2026-11-29T00:00:00Z") });
    expect(loaded.statements).toHaveLength(4);
    expect(loaded.files.filter((file) => file.error)).toHaveLength(3);
    expect(loaded.warnings.join("\n")).toMatch(/missing\.json was not read/);
    expect(loaded.warnings.join("\n")).toMatch(/big\.json was not read: .*limit/);
    expect(loaded.warnings.join("\n")).toMatch(/link\.json was not read: .*symbolic link/);
  });

  it("warns about stale statements and keeps them", () => {
    const dir = path.join(temp, "stale");
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, "old.json");
    fs.writeFileSync(file, OPENVEX_SAMPLE);
    const loaded = loadVexFiles([{ abs: file, display: "old.json", origin: "operator" }], { now: new Date("2029-01-01T00:00:00Z"), maxAgeDays: 30 });
    expect(loaded.statements).toHaveLength(4);
    expect(loaded.files[0]?.stale).toBe(4);
    expect(loaded.warnings.join()).toMatch(/4 statement\(s\) are older than 30 days/);
    const off = loadVexFiles([{ abs: file, display: "old.json", origin: "operator" }], { now: new Date("2029-01-01T00:00:00Z"), maxAgeDays: 0 });
    expect(off.warnings.join()).not.toMatch(/older than/);
  });

  it("limits the number of files", () => {
    const dir = path.join(temp, "many");
    fs.mkdirSync(path.join(dir, ".vex"), { recursive: true });
    for (let i = 0; i < VEX_LIMITS.maxFiles + 3; i += 1) {
      fs.writeFileSync(path.join(dir, ".vex", `f${String(i).padStart(3, "0")}.json`), openvex([]));
    }
    fs.writeFileSync(path.join(dir, ".vex", "notes.txt"), "x");
    const files = repositoryVexFiles(dir);
    expect(files.length).toBe(VEX_LIMITS.maxFiles + 1);
    const loaded = loadVexFiles(
      files.map((rel) => ({ abs: path.join(dir, rel), display: rel, origin: "repository" as const })),
      { root: dir },
    );
    expect(loaded.files).toHaveLength(VEX_LIMITS.maxFiles);
    expect(loaded.warnings.join()).toMatch(/more than 64 VEX files/);
  });
});

// ---------------------------------------------------------------------------
// A whole scan with recorded OSV answers.

const OSV: Record<string, { id: string; aliases: string[] }> = {
  lodash: { id: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"] },
  minimist: { id: "GHSA-xvch-5gv4-984h", aliases: ["CVE-2021-44906"] },
  ms: { id: "GHSA-w9mr-4mfr-499f", aliases: ["CVE-2017-20162"] },
  qs: { id: "GHSA-hrpp-h998-j3pp", aliases: ["CVE-2022-24999"] },
  semver: { id: "GHSA-c2qf-rxjj-qqgw", aliases: ["CVE-2022-25883"] },
};
const VERSIONS: Record<string, string> = { lodash: "4.17.20", minimist: "1.2.5", ms: "2.0.0", qs: "6.5.2", semver: "5.7.1" };

const http = {
  async postJson(_url: string, body: unknown) {
    const queries = (body as { queries: Array<{ package: { name: string } }> }).queries;
    return { results: queries.map((query) => ({ vulns: OSV[query.package.name] ? [{ id: OSV[query.package.name]?.id }] : [] })) };
  },
  async getJson(url: string) {
    const id = decodeURIComponent(url.slice(url.lastIndexOf("/") + 1));
    const entry = Object.entries(OSV).find(([, value]) => value.id === id);
    if (!entry) throw new Error("unknown");
    return {
      id,
      aliases: entry[1].aliases,
      summary: `advisory for ${entry[0]}`,
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" }],
      affected: [{ package: { name: entry[0], ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "99.0.0" }] }] }],
    };
  },
};

function makeProject(name: string, options: { repoVex?: boolean } = {}): string {
  const root = path.join(temp, name);
  const packages: Record<string, unknown> = { "": { name: "demo-app", version: "1.0.0", dependencies: Object.fromEntries(Object.entries(VERSIONS)) } };
  for (const [pkg, version] of Object.entries(VERSIONS)) packages[`node_modules/${pkg}`] = { version };
  writeFile(root, "package.json", JSON.stringify({ name: "demo-app", version: "1.0.0", dependencies: VERSIONS }, null, 2));
  writeFile(root, "package-lock.json", JSON.stringify({ name: "demo-app", lockfileVersion: 3, packages }, null, 2));
  if (options.repoVex !== false) writeFile(root, ".vex/project.json", OPENVEX_SAMPLE);
  return root;
}

const NOW = () => new Date("2026-11-29T12:00:00Z");

describe("VEX in a scan", () => {
  it("applies repository and --vex documents, lists suppressed findings and keeps the exit code honest", async () => {
    const root = makeProject("scan-main");
    writeFile(root, "security/app.cdx.json", CYCLONEDX_SAMPLE);
    const result = await scanProject({
      root,
      out: path.join(temp, "out-main"),
      engines: ["builtin"],
      formats: ["md", "json", "sarif"],
      http,
      now: NOW,
      vex: ["security/app.cdx.json"],
    });
    const byPackage = new Map(result.findings.filter((f) => f.category === "sca").map((f) => [f.package, f]));
    expect(byPackage.size).toBe(5);
    expect(byPackage.get("lodash")).toMatchObject({ status: "suppressed", suppression: { source: "vex" }, vex: { origin: "repository", file: ".vex/project.json" } });
    expect(byPackage.get("ms")?.status).toBe("suppressed");
    // The OpenVEX statement for semver is invalid; the CycloneDX one applies (range).
    expect(byPackage.get("semver")).toMatchObject({ status: "suppressed", vex: { format: "cyclonedx", file: "security/app.cdx.json" } });
    expect(byPackage.get("minimist")).toMatchObject({ vex: { status: "under_investigation", suppressed: false } });
    expect(byPackage.get("minimist")?.status).not.toBe("suppressed");
    // qs: OpenVEX `fixed` in another version (newer) wins over CycloneDX `exploitable`.
    expect(byPackage.get("qs")?.vex?.status).toBe("fixed");
    expect(byPackage.get("qs")?.status).not.toBe("suppressed");
    expect(result.warnings.join("\n")).toMatch(/VEX says fixed but installed version is affected: qs@6\.5\.2/);
    expect(result.warnings.join("\n")).toMatch(/statements\[4\]: not_affected needs a justification/);

    expect(result.summary.suppressed.vex).toBe(3);
    expect(result.summary.suppressed.ignoreFile).toBe(0);
    expect(result.summary.reductions.vex).toMatchObject({ suppressed: 3, fromRepository: 3 });
    // minimist and qs still count (high severity).
    expect(result.summary.exitCode.counting).toBe(2);
    expect(result.coverage.vex).toMatchObject({ statements: 6, suppressed: 3, underInvestigation: 1, repositoryFilesRead: true });

    const md = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    expect(md).toMatch(/VEX statements 3/);
    expect(md).toMatch(/VEX documents from the audited repository suppressed 3 dependency finding/);
    expect(md).toMatch(/VEX: under_investigation 1/);
    expect(md).toMatch(/\| VEX \(\.vex\/project\.json\) \|/);
    const sarif = JSON.parse(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8")) as {
      runs: Array<{ results: Array<{ ruleId: string; suppressions: Array<{ kind: string; justification: string }> }> }>;
    };
    const lodashResult = sarif.runs[0]?.results.find((r) => r.ruleId === "sca-ghsa-35jh-r3h4-6jhm");
    expect(lodashResult?.suppressions[0]).toMatchObject({ kind: "external" });
    expect(lodashResult?.suppressions[0]?.justification).toMatch(/VEX not_affected — vulnerable_code_not_in_execute_path/);

    const run = JSON.parse(fs.readFileSync(path.join(result.runDir, "run.json"), "utf8")) as {
      args: { vex: Array<{ file: string }> };
      toolConfig: Record<string, string | null>;
      repositoryControls: { vexFromRepository?: boolean };
    };
    expect(run.args.vex.map((entry) => entry.file)).toEqual(["security/app.cdx.json", ".vex/project.json"]);
    expect(run.toolConfig[".vex/project.json"]).toMatch(/^[a-f0-9]{64}$/);
    expect(run.toolConfig["security/app.cdx.json"]).toMatch(/^[a-f0-9]{64}$/);
    expect(run.repositoryControls.vexFromRepository).toBe(true);

    // The summary is recomputed the same from the stored findings.
    const again = summarizeRun(result.run, result.findings, result.hotspots);
    expect(again.suppressed.vex).toBe(3);
  });

  it("--untrusted reads no repository VEX; --no-repo-vex neither", async () => {
    const root = makeProject("scan-untrusted");
    const untrusted = await scanProject({ root, out: path.join(temp, "out-untrusted"), engines: ["builtin"], formats: ["json"], http, now: NOW, untrusted: true });
    expect(untrusted.findings.filter((f) => f.status === "suppressed")).toHaveLength(0);
    expect(untrusted.findings.some((f) => f.vex)).toBe(false);
    expect(untrusted.warnings.join("\n")).toMatch(/--untrusted: 1 VEX file\(s\) of the audited repository \(\.vex\/project\.json\) were not read/);
    expect(untrusted.coverage.vex?.repositoryFilesRead).toBe(false);

    const skipped = await scanProject({ root, out: path.join(temp, "out-norepo"), engines: ["builtin"], formats: ["json"], http, now: NOW, noRepoVex: true });
    expect(skipped.findings.some((f) => f.vex)).toBe(false);
    expect(skipped.coverage.vex).toBeUndefined();
  });

  it("--untrusted applies a --vex file outside the repository and refuses one inside", async () => {
    const root = makeProject("scan-operator", { repoVex: false });
    // Its own repository: the boundary of the audited repository is known.
    git(["init", "-q"], root);
    const outside = path.join(outsideTemp, "operator.json");
    fs.writeFileSync(outside, OPENVEX_SAMPLE);
    writeFile(root, "inside.json", OPENVEX_SAMPLE);
    const result = await scanProject({
      root,
      out: path.join(temp, "out-operator"),
      engines: ["builtin"],
      formats: ["md"],
      http,
      now: NOW,
      untrusted: true,
      vex: [outside, path.join(root, "inside.json")],
    });
    const lodash = result.findings.find((f) => f.package === "lodash");
    expect(lodash).toMatchObject({ status: "suppressed", vex: { origin: "operator" } });
    expect(result.warnings.join("\n")).toMatch(/--vex is not applied with --untrusted: .*inside\.json/);
    expect(result.warnings.join("\n")).toMatch(/applied the VEX file given with --vex/);
    // Operator files are not a repository reduction.
    expect(result.summary.reductions.vex?.fromRepository).toBe(0);
    const md = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    expect(md).not.toMatch(/VEX documents from the audited repository/);
    expect((result.run.args as { operatorVex?: string[] }).operatorVex).toEqual([outside]);
  });

  it("fails before writing a run when a --vex file is missing", async () => {
    const root = makeProject("scan-missing", { repoVex: false });
    await expect(
      scanProject({ root, out: path.join(temp, "out-missing"), engines: ["builtin"], formats: ["json"], http, offline: true, vex: ["nope.json"] }),
    ).rejects.toThrow(/--vex file not found/);
  });

  it("records .vex files in the tool configuration, so verify-fix notices a change", () => {
    const root = makeProject("toolconfig");
    const before = toolConfigHashes(root);
    expect(before[".vex/project.json"]).toMatch(/^[a-f0-9]{64}$/);
    expect(before["vex.json"]).toBeNull();
    writeFile(root, "vex.json", openvex([]));
    writeFile(root, ".vex/second.json", openvex([]));
    const after = toolConfigHashes(root);
    expect(after["vex.json"]).toMatch(/^[a-f0-9]{64}$/);
    expect(after[".vex/second.json"]).toMatch(/^[a-f0-9]{64}$/);
  });
});

describe("CLI flags", () => {
  it("accepts --vex, --no-repo-vex and --vex-max-age and rejects a bad age", async () => {
    const { spawnSync } = await import("node:child_process");
    const { CLI } = await import("./helpers.js");
    const root = makeProject("cli", { repoVex: false });
    const vexFile = path.join(temp, "cli-operator.json");
    fs.writeFileSync(vexFile, OPENVEX_SAMPLE);
    const out = path.join(temp, "out-cli");
    const ok = spawnSync(
      process.execPath,
      [CLI, "scan", root, "--offline", "--no-external", "--format", "json", "--out", out, "--vex", vexFile, "--no-repo-vex", "--vex-max-age", "0"],
      { encoding: "utf8" },
    );
    expect(ok.status, ok.stderr).toBe(0);
    const runDir = fs.readdirSync(out).filter((name) => /^\d{8}T/.test(name)).map((name) => path.join(out, name))[0] as string;
    const run = JSON.parse(fs.readFileSync(path.join(runDir, "run.json"), "utf8")) as { args: { vex: Array<{ file: string; origin: string }>; noRepoVex: boolean } };
    expect(run.args.vex).toEqual([{ file: vexFile, origin: "operator" }]);
    expect(run.args.noRepoVex).toBe(true);
    const coverage = JSON.parse(fs.readFileSync(path.join(runDir, "coverage.json"), "utf8")) as { vex: { statements: number; maxAgeDays: number } };
    expect(coverage.vex).toMatchObject({ statements: 4, maxAgeDays: 0 });
    const bad = spawnSync(process.execPath, [CLI, "scan", root, "--offline", "--vex-max-age", "ten"], { encoding: "utf8" });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toMatch(/--vex-max-age/);
  }, 60_000);
});

// ---------------------------------------------------------------------------
// Review findings (F13 review: M1, M2, L1-L9).

describe("review fixes", () => {
  const statementsOf = (text: string, origin: "repository" | "operator" = "repository", now?: Date) =>
    parseVexDocument(text, { file: `${origin}.json`, origin }, now ? { now } : {});
  const na = (name: string, purl: string, extra: Record<string, unknown> = {}) => ({
    vulnerability: { name },
    products: [{ "@id": purl }],
    status: "not_affected",
    justification: "component_not_present",
    ...extra,
  });
  // A finding grouping three OSV records: two CVEs and a record naming both.
  const grouped = scaFinding({
    package: "lodash",
    installedVersion: "4.17.20",
    advisoryId: "GHSA-aaaa-aaaa-aaaa",
    aliases: ["GHSA-bbbb-bbbb-bbbb", "OSV-2020-1", "CVE-2020-0001", "CVE-2020-0002"],
    advisoryMembers: [
      { id: "GHSA-aaaa-aaaa-aaaa", aliases: ["CVE-2020-0001"] },
      { id: "GHSA-bbbb-bbbb-bbbb", aliases: ["CVE-2020-0002"] },
      { id: "OSV-2020-1", aliases: ["CVE-2020-0001", "CVE-2020-0002"] },
    ],
  });

  it("M1: a statement for one CVE does not suppress a group that holds another", () => {
    const partial = applyVex([grouped], statementsOf(openvex([na("CVE-2020-0001", "pkg:npm/lodash@4.17.20")])).statements);
    const finding = partial.findings[0] as Finding;
    expect(finding.status).not.toBe("suppressed");
    expect(finding.vex).toMatchObject({ suppressed: false, coveredIds: ["CVE-2020-0001"], uncoveredIds: ["CVE-2020-0002"] });
    expect(partial.warnings.join()).toMatch(/VEX covers CVE-2020-0001 but not CVE-2020-0002 for lodash@4\.17\.20/);
    const full = applyVex(
      [grouped],
      statementsOf(openvex([na("CVE-2020-0001", "pkg:npm/lodash@4.17.20"), na("CVE-2020-0002", "pkg:npm/lodash@4.17.20")])).statements,
    );
    expect(full.findings[0]?.status).toBe("suppressed");
    expect(full.findings[0]?.suppression?.reason).toMatch(/covers CVE-2020-0001, CVE-2020-0002/);
    // One record whose OSV aliases list two CVEs needs both.
    const twoCves = scaFinding({
      package: "lodash",
      installedVersion: "4.17.20",
      advisoryId: "GHSA-dddd-dddd-dddd",
      aliases: ["CVE-2020-0001", "CVE-2020-0002"],
      advisoryMembers: [{ id: "GHSA-dddd-dddd-dddd", aliases: ["CVE-2020-0001", "CVE-2020-0002"] }],
    });
    expect(applyVex([twoCves], statementsOf(openvex([na("CVE-2020-0001", "pkg:npm/lodash@4.17.20")])).statements).findings[0]?.status).not.toBe("suppressed");
    // Naming the record itself covers it.
    expect(applyVex([twoCves], statementsOf(openvex([na("GHSA-dddd-dddd-dddd", "pkg:npm/lodash@4.17.20")])).statements).findings[0]?.status).toBe("suppressed");
    // A record without group data: every CVE among its aliases must be covered.
    const old = { ...twoCves };
    delete (old as { advisoryMembers?: unknown }).advisoryMembers;
    expect(applyVex([old], statementsOf(openvex([na("CVE-2020-0001", "pkg:npm/lodash@4.17.20")])).statements).findings[0]?.status).not.toBe("suppressed");
  });

  it("L1: aliases written in the VEX file do not widen the match", () => {
    const finding = scaFinding({ package: "a", installedVersion: "1.0.0", advisoryId: "GHSA-real-real-real" });
    const parsed = statementsOf(openvex([{ ...na("CVE-0000-0000", "pkg:npm/a@1.0.0"), vulnerability: { name: "CVE-0000-0000", aliases: ["GHSA-real-real-real"] } }]));
    expect(applyVex([finding], parsed.statements).findings[0]?.status).not.toBe("suppressed");
  });

  it("M2: an operator statement is not overridden by a newer (or future) repository one", () => {
    const now = new Date("2026-11-29T12:00:00Z");
    const minimist = scaFinding({ package: "minimist", installedVersion: "1.2.5", advisoryId: "GHSA-cccc-cccc-cccc", aliases: ["CVE-2020-0003"] });
    const repo = statementsOf(openvex([na("CVE-2020-0003", "pkg:npm/minimist@1.2.5", { timestamp: "2999-01-01T00:00:00Z" })]), "repository", now);
    expect(repo.statements[0]).toMatchObject({ future: true });
    expect(repo.statements[0]?.timestamp).toBeUndefined();
    expect(repo.warnings.join()).toMatch(/1 statement\(s\) are dated in the future/);
    const operator = statementsOf(
      openvex([{ vulnerability: { name: "CVE-2020-0003" }, products: [{ "@id": "pkg:npm/minimist@1.2.5" }], status: "affected", action_statement: "upgrade", timestamp: "2026-11-20T00:00:00Z" }]),
      "operator",
      now,
    );
    const result = applyVex([minimist], [...repo.statements, ...operator.statements]);
    expect(result.findings[0]?.status).not.toBe("suppressed");
    expect(result.findings[0]?.vex).toMatchObject({ status: "affected", origin: "operator" });
    expect(result.warnings.join()).toMatch(/conflicting statements .*the more cautious one, affected/);
    // Also with a dated (past) repository statement newer than the operator's.
    const newer = statementsOf(openvex([na("CVE-2020-0003", "pkg:npm/minimist@1.2.5", { timestamp: "2026-11-28T00:00:00Z" })]), "repository", now);
    expect(applyVex([minimist], [...newer.statements, ...operator.statements]).findings[0]?.status).not.toBe("suppressed");
    // The operator's not_affected and the repository's not_affected agree.
    const operatorNa = statementsOf(openvex([na("CVE-2020-0003", "pkg:npm/minimist@1.2.5")]), "operator", now);
    expect(applyVex([minimist], [...newer.statements, ...operatorNa.statements]).findings[0]?.vex?.origin).toBe("operator");
    // A document timestamp in the future is dropped as well (L8).
    const docFuture = statementsOf(openvex([na("CVE-1", "pkg:npm/a@1.0.0")], { timestamp: "2999-01-01T00:00:00Z" }), "repository", now);
    expect(docFuture.statements[0]?.future).toBe(true);
    expect(docFuture.summary.future).toBe(1);
  });

  it("L3: versions are compared exactly", () => {
    const at = (version: string, installed: string, ecosystem = "npm") =>
      applyVex(
        [scaFinding({ package: "a", installedVersion: installed, advisoryId: "CVE-1", ecosystem })],
        statementsOf(openvex([na("CVE-1", `pkg:${ecosystem === "PyPI" ? "pypi" : ecosystem === "Go" ? "golang" : "npm"}/a@${version}`)])).statements,
      ).findings[0]?.status;
    expect(at("1-0-0", "1.0.0")).not.toBe("suppressed");
    expect(at("1.0.0+evil", "1.0.0-rc.1")).not.toBe("suppressed");
    expect(at("1.0.0.0", "1.0.0")).not.toBe("suppressed");
    expect(at("1.0.0", "1.0.0")).toBe("suppressed");
    expect(at("1.0", "1.0.0", "PyPI")).toBe("suppressed");
    expect(at("v1.2.0", "v1.2.0", "Go")).toBe("suppressed");
    expect(versContains("vers:npm/=...", "1.0.0", "npm")).toBe(false);
    expect(versContains("vers:npm/<~", "1.0.0", "npm")).toBe(false);
    expect(versContains("vers:npm/<z", "1.0.0", "npm")).toBe(false);
    expect(versContains("vers:npm/>=1.0.0|<2.0.0", "2.0.0-rc.1", "npm")).toBe(true);
  });

  it("L4: an impact statement needs 3 visible characters", () => {
    for (const text of [String.fromCharCode(0x200b), `${String.fromCharCode(0x200b, 0x3164)}  a b`, "­­­ok"]) {
      const parsed = statementsOf(openvex([{ vulnerability: { name: "CVE-1" }, products: [{ "@id": "pkg:npm/a@1" }], status: "not_affected", impact_statement: text }]));
      expect(parsed.statements).toHaveLength(0);
      expect(parsed.warnings.join()).toMatch(/at least 3 visible characters/);
    }
    const ok = statementsOf(openvex([{ vulnerability: { name: "CVE-1" }, products: [{ "@id": "pkg:npm/a@1" }], status: "not_affected", impact_statement: "n/a" }]));
    expect(ok.statements).toHaveLength(1);
  });

  it("L5: CycloneDX contradictions, purl-looking bom-refs and links into other BOMs", () => {
    const doc = {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
      components: [{ "bom-ref": "pkg:npm/harmless@1.0.0", purl: "pkg:npm/lodash" }, { "bom-ref": "lodash", purl: "pkg:npm/lodash@4.17.20" }],
      vulnerabilities: [
        { id: "CVE-1", analysis: { state: "not_affected", justification: "code_not_present" }, affects: [{ ref: "pkg:npm/harmless@1.0.0" }] },
        { id: "CVE-2", analysis: { state: "false_positive", detail: "not ours" }, affects: [{ ref: "urn:cdx:00000000-0000-0000-0000-000000000000/1#lodash" }] },
        { id: "CVE-3", analysis: { state: "not_affected", justification: "code_not_present" }, affects: [{ ref: "pkg:npm/lodash@4.17.20" }] },
        { id: "CVE-4", analysis: { state: "not_affected", justification: "code_not_present" }, affects: [{ ref: "lodash", versions: [{ version: "4.17.20", status: "affected" }] }] },
        { id: "CVE-5", analysis: { state: "not_affected", justification: "code_not_present" }, affects: [{ ref: "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#lodash" }] },
      ],
    };
    const parsed = parseVexDocument(JSON.stringify(doc), { file: "c.json", origin: "repository" });
    expect(parsed.warnings.join("\n")).toMatch(/vulnerabilities\[3\]: analysis.state not_affected contradicts a version with status affected/);
    const findings = ["CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"].map((id) => scaFinding({ package: "lodash", installedVersion: "4.17.20", advisoryId: id }));
    const statuses = applyVex(findings, parsed.statements).findings.map((finding) => `${finding.advisoryId}:${finding.status}`);
    // CVE-1: the bom-ref names lodash without a version: nothing; CVE-2: another BOM;
    // CVE-3: a purl is not a bom-ref; CVE-4: contradictory; CVE-5: a link into this BOM.
    expect(statuses).toEqual(["CVE-1:candidate", "CVE-2:candidate", "CVE-3:candidate", "CVE-4:candidate", "CVE-5:suppressed"]);
  });

  it("L6: many statements against many findings finish quickly", () => {
    const many = openvex(Array.from({ length: 50_000 }, (_, i) => na("CVE-X", `pkg:npm/p${i % 5}@1`)));
    const started = Date.now();
    const parsed = parseVexDocument(many, { file: "m", origin: "repository" });
    const findings = Array.from({ length: 2000 }, (_, i) => scaFinding({ package: `p${i % 5}`, installedVersion: "1", advisoryId: "CVE-X" }));
    const result = applyVex(findings, parsed.statements);
    expect(result.suppressed).toBe(2000);
    expect(Date.now() - started).toBeLessThan(2000 * 4);
  }, 30_000);

  it("L9: parse errors never quote the file", () => {
    const secretish = `{"x": "${"sekrit-value-".repeat(3)}" oops}`;
    let message = "";
    try {
      parseVexDocument(secretish, { file: "f", origin: "repository" });
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/^not valid JSON/);
    expect(message).not.toMatch(/sekrit/);
    let context = "";
    try {
      parseVexDocument(JSON.stringify({ "@context": "https://openvex.dev/ns/sekrit-context" }), { file: "f", origin: "repository" });
    } catch (error) {
      context = (error as Error).message;
    }
    expect(context).not.toMatch(/sekrit/);
  });

  it("L9: with vexInsideRoot a file outside the root is refused", async () => {
    const root = makeProject("inside-root", { repoVex: false });
    const outside = path.join(outsideTemp, "inside-root.json");
    fs.writeFileSync(outside, OPENVEX_SAMPLE);
    await expect(
      scanProject({ root, out: path.join(temp, "out-inside-root"), engines: ["builtin"], formats: ["json"], offline: true, vex: [outside], vexInsideRoot: true }),
    ).rejects.toThrow(/PATH_OUTSIDE_ROOT/);
  });
});

describe("N1: truncated advisory groups are never suppressed", () => {
  const cve = (n: number) => `CVE-2021-${String(10000 + n)}`;
  const findingOf = (entries: AdvisoryEntry[]) => {
    const pkg = { name: "lodash", version: "4.17.20", ecosystem: "npm" };
    return buildScaFinding({
      advisory: summarizeAdvisoryGroup(entries, pkg),
      name: "lodash",
      version: "4.17.20",
      ecosystem: "npm",
      file: "package-lock.json",
      line: 1,
      dependencyPath: "npm direct dependency",
      provenance: { engine: "osv" },
    });
  };
  const statementsFor = (ids: string[]) =>
    parseVexDocument(
      openvex(ids.map((id) => ({ vulnerability: { name: id }, products: [{ "@id": "pkg:npm/lodash@4.17.20" }], status: "not_affected", justification: "component_not_present" }))),
      { file: "vex.json", origin: "repository" },
    ).statements;

  it("one record with 40 CVE aliases, 32 of them covered: active, with a warning", () => {
    const aliases = Array.from({ length: 40 }, (_, i) => cve(i));
    const finding = findingOf([{ id: "GHSA-big1-big1-big1", detail: { id: "GHSA-big1-big1-big1", aliases } }]);
    expect(finding.advisoryMembersTruncated).toBe(true);
    const result = applyVex([finding], statementsFor(aliases.slice(0, 32)));
    expect(result.findings[0]?.status).not.toBe("suppressed");
    expect(result.suppressed).toBe(0);
    expect(result.warnings.join()).toMatch(/too large to verify coverage/);
  });

  it("34 records, 32 of them covered: active, with a warning", () => {
    const entries = Array.from({ length: 34 }, (_, i) => ({
      id: `GHSA-r${String(i).padStart(3, "0")}-xxxx-xxxx`,
      detail: { id: `GHSA-r${String(i).padStart(3, "0")}-xxxx-xxxx`, aliases: [cve(i), "CVE-2021-99999"] },
    }));
    // Every record shares CVE-2021-99999, so they form one group.
    const finding = findingOf(entries);
    expect(finding.advisoryMembers).toHaveLength(32);
    expect(finding.advisoryMembersTruncated).toBe(true);
    const result = applyVex([finding], statementsFor([...Array.from({ length: 32 }, (_, i) => cve(i)), "CVE-2021-99999"]));
    expect(result.findings[0]?.status).not.toBe("suppressed");
    expect(result.warnings.join()).toMatch(/too large to verify coverage/);
  });

  it("a full group within the caps is still suppressed, and merging keeps the flag", () => {
    const entries = Array.from({ length: 3 }, (_, i) => ({ id: `GHSA-s${i}00-xxxx-xxxx`, detail: { id: `GHSA-s${i}00-xxxx-xxxx`, aliases: [cve(i), "CVE-2021-99999"] } }));
    const finding = findingOf(entries);
    expect(finding.advisoryMembersTruncated).toBeUndefined();
    const ids = [cve(0), cve(1), cve(2), "CVE-2021-99999"];
    expect(applyVex([finding], statementsFor(ids)).findings[0]?.status).toBe("suppressed");
    const merged = mergeScaFindings([finding], [{ ...finding, provenance: { engine: "osv-scanner" }, advisoryMembersTruncated: true }]);
    expect(merged).toHaveLength(1);
    expect(merged[0]?.advisoryMembersTruncated).toBe(true);
    expect(applyVex(merged, statementsFor(ids)).findings[0]?.status).not.toBe("suppressed");
  });
});
