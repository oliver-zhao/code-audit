/**
 * Regression tests for the F10 round-3 review (N1-N5): bounded and linear
 * pom.xml parsing, alias edges in the pnpm / yarn scope walks, yarn classic
 * aliases, git / tarball entries.
 */
import { afterAll, describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import {
  POM_LIMITS,
  buildSbomModel,
  parsePnpmLock,
  parsePomXml,
  parseYarnLock,
  renderCycloneDx,
  scanProject,
  type HttpClient,
  type ScaPackage,
} from "../src/index.js";
import { cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("sbom-round3");
afterAll(() => cleanup(temp));
const byName = (packages: ScaPackage[]) => Object.fromEntries(packages.map((p) => [`${p.name}@${p.version}`, p]));
const timed = <T>(fn: () => T): { value: T; ms: number } => {
  const start = performance.now();
  const value = fn();
  return { value, ms: performance.now() - start };
};

// ---------------------------------------------------------------------------
// N1 / N4: pom.xml
// ---------------------------------------------------------------------------

/** The reviewer's fan-out pom: p0..p12, each 100 copies of the next. */
function fanPom(levels = 13, copies = 100): string {
  let properties = "";
  for (let i = 0; i < levels - 1; i += 1) properties += `<p${i}>${`\${p${i + 1}}`.repeat(copies)}</p${i}>`;
  properties += `<p${levels - 1}>x</p${levels - 1}>`;
  return `<project><properties>${properties}</properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>\${p0}</version></dependency></dependencies></project>`;
}

describe("N1: bounded pom.xml property resolution", () => {
  it("the 6.6 KB fan-out pom finishes fast, with the dependency unresolved and a warning", () => {
    const pom = fanPom();
    expect(pom.length).toBeGreaterThan(6000);
    expect(pom.length).toBeLessThan(7000);
    const before = process.memoryUsage().heapUsed;
    const { value, ms } = timed(() => parsePomXml(pom, "pom.xml"));
    expect(ms).toBeLessThan(500);
    expect(process.memoryUsage().heapUsed - before).toBeLessThan(64 * 1024 * 1024);
    expect(value.packages).toEqual([]);
    expect(value.warnings.join("\n")).toContain("g:a");
    expect(value.warnings.join("\n")).toContain("property resolution stopped at a limit");
  });

  it("limits the value length, the expansion work and the depth; normal values still resolve", () => {
    // 3 levels of 20 copies: 8000 characters, over the 1024 value limit.
    const long = parsePomXml(fanPom(4, 20), "pom.xml");
    expect(long.packages).toEqual([]);
    expect(long.warnings.join("\n")).toMatch(/longer than 1024 characters/);
    // Many dependencies each expanding to ~1000 characters: over the 64 KiB budget.
    const chunk = "v".repeat(1000);
    const deps = Array.from({ length: 80 }, (_, i) => `<dependency><groupId>g</groupId><artifactId>a${i}</artifactId><version>\${big}${i}</version></dependency>`).join("");
    const budget = parsePomXml(`<project><properties><big>${chunk}</big></properties><dependencies>${deps}</dependencies></project>`, "pom.xml");
    expect(budget.packages.length).toBeLessThan(80);
    expect(budget.warnings.join("\n")).toMatch(/characters of property expansion/);
    // A chain deeper than 10.
    let props = "";
    for (let i = 0; i < 12; i += 1) props += `<q${i}>\${q${i + 1}}</q${i}>`;
    props += "<q12>1.0</q12>";
    const deep = parsePomXml(`<project><properties>${props}</properties><dependencies><dependency><groupId>g</groupId><artifactId>d</artifactId><version>\${q0}</version></dependency></dependencies></project>`, "pom.xml");
    expect(deep.packages).toEqual([]);
    expect(deep.warnings.join("\n")).toMatch(/nested deeper than 10/);
    // Within the limits.
    const ok = parsePomXml(
      "<project><version>3.1</version><properties><a>${b}.1</a><b>2</b></properties><dependencies>" +
        "<dependency><groupId>g</groupId><artifactId>x</artifactId><version>${a}</version></dependency>" +
        "<dependency><groupId>g</groupId><artifactId>y</artifactId><version>${project.version}</version></dependency>" +
        "</dependencies></project>",
      "pom.xml",
    );
    expect(ok.packages.map((p) => `${p.name}@${p.version}`)).toEqual(["g:x@2.1", "g:y@3.1"]);
  });

  it("caps properties at 2000 and dependencies at 5000", () => {
    const props = Array.from({ length: POM_LIMITS.maxProperties + 5 }, (_, i) => `<k${i}>1</k${i}>`).join("");
    const deps = Array.from({ length: POM_LIMITS.maxDependencies + 7 }, (_, i) => `<dependency><groupId>g</groupId><artifactId>a${i}</artifactId><version>1</version></dependency>`).join("");
    const result = parsePomXml(`<project><properties>${props}</properties><dependencies>${deps}</dependencies></project>`, "pom.xml");
    expect(result.packages).toHaveLength(POM_LIMITS.maxDependencies);
    expect(result.warnings.join("\n")).toContain("5 were not read");
    expect(result.warnings.join("\n")).toContain("7 were not read");
  });

  it("leaves cycles, env references and hostile values unresolved", () => {
    const result = parsePomXml(
      `<project><properties><a>\${b}</a><b>\${a}</b><v>1.0 OR x"</v></properties><dependencies>` +
        `<dependency><groupId>g</groupId><artifactId>c</artifactId><version>\${a}</version></dependency>` +
        `<dependency><groupId>g</groupId><artifactId>e</artifactId><version>\${env.PATH}</version></dependency>` +
        `<dependency><groupId>g</groupId><artifactId>q</artifactId><version>\${v}</version></dependency>` +
        `</dependencies></project>`,
      "pom.xml",
    );
    expect(result.packages).toEqual([]);
    expect(result.warnings.join("\n")).toContain("3 Maven dependencies without a resolvable version");
  });
});

describe("N4: linear pom.xml scan", () => {
  const cases: Array<[string, string]> = [
    ["unterminated <dependency> (960 KB)", `<project><dependencies>${"<dependency><groupId>g".repeat(40_000)}`],
    ["240k unterminated comments", `<project>${"<!--a".repeat(240_000)}`],
    ["11000 dependencies (1 MB)", `<project><dependencies>${Array.from({ length: 11_000 }, (_, i) => `<dependency><groupId>org.example.group</groupId><artifactId>artifact-${i}</artifactId><version>1.0.${i}</version></dependency>`).join("\n")}</dependencies></project>`],
    ["unclosed tag across 1 MB", `<project><dependencies><dependency ${"a".repeat(1_000_000)}`],
    ["1 MB of mismatched closing tags", `<project>${"<a><b></c>".repeat(100_000)}`],
  ];
  for (const [label, pom] of cases) {
    it(`${label} parses in under 1 s`, () => {
      const { value, ms } = timed(() => parsePomXml(pom, "pom.xml"));
      expect(ms, label).toBeLessThan(1000);
      expect(Array.isArray(value.packages)).toBe(true);
    });
  }

  it("keeps line numbers and skips comments, plugins, dependencyManagement and the parent", () => {
    const pom = [
      "<project>",
      "  <parent><groupId>p</groupId><artifactId>parent</artifactId><version>1</version></parent>",
      "  <!-- <dependencies><dependency><groupId>c</groupId><artifactId>commented</artifactId><version>1</version></dependency></dependencies> -->",
      "  <dependencyManagement><dependencies><dependency><groupId>m</groupId><artifactId>managed</artifactId><version>1</version></dependency></dependencies></dependencyManagement>",
      "  <dependencies>",
      "    <dependency>",
      "      <groupId>g</groupId><artifactId>real</artifactId><version>2</version>",
      "    </dependency>",
      "  </dependencies>",
      "  <build><plugins><plugin><dependencies><dependency><groupId>p</groupId><artifactId>plug</artifactId><version>1</version></dependency></dependencies></plugin></plugins></build>",
      "</project>",
    ].join("\n");
    const result = parsePomXml(pom, "pom.xml");
    expect(result.packages.map((p) => [p.name, p.line])).toEqual([["g:real", 6]]);
  });
});

// ---------------------------------------------------------------------------
// N2: alias edges and multi-spec headers in the scope walks
// ---------------------------------------------------------------------------

/** The reviewer's pn1: runtime `a` reaches `obug` only through the alias `debug: obug@1.0.2`. */
const PN1 = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: 1.0.0
        version: 1.0.0
    devDependencies:
      obug:
        specifier: 1.0.2
        version: 1.0.2

packages:

  a@1.0.0:
    resolution: {integrity: sha512-a}

  obug@1.0.2:
    resolution: {integrity: sha512-b}

snapshots:

  a@1.0.0:
    dependencies:
      debug: obug@1.0.2

  obug@1.0.2: {}
`;

/** pnpm with an aliased importer entry and peer suffixes on alias edges. */
const PN_ALIAS = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      slash3:
        specifier: npm:slash@^3.0.0
        version: slash@3.0.0
      core:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      tool:
        specifier: ^1
        version: 1.0.0
packages:
  slash@3.0.0:
    resolution: {integrity: sha512-s}
  core@1.0.0:
    resolution: {integrity: sha512-c}
  dbg@2.0.0:
    resolution: {integrity: sha512-d}
  ms@2.1.3:
    resolution: {integrity: sha512-m}
  tool@1.0.0:
    resolution: {integrity: sha512-t}
snapshots:
  slash@3.0.0: {}
  core@1.0.0:
    dependencies:
      debug: dbg@2.0.0(ms@2.1.3)
  dbg@2.0.0(ms@2.1.3):
    dependencies:
      ms: 2.1.3
  ms@2.1.3: {}
  tool@1.0.0:
    dependencies:
      ms: 2.1.3
      debug: dbg@2.0.0(ms@2.1.3)
`;

/** The reviewer's berry1: x@1.1.0 is reached at run time through the first spec of a multi-spec header. */
const BERRY1 = `# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10

"a@npm:^1.0.0":
  version: 1.0.0
  resolution: "a@npm:1.0.0"
  dependencies:
    x: "npm:^1.0.0"
  languageName: node
  linkType: hard

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    a: "npm:^1.0.0"
    b: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"b@npm:^1.0.0":
  version: 1.0.0
  resolution: "b@npm:1.0.0"
  dependencies:
    x: "npm:^1.0.5"
  languageName: node
  linkType: hard

"x@npm:^1.0.0, x@npm:^1.0.5, x@npm:^1.1.0":
  version: 1.1.0
  resolution: "x@npm:1.1.0"
  languageName: node
  linkType: hard

"x@npm:^2.0.0":
  version: 2.0.0
  resolution: "x@npm:2.0.0"
  languageName: node
  linkType: hard
`;
const BERRY1_MANIFEST = { name: "app", dependencies: { a: "^1.0.0" }, devDependencies: { b: "^1.0.0" } };

type Record_ = Record<string, unknown>;
const objectOf = (value: unknown): Record_ => (value && typeof value === "object" ? (value as Record_) : {});

/** Naive: every package name reachable from the runtime roots, following edges by (alias-resolved) name. */
function naivePnpmRuntimeNames(lock: string): Set<string> {
  const doc = objectOf(parseYaml(lock));
  const nameOfKey = (key: string): string => {
    const base = key.replace(/^\//, "").split("(")[0] as string;
    return base.slice(0, base.lastIndexOf("@"));
  };
  const target = (dep: string, value: string): string => (/^[0-9]/.test(value) ? dep : nameOfKey(value));
  const edges = new Map<string, Set<string>>();
  for (const [key, value] of Object.entries(objectOf(doc.snapshots ?? doc.packages))) {
    const set = edges.get(nameOfKey(key)) ?? new Set<string>();
    for (const field of ["dependencies", "optionalDependencies"]) {
      for (const [dep, version] of Object.entries(objectOf(objectOf(value)[field]))) set.add(target(dep, String(version)));
    }
    edges.set(nameOfKey(key), set);
  }
  const queue: string[] = [];
  for (const importer of Object.values(objectOf(doc.importers))) {
    for (const field of ["dependencies", "optionalDependencies"]) {
      for (const [dep, raw] of Object.entries(objectOf(objectOf(importer)[field]))) queue.push(target(dep, String(objectOf(raw).version ?? raw)));
    }
  }
  const reached = new Set<string>();
  while (queue.length > 0) {
    const name = queue.pop() as string;
    if (reached.has(name)) continue;
    reached.add(name);
    for (const next of edges.get(name) ?? []) queue.push(next);
  }
  return reached;
}

function naiveBerryRuntimeNames(lock: string, manifest: { devDependencies?: Record<string, string> }): Set<string> {
  const doc = objectOf(parseYaml(lock));
  const dev = new Set(Object.keys(manifest.devDependencies ?? {}));
  const edges = new Map<string, Set<string>>();
  const roots: string[] = [];
  for (const [key, raw] of Object.entries(doc)) {
    if (key === "__metadata") continue;
    const entry = objectOf(raw);
    const resolution = String(entry.resolution ?? "");
    const name = resolution.slice(0, resolution.indexOf("@", 1));
    const deps = Object.keys(objectOf(entry.dependencies));
    if (resolution.includes("@workspace:")) {
      for (const dep of deps) if (!dev.has(dep)) roots.push(dep);
      continue;
    }
    const set = edges.get(name) ?? new Set<string>();
    for (const dep of deps) set.add(dep);
    edges.set(name, set);
  }
  const reached = new Set<string>();
  while (roots.length > 0) {
    const name = roots.pop() as string;
    if (reached.has(name)) continue;
    reached.add(name);
    for (const next of edges.get(name) ?? []) roots.push(next);
  }
  return reached;
}

const runtimeNames = (packages: ScaPackage[]): Set<string> =>
  new Set(packages.filter((p) => p.scope === "runtime" || p.scope === "optional").map((p) => p.name));

describe("N2: alias edges and berry multi-spec headers", () => {
  it("pn1: obug reached through `debug: obug@1.0.2` is runtime", () => {
    expect(byName(parsePnpmLock(PN1, "pnpm-lock.yaml").packages)["obug@1.0.2"]).toMatchObject({ scope: "runtime", direct: true });
  });

  it("pnpm: alias edges with peer suffixes and aliased importer entries", () => {
    const by = byName(parsePnpmLock(PN_ALIAS, "pnpm-lock.yaml").packages);
    expect(by["slash@3.0.0"]).toMatchObject({ direct: true, scope: "runtime" });
    expect(by["dbg@2.0.0"]).toMatchObject({ direct: false, scope: "runtime" });
    expect(by["ms@2.1.3"]).toMatchObject({ direct: false, scope: "runtime" });
    expect(by["tool@1.0.0"]).toMatchObject({ direct: true, scope: "dev" });
  });

  it("berry1: x@1.1.0 is runtime (header specs are unquoted before splitting)", () => {
    const by = byName(parseYarnLock(BERRY1, "yarn.lock", [BERRY1_MANIFEST]).packages);
    expect(by["x@1.1.0"]).toMatchObject({ scope: "runtime", direct: false });
    expect(by["b@1.0.0"]).toMatchObject({ scope: "dev", direct: true });
    expect(by["x@2.0.0"]?.scope).toBe("unknown");
  });

  it("an unresolvable runtime edge never makes a package dev", () => {
    const lock = BERRY1.replace('x: "npm:^1.0.0"', 'x: "npm:^9.9.9"').replace('"x@npm:^2.0.0"', '"x@npm:^2.0.0, x@npm:^2.0.1"');
    const by = byName(parseYarnLock(lock, "yarn.lock", [BERRY1_MANIFEST]).packages);
    expect(by["x@1.1.0"]?.scope).toBe("unknown");
    const pnpm = PN1.replace("debug: obug@1.0.2", "debug: obug@1.0.3");
    const parsed = parsePnpmLock(pnpm, "pnpm-lock.yaml");
    expect(byName(parsed.packages)["obug@1.0.2"]?.scope).toBe("unknown");
    expect(parsed.warnings.join("\n")).toContain("reported with scope unknown");
  });

  it("cross-check: runtime packages include everything a naive by-name walk reaches from the runtime roots", () => {
    for (const [label, lock] of [["pn1", PN1], ["pnpm alias", PN_ALIAS]] as const) {
      const parsed = runtimeNames(parsePnpmLock(lock, "pnpm-lock.yaml").packages);
      for (const name of naivePnpmRuntimeNames(lock)) expect(parsed.has(name), `${label}: ${name}`).toBe(true);
    }
    const parsedBerry = runtimeNames(parseYarnLock(BERRY1, "yarn.lock", [BERRY1_MANIFEST]).packages);
    for (const name of naiveBerryRuntimeNames(BERRY1, BERRY1_MANIFEST)) expect(parsedBerry.has(name), `berry1: ${name}`).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// N3 and N5: yarn classic aliases, git / tarball, file:, versions
// ---------------------------------------------------------------------------

/** The reviewer's yc input. */
const YC = `# yarn lockfile v1


"sw@npm:string-width@4.2.3":
  version "4.2.3"
  resolved "https://registry.yarnpkg.com/string-width/-/string-width-4.2.3.tgz#269c7117d27b05ad2e536830a8ec895ef9c6d010"

"g@git+https://github.com/x/g.git#abc":
  version "0.0.1"
  resolved "git+https://github.com/x/g.git#abc"

"t@https://example.com/t-1.0.0.tgz":
  version "1.0.0"
  resolved "https://example.com/t-1.0.0.tgz"

"lp@file:../lp":
  version "9.9.9"

"lodash@^4.17.20", lodash@^4.17.20 , "lod\\"ash@1":
  version "4.17.20"
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz"

"conflict@^1":
  version "1.0.0"
  version "1.0.1"
  resolved "https://registry.yarnpkg.com/conflict/-/conflict-2.0.0.tgz"

"evil@1":
  version "1.0.0 OR \\"x\\""
`;
const YC_MANIFEST = { name: "r", dependencies: { sw: "npm:string-width@4.2.3", g: "git+https://github.com/x/g.git#abc", t: "https://example.com/t-1.0.0.tgz", lp: "file:../lp" } };

describe("N3/N5: yarn classic", () => {
  it("reports aliases under the real name, keeps git/tarball sources, drops file: and hostile versions", () => {
    const parsed = parseYarnLock(YC, "yarn.lock", [YC_MANIFEST]);
    const by = byName(parsed.packages);
    expect(Object.keys(by).sort()).toEqual(["g@0.0.1", "lodash@4.17.20", "string-width@4.2.3", "t@1.0.0"]);
    expect(by["string-width@4.2.3"]).toMatchObject({ direct: true, scope: "runtime" });
    expect(by["g@0.0.1"]?.sourceUrl).toBe("git+https://github.com/x/g.git#abc");
    expect(by["t@1.0.0"]?.sourceUrl).toBe("https://example.com/t-1.0.0.tgz");
    const text = parsed.warnings.join("\n");
    expect(text).toContain("invalid version");
    expect(text).toContain("conflicting version fields");
    expect(text).toContain("not checked against OSV");
    const purls = (renderCycloneDx(buildSbomModel("r", parsed.packages)) as { components: Array<{ purl: string }> }).components.map((c) => c.purl);
    expect(purls).toContain("pkg:npm/string-width@4.2.3");
    expect(purls).toContain("pkg:npm/g@0.0.1?vcs_url=git%2Bhttps%3A%2F%2Fgithub.com%2Fx%2Fg.git%23abc");
    expect(purls).toContain("pkg:npm/t@1.0.0?download_url=https%3A%2F%2Fexample.com%2Ft-1.0.0.tgz");
  });

  it("takes the real name from the registry URL of an aliased header", () => {
    const lock = `# yarn lockfile v1\n\n"prettier-2@npm:prettier@^2", "prettier-2@npm:prettier@^2.8":\n  version "2.8.8"\n  resolved "https://registry.yarnpkg.com/prettier/-/prettier-2.8.8.tgz#1"\n\n"@jest/react-is-18@npm:react-is@18.3.1":\n  version "18.3.1"\n  resolved "https://registry.yarnpkg.com/react-is/-/react-is-18.3.1.tgz#2"\n`;
    expect(Object.keys(byName(parseYarnLock(lock, "yarn.lock").packages)).sort()).toEqual(["prettier@2.8.8", "react-is@18.3.1"]);
  });

  it("does not query git and tarball entries on OSV", async () => {
    const root = `${temp}/osv`;
    writeFile(root, "package.json", JSON.stringify(YC_MANIFEST));
    writeFile(root, "yarn.lock", YC);
    const queried: string[] = [];
    const http: HttpClient = {
      async postJson(_url, body) {
        const queries = (body as { queries: Array<{ package: { name: string } }> }).queries;
        for (const query of queries) queried.push(query.package.name);
        return { results: queries.map(() => ({})) };
      },
      async getJson() {
        return {};
      },
    };
    const result = await scanProject({ root, engines: ["builtin"], http, formats: ["json"] });
    expect(queried.sort()).toEqual(["lodash", "string-width"]);
    expect(result.warnings.some((w) => w.includes("not checked against OSV"))).toBe(true);
  }, 60_000);
});

describe("integration with F13 VEX", () => {
  it("a VEX product written from code-audit's lower-cased Go purl matches the mixed-case module", async () => {
    const { vexPackageKey } = await import("../src/vex.js");
    expect(vexPackageKey("Go", "github.com/azure/azure-sdk-for-go")).toBe(vexPackageKey("Go", "github.com/Azure/azure-sdk-for-go"));
  });
});
