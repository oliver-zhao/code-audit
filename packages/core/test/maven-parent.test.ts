import fs from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { inventory } from "../src/inventory.js";
import { parsePomModel, parsePomXml } from "../src/pom.js";
import { coordinateKey, isPlainCoordinate, mavenCentralPomUrl, pomSources, type MavenPomStore } from "../src/pomResolve.js";
import {
  HttpError,
  MAVEN_POM_LIMITS,
  fetchMavenPoms,
  runSca,
  uncheckedDependenciesText,
  uncheckedDependenciesWarning,
  type HttpClient,
} from "../src/sca.js";
import { scanProject } from "../src/scan.js";
import { CLEAN, VULNERABLE, cleanup, makeTempDir, writeFile } from "./helpers.js";

// Maven: versions that a pom.xml takes from its parent POMs and imported
// BOMs. A Spring Boot project states almost no version itself; before 0.7.2
// its dependencies were skipped with one warning.

const temp = makeTempDir("maven-parent");
afterAll(() => cleanup(temp));

const RECORDED = path.join(import.meta.dirname, "recorded", "maven");
const MAVEN_ROOT = path.join(VULNERABLE, "sca", "maven");

/** Serves the recorded POMs at their Maven Central addresses; everything else is 404. */
function central(extra: Record<string, string> = {}): HttpClient & { urls: string[]; posted: unknown[] } {
  const urls: string[] = [];
  const posted: unknown[] = [];
  return {
    urls,
    posted,
    async postJson(_url: string, body: unknown) {
      posted.push(body);
      const queries = (body as { queries?: unknown[] }).queries ?? [];
      return { results: queries.map(() => ({})) };
    },
    async getJson() {
      return {};
    },
    async getText(url: string) {
      urls.push(url);
      const match = /^https:\/\/repo1\.maven\.org\/maven2\/(.+)\/([^/]+)\/([^/]+)\/[^/]+\.pom$/.exec(url);
      if (!match) throw new Error(`unexpected URL ${url}`);
      const key = `${(match[1] as string).split("/").join(".")}__${match[2]}__${match[3]}`;
      if (key in extra) return extra[key] as string;
      const file = path.join(RECORDED, `${key}.pom`);
      if (!fs.existsSync(file)) throw new HttpError(404, "Not Found");
      return fs.readFileSync(file, "utf8");
    },
  };
}

const versions = (packages: Array<{ file: string; name: string; version: string; scope?: string }>, file: string): string[] =>
  packages.filter((pkg) => pkg.file === file).map((pkg) => `${pkg.name}@${pkg.version}${pkg.scope === "dev" ? " (dev)" : ""}`);

describe("versions from parent POMs and BOMs", () => {
  it("resolves the fixture project through its parent chain, an imported BOM and the local parent", async () => {
    const http = central();
    const result = await runSca({ root: MAVEN_ROOT, inventory: inventory(MAVEN_ROOT), http });
    expect(versions(result.packages, "pom.xml")).toEqual([
      // `${project.version}` in an inherited dependencyManagement entry is
      // the version of the project that inherits it, as in Maven.
      "org.example.platform:platform-starter-web@1.4.0",
      // The property this pom overrides.
      "org.example.libs:lib-cache@3.0.9",
      // Through the BOM that the parent of the parent imports; its version
      // is a property of the BOM's own parent.
      "org.example.json:json-databind@2.15.3",
      "org.example.shop:shop-common@1.2.3",
      "org.example.auth:token-api@0.12.3",
      "org.example.platform:platform-starter-test@2.1.0 (dev)",
    ]);
    expect(versions(result.packages, "app/pom.xml")).toEqual([
      "org.example.shop:shop-common@1.2.3",
      "org.example.shop:shop-model@1.4.0",
      "org.example.libs:lib-cache@3.0.9",
    ]);
    const warnings = result.warnings.join("\n");
    expect(warnings).toContain(
      "pom.xml: 4 Maven dependencies take their versions from a parent POM or BOM: org.example.platform:platform-dependencies:2.1.0 (3), org.example.json:json-bom:2.15.3 (1)",
    );
    expect(warnings).toContain(
      "pom.xml: 1 Maven dependency without a resolvable version (parent POM, BOM or dependencyManagement) is not listed and was not checked for known vulnerabilities: org.example.internal:not-managed",
    );
    expect(warnings).toContain("app/pom.xml: 2 Maven dependencies take their versions from a parent POM or BOM: ");
    // Only coordinates left the machine, as paths on one host. The parent
    // of the metrics BOM is asked for too (it answers 404 here): one
    // dependency is managed nowhere, and a BOM's parent can manage it.
    expect(http.urls.map((url) => url.replace("https://repo1.maven.org/maven2/", "")).sort()).toEqual([
      "org/example/json/json-bom/2.15.3/json-bom-2.15.3.pom",
      "org/example/json/json-parent/2.15/json-parent-2.15.pom",
      "org/example/metrics/metrics-bom/1.12.0/metrics-bom-1.12.0.pom",
      "org/example/metrics/metrics-parent/1.12.0/metrics-parent-1.12.0.pom",
      "org/example/platform/platform-dependencies/2.1.0/platform-dependencies-2.1.0.pom",
      "org/example/platform/platform-starter-parent/2.1.0/platform-starter-parent-2.1.0.pom",
    ]);
    // The resolved versions are what is queried.
    const queried = (http.posted as Array<{ queries: Array<{ package: { name: string }; version: string }> }>)
      .flatMap((body) => body.queries)
      .map((query) => `${query.package.name}@${query.version}`);
    expect(queried).toContain("org.example.libs:lib-cache@3.0.9");
    expect(queried).toContain("org.example.json:json-databind@2.15.3");
  });

  it("fetches nothing offline and says which dependencies were not checked", async () => {
    const http = central();
    const result = await runSca({ root: MAVEN_ROOT, inventory: inventory(MAVEN_ROOT), http, offline: true });
    expect(http.urls).toEqual([]);
    expect(http.posted).toEqual([]);
    // What the files in the tree say is still read: own versions, own
    // dependencyManagement, and the parent pom.xml of the module.
    expect(versions(result.packages, "pom.xml")).toEqual([
      "org.example.shop:shop-common@1.2.3",
      "org.example.auth:token-api@0.12.3",
    ]);
    expect(versions(result.packages, "app/pom.xml")).toEqual([
      "org.example.shop:shop-common@1.2.3",
      "org.example.shop:shop-model@1.4.0",
    ]);
    const warning = result.warnings.find((text) => text.startsWith("pom.xml: 5 Maven dependencies without"));
    expect(warning).toBe(
      "pom.xml: 5 Maven dependencies without a resolvable version (parent POM, BOM or dependencyManagement) are not listed and were not checked for known vulnerabilities: org.example.platform:platform-starter-web, org.example.libs:lib-cache, org.example.json:json-databind, org.example.platform:platform-starter-test, org.example.internal:not-managed; parent POM org.example.platform:platform-starter-parent:2.1.0 was not read",
    );
    // The summary of the report is built from the parsers' counts, never
    // from the text of a warning.
    expect(result.unchecked).toEqual([
      { file: "app/pom.xml", count: 1, kind: "maven-unresolved" },
      { file: "pom.xml", count: 5, kind: "maven-unresolved" },
    ]);
    expect(uncheckedDependenciesText({ file: "pom.xml", count: 5, kind: "maven-unresolved" })).toBe(
      "pom.xml: 5 Maven dependencies without a resolvable version (parent POM, BOM or dependencyManagement) are not listed and were not checked for known vulnerabilities",
    );
    expect(uncheckedDependenciesWarning(warning as string)).toBeUndefined();
  });

  it("needs nothing for a pom that states its versions", async () => {
    const root = path.join(CLEAN, "sca", "maven");
    const http = central();
    const result = await runSca({ root, inventory: inventory(root), http });
    expect(http.urls).toEqual([]);
    expect(versions(result.packages, "pom.xml")).toEqual(["org.example.json:json-databind@2.17.2", "org.example.auth:token-api@0.12.6"]);
    expect(result.warnings.filter((text) => /without a resolvable version|parent POM or BOM/.test(text))).toEqual([]);
  });

  it("shows the unresolved dependencies in the summary of the report and uses the fetched POMs for the SBOM", async () => {
    const offline = await scanProject({ root: MAVEN_ROOT, out: path.join(temp, "out-offline"), offline: true, engines: ["builtin"] });
    const markdown = fs.readFileSync(path.join(offline.runDir, "report.md"), "utf8");
    expect(markdown).toContain("pom.xml: 5 Maven dependencies without a resolvable version");
    const online = await scanProject({
      root: MAVEN_ROOT,
      out: path.join(temp, "out-online"),
      engines: ["builtin"],
      http: central(),
      sbom: "cyclonedx",
    });
    const summary = fs.readFileSync(path.join(online.runDir, "report.md"), "utf8");
    expect(summary).toContain("pom.xml: 1 Maven dependency without a resolvable version");
    const sbom = JSON.parse(fs.readFileSync(path.join(online.runDir, "sbom.cdx.json"), "utf8")) as {
      components: Array<{ name: string; version: string; group?: string }>;
    };
    const components = sbom.components.map((component) => `${component.group ? `${component.group}:` : ""}${component.name}@${component.version}`);
    expect(components).toContain("org.example.libs:lib-cache@3.0.9");
    expect(components).toContain("org.example.json:json-databind@2.15.3");
  });
});

describe("limits and hostile input", () => {
  it("only looks up plain coordinates, on one host", () => {
    expect(mavenCentralPomUrl({ groupId: "org.example.json", artifactId: "json-bom", version: "2.15.3" })).toBe(
      "https://repo1.maven.org/maven2/org/example/json/json-bom/2.15.3/json-bom-2.15.3.pom",
    );
    expect(mavenCentralPomUrl({ groupId: "a", artifactId: "b_c.d-e", version: "1.0+build.7" })).toBe(
      "https://repo1.maven.org/maven2/a/b_c.d-e/1.0%2Bbuild.7/b_c.d-e-1.0%2Bbuild.7.pom",
    );
    const hostile: Array<[string, string, string]> = [
      ["../../etc", "a", "1"],
      ["a..b", "a", "1"],
      ["a/b", "a", "1"],
      ["a", "../x", "1"],
      ["a", "x/y", "1"],
      ["a", "x", "../../1"],
      ["a", "x", "1/../2"],
      ["a", "x", "1 2"],
      ["a", "x", "1?q=1"],
      ["a", "x", "1#f"],
      ["a@evil.example", "x", "1"],
      ["a", "x%2f..", "1"],
      ["a", "x", "${version}"],
      ["", "x", "1"],
      ["a", "x", ""],
      ["a".repeat(2000), "x", "1"],
      ["a", "x\n", "1"],
      ["a", "x", "1\\2"],
    ];
    for (const [groupId, artifactId, version] of hostile) {
      const coordinate = { groupId, artifactId, version };
      expect([coordinateKey(coordinate).slice(0, 60), isPlainCoordinate(coordinate), mavenCentralPomUrl(coordinate)]).toEqual([
        coordinateKey(coordinate).slice(0, 60),
        false,
        undefined,
      ]);
    }
  });

  const project = (name: string, files: Record<string, string>): string => {
    const root = path.join(temp, name);
    for (const [rel, text] of Object.entries(files)) writeFile(root, rel, text);
    return root;
  };
  const pom = (body: string): string => `<project><modelVersion>4.0.0</modelVersion>${body}</project>\n`;
  const parentOf = (g: string, a: string, v: string, extra = ""): string =>
    `<parent><groupId>${g}</groupId><artifactId>${a}</artifactId><version>${v}</version>${extra}</parent>`;
  const dep = (g: string, a: string, v?: string): string =>
    `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId>${v ? `<version>${v}</version>` : ""}</dependency>`;

  it("does not fetch a parent whose coordinates are not plain, and reads no file outside the root", async () => {
    const root = project("hostile", {
      "pom.xml": pom(
        `${parentOf("org.example", "../../../../etc/passwd", "1")}<artifactId>a</artifactId><dependencies>${dep("g", "x")}</dependencies>`,
      ),
      "sub/pom.xml": pom(
        `${parentOf("org.example", "outside", "1", "<relativePath>../../../../../../../../etc/hosts</relativePath>")}<artifactId>b</artifactId><dependencies>${dep("g", "y")}</dependencies>`,
      ),
    });
    const http = central();
    const result = await runSca({ root, inventory: inventory(root), http });
    expect(http.urls).toEqual(["https://repo1.maven.org/maven2/org/example/outside/1/outside-1.pom"]);
    expect(result.packages).toEqual([]);
    expect(result.warnings.join("\n")).toContain("has coordinates that are not looked up");
  });

  it("ends a cycle and a chain that is too long", async () => {
    const chain: Record<string, string> = {};
    for (let index = 0; index < 40; index += 1) {
      chain[`org.example.chain__p${index}__1`] = pom(`${parentOf("org.example.chain", `p${index + 1}`, "1")}<artifactId>p${index}</artifactId>`);
    }
    const root = project("chains", {
      "long/pom.xml": pom(`${parentOf("org.example.chain", "p0", "1", "<relativePath/>")}<artifactId>l</artifactId><dependencies>${dep("g", "x")}</dependencies>`),
      "cycle/pom.xml": pom(`${parentOf("org.example.cycle", "a", "1", "<relativePath/>")}<artifactId>c</artifactId><dependencies>${dep("g", "y")}</dependencies>`),
      // A local cycle: each names the other as its parent.
      "local/a/pom.xml": pom(`${parentOf("org.example.local", "b", "1", "<relativePath>../b/pom.xml</relativePath>")}<groupId>org.example.local</groupId><artifactId>a</artifactId><dependencies>${dep("g", "z")}</dependencies>`),
      "local/b/pom.xml": pom(`${parentOf("org.example.local", "a", "1", "<relativePath>../a/pom.xml</relativePath>")}<groupId>org.example.local</groupId><artifactId>b</artifactId>`),
    });
    const http = central({
      ...chain,
      "org.example.cycle__a__1": pom(`${parentOf("org.example.cycle", "b", "1")}<artifactId>a</artifactId>`),
      "org.example.cycle__b__1": pom(`${parentOf("org.example.cycle", "a", "1")}<artifactId>b</artifactId>`),
    });
    const started = Date.now();
    const result = await runSca({ root, inventory: inventory(root), http });
    expect(Date.now() - started).toBeLessThan(5000);
    expect(result.packages).toEqual([]);
    const warnings = result.warnings.join("\n");
    expect(warnings).toMatch(/the parent chain is longer than 12 POMs/);
    expect(warnings).toMatch(/the parent chain has a cycle at org\.example\.cycle:a:1/);
    expect(http.urls.length).toBeLessThanOrEqual(20);
  });

  it("stops at the fetch limit and reports a failure that is not a 404", async () => {
    // One pom with more BOM imports than the limit, none of which helps.
    const half = (MAVEN_POM_LIMITS.maxFetches + 30) / 2;
    const imports = (prefix: string): string =>
      Array.from({ length: half }, (_, index) =>
        `<dependency><groupId>org.example.bom</groupId><artifactId>${prefix}${index}</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>`,
      ).join("");
    // Two poms (one pom is read for 200 imports at most).
    const root = project("many", {
      "a/pom.xml": pom(`<artifactId>a</artifactId><dependencyManagement><dependencies>${imports("a")}</dependencies></dependencyManagement><dependencies>${dep("g", "x")}</dependencies>`),
      "b/pom.xml": pom(`<artifactId>b</artifactId><dependencyManagement><dependencies>${imports("b")}</dependencies></dependencyManagement><dependencies>${dep("g", "x")}</dependencies>`),
    });
    const http = central();
    const result = await fetchMavenPoms({ root, inventory: inventory(root), http });
    expect(http.urls.length).toBe(MAVEN_POM_LIMITS.maxFetches);
    expect(result.warnings.join("\n")).toContain(
      `more than ${MAVEN_POM_LIMITS.maxFetches} parent POMs and BOMs would have to be fetched from Maven Central; 30 were not`,
    );

    const failing: HttpClient = {
      ...central(),
      async getText() {
        throw new HttpError(503, "Service Unavailable");
      },
    };
    const failed = await fetchMavenPoms({ root: MAVEN_ROOT, inventory: inventory(MAVEN_ROOT), http: failing });
    expect(failed.fetched).toBe(0);
    expect(failed.warnings).toEqual([
      "Maven: org.example.platform:platform-starter-parent:2.1.0 could not be fetched from Maven Central (HTTP 503 Service Unavailable)",
    ]);
    // A client that cannot fetch documents: said once, nothing thrown.
    const { getText: _getText, ...plain } = central();
    const without = await fetchMavenPoms({ root: MAVEN_ROOT, inventory: inventory(MAVEN_ROOT), http: plain as HttpClient });
    expect(without.warnings).toEqual([
      "Maven: 1 parent POM(s) or BOM(s) were not fetched (this HTTP client cannot fetch documents); the versions they manage are unresolved",
    ]);
  });

  it("uses a local parent only when it is the parent that was asked for", () => {
    const store: MavenPomStore = new Map();
    const files: Record<string, string> = {
      "pom.xml": pom(`<groupId>org.example</groupId><artifactId>root</artifactId><version>2</version><dependencyManagement><dependencies>${dep("g", "x", "9.9")}</dependencies></dependencyManagement>`),
      "other/pom.xml": pom(`<groupId>org.example</groupId><artifactId>someone-else</artifactId><version>2</version><dependencyManagement><dependencies>${dep("g", "x", "6.6")}</dependencies></dependencyManagement>`),
    };
    const resolve = (file: string, text: string): string[] => {
      const needed = new Set<string>();
      const parsed = parsePomXml(text, file, {
        sources: (model) => pomSources(model, { file, store, needed, readLocal: (rel) => files[rel] }),
      });
      return [...parsed.packages.map((pkg) => `${pkg.name}@${pkg.version}`), ...[...needed].map((key) => `needs ${key}`)];
    };
    const child = (relativePath: string): string =>
      pom(`${parentOf("org.example", "root", "2", relativePath)}<artifactId>child</artifactId><dependencies>${dep("g", "x")}</dependencies>`);
    // Default ../pom.xml, a directory, and an explicit file.
    expect(resolve("mod/pom.xml", child(""))).toEqual(["g:x@9.9"]);
    expect(resolve("mod/pom.xml", child("<relativePath>..</relativePath>"))).toEqual(["g:x@9.9"]);
    expect(resolve("a/b/pom.xml", child("<relativePath>../../pom.xml</relativePath>"))).toEqual(["g:x@9.9"]);
    // Another artifact at that path, an empty relativePath, a path that
    // leaves the root: the repository is asked instead.
    expect(resolve("mod/pom.xml", child("<relativePath>../other/pom.xml</relativePath>"))).toEqual(["needs org.example:root:2"]);
    expect(resolve("mod/pom.xml", child("<relativePath/>"))).toEqual(["needs org.example:root:2"]);
    expect(resolve("pom.xml", child("<relativePath>../pom.xml</relativePath>"))).toEqual(["needs org.example:root:2"]);
    expect(parsePomModel(files["pom.xml"] as string).managed).toEqual([{ groupId: "g", artifactId: "x", version: "9.9", import: false }]);
    // The right artifact in another version is not the parent either.
    const otherVersion = pom(`${parentOf("org.example", "root", "1", "")}<artifactId>child</artifactId><dependencies>${dep("g", "x")}</dependencies>`);
    expect(resolve("mod/pom.xml", otherVersion)).toEqual(["needs org.example:root:1"]);
  });

  // Maven semantics that decide WHICH version is reported: a wrong version
  // means wrong advisories.
  const managedPom = (artifactId: string, entries: string, extra = ""): string =>
    pom(`<groupId>b</groupId><artifactId>${artifactId}</artifactId><version>1</version>${extra}<dependencyManagement><dependencies>${entries}</dependencies></dependencyManagement>`);
  const importOf = (artifactId: string): string =>
    `<dependency><groupId>b</groupId><artifactId>${artifactId}</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>`;
  const resolveWith = (text: string, served: Record<string, string>): { packages: string[]; fetched: string[] } => {
    const store: MavenPomStore = new Map();
    const fetched: string[] = [];
    for (let round = 0; round < 10; round += 1) {
      const needed = new Set<string>();
      const parsed = parsePomXml(text, "pom.xml", { sources: (model) => pomSources(model, { file: "pom.xml", store, needed }) });
      const wanted = [...needed].filter((key) => !store.has(key));
      if (wanted.length === 0) return { packages: parsed.packages.map((pkg) => `${pkg.name}@${pkg.version}`), fetched };
      for (const key of wanted) {
        fetched.push(key);
        store.set(key, key in served ? parsePomModel(served[key] as string) : null);
      }
    }
    throw new Error("did not settle");
  };

  it("takes what the parent of an imported BOM manages, whatever was fetched first", () => {
    // BOM a (imported first) inherits x:lib 1.0 from its parent; BOM c says
    // 2.0. Maven: a's whole chain answers before c is asked.
    const served = {
      "b:a:1": pom(`${parentOf("b", "a-parent", "1")}<artifactId>a</artifactId>`),
      "b:a-parent:1": managedPom("a-parent", dep("x", "lib", "1.0")),
      "b:c:1": managedPom("c", dep("x", "lib", "2.0")),
    };
    const project = pom(`<artifactId>p</artifactId><dependencyManagement><dependencies>${importOf("a")}${importOf("c")}</dependencies></dependencyManagement><dependencies>${dep("x", "lib")}</dependencies>`);
    const result = resolveWith(project, served);
    expect(result.packages).toEqual(["x:lib@1.0"]);
    expect(result.fetched).toContain("b:a-parent:1");
    // A parent that is not on Maven Central: the chain is complete without
    // it and the next BOM answers.
    const { "b:a-parent:1": _gone, ...without } = served;
    expect(resolveWith(project, without).packages).toEqual(["x:lib@2.0"]);
  });

  it("prefers the pom's own imports to those of its parent, and its own entries to both", () => {
    const served = {
      "b:parent:1": managedPom("parent", importOf("old")),
      "b:old:1": managedPom("old", dep("x", "lib", "1.0") + dep("x", "other", "1.0")),
      "b:new:1": managedPom("new", dep("x", "lib", "2.0") + dep("x", "own", "2.0")),
    };
    const project = pom(
      `${parentOf("b", "parent", "1", "<relativePath/>")}<artifactId>p</artifactId><dependencyManagement><dependencies>${importOf("new")}${dep("x", "own", "3.0")}</dependencies></dependencyManagement><dependencies>${dep("x", "lib")}${dep("x", "other")}${dep("x", "own")}</dependencies>`,
    );
    expect(resolveWith(project, served).packages).toEqual(["x:lib@2.0", "x:other@1.0", "x:own@3.0"]);
  });

  it("does not take the version of a test-jar or a classifier entry for the jar", () => {
    const entry = (version: string, extra: string): string =>
      `<dependency><groupId>x</groupId><artifactId>lib</artifactId><version>${version}</version>${extra}</dependency>`;
    const project = pom(
      `<artifactId>p</artifactId><dependencyManagement><dependencies>${entry("1.0", "<type>test-jar</type>")}${entry("1.5", "<classifier>sources</classifier>")}${entry("2.0", "")}${entry("9.9", "")}</dependencies></dependencyManagement><dependencies>${dep("x", "lib")}</dependencies>`,
    );
    // The plain jar entry, and of two the first.
    expect(resolveWith(project, {}).packages).toEqual(["x:lib@2.0"]);
  });

  it("answers in time for layers of BOMs that import each other", () => {
    // 8 layers of 10 BOMs, each importing the whole next layer: 10^8 paths
    // for a search without memory.
    const store: MavenPomStore = new Map();
    const layers = 8;
    const width = 10;
    for (let layer = 0; layer < layers; layer += 1) {
      for (let index = 0; index < width; index += 1) {
        const imports = layer + 1 < layers ? Array.from({ length: width }, (_, next) => importOf(`l${layer + 1}n${next}`)).join("") : "";
        store.set(`b:l${layer}n${index}:1`, parsePomModel(managedPom(`l${layer}n${index}`, imports)));
      }
    }
    const project = pom(
      `<artifactId>p</artifactId><dependencyManagement><dependencies>${Array.from({ length: width }, (_, index) => importOf(`l0n${index}`)).join("")}</dependencies></dependencyManagement><dependencies>${dep("x", "a")}${dep("x", "b")}${dep("x", "c")}</dependencies>`,
    );
    const started = Date.now();
    const parsed = parsePomXml(project, "pom.xml", { sources: (model) => pomSources(model, { file: "pom.xml", store }) });
    expect(Date.now() - started).toBeLessThan(2000);
    expect(parsed.unresolved).toEqual(["x:a", "x:b", "x:c"]);
  });

  it("does not let a path put its own count into the summary of the report", async () => {
    // A directory named like the sentence of the summary. The summary is
    // built from the counts the parsers return, so the path can only be a
    // path in it; the real count follows it.
    const dir = "x: 0 Maven dependencies without a resolvable version (parent POM, BOM or dependencyManagement) are not listed and were not checked for known vulnerabilities: none";
    const root = project("forged", {
      [`${dir}/pom.xml`]: pom(`<artifactId>p</artifactId><dependencies>${dep("g", "x")}${dep("g", "y")}</dependencies>`),
      [`${dir}/package.json`]: '{"name":"p","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n',
      "requirements.txt": "flask>=2\n",
    });
    const run = await scanProject({ root, out: path.join(temp, "out-forged"), offline: true, engines: ["builtin"] });
    expect((run.run.sca as { unchecked: unknown }).unchecked).toEqual([
      { file: "requirements.txt", count: 1, kind: "no-exact-version" },
      { file: `${dir}/pom.xml`, count: 2, kind: "maven-unresolved" },
    ]);
    const online = await scanProject({ root, out: path.join(temp, "out-forged-online"), engines: ["builtin"], http: central() });
    const markdown = fs.readFileSync(path.join(online.runDir, "report.md"), "utf8");
    const line = markdown.split("\n").find((text) => text.includes("Dependencies not checked for known vulnerabilities, in")) as string;
    expect(line).toContain("in 2 file(s)");
    // The forged sentence appears only as the path of the real entry, with
    // its ": " closed up, and the count of the parser (2) is there.
    expect(line).toContain("known vulnerabilities:none/pom.xml: 2 Maven dependencies without a resolvable version");
    expect(line).not.toContain("x: 0 Maven");
    expect(line).toContain("requirements.txt: 1 entry has no exact version");
    // Other warnings that begin with that path (the package.json has no
    // lockfile) are not read for the summary at all.
    expect(online.warnings.some((text) => text.startsWith(`${dir}/package.json: no matching lockfile found`))).toBe(true);
    expect(uncheckedDependenciesWarning(`${dir}/package.json: no matching lockfile found`)).toBeUndefined();
    expect(uncheckedDependenciesWarning("a: 5 entries have no exact version (a range such as >=, or none) and were not checked for known vulnerabilities/requirements.txt: 1 entry has no exact version (a range such as >=, or none) and was not checked for known vulnerabilities")).toBeUndefined();
  });
});
