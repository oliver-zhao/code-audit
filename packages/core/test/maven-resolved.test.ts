import fs from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { MAX_TEXT_FILE_BYTES, inventory } from "../src/inventory.js";
import { MAVEN_RESOLVED_LIMITS, mavenListMismatches, parseMavenResolvedList, type MavenResolvedList } from "../src/mavenResolved.js";
import { effectiveFindings, effectiveHotspots, loadRun } from "../src/runstore.js";
import { collectDependencies, parseLockfile, runSca, type HttpClient } from "../src/sca.js";
import { scanProject } from "../src/scan.js";
import { buildUploadPayload } from "../src/upload.js";
import { verifyFix } from "../src/fixVerify.js";
import { cleanup, makeTempDir, writeFile } from "./helpers.js";

// A resolved dependency list next to a pom.xml (dependency-tree.json of
// `mvn dependency:tree`, lockfile.json of maven-lockfile) is the lockfile
// Maven does not have: with it the transitive dependencies are checked and
// the run is no longer `deps_unresolved`. A list that does not match the
// pom is never trusted silently.

const temp = makeTempDir("maven-resolved");
afterAll(() => cleanup(temp));

const RECORDED = path.join(import.meta.dirname, "recorded", "maven-resolved");
const recorded = (name: string): string => fs.readFileSync(path.join(RECORDED, `spring-boot-4.0.10.${name}`), "utf8");

const POM = `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>shop</artifactId>
  <version>1.0.0</version>
  <properties>
    <web.version>2.3.0</web.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency><groupId>org.example</groupId><artifactId>db-driver</artifactId><version>9.1</version></dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency><groupId>org.example</groupId><artifactId>web</artifactId><version>\${web.version}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>db-driver</artifactId><scope>runtime</scope></dependency>
    <dependency><groupId>org.example</groupId><artifactId>servlet-api</artifactId><version>6.0</version><scope>provided</scope></dependency>
    <dependency><groupId>org.example</groupId><artifactId>annotations</artifactId><version>1.1</version><optional>true</optional></dependency>
    <dependency><groupId>org.example</groupId><artifactId>testkit</artifactId><version>5.0</version><scope>test</scope></dependency>
  </dependencies>
</project>
`;

interface Node {
  groupId: string;
  artifactId: string;
  version: string;
  type: string;
  scope: string;
  classifier: string;
  optional: string;
  children?: Node[];
}
const node = (artifactId: string, version: string, scope: string, children: Node[] = [], optional = false): Node => ({
  groupId: "org.example",
  artifactId,
  version,
  type: "jar",
  scope,
  classifier: "",
  optional: String(optional),
  ...(children.length > 0 ? { children } : {}),
});

/** What `mvn dependency:tree -DoutputType=json` writes for POM. */
function tree(change: (children: Node[]) => Node[] = (children) => children, project = "shop"): string {
  return JSON.stringify(
    {
      groupId: "com.example",
      artifactId: project,
      version: "1.0.0",
      type: "jar",
      scope: "",
      classifier: "",
      optional: "false",
      children: change([
        node("web", "2.3.0", "compile", [node("http-core", "4.4.1", "compile", [node("codec", "1.9", "compile")]), node("json", "2.0.1", "compile")]),
        node("db-driver", "9.1", "runtime", [node("checker", "3.3", "runtime")]),
        node("servlet-api", "6.0", "provided"),
        node("annotations", "1.1", "compile", [], true),
        node("testkit", "5.0", "test", [node("asserts", "3.2", "test")]),
      ]),
    },
    null,
    2,
  );
}

/** The same project as maven-lockfile writes it (lockFileVersion 1). */
function lockfile(): string {
  const entry = (artifactId: string, version: string, scope: string, included: boolean, children: unknown[] = [], selected = version) => ({
    groupId: "org.example",
    artifactId,
    version,
    checksumAlgorithm: "SHA-256",
    checksum: "0".repeat(64),
    scope,
    resolved: `https://repo.maven.apache.org/maven2/org/example/${artifactId}/${version}/${artifactId}-${version}.jar`,
    selectedVersion: selected,
    included,
    id: `org.example:${artifactId}:${version}`,
    children,
  });
  return JSON.stringify(
    {
      artifactId: "shop",
      groupId: "com.example",
      version: "1.0.0",
      lockFileVersion: 1,
      dependencies: [
        entry("annotations", "1.1", "compile", true),
        entry("db-driver", "9.1", "runtime", true, [entry("checker", "3.3", "runtime", true)]),
        entry("servlet-api", "6.0", "provided", true),
        entry("testkit", "5.0", "test", true, [
          entry("asserts", "3.2", "test", true),
          // Lost the mediation against web's json 2.0.1: not in the build.
          entry("json", "1.0.0", "test", false, [], "2.0.1"),
        ]),
        entry("web", "2.3.0", "compile", true, [
          entry("http-core", "4.4.1", "compile", true, [entry("codec", "1.9", "compile", true)]),
          entry("json", "2.0.1", "compile", true),
        ]),
      ],
      mavenPlugins: [],
      metaData: { config: { mavenLockfileVersion: "5.5.0" } },
    },
    null,
    2,
  );
}

function project(name: string, files: Record<string, string>): string {
  const root = path.join(temp, name);
  for (const [rel, content] of Object.entries(files)) writeFile(root, rel, content);
  return root;
}

const show = (packages: Array<{ name: string; version: string; file: string; direct: boolean; scope?: string }>): string[] =>
  packages.map((pkg) => `${pkg.file} ${pkg.name.replace("org.example:", "")}@${pkg.version} ${pkg.direct ? "direct" : "transitive"} ${pkg.scope}`).sort();

const ALL = [
  "annotations@1.1 direct optional",
  "asserts@3.2 transitive dev",
  "checker@3.3 transitive runtime",
  "codec@1.9 transitive runtime",
  "db-driver@9.1 direct runtime",
  "http-core@4.4.1 transitive runtime",
  "json@2.0.1 transitive runtime",
  "servlet-api@6.0 direct dev",
  "testkit@5.0 direct dev",
  "web@2.3.0 direct runtime",
];

/** OSV.dev with one advisory, for the transitive `codec`. */
function osv(): HttpClient & { queried: string[] } {
  const queried: string[] = [];
  return {
    queried,
    async postJson(_url, body) {
      const queries = (body as { queries: Array<{ package: { name: string }; version: string }> }).queries;
      for (const query of queries) queried.push(`${query.package.name}@${query.version}`);
      return { results: queries.map((query) => (query.package.name === "org.example:codec" ? { vulns: [{ id: "GHSA-aaaa-bbbb-cccc" }] } : {})) };
    },
    async getJson() {
      return { id: "GHSA-aaaa-bbbb-cccc", summary: "codec decodes too much", database_specific: { severity: "HIGH" } };
    },
    async getText() {
      throw new Error("nothing is fetched from Maven Central for this pom");
    },
  };
}

function uploadIncomplete(run: Awaited<ReturnType<typeof scanProject>>): string[] {
  const loaded = loadRun(run.runDir);
  return buildUploadPayload({
    runId: loaded.runId,
    run: loaded.run,
    findings: effectiveFindings(loaded),
    hotspots: effectiveHotspots(loaded),
    coverage: loaded.coverage,
  }).payload.run.incomplete;
}

describe("the two formats", () => {
  it("reads the JSON of mvn dependency:tree: every artifact once, direct ones marked, scope mapped", () => {
    const list = parseMavenResolvedList(tree(), "dependency-tree.json") as MavenResolvedList;
    expect(list.format).toBe("dependency-tree");
    expect(list.project).toEqual({ groupId: "com.example", artifactId: "shop", version: "1.0.0" });
    expect(show(list.packages)).toEqual(ALL.map((text) => `dependency-tree.json ${text}`));
    expect(list.packages.every((pkg) => pkg.ecosystem === "Maven" && pkg.manager === "maven")).toBe(true);
    // test and provided are development dependencies.
    expect(list.packages.filter((pkg) => pkg.dev).map((pkg) => pkg.name).sort()).toEqual(["org.example:asserts", "org.example:servlet-api", "org.example:testkit"]);
    // The line is where the artifact is first named.
    const lines = tree().split("\n");
    for (const pkg of list.packages) expect(lines[pkg.line - 1]).toContain(`"artifactId": "${pkg.name.split(":")[1]}"`);
  });

  it("reads the lockfile of maven-lockfile and leaves out what lost the version mediation", () => {
    const list = parseMavenResolvedList(lockfile(), "lockfile.json") as MavenResolvedList;
    expect(list.format).toBe("maven-lockfile");
    // maven-lockfile does not record <optional>.
    expect(show(list.packages)).toEqual(ALL.map((text) => `lockfile.json ${text.replace("direct optional", "direct runtime")}`).sort());
    expect(list.packages.some((pkg) => pkg.version === "1.0.0")).toBe(false);
  });

  it("an artifact under two scopes takes the one that reaches furthest", () => {
    const list = parseMavenResolvedList(
      tree((children) => [...children, node("extra", "1.0", "test", [node("json", "2.0.1", "test"), node("asserts", "3.2", "compile")])]),
      "dependency-tree.json",
    ) as MavenResolvedList;
    const scope = (name: string): string | undefined => list.packages.find((pkg) => pkg.name === `org.example:${name}`)?.scope;
    expect(scope("json")).toBe("runtime");
    expect(scope("asserts")).toBe("runtime");
    expect(list.packages.find((pkg) => pkg.name === "org.example:asserts")?.dev).toBeUndefined();
  });

  it("a project without dependencies is an empty list", () => {
    const list = parseMavenResolvedList(JSON.stringify({ groupId: "com.example", artifactId: "shop", version: "1.0.0", type: "pom" }), "dependency-tree.json");
    expect(list).toMatchObject({ packages: [] });
  });

  it.each([
    ["not JSON", "{ nope", "is not valid JSON"],
    ["an array", "[]", "is not a JSON object"],
    ["no project", JSON.stringify({ children: [] }), "does not name the project"],
    ["children that are no list", JSON.stringify({ groupId: "g", artifactId: "a", version: "1", children: {} }), "has no children list"],
    ["an entry without a version", JSON.stringify({ groupId: "g", artifactId: "a", version: "1", children: [{ groupId: "x", artifactId: "y" }] }), "without a usable groupId, artifactId and version"],
    ["an entry that is no object", JSON.stringify({ groupId: "g", artifactId: "a", version: "1", children: ["x:y:1"] }), "an entry that is not an object"],
    ["a coordinate with markup", JSON.stringify({ groupId: "g", artifactId: "a", version: "1", children: [{ groupId: "x", artifactId: "<y>", version: "1" }] }), "without a usable"],
    ["a scope that is no text", JSON.stringify({ groupId: "g", artifactId: "a", version: "1", children: [{ groupId: "x", artifactId: "y", version: "1", scope: 3 }] }), "scope is not a text"],
  ])("does not use a dependency-tree.json that is %s", (_what, content, problem) => {
    const list = parseMavenResolvedList(content, "dependency-tree.json");
    expect("problem" in list && list.problem).toContain(problem);
  });

  it.each([
    ["another lockFileVersion", { artifactId: "a", groupId: "g", version: "1", lockFileVersion: 2, dependencies: [] }, "only version 1"],
    ["no dependencies list", { artifactId: "a", groupId: "g", version: "1", lockFileVersion: 1 }, "has no dependencies list"],
    ["an included that is neither", { artifactId: "a", groupId: "g", version: "1", lockFileVersion: 1, dependencies: [{ groupId: "x", artifactId: "y", version: "1", included: "yes" }] }, "`included`"],
  ])("does not use a lockfile.json with %s", (_what, content, problem) => {
    const list = parseMavenResolvedList(JSON.stringify(content), "lockfile.json");
    expect("problem" in list && list.problem).toContain(problem);
  });

  it("stops at its limits instead of reading a part", () => {
    let deep: Node = node("leaf", "1", "compile");
    for (let index = 0; index < MAVEN_RESOLVED_LIMITS.maxDepth + 1; index += 1) deep = node(`n${index}`, "1", "compile", [deep]);
    const nested = parseMavenResolvedList(tree(() => [deep]), "dependency-tree.json");
    expect("problem" in nested && nested.problem).toContain("nested deeper");
  });

  it("parseLockfile reads both names, and says why a file is not a list", () => {
    expect(parseLockfile("a/dependency-tree.json", tree()).packages).toHaveLength(10);
    expect(parseLockfile("a/lockfile.json", lockfile()).packages).toHaveLength(10);
    const broken = parseLockfile("a/lockfile.json", "{}");
    expect(broken.packages).toEqual([]);
    expect(broken.warnings.join("\n")).toContain("a/lockfile.json: not a resolved Maven dependency list that can be read");
  });
});

describe("a list is compared with its pom.xml", () => {
  const list = parseMavenResolvedList(tree(), "dependency-tree.json") as MavenResolvedList;
  const pom = {
    groupId: "com.example",
    artifactId: "shop",
    packages: [
      { name: "org.example:web", version: "2.3.0" },
      { name: "org.example:testkit", version: "5.0" },
    ],
    unresolved: ["org.example:db-driver"],
  };
  it("matches when every direct dependency of the pom is in it with that version", () => {
    expect(mavenListMismatches(list, pom)).toEqual([]);
    // What the pom inherits from a parent is in the list only.
    expect(mavenListMismatches(list, { ...pom, packages: [], unresolved: [] })).toEqual([]);
    // A version the pom leaves open is compared by name.
    expect(mavenListMismatches(list, { ...pom, packages: [{ name: "org.example:web", version: "[2.0,3.0)" }] })).toEqual([]);
    // A property the pom does not resolve says nothing about the project.
    expect(mavenListMismatches(list, { ...pom, artifactId: "${name}", groupId: "${group}" })).toEqual([]);
  });
  it("names what is missing, what differs and whose list it is", () => {
    expect(mavenListMismatches(list, { ...pom, packages: [{ name: "org.example:web", version: "2.4.0" }, { name: "org.example:new", version: "1" }] })).toEqual([
      "org.example:web is 2.4.0 in the pom and 2.3.0 in the list",
      "org.example:new is not in it",
    ]);
    expect(mavenListMismatches(list, { ...pom, unresolved: ["org.example:gone"] })).toEqual(["org.example:gone is not in it"]);
    expect(mavenListMismatches(list, { ...pom, artifactId: "other" })).toEqual(["it was written for com.example:shop"]);
    expect(mavenListMismatches(list, { ...pom, groupId: "org.other" })).toEqual(["it was written for com.example:shop"]);
  });
});

describe("a pom.xml with a list next to it", () => {
  it.each([
    ["dependency-tree.json", tree()],
    ["lockfile.json", lockfile()],
  ])("%s: the transitive dependencies are checked and nothing is unresolved", async (name, content) => {
    const root = project(`with-${name}`, { "backend/pom.xml": POM, [`backend/${name}`]: content });
    const http = osv();
    const result = await runSca({ root, inventory: inventory(root), http });
    expect(show(result.packages)).toEqual(
      ALL.map((text) => `backend/${name} ${name === "lockfile.json" ? text.replace("direct optional", "direct runtime") : text}`).sort(),
    );
    expect(http.queried).toContain("org.example:codec@1.9");
    expect(result.findings.map((finding) => `${finding.package}@${finding.installedVersion} ${finding.file} ${finding.dependencyScope}`)).toEqual([
      `org.example:codec@1.9 backend/${name} runtime`,
    ]);
    expect(result.findings[0]?.startLine).toBeGreaterThan(1);
    expect(result.warnings).toEqual([]);
    expect(result.unresolvedManifests).toEqual([]);
    expect(result.unchecked).toEqual([]);
    expect(collectDependencies({ root, inventory: inventory(root) }).incomplete).toEqual([]);
  });

  it("the upload of such a run has no deps_unresolved, and the list is a lockfile of the inventory", async () => {
    const root = project("upload-with", { "pom.xml": POM, "dependency-tree.json": tree() });
    const inv = inventory(root);
    expect(inv.lockfiles).toEqual([{ relPath: "dependency-tree.json", type: "maven", isLockfile: true }]);
    expect(inv.files.find((file) => file.relPath === "dependency-tree.json")).toMatchObject({ kind: "lockfile", scannable: false });
    const run = await scanProject({ root, out: path.join(temp, "out-with"), engines: ["builtin"], http: osv() });
    expect(run.findings.filter((finding) => finding.package).map((finding) => finding.package)).toEqual(["org.example:codec"]);
    expect(run.warnings.filter((warning) => /pom\.xml|dependency-tree/.test(warning))).toEqual([]);
    expect(uploadIncomplete(run)).not.toContain("deps_unresolved");
    // The SBOM of the run is complete and lists the transitive ones.
    expect(run.dependencies?.summary.incomplete ?? []).toEqual([]);
  });

  it("offline, a version the pom leaves to a parent POM is not a mismatch", async () => {
    const pom = POM.replace("<groupId>com.example</groupId>", "<parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>7</version></parent>\n  <groupId>com.example</groupId>").replace(
      /<dependencyManagement>[\s\S]*<\/dependencyManagement>/,
      "",
    );
    const root = project("offline", { "pom.xml": pom, "dependency-tree.json": tree() });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.packages).toHaveLength(10);
    expect(collected.warnings).toEqual([]);
    expect(collected.unresolvedManifests).toEqual([]);
    expect(collected.unchecked).toEqual([]);
    expect(collected.incomplete).toEqual([]);
  });

  it("dependency-tree.json comes first when both are there", () => {
    const root = project("both", { "pom.xml": POM, "dependency-tree.json": tree(), "lockfile.json": lockfile() });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(new Set(collected.packages.map((pkg) => pkg.file))).toEqual(new Set(["dependency-tree.json"]));
    expect(collected.warnings).toEqual([]);
  });

  it("every module is read with the list of its own directory", () => {
    const module = (artifactId: string): string => POM.replace("<artifactId>shop</artifactId>", `<artifactId>${artifactId}</artifactId>`);
    const root = project("modules", {
      "pom.xml": "<project><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version><packaging>pom</packaging></project>",
      "dependency-tree.json": JSON.stringify({ groupId: "com.example", artifactId: "parent", version: "1.0.0", type: "pom", scope: "", classifier: "", optional: "false" }),
      "api/pom.xml": module("api"),
      "api/dependency-tree.json": tree(undefined, "api"),
      "worker/pom.xml": module("worker"),
    });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.packages.filter((pkg) => pkg.file === "api/dependency-tree.json")).toHaveLength(10);
    expect(collected.packages.filter((pkg) => pkg.file === "worker/pom.xml")).toHaveLength(5);
    // Only the module without a list is incomplete.
    expect(collected.incomplete.map((item) => item.file)).toEqual(["worker/pom.xml"]);
    expect(collected.unresolvedManifests).toHaveLength(1);
    expect(collected.unresolvedManifests[0]).toMatch(/^worker\/pom\.xml: Maven has no lockfile/);
  });
});

describe("a list that does not match is not trusted silently", () => {
  it("a pom that moved on: a warning, both are checked, and the run stays deps_unresolved", async () => {
    // web was raised to 2.4.0 and `fresh` was added; the list is the old one.
    const pom = POM.replace("<web.version>2.3.0</web.version>", "<web.version>2.4.0</web.version>").replace(
      "</dependencies>\n</project>",
      "  <dependency><groupId>org.example</groupId><artifactId>fresh</artifactId><version>0.1</version></dependency>\n  </dependencies>\n</project>",
    );
    const root = project("stale", { "pom.xml": pom, "dependency-tree.json": tree() });
    const http = osv();
    const run = await scanProject({ root, out: path.join(temp, "out-stale"), engines: ["builtin"], http });
    const stale = run.warnings.filter((warning) => warning.includes("does not match"));
    expect(stale).toHaveLength(1);
    expect(stale[0]).toMatch(/^pom\.xml: dependency-tree\.json does not match this pom\.xml \(unresolved transitive dependencies\): /);
    expect(stale[0]).toContain("an artifact that Maven relocated is listed under its new coordinates");
    expect((stale[0] as string).length).toBeLessThan(500);
    expect(stale[0]).toContain("org.example:web is 2.4.0 in the pom and 2.3.0 in the list");
    expect(stale[0]).toContain("org.example:fresh is not in it");
    expect(stale[0]).toContain("docs/maven.md");
    // Both: the list (with the transitive finding) and the pom's own.
    expect(http.queried).toEqual(expect.arrayContaining(["org.example:web@2.3.0", "org.example:web@2.4.0", "org.example:fresh@0.1", "org.example:codec@1.9"]));
    expect(run.findings.filter((finding) => finding.package).map((finding) => finding.package)).toEqual(["org.example:codec"]);
    expect((run.run.sca as { unresolvedManifests: string[] }).unresolvedManifests).toEqual(stale);
    expect(uploadIncomplete(run)).toContain("deps_unresolved");
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.incomplete).toEqual([
      { file: "pom.xml", reason: "Maven: dependency-tree.json does not match this pom.xml (out of date?); the dependencies taken from it may not be the ones of the build" },
    ]);
    // The "no lockfile" text is not there as well: the stale warning stands for it.
    expect(run.warnings.some((warning) => warning.includes("Maven has no lockfile"))).toBe(false);
  });

  it("the list of another project", () => {
    const root = project("foreign", { "pom.xml": POM, "dependency-tree.json": tree(undefined, "billing") });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.warnings[0]).toContain("does not match this pom.xml (unresolved transitive dependencies): it was written for com.example:billing");
    expect(collected.unresolvedManifests).toHaveLength(1);
    expect(collected.incomplete).toHaveLength(1);
  });

  it.each([
    ["not JSON", "dependency-tree.json", '{ "groupId": "com.example", "artifactId": "shop", ', "is not valid JSON"],
    ["a later lockFileVersion", "lockfile.json", JSON.stringify({ groupId: "com.example", artifactId: "shop", lockFileVersion: 9, dependencies: [] }), "only version 1"],
    ["cut short", "dependency-tree.json", tree().slice(0, 400), "is not valid JSON"],
  ])("a list that is %s is not used, and the pom is read as without one", (_what, name, content, problem) => {
    const root = project(`unusable-${_what.replace(/\W/g, "")}`, { "pom.xml": POM, [name]: content });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    const plain = collectDependencies({ root: project(`plain-${_what.replace(/\W/g, "")}`, { "pom.xml": POM }), inventory: inventory(path.join(temp, `plain-${_what.replace(/\W/g, "")}`)) });
    expect(collected.packages).toEqual(plain.packages);
    expect(collected.incomplete).toEqual(plain.incomplete);
    expect(collected.unresolvedManifests).toEqual(plain.unresolvedManifests);
    expect(collected.warnings).toEqual([...plain.warnings, `${name}: not used as the resolved dependency list of pom.xml: it ${collected.warnings.at(-1)?.split(": it ")[1]}`]);
    expect(collected.warnings.at(-1)).toContain(problem);
  });

  it("a list the inventory did not take (too large) is said out loud", () => {
    const root = project("large", { "pom.xml": POM, "dependency-tree.json": `${tree()}${" ".repeat(MAX_TEXT_FILE_BYTES)}` });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.packages).toHaveLength(5);
    expect(collected.warnings.join("\n")).toMatch(/dependency-tree\.json: not read as the resolved dependency list of pom\.xml \(file exceeds the 1 MB limit\)/);
    expect(collected.unresolvedManifests).toHaveLength(1);
  });

  it("a dependency-tree.json that is something else is said out loud; another tool's lockfile.json is left alone", () => {
    const root = project("other-files", { "pom.xml": POM, "dependency-tree.json": '["web"]', "lockfile.json": '{"packages":{}}' });
    const inv = inventory(root);
    expect(inv.lockfiles).toEqual([]);
    const collected = collectDependencies({ root, inventory: inv });
    expect(collected.warnings.filter((warning) => warning.includes("dependency-tree.json: not read"))).toHaveLength(1);
    expect(collected.warnings.some((warning) => warning.startsWith("lockfile.json"))).toBe(false);
    expect(collected.packages).toHaveLength(5);
  });

  it("a list without a pom.xml next to it is not read", () => {
    const root = project("orphan", { "docs/dependency-tree.json": tree() });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.packages).toEqual([]);
    expect(collected.warnings).toEqual([
      "docs/dependency-tree.json: a resolved Maven dependency list without a pom.xml next to it; it was not read, and its dependencies were not checked (a list is read together with the pom.xml of its directory)",
    ]);
    // A dependency file that was not resolved.
    expect(collected.unresolvedManifests).toEqual(collected.warnings);
    expect(collected.incomplete).toHaveLength(1);
  });

  it("a pom.xml that the scan did not read leaves its list unread, and the run unresolved", () => {
    const root = project("large-pom", { "pom.xml": `${POM}<!--${"x".repeat(MAX_TEXT_FILE_BYTES)}-->`, "dependency-tree.json": tree() });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.packages).toEqual([]);
    expect(collected.warnings.join("\n")).toContain("without a pom.xml next to it (pom.xml was not read: file exceeds the 1 MB limit)");
    expect(collected.unresolvedManifests).toHaveLength(1);
  });

  it("a dependency-tree.json that cannot be read does not hide a lockfile.json that can", () => {
    const root = project("second", { "pom.xml": POM, "dependency-tree.json": '{ "groupId": "com.example", "artifactId": "shop", ', "lockfile.json": lockfile() });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(new Set(collected.packages.map((pkg) => pkg.file))).toEqual(new Set(["lockfile.json"]));
    expect(collected.packages).toHaveLength(10);
    expect(collected.warnings).toEqual(["dependency-tree.json: not used as the resolved dependency list of pom.xml: it is not valid JSON"]);
    expect(collected.unresolvedManifests).toEqual([]);
    expect(collected.incomplete).toEqual([]);
  });

  it("a list that names its project with something that is no coordinate is not used", () => {
    const hostile = JSON.parse(tree()) as { groupId: string };
    hostile.groupId = `com.example\n\u001b[2K${"A".repeat(5000)}`;
    const root = project("hostile", { "pom.xml": POM, "dependency-tree.json": JSON.stringify(hostile) });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.packages).toHaveLength(5);
    expect(collected.warnings.at(-1)).toBe(
      "dependency-tree.json: not used as the resolved dependency list of pom.xml: it names its project with a groupId, artifactId or version that is not a coordinate",
    );
    expect(collected.warnings.every((warning) => warning.length < 600)).toBe(true);
  });
});

describe("the rest of the tool reads a list with its pom", () => {
  it("verify-fix checks a finding of a list again, and does not take an unread list for a fix", async () => {
    const root = project("verify", { "pom.xml": POM, "dependency-tree.json": tree() });
    const out = path.join(temp, "out-verify");
    const run = await scanProject({ root, out, engines: ["builtin"], http: osv() });
    const finding = run.findings.find((item) => item.package === "org.example:codec");
    if (!finding) throw new Error("no finding for codec");
    // Another version that is affected as well.
    fs.writeFileSync(path.join(root, "dependency-tree.json"), tree().replace('"version": "1.9"', '"version": "1.9.5"'));
    const http = osv();
    const still = (await verifyFix(run.runDir, finding.id, { root, http })).checks[0];
    expect(http.queried).toContain("org.example:codec@1.9.5");
    expect(still).toMatchObject({ result: "still_vulnerable" });
    // Gone from the build.
    fs.writeFileSync(path.join(root, "dependency-tree.json"), tree((children) => children.filter((child) => child.artifactId !== "web")));
    fs.writeFileSync(path.join(root, "pom.xml"), POM.replace(/\s*<dependency><groupId>org\.example<\/groupId><artifactId>web<\/artifactId>.*<\/dependency>/, ""));
    const fixed = (await verifyFix(run.runDir, finding.id, { root, http: osv() })).checks[0];
    expect(fixed).toMatchObject({ result: "not_detected" });
  });

  it("a pom.xml that another scanner covered: its warning as before without a list, none with one, and the names of the list", async () => {
    const plain = project("covered-plain", { "pom.xml": POM });
    const without = await runSca({ root: plain, inventory: inventory(plain), http: osv(), skipLockfiles: ["pom.xml"], parseSkippedLockfiles: true });
    expect(without.packages).toEqual([]);
    expect(without.warnings).toHaveLength(1);
    expect(without.warnings[0]).toMatch(/^pom\.xml: Maven has no lockfile/);
    expect(without.unresolvedManifests).toHaveLength(1);
    const listed = project("covered-list", { "pom.xml": POM, "dependency-tree.json": tree() });
    const http = osv();
    const withList = await runSca({ root: listed, inventory: inventory(listed), http, skipLockfiles: ["pom.xml"], parseSkippedLockfiles: true });
    // The other scanner reports the advisories of this pom.
    expect(http.queried).toEqual([]);
    expect(withList.findings).toEqual([]);
    expect(withList.warnings).toEqual([]);
    expect(withList.unresolvedManifests).toEqual([]);
    expect(withList.coveredPackages).toHaveLength(10);
    const stale = project("covered-stale", { "pom.xml": POM.replace("<web.version>2.3.0", "<web.version>2.4.0"), "dependency-tree.json": tree() });
    const withStale = await runSca({ root: stale, inventory: inventory(stale), http: osv(), skipLockfiles: ["pom.xml"], parseSkippedLockfiles: true });
    expect(withStale.warnings).toHaveLength(1);
    expect(withStale.warnings[0]).toContain("does not match this pom.xml");
    expect(withStale.unresolvedManifests).toHaveLength(1);
  });

  it("two artifacts with one artifactId get their own lines", () => {
    const content = tree((children) => [...children, { ...node("web", "7.0", "compile"), groupId: "org.other" }]);
    const list = parseMavenResolvedList(content, "dependency-tree.json") as MavenResolvedList;
    const lines = content.split("\n");
    const other = list.packages.find((pkg) => pkg.name === "org.other:web");
    const first = list.packages.find((pkg) => pkg.name === "org.example:web");
    expect(other?.line).not.toBe(first?.line);
    expect(lines[(other?.line ?? 0) - 2]).toContain('"groupId": "org.other"');
    expect(lines[(other?.line ?? 0) - 1]).toContain('"artifactId": "web"');
  });

  it("reads a lockfile.json that maven-lockfile 6 wrote (parentPom, boms, repositoryId on an entry)", () => {
    const six = JSON.parse(lockfile()) as { pom: unknown; boms: unknown[]; dependencies: Array<Record<string, unknown>> };
    six.pom = { groupId: "com.example", artifactId: "shop", version: "1.0.0", relativePath: "pom.xml" };
    six.boms = [];
    for (const entry of six.dependencies) Object.assign(entry, { repositoryId: "central", parentPom: { groupId: "org.example", artifactId: "root", version: "1" }, boms: [] });
    expect((parseMavenResolvedList(JSON.stringify(six), "lockfile.json") as MavenResolvedList).packages).toHaveLength(10);
  });
});

describe("without a list a pom.xml is read as in 0.8.1", () => {
  it("direct dependencies only, one warning that says why and what to do, and deps_unresolved", async () => {
    const root = project("plain", { "pom.xml": POM });
    const http = osv();
    const run = await scanProject({ root, out: path.join(temp, "out-plain"), engines: ["builtin"], http });
    expect(http.queried.sort()).toEqual([
      "org.example:annotations@1.1",
      "org.example:db-driver@9.1",
      "org.example:servlet-api@6.0",
      "org.example:testkit@5.0",
      "org.example:web@2.3.0",
    ]);
    expect(run.findings.filter((finding) => finding.package)).toEqual([]);
    const maven = run.warnings.filter((warning) => warning.startsWith("pom.xml: "));
    expect(maven).toEqual([
      "pom.xml: Maven has no lockfile: only the direct dependencies of this pom.xml are checked (unresolved transitive dependencies). For the transitive ones, commit dependency-tree.json (mvn dependency:tree -DoutputType=json -DoutputFile=dependency-tree.json) or the lockfile.json of maven-lockfile next to it: docs/maven.md",
    ]);
    // Maven has no lockfile that could be "not found".
    expect(run.warnings.some((warning) => warning.includes("no matching lockfile found"))).toBe(false);
    expect(uploadIncomplete(run)).toContain("deps_unresolved");
    const collected = collectDependencies({ root, inventory: inventory(root) });
    expect(collected.incomplete).toEqual([{ file: "pom.xml", reason: "Maven: direct dependencies of this pom.xml only (no transitive resolution)" }]);
    // provided stays what the pom parser has always made of it.
    expect(show(collected.packages)).toEqual([
      "pom.xml annotations@1.1 direct optional",
      "pom.xml db-driver@9.1 direct runtime",
      "pom.xml servlet-api@6.0 direct runtime",
      "pom.xml testkit@5.0 direct dev",
      "pom.xml web@2.3.0 direct runtime",
    ]);
  });
});

describe("a real Spring Boot project (spring-boot-starter-parent 4.0.10, lists written by Maven 3.9.16)", () => {
  const direct = 11;
  const resolved = 126;
  it.each([
    ["dependency-tree.json", "dependency-tree.json"],
    ["lockfile.json", "lockfile.json"],
  ])("%s: 11 direct and 115 transitive dependencies, nothing unresolved", async (name, fixture) => {
    const root = project(`spring-${name}`, { "pom.xml": recorded("pom.xml"), [name]: recorded(fixture) });
    // Offline, and with a Maven Central that has none of the parent POMs:
    // the versions that spring-boot-dependencies manages are then compared
    // by name. (With the real one they are compared by version; see
    // docs/maven.md for that run.)
    for (const offline of [true, false]) {
      const result = await runSca({
        root,
        inventory: inventory(root),
        offline,
        http: {
          async postJson(_url, body) {
            return { results: (body as { queries: unknown[] }).queries.map(() => ({})) };
          },
          async getJson() {
            return {};
          },
        },
      });
      expect(result.packages).toHaveLength(resolved);
      expect(result.packages.filter((pkg) => pkg.direct)).toHaveLength(direct);
      expect(result.packages.every((pkg) => pkg.file === name)).toBe(true);
      expect(result.unresolvedManifests).toEqual([]);
      expect(result.unchecked).toEqual([]);
      expect(result.warnings.filter((warning) => !warning.startsWith("Maven: ") && !/offline/i.test(warning))).toEqual([]);
    }
  });

  it("both lists name the same 126 artifacts", () => {
    const names = (name: string): string[] =>
      (parseMavenResolvedList(recorded(name), name) as MavenResolvedList).packages.map((pkg) => `${pkg.name}@${pkg.version} ${pkg.direct} ${pkg.scope === "optional" ? "runtime" : pkg.scope}`).sort();
    expect(names("dependency-tree.json")).toEqual(names("lockfile.json"));
    expect(names("dependency-tree.json")).toHaveLength(resolved);
  });

  it("without the list: the 11 direct dependencies, as before", () => {
    const root = project("spring-plain", { "pom.xml": recorded("pom.xml") });
    const collected = collectDependencies({ root, inventory: inventory(root) });
    // Offline only the two with a version in the pom are known.
    expect(collected.packages.map((pkg) => pkg.name)).toEqual(["io.jsonwebtoken:jjwt-api", "io.jsonwebtoken:jjwt-impl"]);
    expect(collected.unchecked).toEqual([{ file: "pom.xml", count: 9, kind: "maven-unresolved" }]);
    expect(collected.incomplete).toHaveLength(1);
  });
});
