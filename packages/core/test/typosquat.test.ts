import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { inventory } from "../src/inventory.js";
import { scanProject } from "../src/scan.js";
import type { ScaPackage } from "../src/sca.js";
import {
  TyposquatMatcher,
  allowedDistance,
  defaultPopularPackagesFile,
  editDistance,
  loadPopularPackages,
  packageJsonDependencies,
  parsePopularPackages,
  runTyposquat,
  skeleton,
  typosquatKey,
  type PopularPackages,
} from "../src/typosquat.js";
import { CLI, cleanup, makeTempDir, writeFile } from "./helpers.js";
// Plain JavaScript helpers of the generator (no network is used).
import { assemble, rankNames, render } from "../../../scripts/gen-popular-packages.mjs";

const temp = makeTempDir("typosquat");
afterAll(() => cleanup(temp));

const SAMPLE: PopularPackages = {
  sample: true,
  ecosystems: {
    npm: {
      names: ["react", "lodash", "express", "@types/node", "@babel/core", "chalk", "node-fetch", "highlight.js", "lodash.merge", "ms", "preact-known"],
      targets: 10,
    },
    PyPI: { names: ["requests", "python-dateutil", "numpy", "pyyaml", "urllib3"], targets: 5 },
    Go: { names: ["github.com/sirupsen/logrus", "golang.org/x/net", "github.com/stretchr/testify"], targets: 3 },
    Maven: { names: ["com.fasterxml.jackson.core:jackson-databind", "org.slf4j:slf4j-api"], targets: 2 },
    NuGet: { names: ["newtonsoft.json", "serilog"], targets: 2 },
    "crates.io": { names: ["serde", "tokio", "serde_json"], targets: 3 },
  },
};

describe("distance and name forms", () => {
  it("computes the optimal-string-alignment distance", () => {
    expect(editDistance("lodash", "lodash")).toBe(0);
    expect(editDistance("lodash", "lodahs")).toBe(1); // transposition
    expect(editDistance("lodash", "lodas")).toBe(1);
    expect(editDistance("lodash", "llodash")).toBe(1);
    expect(editDistance("express", "exprss")).toBe(1);
    expect(editDistance("requests", "reqests1")).toBe(2);
    expect(editDistance("abcdef", "uvwxyz", 2)).toBe(3); // stops past the limit
    expect(editDistance("", "abc")).toBe(3);
  });

  it("allows distance 2 only from length 8 and nothing below length 4", () => {
    expect(allowedDistance(3, 3)).toBe(0);
    expect(allowedDistance(4, 9)).toBe(1);
    expect(allowedDistance(5, 6)).toBe(1);
    expect(allowedDistance(8, 9)).toBe(2);
  });

  it("normalizes per ecosystem and folds look-alike characters", () => {
    expect(typosquatKey("Python_DateUtil", "PyPI")).toBe("python-dateutil");
    expect(typosquatKey("Serde_Json", "crates.io")).toBe("serde-json");
    expect(typosquatKey("github.com/Foo/bar/v3", "Go")).toBe("github.com/foo/bar");
    expect(typosquatKey("Newtonsoft.Json", "NuGet")).toBe("newtonsoft.json");
    expect(skeleton("1odash")).toBe(skeleton("lodash"));
    expect(skeleton("l\u043edash")).toBe(skeleton("lodash")); // Cyrillic o
    expect(skeleton("modern")).toBe(skeleton("modem"));
    expect(skeleton("caf\u00e9")).toBe("cafe");
  });
});

describe("matcher", () => {
  const matcher = new TyposquatMatcher(SAMPLE);
  const hit = (name: string, eco: Parameters<TyposquatMatcher["match"]>[1]) => matcher.match(name, eco);

  it("reports typos, separators, look-alikes and affixes of popular names", () => {
    expect(hit("lodahs", "npm")).toEqual({ popular: "lodash", distance: 1, reason: "edit" });
    expect(hit("expresss", "npm")).toEqual({ popular: "express", distance: 1, reason: "edit" });
    expect(hit("1odash", "npm")).toMatchObject({ popular: "lodash", reason: "homoglyph" });
    expect(hit("lodash-merge", "npm")).toMatchObject({ popular: "lodash.merge", reason: "separator" });
    expect(hit("node-lodash", "npm")).toMatchObject({ popular: "lodash", reason: "affix" });
    expect(hit("fetch", "npm")).toMatchObject({ popular: "node-fetch", reason: "affix" });
    expect(hit("highlight", "npm")).toMatchObject({ popular: "highlight.js", reason: "affix" });
    expect(hit("reqeusts", "PyPI")).toEqual({ popular: "requests", distance: 1, reason: "edit" });
    expect(hit("python-requests", "PyPI")).toMatchObject({ popular: "requests", reason: "affix" });
    expect(hit("dateutil", "PyPI")).toMatchObject({ popular: "python-dateutil", reason: "affix" });
    expect(hit("python3-dateutil", "PyPI")).toMatchObject({ popular: "python-dateutil", reason: "affix" });
    expect(hit("node-highlight", "npm")).toBeUndefined(); // highlight.js: another affix, not a near-copy
    expect(hit("nunpy", "PyPI")).toMatchObject({ popular: "numpy", distance: 1 });
    expect(hit("Newtonsoft.Jsonn", "NuGet")).toMatchObject({ popular: "newtonsoft.json", distance: 1 });
    expect(hit("tokoi", "crates.io")).toMatchObject({ popular: "tokio", distance: 1 });
    expect(hit("serde-rs", "crates.io")).toMatchObject({ popular: "serde", reason: "affix" });
  });

  it("does not report listed names, their registry spellings or short names", () => {
    for (const [name, eco] of [
      ["lodash", "npm"],
      ["LODASH", "npm"],
      ["preact-known", "npm"], // listed, not a target
      ["mx", "npm"], // too short to compare
      ["Requests", "PyPI"],
      ["python_dateutil", "PyPI"],
      ["serde-json", "crates.io"],
      ["NewtonSoft.Json", "NuGet"],
      ["github.com/stretchr/testify/v2", "Go"],
      ["completely-unrelated-name", "npm"],
    ] as const) {
      expect([name, hit(name, eco)]).toEqual([name, undefined]);
    }
  });

  it("compares npm scopes, not names inside a known scope", () => {
    expect(hit("@typesx/node", "npm")).toEqual({ popular: "@types/node", distance: 1, reason: "scope" });
    expect(hit("@babe1/core", "npm")).toMatchObject({ popular: "@babel/core", reason: "homoglyph" });
    expect(hit("@typess/whatever", "npm")).toMatchObject({ popular: "@types/node", reason: "scope" });
    expect(hit("@types/nodee", "npm")).toBeUndefined(); // only the scope owner publishes there
    expect(hit("@evil/lodash", "npm")).toBeUndefined();
  });

  it("compares the Go host and shared-host account, not repositories of a known owner", () => {
    expect(hit("github.com/siruspen/logrus", "Go")).toEqual({
      popular: "github.com/sirupsen/logrus",
      distance: 1,
      reason: "scope",
    });
    expect(hit("golang.0rg/x/net", "Go")).toMatchObject({ popular: "golang.org/x/net", reason: "homoglyph" });
    expect(hit("github.com/sirupsen/logrux", "Go")).toBeUndefined();
    expect(hit("golang.org/x/nett", "Go")).toBeUndefined();
    expect(hit("github.com/someone/logrus", "Go")).toBeUndefined();
  });

  it("compares the Maven groupId of the same artifact", () => {
    expect(hit("com.fasterxm1.jackson.core:jackson-databind", "Maven")).toMatchObject({
      popular: "com.fasterxml.jackson.core:jackson-databind",
    });
    expect(hit("com.fasterxml.jackson.core:jackson-databnd", "Maven")).toBeUndefined();
    expect(hit("org.slf4j:slf4j-apii", "Maven")).toBeUndefined();
  });

  it("leaves out digit-only differences, rewritten short parts and short names far down the list", () => {
    const filler = Array.from({ length: 1000 }, (_, index) => `filler-package-${index}`);
    const list = new TyposquatMatcher({
      sample: true,
      ecosystems: {
        NuGet: { names: ["autofixture.xunit2"], targets: 1 },
        PyPI: { names: ["apache-airflow-providers-fab", "tensorflow-datasets", "sanic", ...filler, "pysmb"], targets: 1003 },
      },
    });
    expect(list.match("AutoFixture.Xunit3", "NuGet")).toBeUndefined();
    expect(list.match("apache-airflow-providers-ydb", "PyPI")).toBeUndefined();
    expect(list.match("tensorflow-datasetz", "PyPI")).toMatchObject({ popular: "tensorflow-datasets", distance: 1 });
    expect(list.match("tensorf1ow-datasets", "PyPI")).toMatchObject({ reason: "homoglyph" });
    expect(list.match("sanix", "PyPI")).toMatchObject({ popular: "sanic", distance: 1 }); // top 1,000
    expect(list.match("pysma", "PyPI")).toBeUndefined(); // short and ranked 1,004th
  });

  it("returns nothing for an ecosystem without a list", () => {
    const only = new TyposquatMatcher({ sample: true, ecosystems: { npm: { names: ["lodash"], targets: 1 } } });
    expect(only.match("reqeusts", "PyPI")).toBeUndefined();
    expect(only.hasEcosystem("PyPI")).toBe(false);
  });
});

describe("popular-packages file", () => {
  it("validates the document", () => {
    expect(parsePopularPackages(null)).toMatchObject({ error: expect.stringContaining("not a JSON object") });
    expect(parsePopularPackages({ schema: 2, ecosystems: {} })).toMatchObject({ error: expect.stringContaining("schema") });
    expect(parsePopularPackages({ schema: 1, ecosystems: { npm: { names: "x" } } })).toMatchObject({
      error: expect.stringContaining("names"),
    });
    const parsed = parsePopularPackages({
      schema: 1,
      generated: "2026-11-29",
      ecosystems: { npm: { names: ["a", 3, "", "b"], targets: 99 }, Unknown: { names: ["x"] } },
    });
    expect(parsed).toEqual({
      data: { generated: "2026-11-29", sample: false, ecosystems: { npm: { names: ["a", "b"], targets: 2 } } },
    });
  });

  it("reports a missing or broken file", () => {
    expect(loadPopularPackages(path.join(temp, "missing.json"))).toMatchObject({ error: expect.stringContaining("missing") });
    const broken = writeFile(temp, "broken.json", "{");
    expect(loadPopularPackages(broken)).toMatchObject({ error: expect.stringContaining("not valid JSON") });
  });

  it("ships a list with every ecosystem, its sources and counts", () => {
    const loaded = loadPopularPackages(defaultPopularPackagesFile());
    if ("error" in loaded) throw new Error(loaded.error);
    const raw = JSON.parse(fs.readFileSync(defaultPopularPackagesFile(), "utf8")) as {
      generated: string;
      ecosystems: Record<string, { source: string; retrieved: string; count: number; names: string[] }>;
    };
    expect(raw.generated).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    for (const eco of ["npm", "PyPI", "crates.io", "NuGet", "Go", "Maven"] as const) {
      const section = raw.ecosystems[eco];
      expect(section, eco).toBeDefined();
      expect(section?.source.length, eco).toBeGreaterThan(10);
      expect(section?.count, eco).toBe(section?.names.length);
      expect(new Set(section?.names).size, `${eco} has no duplicates`).toBe(section?.names.length);
      expect(loaded.data.ecosystems[eco]?.names.length, eco).toBeGreaterThan(100);
    }
    expect(fs.statSync(defaultPopularPackagesFile()).size).toBeLessThan(1.5 * 1024 * 1024);
    // The names everyone uses are known (never reported).
    const matcher = new TyposquatMatcher(loaded.data);
    for (const [name, eco] of [
      ["react", "npm"], ["preact", "npm"], ["lodash", "npm"], ["@types/node", "npm"], ["requests", "PyPI"],
      ["urllib3", "PyPI"], ["serde", "crates.io"], ["newtonsoft.json", "NuGet"], ["github.com/stretchr/testify", "Go"],
      ["com.fasterxml.jackson.core:jackson-databind", "Maven"],
    ] as const) {
      expect([name, matcher.match(name, eco)]).toEqual([name, undefined]);
    }
    expect(matcher.match("lodahs", "npm")?.popular).toBe("lodash");
    expect(matcher.match("reqeusts", "PyPI")?.popular).toBe("requests");
  });

  it("generator helpers rank by count and render one name per line", () => {
    expect(rankNames([{ name: "b", count: 5 }, { name: "a", count: 9 }, { name: "b", count: 10 }, { name: "", count: 99 }], 5)).toEqual(["b", "a"]);
    const doc = assemble({ npm: { source: "s", method: "m", retrieved: "2026-01-01", names: ["x", "y"], targets: 5 } }, "2026-01-01");
    const text = render(doc);
    expect(JSON.parse(text)).toEqual(doc);
    expect(text).toContain('\n        "x",\n        "y"\n');
    expect(parsePopularPackages(JSON.parse(text))).toMatchObject({ data: { ecosystems: { npm: { targets: 2 } } } });
  });
});

describe("dependencies of a project", () => {
  it("reads registry names from package.json, skipping local and following aliases", () => {
    const content = JSON.stringify(
      {
        name: "app",
        dependencies: { lodahs: "^1.0.0", local: "file:../local", ws: "workspace:*", alias: "npm:expresss@^4" },
        devDependencies: { "@typesx/node": "^20" },
      },
      null,
      2,
    );
    expect(packageJsonDependencies(content, "package.json").map((dep) => [dep.name, dep.line])).toEqual([
      ["lodahs", 4],
      ["expresss", 7],
      ["@typesx/node", 10],
    ]);
    expect(packageJsonDependencies("{", "package.json")).toEqual([]);
  });

  it("reports direct dependencies, and lockfile transitive ones on request", () => {
    const root = path.join(temp, "project");
    writeFile(
      root,
      "package.json",
      JSON.stringify({ name: "app", dependencies: { lodahs: "^1.0.0", react: "^18" } }, null, 2),
    );
    writeFile(root, "requirements.txt", "reqeusts==2.0.0\nnumpy==1.0\n");
    writeFile(root, "pyproject.toml", '[project]\nname = "x"\ndependencies = ["nunpy>=1"]\n');
    const inv = inventory(root);
    const lockPackages: ScaPackage[] = [
      { name: "lodahs", version: "1.0.0", ecosystem: "npm", file: "package-lock.json", line: 9, manager: "npm", direct: true },
      { name: "expresss", version: "4.0.0", ecosystem: "npm", file: "package-lock.json", line: 20, manager: "npm", direct: false },
      { name: "reqeusts", version: "2.0.0", ecosystem: "PyPI", file: "requirements.txt", line: 1, manager: "pip", direct: true },
      { name: "tokoi", version: "1.0.0", ecosystem: "crates.io", file: "Cargo.lock", line: 5, manager: "cargo", direct: false },
    ];
    const direct = runTyposquat({ root, inventory: inv, packages: lockPackages, data: SAMPLE });
    expect(direct.status).toBe("ok");
    expect(direct.hotspots.map((h) => `${h.file}:${h.startLine} ${h.evidence}`).sort()).toEqual([
      "package.json:4 lodahs looks like lodash (distance 1)",
      "pyproject.toml:3 nunpy looks like numpy (distance 1)",
      "requirements.txt:1 reqeusts looks like requests (distance 1)",
    ]);
    const first = direct.hotspots[0];
    expect(first).toMatchObject({ ruleId: "dep-typosquat", kind: "hotspot", severity: "medium", confidence: "medium" });
    expect(direct.detail).toContain("direct dependency names compared");
    expect(direct.detail).toContain("SAMPLE");

    const all = runTyposquat({ root, inventory: inv, packages: lockPackages, data: SAMPLE, transitive: true });
    expect(all.hotspots.map((h) => `${h.file} ${h.package}`).sort()).toEqual([
      "Cargo.lock tokoi",
      "package-lock.json expresss",
      "package.json lodahs", // the lockfile entry next to it is not reported again
      "pyproject.toml nunpy",
      "requirements.txt reqeusts",
    ]);
  });

  it("is skipped with a reason when the list is missing", () => {
    const root = path.join(temp, "project");
    const result = runTyposquat({ root, inventory: inventory(root), packages: [], dataFile: path.join(temp, "none.json") });
    expect(result.status).toBe("skipped");
    expect(result.detail).toContain("typosquatting check skipped");
    expect(result.warnings[0]).toContain("missing");
  });

  it("checks 100,000 distinct dependency names against the bundled list quickly", () => {
    const loaded = loadPopularPackages(defaultPopularPackagesFile());
    if ("error" in loaded) throw new Error(loaded.error);
    const ecosystems = ["npm", "PyPI", "crates.io", "NuGet", "Go", "Maven"] as const;
    const started = Date.now();
    const matcher = new TyposquatMatcher(loaded.data);
    let hits = 0;
    for (let index = 0; index < 100_000; index += 1) {
      const eco = ecosystems[index % ecosystems.length] as (typeof ecosystems)[number];
      const base = `pkg${index.toString(36)}x${(index * 7919).toString(36)}`;
      const name =
        eco === "Go" ? `github.com/o${index % 97}/${base}` : eco === "Maven" ? `org.g${index % 89}:${base}` : base;
      if (matcher.match(name, eco)) hits += 1;
    }
    const elapsed = Date.now() - started;
    expect(hits).toBeGreaterThanOrEqual(0);
    // The requirement is 5 s; about 1.6 s on the development Mac. The bound
    // leaves room for the CI host, which is about four times slower.
    expect(elapsed).toBeLessThan(10_000);
  }, 60_000);
});

describe("scan integration", () => {
  const sampleFile = path.join(temp, "sample-popular.json");
  fs.writeFileSync(
    sampleFile,
    JSON.stringify({ schema: 1, generated: "2026-11-29", sample: true, ecosystems: SAMPLE.ecosystems }),
  );

  it("adds dep-typosquat hotspots and a coverage engine", async () => {
    const root = path.join(temp, "scan-project");
    writeFile(root, "package.json", JSON.stringify({ name: "app", dependencies: { lodahs: "^1.0.0" } }, null, 2));
    writeFile(root, "package-lock.json", JSON.stringify({
      name: "app",
      lockfileVersion: 3,
      packages: {
        "": { name: "app", dependencies: { lodahs: "^1.0.0" } },
        "node_modules/lodahs": { version: "1.0.0" },
        "node_modules/expresss": { version: "4.0.0" },
      },
    }, null, 2));
    const result = await scanProject({
      root,
      out: path.join(temp, "scan-out"),
      offline: true,
      engines: ["builtin"],
      formats: ["json", "md", "sarif"],
      popularPackagesFile: sampleFile,
    });
    const typos = result.hotspots.filter((h) => h.ruleId === "dep-typosquat");
    expect(typos.map((h) => `${h.file}:${h.startLine} ${h.evidence}`)).toEqual([
      "package.json:4 lodahs looks like lodash (distance 1)",
    ]);
    expect(result.findings.filter((f) => f.ruleId === "dep-typosquat")).toEqual([]);
    const engine = result.coverage.engines.find((e) => e.name === "typosquat");
    expect(engine).toMatchObject({ enabled: true, status: "ok" });
    expect((result.run as { args: Record<string, unknown> }).args.typosquatTransitive).toBeUndefined();

    const transitive = await scanProject({
      root,
      out: path.join(temp, "scan-out-t"),
      offline: true,
      engines: ["builtin"],
      formats: ["json"],
      popularPackagesFile: sampleFile,
      typosquatTransitive: true,
    });
    expect(transitive.hotspots.filter((h) => h.ruleId === "dep-typosquat").map((h) => h.package).sort()).toEqual([
      "expresss",
      "lodahs",
    ]);
    expect((transitive.run as { args: Record<string, unknown> }).args.typosquatTransitive).toBe(true);
  });

  it("CLI: --typosquat-transitive compares lockfile packages with the bundled list", () => {
    const root = path.join(temp, "cli-project");
    writeFile(root, "package.json", JSON.stringify({ name: "app", dependencies: { lodahs: "^1.0.0" } }, null, 2));
    writeFile(root, "package-lock.json", JSON.stringify({
      name: "app",
      lockfileVersion: 3,
      packages: { "": { name: "app" }, "node_modules/lodahs": { version: "1.0.0" }, "node_modules/expresss": { version: "4.0.0" } },
    }, null, 2));
    const out = path.join(temp, "cli-out");
    const run = spawnSync(
      process.execPath,
      [CLI, "scan", root, "--offline", "--engines", "builtin", "--format", "json", "--out", out, "--typosquat-transitive"],
      { encoding: "utf8" },
    );
    expect(run.status, run.stderr).toBe(0);
    const runDir = fs.readdirSync(out).map((name) => path.join(out, name)).find((dir) => fs.existsSync(path.join(dir, "findings.json")));
    const json = JSON.parse(fs.readFileSync(path.join(runDir as string, "findings.json"), "utf8")) as {
      hotspots: Array<{ ruleId: string; evidence: string }>;
    };
    const record = JSON.parse(fs.readFileSync(path.join(runDir as string, "run.json"), "utf8")) as {
      args: { typosquatTransitive?: boolean };
    };
    expect(record.args.typosquatTransitive).toBe(true);
    expect(json.hotspots.filter((h) => h.ruleId === "dep-typosquat").map((h) => h.evidence).sort()).toEqual([
      "expresss looks like express (distance 1)",
      "lodahs looks like lodash (distance 1)",
    ]);
    const help = spawnSync(process.execPath, [CLI, "scan", "--help"], { encoding: "utf8" });
    expect(help.stdout).toContain("--typosquat-transitive");
  }, 60_000);

  it("records a skipped engine when the list is missing", async () => {
    const root = path.join(temp, "scan-project");
    const result = await scanProject({
      root,
      out: path.join(temp, "scan-out-missing"),
      offline: true,
      engines: ["builtin"],
      formats: ["json"],
      popularPackagesFile: path.join(temp, "no-such-list.json"),
    });
    expect(result.coverage.engines.find((e) => e.name === "typosquat")).toMatchObject({ enabled: false, status: "skipped" });
    expect(result.coverage.warnings.some((w) => w.includes("typosquatting check skipped"))).toBe(true);
    expect(result.hotspots.filter((h) => h.ruleId === "dep-typosquat")).toEqual([]);
  });

  it("has Chinese report text", async () => {
    const root = path.join(temp, "scan-project");
    const result = await scanProject({
      root,
      out: path.join(temp, "scan-out-zh"),
      offline: true,
      engines: ["builtin"],
      formats: ["md"],
      lang: "zh",
      popularPackagesFile: sampleFile,
    });
    const md = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    expect(md).toContain("依赖名与热门包名相似");
    expect(md).toContain("dep-typosquat");
  });

  // 0.6.1 B3: two promoted typosquats keep their own headings in section 2.
  it("gives every promoted dep-typosquat finding its own heading and names the scan engine", async () => {
    const { addFinding, loadRun, renderRunReport } = await import("../src/runstore.js");
    const root = path.join(temp, "scan-promote");
    writeFile(root, "package.json", JSON.stringify({ name: "app", dependencies: { lodahs: "^1.0.0" } }, null, 2));
    writeFile(root, "package-lock.json", JSON.stringify({
      name: "app",
      lockfileVersion: 3,
      packages: {
        "": { name: "app", dependencies: { lodahs: "^1.0.0" } },
        "node_modules/lodahs": { version: "1.0.0" },
        "node_modules/expresss": { version: "4.0.0" },
      },
    }, null, 2));
    writeFile(root, "app.py", "import subprocess\n\ndef run(name):\n    return subprocess.check_output(\"cat reports/\" + name, shell=True)\n");
    const result = await scanProject({
      root,
      offline: true,
      engines: ["builtin"],
      formats: ["md"],
      popularPackagesFile: sampleFile,
      typosquatTransitive: true,
    });
    const typos = result.hotspots.filter((h) => h.ruleId === "dep-typosquat");
    expect(typos).toHaveLength(2);
    const titles: Record<string, string> = {
      lodahs: "lodahs is a typosquat of lodash",
      expresss: "expresss is a fabricated transitive look-alike of express",
    };
    for (const hotspot of typos) {
      const promoted = addFinding(
        result.runId,
        { hotspotId: hotspot.id, title: titles[hotspot.package as string], severity: "high", rationale: "look-alike name, checked the lockfile entry" },
        { cwd: root },
      );
      expect(promoted.finding.provenance).toMatchObject({ engine: "agent", promotedFrom: "builtin-typosquat" });
    }
    // Review round 1, L5: an agent finding that reuses a known rule id keeps
    // its own title, and the two groups of that rule have different headings.
    const scanner = loadRun(result.runId, { cwd: root }).findings.find((f) => f.ruleId === "py-subprocess-shell");
    expect(scanner).toBeDefined();
    addFinding(
      result.runId,
      { file: "app.py", startLine: 3, title: "Second shell command built from the request", severity: "high", cwe: "CWE-78", ruleId: "py-subprocess-shell", rationale: "request data reaches the shell" },
      { cwd: root },
    );
    renderRunReport(result.runId, "md", { cwd: root });
    const md = fs.readFileSync(path.join(loadRun(result.runId, { cwd: root }).runDir, "report.md"), "utf8");
    const findings = md.slice(md.indexOf("## 2."), md.indexOf("## 3."));
    expect(findings).toContain(`### ${titles.lodahs} — \`dep-typosquat\``);
    expect(findings).toContain(`### ${titles.expresss} — \`dep-typosquat\``);
    const shellHeadings = findings.match(/^### .* — `py-subprocess-shell`$/gm) ?? [];
    expect(shellHeadings).toHaveLength(2);
    expect(new Set(shellHeadings).size).toBe(2);
    expect(shellHeadings.some((line) => line.includes(": Second shell command built from the request"))).toBe(true);
    expect(findings.match(/^### .* — `dep-typosquat`$/gm)).toHaveLength(2);
    expect(findings.match(/Engine: typosquat hotspot, promoted by the agent/g)).toHaveLength(2);
  });
});

describe("review fixes (F12 round 1)", () => {
  it("finds the lines of a huge package.json in linear time", () => {
    const deps: Record<string, string> = {};
    for (let i = 0; i < 60_000; i += 1) deps[`pkg-${i}`] = "^1.0.0";
    deps.lodahs = "^1.0.0";
    const content = JSON.stringify({ name: "big", dependencies: deps }, null, 2);
    const started = Date.now();
    const parsed = packageJsonDependencies(content, "package.json");
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(parsed).toHaveLength(20_000);
    const small = packageJsonDependencies(
      JSON.stringify({ dependencies: { b: "1", a: "1" }, devDependencies: { c: "1" } }, null, 2),
      "package.json",
    );
    expect(small.map((d) => `${d.name}:${d.line}`)).toEqual(["b:3", "a:4", "c:7"]);
  });

  it("does not compare npm dependencies that do not come from the registry", () => {
    const content = JSON.stringify({
      dependencies: {
        reqct: "github:me/reqct",
        lodahs: "git+https://example.com/lodahs.git",
        expresss: "https://example.com/expresss.tgz",
        chalkk: "me/chalkk",
        reactt: "jsr:@me/reactt",
        msx: "npm:@scope/msx@^1",
        preactt: "^1.0.0",
      },
    });
    expect(packageJsonDependencies(content, "package.json").map((d) => d.name)).toEqual(["@scope/msx", "preactt"]);
  });

  it("keeps the fingerprint when the bundled list changes, and names affix matches", () => {
    const root = path.join(temp, "fp-project");
    writeFile(root, "package.json", JSON.stringify({ name: "app", dependencies: { lodasx: "^1.0.0" } }, null, 2));
    const run = (names: string[]) =>
      runTyposquat({
        root,
        inventory: inventory(root),
        packages: [],
        data: { sample: true, ecosystems: { npm: { names, targets: names.length } } },
      }).hotspots;
    const a = run(["lodash", "lodasm"]);
    const b = run(["lodasm", "lodash"]);
    expect(a).toHaveLength(1);
    expect(b).toHaveLength(1);
    expect(a[0]!.fingerprint).toBe(b[0]!.fingerprint);

    const py = path.join(temp, "affix-project");
    writeFile(py, "pyproject.toml", '[project]\nname = "x"\ndependencies = ["python-requests"]\n');
    const hits = runTyposquat({ root: py, inventory: inventory(py), packages: [], data: SAMPLE }).hotspots;
    expect(hits.map((h) => h.evidence)).toEqual(["python-requests looks like requests (prefix/suffix)"]);
  });

  it("finds PyPI lines by their written spelling, and bounds searches for names not in the text", () => {
    const py = path.join(temp, "pyline-project");
    writeFile(py, "pyproject.toml", '[project]\nname = "x"\ndependencies = [\n  "PyYAML",\n  "Python_DateUtil",\n  "Reqeusts>=2",\n]\n');
    const hits = runTyposquat({ root: py, inventory: inventory(py), packages: [], data: SAMPLE }).hotspots;
    expect(hits.map((h) => `${h.startLine} ${h.package}`)).toEqual(["6 reqeusts"]);

    const deps: Record<string, string> = {};
    for (let i = 0; i < 20_000; i += 1) deps[`p${i}-${"x".repeat(300)}`] = "^1.0.0";
    // Escaped keys: JSON.parse decodes them, the literal is never in the text.
    const content = JSON.stringify({ dependencies: deps }, null, 2).replace(/"p(\d)/g, '"\\u0070$1');
    const started = Date.now();
    const parsed = packageJsonDependencies(content, "package.json");
    expect(Date.now() - started).toBeLessThan(3_000);
    expect(parsed).toHaveLength(20_000);
  });
});
