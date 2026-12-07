import fs from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { unruledSourceFiles } from "../src/report.js";
import { uncheckedDependenciesWarning, type HttpClient } from "../src/sca.js";
import { scanProject } from "../src/scan.js";
import { cleanup, makeTempDir, writeFile } from "./helpers.js";

// What the scan could not look at must be in the summary of the report, not
// only in a warning near its end.

const temp = makeTempDir("report-gaps");
afterAll(() => cleanup(temp));

function project(name: string, files: Record<string, string>): string {
  const root = path.join(temp, name);
  for (const [rel, text] of Object.entries(files)) writeFile(root, rel, text);
  return root;
}

/** The lines of the report between the summary heading and the next heading. */
function summaryOf(markdown: string): string {
  const start = markdown.indexOf("## 1.");
  const end = markdown.indexOf("\n### ", start);
  return markdown.slice(start, end);
}

/** An advisory service that knows no advisory. */
const NO_ADVISORIES = {
  async postJson(_url: string, body: unknown) {
    const queries = (body as { queries?: unknown[] }).queries ?? [];
    return { results: queries.map(() => ({})) };
  },
  async getJson() {
    return {};
  },
} as unknown as HttpClient;

describe("summary lines for what was not checked", () => {
  it("names the requirements file whose entries have no exact version", async () => {
    const root = project("ranges", {
      "app.py": "print('x')\n",
      "requirements.txt": "fastapi>=0.110\nrequests\nurllib3==2.0.0\n",
    });
    const run = await scanProject({ root, out: path.join(temp, "out-ranges"), engines: ["builtin"], http: NO_ADVISORIES });
    const warning = run.warnings.find((text) => text.includes("no exact version"));
    expect(warning).toBe(
      "requirements.txt: 2 entries have no exact version (a range such as >=, or none) and were not checked for known vulnerabilities; to cover them and their transitive dependencies, scan a file with exact versions next to it (`pip freeze > requirements-lock.txt` in the project's environment, or uv.lock / poetry.lock)",
    );
    const markdown = fs.readFileSync(path.join(run.runDir, "report.md"), "utf8");
    const summary = summaryOf(markdown);
    expect(summary).toContain("Dependencies not checked for known vulnerabilities, in 1 file(s)");
    expect(summary).toContain("requirements.txt: 2 entries have no exact version");
    expect(summary).not.toContain("Offline run");
    // The advice is in the Warnings list, not repeated in the summary.
    expect(summary).not.toContain("pip freeze");
    expect(markdown.slice(markdown.indexOf("### Warnings"))).toContain("pip freeze");
    const html = fs.readFileSync(path.join(run.runDir, "report.html"), "utf8");
    expect(html).toContain("Dependencies not checked for known vulnerabilities, in 1 file(s)");
  });

  it("says nothing when every entry has an exact version", async () => {
    const root = project("pinned", {
      "app.py": "print('x')\n",
      "requirements.txt": "urllib3==2.0.0\n",
    });
    const run = await scanProject({ root, out: path.join(temp, "out-pinned"), engines: ["builtin"], http: NO_ADVISORIES });
    const markdown = fs.readFileSync(path.join(run.runDir, "report.md"), "utf8");
    expect(markdown).not.toContain("not checked for known vulnerabilities");
    expect(markdown).not.toContain("checked no dependency");
    expect(markdown).not.toContain("languages without rules");
  });

  it("says nothing when a file next to it pins every one of the names", async () => {
    const root = project("locked", {
      "requirements.txt": "FastAPI>=0.110\nruamel.yaml\n",
      "requirements-lock.txt": "fastapi==0.115.0\nruamel-yaml==0.18.6\nstarlette==0.38.0\n",
      // Another directory does not count.
      "tools/requirements.txt": "requests>=2\n",
      "other/requirements-lock.txt": "requests==2.32.0\n",
    });
    const run = await scanProject({ root, out: path.join(temp, "out-locked"), engines: ["builtin"], http: NO_ADVISORIES });
    expect(run.warnings).toContain(
      "requirements.txt: 2 entries have no exact version; all of them are pinned in requirements-lock.txt in the same directory, whose versions were checked",
    );
    const summary = summaryOf(fs.readFileSync(path.join(run.runDir, "report.md"), "utf8"));
    expect(summary).toContain("Dependencies not checked for known vulnerabilities, in 1 file(s)");
    expect(summary).toContain("tools/requirements.txt: 1 entry has no exact version");
    expect(summary).not.toContain("— requirements.txt");
  });

  it("keeps the line when the file next to it pins only some of the names", async () => {
    const root = project("half-locked", {
      "requirements.txt": "fastapi>=0.110\nrequests\n",
      "requirements-dev.txt": "fastapi==0.115.0\npytest==8.0.0\n",
    });
    const run = await scanProject({ root, out: path.join(temp, "out-half"), engines: ["builtin"], http: NO_ADVISORIES });
    expect(summaryOf(fs.readFileSync(path.join(run.runDir, "report.md"), "utf8"))).toContain(
      "requirements.txt: 2 entries have no exact version",
    );
  });

  it("says in an offline run that no dependency was checked, pinned or not", async () => {
    const root = project("offline", {
      "app.py": "print('x')\n",
      "requirements.txt": "urllib3==2.0.0\nrequests>=2\n",
    });
    const run = await scanProject({ root, out: path.join(temp, "out-offline"), offline: true, engines: ["builtin"] });
    const summary = summaryOf(fs.readFileSync(path.join(run.runDir, "report.md"), "utf8"));
    expect(summary).toContain(
      "**Offline run: the built-in engine checked no dependency for known vulnerabilities (1 dependency file(s) found)**",
    );
    expect(summary).not.toContain("Dependencies not checked for known vulnerabilities, in");
    const bare = project("offline-bare", { "app.py": "print('x')\n" });
    const none = await scanProject({ root: bare, out: path.join(temp, "out-offline-bare"), offline: true, engines: ["builtin"] });
    expect(fs.readFileSync(path.join(none.runDir, "report.md"), "utf8")).not.toContain("Offline run:");
  });

  it("does not lift another warning that quotes the words in a path", () => {
    expect(uncheckedDependenciesWarning("requirements.txt: 1 entry has no exact version (a range such as >=, or none) and was not checked for known vulnerabilities")).toBe(
      "requirements.txt: 1 entry has no exact version (a range such as >=, or none) and was not checked for known vulnerabilities",
    );
    expect(
      uncheckedDependenciesWarning(
        "1 over-long line(s) in not checked for known vulnerabilities/app.py were matched in overlapping windows",
      ),
    ).toBeUndefined();
    // A path that holds the cut point of the advice loses nothing.
    const hostile =
      "a; to cover <img>/requirements.txt: 2 entries have no exact version (a range such as >=, or none) and were not checked for known vulnerabilities";
    expect(uncheckedDependenciesWarning(hostile)).toBe(hostile);
  });

  it("counts source files in languages without rules, by extension", async () => {
    const root = project("mql", {
      "app.py": "print('x')\n",
      "ea/Trend.mq5": "void OnTick() { OrderSend(request, result); }\n",
      "ea/Common.mqh": "input double Lots = 0.1;\n",
      "ea/Risk.MQH": "input double Risk = 1.0;\n",
      "tools/deploy.bat": "@echo deploy\r\n",
      // PowerShell has rules since 0.7.2: not in this list.
      "tools/deploy.ps1": "Write-Host 'deploy'\n",
      // Not source code, or empty: not counted.
      "notes.txt": "hello\n",
      "styles.css": "a { color: red; }\n",
      "keep/.gitkeep": "",
      "empty.php": "",
    });
    const run = await scanProject({ root, out: path.join(temp, "out-mql"), offline: true, engines: ["builtin"] });
    const markdown = fs.readFileSync(path.join(run.runDir, "report.md"), "utf8");
    const line =
      "- Source files in languages without rules (read for secrets only, their code was not analysed): 4 — \\*.mqh 2 · \\*.bat 1 · \\*.mq5 1";
    expect(summaryOf(markdown)).toContain(line);
    // Also where a reader looks for coverage.
    expect(markdown.slice(markdown.indexOf("Coverage and Limitations"))).toContain(line);
    const zh = await scanProject({ root, out: path.join(temp, "out-mql-zh"), offline: true, engines: ["builtin"], lang: "zh" });
    expect(fs.readFileSync(path.join(zh.runDir, "report.md"), "utf8")).toContain(
      "没有规则覆盖的语言的源文件（仅做密钥检测，代码未分析）：4 — \\*.mqh 2 · \\*.bat 1 · \\*.mq5 1",
    );
  });

  it("lists at most eight extensions and counts the rest", () => {
    const extensions = ["php", "rb", "kt", "swift", "scala", "dart", "lua", "pl", "sql", "sol"];
    const scannedFiles = extensions.map((extension, index) => ({
      path: `src/file${index}.${extension}`,
      language: "unknown",
      loc: 3,
      engines: ["builtin-secrets"],
    }));
    const types = unruledSourceFiles({ scannedFiles } as never);
    expect(types).toHaveLength(10);
    expect(types[0]).toEqual(["dart", 1]);
  });
});
