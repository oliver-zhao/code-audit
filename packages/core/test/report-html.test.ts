import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { htmlPage, markdownToHtmlBody } from "../src/reportHtml.js";
import { recordVerdict, renderRunReport } from "../src/runstore.js";
import { ALL_FORMATS, SCAN_PHASES, scanProject, type ScanProgress, type ScanResult } from "../src/scan.js";
import type { HttpClient } from "../src/sca.js";
import { reportLocationLines, scanProgressLine, terminalWarnings } from "../../cli/src/scanOutput.js";
import { CLI, REPO_ROOT, VULNERABLE, cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("report-html");
afterAll(() => cleanup(temp));

const ALLOWED_TAGS = new Set([
  "html", "head", "meta", "title", "style", "body", "div", "nav", "main", "section",
  "h1", "h2", "h3", "h4", "h5", "h6", "p", "blockquote", "table", "thead", "tbody", "tr", "th", "td",
  "ul", "ol", "li", "pre", "code", "strong", "details", "summary", "hr", "a",
]);
const VOID_TAGS = new Set(["meta", "hr"]);

/** Every tag of a page: its name, its attributes, whether it closes. */
function tagsOf(html: string): Array<{ name: string; attrs: string; closing: boolean }> {
  const withoutStyle = html.replace(/<style>[\s\S]*?<\/style>/, "<style></style>");
  const tags: Array<{ name: string; attrs: string; closing: boolean }> = [];
  for (const match of withoutStyle.matchAll(/<(\/?)([A-Za-z!][^\s>]*)([^>]*)>/g)) {
    tags.push({ name: (match[2] as string).toLowerCase(), attrs: (match[3] as string).trim(), closing: match[1] === "/" });
  }
  return tags;
}

/** The page has only the elements and attributes the renderer writes, properly nested. */
function expectInertPage(html: string): void {
  expect(html.startsWith("<!DOCTYPE html>\n")).toBe(true);
  expect(html).toContain(`content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"`);
  const stack: string[] = [];
  for (const tag of tagsOf(html)) {
    if (tag.name === "!doctype") continue;
    expect(ALLOWED_TAGS.has(tag.name), `unexpected element <${tag.name}>`).toBe(true);
    if (tag.closing) {
      expect(stack.pop(), `</${tag.name}> closes the wrong element`).toBe(tag.name);
      continue;
    }
    if (tag.name === "a") expect(tag.attrs).toMatch(/^href="#s\d+"$/);
    else if (tag.name === "meta") expect(tag.attrs).toMatch(/^(charset|http-equiv|name)="[^"]*"( content="[^"]*")?$/);
    else if (tag.name === "html") expect(tag.attrs).toMatch(/^lang="(en|zh-CN)"$/);
    else if (tag.attrs !== "") {
      expect(tag.attrs, `attributes of <${tag.name}>`).toMatch(
        /^(id="s\d+"|class="(layout|table|right|center|note-strong|sev sev-(critical|high|medium|low|info))"|start="\d+")$/,
      );
    }
    if (!VOID_TAGS.has(tag.name)) stack.push(tag.name);
  }
  expect(stack).toEqual([]);
  // A stray "<" that is not one of the tags above would be markup from the text.
  const text = html.replace(/<style>[\s\S]*?<\/style>/, "").replace(/<\/?[A-Za-z!][^>]*>/g, "");
  expect(text).not.toMatch(/[<>]/);
}

function textOf(html: string): string {
  return html
    .replace(/<style>[\s\S]*?<\/style>/, "")
    .replace(/<title>[\s\S]*?<\/title>/, "")
    .replace(/<nav>[\s\S]*?<\/nav>/, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&#40;/g, "(")
    .replace(/&amp;/g, "&");
}

describe("Markdown to HTML conversion", () => {
  it("converts the constructs of the Markdown report", () => {
    const { body, headings, title } = markdownToHtmlBody(
      [
        "# Title",
        "",
        "> **Note**",
        ">",
        "> second paragraph",
        "",
        "## 1. Summary",
        "",
        "**13 findings** count, see `rule-id`.",
        "",
        "| Category | Total |",
        "| --- | ---: |",
        "| Code | 4 |",
        "| **Total** | **4** |",
        "",
        "- one",
        "- two",
        "",
        "3. **CRITICAL** · third",
        "4. fourth",
        "",
        "~~~text",
        "a &lt; b &amp;&amp; c ]&#40;x)",
        "# not a heading",
        "~~~",
        "",
        "<details>",
        "<summary>3 packages — a&lt;b</summary>",
        "",
        "inside",
        "",
        "</details>",
      ].join("\n"),
    );
    expect(title).toBe("Title");
    expect(headings.map((heading) => [heading.level, heading.id])).toEqual([[1, "s1"], [2, "s2"]]);
    expect(body).toContain('<h1 id="s1">Title</h1>');
    expect(body).toContain('<blockquote class="note-strong"><p><strong>Note</strong></p><p>second paragraph</p></blockquote>');
    expect(body).toContain("<p><strong>13 findings</strong> count, see <code>rule-id</code>.</p>");
    expect(body).toContain('<thead><tr><th>Category</th><th class="right">Total</th></tr></thead>');
    expect(body).toContain('<tr><td>Code</td><td class="right">4</td></tr>');
    expect(body).toContain("<ul><li>one</li><li>two</li></ul>");
    expect(body).toContain('<ol start="3"><li><strong class="sev sev-critical">CRITICAL</strong> · third</li><li>fourth</li></ol>');
    expect(body).toContain("<pre><code>a &lt; b &amp;&amp; c ]&#40;x)\n# not a heading</code></pre>");
    expect(body).toContain("<details>\n<summary>3 packages — a&lt;b</summary>\n<p>inside</p>\n</details>");
    expectInertPage(htmlPage({ body, headings, title }, "en"));
  });

  it("turns Markdown escapes into text and never into markup", () => {
    const { body } = markdownToHtmlBody(
      [
        "a\\_b \\*c\\* \\[x\\]\\(javascript:alert\\(1\\)\\) \\`q\\` 1\\. \\# \\| &lt;script&gt;alert(1)&lt;/script&gt; &amp;lt;",
        "",
        "raw <script>alert(1)</script> <img src=x onerror=alert(1)> & \"quoted\" 'single' &bogus; &#x41;",
        "",
        "| a \\| b | `c \\| d` |",
        "| --- | --- |",
        "| <b>x</b> | y |",
      ].join("\n"),
    );
    expect(body).toContain("<p>a_b *c* [x](javascript:alert(1)) `q` 1. # | &lt;script&gt;alert(1)&lt;/script&gt; &amp;lt;</p>");
    expect(body).toContain(
      "<p>raw &lt;script&gt;alert(1)&lt;/script&gt; &lt;img src=x onerror=alert(1)&gt; &amp; &quot;quoted&quot; &#39;single&#39; &amp;bogus; &amp;#x41;</p>",
    );
    expect(body).toContain("<th>a | b</th><th><code>c | d</code></th>");
    expect(body).toContain("<td>&lt;b&gt;x&lt;/b&gt;</td>");
  });

  it("closes what the text leaves open", () => {
    const page = htmlPage(
      markdownToHtmlBody(["# T", "", "**open `code", "", "<details>", "<summary>s</summary>", "", "~~~text", "never closed"].join("\n")),
      "zh",
    );
    expectInertPage(page);
    expect(page).toContain('<html lang="zh-CN">');
    expect(page).toContain("<p><strong>open <code>code</code></strong></p>");
  });

  it("does not treat a summary line outside details, or other raw HTML lines, as markup", () => {
    const { body } = markdownToHtmlBody(["<summary>x</summary>", "", "</details>", "", "<div onclick=x>"].join("\n"));
    expect(body).toBe("<p>&lt;summary&gt;x&lt;/summary&gt;</p>\n<p>&lt;div onclick=x&gt;</p>");
  });
});

describe("report.html of a scan", () => {
  let result: ScanResult;
  let html: string;
  let markdown: string;
  const phases: ScanProgress[] = [];

  beforeAll(async () => {
    result = await scanProject({
      root: VULNERABLE,
      out: path.join(temp, "out"),
      offline: true,
      engines: ["builtin"],
      latestLink: true,
      onProgress: (progress) => {
        phases.push(progress);
        throw new Error("a display error never fails the scan");
      },
    });
    html = fs.readFileSync(path.join(result.runDir, "report.html"), "utf8");
    markdown = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
  });

  it("is written by default, with the other formats, and copied to latest/", () => {
    expect(ALL_FORMATS).toEqual(["md", "json", "sarif", "html"]);
    for (const name of ["report.md", "findings.json", "results.sarif", "report.html"]) {
      expect(fs.existsSync(path.join(result.runDir, name)), name).toBe(true);
    }
    expect(fs.readFileSync(path.join(temp, "out", "latest", "report.html"), "utf8")).toBe(html);
  });

  it("is a self-contained page with no script, link or external resource", () => {
    expectInertPage(html);
    expect(html).not.toMatch(/<script|<link|<img|<iframe|<form|<object|<embed|<base/i);
    expect(html).not.toMatch(/<[^>]*\s(src|srcset|action|on[a-z]+)\s*=/i);
    expect(html).toContain("<title>Source Code Security Audit Report</title>");
  });

  it("has the content of report.md: every heading, every finding id, the same text", () => {
    const headings = [...markdown.matchAll(/^#{1,6} (.+)$/gm)].length;
    expect([...html.matchAll(/<h[1-6] id="s\d+">/g)]).toHaveLength(headings);
    const ids = [...new Set(markdown.match(/AUD-\d{4}-\d{4}/g) ?? [])];
    expect(ids.length).toBeGreaterThan(10);
    for (const id of ids) expect(html).toContain(id);
    const plainMarkdown = markdown
      .replace(/^~~~(text)?$/gm, "")
      .replace(/^\|(?: *:?-+:? *\|)+$/gm, "")
      .replace(/^\d+\. /gm, "")
      .replace(/^#{1,6} /gm, "")
      .replace(/^> ?/gm, "")
      .replace(/<\/?(details|summary)>/g, " ")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&#40;/g, "(")
      .replace(/&amp;/g, "&");
    // Markdown punctuation is dropped on both sides: what is compared is the text.
    const squash = (value: string): string => value.replace(/[\s`|*\\-]+/g, "");
    const fromHtml = squash(textOf(html));
    const fromMarkdown = squash(plainMarkdown);
    let at = 0;
    while (at < fromHtml.length && fromHtml[at] === fromMarkdown[at]) at += 1;
    expect(fromHtml.slice(Math.max(0, at - 60), at + 60)).toBe(fromMarkdown.slice(Math.max(0, at - 60), at + 60));
    expect(fromHtml.length).toBe(fromMarkdown.length);
  });

  it("links the sections from the contents list", () => {
    const sections = [...markdown.matchAll(/^## (.+)$/gm)].length;
    expect(sections).toBeGreaterThan(4);
    expect([...html.matchAll(/<li><a href="#s\d+">/g)]).toHaveLength(sections);
    for (const match of html.matchAll(/href="#(s\d+)"/g)) expect(html).toContain(` id="${match[1]}"`);
  });

  it("reports the steps of the scan in order, and the file-by-file steps as they advance", () => {
    const order = phases.map((progress) => progress.phase).filter((phase, index, all) => phase !== all[index - 1]);
    expect(order).toEqual(SCAN_PHASES.filter((phase) => order.includes(phase)));
    expect(order).toEqual(expect.arrayContaining(["inventory", "rules", "secrets", "dependencies", "report"]));
    for (const progress of phases) {
      expect(progress.steps).toBe(SCAN_PHASES.length);
      expect(progress.step).toBe(SCAN_PHASES.indexOf(progress.phase) + 1);
      if (progress.done !== undefined) {
        expect(["rules", "secrets"]).toContain(progress.phase);
        expect(progress.done).toBeGreaterThanOrEqual(0);
        expect(progress.done).toBeLessThan(progress.count as number);
      }
    }
    const rules = phases.filter((progress) => progress.phase === "rules");
    expect(rules[0]?.count).toBeGreaterThan(0);
    expect(rules[0]?.done).toBeUndefined();
    // At most one report every 100 ms inside a step: far fewer than the files.
    expect(rules.length).toBeLessThan((rules[0]?.count as number) / 2);
    const dones = rules.flatMap((progress) => (progress.done === undefined ? [] : [progress.done]));
    expect(dones).toEqual([...dones].sort((left, right) => left - right));
  });

  it("is rendered in Chinese with --lang zh", async () => {
    const zh = await scanProject({ root: VULNERABLE, out: path.join(temp, "zh"), offline: true, engines: ["builtin"], formats: ["html"], lang: "zh" });
    expect(fs.existsSync(path.join(zh.runDir, "report.md"))).toBe(false);
    const page = fs.readFileSync(path.join(zh.runDir, "report.html"), "utf8");
    expectInertPage(page);
    expect(page).toContain('<html lang="zh-CN">');
    expect(page).toMatch(/<h1 id="s1">[^<]*[一-鿿]/);
  });

  it("is written on request for a run that has none and follows the verdicts", async () => {
    const run = await scanProject({ root: VULNERABLE, out: path.join(temp, "later"), offline: true, engines: ["builtin"], formats: ["json"] });
    const file = path.join(run.runDir, "report.html");
    expect(fs.existsSync(file)).toBe(false);
    const rendered = renderRunReport(run.runDir, "html", { root: VULNERABLE });
    expect(rendered.path).toBe(file);
    expect(rendered.refreshed).toContain(file);
    expect(fs.readFileSync(file, "utf8")).toBe(rendered.text);
    expect(fs.existsSync(path.join(run.runDir, "report.md"))).toBe(false);
    const finding = run.findings[0] as { id: string };
    recordVerdict(
      run.runDir,
      finding.id,
      { status: "confirmed", rationale: "html-verdict-marker <b>bold</b>", reviewer: "tester" },
      { root: VULNERABLE },
    );
    const after = fs.readFileSync(file, "utf8");
    expect(after).not.toBe(rendered.text);
    expect(rendered.text).not.toContain("Status: confirmed");
    expect(after).toContain(`<strong>${finding.id}</strong>`);
    expect(after).toContain("Status: confirmed");
    expectInertPage(after);
  });

  it("keeps hostile repository text inert", async () => {
    const root = path.join(temp, "hostile");
    writeFile(
      root,
      "app/<img src=x onerror=alert(1)>.py",
      [
        "import os, pickle",
        "from flask import request",
        'os.system("ls " + request.args["a"])  # </code></pre><script>alert(1)</script> [x](javascript:alert(1)) ~~~',
        'pickle.loads(request.data)  # &lt;script&gt; &#60;b&#62; <!-- --> ]]> `</details>`',
        "",
      ].join("\n"),
    );
    writeFile(root, "a|b`c*d_e.js", 'const child = require("child_process");\nchild.exec("ping " + req.query.host); // </summary><a href="https://evil.example/">x</a>\n');
    const run = await scanProject({ root, out: path.join(temp, "hostile-out"), offline: true, engines: ["builtin"], formats: ["md", "html", "json"] });
    expect(run.findings.length).toBeGreaterThan(1);
    const page = fs.readFileSync(path.join(run.runDir, "report.html"), "utf8");
    expectInertPage(page);
    expect(page).not.toMatch(/<script|<img|<a href="h/i);
    expect(page).toContain("&lt;img src=x onerror=alert(1)&gt;.py");
    expect(page).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });
});

describe("report.html with hostile dependency and review text", () => {
  it("keeps lockfile paths, versions, advisory text and rationales as text", async () => {
    const root = path.join(temp, "hostile-deps");
    const dir = `<img src=x onerror=alert(1)>&#60;"'~~~<details> {n}`;
    writeFile(root, `${dir}/package.json`, JSON.stringify({ name: "demo", version: "1.0.0", dependencies: { lodash: "4.17.20" } }));
    writeFile(
      root,
      `${dir}/package-lock.json`,
      JSON.stringify({
        name: "demo",
        lockfileVersion: 3,
        packages: {
          "": { name: "demo", version: "1.0.0", dependencies: { lodash: "4.17.20" } },
          "node_modules/lodash": { version: "4.17.20<u>&#60;" },
        },
      }),
    );
    writeFile(root, "app.js", 'app.get("/a", (req, res) => { eval(req.query.x); });\n');
    const evil = "</summary></details>\n\n## Injected\n\n<script>alert(1)</script> **CRITICAL** `x` | ~~~ &#60;img&#62; &lt;b&gt; \\";
    const http = {
      async postJson(_url: string, body: unknown) {
        const queries = (body as { queries: Array<{ package: { name: string } }> }).queries;
        return { results: queries.map((query) => ({ vulns: query.package.name === "lodash" ? [{ id: "GHSA-<b>&#60;~~~" }] : [] })) };
      },
      async getJson() {
        return {
          id: "GHSA-<b>&#60;~~~",
          aliases: ["CVE-<i>|`"],
          summary: evil,
          details: evil,
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" }],
          affected: [
            {
              package: { name: "lodash", ecosystem: "npm" },
              ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "99.0.0</summary><u>" }] }],
            },
          ],
        };
      },
    } as unknown as HttpClient;
    const run = await scanProject({ root, out: path.join(temp, "hostile-deps-out"), engines: ["builtin"], http });
    const code = run.findings.find((finding) => finding.file === "app.js") as { id: string };
    const dependency = run.findings.find((finding) => finding.file !== "app.js") as { id: string };
    expect(dependency).toBeDefined();
    recordVerdict(
      run.runDir,
      code.id,
      { status: "false_positive", rationale: `${evil} ~~~\n~~~\n<details>\n<summary>x</summary> see app.js:1 constant`, reviewer: "<img src=x>**HIGH**`|" },
      { root },
    );
    recordVerdict(run.runDir, dependency.id, { status: "confirmed", rationale: evil, reviewer: "</summary>" }, { root });
    const page = fs.readFileSync(path.join(run.runDir, "report.html"), "utf8");
    expectInertPage(page);
    // The hostile strings are in the page, as text.
    expect(page).toMatch(/<summary>[^\n]*&lt;img src=x onerror=alert\(1\)&gt;[^\n]*<\/summary>/);
    expect(page).toContain("GHSA-&lt;b&gt;");
    expect(page).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(page).not.toMatch(/<h2 id="s\d+">Injected/);
    expect([...page.matchAll(/<details>/g)].length).toBe([...page.matchAll(/<\/details>/g)].length);
  });
});

describe("what scan shows at a terminal", () => {
  it("names the missing external tools on one line and caps the rest at twenty", () => {
    const others = Array.from({ length: 23 }, (_, index) => `warning ${index + 1}`);
    const lines = terminalWarnings([
      "external SAST tool not found (opengrep/semgrep); skipped",
      "external tool not found: osv-scanner (skipped)",
      ...others.slice(0, 2),
      "external tool not found: gitleaks (skipped)",
      ...others.slice(2),
    ]);
    expect(lines).toEqual([
      "external tools not installed, skipped: opengrep/semgrep, osv-scanner, gitleaks (see `code-audit doctor`)",
      ...others.slice(0, 20),
      '3 more warnings: see "Coverage and Limitations" in the report, or run.json',
    ]);
    expect(terminalWarnings(["only one"])).toEqual(["only one"]);
    expect(terminalWarnings([])).toEqual([]);
  });

  it("draws the progress line only on a terminal and removes it at the end", () => {
    const progress: ScanProgress = { phase: "rules", step: 2, steps: 6, count: 22 };
    const written: string[] = [];
    const tty = { isTTY: true, write: (text: string) => written.push(text) };
    const line = scanProgressLine(true, tty, {});
    line.update(progress);
    line.update({ phase: "rules", step: 2, steps: 6, count: 22, done: 11 });
    line.update({ phase: "external", step: 4, steps: 6, count: 3 });
    line.done();
    line.done();
    expect(written).toEqual([
      "\r\x1b[2K[##----------] 2/6 matching rules (22 files)... 0s |",
      "\r\x1b[2K[###---------] 2/6 matching rules (11/22 files)... 0s /",
      "\r\x1b[2K[######------] 4/6 running external tools (3)... 0s -",
      "\r\x1b[2K",
    ]);
    for (const [wanted, stream, env] of [
      [false, tty, {}],
      [true, { isTTY: false, write: tty.write }, {}],
      [true, { write: tty.write }, {}],
      [true, tty, { CI: "true" }],
      [true, tty, { TERM: "dumb" }],
    ] as const) {
      written.length = 0;
      const silent = scanProgressLine(wanted, stream, env);
      silent.update(progress);
      silent.done();
      expect(written).toEqual([]);
    }
  });

  it("points to the page, or to report.md when the run has no page", () => {
    const dir = path.join(temp, "loc dir");
    writeFile(dir, "report.md", "x");
    const md = path.join(dir, "report.md");
    expect(reportLocationLines(dir)).toEqual([`Report: ${md}`, `Open:   file://${md.replace(/ /g, "%20")}`]);
    writeFile(dir, "report.html", "x");
    expect(reportLocationLines(dir)[0]).toBe(`Report: ${path.join(dir, "report.html")}`);
    expect(reportLocationLines(path.join(temp, "missing"))).toEqual([]);
  });

  it("prints the report location before the run directory, and no progress when piped", () => {
    const out = path.join(temp, "cli");
    // An empty PATH: every external tool is missing, whatever this machine has.
    const scan = spawnSync(process.execPath, [CLI, "scan", VULNERABLE, "--offline", "--out", out], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      timeout: 60_000,
      env: { ...process.env, PATH: path.join(temp, "no-tools") },
    });
    const runDir = (/^Report directory: (.+)$/m.exec(scan.stdout) as RegExpExecArray)[1] as string;
    const page = path.join(runDir, "report.html");
    expect(scan.stdout.trimEnd().endsWith(`Report: ${page}\nOpen:   ${pathToFileURL(page).href}\nReport directory: ${runDir}`)).toBe(true);
    expect(scan.stderr).not.toContain("\x1b[2K");
    expect(scan.stderr).not.toMatch(/tool not found/);
    expect(scan.stderr.match(/^warning: external tools not installed, skipped: opengrep\/semgrep, osv-scanner, gitleaks, trivy, trufflehog \(/gm)).toHaveLength(1);

    const mdOnly = spawnSync(process.execPath, [CLI, "scan", VULNERABLE, "--offline", "--no-external", "--out", out, "--format", "md"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      timeout: 60_000,
    });
    expect(mdOnly.stdout).toMatch(/^Report: .*report\.md$/m);

    const report = spawnSync(process.execPath, [CLI, "report", runDir, "--format", "html", "--root", VULNERABLE], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      timeout: 60_000,
    });
    expect(report.status).toBe(0);
    expect(report.stdout.startsWith("<!DOCTYPE html>")).toBe(true);
    expect(report.stdout).toBe(fs.readFileSync(path.join(runDir, "report.html"), "utf8"));
  });
});
