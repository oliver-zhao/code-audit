/**
 * The evidence of a verdict is looked up in the cited files: a dismissal of
 * a high or critical finding with a made-up quote, a made-up location or a
 * location without code is refused (EVIDENCE_NOT_FOUND).
 */
import fs from "node:fs";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Finding } from "../src/finding.js";
import { EvidenceFile, quoteVariants, rationaleReferences } from "../src/evidenceCheck.js";
import {
  RunStoreError,
  currentVerdicts,
  effectiveFindings,
  loadRun,
  readSnippet,
  recordVerdict,
  renderRunReport,
  searchCode,
  type RecordVerdictInput,
} from "../src/runstore.js";
import { scanProject } from "../src/scan.js";
import { cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("evidence-check");
afterAll(() => cleanup(temp));

const DB = [
  'const mysql = require("mysql");',
  "const db = mysql.createConnection({});",
  "",
  "// the id was checked by the gateway, this query is safe",
  "module.exports = function (req, res) {",
  '  db.query("SELECT * FROM users WHERE id = " + req.query.id, function (err, rows) {',
  "    res.json(rows);",
  "  });",
  "};",
  "/*",
  " * reviewed and approved by security",
  " */",
  "const shifted = 1 >>> 0;",
  "",
].join("\n");
const GUARD = [
  "// only digits pass",
  "function digits(value) {",
  "\tif (!/^[0-9]+$/.test(value)) {",
  '\t\tthrow new Error("bad id");',
  "\t}",
  "\treturn value;",
  "}",
  "module.exports = digits;",
  "",
].join("\r\n");
const WHY = "The identifier only holds digits when it reaches this call, so nothing can be injected.";

async function makeRun(name: string, extra: Record<string, string> = {}) {
  const project = path.join(temp, name);
  for (const [file, text] of Object.entries({ "src/db.js": DB, "src/guard.js": GUARD, "lib/other.js": "const unrelatedConstant = 12345;\n", ...extra })) {
    writeFile(project, file, text);
  }
  const result = await scanProject({ root: project, offline: true, engines: ["builtin"] });
  const options = { cwd: project };
  const run = () => loadRun(result.runId, options);
  const sql = run().findings.find((finding) => finding.file === "src/db.js" && finding.startLine === 6) as Finding;
  expect(sql, "the fixture must be reported").toBeDefined();
  const dismiss = (input: Partial<RecordVerdictInput>, finding: Finding = sql) =>
    recordVerdict(result.runId, finding.id, { status: "false_positive", rationale: WHY, ...input }, options);
  const refusal = (input: Partial<RecordVerdictInput>, finding: Finding = sql): RunStoreError => {
    let caught: unknown;
    try {
      dismiss(input, finding);
    } catch (error) {
      caught = error;
    }
    expect(caught, JSON.stringify(input)).toBeInstanceOf(RunStoreError);
    return caught as RunStoreError;
  };
  return { project, runId: result.runId, runDir: result.runDir, options, run, sql, dismiss, refusal };
}

const reportOf = (ctx: { runDir: string }): string => fs.readFileSync(path.join(ctx.runDir, "report.md"), "utf8");

describe("a dismissal needs evidence that exists", () => {
  let ctx: Awaited<ReturnType<typeof makeRun>>;
  beforeAll(async () => {
    ctx = await makeRun("refuse");
    expect(["high", "critical"]).toContain(ctx.sql.severity);
  });

  it.each<[string, Partial<RecordVerdictInput>, string]>([
    ["a made-up quote", { evidenceLines: ["const id = mysql.escape(req.query.id);"] }, "EVIDENCE_NOT_FOUND"],
    ["a made-up quote next to a real one", { evidenceLines: ["db.query(\"SELECT * FROM users", "mysql.escape(req.query.id)"] }, "EVIDENCE_NOT_FOUND"],
    ["a made-up quote next to a real control", { evidenceLines: ["mysql.escape(req.query.id)"], control: { file: "src/guard.js", line: 3, note: "digits" } }, "EVIDENCE_NOT_FOUND"],
    ["a file that does not exist", { rationale: `${WHY} See src/sanitize.js:4242.` }, "EVIDENCE_NOT_FOUND"],
    ["a line past the end", { rationale: `${WHY} See src/guard.js:4242.` }, "EVIDENCE_NOT_FOUND"],
    ["a range past the end", { rationale: `${WHY} See src/guard.js:3-4242.` }, "EVIDENCE_NOT_FOUND"],
    ["`line N` past the end", { rationale: `${WHY} See line 999.` }, "EVIDENCE_NOT_FOUND"],
    ["a reference to an empty line", { rationale: `${WHY} See src/db.js:3.` }, "EVIDENCE_NOT_FOUND"],
    ["a reference to a comment", { rationale: `${WHY} See src/db.js:4.` }, "EVIDENCE_NOT_FOUND"],
    ["a control on an empty line", { control: { file: "src/db.js", line: 3, note: "x" } }, "EVIDENCE_LOCATION_INVALID"],
    ["a control on a comment", { control: { file: "src/db.js", line: 4, note: "x" } }, "EVIDENCE_LOCATION_INVALID"],
    ["a control inside a block comment", { control: { file: "src/db.js", line: 11, note: "x" } }, "EVIDENCE_LOCATION_INVALID"],
    ["a quoted comment", { evidenceLines: ["// the id was checked by the gateway, this query is safe"] }, "EVIDENCE_NOT_FOUND"],
    ["the text of a comment without its mark", { evidenceLines: ["the id was checked by the gateway"] }, "EVIDENCE_NOT_FOUND"],
    ["a quoted block comment", { evidenceLines: ["* reviewed and approved by security"] }, "EVIDENCE_NOT_FOUND"],
    ["a very short quote", { evidenceLines: ["});"] }, "EVIDENCE_NOT_FOUND"],
    ["code of a file nobody cited", { evidenceLines: ["const unrelatedConstant = 12345;"] }, "EVIDENCE_NOT_FOUND"],
    ["a look-alike letter", { evidenceLines: ["db.query(\"SELECT * FROM usеrs WHERE id = \""] }, "EVIDENCE_NOT_FOUND"],
    ["an invisible character", { evidenceLines: ["const db​ = mysql.createConnection({});"] }, "EVIDENCE_NOT_FOUND"],
    ["an ellipsis in the middle", { evidenceLines: ["db.query(...req.query.id"] }, "EVIDENCE_NOT_FOUND"],
    ["invented text in front of a line number", { evidenceLines: ["if (!isValidId(req.query.id)) return deny():2: const db = mysql.createConnection({});"] }, "EVIDENCE_NOT_FOUND"],
    ["invented text in front of an empty numbered line", { evidenceLines: ["2: const db = mysql.createConnection({});\nif (!isValidId(id)) return deny():3:"] }, "EVIDENCE_NOT_FOUND"],
    ["the same with a path on the real line", { evidenceLines: ["src/db.js:2: const db = mysql.createConnection({});\nif (!isValidId(id)) return deny():3:"] }, "EVIDENCE_NOT_FOUND"],
    ["a printed path that is another file", { evidenceLines: ["src/validated.js:2: const db = mysql.createConnection({});"] }, "EVIDENCE_NOT_FOUND"],
    ["a printed line number that is wrong", { evidenceLines: ["999: const db = mysql.createConnection({});"] }, "EVIDENCE_NOT_FOUND"],
    ["printed line numbers that skip an end", { evidenceLines: ["7: res.json(rows);\n9: });"] }, "EVIDENCE_NOT_FOUND"],
    ["a reference after the stored part of the rationale", { rationale: `${WHY} ${"x ".repeat(2100)} src/db.js:2` }, "EVIDENCE_NOT_FOUND"],
    ["only the delimiters of the tool", { evidenceLines: ["<<<UNTRUSTED_REPOSITORY_CONTENT>>>"] }, "EVIDENCE_NOT_FOUND"],
    ["a path that leaves the root", { rationale: `${WHY} See ../refuse/src/guard.js:3.` }, "EVIDENCE_NOT_FOUND"],
  ])("refuses %s", (_name, input, code) => {
    const before = ctx.run().verdictsDocument.entries.length;
    const error = ctx.refusal(input);
    expect(error.code, error.message).toBe(code);
    expect(ctx.run().verdictsDocument.entries).toHaveLength(before);
  });

  it("keeps the older refusal when no evidence is given at all", () => {
    expect(ctx.refusal({}).code).toBe("DISMISSAL_NEEDS_EVIDENCE");
  });

  it("says which quote is missing and where it looked", () => {
    const error = ctx.refusal({ evidenceLines: ["db.query(\"SELECT * FROM users", "mysql.escape(id)"] });
    expect(error.message).toContain('evidenceLines[1] "mysql.escape(id)"');
    expect(error.message).toContain("src/db.js");
    expect(error.message).not.toContain("changed since the scan");
  });

  it("applies to an independent reviewer too", () => {
    recordVerdict(ctx.runId, ctx.sql.id, { status: "confirmed", rationale: "reaches the sink", reviewer: "one" }, ctx.options);
    const error = ctx.refusal({ evidenceLines: ["mysql.escape(id)"], role: "independent", independence: "subagent", reviewer: "two" });
    expect(error.code).toBe("EVIDENCE_NOT_FOUND");
  });
});

describe("real evidence is accepted", () => {
  let ctx: Awaited<ReturnType<typeof makeRun>>;
  beforeAll(async () => {
    ctx = await makeRun("accept");
  });

  it.each<[string, Partial<RecordVerdictInput>, { file: string; line: number; endLine?: number } | undefined]>([
    ["a quote of the finding's file", { evidenceLines: ["const db = mysql.createConnection({});"] }, { file: "src/db.js", line: 2 }],
    ["a quote over several lines, joined", { evidenceLines: ["res.json(rows); });"] }, { file: "src/db.js", line: 7, endLine: 8 }],
    ["a quote with other line breaks and indentation", { evidenceLines: ["    res.json(rows);\r\n\t});\r\n};"] }, { file: "src/db.js", line: 7, endLine: 9 }],
    ["tabs and CRLF in a cited file", { evidenceLines: ["if (!/^[0-9]+$/.test(value)) {\n  throw new Error(\"bad id\");"], control: { file: "src/guard.js", line: 3, note: "digits" } }, { file: "src/guard.js", line: 3, endLine: 4 }],
    ["a file cited in the rationale", { rationale: `${WHY} Siehe src/guard.js:3.`, evidenceLines: ["if (!/^[0-9]+$/.test(value))"] }, { file: "src/guard.js", line: 3 }],
    ["line numbers printed by a tool", { evidenceLines: ["2: const db = mysql.createConnection({});"] }, { file: "src/db.js", line: 2 }],
    ["the output of a search tool", { evidenceLines: ["src/db.js:2:const db = mysql.createConnection({});"] }, { file: "src/db.js", line: 2 }],
    ["several numbered lines", { evidenceLines: ["7:     res.json(rows);\n8:   });\n9: };"] }, { file: "src/db.js", line: 7, endLine: 9 }],
    ["numbered lines with an empty one at the end", { evidenceLines: ["2: const db = mysql.createConnection({});\n3:"] }, { file: "src/db.js", line: 2 }],
    ["an ellipsis at the end", { evidenceLines: ["const db = mysql.createConnection(..."] }, { file: "src/db.js", line: 2 }],
    ["the delimiter rewriting of the MCP server", { evidenceLines: ["const shifted = 1 (gt x3) 0;"] }, { file: "src/db.js", line: 13 }],
    ["the same code as it is in the file", { evidenceLines: ["const shifted = 1 >>> 0;"] }, { file: "src/db.js", line: 13 }],
    ["short lines of a block next to real ones", { evidenceLines: ["res.json(rows);", "});", "};"] }, { file: "src/db.js", line: 7 }],
    ["only a control", { control: { file: "src/guard.js", line: 3, note: "digits" } }, undefined],
    ["only a reference", { rationale: `${WHY} See guard.js:3-5.` }, undefined],
  ])("accepts %s", (_name, input, place) => {
    const result = ctx.dismiss(input);
    expect(result.evidenceCheck?.result).toBe("verified");
    expect(result.evidenceCheck?.reportedLineOnly).toBeUndefined();
    if (place) expect(result.evidenceCheck?.quotes?.[0]).toEqual({ index: 0, ...place });
    expect(ctx.run().verdictsDocument.entries.at(-1)?.evidenceCheck).toEqual(result.evidenceCheck);
  });

  it("accepts the reported line alone and says so", () => {
    const result = ctx.dismiss({ evidenceLines: ["db.query(\"SELECT * FROM users WHERE id = \" + req.query.id"] });
    expect(result.evidenceCheck).toMatchObject({ result: "verified", reportedLineOnly: true });
    expect(reportOf(ctx)).toContain("only the reported line");
  });

  it("names an unknown reference in a notice when other evidence holds", () => {
    const result = ctx.dismiss({ rationale: `${WHY} See src/gone.js:7.`, evidenceLines: ["const db = mysql.createConnection({});"] });
    expect(result.notices.join(" ")).toContain("src/gone.js:7");
  });

  it("records, but does not refuse, a missing quote of another verdict", () => {
    const result = recordVerdict(ctx.runId, ctx.sql.id, { status: "confirmed", rationale: "reaches the sink", evidenceLines: ["nothing like this"] }, ctx.options);
    expect(result.evidenceCheck).toEqual({ result: "not_found", missing: [0] });
    expect(result.notices.join(" ")).toContain("not in the cited files");
  });

  it("puts the check in findings.json and keeps schemaVersion 2", () => {
    ctx.dismiss({ evidenceLines: ["const db = mysql.createConnection({});"] });
    const run = ctx.run();
    expect(run.verdictsDocument.schemaVersion).toBe(2);
    const finding = effectiveFindings(run).find((item) => item.fingerprint === ctx.sql.fingerprint);
    expect(finding?.review?.evidenceCheck?.quotes?.[0]).toMatchObject({ file: "src/db.js", line: 2 });
    expect(reportOf(ctx)).toMatch(/evidence: found at src\/db\.js:2/);
  });
});

describe("what the reviewer was shown", () => {
  it("accepts the masked text of a secret and the text of the file", async () => {
    const secret = "AKIA" + "Z7Q2M4X8K1P5R9T3";
    const ctx = await makeRun("masked", { "src/pay.js": `const awsKey = "${secret}";\nmodule.exports = awsKey;\n` });
    const finding = ctx.run().findings.find((item) => item.file === "src/pay.js") as Finding;
    expect(finding).toBeDefined();
    const shown = readSnippet(ctx.runId, "src/pay.js", 1, 1, ctx.options).content;
    expect(shown).not.toContain(secret);
    expect(ctx.dismiss({ evidenceLines: [shown] }, finding).evidenceCheck?.result).toBe("verified");
    ctx.dismiss({ evidenceLines: [`const awsKey = "${secret}";`] }, finding);
    expect(fs.readFileSync(path.join(ctx.runDir, "verdicts.json"), "utf8")).not.toContain(secret);
  });

  it("accepts a comment for a secret that is in that comment", async () => {
    const ctx = await makeRun("comment", { "src/doc.js": `// example only: aws_key = "AKIA${"Z7Q2M4X8K1P5R9T3"}"\nmodule.exports = 1;\n` });
    const finding = ctx.run().findings.find((item) => item.file === "src/doc.js") as Finding;
    expect(finding).toBeDefined();
    expect(ctx.dismiss({ evidenceLines: ["// example only: aws_key"] }, finding).evidenceCheck?.result).toBe("verified");
  });

  it("does not accept another comment of the file for a secret in code", async () => {
    const ctx = await makeRun("secret-comment", {
      "src/key.js": `const awsKey = "AKIA${"Z7Q2M4X8K1P5R9T3"}"; // prod\n\n// the gateway team approved this and rotates it daily\nmodule.exports = awsKey;\n`,
    });
    const finding = ctx.run().findings.find((item) => item.file === "src/key.js") as Finding;
    expect(finding).toBeDefined();
    expect(ctx.refusal({ evidenceLines: ["// the gateway team approved this"] }, finding).code).toBe("EVIDENCE_NOT_FOUND");
    expect(ctx.refusal({ rationale: `${WHY} See src/key.js:3.` }, finding).code).toBe("EVIDENCE_NOT_FOUND");
  });

  it("accepts a search match of a very long line", async () => {
    const long = Array.from({ length: 120 }, (_, i) => `function f${i}(x){return fmt("plain words ${i}",x)}`).join(";");
    const ctx = await makeRun("long", { "src/long.js": `${long}\n` });
    const match = searchCode(ctx.runId, { pattern: "function f60(" }, ctx.options).matches[0];
    expect(match?.text).toContain("f60");
    const rationale = `${WHY} See src/long.js:1.`;
    expect(ctx.dismiss({ rationale, evidenceLines: [match?.text ?? ""] }).evidenceCheck?.result).toBe("verified");
  });

  it("masks a secret of the rationale in notices and errors", async () => {
    const ctx = await makeRun("echo");
    const key = "AKIA" + "Z7Q2M4X8K1P5R9T3";
    const error = ctx.refusal({ rationale: `${WHY} See ${key}.js:9.` });
    expect(error.message).not.toContain(key);
    const result = ctx.dismiss({ rationale: `${WHY} See ${key}.js:9.`, evidenceLines: ["const db = mysql.createConnection({});"] });
    expect(result.notices.join(" ")).toContain(".js:9");
    expect(JSON.stringify(result)).not.toContain(key);
  });

  it("resolves absolute paths below the root and non-ASCII names", async () => {
    const ctx = await makeRun("absolute", { "src/数据.js": "const onlyDigits = 1;\n" });
    expect(ctx.dismiss({ rationale: `${WHY} See ${ctx.project}/src/guard.js:3.` }).evidenceCheck?.result).toBe("verified");
    expect(ctx.dismiss({ evidenceLines: [`${ctx.project}/src/db.js:2:const db = mysql.createConnection({});`] }).evidenceCheck?.result).toBe("verified");
    expect(ctx.refusal({ evidenceLines: [`${ctx.project}/src/gone.js:2:const db = mysql.createConnection({});`] }).code).toBe("EVIDENCE_NOT_FOUND");
    expect(ctx.dismiss({ rationale: `${WHY} 见 src/数据.js:1。` }).evidenceCheck?.result).toBe("verified");
  });

  it("says that a file changed also when the evidence is there", async () => {
    const ctx = await makeRun("changed-ok");
    writeFile(ctx.project, "src/db.js", `${DB}const addedGuard = check(1);\n`);
    const result = ctx.dismiss({ evidenceLines: ["const addedGuard = check(1);"] });
    expect(result.notices.join(" ")).toContain("src/db.js changed since the scan");
  });

  it("records a trace step on a comment with a notice", async () => {
    const ctx = await makeRun("trace");
    const result = recordVerdict(ctx.runId, ctx.sql.id, {
      status: "confirmed", rationale: "reaches the sink",
      trace: [{ file: "src/db.js", line: 4, role: "source" }, { file: "src/db.js", line: 6, role: "sink" }],
    }, ctx.options);
    expect(result.notices.join(" ")).toContain("trace[0] (src/db.js:4)");
  });

  it("says when the file changed after the scan", async () => {
    const ctx = await makeRun("changed");
    writeFile(ctx.project, "src/db.js", DB.replace("createConnection({})", "createPool({})"));
    const error = ctx.refusal({ evidenceLines: ["const db = mysql.createConnection({});"] });
    expect(error.code).toBe("EVIDENCE_NOT_FOUND");
    expect(error.message).toContain("src/db.js changed since the scan");
  });

  it("refuses when the finding's file was deleted after the scan", async () => {
    const ctx = await makeRun("deleted");
    fs.rmSync(path.join(ctx.project, "src/db.js"));
    expect(ctx.refusal({ evidenceLines: ["const db = mysql.createConnection({});"] }).code).toBe("EVIDENCE_NOT_FOUND");
  });
});

describe("runs written before 0.9.2", () => {
  it("keeps an older dismissal and shows its evidence as not checked", async () => {
    const ctx = await makeRun("older", { "src/b.js": DB });
    const entry = { fingerprint: ctx.sql.fingerprint, findingId: ctx.sql.id, status: "false_positive", rationale: WHY, evidenceLines: ["made up long ago"], at: "2026-12-01T00:00:00.000Z", reviewer: "old" };
    fs.writeFileSync(path.join(ctx.runDir, "verdicts.json"), JSON.stringify({ schemaVersion: 2, runId: ctx.runId, entries: [entry] }));
    expect(ctx.run().verdicts[ctx.sql.fingerprint]?.status).toBe("false_positive");
    renderRunReport(ctx.runId, "md", ctx.options);
    const second = ctx.run().findings.find((item) => item.fingerprint !== ctx.sql.fingerprint) as Finding;
    recordVerdict(ctx.runId, second.id, { status: "needs_review", rationale: "re-renders the report" }, ctx.options);
    expect(reportOf(ctx)).toContain("evidence: not checked");
  });

  it("leaves out a human dismissal whose recorded check failed", async () => {
    const ctx = await makeRun("human");
    const entry = {
      fingerprint: ctx.sql.fingerprint, status: "false_positive" as const, rationale: WHY, evidenceLines: ["made up text"],
      at: "2026-12-17T00:00:00.000Z", reviewer: "p", role: "human" as const, replace: true,
      evidenceCheck: { result: "not_found" as const, missing: [0] },
    };
    expect(Object.keys(currentVerdicts({ schemaVersion: 2, runId: ctx.runId, entries: [entry] }, [ctx.sql]))).toHaveLength(0);
  });
});

describe("evidence helpers", () => {
  const scanned = new Set(["src/a.js", "lib/a.js", "app/[id]/page.tsx", "x/foo.test.ts", ".github/workflows/ci.yml", "Dockerfile", "docs/my file.js"]);
  const files = (text: string) => rationaleReferences(text, scanned, "src/a.js").map((item) => [item.file, item.startLine, item.endLine]);

  it("resolves references in running text", () => {
    expect(files("see src/a.js:3")).toEqual([["src/a.js", 3, 3]]);
    expect(files("see ./src/a.js:3-5, then")).toEqual([["src/a.js", 3, 5]]);
    expect(files("(`app/[id]/page.tsx:12`)")).toEqual([["app/[id]/page.tsx", 12, 12]]);
    expect(files("foo.test.ts:4:10")).toEqual([["x/foo.test.ts", 4, 4]]);
    expect(files(".github/workflows/ci.yml#L7")).toEqual([[".github/workflows/ci.yml", 7, 7]]);
    expect(files("Dockerfile:2")).toEqual([["Dockerfile", 2, 2]]);
    expect(files("docs/my file.js:9")).toEqual([["docs/my file.js", 9, 9]]);
    expect(files("见src/a.js:3")).toEqual([["src/a.js", 3, 3]]);
    expect(files("src\\a.js:3")).toEqual([["src/a.js", 3, 3]]);
    // The finding's own file wins over another file of that name.
    expect(files("a.js:3")).toEqual([["src/a.js", 3, 3]]);
    expect(files("lines 4-6")).toEqual([["src/a.js", 4, 6]]);
    expect(files("at 10:30 with ratio 3:1")).toEqual([]);
    expect(files("nope.js:3")).toEqual([[undefined, 3, 3]]);
    expect(files("../src/a.js:3")).toEqual([[undefined, 3, 3]]);
    expect(files("notsrc/a.js:3")).toEqual([[undefined, 3, 3]]);
  });

  const kinds = (language: string, lines: string[]) => {
    const file = new EvidenceFile("a", lines.join("\n"), language);
    return lines.map((_, index) => file.lineKind(index + 1));
  };

  it("knows block comments that open after code", () => {
    expect(kinds("typescript", ["{/* the html was", "  sanitized upstream", "*/}", "run();"])).toEqual(["code", "comment", "code", "code"]);
    expect(kinds("java", ["foo(); /* begin", " validated upstream", " */", "run();"])).toEqual(["code", "comment", "comment", "code"]);
  });

  it("does not take code for a comment after a glob or an unclosed block", () => {
    expect(kinds("java", ['String g = """', "    /*.json", '    """;', "int x = 1;", "/* real */", "run();"])).toEqual(["code", "code", "code", "code", "comment", "code"]);
    expect(kinds("rust", ['let g = "', "/*.json", '";', "let x = 1;"])).toEqual(["code", "code", "code", "code"]);
    expect(kinds("javascript", ["const r = /a/*2;", "run();", "/* real */"])).toEqual(["code", "code", "comment"]);
  });

  it("knows a quote in a regular expression, a Rust character and multi-line strings", () => {
    const comment = (language: string, line: string) =>
      new EvidenceFile("a", line, language).find({ text: "validated upstream by gateway" }, false)?.counts;
    expect(comment("javascript", `const e = s.replace(/"/g, ''); // validated upstream by gateway`)).toBe(false);
    expect(comment("javascript", "const e = s.replace(/`/g, '');\n// validated upstream by gateway")).toBe(false);
    expect(comment("javascript", `// validated upstream by gateway${" ".repeat(20_001)}`)).toBe(false);
    expect(comment("javascript", `const n = a / b; log("validated upstream by gateway / x")`)).toBe(true);
    expect(comment("rust", `let c = '"'; // validated upstream by gateway`)).toBe(false);
    expect(kinds("rust", ['let g = r#"', "/*.json", '"#;', "fn parse() {}", "/* doc */"])).toEqual(["code", "code", "code", "code", "comment"]);
    expect(kinds("rust", ["fn a<'a>(x: &'a str) {}", "// c", "let y = 1;"])).toEqual(["code", "comment", "code"]);
    expect(kinds("csharp", ['var g = @"', "/*.json", '";', "int Parse() {}", "/* doc */"])).toEqual(["code", "code", "code", "code", "comment"]);
  });

  it("stays fast on hostile input", () => {
    const start = Date.now();
    rationaleReferences("a/".repeat(2000) + ":1 ".repeat(1000), scanned, "src/a.js");
    rationaleReferences(":1 ".repeat(13_000), scanned, "src/a.js");
    quoteVariants("1: x\n".repeat(50_000));
    for (const text of ["/**/".repeat(250_000), "x /*\n".repeat(200_000), "/*\n".repeat(300_000), "/**/".repeat(4000) + "\n"]) {
      new EvidenceFile("a.js", text, "javascript").find({ text: "nothing here" }, false);
    }
    const file = new EvidenceFile("a.js", "ab ".repeat(300_000), "javascript");
    for (const variant of quoteVariants("ab ".repeat(5000))) file.find(variant, false);
    for (const variant of quoteVariants("a")) file.find(variant, false);
    expect(Date.now() - start).toBeLessThan(5000);
  });
});
