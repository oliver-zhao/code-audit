import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { commentRanges, inComment } from "../src/commentRanges.js";
import { createFinding, type Finding } from "../src/finding.js";
import { inventory } from "../src/inventory.js";
import { mergeFindingPair } from "../src/external/merge.js";
import { applyPathContext, classifyPath, isHeuristicSecretFinding } from "../src/pathContext.js";
import { decodeHtmlEntities, isMadeUpValue, isProseValue, isTestNamePrefix } from "../src/placeholder.js";
import { scanProject } from "../src/scan.js";
import { scanSecrets } from "../src/secrets.js";
import { CLEAN, VULNERABLE, cleanup, makeTempDir, writeFile } from "./helpers.js";

// The two heuristic secret detectors (`name = "value"` and credentials in a
// URL) on a real project: 117 hits, none a credential. What they now know
// about the value, the name, a comment and a test path.

const temp = makeTempDir("secrets-heuristics");
afterAll(() => cleanup(temp));

const HEURISTIC = new Set(["secret-generic-assignment", "secret-url-credentials"]);

type Row = [file: string, line: number, rule: string, confidence: string, adjustments: string[] | undefined];

function rows(findings: readonly Finding[], dir: string): Row[] {
  return findings
    .filter((finding) => finding.file.startsWith(dir) && finding.category === "secrets")
    .map((finding): Row => [finding.file, finding.startLine, finding.ruleId, finding.confidence, finding.adjustments])
    .sort((a, b) => (a[0] === b[0] ? a[1] - b[1] || (a[2] < b[2] ? -1 : 1) : a[0] < b[0] ? -1 : 1));
}

describe("value, name and comment judgements of the detector", () => {
  it("reports every clean sample, none above low confidence", () => {
    const found = scanSecrets(inventory(path.join(CLEAN, "secrets")).files).findings;
    expect(rows(found, "").filter((row) => !row[0].includes("/"))).toEqual([
      // The Javadoc example: entities decoded, then a placeholder.
      ["CronClient.java", 7, "secret-generic-assignment", "low", ["placeholder-value", "comment-context"]],
      ["CronClient.java", 8, "secret-generic-assignment", "low", ["placeholder-value", "comment-context"]],
      ["CronClient.java", 12, "secret-generic-assignment", "low", ["unlikely-value"]],
      ["CronClient.java", 15, "secret-generic-assignment", "low", ["unlikely-value"]],
      ["i18n.ts", 4, "secret-generic-assignment", "low", ["unlikely-value"]],
      ["i18n.ts", 5, "secret-generic-assignment", "low", ["unlikely-value"]],
      // "Enter your password" is placeholder words from end to end.
      ["i18n.ts", 6, "secret-generic-assignment", "low", ["placeholder-value"]],
      ["i18n.ts", 10, "secret-generic-assignment", "low", ["unlikely-value"]],
      ["i18n.ts", 11, "secret-generic-assignment", "low", ["unlikely-value"]],
      ["mock-data.ts", 3, "secret-generic-assignment", "low", ["unlikely-value"]],
      ["mock-data.ts", 4, "secret-generic-assignment", "low", ["test-name"]],
      ["mock-data.ts", 5, "secret-generic-assignment", "low", ["test-name"]],
      ["mock-data.ts", 7, "secret-generic-assignment", "low", ["unlikely-value"]],
      ["mock-data.ts", 8, "secret-generic-assignment", "low", ["unlikely-value"]],
      ["mock-data.ts", 9, "secret-url-credentials", "low", ["unlikely-value"]],
    ]);
  });

  it("keeps the confidence of what looks like a credential, and lowers a comment one step", () => {
    const found = scanSecrets(inventory(path.join(VULNERABLE, "secrets")).files).findings;
    expect(rows(found, "config.ts")).toEqual([
      ["config.ts", 2, "secret-generic-assignment", "high", undefined],
      ["config.ts", 3, "secret-generic-assignment", "high", undefined],
      ["config.ts", 4, "secret-url-credentials", "high", undefined],
      ["config.ts", 6, "secret-generic-assignment", "high", undefined],
      ["config.ts", 8, "secret-generic-assignment", "high", undefined],
      ["config.ts", 12, "secret-generic-assignment", "medium", ["comment-context"]],
    ]);
    expect(rows(found, "Deploy.java")).toEqual([
      ["Deploy.java", 5, "secret-generic-assignment", "high", undefined],
      // Provider formats are not heuristics: a comment changes nothing.
      ["Deploy.java", 6, "secret-aws-access-key", "high", undefined],
    ]);
    // The seeds that were there before are all still reported as before.
    expect(rows(found, "secrets.txt").map((row) => [row[1], row[2], row[3]])).toEqual([
      [1, "secret-aws-access-key", "high"],
      [2, "secret-github-token", "high"],
      [3, "secret-slack-token", "high"],
      [4, "secret-generic-assignment", "high"],
      [5, "secret-generic-assignment", "high"],
      [6, "secret-generic-assignment", "low"],
      [8, "secret-private-key", "high"],
    ]);
  });

  it("tells prose and made-up data from values that could be a credential", () => {
    for (const value of ["Opsgenie API Key", "API Key (custom header)", "API Key(自定义请求头)", "パスワード", "key：值", "Bearer token goes here"]) {
      expect([value, isProseValue(value)]).toEqual([value, true]);
    }
    for (const value of [
      "Xk29fjq0LmZq",
      "  padded-value  ",
      "naïve-Passwörd",
      // A credential with its scheme is not prose.
      "Bearer 9f8a7c6b5d4e3f2a1b0c9d8e7f6a5b4c",
      "Basic dXNlcjpYazltUDJ2TDhxUjU=",
      "token   ghs_abcdefghijklmnop",
    ]) {
      expect([value, isProseValue(value)]).toEqual([value, false]);
    }
    for (const value of [
      "password123",
      "mock-token-seed",
      "real-token",
      "cron-token-abc",
      "some-token-value",
      "secretpassword",
      "Test_Password1",
      "API.KEY",
    ]) {
      expect([value, isMadeUpValue(value)]).toEqual([value, true]);
    }
    for (const value of [
      "hunter2-prod", // no credential or placeholder word
      "Winter2024-admin", // "admin" is no credential word: a password someone chose
      "root-user-1",
      "Summer2024",
      "token-xkcdqwrtplm", // a word without a vowel is not a word
      "token-aB3xK9", // digits inside, mixed case
      "password12345", // more than four digits
      "Tr0ub4dor-token",
      "pAsSwOrD-token",
      "a-b-c-d-e-f-token", // more than six parts
      "Test_Password_1", // a part of digits alone
      "Fake-Password-For-Fixture-Only-2026",
      "",
    ]) {
      expect([value, isMadeUpValue(value)]).toEqual([value, false]);
    }
    expect(decodeHtmlEntities("&lt;ciphertext&gt; &amp; &quot;x&quot; &#39;y&apos;")).toBe("<ciphertext> & \"x\" 'y'");
    // One pass only: an escaped entity stays an entity.
    expect(decodeHtmlEntities("&amp;lt;x&amp;gt;")).toBe("&lt;x&gt;");
    expect(decodeHtmlEntities("&unknown; &lt")).toBe("&unknown; &lt");
    for (const prefix of ["MOCK_UNVERIFIED_", "fake.", "test-db-", "spring.EXAMPLE.", "Dummy_"]) {
      expect([prefix, isTestNamePrefix(prefix)]).toEqual([prefix, true]);
    }
    for (const prefix of ["", "db_", "latest_", "contest_", "mockery_", "attestation.", "example_com_", "example.org."]) {
      expect([prefix, isTestNamePrefix(prefix)]).toEqual([prefix, false]);
    }
  });

  it("knows comments from code and strings in the C-like languages and Python", () => {
    const at = (language: string, source: string, needle: string): boolean => {
      const lines = source.split("\n");
      const line = lines.findIndex((text) => text.includes(needle));
      return inComment(commentRanges(lines, language), line, (lines[line] as string).indexOf(needle));
    };
    const java = [
      'String a = "http://x"; String p1 = "v"; // p2',
      "/* p3 */ String p4;",
      "/**",
      " * p5",
      " */ String p6 = \"/* p7\"; char c = '\"'; String p8; /* p9",
      "p10 */ String p11;",
    ].join("\n");
    // p9 opens a comment after code and does not close on its line: the
    // rest of that line is a comment, the next line (p10) is not taken to
    // be one. Only a comment that opens its line runs on (p5).
    expect(["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10", "p11"].map((name) => at("java", java, name))).toEqual([
      false, true, true, false, true, false, false, false, true, false, false,
    ]);
    // What looks like `/*` after code and is none: the following lines stay code.
    for (const [language, first] of [
      ["javascript", "const n = /a/*2;"],
      ["javascript", "const a = `${'`'} /* `;"],
      ["typescript", "<p>globs like src/* work</p>"],
      ["rust", 'let s = r#"a " /* b"#;'],
      ["csharp", 'var s = """a " /* b""";'],
    ] as const) {
      expect([first, at(language, `${first}\nconst v1 = 1;`, "v1")]).toEqual([first, false]);
    }
    const js = ["const t = `a // q1", "q2 /* q3 ` + 'it\\'s // q4' + \"x\"; // q5", "const r = 1; /* q6 */ const q7 = 2;"].join("\n");
    expect(["q1", "q2", "q3", "q4", "q5", "q6", "q7"].map((name) => at("javascript", js, name))).toEqual([
      false, false, false, false, true, true, false,
    ]);
    const rust = "fn f<'a>(x: &'a str) { let r1 = 1; } // r2";
    expect(["r1", "r2"].map((name) => at("rust", rust, name))).toEqual([false, true]);
    const python = ['a = "# s1"  # s2', "b = '''", "# s3", "''' + 'x'  # s4", "s5 = 1"].join("\n");
    expect(["s1", "s2", "s3", "s4", "s5"].map((name) => at("python", python, name))).toEqual([false, true, false, true, false]);
    // Regular-expression literals with comment openers in them.
    const regex = [
      'export function trim(p) { return p.replace(/\\/*$/, ""); }',
      "const t1 = 1;",
      "const u = /https?:\\/\\//.test(x); const t2 = 1; // t3",
      "const v = /[/*]x/.test(x);",
      "const t4 = 1;",
    ].join("\n");
    expect(["t1", "t2", "t3", "t4"].map((name) => at("typescript", regex, name))).toEqual([false, false, true, false]);
    // C# verbatim string: the backslash before the quote escapes nothing.
    const csharp = 'var d = @"C:\\dir\\"; var u1 = "x"; // u2';
    expect(["u1", "u2"].map((name) => at("csharp", csharp, name))).toEqual([false, true]);
    // A language without known comment syntax: nothing is a comment.
    expect(commentRanges(["# x", "// y"], "yaml").size).toBe(0);
  });

  it("stays linear on a file of comment and string openers", () => {
    const lines = Array.from({ length: 20_000 }, (_, index) => (index % 2 ? '/* "' : "' ` // /*").repeat(20));
    const started = Date.now();
    commentRanges(lines, "typescript");
    commentRanges(lines, "python");
    expect(Date.now() - started).toBeLessThan(2000);
    // One long line of escaped or lone quotes (900 kB took 150 s before the
    // search for a closing quote was bounded).
    for (const unit of ["\\'", "'", "' x ", '\\"', "`"]) {
      const hostile = ['String password = "x";', unit.repeat(Math.floor(19_000 / unit.length)), unit.repeat(Math.floor(900_000 / unit.length))];
      const before = Date.now();
      for (const language of ["java", "javascript", "csharp", "rust", "python"]) commentRanges(hostile, language);
      expect([unit, Date.now() - before < 1500]).toEqual([unit, true]);
    }
    // A line over the limit is not looked at and closes what was open.
    const long = ["/* open", "x".repeat(20_001), "const p = 1;"];
    expect(inComment(commentRanges(long, "java"), 2, 0)).toBe(false);
  });
});

describe("test paths", () => {
  it("knows e2e and integration-test directories", () => {
    for (const file of [
      "scripts/server-agent-e2e/Dockerfile.debian",
      "e2e/login.ts",
      "apps/web/e2e-tests/a.ts",
      "integration-test/A.java",
      "svc/integration-tests/a.py",
      "svc/api-integration-test/a.py",
      "src/integrationTest/java/A.java",
    ]) {
      expect([file, classifyPath(file)]).toEqual([file, "test"]);
    }
    for (const file of ["src/e2ee/crypto.ts", "src/integration/stripe.ts", "the2e/a.ts"]) {
      expect([file, classifyPath(file)]).toEqual([file, undefined]);
    }
  });

  const secret = (ruleId: string, file: string, confidence: "high" | "medium", rules?: string[]): Finding =>
    createFinding({
      ruleId,
      title: "t",
      category: "secrets",
      severity: "high",
      confidence,
      file,
      startLine: 1,
      evidence: "x",
      remediation: "r",
      provenance: { engine: "builtin-secrets", rule: ruleId, ...(rules ? { rules } : {}) },
    });

  it("puts a heuristic secret hit in a test path at low, others one step down or not at all", () => {
    const applied = (finding: Finding, options = {}): [string, string[] | undefined] => {
      const result = applyPathContext(finding, undefined, options);
      return [result.confidence, result.adjustments];
    };
    expect(applied(secret("secret-generic-assignment", "src/a.test.ts", "high"))).toEqual(["low", ["path-context:test"]]);
    expect(applied(secret("secret-url-credentials", "tests/a.py", "high"))).toEqual(["low", ["path-context:test"]]);
    expect(applied(secret("gitleaks-generic-api-key", "svc-e2e/a.py", "high"))).toEqual(["low", ["path-context:test"]]);
    // A Dockerfile in a test directory is test code for this purpose too.
    expect(applied(secret("secret-generic-assignment", "agent-e2e/Dockerfile.debian", "high"))).toEqual(["low", ["path-context:test"]]);
    // Not in a CI definition or an agent instruction file.
    expect(applied(secret("secret-generic-assignment", "tests/.github/workflows/ci.yml", "high"))).toEqual(["high", undefined]);
    expect(applied(secret("secret-generic-assignment", "tests/AGENTS.md", "high"))).toEqual(["high", undefined]);
    // Docs and examples as before: one step for the assignment, none for the URL.
    expect(applied(secret("secret-generic-assignment", "docs/a.md", "high"))).toEqual(["medium", ["path-context:docs"]]);
    expect(applied(secret("secret-url-credentials", "examples/a.py", "high"))).toEqual(["high", undefined]);
    // Provider formats and private keys keep their confidence in a test.
    expect(applied(secret("secret-aws-access-key", "tests/a.py", "high"))).toEqual(["high", undefined]);
    expect(applied(secret("secret-private-key", "tests/a.py", "high"))).toEqual(["high", undefined]);
    // A merged finding that a provider rule also reported is not heuristic.
    const merged = secret("secret-generic-assignment", "tests/a.py", "high", ["secret-generic-assignment", "aws-access-token"]);
    expect(isHeuristicSecretFinding(merged)).toBe(false);
    expect(applied(merged)[0]).toBe("medium");
    const generic = secret("secret-generic-assignment", "tests/a.py", "high", ["secret-generic-assignment", "generic-api-key"]);
    expect(applied(generic)).toEqual(["low", ["path-context:test"]]);
    // --untrusted (includeTests without the explicit flag) keeps the
    // lowering for the heuristics only; --include-tests turns it off.
    const untrusted = { includeTests: true, includeTestsHeuristic: false };
    expect(applied(secret("secret-generic-assignment", "tests/a.py", "high"), untrusted)).toEqual(["low", ["path-context:test"]]);
    expect(applied(secret("secret-aws-access-key", "tests/a.py", "high"), untrusted)).toEqual(["high", undefined]);
    const sast = createFinding({ ...secret("py-weak-hash", "tests/a.py", "high"), category: "sast" });
    expect(applied(sast, untrusted)).toEqual(["high", undefined]);
    expect(applied(secret("secret-generic-assignment", "tests/a.py", "high"), { includeTests: true })).toEqual(["high", undefined]);
    expect(applied(secret("secret-generic-assignment", "tests/a.py", "high"), { includeTests: true, includeTestsHeuristic: true })).toEqual([
      "high",
      undefined,
    ]);
  });
});

describe("a merge with another engine's result", () => {
  const finding = (engine: string, ruleId: string, adjustments?: string[]): Finding => ({
    ...createFinding({
      ruleId,
      title: "t",
      category: "secrets",
      severity: "high",
      confidence: adjustments ? "low" : "high",
      cwe: "CWE-798",
      file: "src/a.ts",
      startLine: 3,
      evidence: "x",
      remediation: "r",
      provenance: { engine, rule: ruleId },
    }),
    ...(adjustments ? { confidenceOriginal: "high" as const, adjustments } : {}),
  });

  it("keeps a judgement of the value only when both engines made one", () => {
    const ours = finding("builtin-secrets", "secret-generic-assignment", ["unlikely-value"]);
    const both = mergeFindingPair(ours, finding("gitleaks", "gitleaks-generic-api-key", ["unlikely-value"]));
    expect([both.confidence, both.adjustments]).toEqual(["low", ["unlikely-value"]]);
    // An imported result goes along with a placeholder judgement only when
    // it claims no more than the built-in detector did.
    const placeholder = finding("builtin-secrets", "secret-generic-assignment", ["placeholder-value"]);
    const importedSame = finding("import:semgrep", "import:semgrep:generic-secret");
    const importedCritical = { ...finding("import:codeql", "import:codeql:js-hardcoded-credentials"), severity: "critical" as const };
    for (const [a, b] of [[placeholder, importedSame], [importedSame, placeholder]] as const) {
      expect(mergeFindingPair(a, b).adjustments).toEqual(["placeholder-value"]);
    }
    for (const [a, b] of [[placeholder, importedCritical], [importedCritical, placeholder]] as const) {
      const merged = mergeFindingPair(a, b);
      expect([merged.severity, merged.confidence, merged.adjustments]).toEqual(["critical", "high", undefined]);
    }
    const mixed = mergeFindingPair(ours, finding("gitleaks", "gitleaks-generic-api-key", ["placeholder-value"]));
    expect([mixed.confidence, mixed.adjustments]).toEqual(["low", ["unlikely-value"]]);
    const one = mergeFindingPair(ours, finding("gitleaks", "gitleaks-generic-api-key"));
    expect([one.confidence, one.adjustments]).toEqual(["high", undefined]);
  });

  it("never lowers a finding that a format rule or a code rule reported too", () => {
    // A provider token (Gitleaks) or a hard-coded key (a code rule) merged
    // with a `name = "value"` hit that has a mock name, a comment or a
    // made-up value: the merged finding keeps its confidence.
    for (const adjustment of ["test-name", "comment-context", "unlikely-value"]) {
      for (const other of [finding("gitleaks", "gitleaks-gitlab-pat"), { ...finding("builtin-rules", "js-jwt-hardcoded-secret"), category: "sast" as const }]) {
        const ours = { ...finding("builtin-secrets", "secret-generic-assignment", [adjustment]), confidence: adjustment === "comment-context" ? ("medium" as const) : ("low" as const) };
        for (const merged of [mergeFindingPair(ours, other), mergeFindingPair(other, ours)]) {
          expect([adjustment, other.ruleId, merged.confidence, merged.adjustments]).toEqual([adjustment, other.ruleId, "high", undefined]);
        }
      }
    }
  });

  it("keeps the name and the comment whichever engine recorded them", () => {
    const named = mergeFindingPair(
      finding("builtin-secrets", "secret-generic-assignment", ["test-name"]),
      finding("gitleaks", "gitleaks-generic-api-key"),
    );
    expect([named.confidence, named.adjustments]).toEqual(["low", ["test-name"]]);
    const commented = mergeFindingPair(
      { ...finding("builtin-secrets", "secret-generic-assignment", ["comment-context"]), confidence: "medium" },
      finding("gitleaks", "gitleaks-generic-api-key"),
    );
    expect([commented.confidence, commented.adjustments]).toEqual(["medium", ["comment-context"]]);
  });
});

describe("in a scan", () => {
  const project = (name: string): string => {
    const root = path.join(temp, name);
    writeFile(root, "src/labels.ts", "export const l = { apiKey: 'Opsgenie API Key' };\n");
    writeFile(root, "src/mock.ts", "const MOCK_PASSWORD = 'Hq7pLm20xZwRt5';\nconst t = { token: 'mock-token-seed' };\n");
    writeFile(root, "src/Doc.java", '/**\n * {"token": "&lt;ciphertext&gt;"}\n * password = "Xk29fjq0LmZq"\n */\nclass Doc {}\n');
    writeFile(root, "src/a.test.ts", "const u = { password: 'Vq82nRt0pLxM' };\nconst d = 'postgres://app:Vq82nRt0pLxM@localhost/t';\n");
    writeFile(root, "agent-e2e/setup.ts", "export const a = { apiKey: 'Jw30xPq7mNv2Ls8K' };\n");
    writeFile(root, "tests/aws.py", 'KEY = "AKIAIOSFODNN7EXAMPLE"\n');
    return root;
  };
  const scan = (root: string, name: string, options: Record<string, unknown> = {}) =>
    scanProject({ root, out: path.join(temp, `out-${name}`), offline: true, engines: ["builtin"], ...options });

  it("counts none of the samples, with --untrusted too", async () => {
    const root = project("counted");
    for (const untrusted of [false, true]) {
      const run = await scan(root, `counted-${untrusted}`, { untrusted });
      const secrets = rows(run.findings, "");
      expect(secrets.filter((row) => HEURISTIC.has(row[2]))).toEqual([
        ["agent-e2e/setup.ts", 1, "secret-generic-assignment", "low", ["path-context:test"]],
        ["src/Doc.java", 2, "secret-generic-assignment", "low", ["placeholder-value", "comment-context"]],
        ["src/Doc.java", 3, "secret-generic-assignment", "medium", ["comment-context"]],
        ["src/a.test.ts", 1, "secret-generic-assignment", "low", ["path-context:test"]],
        ["src/a.test.ts", 2, "secret-url-credentials", "low", ["path-context:test"]],
        ["src/labels.ts", 1, "secret-generic-assignment", "low", ["unlikely-value"]],
        ["src/mock.ts", 1, "secret-generic-assignment", "low", ["test-name"]],
        ["src/mock.ts", 2, "secret-generic-assignment", "low", ["unlikely-value"]],
      ]);
      // A provider format is no heuristic: with --untrusted the documented
      // example key counts again, as before.
      expect(secrets.filter((row) => row[2] === "secret-aws-access-key")).toEqual([
        ["tests/aws.py", 1, "secret-aws-access-key", untrusted ? "high" : "low", untrusted ? undefined : ["placeholder-value"]],
      ]);
      // What was lowered is said on the cover of the report.
      const warning = run.warnings.concat(JSON.stringify(run.summary.reductions.demoted)).join("\n");
      expect(warning).toContain('"total":');
      expect(run.summary.reductions.demoted.total).toBeGreaterThanOrEqual(untrusted ? 6 : 7);
    }
  });

  it("does not let a decoy assignment on the same line lower a code finding", async () => {
    const root = path.join(temp, "decoy");
    writeFile(
      root,
      "app/a.js",
      'const jwt = require("jsonwebtoken");\nconst t = jwt.sign(p, "Xk9mP2vL8qR5zzQ7abcd1234"); /* x */ const example_token = "Zk9mP2vL8qR5zzQ7abcd1234";\n',
    );
    for (const untrusted of [false, true]) {
      const run = await scan(root, `decoy-${untrusted}`, { untrusted });
      const jwt = run.findings.find((record) => record.ruleId === "js-jwt-hardcoded-secret" || (record.provenance as { rules?: string[] }).rules?.includes("js-jwt-hardcoded-secret"));
      expect(jwt).toBeDefined();
      expect([untrusted, jwt?.confidence === "low", jwt?.adjustments]).toEqual([untrusted, false, undefined]);
    }
  });

  it("says in the cover warning that --untrusted does not undo these", async () => {
    const run = await scan(project("warning"), "warning", { untrusted: true });
    const { reductionWarnings } = await import("../src/report.js");
    const warning = reductionWarnings(run.summary).join("\n");
    expect(warning).toMatch(/secret value that looks like a placeholder, prose or made-up data, or has a mock or test name \d+, off with `--include-placeholders`/);
    expect(warning).toContain("`--untrusted` turns all of these off, except what the two heuristic secret detectors");
    // The count of lowered findings puts them under the same heading.
    expect(run.summary.confidenceLowered.placeholder).toBeGreaterThanOrEqual(3);
  });

  it("gives the detector's own confidence back with the explicit flags", async () => {
    const root = project("explicit");
    const placeholders = rows((await scan(root, "explicit-p", { includePlaceholders: true })).findings, "src/");
    expect(placeholders).toEqual([
      ["src/Doc.java", 2, "secret-generic-assignment", "low", ["comment-context"]],
      ["src/Doc.java", 3, "secret-generic-assignment", "medium", ["comment-context"]],
      ["src/a.test.ts", 1, "secret-generic-assignment", "low", ["path-context:test"]],
      ["src/a.test.ts", 2, "secret-url-credentials", "low", ["path-context:test"]],
      ["src/labels.ts", 1, "secret-generic-assignment", "high", undefined],
      ["src/mock.ts", 1, "secret-generic-assignment", "medium", undefined],
      ["src/mock.ts", 2, "secret-generic-assignment", "high", undefined],
    ]);
    const tests = rows((await scan(root, "explicit-t", { includeTests: true })).findings, "");
    expect(tests.filter((row) => row[4]?.some((reason) => reason.startsWith("path-context")))).toEqual([]);
    expect(tests.find((row) => row[0] === "src/a.test.ts" && row[1] === 2)?.[3]).toBe("high");
    const both = rows((await scan(root, "explicit-u", { untrusted: true, includeTests: true, includePlaceholders: true })).findings, "");
    expect(both.filter((row) => row[3] === "low")).toEqual([
      ["src/Doc.java", 2, "secret-generic-assignment", "low", ["comment-context"]],
    ]);
  });
});
