import fs from "node:fs";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { applyLineReplacements, expandReplacement, lineReplacements, suggestFix } from "../src/fix.js";
import { inventory } from "../src/inventory.js";
import { RuleLoadError, loadRules, scanRules, type LoadedRule } from "../src/rules.js";
import { scanProject } from "../src/scan.js";
import { RULES_DIR, VULNERABLE, cleanup, loadExpected, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("fix-templates");
afterAll(() => cleanup(temp));

const ruleSet = loadRules(RULES_DIR);
const expected = loadExpected();
const withReplace = ruleSet.rules.filter((rule) => rule.fix?.replace);

function hitsAt(root: string, rule: LoadedRule, file: string, line: number): number {
  const inv = inventory(root);
  const entry = inv.files.find((candidate) => candidate.relPath === file);
  if (!entry) throw new Error(`${file} is not in the inventory of ${root}`);
  const result = scanRules([entry], { ...ruleSet, rules: [rule] }, { inlineIgnore: false });
  return result.hits.filter((hit) => hit.rule.id === rule.id && hit.line === line).length;
}

describe("fix templates of the bundled rules", () => {
  it("at least 40 rules carry a fix with a suggested replacement, every fix has a description in both languages", () => {
    expect(withReplace.length).toBeGreaterThanOrEqual(40);
    for (const rule of ruleSet.rules.filter((candidate) => candidate.fix)) {
      expect(rule.fix?.description.length, rule.id).toBeGreaterThan(10);
      expect(rule.fix?.description_zh, rule.id).toBeTruthy();
    }
  });

  it("gives no replacement where one would be unsafe or break the code (review M2, L1)", () => {
    for (const id of [
      "py-jwt-verify-false",
      "py-tempfile-mktemp",
      "py-chmod-777",
      "go-file-permissions",
      "cs-ecb-mode",
      "java-cipher-ecb",
      "py-aes-ecb",
      "py-subprocess-shell",
      "go-weak-hash",
      "js-helmet-csp-disabled",
    ]) {
      const rule = ruleSet.rules.find((candidate) => candidate.id === id);
      expect(rule?.fix?.description, id).toBeTruthy();
      expect(rule?.fix?.replace, id).toBeUndefined();
    }
    const yamlRule = ruleSet.rules.find((candidate) => candidate.id === "py-yaml-load") as LoadedRule;
    expect(lineReplacements(yamlRule, "yaml.load(d, yaml.Loader)", 1)).toEqual([]);
    expect(lineReplacements(yamlRule, "yaml.load(d, Loader=yaml.FullLoader)", 1)).toEqual([]);
    expect(applyLineReplacements("x = yaml.load(d)", lineReplacements(yamlRule, "x = yaml.load(d)", 1))).toBe("x = yaml.safe_load(d)");
    const bind = ruleSet.rules.find((candidate) => candidate.id === "py-bind-all") as LoadedRule;
    expect(lineReplacements(bind, 'sock.bind(("::", 80))', 1)).toEqual([]);
    const random = ruleSet.rules.find((candidate) => candidate.id === "py-weak-random") as LoadedRule;
    expect(applyLineReplacements("token = random.choice(a)", lineReplacements(random, "token = random.choice(a)", 1))).toBe(
      "token = random.SystemRandom().choice(a)",
    );
    expect(withReplace.length).toBe(69);
  });

  // Every rule with `fix.replace`: on each seed line the replacement applies
  // to, the replaced line is no longer matched by the rule. At least one seed
  // of the rule must be such a line, so every replacement is exercised.
  it.each(withReplace.map((rule) => rule.id))("the replacement of %s removes the hit on its seeds", (id) => {
    const rule = withReplace.find((candidate) => candidate.id === id) as LoadedRule;
    const seeds = expected.seeds.filter((seed) => seed.ruleId === id);
    expect(seeds.length, `${id} has no seed`).toBeGreaterThan(0);
    let applied = 0;
    for (const [index, seed] of seeds.entries()) {
      const original = fs.readFileSync(path.join(VULNERABLE, seed.file), "utf8");
      const lines = original.split("\n");
      const line = lines[seed.line - 1] as string;
      const replacements = lineReplacements(rule, line, seed.line);
      if (replacements.length === 0) continue;
      applied += 1;
      const before = path.join(temp, `${id}-${index}-before`);
      writeFile(before, seed.file, original);
      expect(hitsAt(before, rule, seed.file, seed.line), `${id} reproduces ${seed.file}:${seed.line}`).toBeGreaterThan(0);
      const fixed = [...lines];
      fixed[seed.line - 1] = applyLineReplacements(line, replacements);
      expect(fixed[seed.line - 1]).not.toBe(line);
      const after = path.join(temp, `${id}-${index}-after`);
      writeFile(after, seed.file, fixed.join("\n"));
      expect(
        hitsAt(after, rule, seed.file, seed.line),
        `${id} still matches ${seed.file}:${seed.line} after the replacement: ${fixed[seed.line - 1]}`,
      ).toBe(0);
    }
    expect(applied, `the replacement of ${id} applies to none of its seeds`).toBeGreaterThan(0);
  });
});

describe("fix template mechanics", () => {
  it("expands $1, $<name>, $$ and $& like String.prototype.replace", () => {
    const regex = /(?<a>x)(y)?/;
    const match = regex.exec("axyb") as RegExpExecArray;
    for (const template of ["[$1]", "[$<a>]", "$$", "$&", "$2$1", "$11", "$<missing>", "$9", "$`|$'"]) {
      const whole = "axyb".replace(regex, template);
      const expected = whole.slice(match.index, whole.length - ("axyb".length - match.index - match[0].length));
      expect(expandReplacement(template, match, "axyb"), template).toBe(expected);
    }
  });

  it("suggests nothing on a line that holds a credential, and never more than the cap", () => {
    const rule = ruleSet.rules.find((candidate) => candidate.id === "py-tls-disabled") as LoadedRule;
    expect(lineReplacements(rule, 'requests.get(u, verify=False)', 3)).toEqual([
      { line: 3, startColumn: 17, endColumn: 29, deleted: "verify=False", inserted: "verify=True" },
    ]);
    const secretLine = 'requests.get(u, verify=False, headers={"Authorization": "Bearer ghp_' + "a".repeat(36) + '"})';
    expect(lineReplacements(rule, secretLine, 1)).toEqual([]);
    const fix = suggestFix(rule, secretLine, 1);
    expect(fix?.description).toBe(rule.fix?.description);
    expect(fix?.replacements).toBeUndefined();
    const many = Array.from({ length: 30 }, () => "verify=False").join(", ");
    expect(lineReplacements(rule, `f(${many})`, 1)).toHaveLength(20);
  });

  it("rejects fix.replace on credential and binary rules, and an invalid replacement pattern", () => {
    const dir = path.join(temp, "bad-rules");
    const base = "id: x-rule\n    title: t\n    severity: high\n    confidence: high\n    cwe: CWE-1\n    message: m\n    remediation: r\n";
    const write = (body: string): string => {
      fs.rmSync(dir, { recursive: true, force: true });
      writeFile(dir, "r.yml", `rules:\n  - ${base}${body}`);
      return dir;
    };
    expect(() => loadRules(write("    languages: [python]\n    pattern: 'a'\n    redactEvidence: true\n    fix:\n      description: d\n      replace: { pattern: 'a', with: 'b' }\n"))).toThrow(/redactEvidence/);
    expect(() => loadRules(write("    languages: [binary]\n    fileType: [elf]\n    fix:\n      description: d\n      replace: { pattern: 'a', with: 'b' }\n"))).toThrow(/binary/);
    expect(() => loadRules(write("    languages: [python]\n    pattern: 'a'\n    fix:\n      description: d\n      replace: { pattern: '(', with: 'b' }\n"))).toThrow(RuleLoadError);
    expect(() => loadRules(write("    languages: [python]\n    pattern: 'a'\n    fix:\n      replace: { pattern: 'a', with: 'b' }\n"))).toThrow(/description/);
    // {{NAME}} definitions expand in the replacement pattern.
    fs.rmSync(dir, { recursive: true, force: true });
    writeFile(dir, "r.yml", `definitions:\n  WORD: 'insecure'\nrules:\n  - ${base}    languages: [python]\n    pattern: 'a'\n    fix:\n      description: d\n      replace: { pattern: '{{WORD}}', with: 'secure' }\n`);
    expect(loadRules(dir).rules[0]?.compiled.fixReplace?.source).toBe("insecure");
  });

  it("records the fix on findings and emits SARIF fixes for suggested replacements", async () => {
    const root = path.join(temp, "scan");
    writeFile(root, "app.py", "import requests\nrequests.get(url, verify=False)\n");
    writeFile(root, "Dockerfile", "FROM node:latest\n");
    const result = await scanProject({ root, offline: true, engines: ["builtin"], formats: ["sarif"], noBaseline: true });
    const tls = result.findings.find((finding) => finding.ruleId === "py-tls-disabled");
    expect(tls?.fix?.replacements).toEqual([
      { line: 2, startColumn: 19, endColumn: 31, deleted: "verify=False", inserted: "verify=True" },
    ]);
    const latest = result.findings.find((finding) => finding.ruleId === "dockerfile-latest-tag");
    expect(latest?.fix?.description).toMatch(/Pin the base image/);
    expect(latest?.fix?.replacements).toBeUndefined();
    const sarif = JSON.parse(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8")) as {
      runs: Array<{ results: Array<{ ruleId: string; fixes?: unknown[]; properties: Record<string, unknown> }> }>;
    };
    const results = sarif.runs[0]?.results ?? [];
    const tlsResult = results.find((item) => item.ruleId === "py-tls-disabled");
    expect(tlsResult?.fixes).toEqual([
      {
        description: { text: tls?.fix?.description },
        artifactChanges: [
          {
            artifactLocation: { uri: "app.py", uriBaseId: "%SRCROOT%" },
            replacements: [
              {
                deletedRegion: { startLine: 2, startColumn: 19, endColumn: 31 },
                insertedContent: { text: "verify=True" },
              },
            ],
          },
        ],
      },
    ]);
    expect(tlsResult?.properties.fix).toBeUndefined();
    const latestResult = results.find((item) => item.ruleId === "dockerfile-latest-tag");
    expect(latestResult?.fixes).toBeUndefined();
    expect(latestResult?.properties.fix).toEqual({ description: latest?.fix?.description });
  });
});
