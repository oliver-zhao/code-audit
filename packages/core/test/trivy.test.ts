import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  TRIVY_BUILTIN_MAP,
  TRIVY_DEFAULT_CWE,
  TRIVY_OFFLINE_MISCONFIG_SCANNERS,
  canonicalTrivyId,
  cleanText,
  filesWithTrivyIgnore,
  mergeTrivyIntoBuiltin,
  parseTrivyReport,
  parseTrivyVersion,
  runTrivy,
  sweepStaleTempEntries,
  trivyArgs,
  trivyEnv,
  trivyReference,
} from "../src/external/index.js";
import { createFinding, type Finding } from "../src/finding.js";
import { loadRules } from "../src/rules.js";
import { scanProject } from "../src/scan.js";
import { REPO_ROOT, RULES_DIR, cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("trivy");
afterAll(() => cleanup(temp));

const RECORDED_067 = path.join(REPO_ROOT, "packages/core/test/recorded/trivy-fs-0.67.json");
const RECORDED_076 = path.join(REPO_ROOT, "packages/core/test/recorded/trivy-fs-0.76.json");
const FAKE_TOKEN = "code-audit-fake-token-value-0001";

/** A project whose files match the paths in the recorded reports. */
function makeProject(name: string): string {
  const root = path.join(temp, name);
  writeFile(root, "Dockerfile", `FROM alpine:3.20\nRUN apk add --no-cache curl\nENV API_TOKEN="${FAKE_TOKEN}"\n`);
  writeFile(
    root,
    "k8s/pod.yaml",
    [
      "apiVersion: v1",
      "kind: Pod",
      "metadata:",
      "  name: demo",
      "spec:",
      "  containers:",
      "    - name: app",
      "      image: nginx:1.27",
      "      securityContext:",
      "        privileged: true",
      "",
    ].join("\n"),
  );
  writeFile(
    root,
    "infra/main.tf",
    'module "bucket" {\n  source  = "terraform-aws-modules/s3-bucket/aws"\n  version = "4.1.0"\n}\n',
  );
  fs.mkdirSync(path.join(root, "charts"), { recursive: true });
  fs.writeFileSync(path.join(root, "charts/demo.tgz"), Buffer.from([0x1f, 0x8b, 0x08, 0x00]));
  writeFile(root, "LICENSE", "Apache License\nVersion 2.0, January 2004\n");
  writeFile(
    root,
    "package-lock.json",
    JSON.stringify(
      {
        name: "demo",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": { name: "demo", version: "1.0.0", dependencies: { lodash: "^4.17.21", debug: "^4.3.4", "gpl-thing": "1.0.0" } },
          "node_modules/lodash": { version: "4.17.21" },
          "node_modules/debug": { version: "4.3.4" },
          "node_modules/foo/node_modules/debug": { version: "2.6.9" },
          "node_modules/gpl-thing": { version: "1.0.0" },
        },
      },
      null,
      2,
    ),
  );
  writeFile(root, "node_modules/left-pad/package.json", JSON.stringify({ name: "left-pad", version: "1.3.0", license: "WTFPL" }));
  return fs.realpathSync(root);
}

/** Flags of `trivy fs` with a value, as documented for v0.50 to v0.76. */
const VALUE_FLAGS = [
  "--scanners",
  "--format",
  "--output",
  "--exit-code",
  "--timeout",
  "--misconfig-scanners",
  "--config",
  "--ignorefile",
];
const BOOLEAN_FLAGS = [
  "--quiet",
  "--skip-db-update",
  "--skip-java-db-update",
  "--offline-scan",
  "--skip-check-update",
  "--skip-policy-update",
  "--disable-telemetry",
  "--skip-version-check",
];

/**
 * A fake `trivy`: answers `--version`, rejects unknown flags like the real
 * CLI (exit 1), records its argv, working directory and environment, and
 * copies `report.json` from its own directory to --output.
 */
function fakeTrivy(
  name: string,
  report: string | undefined,
  options: { version?: string; exitCode?: number; sleepMs?: number; flags?: string[] } = {},
): { dir: string; exe: string; calls: () => Array<{ argv: string[]; cwd: string; env: Record<string, string> }> } {
  const dir = path.join(temp, name);
  fs.mkdirSync(dir, { recursive: true });
  if (report) fs.copyFileSync(report, path.join(dir, "report.json"));
  const valueFlags = VALUE_FLAGS;
  const booleanFlags = options.flags ?? BOOLEAN_FLAGS;
  // Works whether Node loads the file as CommonJS or as an ES module.
  const source = [
    "(async () => {",
    "const fs = await import('node:fs');",
    "const path = await import('node:path');",
    "const __dirname = path.dirname(fs.realpathSync(process.argv[1]));",
    "const args = process.argv.slice(2);",
    `if (args[0] === '--version') { process.stdout.write(${JSON.stringify(`Version: ${options.version ?? "0.67.2"}\n`)}); process.exit(0); }`,
    "fs.appendFileSync(path.join(__dirname, 'calls.jsonl'), JSON.stringify({ argv: args, cwd: process.cwd(), env: process.env }) + '\\n');",
    `const valueFlags = ${JSON.stringify(valueFlags)};`,
    `const booleanFlags = ${JSON.stringify(booleanFlags)};`,
    "if (args[0] !== 'fs') { process.stderr.write('unknown command'); process.exit(1); }",
    "let output;",
    "for (let i = 1; i < args.length; i++) {",
    "  const a = args[i];",
    "  if (!a.startsWith('-')) continue;",
    "  if (valueFlags.includes(a)) { if (a === '--output') output = args[i + 1]; i++; continue; }",
    "  if (booleanFlags.includes(a)) continue;",
    "  process.stderr.write('Error: unknown flag: ' + a + '\\n'); process.exit(1);",
    "}",
    `const sleep = ${options.sleepMs ?? 0};`,
    "const finish = () => {",
    "  const report = path.join(__dirname, 'report.json');",
    "  if (output && fs.existsSync(report)) fs.copyFileSync(report, output);",
    `  process.exit(${options.exitCode ?? 0});`,
    "};",
    "if (sleep > 0) setTimeout(finish, sleep); else finish();",
    "})();",
  ].join("\n");
  const exe = path.join(dir, "trivy");
  fs.writeFileSync(exe, `#!/usr/bin/env node\n${source}\n`, "utf8");
  fs.chmodSync(exe, 0o755);
  return {
    dir,
    exe,
    calls: () => {
      const file = path.join(dir, "calls.jsonl");
      if (!fs.existsSync(file)) return [];
      return fs
        .readFileSync(file, "utf8")
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { argv: string[]; cwd: string; env: Record<string, string> });
    },
  };
}

function trivyTempDirs(): string[] {
  return fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith("code-audit-trivy-"));
}

describe("trivy check ids", () => {
  it("maps every reported form of an id to one stable form", () => {
    expect(canonicalTrivyId("KSV017")).toBe("KSV-0017");
    expect(canonicalTrivyId("AVD-KSV-0017")).toBe("KSV-0017");
    expect(canonicalTrivyId("KSV-0017")).toBe("KSV-0017");
    expect(canonicalTrivyId("DS002")).toBe("DS-0002");
    expect(canonicalTrivyId("DS-0002")).toBe("DS-0002");
    expect(canonicalTrivyId("AVD-AWS-0086")).toBe("AWS-0086");
    expect(canonicalTrivyId("AWS-0086")).toBe("AWS-0086");
    expect(canonicalTrivyId("avd-aws-0086")).toBe("AWS-0086");
    expect(canonicalTrivyId("KSV01010")).toBe("KSV-01010");
    expect(canonicalTrivyId("KSV-01010")).toBe("KSV-01010");
    expect(canonicalTrivyId("my-custom.check_1")).toBe("my-custom.check_1");
  });

  it("refuses ids that are not plain short tokens", () => {
    expect(canonicalTrivyId("../../etc x")).toBeUndefined();
    expect(canonicalTrivyId("")).toBeUndefined();
    expect(canonicalTrivyId("a".repeat(65))).toBeUndefined();
    expect(canonicalTrivyId(17)).toBeUndefined();
    expect(canonicalTrivyId("KSV\n017")).toBeUndefined();
  });

  it("maps only to built-in IaC rules that exist and share the CWE", () => {
    const rules = new Map(loadRules(RULES_DIR).rules.map((rule) => [rule.id, rule]));
    for (const [id, mapping] of Object.entries(TRIVY_BUILTIN_MAP)) {
      expect(canonicalTrivyId(id), id).toBe(id);
      expect(mapping.builtin.length, id).toBeGreaterThan(0);
      for (const ruleId of mapping.builtin) {
        const rule = rules.get(ruleId);
        expect(rule, `${id} -> ${ruleId}`).toBeDefined();
        expect(rule?.cwe, `${id} -> ${ruleId}`).toBe(mapping.cwe);
      }
    }
    expect(TRIVY_BUILTIN_MAP["KSV-0017"]?.builtin).toContain("k8s-privileged-container");
    expect(TRIVY_DEFAULT_CWE).toBe("CWE-16");
  });
});

describe("trivy arguments", () => {
  const base = { root: "/abs/root", reportPath: "/tmp/x/report.json" };

  it("scans for misconfigurations and licenses only, writing JSON to a file", () => {
    const args = trivyArgs({ ...base, noNetwork: false, untrusted: false, version: "Version: 0.67.2" });
    expect(args[0]).toBe("fs");
    expect(args[args.indexOf("--scanners") + 1]).toBe("misconfig,license");
    expect(args[args.indexOf("--format") + 1]).toBe("json");
    expect(args[args.indexOf("--output") + 1]).toBe(base.reportPath);
    expect(args[args.indexOf("--exit-code") + 1]).toBe("0");
    for (const flag of ["--quiet", "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--disable-telemetry", "--skip-version-check"]) {
      expect(args).toContain(flag);
    }
    expect(args.join(" ")).not.toMatch(/vuln|secret/);
    // Online and trusted: Trivy may update its checks bundle.
    expect(args).not.toContain("--skip-check-update");
    expect(args).not.toContain("--misconfig-scanners");
    expect(args).not.toContain("--config");
    expect(args[args.length - 1]).toBe(base.root);
  });

  it("keeps Trivy off the network with --offline", () => {
    const args = trivyArgs({ ...base, noNetwork: true, untrusted: false, version: "Version: 0.67.2" });
    expect(args).toContain("--skip-check-update");
    const scanners = args[args.indexOf("--misconfig-scanners") + 1]?.split(",");
    expect(scanners).toEqual([...TRIVY_OFFLINE_MISCONFIG_SCANNERS]);
    expect(scanners).not.toContain("terraform");
    expect(trivyEnv(true).HTTPS_PROXY).toBe("http://127.0.0.1:9");
    expect(trivyEnv(false).HTTPS_PROXY).toBeUndefined();
    expect(trivyEnv(false).TRIVY_DISABLE_TELEMETRY).toBe("true");
  });

  it("names empty configuration and ignore files with --untrusted", () => {
    const args = trivyArgs({
      ...base,
      noNetwork: true,
      untrusted: true,
      emptyConfigPath: "/tmp/x/trivy.yaml",
      emptyIgnorePath: "/tmp/x/trivyignore",
    });
    expect(args[args.indexOf("--config") + 1]).toBe("/tmp/x/trivy.yaml");
    expect(args[args.indexOf("--ignorefile") + 1]).toBe("/tmp/x/trivyignore");
    expect(args).toContain("--skip-check-update");
    expect(() => trivyArgs({ ...base, noNetwork: true, untrusted: true })).toThrow();
  });

  it("uses only flags the installed release has", () => {
    const old = trivyArgs({ ...base, noNetwork: true, untrusted: false, version: "Version: 0.50.4" });
    expect(old).toContain("--skip-policy-update");
    expect(old).not.toContain("--skip-check-update");
    expect(old).not.toContain("--disable-telemetry");
    const mid = trivyArgs({ ...base, noNetwork: true, untrusted: false, version: "Version: 0.62.1" });
    expect(mid).toContain("--skip-check-update");
    expect(mid).not.toContain("--disable-telemetry");
    const unknown = trivyArgs({ ...base, noNetwork: true, untrusted: false });
    expect(unknown).toContain("--skip-check-update");
    expect(unknown).not.toContain("--skip-version-check");
    expect(parseTrivyVersion("Version: 0.76.2")).toEqual({ major: 0, minor: 76, patch: 2 });
    expect(parseTrivyVersion("trivy version v1.2.3")).toEqual({ major: 1, minor: 2, patch: 3 });
    expect(parseTrivyVersion("dev")).toBeUndefined();
  });
});

describe("trivy report parsing", () => {
  const root = makeProject("parse");
  const document = JSON.parse(fs.readFileSync(RECORDED_067, "utf8")) as unknown;
  const parsed = parseTrivyReport(document, { root, version: "Version: 0.67.2" });
  const byRule = (ruleId: string): Finding[] => parsed.findings.filter((finding) => finding.ruleId === ruleId);

  it("converts failed misconfigurations into config findings", () => {
    expect(parsed.findings.map((finding) => finding.ruleId).sort()).toEqual([
      "trivy:AWS-0089",
      "trivy:DS-0002",
      "trivy:DS-0031",
      "trivy:KSV-0012",
      "trivy:KSV-0014",
      "trivy:KSV-0017",
      "trivy:KSV-0110",
    ]);
    for (const finding of parsed.findings) {
      expect(finding.category).toBe("config");
      expect(finding.provenance.engine).toBe("trivy");
      expect(finding.title.startsWith("Trivy: ")).toBe(true);
    }
    const privileged = byRule("trivy:KSV-0017")[0] as Finding;
    expect(privileged).toMatchObject({
      file: "k8s/pod.yaml",
      startLine: 7,
      endLine: 10,
      severity: "high",
      confidence: "high",
      cwe: "CWE-250",
    });
    expect(privileged.provenance.rule).toBe("KSV017");
    expect(privileged.evidence).toBe("- name: app");
    expect(privileged.references).toEqual(["https://avd.aquasec.com/misconfig/ksv017", "CWE-250"]);
    expect(privileged.remediation).toContain("privileged");
    // Unmapped check: CWE-16, and an http:// URL is not a reference.
    const namespace = byRule("trivy:KSV-0110")[0] as Finding;
    expect(namespace.cwe).toBe("CWE-16");
    expect(namespace.severity).toBe("low");
    expect(namespace.references).toEqual(["CWE-16"]);
    expect(parsed.configFiles).toBe(6);
  });

  it("gives a check about the whole file the whole file", () => {
    const user = byRule("trivy:DS-0002")[0] as Finding;
    expect(user).toMatchObject({ file: "Dockerfile", startLine: 1, endLine: 3 });
    expect(user.evidence).toContain("USER");
  });

  it("drops passes, duplicates, malformed ids and paths outside the tree", () => {
    expect(parsed.dropped["not-failed"]).toBe(1);
    expect(parsed.dropped.duplicate).toBe(1);
    expect(parsed.dropped.malformed).toBeGreaterThanOrEqual(1);
    expect(parsed.dropped.outside).toBeGreaterThanOrEqual(2);
    expect(parsed.dropped["not-in-tree"]).toBe(1);
    expect(parsed.warnings.some((warning) => warning.includes("outside the audit root"))).toBe(true);
    expect(parsed.warnings.some((warning) => warning.includes("remote Terraform modules"))).toBe(true);
    expect(parsed.findings.every((finding) => !finding.file.startsWith(".."))).toBe(true);
  });

  it("normalizes invalid line numbers with a warning", () => {
    const readonly = byRule("trivy:KSV-0014")[0] as Finding;
    expect(readonly.startLine).toBe(1);
    expect(Number.isSafeInteger(readonly.endLine)).toBe(true);
    expect(parsed.warnings.some((warning) => warning.includes("KSV-0014") && warning.includes("invalid"))).toBe(true);
  });

  it("places results of archives and remote modules on the file of the tree", () => {
    const chart = byRule("trivy:KSV-0012")[0] as Finding;
    expect(chart).toMatchObject({ file: "charts/demo.tgz", startLine: 1, confidence: "medium" });
    expect(chart.message).toContain("templates/pod.yaml inside the archive");
    const module = byRule("trivy:AWS-0089")[0] as Finding;
    expect(module).toMatchObject({ file: "infra/main.tf", startLine: 1, endLine: 4, confidence: "medium" });
    expect(module.message).toContain("module source terraform-aws-modules/s3-bucket/aws/main.tf");
  });

  it("does not let a reference point anywhere but the allowed hosts", () => {
    expect(byRule("trivy:DS-0031")[0]?.references).toEqual(["CWE-798"]);
    expect(trivyReference("https://avd.aquasec.com/misconfig/ksv017")).toBe("https://avd.aquasec.com/misconfig/ksv017");
    expect(trivyReference("https://github.com/aquasecurity/trivy-checks")).toBeDefined();
    expect(trivyReference("http://avd.aquasec.com/x")).toBeUndefined();
    expect(trivyReference("https://avd.aquasec.com.evil.example/x")).toBeUndefined();
    expect(trivyReference("https://user:pw@github.com/x")).toBeUndefined();
    expect(trivyReference("javascript:alert(1)")).toBeUndefined();
  });

  it("returns license results as typed records with versions from the lockfile", () => {
    const find = (pkg: string | undefined, file?: string) =>
      parsed.licenses.find((record) => record.package === pkg && (file === undefined || record.file === file));
    expect(find("lodash")).toEqual({
      engine: "trivy",
      kind: "package",
      package: "lodash",
      version: "4.17.21",
      licenses: ["MIT"],
      file: "package-lock.json",
      categories: ["notice"],
    });
    // Two versions of debug are pinned: the version is left out.
    expect(find("debug")?.version).toBeUndefined();
    expect(find("gpl-thing")).toMatchObject({ licenses: ["GPL-3.0-only", "Apache-2.0"], categories: ["restricted", "notice"], version: "1.0.0" });
    expect(find("left-pad")).toMatchObject({ file: "node_modules/left-pad/package.json", version: "1.3.0", licenses: ["WTFPL"] });
    expect(find("musl")).toMatchObject({ kind: "package", licenses: ["MIT"] });
    expect(find("musl")?.file).toBeUndefined();
    expect(find(undefined)).toMatchObject({ kind: "file", file: "LICENSE", licenses: ["Apache-2.0"] });
    expect(parsed.licenses.some((record) => record.package === "evil")).toBe(false);
    expect(parsed.licenses).toHaveLength(6);
  });

  it("reads the id format of current Trivy releases the same way", () => {
    const current = parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_076, "utf8")), { root });
    const ids = current.findings.map((finding) => finding.ruleId).sort();
    expect(ids).toEqual(["trivy:DS-0002", "trivy:KSV-0017", "trivy:KSV-0110"]);
    // Same rule id and fingerprint as from the older format.
    for (const finding of current.findings) {
      const older = parsed.findings.find((other) => other.ruleId === finding.ruleId);
      expect(older?.file).toBe(finding.file);
    }
  });

  it("never throws on hostile or malformed documents", () => {
    for (const document of [null, 7, "x", [], { Results: 5 }, { Results: [null, 1, "x", { Class: "config", Misconfigurations: [null, 3, { ID: {} }] }] }]) {
      const result = parseTrivyReport(document, { root });
      expect(result.findings).toEqual([]);
    }
    expect(parseTrivyReport({}, { root }).warnings).toEqual([]);
    expect(parseTrivyReport({ Results: 5 }, { root }).warnings[0]).toContain("no Results array");
    const many = {
      Results: [
        {
          Target: "Dockerfile",
          Class: "config",
          Misconfigurations: Array.from({ length: 25_000 }, (_, index) => ({
            ID: `DS${index}`,
            Severity: "LOW",
            Status: "FAIL",
            CauseMetadata: { StartLine: 1, EndLine: 1 },
          })),
        },
      ],
    };
    const capped = parseTrivyReport(many, { root });
    expect(capped.findings.length).toBe(20_000);
    expect(capped.warnings.some((warning) => warning.includes("more than 20000"))).toBe(true);
  }, 60_000);

  it("cleans control characters out of reported text", () => {
    expect(cleanText("a\u001b[31mb\nc d", 100)).toBe("a [31mb c d");
    expect(cleanText("x".repeat(50), 10)).toHaveLength(10);
  });
});

describe("trivy and the built-in IaC rules", () => {
  const builtin = (ruleId: string, line: number, file = "k8s/pod.yaml"): Finding =>
    createFinding({
      ruleId,
      title: ruleId,
      category: "config",
      severity: "medium",
      confidence: "medium",
      cwe: "CWE-250",
      file,
      startLine: line,
      evidence: "privileged: true",
      message: "m",
      remediation: "r",
      provenance: { engine: "builtin-rules", rule: ruleId },
    });
  const trivy = (id: string, start: number, end: number, cwe = "CWE-250"): Finding =>
    createFinding({
      ruleId: `trivy:${id}`,
      title: id,
      category: "config",
      severity: "high",
      confidence: "high",
      cwe,
      file: "k8s/pod.yaml",
      startLine: start,
      endLine: end,
      evidence: "- name: app",
      message: "m",
      remediation: "r",
      provenance: { engine: "trivy", rule: id },
    });

  it("folds a mapped check into the overlapping built-in finding, which keeps its identity", () => {
    const own = builtin("k8s-privileged-container", 10);
    const { builtin: merged, remaining, merged: count } = mergeTrivyIntoBuiltin([own], [trivy("KSV-0017", 7, 10)]);
    expect(count).toBe(1);
    expect(remaining).toEqual([]);
    expect(merged[0]?.ruleId).toBe("k8s-privileged-container");
    expect(merged[0]?.fingerprint).toBe(own.fingerprint);
    expect(merged[0]?.startLine).toBe(10);
    expect(merged[0]?.evidence).toBe("privileged: true");
    expect(merged[0]?.severity).toBe("high");
    expect(merged[0]?.confidence).toBe("high");
    expect(merged[0]?.provenance.engines?.sort()).toEqual(["builtin-rules", "trivy"]);
    expect((merged[0]?.provenance as { rules?: string[] }).rules).toEqual(["k8s-privileged-container", "KSV-0017"]);
  });

  it("keeps results apart when the lines, the rule or the file differ", () => {
    const own = builtin("k8s-privileged-container", 30);
    expect(mergeTrivyIntoBuiltin([own], [trivy("KSV-0017", 7, 10)]).remaining).toHaveLength(1);
    expect(mergeTrivyIntoBuiltin([builtin("k8s-host-network", 8)], [trivy("KSV-0017", 7, 10)]).remaining).toHaveLength(1);
    expect(mergeTrivyIntoBuiltin([builtin("k8s-privileged-container", 8, "other.yaml")], [trivy("KSV-0017", 7, 10)]).remaining).toHaveLength(1);
    // An unmapped check never merges into a built-in finding.
    expect(mergeTrivyIntoBuiltin([builtin("k8s-privileged-container", 8)], [trivy("KSV-0110", 7, 10, "CWE-16")]).remaining).toHaveLength(1);
    // A hotspot or a suppressed finding takes nothing in.
    const hotspot = { ...builtin("k8s-privileged-container", 8), kind: "hotspot" as const };
    expect(mergeTrivyIntoBuiltin([hotspot], [trivy("KSV-0017", 7, 10)]).remaining).toHaveLength(1);
  });
});

describe("running trivy", () => {
  it("runs with the documented flags and reads the report it wrote", async () => {
    const root = makeProject("run-ok");
    const fake = fakeTrivy("fake-ok", RECORDED_067);
    const before = trivyTempDirs().length;
    const result = await runTrivy({ root, toolPath: fake.exe, version: "Version: 0.67.2", offline: true });
    expect(result.ok).toBe(true);
    expect(result.findings.length).toBe(7);
    expect(result.licenses.length).toBe(6);
    const [call] = fake.calls();
    expect(call?.cwd).toBe(root);
    expect(call?.argv).toContain("--skip-check-update");
    expect(call?.argv).toContain("--disable-telemetry");
    expect(call?.env.TRIVY_DISABLE_TELEMETRY).toBe("true");
    expect(call?.env.HTTPS_PROXY).toBe("http://127.0.0.1:9");
    // The parent's secrets and Trivy settings are not forwarded.
    expect(Object.keys(call?.env ?? {}).filter((key) => key.startsWith("TRIVY_") && !["TRIVY_DISABLE_TELEMETRY", "TRIVY_SKIP_VERSION_CHECK", "TRIVY_NO_PROGRESS"].includes(key))).toEqual([]);
    expect(result.args).toContain("<report>");
    // The private work directory is gone.
    expect(trivyTempDirs().length).toBeLessThanOrEqual(before);
  });

  it("does not read the repository's configuration with --untrusted", async () => {
    const root = makeProject("run-untrusted");
    writeFile(root, "trivy.yaml", "scan:\n  scanners: [vuln]\n");
    writeFile(root, ".trivyignore", "KSV017\n");
    const fake = fakeTrivy("fake-untrusted", RECORDED_067);
    const result = await runTrivy({ root, toolPath: fake.exe, version: "Version: 0.76.2", untrusted: true });
    expect(result.ok).toBe(true);
    const [call] = fake.calls();
    expect(call?.cwd).not.toBe(root);
    expect(path.basename(path.dirname(call?.argv[call.argv.indexOf("--config") + 1] ?? ""))).toMatch(/^code-audit-trivy-/);
    expect(call?.argv[call.argv.indexOf("--ignorefile") + 1]).not.toContain(root);
    expect(call?.argv).toContain("--skip-check-update");
    expect(call?.argv[call.argv.indexOf("--misconfig-scanners") + 1]?.split(",")).not.toContain("terraform");
    expect(call?.env.HTTPS_PROXY).toBe("http://127.0.0.1:9");
    expect(result.args).toContain("<empty-config>");
  });

  it("reports a failing trivy without results", async () => {
    const root = makeProject("run-fail");
    const fake = fakeTrivy("fake-fail", RECORDED_067, { exitCode: 2 });
    const result = await runTrivy({ root, toolPath: fake.exe });
    expect(result.ok).toBe(false);
    expect(result.findings).toEqual([]);
    expect(result.warnings[0]).toContain("exited with code 2");
  });

  it("reports an unknown flag as a failure (an older release)", async () => {
    const root = makeProject("run-old");
    const fake = fakeTrivy("fake-old", RECORDED_067, { flags: BOOLEAN_FLAGS.filter((flag) => flag !== "--disable-telemetry") });
    const result = await runTrivy({ root, toolPath: fake.exe, version: "Version: 0.67.2" });
    expect(result.ok).toBe(false);
    expect(result.warnings[0]).toContain("unknown flag: --disable-telemetry");
  });

  it("reports a missing or unparsable report", async () => {
    const root = makeProject("run-noreport");
    const none = await runTrivy({ root, toolPath: fakeTrivy("fake-none", undefined).exe });
    expect(none.ok).toBe(false);
    expect(none.warnings[0]).toContain("wrote no report");
    const garbage = path.join(temp, "garbage.json");
    fs.writeFileSync(garbage, "{not json");
    const bad = await runTrivy({ root, toolPath: fakeTrivy("fake-garbage", garbage).exe });
    expect(bad.ok).toBe(false);
    expect(bad.warnings[0]).toContain("could not be parsed");
  });

  it("stops a trivy that runs too long", async () => {
    const root = makeProject("run-slow");
    const fake = fakeTrivy("fake-slow", RECORDED_067, { sleepMs: 20_000 });
    const result = await runTrivy({ root, toolPath: fake.exe, timeoutMs: 500 });
    expect(result.ok).toBe(false);
    expect(result.outcome.timedOut).toBe(true);
    expect(result.warnings[0]).toContain("timed out");
  }, 30_000);

  it("finds trivy:ignore comments in IaC files only", () => {
    const root = path.join(temp, "ignore-comments");
    const files = [
      writeFile(root, "main.tf", "#trivy:ignore:AVD-AWS-0089\nresource \"aws_s3_bucket\" \"b\" {}\n"),
      writeFile(root, "k8s/pod.yaml", "# trivy:ignore:KSV017\nkind: Pod\n"),
      writeFile(root, "README.md", "trivy:ignore is documented here\n"),
      writeFile(root, "Dockerfile", "FROM alpine\n"),
    ].map((abs) => ({ absPath: abs, relPath: path.relative(root, abs).split(path.sep).join("/"), size: fs.statSync(abs).size }));
    expect(filesWithTrivyIgnore(files).sort()).toEqual(["k8s/pod.yaml", "main.tf"]);
    expect(filesWithTrivyIgnore(files, 1)).toEqual(["main.tf"]);
  });

  it("sweeps a stale work directory of a killed run", () => {
    const dir = path.join(temp, "sweep");
    fs.mkdirSync(dir, { recursive: true });
    const stale = path.join(dir, "code-audit-trivy-AbC123");
    fs.mkdirSync(stale, { mode: 0o700 });
    fs.chmodSync(stale, 0o700);
    const old = new Date(Date.now() - 2 * 60 * 60 * 1000);
    fs.utimesSync(stale, old, old);
    expect(sweepStaleTempEntries({ dir })).toBe(1);
    expect(fs.existsSync(stale)).toBe(false);
  });
});

describe("scan with trivy", () => {
  const pathFor = (fake: { dir: string }): string => [fake.dir, path.dirname(process.execPath)].join(path.delimiter);

  it("merges duplicates into built-in findings and keeps the rest as trivy findings", async () => {
    const root = makeProject("scan");
    writeFile(root, "trivy.yaml", "severity: [CRITICAL]\n");
    const fake = fakeTrivy("fake-scan", RECORDED_067);
    const result = await scanProject({
      root,
      out: path.join(temp, "scan-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "trivy"],
      pathEnv: pathFor(fake),
    });
    const engine = result.coverage.engines.find((entry) => entry.name === "trivy");
    expect(engine?.status).toBe("ok");
    expect(engine?.detail).toContain("7 misconfigurations");
    expect(engine?.detail).toContain("offline");

    const reference = await scanProject({
      root,
      out: path.join(temp, "scan-out-ref"),
      offline: true,
      formats: ["json"],
      engines: ["builtin"],
      pathEnv: pathFor(fake),
    });
    // The built-in finding absorbed Trivy's result and kept its identity.
    for (const ruleId of ["k8s-privileged-container", "dockerfile-no-user"]) {
      const merged = result.findings.find((finding) => finding.ruleId === ruleId);
      const own = reference.findings.find((finding) => finding.ruleId === ruleId);
      expect(merged, ruleId).toBeDefined();
      expect(merged?.fingerprint).toBe(own?.fingerprint);
      expect(merged?.provenance.engines).toContain("trivy");
    }
    expect(result.findings.some((finding) => finding.ruleId === "trivy:KSV-0017")).toBe(false);
    expect(result.findings.some((finding) => finding.ruleId === "trivy:DS-0002")).toBe(false);
    // Results no built-in rule reports stay findings of their own.
    expect(result.findings.some((finding) => finding.ruleId === "trivy:KSV-0110")).toBe(true);
    // The secret in the Dockerfile never shows up in any output.
    const outputs = fs.readFileSync(path.join(result.runDir, "findings.json"), "utf8");
    expect(outputs).not.toContain(FAKE_TOKEN);
    expect(JSON.stringify(result.findings)).not.toContain(FAKE_TOKEN);
    // License records for the license model, not findings.
    expect(result.externalLicenses.find((record) => record.package === "lodash")?.version).toBe("4.17.21");
    expect(reference.externalLicenses).toEqual([]);
    // The repository's own trivy.yaml is read; the scan says so.
    expect(result.warnings.some((warning) => warning.includes("trivy.yaml") && warning.includes("trivy reads it"))).toBe(true);
    const runJson = JSON.parse(fs.readFileSync(path.join(result.runDir, "run.json"), "utf8")) as { toolConfig: Record<string, string | null> };
    expect(runJson.toolConfig["trivy.yaml"]).toMatch(/^[a-f0-9]{64}$/);
    expect(runJson.toolConfig[".trivyignore"]).toBeNull();
  }, 60_000);

  it("does not warn about a configuration that --untrusted keeps Trivy from reading", async () => {
    const root = makeProject("scan-untrusted");
    writeFile(root, "trivy.yaml", "severity: [CRITICAL]\n");
    writeFile(root, "k8s/ignored.yaml", "# trivy:ignore:KSV017\nkind: Pod\n");
    const fake = fakeTrivy("fake-scan-untrusted", RECORDED_076);
    const result = await scanProject({
      root,
      out: path.join(temp, "scan-untrusted-out"),
      formats: ["json"],
      engines: ["builtin", "trivy"],
      untrusted: true,
      pathEnv: pathFor(fake),
    });
    const engine = result.coverage.engines.find((entry) => entry.name === "trivy");
    expect(engine?.status).toBe("ok");
    expect(engine?.detail).toContain("--untrusted");
    expect(result.warnings.some((warning) => warning.includes("trivy reads it"))).toBe(false);
    expect(result.warnings.some((warning) => warning.includes("trivy:ignore") && warning.includes("k8s/ignored.yaml"))).toBe(true);
    const [call] = fake.calls().filter((entry) => entry.argv[0] === "fs");
    expect(call?.argv).toContain("--config");
  }, 60_000);

  it("skips a missing trivy and survives a failing one", async () => {
    const root = makeProject("scan-missing");
    const missing = await scanProject({
      root,
      out: path.join(temp, "scan-missing-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "trivy"],
      pathEnv: path.join(temp, "no-such-dir"),
    });
    const absent = missing.coverage.engines.find((entry) => entry.name === "trivy");
    expect(absent).toMatchObject({ status: "missing", enabled: false });
    expect(missing.warnings).toContain("external tool not found: trivy (skipped)");
    expect(missing.findings.some((finding) => finding.ruleId === "k8s-privileged-container")).toBe(true);

    const fake = fakeTrivy("fake-scan-fail", RECORDED_067, { exitCode: 1 });
    const failed = await scanProject({
      root,
      out: path.join(temp, "scan-fail-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "trivy"],
      pathEnv: pathFor(fake),
    });
    expect(failed.coverage.engines.find((entry) => entry.name === "trivy")?.status).toBe("failed");
    expect(failed.warnings.some((warning) => warning.startsWith("trivy exited with code 1"))).toBe(true);
    expect(failed.findings.some((finding) => finding.ruleId.startsWith("trivy:"))).toBe(false);
    expect(failed.findings.some((finding) => finding.ruleId === "k8s-privileged-container")).toBe(true);
  }, 60_000);

  it("records trivy as disabled when it is not selected", async () => {
    const root = makeProject("scan-disabled");
    const result = await scanProject({
      root,
      out: path.join(temp, "scan-disabled-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin"],
    });
    expect(result.coverage.engines.find((entry) => entry.name === "trivy")).toMatchObject({ status: "disabled" });
  }, 60_000);
});
