import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  TRIVY_BUILTIN_MAP,
  TRIVY_DEFAULT_CWE,
  TRIVY_MISCONFIG_SCANNERS,
  canonicalTrivyId,
  cleanText,
  filesWithTrivyIgnore,
  findTool,
  helmResourceHints,
  helmResourceIdentity,
  helmTemplatePlace,
  indexHelmTemplate,
  mergeTrivyIntoBuiltin,
  runTool,
  parseTrivyReport,
  terraformResourceAt,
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
import { externalLicenseInputs } from "../src/dependencies.js";
import { REPO_ROOT, RULES_DIR, cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("trivy");
afterAll(() => cleanup(temp));

const RECORDED_067 = path.join(REPO_ROOT, "packages/core/test/recorded/trivy-fs-0.67.json");
const RECORDED_076 = path.join(REPO_ROOT, "packages/core/test/recorded/trivy-fs-0.76.json");
/** Real Trivy 0.76.2 output (2026-11-29, Linux x86_64) for the Helm chart of `makeChart`. */
const RECORDED_HELM_076 = path.join(REPO_ROOT, "packages/core/test/recorded/trivy-helm-0.76.json");
/** Real Trivy 0.76.2 output for an empty directory: no `Results` at all. */
const RECORDED_EMPTY_076 = path.join(REPO_ROOT, "packages/core/test/recorded/trivy-empty-0.76.json");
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
  "--cache-dir",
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
  options: {
    version?: string;
    exitCode?: number;
    /** Exit code of the license run only. */
    licenseExitCode?: number;
    /** Report of the license run (default: `report`). */
    licenseReport?: string;
    sleepMs?: number;
    /** Sleep of the license run only. */
    licenseSleepMs?: number;
    flags?: string[];
  } = {},
): { dir: string; exe: string; calls: () => Array<{ argv: string[]; cwd: string; env: Record<string, string> }> } {
  const dir = path.join(temp, name);
  fs.mkdirSync(dir, { recursive: true });
  if (report) fs.copyFileSync(report, path.join(dir, "report.json"));
  if (options.licenseReport) fs.copyFileSync(options.licenseReport, path.join(dir, "report-license.json"));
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
    "let output; let scanner;",
    "for (let i = 1; i < args.length; i++) {",
    "  const a = args[i];",
    "  if (!a.startsWith('-')) continue;",
    "  if (valueFlags.includes(a)) { if (a === '--output') output = args[i + 1]; if (a === '--scanners') scanner = args[i + 1]; i++; continue; }",
    "  if (booleanFlags.includes(a)) continue;",
    "  process.stderr.write('Error: unknown flag: ' + a + '\\n'); process.exit(1);",
    "}",
    `const sleep = scanner === 'license' ? ${options.licenseSleepMs ?? options.sleepMs ?? 0} : ${options.sleepMs ?? 0};`,
    "if (scanner !== 'misconfig' && scanner !== 'license') { process.stderr.write('bad scanners ' + scanner); process.exit(1); }",
    "const finish = () => {",
    "  const own = path.join(__dirname, 'report-' + scanner + '.json');",
    "  const report = fs.existsSync(own) ? own : path.join(__dirname, 'report.json');",
    `  const code = scanner === 'license' ? ${options.licenseExitCode ?? options.exitCode ?? 0} : ${options.exitCode ?? 0};`,
    "  if (code !== 0) { process.stderr.write('FATAL ' + scanner + ' scan error\\n'); process.exit(code); }",
    "  if (output && fs.existsSync(report)) fs.copyFileSync(report, output);",
    "  process.exit(0);",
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

  it("maps only to built-in IaC rules (findings or hotspots) that exist", () => {
    const rules = new Map(loadRules(RULES_DIR).rules.map((rule) => [rule.id, rule]));
    let hotspotPartners = 0;
    for (const [id, partners] of Object.entries(TRIVY_BUILTIN_MAP)) {
      expect(canonicalTrivyId(id), id).toBe(id);
      expect(partners.length, id).toBeGreaterThan(0);
      for (const ruleId of partners) {
        const rule = rules.get(ruleId);
        expect(rule, `${id} -> ${ruleId}`).toBeDefined();
        expect(ruleId.startsWith("dockerfile-") || ruleId.startsWith("k8s-") || ruleId.startsWith("tf-"), ruleId).toBe(true);
        if (rule?.kind === "hotspot") hotspotPartners += 1;
      }
    }
    // Hotspot rules are partners too (they absorb the result and stay hotspots).
    expect(hotspotPartners).toBeGreaterThan(0);
    expect(TRIVY_BUILTIN_MAP["KSV-0017"]).toContain("k8s-privileged-container");
    // Pairs that test a different condition are not mapped.
    for (const weak of ["KSV-0050", "KSV-0023", "AWS-0016", "KSV-0030"]) expect(TRIVY_BUILTIN_MAP[weak], weak).toBeUndefined();
    expect(TRIVY_DEFAULT_CWE).toBe("CWE-16");
  });
});

describe("trivy arguments", () => {
  const base = { root: "/abs/root", reportPath: "/tmp/x/report.json" };

  it("scans for misconfigurations or licenses only, writing JSON to a file", () => {
    const args = trivyArgs({ ...base, scanner: "misconfig", noNetwork: false, untrusted: false, version: "Version: 0.67.2" });
    expect(args[0]).toBe("fs");
    expect(args[args.indexOf("--scanners") + 1]).toBe("misconfig");
    expect(args[args.indexOf("--format") + 1]).toBe("json");
    expect(args[args.indexOf("--output") + 1]).toBe(base.reportPath);
    expect(args[args.indexOf("--exit-code") + 1]).toBe("0");
    for (const flag of ["--quiet", "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--disable-telemetry", "--skip-version-check"]) {
      expect(args).toContain(flag);
    }
    expect(args.join(" ")).not.toMatch(/vuln|secret/);
    // Online and trusted: Trivy may update its checks bundle.
    expect(args).not.toContain("--skip-check-update");
    // Terraform is off in every mode unless asked for.
    expect(args[args.indexOf("--misconfig-scanners") + 1]?.split(",")).toEqual([...TRIVY_MISCONFIG_SCANNERS]);
    expect(args).not.toContain("--config");
    expect(args[args.length - 1]).toBe(base.root);
    const license = trivyArgs({ ...base, scanner: "license", noNetwork: true, untrusted: false, version: "Version: 0.67.2" });
    expect(license[license.indexOf("--scanners") + 1]).toBe("license");
    expect(license).not.toContain("--misconfig-scanners");
    expect(license).not.toContain("--skip-check-update");
  });

  it("adds the Terraform scanner only on request, never without network", () => {
    const on = trivyArgs({ ...base, scanner: "misconfig", noNetwork: false, untrusted: false, terraform: true });
    expect(on[on.indexOf("--misconfig-scanners") + 1]?.split(",")).toContain("terraform");
    expect(() => trivyArgs({ ...base, scanner: "misconfig", noNetwork: true, untrusted: false, terraform: true })).toThrow();
    // Ansible (a scanner since 0.69) only online and trusted.
    const online = trivyArgs({ ...base, scanner: "misconfig", noNetwork: false, untrusted: false, version: "Version: 0.69.0" });
    expect(online[online.indexOf("--misconfig-scanners") + 1]?.split(",")).toContain("ansible");
    const offline = trivyArgs({ ...base, scanner: "misconfig", noNetwork: true, untrusted: false, version: "Version: 0.69.0" });
    expect(offline[offline.indexOf("--misconfig-scanners") + 1]?.split(",")).not.toContain("ansible");
  });

  it("keeps Trivy off the network with --offline", () => {
    const args = trivyArgs({ ...base, scanner: "misconfig", noNetwork: true, untrusted: false, version: "Version: 0.67.2" });
    expect(args).toContain("--skip-check-update");
    const scanners = args[args.indexOf("--misconfig-scanners") + 1]?.split(",");
    expect(scanners).toEqual([...TRIVY_MISCONFIG_SCANNERS]);
    expect(scanners).not.toContain("terraform");
    expect(trivyEnv(true).HTTPS_PROXY).toBe("http://127.0.0.1:9");
    expect(trivyEnv(false).HTTPS_PROXY).toBeUndefined();
    expect(trivyEnv(false).TRIVY_DISABLE_TELEMETRY).toBe("true");
  });

  it("names empty configuration and ignore files with --untrusted", () => {
    const args = trivyArgs({
      ...base,
      scanner: "misconfig",
      noNetwork: true,
      untrusted: true,
      emptyConfigPath: "/tmp/x/trivy.yaml",
      emptyIgnorePath: "/tmp/x/trivyignore",
    });
    expect(args[args.indexOf("--config") + 1]).toBe("/tmp/x/trivy.yaml");
    expect(args[args.indexOf("--ignorefile") + 1]).toBe("/tmp/x/trivyignore");
    expect(args).toContain("--skip-check-update");
    expect(() => trivyArgs({ ...base, scanner: "license", noNetwork: true, untrusted: true })).toThrow();
  });

  it("uses only flags the installed release has", () => {
    const old = trivyArgs({ ...base, scanner: "misconfig", noNetwork: true, untrusted: false, version: "Version: 0.50.4" });
    expect(old).toContain("--skip-policy-update");
    expect(old).not.toContain("--skip-check-update");
    expect(old).not.toContain("--disable-telemetry");
    // `--skip-check-update` exists since 0.51.
    const renamed = trivyArgs({ ...base, scanner: "misconfig", noNetwork: true, untrusted: false, version: "Version: 0.51.0" });
    expect(renamed).toContain("--skip-check-update");
    const mid = trivyArgs({ ...base, scanner: "misconfig", noNetwork: true, untrusted: false, version: "Version: 0.62.1" });
    expect(mid).toContain("--skip-check-update");
    expect(mid).not.toContain("--disable-telemetry");
    const unknown = trivyArgs({ ...base, scanner: "misconfig", noNetwork: true, untrusted: false });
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
      // Mapped or not, a Trivy finding of its own has CWE-16.
      cwe: "CWE-16",
    });
    expect(privileged.provenance.rule).toBe("KSV017");
    expect((privileged.provenance as { unplaced?: boolean }).unplaced).toBeUndefined();
    expect(privileged.evidence).toBe("- name: app");
    expect(privileged.references).toEqual(["https://avd.aquasec.com/misconfig/ksv017", "CWE-16"]);
    expect(privileged.remediation).toContain("privileged");
    // Unmapped check: CWE-16, and an http:// URL is not a reference.
    const namespace = byRule("trivy:KSV-0110")[0] as Finding;
    expect(namespace.cwe).toBe("CWE-16");
    expect(namespace.severity).toBe("low");
    expect(namespace.references).toEqual(["CWE-16"]);
    expect(parsed.configFiles).toBe(6);
  });

  it("reports a check about the whole file on line 1, marked as without a line", () => {
    const user = byRule("trivy:DS-0002")[0] as Finding;
    expect(user).toMatchObject({ file: "Dockerfile", startLine: 1, endLine: 1, cwe: "CWE-16" });
    expect((user.provenance as { unplaced?: boolean }).unplaced).toBe(true);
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
    expect((chart.provenance as { unplaced?: boolean }).unplaced).toBe(true);
    expect(chart.message).toContain("templates/pod.yaml inside the archive");
    const module = byRule("trivy:AWS-0089")[0] as Finding;
    expect(module).toMatchObject({ file: "infra/main.tf", startLine: 1, endLine: 4, confidence: "medium" });
    expect((module.provenance as { unplaced?: boolean }).unplaced).toBe(true);
    expect(module.message).toContain("module source terraform-aws-modules/s3-bucket/aws/main.tf");
  });

  it("does not let a reference point anywhere but the allowed hosts", () => {
    expect(byRule("trivy:DS-0031")[0]?.references).toEqual(["CWE-16"]);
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
    // Installed packages are not read for versions (that is the license
    // model's --license-from-installed decision).
    expect(find("left-pad")).toMatchObject({ file: "node_modules/left-pad/package.json", licenses: ["WTFPL"] });
    expect(find("left-pad")?.version).toBeUndefined();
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
    // Trivy 0.76.2 on an empty directory: no `Results`, an empty tree.
    expect(parseTrivyReport({ SchemaVersion: 2, ArtifactName: "empty", ArtifactType: "filesystem" }, { root }).warnings).toEqual([]);
    // Without the report's own fields it is an unknown format (0.6.1 MEDIUM-3).
    expect(parseTrivyReport({}, { root }).formatError).toMatch(/no Results and no SchemaVersion/);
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
  const builtin = (ruleId: string, line: number, options: { file?: string; kind?: "finding" | "hotspot"; cwe?: string } = {}): Finding =>
    createFinding({
      ruleId,
      title: ruleId,
      category: "config",
      kind: options.kind ?? "finding",
      severity: "medium",
      confidence: "medium",
      cwe: options.cwe ?? "CWE-250",
      file: options.file ?? "k8s/pod.yaml",
      startLine: line,
      evidence: "privileged: true",
      message: "m",
      remediation: "r",
      provenance: { engine: "builtin-rules", rule: ruleId },
    });
  const trivy = (id: string, start: number, end: number, options: { unplaced?: boolean; severity?: "high" | "low" } = {}): Finding =>
    createFinding({
      ruleId: `trivy:${id}`,
      title: id,
      category: "config",
      severity: options.severity ?? "high",
      confidence: "high",
      cwe: "CWE-16",
      file: "k8s/pod.yaml",
      startLine: start,
      endLine: end,
      evidence: "- name: app",
      message: "m",
      remediation: "r",
      provenance: { engine: "trivy", rule: id, ...(options.unplaced ? { unplaced: true } : {}) },
    });

  const FOLD = { minConfidence: "medium" as const };

  it("records a mapped result on the overlapping built-in finding, which keeps its identity", () => {
    const own = builtin("k8s-privileged-container", 10);
    const result = mergeTrivyIntoBuiltin([own], [], [trivy("KSV-0017", 7, 10)], FOLD);
    expect(result.merged).toBe(1);
    expect(result.remaining).toEqual([]);
    const merged = result.findings[0] as Finding;
    expect(merged).toMatchObject({
      ruleId: "k8s-privileged-container",
      fingerprint: own.fingerprint,
      kind: "finding",
      startLine: 10,
      evidence: "privileged: true",
      cwe: "CWE-250",
      confidence: "medium",
      severity: "high",
    });
    expect(merged.provenance.engine).toBe("builtin-rules");
    expect(merged.provenance.engines?.sort()).toEqual(["builtin-rules", "trivy"]);
    expect((merged.provenance as { rules?: string[] }).rules).toEqual(["k8s-privileged-container", "trivy:KSV-0017"]);
  });

  it("does not fold into a hotspot: the result stays a finding with the related rule and CWE-16", () => {
    const hotspot = builtin("k8s-missing-resource-limits", 7, { kind: "hotspot", cwe: "CWE-770" });
    const result = mergeTrivyIntoBuiltin([], [hotspot], [trivy("KSV-0011", 7, 10, { severity: "low" })], FOLD);
    expect(result.merged).toBe(0);
    expect(result.related).toBe(1);
    expect(result.remaining[0]).toMatchObject({ ruleId: "trivy:KSV-0011", cwe: "CWE-16" });
    expect((result.remaining[0]?.provenance as { relatedRule?: string }).relatedRule).toBe("k8s-missing-resource-limits");
  });

  it("does not fold into a finding below --min-confidence: the result keeps its weight and takes the finding's CWE", () => {
    const low = { ...builtin("k8s-privileged-container", 8), confidence: "low" as const };
    const result = mergeTrivyIntoBuiltin([low], [], [trivy("KSV-0017", 7, 10)], FOLD);
    expect(result.merged).toBe(0);
    expect(result.findings[0]).toEqual(low);
    expect(result.remaining[0]).toMatchObject({ ruleId: "trivy:KSV-0017", cwe: "CWE-250", confidence: "high" });
    expect(result.remaining[0]?.references).toEqual(["CWE-250"]);
    expect((result.remaining[0]?.provenance as { relatedRule?: string }).relatedRule).toBe("k8s-privileged-container");
    // With --min-confidence low the same hit counts and takes the result in.
    expect(mergeTrivyIntoBuiltin([low], [], [trivy("KSV-0017", 7, 10)], { minConfidence: "low" }).merged).toBe(1);
  });

  it("folds only at the same place: inside a range of at most 50 lines, or on the resource Trivy names", () => {
    // A range over a whole Pod (more than 50 lines) holds other containers.
    expect(mergeTrivyIntoBuiltin([builtin("k8s-run-as-root", 40)], [], [trivy("KSV-0012", 5, 80)], FOLD).merged).toBe(0);
    // The hit's line must lie inside Trivy's range, not just overlap it.
    const wide = { ...builtin("k8s-run-as-root", 4), endLine: 8 };
    expect(mergeTrivyIntoBuiltin([wide], [], [trivy("KSV-0012", 6, 10)], FOLD).merged).toBe(0);
    expect(mergeTrivyIntoBuiltin([builtin("k8s-run-as-root", 9)], [], [trivy("KSV-0012", 6, 10)], FOLD).merged).toBe(1);
    // Terraform: same resource required when both sides name one.
    const text = 'resource "aws_kms_key" "a" {\n  enable_key_rotation = false\n}\nresource "aws_kms_key" "b" {\n  enable_key_rotation = false\n}\n';
    const resourceAt = (_file: string, line: number) => terraformResourceAt(text, line);
    const tfHit = (line: number) => builtin("tf-kms-rotation-disabled", line, { file: "k8s/pod.yaml", cwe: "CWE-320" });
    const tfResult = (resource: string) => ({
      ...trivy("AWS-0065", 1, 6),
      provenance: { engine: "trivy", rule: "AVD-AWS-0065", resource },
    });
    expect(mergeTrivyIntoBuiltin([tfHit(5)], [], [tfResult("aws_kms_key.a")], { ...FOLD, resourceAt }).merged).toBe(0);
    expect(mergeTrivyIntoBuiltin([tfHit(5)], [], [tfResult("aws_kms_key.b")], { ...FOLD, resourceAt }).merged).toBe(1);
    expect(terraformResourceAt(text, 2)).toBe("aws_kms_key.a");
    expect(terraformResourceAt('module "m" {\n  x = 1\n}\n', 2)).toBe("module.m");
    expect(terraformResourceAt('data "aws_iam_policy_document" "p" {\n}\n', 1)).toBe("data.aws_iam_policy_document.p");
    expect(terraformResourceAt('resource "a" "b" {\n}\nlocals {\n', 3)).toBeUndefined();
  });

  it("keeps results apart when the lines, the rule, the file or the line itself is missing", () => {
    expect(mergeTrivyIntoBuiltin([builtin("k8s-privileged-container", 30)], [], [trivy("KSV-0017", 7, 10)], FOLD).remaining).toHaveLength(1);
    expect(mergeTrivyIntoBuiltin([builtin("k8s-host-network", 8)], [], [trivy("KSV-0017", 7, 10)], FOLD).remaining).toHaveLength(1);
    expect(mergeTrivyIntoBuiltin([builtin("k8s-privileged-container", 8, { file: "other.yaml" })], [], [trivy("KSV-0017", 7, 10)], FOLD).remaining).toHaveLength(1);
    // An unmapped check never folds into a built-in finding.
    expect(mergeTrivyIntoBuiltin([builtin("k8s-privileged-container", 8)], [], [trivy("KSV-0110", 7, 10)], FOLD).remaining).toHaveLength(1);
    // A result without a line of its own never folds.
    expect(mergeTrivyIntoBuiltin([builtin("k8s-privileged-container", 1)], [], [trivy("KSV-0017", 1, 1, { unplaced: true })], FOLD).remaining).toHaveLength(1);
    // An inline-suppressed hit takes nothing in.
    const suppressed = { ...builtin("k8s-privileged-container", 8), status: "suppressed" as const };
    expect(mergeTrivyIntoBuiltin([suppressed], [], [trivy("KSV-0017", 7, 10)], FOLD).remaining).toHaveLength(1);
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
    expect(result.license.ok).toBe(true);
    // Two runs: misconfigurations, then licenses.
    const calls = fake.calls();
    expect(calls.map((entry) => entry.argv[entry.argv.indexOf("--scanners") + 1]).sort()).toEqual(["license", "misconfig"]);
    const call = calls.find((entry) => entry.argv[entry.argv.indexOf("--scanners") + 1] === "misconfig");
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
    const call = fake.calls().find((entry) => entry.argv[entry.argv.indexOf("--scanners") + 1] === "misconfig");
    expect(call?.cwd).not.toBe(root);
    expect(path.basename(path.dirname(call?.argv[call.argv.indexOf("--config") + 1] ?? ""))).toMatch(/^code-audit-trivy-/);
    expect(call?.argv[call.argv.indexOf("--ignorefile") + 1]).not.toContain(root);
    expect(call?.argv).toContain("--skip-check-update");
    expect(call?.argv[call.argv.indexOf("--misconfig-scanners") + 1]?.split(",")).not.toContain("terraform");
    expect(call?.env.HTTPS_PROXY).toBe("http://127.0.0.1:9");
    expect(result.args).toContain("<empty-config>");
  });

  it("keeps the misconfigurations when the license run fails", async () => {
    const root = makeProject("run-license-fail");
    const fake = fakeTrivy("fake-license-fail", RECORDED_067, { licenseExitCode: 1 });
    const result = await runTrivy({ root, toolPath: fake.exe, version: "Version: 0.67.2", offline: true });
    expect(result.ok).toBe(true);
    expect(result.findings.length).toBe(7);
    expect(result.licenses).toEqual([]);
    expect(result.license).toMatchObject({ ok: false });
    expect(result.warnings.some((warning) => warning.includes("exited with code 1") && warning.includes("license scan"))).toBe(true);
  });

  it("reports a failing trivy without results", async () => {
    const root = makeProject("run-fail");
    const fake = fakeTrivy("fake-fail", RECORDED_067, { exitCode: 2 });
    const result = await runTrivy({ root, toolPath: fake.exe });
    expect(result.ok).toBe(false);
    expect(result.findings).toEqual([]);
    expect(result.warnings[0]).toContain("exited with code 2");
    expect(result.license.ok).toBe(false);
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

  it("runs both passes at once: a slow license pass costs neither the findings nor more than one time limit", async () => {
    const root = makeProject("run-parallel");
    const fake = fakeTrivy("fake-parallel", RECORDED_067, { licenseSleepMs: 20_000 });
    const started = Date.now();
    const result = await runTrivy({ root, toolPath: fake.exe, version: "Version: 0.67.2", timeoutMs: 1_500 });
    const elapsed = Date.now() - started;
    expect(result.ok).toBe(true);
    expect(result.findings.length).toBe(7);
    expect(result.license).toMatchObject({ ok: false });
    expect(result.license.outcome.timedOut).toBe(true);
    // One limit plus the kill grace, well under twice the limit.
    expect(elapsed).toBeLessThan(1_500 * 1.1 + 2_500);
    const misconfigSlow = fakeTrivy("fake-parallel-2", RECORDED_067, { sleepMs: 20_000, licenseSleepMs: 0 });
    const other = await runTrivy({ root, toolPath: misconfigSlow.exe, version: "Version: 0.67.2", timeoutMs: 1_500 });
    expect(other.ok).toBe(false);
    expect(other.outcome.timedOut).toBe(true);
    expect(other.license.ok).toBe(true);
    expect(other.licenses.length).toBe(6);
  }, 30_000);

  it("gives the license pass of Trivy before 0.53 a cache of its own", async () => {
    const root = makeProject("run-old-cache");
    const fake = fakeTrivy("fake-old-cache", RECORDED_067);
    await runTrivy({ root, toolPath: fake.exe, version: "Version: 0.52.1" });
    const calls = fake.calls();
    const license = calls.find((entry) => entry.argv[entry.argv.indexOf("--scanners") + 1] === "license");
    const misconfig = calls.find((entry) => entry.argv[entry.argv.indexOf("--scanners") + 1] === "misconfig");
    expect(license?.argv).toContain("--cache-dir");
    expect(misconfig?.argv).not.toContain("--cache-dir");
    const current = fakeTrivy("fake-new-cache", RECORDED_067);
    await runTrivy({ root, toolPath: current.exe, version: "Version: 0.67.2" });
    expect(current.calls().every((entry) => !entry.argv.includes("--cache-dir"))).toBe(true);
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
    // The built-in finding took Trivy's result in and kept its identity.
    const merged = result.findings.find((finding) => finding.ruleId === "k8s-privileged-container");
    const own = reference.findings.find((finding) => finding.ruleId === "k8s-privileged-container");
    expect(merged?.fingerprint).toBe(own?.fingerprint);
    expect(merged?.provenance.engines).toContain("trivy");
    expect(result.findings.some((finding) => finding.ruleId === "trivy:KSV-0017")).toBe(false);
    // DS-0002 has no line: it never folds, and dockerfile-no-user is untouched.
    const noUser = result.findings.find((finding) => finding.ruleId === "dockerfile-no-user");
    expect(noUser?.fingerprint).toBe(reference.findings.find((finding) => finding.ruleId === "dockerfile-no-user")?.fingerprint);
    expect(noUser?.provenance.engines ?? []).not.toContain("trivy");
    expect(result.findings.find((finding) => finding.ruleId === "trivy:DS-0002")?.cwe).toBe("CWE-16");
    // Every built-in finding of the reference run is still there, unchanged in identity.
    for (const finding of reference.findings) {
      expect(result.findings.some((other) => other.fingerprint === finding.fingerprint && other.ruleId === finding.ruleId), finding.ruleId).toBe(true);
    }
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

/**
 * The inputs of the F9 review (scratchpad/f9t): each one a scan with
 * builtin + trivy on a small project and a recorded Trivy report.
 */
describe("trivy review inputs", () => {
  const pathFor = (fake: { dir: string }): string => [fake.dir, path.dirname(process.execPath)].join(path.delimiter);
  const report = (name: string, document: unknown): string => {
    const file = path.join(temp, `${name}.json`);
    fs.writeFileSync(file, JSON.stringify(document));
    return file;
  };
  const scanBoth = async (name: string, root: string, document: unknown, options: Parameters<typeof fakeTrivy>[2] = {}) => {
    const fake = fakeTrivy(`fake-${name}`, report(name, document), options);
    const withTrivy = await scanProject({
      root,
      out: path.join(temp, `${name}-out`),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "trivy"],
      pathEnv: pathFor(fake),
    });
    const builtinOnly = await scanProject({
      root,
      out: path.join(temp, `${name}-ref`),
      offline: true,
      formats: ["json"],
      engines: ["builtin"],
    });
    return { withTrivy, builtinOnly };
  };
  /** Every built-in finding and hotspot survives with its rule id, fingerprint and kind. */
  const expectBuiltinIntact = (withTrivy: Awaited<ReturnType<typeof scanProject>>, builtinOnly: Awaited<ReturnType<typeof scanProject>>): void => {
    const all = [...withTrivy.findings, ...withTrivy.hotspots];
    for (const own of [...builtinOnly.findings, ...builtinOnly.hotspots]) {
      const same = all.find((finding) => finding.fingerprint === own.fingerprint);
      expect(same, own.ruleId).toBeDefined();
      expect(same?.ruleId).toBe(own.ruleId);
      expect(same?.kind).toBe(own.kind);
      expect(same?.startLine).toBe(own.startLine);
    }
  };

  /** Counted critical findings (the headline at the default --min-confidence medium). */
  const countCritical = (result: Awaited<ReturnType<typeof scanProject>>): number =>
    result.findings.filter(
      (finding) => finding.severity === "critical" && finding.status !== "suppressed" && finding.confidence !== "low",
    ).length;

  it("H1: an unpartnered DS-0002 without a line does not take over dockerfile-sudo", async () => {
    const root = path.join(temp, "review-ds");
    writeFile(root, "Dockerfile", 'FROM alpine:3.19\nRUN sudo apk add curl\nENTRYPOINT ["gosu","app","server"]\n');
    const { withTrivy, builtinOnly } = await scanBoth("review-ds", root, {
      Results: [
        {
          Target: "Dockerfile",
          Class: "config",
          Type: "dockerfile",
          Misconfigurations: [
            { ID: "DS002", AVDID: "AVD-DS-0002", Severity: "HIGH", Title: "Image user should not be 'root'", Message: "Specify at least 1 USER command", Status: "FAIL", CauseMetadata: {} },
          ],
        },
      ],
    });
    expect(builtinOnly.findings.map((finding) => finding.ruleId)).toContain("dockerfile-sudo");
    expectBuiltinIntact(withTrivy, builtinOnly);
    const sudo = withTrivy.findings.find((finding) => finding.ruleId === "dockerfile-sudo");
    expect(sudo).toMatchObject({ startLine: 2, endLine: 2, cwe: "CWE-250" });
    expect(sudo?.provenance.engines ?? []).not.toContain("trivy");
    const ds = withTrivy.findings.find((finding) => finding.ruleId === "trivy:DS-0002");
    expect(ds).toMatchObject({ startLine: 1, endLine: 1, cwe: "CWE-16", severity: "high" });
    expect((ds?.provenance as { rules?: string[] }).rules).toBeUndefined();
  }, 60_000);

  it("H1: an unpartnered KSV-0005 and KSV-0012 do not take over k8s-privileged-container", async () => {
    const root = path.join(temp, "review-hostile");
    writeFile(root, "k8s/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: app\n      image: nginx:1.25\n      securityContext: {privileged: true}\n");
    const { withTrivy, builtinOnly } = await scanBoth("review-hostile", root, {
      Results: [
        {
          Target: "k8s/pod.yaml",
          Class: "config",
          Misconfigurations: [
            { ID: "KSV012", Severity: "MEDIUM", Title: "Runs as root user", Message: "m", CauseMetadata: { StartLine: 7, EndLine: 10 } },
            { ID: "KSV005", Severity: "CRITICAL", Title: "SYS_ADMIN", Message: "m", CauseMetadata: { StartLine: 6, EndLine: 10 } },
          ],
        },
      ],
    });
    expectBuiltinIntact(withTrivy, builtinOnly);
    const privileged = withTrivy.findings.find((finding) => finding.ruleId === "k8s-privileged-container");
    expect(privileged?.severity).toBe(builtinOnly.findings.find((finding) => finding.ruleId === "k8s-privileged-container")?.severity);
    expect(withTrivy.findings.find((finding) => finding.ruleId === "trivy:KSV-0005")).toMatchObject({ cwe: "CWE-16", severity: "critical" });
    expect(withTrivy.findings.find((finding) => finding.ruleId === "trivy:KSV-0012")).toMatchObject({ cwe: "CWE-16" });
  }, 60_000);

  it("M1: two built-in hits on one line stay two findings after one takes a Trivy result in", async () => {
    const root = path.join(temp, "review-k");
    writeFile(root, "k8s/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: app\n      image: nginx:1.25\n      securityContext: {privileged: true, runAsUser: 0}\n");
    const { withTrivy, builtinOnly } = await scanBoth("review-k", root, {
      Results: [
        {
          Target: "k8s/pod.yaml",
          Class: "config",
          Type: "kubernetes",
          Misconfigurations: [{ ID: "KSV017", Severity: "HIGH", Title: "Privileged", Message: "m", Status: "FAIL", CauseMetadata: { StartLine: 7, EndLine: 9 } }],
        },
      ],
    });
    const ids = builtinOnly.findings.map((finding) => finding.ruleId);
    expect(ids).toEqual(expect.arrayContaining(["k8s-privileged-container", "k8s-run-as-root"]));
    expectBuiltinIntact(withTrivy, builtinOnly);
    expect(withTrivy.findings.length).toBe(builtinOnly.findings.length);
    const privileged = withTrivy.findings.find((finding) => finding.ruleId === "k8s-privileged-container");
    expect(privileged?.provenance.engines).toContain("trivy");
    expect((privileged?.provenance as { rules?: string[] }).rules).toEqual(["k8s-privileged-container", "trivy:KSV-0017"]);
    const root2 = withTrivy.findings.find((finding) => finding.ruleId === "k8s-run-as-root");
    expect(root2?.provenance.engines ?? []).not.toContain("trivy");
  }, 60_000);

  it("N1: KSV041 next to the rbac-secrets hotspot stays a counted finding", async () => {
    const root = path.join(temp, "review-m2b");
    writeFile(
      root,
      "k8s/role.yaml",
      'apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: reader\nrules:\n  - apiGroups: [""]\n    resources: ["secrets"]\n    verbs: ["get", "list", "watch", "create", "update", "delete"]\n',
    );
    const { withTrivy, builtinOnly } = await scanBoth("review-m2b", root, {
      Results: [
        { Target: "k8s/role.yaml", Class: "config", Misconfigurations: [{ ID: "KSV041", Severity: "CRITICAL", Title: "Manage secrets", Message: "m", CauseMetadata: { StartLine: 6, EndLine: 8 } }] },
      ],
    });
    const hotspot = builtinOnly.hotspots.find((finding) => finding.ruleId === "k8s-rbac-secrets-access");
    expect(hotspot, "built-in hotspot").toBeDefined();
    expectBuiltinIntact(withTrivy, builtinOnly);
    const same = withTrivy.hotspots.find((finding) => finding.fingerprint === hotspot?.fingerprint);
    expect(same?.severity).toBe(hotspot?.severity);
    expect(same?.provenance.engines ?? []).not.toContain("trivy");
    const own = withTrivy.findings.find((finding) => finding.ruleId === "trivy:KSV-0041");
    expect(own).toMatchObject({ kind: "finding", severity: "critical", confidence: "high", cwe: "CWE-16" });
    expect((own?.provenance as { relatedRule?: string }).relatedRule).toBe("k8s-rbac-secrets-access");
    expect(countCritical(withTrivy)).toBe(1);
  }, 60_000);

  it("N1 + N2: KSV105 on a test-path hit does not fold into the lowered hit and is lowered itself", async () => {
    const root = path.join(temp, "review-tp");
    writeFile(root, "test/fixtures/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: app\n      image: nginx:1.25\n      securityContext: {privileged: true, runAsUser: 0}\n");
    const document = {
      Results: [
        {
          Target: "test/fixtures/pod.yaml",
          Class: "config",
          Misconfigurations: [
            { ID: "KSV105", Severity: "CRITICAL", Title: "runAsUser 0", Message: "m", CauseMetadata: { StartLine: 9, EndLine: 9 } },
            { ID: "KSV998", Severity: "CRITICAL", Title: "t", Message: "m", CauseMetadata: { StartLine: 9, EndLine: 9 } },
          ],
        },
      ],
    };
    const { withTrivy, builtinOnly } = await scanBoth("review-tp", root, document);
    expectBuiltinIntact(withTrivy, builtinOnly);
    const hit = withTrivy.findings.find((finding) => finding.ruleId === "k8s-run-as-root");
    expect(hit?.confidence).toBe("low");
    expect(hit?.provenance.engines ?? []).not.toContain("trivy");
    const ksv105 = withTrivy.findings.find((finding) => finding.ruleId === "trivy:KSV-0105");
    expect(ksv105).toMatchObject({ cwe: "CWE-250", confidence: "medium", confidenceOriginal: "high", pathContext: "test" });
    expect(ksv105?.adjustments).toEqual(["path-context:test"]);
    expect((ksv105?.provenance as { relatedRule?: string }).relatedRule).toBe("k8s-run-as-root");
    // N2: an unmapped Trivy finding in a test path gets the same lowering.
    const ksv998 = withTrivy.findings.find((finding) => finding.ruleId === "trivy:KSV-0998");
    expect(ksv998).toMatchObject({ confidence: "medium", pathContext: "test", adjustments: ["path-context:test"] });

    // No lowering with --untrusted.
    const fake = fakeTrivy("fake-review-tp-untrusted", report("review-tp-untrusted", document));
    const untrusted = await scanProject({ root, out: path.join(temp, "review-tp-untrusted-out"), formats: ["json"], engines: ["builtin", "trivy"], untrusted: true, pathEnv: pathFor(fake) });
    expect(untrusted.findings.find((finding) => finding.ruleId === "trivy:KSV-0998")).toMatchObject({ confidence: "high" });
    expect(untrusted.findings.find((finding) => finding.ruleId === "trivy:KSV-0998")?.adjustments).toBeUndefined();
  }, 60_000);

  it("N5: a range over a whole Pod does not fold into another container's hit", async () => {
    const root = path.join(temp, "review-n5");
    const containers = Array.from({ length: 12 }, (_, index) => `    - name: c${index}\n      image: nginx:1.25\n      env:\n        - name: A\n          value: "1"`).join("\n");
    writeFile(root, "k8s/pod.yaml", `apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n${containers}\n    - name: last\n      image: nginx:1.25\n      securityContext: {privileged: true}\n`);
    const lines = fs.readFileSync(path.join(root, "k8s/pod.yaml"), "utf8").split("\n").length;
    const { withTrivy, builtinOnly } = await scanBoth("review-n5", root, {
      Results: [{ Target: "k8s/pod.yaml", Class: "config", Misconfigurations: [{ ID: "KSV017", Severity: "HIGH", Title: "Privileged", Message: "m", CauseMetadata: { StartLine: 5, EndLine: lines } }] }],
    });
    expectBuiltinIntact(withTrivy, builtinOnly);
    expect(withTrivy.findings.find((finding) => finding.ruleId === "k8s-privileged-container")?.provenance.engines ?? []).not.toContain("trivy");
    expect(withTrivy.findings.find((finding) => finding.ruleId === "trivy:KSV-0017")).toBeDefined();
  }, 60_000);

  it("M3: a failed license run marks only the license part", async () => {
    const root = makeProject("review-license");
    const { withTrivy } = await scanBoth("review-license", root, JSON.parse(fs.readFileSync(RECORDED_067, "utf8")), { licenseExitCode: 1 });
    const engine = withTrivy.coverage.engines.find((entry) => entry.name === "trivy");
    expect(engine?.status).toBe("partial");
    expect(engine?.detail).toContain("license scan failed (exit code 1)");
    expect(withTrivy.findings.some((finding) => finding.ruleId === "trivy:KSV-0110")).toBe(true);
    expect(withTrivy.externalLicenses).toEqual([]);
    expect(withTrivy.warnings.some((warning) => warning.includes("license scan"))).toBe(true);
  }, 60_000);

  it("M4: results in default-excluded directories, .audit/ and the output are not findings", async () => {
    const root = path.join(temp, "review-nm");
    const dockerfile = "FROM alpine:3.19\nRUN echo hi\n";
    writeFile(root, "node_modules/x/Dockerfile", dockerfile);
    writeFile(root, "vendor/y/Dockerfile", dockerfile);
    writeFile(root, ".audit/latest/findings.json", "{}");
    writeFile(root, "deep/a/node_modules/z/Dockerfile", dockerfile);
    writeFile(root, "Dockerfile", dockerfile);
    const results = ["node_modules/x/Dockerfile", "vendor/y/Dockerfile", ".audit/latest/findings.json", "deep/a/node_modules/z/Dockerfile", "Dockerfile"].map((target) => ({
      Target: target,
      Class: "config",
      Misconfigurations: [{ ID: "DS002", Severity: "HIGH", Title: "root", Status: "FAIL" }],
    }));
    const { withTrivy } = await scanBoth("review-nm", root, { Results: results });
    const trivyFiles = withTrivy.findings.filter((finding) => finding.ruleId === "trivy:DS-0002").map((finding) => finding.file);
    expect(trivyFiles).toEqual(["Dockerfile"]);
    const engine = withTrivy.coverage.engines.find((entry) => entry.name === "trivy");
    expect(engine?.detail).toContain("(4 outside the scan scope not used)");
    expect(withTrivy.warnings.some((warning) => warning.includes("4 trivy result(s) in files outside the scan's scope"))).toBe(true);

    // With --untrusted the default-excluded directories are in scope; .audit/ is not.
    const fake = fakeTrivy("fake-review-nm-untrusted", path.join(temp, "review-nm.json"));
    const untrusted = await scanProject({
      root,
      out: path.join(temp, "review-nm-untrusted-out"),
      formats: ["json"],
      engines: ["builtin", "trivy"],
      untrusted: true,
      pathEnv: pathFor(fake),
    });
    const files = untrusted.findings.filter((finding) => finding.ruleId === "trivy:DS-0002").map((finding) => finding.file).sort();
    expect(files).toEqual(["Dockerfile", "deep/a/node_modules/z/Dockerfile", "node_modules/x/Dockerfile", "vendor/y/Dockerfile"]);
  }, 60_000);

  it("L3: --trivy-terraform is refused without network or with --untrusted", async () => {
    const root = makeProject("review-terraform");
    await expect(scanProject({ root, offline: true, engines: ["trivy"], trivyTerraform: true, formats: ["json"], out: path.join(temp, "tf-out") })).rejects.toThrow(/--trivy-terraform/);
    await expect(scanProject({ root, untrusted: true, engines: ["trivy"], trivyTerraform: true, formats: ["json"], out: path.join(temp, "tf-out2") })).rejects.toThrow(/--trivy-terraform/);
    const fake = fakeTrivy("fake-review-terraform", RECORDED_076);
    const result = await scanProject({ root, engines: ["trivy"], trivyTerraform: true, formats: ["json"], out: path.join(temp, "tf-out3"), pathEnv: pathFor(fake) });
    expect(result.coverage.engines.find((entry) => entry.name === "trivy")?.detail).toContain("terraform scanner on");
    const [call] = fake.calls().filter((entry) => entry.argv[entry.argv.indexOf("--scanners") + 1] === "misconfig");
    expect(call?.argv[call.argv.indexOf("--misconfig-scanners") + 1]?.split(",")).toContain("terraform");
  }, 60_000);

  it("L2: the version probe runs in a private directory with the minimal environment", async () => {
    const dir = path.join(temp, "probe");
    fs.mkdirSync(dir, { recursive: true });
    const log = path.join(dir, "probe.json");
    const exe = path.join(dir, "trivy");
    fs.writeFileSync(
      exe,
      `#!/usr/bin/env node\n(async () => { const fs = await import('node:fs'); fs.writeFileSync(${JSON.stringify(log)}, JSON.stringify({ cwd: process.cwd(), env: Object.keys(process.env) })); process.stdout.write('Version: 0.67.2\\n'); })();\n`,
    );
    fs.chmodSync(exe, 0o755);
    process.env.TRIVY_CODE_AUDIT_TEST = "1";
    try {
      const info = await findTool("trivy", { pathEnv: [dir, path.dirname(process.execPath)].join(path.delimiter) });
      expect(info?.version).toBe("Version: 0.67.2");
    } finally {
      delete process.env.TRIVY_CODE_AUDIT_TEST;
    }
    const probe = JSON.parse(fs.readFileSync(log, "utf8")) as { cwd: string; env: string[] };
    expect(path.basename(probe.cwd)).toMatch(/^code-audit-trivy-/);
    expect(fs.existsSync(probe.cwd)).toBe(false);
    expect(probe.env).not.toContain("TRIVY_CODE_AUDIT_TEST");
    expect(probe.env).toContain("TRIVY_DISABLE_TELEMETRY");
  });
});

describe("Trivy licenses in the F10 license model", () => {
  const pathFor = (fake: { dir: string }): string => [fake.dir, path.dirname(process.execPath)].join(path.delimiter);

  it("turns the recorded license results into LicenseInput records with source trivy", () => {
    const root = makeProject("lic-inputs");
    const parsed = parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_067, "utf8")), { root });
    const inputs = externalLicenseInputs(parsed.licenses);
    expect(inputs.every((input) => input.source === "trivy")).toBe(true);
    expect(inputs.map((input) => `${input.ecosystem}:${input.name}:${input.license}`).sort()).toEqual([
      "npm:debug:MIT",
      "npm:gpl-thing:Apache-2.0",
      "npm:gpl-thing:GPL-3.0-only",
      "npm:left-pad:WTFPL",
      "npm:lodash:MIT",
    ]);
    // OS packages (musl) and the loose LICENSE file are not dependencies.
    expect(inputs.some((input) => input.name === "musl")).toBe(false);
  });

  it("fills in packages whose lockfile gives no license, records the source, and the policy applies", async () => {
    const root = makeProject("lic-scan");
    // lodash has a license in the lockfile: Trivy's statement is not used for it.
    const lock = JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8")) as {
      packages: Record<string, Record<string, unknown>>;
    };
    (lock.packages["node_modules/lodash"] as Record<string, unknown>).license = "0BSD";
    writeFile(root, "package-lock.json", JSON.stringify(lock, null, 2));
    writeFile(root, ".code-audit-license.yml", "allow: [MIT, Apache-2.0, 0BSD]\ndeny: [GPL-*]\nunknown: review\n");
    const fake = fakeTrivy("fake-lic-scan", RECORDED_067);
    const result = await scanProject({
      root,
      out: path.join(temp, "lic-scan-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "trivy"],
      pathEnv: pathFor(fake),
      sbom: "cyclonedx",
    });
    expect(result.externalLicenses.length).toBe(6);
    const license = result.findings.filter((finding) => finding.category === "license");
    const gpl = license.find((finding) => finding.package === "gpl-thing");
    expect(gpl).toMatchObject({ ruleId: "license-denied", severity: "high" });
    expect(gpl?.message).toContain("License source: trivy");
    // debug@4.3.4 and debug@2.6.9: Trivy names no version, both get MIT.
    expect(license.some((finding) => finding.package === "debug")).toBe(false);
    expect(license.some((finding) => finding.package === "lodash")).toBe(false);
    const sbom = JSON.parse(fs.readFileSync(path.join(result.runDir, "sbom.cdx.json"), "utf8")) as {
      components: Array<{ name: string; version: string; licenses?: unknown[]; properties: Array<{ name: string; value: string }> }>;
    };
    const component = (name: string, version?: string) =>
      sbom.components.find((entry) => entry.name === name && (version === undefined || entry.version === version));
    const sources = (name: string, version?: string) =>
      component(name, version)?.properties.filter((p) => p.name === "code-audit:license-source").map((p) => p.value);
    expect(sources("lodash")).toEqual(["lockfile"]);
    expect(component("lodash")?.licenses).toEqual([{ license: { id: "0BSD", acknowledgement: "declared" } }]);
    expect(sources("debug", "4.3.4")).toEqual(["trivy"]);
    expect(sources("debug", "2.6.9")).toEqual(["trivy"]);
    expect(sources("gpl-thing")).toEqual(["trivy"]);
    // Trivy's own findings keep their behaviour.
    expect(result.findings.some((finding) => finding.provenance.engine === "trivy" || (finding.provenance.engines ?? []).includes("trivy"))).toBe(true);
  }, 60_000);
});

/** Real Trivy 0.76.2 output for the chart of `makeHelmCreateChart` (the templates of `helm create x`). */
const RECORDED_HELM_CREATE_076 = path.join(REPO_ROOT, "packages/core/test/recorded/trivy-helm-create-0.76.json");

/** The templates `helm create x` writes (Helm 3), as Trivy 0.76.2 scanned them for `trivy-helm-create-0.76.json`. */
function makeHelmCreateChart(name: string): string {
  const root = path.join(temp, name);
  fs.cpSync(path.join(REPO_ROOT, "packages/core/test/recorded/helm-create-x"), root, { recursive: true });
  return fs.realpathSync(root);
}

/** The Helm chart Trivy 0.76.2 scanned for `trivy-helm-0.76.json` (the chart directory is the root). */
function makeChart(name: string): string {
  const root = path.join(temp, name);
  writeFile(root, "Chart.yaml", "apiVersion: v2\nname: demo\nversion: 0.1.0\n");
  writeFile(root, "values.yaml", "image: busybox:latest\n");
  writeFile(
    root,
    "templates/pod.yaml",
    [
      "apiVersion: v1",
      "kind: Pod",
      "metadata:",
      "  name: {{ .Release.Name }}-pod",
      "spec:",
      "  containers:",
      "    - name: c",
      "      image: {{ .Values.image }}",
      "      securityContext:",
      "        privileged: true",
      "",
    ].join("\n"),
  );
  return fs.realpathSync(root);
}

describe("0.6.1: Trivy against the real 0.76.2 binary", () => {
  const pathFor = (fake: { dir: string }): string => [fake.dir, path.dirname(process.execPath)].join(path.delimiter);
  const helmReport = (): { Results: Array<{ Misconfigurations: Array<Record<string, any>> }> } =>
    JSON.parse(fs.readFileSync(RECORDED_HELM_076, "utf8"));

  it("MEDIUM-1: places Helm results on the template line, not on the line of the rendered manifest", () => {
    const root = makeChart("helm-parse");
    const parsed = parseTrivyReport(helmReport(), { root, version: "Version: 0.76.2" });
    expect(parsed.findings).toHaveLength(18);
    const byRule = (id: string): Finding => parsed.findings.find((finding) => finding.ruleId === id) as Finding;
    // Trivy said 8-11 (`- name: c` is line 8 of the rendered manifest, which
    // starts with a `# Source:` line); the template has it on line 7.
    expect(byRule("trivy:KSV-0017")).toMatchObject({ file: "templates/pod.yaml", startLine: 7, endLine: 10, confidence: "high", evidence: "- name: c" });
    expect((byRule("trivy:KSV-0017").provenance as { unplaced?: boolean }).unplaced).toBeUndefined();
    // Trivy said 4-5 with `metadata:` (line 3 of the template).
    expect(byRule("trivy:KSV-0110")).toMatchObject({ startLine: 3, endLine: 4, evidence: "metadata:" });
    // Trivy said 6-11 with `spec:` (line 5).
    expect(byRule("trivy:KSV-0118")).toMatchObject({ startLine: 5, evidence: "spec:" });
    const template = fs.readFileSync(path.join(root, "templates/pod.yaml"), "utf8").split("\n");
    for (const finding of parsed.findings) {
      // Never past the end of the 10-line template.
      expect(finding.endLine, finding.ruleId).toBeLessThanOrEqual(10);
      // The evidence is the template's own line, never rendered text.
      expect(finding.evidence, finding.ruleId).toBe((template[finding.startLine - 1] as string).trim());
      expect(finding.evidence).not.toContain("demo-pod");
      expect(finding.evidence).not.toContain("busybox:latest");
    }
    expect(parsed.warnings).toEqual([]);
  });

  it("MEDIUM-1: a rendered line found only by its key is medium confidence; one not found at all goes to the start of its resource (here line 1), unplaced", () => {
    const root = makeChart("helm-fallback");
    const report = helmReport();
    const misconfigurations = report.Results[0]?.Misconfigurations ?? [];
    const ksv0110 = misconfigurations.find((entry) => entry.ID === "KSV-0110") as Record<string, any>;
    // The first cause line now carries a rendered value: `name: demo-pod`
    // is not in the template; `name: {{ .Release.Name }}-pod` has its key.
    ksv0110.CauseMetadata.Code.Lines = ksv0110.CauseMetadata.Code.Lines.slice(1);
    const ksv0017 = misconfigurations.find((entry) => entry.ID === "KSV-0017") as Record<string, any>;
    for (const line of ksv0017.CauseMetadata.Code.Lines) line.Content = "      rendered: only-in-the-manifest";
    const parsed = parseTrivyReport(report, { root });
    const keyed = parsed.findings.find((finding) => finding.ruleId === "trivy:KSV-0110") as Finding;
    expect(keyed).toMatchObject({ startLine: 4, confidence: "medium", evidence: "name: {{ .Release.Name }}-pod" });
    expect(keyed.message).toContain("matches its text and structure");
    // A guessed place never folds (review round 1, HIGH-1).
    expect((keyed.provenance as { unplaced?: boolean; helmPlacement?: string })).toMatchObject({ unplaced: true, helmPlacement: "inferred" });
    const lost = parsed.findings.find((finding) => finding.ruleId === "trivy:KSV-0017") as Finding;
    expect(lost).toMatchObject({ startLine: 1, endLine: 1, confidence: "medium" });
    expect((lost.provenance as { unplaced?: boolean }).unplaced).toBe(true);
    expect(lost.evidence).not.toContain("rendered");
    expect(lost.message).toContain("reported at the start of its resource");
    expect(parsed.warnings.some((warning) => warning.includes("Helm result(s)") && warning.includes("1 at the start of their resource") && warning.includes("1 on the template line that matches"))).toBe(true);
    // The placement on its own.
    // No cause line: the start of the template's only resource.
    expect(helmTemplatePlace([], ["a: 1"], { startLine: 5, endLine: 9 })).toEqual({ startLine: 1, endLine: 1, precision: "resource" });
    expect(helmTemplatePlace([{ number: 3, content: "zz: 1" }], ["---", "---"], { startLine: 3, endLine: 3 })).toEqual({ startLine: 1, endLine: 1, precision: "none" });
    expect(helmTemplatePlace([{ number: 9, content: "  b: 2" }], ["a: 1", "b: {{ x }}"], { startLine: 9, endLine: 30 })).toEqual({
      startLine: 2,
      endLine: 2,
      precision: "inferred",
    });
  });

  it("MEDIUM-1: clamps every reported range to the file (SARIF endLine past EOF)", () => {
    const root = makeProject("clamp");
    const parsed = parseTrivyReport(
      {
        SchemaVersion: 2,
        ArtifactName: root,
        Results: [
          {
            Target: "k8s/pod.yaml",
            Class: "config",
            Type: "kubernetes",
            Misconfigurations: [
              { ID: "KSV-0017", Status: "FAIL", Severity: "HIGH", CauseMetadata: { StartLine: 7, EndLine: 99 } },
              { ID: "KSV-0014", Status: "FAIL", Severity: "HIGH", CauseMetadata: { StartLine: 50, EndLine: 60 } },
            ],
          },
        ],
      },
      { root },
    );
    expect(parsed.findings.map((finding) => [finding.startLine, finding.endLine])).toEqual([
      [7, 10],
      [10, 10],
    ]);
  });

  it("MEDIUM-1: a Helm result folds into the built-in hit of the template line, and SARIF stays inside the file", async () => {
    const root = makeChart("helm-scan");
    const fake = fakeTrivy("fake-helm-scan", RECORDED_HELM_076, { version: "0.76.2", licenseReport: RECORDED_EMPTY_076 });
    const result = await scanProject({
      root,
      out: path.join(temp, "helm-scan-out"),
      offline: true,
      formats: ["json", "sarif"],
      engines: ["builtin", "trivy"],
      pathEnv: pathFor(fake),
    });
    const privileged = result.findings.find((finding) => finding.ruleId === "k8s-privileged-container");
    expect(privileged?.startLine).toBe(10);
    expect(privileged?.provenance.engines).toContain("trivy");
    expect(result.findings.some((finding) => finding.ruleId === "trivy:KSV-0017")).toBe(false);
    const sarif = JSON.parse(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8")) as {
      runs: Array<{ results: Array<{ locations: Array<{ physicalLocation: { region: { startLine: number; endLine?: number } } }> }> }>;
    };
    for (const entry of sarif.runs[0]?.results ?? []) {
      for (const location of entry.locations) {
        expect(location.physicalLocation.region.endLine ?? location.physicalLocation.region.startLine).toBeLessThanOrEqual(10);
      }
    }
  }, 60_000);

  it("MEDIUM-3: a report of the wrong shape fails the run; the real empty report of 0.76.2 does not", async () => {
    const root = makeProject("shape");
    const empty = await runTrivy({ root, toolPath: fakeTrivy("fake-empty-076", RECORDED_EMPTY_076).exe, version: "Version: 0.76.2" });
    expect(empty).toMatchObject({ ok: true, findings: [], licenses: [], warnings: [], configFiles: 0 });
    expect(empty.license.ok).toBe(true);

    const array = path.join(temp, "wrong-shape-array.json");
    fs.writeFileSync(array, "[1,2,3]\n");
    const wrong = await runTrivy({ root, toolPath: fakeTrivy("fake-wrong-array", array).exe });
    expect(wrong.ok).toBe(false);
    expect(wrong.license.ok).toBe(false);
    expect(wrong.misconfig.error).toContain("unexpected shape");
    expect(wrong.warnings).toEqual([
      "trivy report had an unexpected shape; its misconfiguration results were not used",
      "trivy report had an unexpected shape in the license scan; no license results were used",
    ]);

    const renamed = path.join(temp, "wrong-shape-renamed.json");
    fs.writeFileSync(renamed, JSON.stringify({ Findings: [{ Target: "Dockerfile" }] }));
    const drift = await runTrivy({ root, toolPath: fakeTrivy("fake-wrong-renamed", renamed).exe });
    expect(drift.ok).toBe(false);
    expect(drift.warnings[0]).toContain("no Results and no SchemaVersion or ArtifactName");

    const scan = await scanProject({
      root,
      out: path.join(temp, "shape-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "trivy"],
      pathEnv: pathFor(fakeTrivy("fake-wrong-scan", array)),
    });
    const engine = scan.coverage.engines.find((entry) => entry.name === "trivy");
    expect(engine?.status).toBe("failed");
    expect(engine?.detail).toBe("misconfiguration scan: report not usable; license scan failed (report not usable)");
    expect(scan.coverage.warnings.some((warning) => warning.includes("unexpected shape"))).toBe(true);
  }, 60_000);

  it("LOW-4: a remote-module result quotes the line of the audited file; an archive result quotes the message", () => {
    const root = makeProject("evidence-local");
    const parsed = parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_067, "utf8")), { root });
    const module = parsed.findings.find((finding) => finding.ruleId === "trivy:AWS-0089") as Finding;
    expect(module.evidence).toBe('module "bucket" {');
    const archive = parsed.findings.find((finding) => finding.ruleId === "trivy:KSV-0012") as Finding;
    expect(archive.evidence).toBe("Container 'web' of Deployment 'demo' should set 'securityContext.runAsNonRoot' to true");
  });

  it("LOW-5: every Trivy run gets a private TMPDIR (remote module cache) that is removed afterwards", async () => {
    const root = makeProject("tmpdir");
    const fake = fakeTrivy("fake-tmpdir", RECORDED_076);
    await runTrivy({ root, toolPath: fake.exe, version: "Version: 0.76.2" });
    const calls = fake.calls();
    expect(calls).toHaveLength(2);
    const dirs = calls.map((call) => call.env.TMPDIR as string);
    expect(new Set(dirs).size).toBe(2);
    for (const dir of dirs) {
      expect(path.basename(path.dirname(dir))).toMatch(/^code-audit-trivy-/);
      expect(fs.existsSync(dir)).toBe(false);
    }
  });

  it("LOW-7: a hotspot just above Trivy's range is named as the related rule, never folded", () => {
    const make = (ruleId: string, line: number, endLine: number, engine: string, kind: "finding" | "hotspot" = "finding"): Finding =>
      createFinding({
        ruleId,
        title: "t",
        category: "config",
        severity: "medium",
        confidence: "high",
        cwe: "CWE-250",
        file: "k8s/pod.yaml",
        startLine: line,
        endLine,
        evidence: ruleId,
        remediation: "r",
        provenance: { engine },
        kind,
      });
    const hotspot = make("k8s-capabilities-not-dropped", 6, 6, "builtin-rules", "hotspot");
    const trivy = make("trivy:KSV-0003", 7, 10, "trivy");
    const merged = mergeTrivyIntoBuiltin([], [hotspot], [trivy], { minConfidence: "medium" });
    expect(merged.merged).toBe(0);
    expect(merged.remaining[0]?.provenance.relatedRule).toBe("k8s-capabilities-not-dropped");
    const far = mergeTrivyIntoBuiltin([], [make("k8s-capabilities-not-dropped", 2, 2, "builtin-rules", "hotspot")], [trivy], { minConfidence: "medium" });
    expect(far.remaining[0]?.provenance.relatedRule).toBeUndefined();
    // A counted finding just above is not folded either.
    const counted = mergeTrivyIntoBuiltin([make("k8s-capabilities-not-dropped", 6, 6, "builtin-rules")], [], [trivy], { minConfidence: "medium" });
    expect(counted.merged).toBe(0);
  });

  it("LOW-7: a run killed by a signal names the signal", async () => {
    const dir = path.join(temp, "signal-bin");
    fs.mkdirSync(dir, { recursive: true });
    const exe = path.join(dir, "trivy");
    fs.writeFileSync(exe, "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Version: 0.76.2'; exit 0; fi\nkill -SEGV $$\n");
    fs.chmodSync(exe, 0o755);
    const run = await runTool(exe, ["fs"]);
    expect(run).toMatchObject({ exitCode: -1, signal: "SIGSEGV" });
    const result = await runTrivy({ root: makeProject("signal"), toolPath: exe, version: "Version: 0.76.2" });
    expect(result.warnings[0]).toBe("trivy was killed by signal SIGSEGV; its misconfiguration results were not used");
  });

  it("LOW-7: --trivy-terraform without the trivy engine says it has no effect", async () => {
    const root = makeProject("tf-no-trivy");
    const result = await scanProject({ root, out: path.join(temp, "tf-no-trivy-out"), formats: ["json"], engines: ["builtin"], trivyTerraform: true, http: { postJson: async () => ({ results: [] }), getJson: async () => ({}) } });
    expect(result.coverage.warnings).toContain("--trivy-terraform has no effect: the trivy engine is not selected");
  });
});

describe("0.6.1 review round 1", () => {
  it("HIGH-1: a templated container whose rendered text equals another resource's literal line is not lost as a duplicate", () => {
    // Review probe4: a Deployment with a templated container and a Job with
    // the same container written out; Trivy reports KSV-0017 for both.
    const root = path.join(temp, "helm-two-resources");
    writeFile(
      root,
      "templates/app.yaml",
      [
        "apiVersion: apps/v1",
        "kind: Deployment",
        "metadata:",
        "  name: web",
        "spec:",
        "  template:",
        "    spec:",
        "      containers:",
        "        - name: {{ .Values.name }}",
        "          image: {{ .Values.image }}",
        "          securityContext:",
        "            privileged: {{ .Values.privileged }}",
        "---",
        "apiVersion: batch/v1",
        "kind: Job",
        "metadata:",
        "  name: migrate",
        "spec:",
        "  template:",
        "    spec:",
        "      containers:",
        "        - name: web",
        "          image: busybox:1.36",
        "          securityContext:",
        "            privileged: true",
        "",
      ].join("\n"),
    );
    const lines = (start: number, contents: string[]) => contents.map((Content, index) => ({ Number: start + index, Content, IsCause: true }));
    const result = (start: number, contents: string[], message: string, resource?: string) => ({
      ID: "KSV-0017",
      Title: "Privileged",
      Severity: "HIGH",
      Status: "FAIL",
      Message: message,
      CauseMetadata: { ...(resource ? { Resource: resource } : {}), Provider: "Kubernetes", Service: "general", StartLine: start, EndLine: start + 3, Code: { Lines: lines(start, contents) } },
    });
    const container = (image: string) => ["        - name: web", `          image: ${image}`, "          securityContext:", "            privileged: true"];
    for (const named of [true, false]) {
      const document = {
        SchemaVersion: 2,
        ArtifactName: "chart",
        Results: [
          {
            Target: "templates/app.yaml",
            Class: "config",
            Type: "helm",
            Misconfigurations: [
              result(10, container("nginx:1.27"), "Container 'web' of Deployment 'web' should set 'securityContext.privileged' to false", named ? "Deployment/web" : undefined),
              result(25, container("busybox:1.36"), "Container 'web' of Job 'migrate' should set 'securityContext.privileged' to false", named ? "Job/migrate" : undefined),
            ],
          },
        ],
      };
      const parsed = parseTrivyReport(document, { root: fs.realpathSync(root) });
      // Both results are kept, whatever the resource information.
      expect(parsed.findings, String(named)).toHaveLength(2);
      expect(parsed.dropped.duplicate).toBeUndefined();
      const job = parsed.findings.find((finding) => finding.message.includes("Job")) as Finding;
      const deployment = parsed.findings.find((finding) => finding.message.includes("Deployment")) as Finding;
      expect(job).toMatchObject({ startLine: 22, confidence: "high" });
      // The Deployment's own container (line 9), never the Job's literal line.
      expect(deployment).toMatchObject({ startLine: 9, endLine: 12, confidence: "medium", evidence: "- name: {{ .Values.name }}" });
      expect((deployment.provenance as { unplaced?: boolean }).unplaced).toBe(true);
    }
  });

  it("MEDIUM-1: on the `helm create` chart container results land on the container, not on `ports: - name: http`", () => {
    const root = makeHelmCreateChart("helm-create");
    const parsed = parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_HELM_CREATE_076, "utf8")), { root, version: "Version: 0.76.2" });
    const template = fs.readFileSync(path.join(root, "templates/deployment.yaml"), "utf8").split("\n");
    // The true places, by hand: the container item, the Deployment's
    // `metadata:` and the pod `spec:`.
    const containerLine = template.indexOf("        - name: {{ .Chart.Name }}") + 1;
    const portLine = template.indexOf("            - name: http") + 1;
    expect(containerLine).toBe(34);
    const helm = parsed.findings.filter((finding) => finding.file === "templates/deployment.yaml" && finding.ruleId !== "trivy:KSV-0117");
    expect(helm).toHaveLength(17);
    const containerResults = helm.filter((finding) => finding.evidence.startsWith("- name:"));
    expect(containerResults).toHaveLength(15);
    for (const finding of containerResults) {
      expect(finding.startLine, finding.ruleId).toBe(containerLine);
      expect(finding.startLine).not.toBe(portLine);
      expect(finding.confidence).toBe("medium");
    }
    expect(parsed.findings.find((finding) => finding.ruleId === "trivy:KSV-0110")).toMatchObject({ startLine: 3, confidence: "high" });
    expect(helm.filter((finding) => finding.ruleId === "trivy:KSV-0118").map((finding) => finding.startLine).sort((a, b) => a - b)).toEqual([25, containerLine]);
    for (const finding of helm) expect(finding.endLine).toBeLessThanOrEqual(template.length - 1);
  });

  it("LOW-1: drift inside Results (wrong-typed entries, renamed inner keys, another SchemaVersion) is a warning", () => {
    const root = makeProject("inner-shape");
    const renamed = parseTrivyReport(
      { SchemaVersion: 3, ArtifactName: "x", Results: [{ Target: "Dockerfile", Class: "config", Checks: [{ ID: "DS-0002" }] }] },
      { root },
    );
    expect(renamed.formatError).toBeUndefined();
    expect(renamed.warnings.some((warning) => warning.includes("SchemaVersion 3"))).toBe(true);
    expect(renamed.warnings.some((warning) => warning.includes("1 trivy result entry had an unknown shape"))).toBe(true);
    const numbers = parseTrivyReport({ SchemaVersion: 2, ArtifactName: "x", Results: [1, 2, 3] }, { root });
    expect(numbers.formatError).toBe("trivy report had no result objects in its Results array");
    const mixed = parseTrivyReport({ SchemaVersion: 2, ArtifactName: "x", Results: [7, { Target: "Dockerfile", Class: "config", MisconfSummary: { Successes: 1, Failures: 0 } }] }, { root });
    expect(mixed.formatError).toBeUndefined();
    expect(mixed.warnings).toEqual([
      "1 trivy result entry had an unknown shape (not an object, no Class or Target, or no Misconfigurations / MisconfSummary / Licenses); what they held was not used",
    ]);
    // The real reports of 0.76.2 have none of this.
    expect(parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_HELM_076, "utf8")), { root }).warnings.filter((warning) => warning.includes("shape"))).toEqual([]);
  });

  it("LOW-2: the template is indexed once; many results on a large template stay fast", () => {
    const lines = Array.from({ length: 200_000 }, (_, index) => `  image: {{ .Values.v${index} }}`);
    const index = indexHelmTemplate(lines);
    const causes = Array.from({ length: 80 }, (_, offset) => ({ number: 100_000 + offset, content: "  image: x" }));
    const started = Date.now();
    for (let run = 0; run < 500; run += 1) helmTemplatePlace(causes, index, { startLine: 1, endLine: 80 });
    expect(Date.now() - started).toBeLessThan(5_000);
  });
});

/** Real Trivy 0.76.2 output (k29) for `makeTwoDocumentChart`: a templated `kind:` and a literal Deployment in one file. */
const RECORDED_HELM_TWO_DOCS_076 = path.join(REPO_ROOT, "packages/core/test/recorded/trivy-helm-two-docs-0.76.json");

function makeTwoDocumentChart(name: string): string {
  const root = path.join(temp, name);
  writeFile(root, "Chart.yaml", "apiVersion: v2\nname: c\nversion: 0.1.0\n");
  writeFile(root, "values.yaml", "kind: Deployment\n");
  const document = (kind: string, resource: string): string[] => [
    "apiVersion: apps/v1",
    `kind: ${kind}`,
    "metadata:",
    `  name: ${resource}`,
    "spec:",
    "  selector:",
    `    matchLabels: {app: ${resource}}`,
    "  template:",
    "    metadata:",
    `      labels: {app: ${resource}}`,
    "    spec:",
    "      containers:",
    "        - name: api",
    "          image: nginx:1.27",
    "          securityContext:",
    "            privileged: true",
  ];
  writeFile(root, "templates/app.yaml", [...document("{{ .Values.kind }}", "api"), "---", ...document("Deployment", "worker"), ""].join("\n"));
  return fs.realpathSync(root);
}

describe("0.6.1 review round 2", () => {
  const pathFor = (fake: { dir: string }): string => [fake.dir, path.dirname(process.execPath)].join(path.delimiter);
  const apiOf = (finding: Finding): boolean => /(?:Deployment|deployment) ['"]?api['"]?|deployment api /.test(finding.message);

  it("MEDIUM-R2-1 (probe9): a templated kind never lends its results another document's exact match", () => {
    const root = makeTwoDocumentChart("two-docs-parse");
    const parsed = parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_HELM_TWO_DOCS_076, "utf8")), { root });
    expect(parsed.findings).toHaveLength(32);
    for (const finding of parsed.findings) {
      const provenance = finding.provenance as { helmPlacement?: string; unplaced?: boolean };
      if (finding.startLine > 17) {
        // Only `worker` (the literal document, lines 18-33) is exact.
        expect(apiOf(finding), `${finding.ruleId} ${finding.message}`).toBe(false);
      }
      if (apiOf(finding)) {
        expect(finding.startLine, finding.ruleId).toBeLessThanOrEqual(16);
        expect(finding.confidence).toBe("medium");
        expect(provenance.unplaced).toBe(true);
      }
    }
    const privileged = parsed.findings.filter((finding) => finding.ruleId === "trivy:KSV-0017");
    expect(privileged.map((finding) => [finding.startLine, finding.confidence]).sort()).toEqual([
      [13, "medium"],
      [30, "high"],
    ]);
    // Results of two resources never share a fingerprint.
    expect(new Set(parsed.findings.map((finding) => finding.fingerprint)).size).toBe(32);
  });

  it("MEDIUM-R2-1 (probe10): at scan level each resource keeps its own results; only the literal one folds", async () => {
    const root = makeTwoDocumentChart("two-docs-scan");
    const fake = fakeTrivy("fake-two-docs", RECORDED_HELM_TWO_DOCS_076, { version: "0.76.2", licenseReport: RECORDED_EMPTY_076 });
    const result = await scanProject({ root, out: path.join(temp, "two-docs-out"), offline: true, formats: ["json"], engines: ["builtin", "trivy"], pathEnv: pathFor(fake) });
    // KSV-0011 has no built-in partner: both resources' results are findings.
    const limits = result.findings.filter((finding) => finding.ruleId === "trivy:KSV-0011");
    expect(limits.map((finding) => finding.startLine).sort((a, b) => a - b)).toEqual([13, 30]);
    expect(limits.find((finding) => finding.startLine === 30)?.message).toContain("'worker'");
    // KSV-0017: worker's folds into the built-in hit of its own document;
    // api's (inferred) stays a finding of its own and never folds.
    const builtin = result.findings.filter((finding) => finding.ruleId === "k8s-privileged-container");
    expect(builtin.find((finding) => finding.startLine === 33)?.provenance.engines).toContain("trivy");
    expect(builtin.find((finding) => finding.startLine === 16)?.provenance.engines ?? []).not.toContain("trivy");
    const api = result.findings.filter((finding) => finding.ruleId === "trivy:KSV-0017");
    expect(api.map((finding) => [finding.startLine, finding.confidence])).toEqual([[13, "medium"]]);
    // Every result of the report is still there: 32 minus the folded ones.
    const trivyOwn = result.findings.filter((finding) => finding.provenance.engine === "trivy").length;
    const folded = result.findings.filter((finding) => finding.provenance.engine !== "trivy" && (finding.provenance.engines ?? []).includes("trivy"))
      .reduce((sum, finding) => sum + ((finding.provenance as { rules?: string[] }).rules ?? []).filter((rule) => rule.startsWith("trivy:")).length, 0);
    expect(trivyOwn + folded).toBe(32);
  }, 60_000);

  it("LOW-R2-1: resource hints in every message form of 0.76.2", () => {
    const identity = (message: string) => helmResourceIdentity(helmResourceHints(undefined, message));
    expect(identity("Container 'api' of 'deployment' 'api' in 'default' namespace should set securityContext.runAsNonRoot")).toBe("deployment/default/api");
    expect(identity('container "api" of deployment "worker" in "default" namespace should specify a seccomp profile')).toBe("deployment/default/worker");
    expect(identity("Container 'c' of Pod 'demo-pod' should set 'securityContext.privileged' to false")).toBe("pod//demo-pod");
    expect(identity("deployment api in default namespace should set metadata.namespace")).toBe("deployment/default/api");
    expect(identity("container should drop all")).toBeUndefined();
    expect(helmResourceIdentity(helmResourceHints("Deployment/prod/api", ""))).toBe("deployment/prod/api");
  });
});

describe("0.6.1 review round 3", () => {
  const pathFor = (fake: { dir: string }): string => [fake.dir, path.dirname(process.execPath)].join(path.delimiter);
  const pod = [
    "apiVersion: v1",
    "kind: Pod",
    "metadata:",
    "  name: {{ .Release.Name }}-pod",
    "spec:",
    "  containers:",
    "    - name: c",
    "      image: {{ .Values.image }}",
    "      securityContext:",
    "        privileged: true",
  ];
  const variants: Record<string, { lines: string[]; offset: number }> = {
    plain: { lines: pod, offset: 0 },
    ifHeader: { lines: ["{{- if .Values.enabled }}", "---", ...pod, "{{- end }}"], offset: 2 },
    commentHeader: { lines: ["# Copyright Example", "---", ...pod], offset: 2 },
  };

  it("MEDIUM-R3-1 (probe11): a `{{- if }}` or comment header before `---` is not a document; results stay exact", () => {
    for (const [name, { lines, offset }] of Object.entries(variants)) {
      const root = path.join(temp, `r3-header-${name}`);
      writeFile(root, "templates/pod.yaml", `${lines.join("\n")}\n`);
      const parsed = parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_HELM_076, "utf8")), { root: fs.realpathSync(root) });
      expect(parsed.findings, name).toHaveLength(18);
      for (const finding of parsed.findings) expect((finding.provenance as { helmPlacement?: string }).helmPlacement, `${name} ${finding.ruleId}`).toBe("exact");
      expect(parsed.findings.find((finding) => finding.ruleId === "trivy:KSV-0017")).toMatchObject({ startLine: 7 + offset, endLine: 10 + offset, confidence: "high" });
    }
  });

  it("MEDIUM-R3-1 (probe12): at scan level KSV-0017 folds into the built-in hit with or without the header; 18 findings", async () => {
    for (const name of ["plain", "ifHeader"]) {
      const { lines, offset } = variants[name] as { lines: string[]; offset: number };
      const root = path.join(temp, `r3-scan-${name}`);
      writeFile(root, "Chart.yaml", "apiVersion: v2\nname: demo\nversion: 0.1.0\n");
      writeFile(root, "values.yaml", "enabled: true\nimage: busybox:latest\n");
      writeFile(root, "templates/pod.yaml", `${lines.join("\n")}\n`);
      const fake = fakeTrivy(`fake-r3-${name}`, RECORDED_HELM_076, { version: "0.76.2", licenseReport: RECORDED_EMPTY_076 });
      const result = await scanProject({ root: fs.realpathSync(root), out: path.join(temp, `r3-out-${name}`), offline: true, formats: ["json"], engines: ["builtin", "trivy"], pathEnv: pathFor(fake) });
      const privileged = result.findings.filter((finding) => finding.ruleId === "k8s-privileged-container" || finding.ruleId === "trivy:KSV-0017");
      expect(privileged, name).toHaveLength(1);
      expect(privileged[0]).toMatchObject({ ruleId: "k8s-privileged-container", startLine: 10 + offset });
      expect((privileged[0]?.provenance as { rules?: string[] }).rules).toContain("trivy:KSV-0017");
      expect(result.findings, name).toHaveLength(18);
    }
  }, 60_000);

  it("LOW-R3-1 (probe14): the only document of a file confirms only a resource it can hold", () => {
    const root = path.join(temp, "r3-helper-resource");
    writeFile(
      root,
      "templates/app.yaml",
      `${["apiVersion: apps/v1", "kind: Deployment", "metadata:", "  name: web", "spec:", "  template:", "    spec:", "      containers:", "        - name: web", "          image: nginx:1.27", '{{ include "common.serviceaccount" . }}'].join("\n")}\n`,
    );
    const result = (message: string, lines: string[]) => ({
      ID: "KSV-0110",
      Title: "t",
      Severity: "LOW",
      Status: "FAIL",
      Message: message,
      CauseMetadata: { StartLine: 4, EndLine: 5, Code: { Lines: lines.map((Content, index) => ({ Number: 4 + index, Content, IsCause: true })) } },
    });
    const parsed = parseTrivyReport(
      {
        SchemaVersion: 2,
        ArtifactName: "c",
        Results: [
          {
            Target: "templates/app.yaml",
            Class: "config",
            Type: "helm",
            MisconfSummary: {},
            Misconfigurations: [
              result("deployment web in default namespace should set metadata.namespace to a non-default namespace", ["metadata:", "  name: web"]),
              result("serviceaccount web-sa in default namespace should set metadata.namespace to a non-default namespace", ["metadata:", "  name: web-sa"]),
            ],
          },
        ],
      },
      { root: fs.realpathSync(root) },
    );
    expect(parsed.findings).toHaveLength(2);
    const deployment = parsed.findings.find((finding) => finding.message.startsWith("deployment")) as Finding;
    const account = parsed.findings.find((finding) => finding.message.startsWith("serviceaccount")) as Finding;
    expect(deployment).toMatchObject({ startLine: 3, confidence: "high" });
    expect(account).toMatchObject({ confidence: "medium" });
    expect((account.provenance as { unplaced?: boolean; helmPlacement?: string })).toMatchObject({ unplaced: true });
    expect((account.provenance as { helmPlacement?: string }).helmPlacement).not.toBe("exact");
  });
});

describe("0.6.1 review round 4", () => {
  it("LOW-R4-1 (probe16): a trailing YAML comment is not part of a literal name or kind; a quoted # is", () => {
    for (const [nameLine, kindLine] of [
      ["  name: demo-pod", "kind: Pod"],
      ["  name: demo-pod # the demo", "kind: Pod   # a pod"],
      ['  name: "demo-pod"  # quoted', "kind: 'Pod' # quoted"],
    ] as const) {
      const root = path.join(temp, `r4-name-${nameLine.length}-${kindLine.length}`);
      writeFile(root, "templates/pod.yaml", `${["apiVersion: v1", kindLine, "metadata:", nameLine, "spec:", "  containers:", "    - name: c", "      image: {{ .Values.image }}", "      securityContext:", "        privileged: true"].join("\n")}\n`);
      const parsed = parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_HELM_076, "utf8")), { root: fs.realpathSync(root) });
      expect(parsed.findings, nameLine).toHaveLength(18);
      for (const finding of parsed.findings) expect((finding.provenance as { helmPlacement?: string }).helmPlacement, `${nameLine} ${finding.ruleId}`).toBe("exact");
    }
    const index = indexHelmTemplate(["kind: Deployment # x", "metadata:", '  name: "a # b"', "---", "kind: Pod", "metadata:", "  name: c   # d"]);
    expect(index.documents.map((document) => [document.kind, document.name])).toEqual([
      ["Deployment", "a # b"],
      ["Pod", "c"],
    ]);
  });

  it("LOW-R4-2 (probe15 bitnamiHeader): a multi-line `{{- /* ... */}}` header before `---` is not a document", () => {
    const root = makeTwoDocumentChart("r4-bitnami");
    const template = fs.readFileSync(path.join(root, "templates/app.yaml"), "utf8").replace("kind: {{ .Values.kind }}", "kind: Deployment");
    const header = ["{{- /*", "Copyright Example, Inc.", "SPDX-License-Identifier: APACHE-2.0", "*/}}", "---", ""].join("\n");
    fs.writeFileSync(path.join(root, "templates/app.yaml"), header + template);
    const index = indexHelmTemplate(fs.readFileSync(path.join(root, "templates/app.yaml"), "utf8").split("\n"));
    expect(index.documents.map((document) => document.name)).toEqual(["api", "worker"]);
    const parsed = parseTrivyReport(JSON.parse(fs.readFileSync(RECORDED_HELM_TWO_DOCS_076, "utf8")), { root });
    expect(parsed.findings).toHaveLength(32);
    const counts: Record<string, number> = {};
    for (const finding of parsed.findings) {
      const placement = (finding.provenance as { helmPlacement?: string }).helmPlacement as string;
      counts[placement] = (counts[placement] ?? 0) + 1;
    }
    // KSV-0030 and KSV-0106 name no resource: line 1; everything else exact.
    expect(counts).toEqual({ exact: 30, none: 2 });
    const privileged = parsed.findings.filter((finding) => finding.ruleId === "trivy:KSV-0017").map((finding) => [finding.startLine, finding.confidence]);
    expect(privileged.sort()).toEqual([
      [18, "high"],
      [35, "high"],
    ]);
  });
});
