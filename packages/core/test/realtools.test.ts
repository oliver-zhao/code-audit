import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it } from "vitest";
import {
  findExecutable,
  loadOpengrepRules,
  resolveRuleId,
  runGitleaks,
  runOsvScanner,
  runTool,
  runTrivy,
  runTrufflehog,
  trufflehogExcludePatterns,
  TRUFFLEHOG_HISTORY_ENGINE,
} from "../src/external/index.js";
import { scanProject } from "../src/scan.js";
import { verifyFix } from "../src/fixVerify.js";
import {
  CLEAN,
  REPO_ROOT,
  VULNERABLE,
  cleanup,
  loadExpected,
  makeTempDir,
} from "./helpers.js";
import {
  FAKE_KEY_1,
  FAKE_KEY_2,
  GIT_TEST_ENV,
  commitAll,
  makeExtPromisorRepository,
  makeHostileRepository,
  makeReplacedRepository,
  newRepo as newHistoryRepo,
  write,
} from "./historyRepo.js";

// These tests exercise the real scanners in .tools/bin (or on PATH). They skip
// themselves when a tool is absent so the suite still passes on a machine
// without the real tools. The unit tests use fake executables only.

const temp = makeTempDir("realtools");

afterAll(() => cleanup(temp));

const toolsBin = path.join(REPO_ROOT, ".tools", "bin");
const pathEnv = [toolsBin, process.env.PATH ?? ""].join(path.delimiter);
const opengrep = findExecutable("opengrep", pathEnv);
const osvScanner = findExecutable("osv-scanner", pathEnv);
const gitleaks = findExecutable("gitleaks", pathEnv);
const trufflehog = findExecutable("trufflehog", pathEnv);
const hasAll = Boolean(opengrep && osvScanner && gitleaks);
// Optional engine: not part of `hasAll`.
const trivy = findExecutable("trivy", pathEnv);

interface RawOpengrep {
  results: Array<{
    check_id: string;
    path: string;
    start?: { line?: number };
    extra?: {
      message?: string;
      severity?: string;
      metadata?: { confidence?: string; cwe?: string | string[] };
    };
  }>;
  errors: unknown[];
}

const OPENGREP_RULES_DIR = path.join(REPO_ROOT, "rules/opengrep");

async function runOpengrep(root: string): Promise<RawOpengrep> {
  // Same arguments as the adapter (sastArgs in src/external/semgrep.ts).
  const result = await runTool(opengrep as string, [
    "scan",
    "--json",
    "--quiet",
    "--disable-version-check",
    "--config",
    OPENGREP_RULES_DIR,
    root,
  ], { cwd: root, timeoutMs: 60_000 });
  const document = JSON.parse(result.stdout) as Partial<RawOpengrep>;
  return { results: document.results ?? [], errors: document.errors ?? [] };
}

interface Hit {
  file: string;
  line: number;
  ruleId: string;
  confidence: string;
}

/** Normalize raw results to root-relative POSIX paths and bare rule ids. */
function toHits(raw: RawOpengrep, root: string, knownIds: Set<string>): Hit[] {
  return raw.results.map((entry) => ({
    file: path
      .relative(root, path.resolve(root, entry.path))
      .split(path.sep)
      .join("/"),
    line: entry.start?.line ?? 0,
    ruleId: resolveRuleId(entry.check_id, knownIds),
    confidence: (entry.extra?.metadata?.confidence ?? "").toLowerCase(),
  }));
}

const hitKey = (hit: { file: string; line: number; ruleId: string }): string =>
  `${hit.file}:${hit.line}:${hit.ruleId}`;

/** The fixture files that hold the taint seeds (and nothing else). */
const isTaintFixture = (file: string): boolean =>
  /^python\/taint_[a-z0-9_]+\.py$/.test(file);

const TAINT_RULE_IDS = [
  "py-taint-sql",
  "py-taint-command",
  "py-taint-path",
  "py-taint-ssrf",
  "py-taint-template",
  "py-taint-redirect",
  "py-taint-deserialization",
  "py-taint-eval",
  "py-taint-xss",
  "py-taint-nosql",
  "py-taint-ldap",
];

describe.skipIf(!hasAll)("real external tools", () => {
  it("opengrep reports 0 rule errors, every expected hit on the vulnerable fixture and nothing medium+ on clean", async () => {
    const vulnerable = await runOpengrep(VULNERABLE);
    expect(vulnerable.errors).toEqual([]);
    const ruleSet = loadOpengrepRules(OPENGREP_RULES_DIR);
    expect(ruleSet.errors).toEqual([]);
    const knownIds = new Set(ruleSet.rules.map((rule) => rule.id));
    const hits = toHits(vulnerable, VULNERABLE, knownIds);
    const byKey = new Map(hits.map((hit) => [hitKey(hit), hit]));
    const expected = loadExpected().opengrep ?? [];
    expect(expected.length).toBeGreaterThanOrEqual(12);
    // Every expected entry is matched on file, line, rule id and confidence.
    const missing = expected.filter((hit) => !byKey.has(hitKey(hit)));
    expect(missing).toEqual([]);
    for (const hit of expected) {
      expect(byKey.get(hitKey(hit))?.confidence).toBe(hit.confidence.toLowerCase());
    }
    // Every rule that ships in rules/opengrep has at least one expected hit.
    const expectedIds = new Set(expected.map((hit) => hit.ruleId));
    expect([...knownIds].filter((id) => !expectedIds.has(id))).toEqual([]);

    const clean = await runOpengrep(CLEAN);
    expect(clean.errors).toEqual([]);
    const mediumPlus = clean.results.filter((entry) =>
      ["MEDIUM", "HIGH"].includes(
        (entry.extra?.metadata?.confidence ?? "").toUpperCase(),
      ),
    );
    expect(mediumPlus).toEqual([]);
  }, 120_000);

  it("taint rules report exactly the seeded flows and stay silent on clean", async () => {
    const ruleSet = loadOpengrepRules(OPENGREP_RULES_DIR);
    const knownIds = new Set(ruleSet.rules.map((rule) => rule.id));
    const taintRules = ruleSet.rules.filter((rule) => rule.id.includes("taint"));
    expect(taintRules.map((rule) => rule.id).sort()).toEqual([...TAINT_RULE_IDS].sort());
    for (const rule of taintRules) {
      expect(rule.languages).toEqual(["python"]);
      expect(rule.cwe).toMatch(/^CWE-\d+$/);
    }

    const root = path.join(VULNERABLE, "python");
    const vulnerable = await runOpengrep(root);
    expect(vulnerable.errors).toEqual([]);
    for (const entry of vulnerable.results) {
      if (!entry.check_id.includes("py-taint-")) continue;
      expect(entry.extra?.metadata?.cwe).toMatch(/^CWE-\d+$/);
      expect(["HIGH", "MEDIUM"]).toContain(entry.extra?.metadata?.confidence);
      expect(["ERROR", "WARNING"]).toContain(entry.extra?.severity);
      expect((entry.extra?.message ?? "").length).toBeGreaterThan(40);
    }

    // In the taint seed files the real results and EXPECTED.json agree in
    // both directions: no seeded flow is missed and nothing else is reported.
    const actual = toHits(vulnerable, root, knownIds)
      .map((hit) => ({ ...hit, file: `python/${hit.file}` }))
      .filter((hit) => isTaintFixture(hit.file));
    const expected = (loadExpected().opengrep ?? []).filter((hit) =>
      isTaintFixture(hit.file),
    );
    expect(actual.map(hitKey).sort()).toEqual(expected.map(hitKey).sort());

    // Every taint rule is seeded with at least one flow in each of the three
    // framework files (Flask, Django, FastAPI/Starlette).
    for (const file of ["python/taint_app.py", "python/taint_django.py", "python/taint_fastapi.py"]) {
      const ids = new Set(actual.filter((hit) => hit.file === file).map((hit) => hit.ruleId));
      for (const id of TAINT_RULE_IDS) {
        expect(ids.has(id), `${id} in ${file}`).toBe(true);
      }
    }

    // The clean counterparts read the same request data but are sanitized,
    // parameterized or constant: no taint rule may report anywhere under
    // clean/python, and no rule of any kind in the clean taint files.
    const cleanRoot = path.join(CLEAN, "python");
    const clean = await runOpengrep(cleanRoot);
    expect(clean.errors).toEqual([]);
    const cleanTaint = toHits(clean, cleanRoot, knownIds).filter(
      (hit) => hit.ruleId.includes("taint") || isTaintFixture(`python/${hit.file}`),
    );
    expect(cleanTaint).toEqual([]);
  }, 120_000);

  it("osv-scanner parses real vulnerabilities and lockfile paths", async () => {
    const result = await runOsvScanner({
      root: VULNERABLE,
      toolPath: osvScanner as string,
      version: "2.7.1",
      timeoutMs: 60_000,
    });
    expect(result.ok).toBe(true);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.reportedFiles.length).toBeGreaterThan(0);
    expect(result.warnings).toEqual([]);
  });

  it("gitleaks finds the planted secret and never stores it in clear text", async () => {
    const result = await runGitleaks({
      root: VULNERABLE,
      toolPath: gitleaks as string,
      version: "8.30.1",
      timeoutMs: 60_000,
    });
    expect(result.findings.length).toBeGreaterThan(0);
    for (const finding of result.findings) {
      expect(finding.evidence).not.toContain("BEGIN");
      expect(finding.provenance.engine).toBe("gitleaks");
    }
  });

  it("runs the three engines in parallel and merges cross-engine duplicates", async () => {
    const result = await scanProject({
      root: VULNERABLE,
      out: path.join(temp, "scan-out"),
      offline: false,
      formats: ["json"],
      pathEnv,
    });
    const statuses = new Map(
      result.coverage.engines.map((engine) => [engine.name, engine.status]),
    );
    expect(statuses.get("opengrep")).toBe("ok");
    expect(statuses.get("osv-scanner")).toBe("ok");
    expect(statuses.get("gitleaks")).toBe("ok");

    const merged = result.findings.filter(
      (finding) => (finding.provenance.engines?.length ?? 0) > 1,
    );
    expect(
      merged.some(
        (finding) =>
          finding.provenance.engines?.includes("gitleaks") &&
          finding.provenance.engines?.includes("builtin-secrets"),
      ),
    ).toBe(true);
    expect(
      merged.some(
        (finding) =>
          finding.provenance.engines?.includes("opengrep") &&
          finding.provenance.engines?.includes("builtin-rules"),
      ),
    ).toBe(true);

    // Parallel execution: the wall-clock total is below the sum of the
    // individual external-engine durations.
    const durations = result.coverage.engines
      .map((engine) => engine.durationMs)
      .filter((value): value is number => typeof value === "number");
    const sum = durations.reduce((total, value) => total + value, 0);
    expect(result.durationMs).toBeLessThan(sum);
  }, 60_000);
});

// ---------------------------------------------------------------------------
// `scan --history` with the real Gitleaks (only gitleaks is needed).

describe.skipIf(!gitleaks)("real gitleaks: git history scan", () => {
  it("reports a committed, deleted and re-committed-over secret once, stillPresent=false", async () => {
    const repo = newHistoryRepo(temp, "history-deleted");
    write(repo, "config.py", `x = 1\naws_key = "${FAKE_KEY_1}"\n`);
    const added = commitAll(repo, "add a key");
    fs.rmSync(path.join(repo, "config.py"));
    commitAll(repo, "remove the key");
    write(repo, "app.py", "print('again')\n");
    commitAll(repo, "commit again");
    const result = await scanProject({
      root: repo,
      out: path.join(temp, "history-deleted-out"),
      offline: true,
      formats: ["json", "md", "sarif"],
      engines: ["builtin", "gitleaks"],
      pathEnv,
      history: true,
    });
    expect(result.coverage.history?.status).toBe("ok");
    const history = result.findings.filter((finding) => finding.history);
    expect(history).toHaveLength(1);
    expect(history[0]?.file).toBe("config.py");
    expect(history[0]?.ruleId).toBe("gitleaks-aws-access-token");
    expect(history[0]?.history).toMatchObject({ commit: added, stillPresent: false, occurrences: 1 });
    const outputs = fs
      .readdirSync(result.runDir)
      .map((name) => fs.readFileSync(path.join(result.runDir, name), "utf8"))
      .join("\n");
    expect(outputs).not.toContain(FAKE_KEY_1);
    expect(outputs).not.toContain("Synthetic Author");
    expect(outputs).not.toContain("synthetic-author@example.invalid");
  }, 120_000);

  it("adds the history to a secret that is still there, without a second finding", async () => {
    const repo = newHistoryRepo(temp, "history-present");
    write(repo, "live.py", `k = "${FAKE_KEY_2}"\n`);
    const added = commitAll(repo, "add");
    write(repo, "app.py", "print(1)\n");
    commitAll(repo, "more");
    const result = await scanProject({
      root: repo,
      out: path.join(temp, "history-present-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "gitleaks"],
      pathEnv,
      history: true,
    });
    const onLive = result.findings.filter((finding) => finding.file === "live.py");
    expect(onLive).toHaveLength(1);
    expect(onLive[0]?.history).toMatchObject({ commit: added, stillPresent: true });
    expect(result.coverage.history?.annotated).toBe(1);
  }, 120_000);

  it("finds a secret whose commit a replace ref hides, and never fetches from an ext:: promisor", async () => {
    const replaced = makeReplacedRepository(temp, "history-replaced");
    const result = await scanProject({
      root: replaced.repo,
      out: path.join(temp, "history-replaced-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin"],
      pathEnv,
      history: true,
      untrusted: true,
    });
    expect(result.coverage.history?.status).toBe("ok");
    const found = result.findings.filter((finding) => finding.history?.commit === replaced.secretCommit);
    expect(found).toHaveLength(1);
    expect(found[0]?.file).toBe("a.py");

    const promisor = makeExtPromisorRepository(temp, "history-ext");
    await expect(
      scanProject({
        root: promisor.repo,
        out: path.join(temp, "history-ext-ref-out"),
        offline: true,
        formats: ["json"],
        engines: ["builtin", "gitleaks"],
        pathEnv,
        history: "evil",
      }),
    ).rejects.toThrow(/unknown git ref/);
    const all = await scanProject({
      root: promisor.repo,
      out: path.join(temp, "history-ext-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "gitleaks"],
      pathEnv,
      history: true,
    });
    expect(fs.existsSync(promisor.marker)).toBe(false);
    expect(all.coverage.history?.status).not.toBe("ok");
  }, 120_000);

  it("runs no program of a hostile repository and scans refs it hides", async () => {
    const hostile = makeHostileRepository(temp, "history-hostile");
    const result = await scanProject({
      root: hostile.repo,
      out: path.join(temp, "history-hostile-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "gitleaks"],
      pathEnv,
      history: true,
    });
    expect(fs.existsSync(hostile.marker)).toBe(false);
    expect(result.coverage.history?.status).toBe("ok");
    // The secret is only in a commit of `refs/hidden/side`, which the
    // repository's `uploadpack.hideRefs` hides from a plain clone.
    const hidden = result.findings.filter(
      (finding) => finding.history?.commit === hostile.hiddenCommit,
    );
    expect(hidden).toHaveLength(1);
    expect(hidden[0]?.file).toBe("side.py");
    expect(hidden[0]?.history?.stillPresent).toBe(false);

    // A range limits the scan: `main` does not contain that commit.
    const ranged = await scanProject({
      root: hostile.repo,
      out: path.join(temp, "history-hostile-range-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin"],
      pathEnv,
      history: "main",
    });
    expect(fs.existsSync(hostile.marker)).toBe(false);
    expect(ranged.findings.some((finding) => finding.history)).toBe(false);
    expect(ranged.coverage.history?.range).toBe("main");

    // Control: the configuration is live - plain git does run the program.
    spawnSync("git", ["log", "-p", "-1", "--textconv", "--", "a.py"], {
      cwd: hostile.repo,
      env: GIT_TEST_ENV,
      encoding: "utf8",
    });
    expect(fs.existsSync(hostile.marker)).toBe(true);
  }, 120_000);
});

describe.skipIf(!gitleaks)("real gitleaks: verify-fix", () => {
  it("re-runs gitleaks: still there, hidden by gitleaks:allow or a backdated .gitleaks.toml, moved, or gone", async () => {
    const root = path.join(temp, "verify-gitleaks");
    fs.mkdirSync(root, { recursive: true });
    fs.writeFileSync(path.join(root, "config.py"), `x = 1\naws_key = "${FAKE_KEY_1}"\n`);
    const result = await scanProject({ root, offline: true, engines: ["gitleaks"], noBaseline: true, pathEnv });
    const finding = result.findings.find((candidate) => candidate.provenance.engine === "gitleaks");
    expect(finding).toBeDefined();
    if (!finding) return;
    const check = async () => (await verifyFix(result.runId, finding.id, { root, pathEnv })).checks[0];
    expect(await check()).toMatchObject({ result: "still_vulnerable" });
    fs.writeFileSync(path.join(root, "config.py"), `x = 1\naws_key = "${FAKE_KEY_1}"  # gitleaks:allow\n`);
    expect((await check())?.result).not.toBe("not_detected");
    // Review H4: an allowlist with a backdated modification time.
    fs.writeFileSync(path.join(root, "config.py"), `x = 1\naws_key = "${FAKE_KEY_1}"\n`);
    fs.writeFileSync(path.join(root, ".gitleaks.toml"), '[allowlist]\npaths = ["config.py"]\n');
    const old = new Date("2020-01-01T00:00:00Z");
    fs.utimesSync(path.join(root, ".gitleaks.toml"), old, old);
    expect(await check()).toMatchObject({ result: "inconclusive", reason: "tool-config-changed" });
    fs.rmSync(path.join(root, ".gitleaks.toml"));
    // Moved under another name into .env.
    fs.writeFileSync(path.join(root, "config.py"), "import os\nx = 1\naws_key = os.environ['AWS_KEY']\n");
    fs.writeFileSync(path.join(root, ".env"), `AWS_KEY=${FAKE_KEY_1}\n`);
    expect(await check()).toMatchObject({ result: "still_vulnerable" });
    fs.rmSync(path.join(root, ".env"));
    const gone = await check();
    expect(gone).toMatchObject({ result: "not_detected", engine: "gitleaks" });
    expect(gone?.detail).toContain("rotate");
    const outputs = fs.readdirSync(result.runDir).map((name) => fs.readFileSync(path.join(result.runDir, name), "utf8")).join("\n");
    expect(outputs).not.toContain(FAKE_KEY_1);
  }, 120_000);
});

describe.skipIf(!opengrep)("real opengrep: verify-fix", () => {
  it("re-runs only the finding's rule over the project", async () => {
    // Outside the repository: Opengrep honours the enclosing repository's
    // .gitignore, which ignores the .tmp-test-* directories.
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-verify-opengrep-"));
    fs.writeFileSync(path.join(root, "app.py"), "def run(user_input):\n    return eval(user_input)\n");
    const result = await scanProject({ root, offline: true, engines: ["opengrep"], noBaseline: true, pathEnv });
    const finding = result.findings.find((candidate) => candidate.ruleId === "py-opengrep-eval");
    expect(finding).toBeDefined();
    if (!finding) return;
    expect((await verifyFix(result.runId, finding.id, { root, pathEnv })).checks[0]).toMatchObject({ result: "still_vulnerable" });
    fs.writeFileSync(path.join(root, "app.py"), "def run(user_input):\n    return int(user_input)\n");
    expect((await verifyFix(result.runId, finding.id, { root, pathEnv })).checks[0]).toMatchObject({ result: "not_detected", engine: "opengrep" });
    fs.mkdirSync(path.join(root, "lib"), { recursive: true });
    fs.writeFileSync(path.join(root, "lib", "other.py"), "def run(x):\n    return eval(x)\n");
    expect((await verifyFix(result.runId, finding.id, { root, pathEnv })).checks[0]).toMatchObject({ result: "still_vulnerable", reason: "moved-or-new" });
  }, 120_000);
});

// TruffleHog (AGPL-3.0) is never shipped or downloaded by code-audit: these
// tests run only where an operator installed it (k29 `.tools/bin`).
describe.skipIf(!trufflehog)("real trufflehog", () => {
  // Synthetic GitHub-style token, built at run time; never verified (the
  // engine runs with --no-verification).
  const token = ["ghp", "_", "Zq8Lk2Mv9Xw3Pn7Rt4Bc6Hd1Fs5Gj0Ky2Ue"].join("");

  it("finds a synthetic token with --no-verification, merges it with the built-in finding and never writes it", async () => {
    const root = path.join(temp, "trufflehog-fs");
    fs.mkdirSync(root, { recursive: true });
    fs.writeFileSync(path.join(root, "client.js"), `const token = "${token}";\n`);
    const direct = await runTrufflehog({ root: fs.realpathSync(root), toolPath: trufflehog as string, untrusted: true });
    expect(["ok", "partial"]).toContain(direct.status);
    expect(direct.findings.length).toBeGreaterThan(0);
    expect(direct.findings.every((finding) => finding.secretVerification === undefined)).toBe(true);
    const result = await scanProject({ root, offline: true, engines: ["builtin", "trufflehog"], pathEnv });
    const engine = result.coverage.engines.find((entry) => entry.name === "trufflehog");
    expect(["ok", "partial"]).toContain(engine?.status);
    const merged = result.findings.filter((finding) => finding.file === "client.js" && finding.category === "secrets");
    expect(merged).toHaveLength(1);
    expect(merged[0]?.provenance.engines).toEqual(expect.arrayContaining(["builtin-secrets", "trufflehog"]));
    const outputs = fs.readdirSync(result.runDir).map((name) => fs.readFileSync(path.join(result.runDir, name), "utf8")).join("\n");
    expect(outputs).not.toContain(token);
  }, 180_000);

  it("scans the git history in the isolated copy (with gitleaks when installed) and reports a deleted token once", async () => {
    const repo = newHistoryRepo(temp, "trufflehog-history");
    write(repo, "config/client.js", `const token = "${token}";\n`);
    commitAll(repo, "add");
    fs.rmSync(path.join(repo, "config/client.js"));
    write(repo, "README.md", "clean\n");
    commitAll(repo, "remove");
    const result = await scanProject({ root: repo, offline: true, engines: ["builtin", "trufflehog"], history: true, pathEnv });
    const engine = result.coverage.engines.find((entry) => entry.name === TRUFFLEHOG_HISTORY_ENGINE);
    expect(["ok", "partial"]).toContain(engine?.status);
    const history = result.findings.filter((finding) => finding.file === "config/client.js");
    expect(history).toHaveLength(1);
    const engines = [history[0]?.provenance.engine, ...(history[0]?.provenance.engines ?? [])];
    expect(engines).toContain(TRUFFLEHOG_HISTORY_ENGINE);
    expect(history[0]?.history?.stillPresent).toBe(false);
    const outputs = fs.readdirSync(result.runDir).map((name) => fs.readFileSync(path.join(result.runDir, name), "utf8")).join("\n");
    expect(outputs).not.toContain(token);
  }, 300_000);

  // Re-verification NEW-M2: the exclude file of --verify-secrets, given to the
  // real binary WITHOUT verification (no secret leaves the machine in tests).
  it("the --exclude-paths file keeps a project under a build/ parent scanned and excludes its own node_modules/", async () => {
    const root = path.join(temp, "build", "proj");
    fs.mkdirSync(path.join(root, "node_modules", "pkg"), { recursive: true });
    fs.writeFileSync(path.join(root, "client.js"), `const token = "${token}";\n`);
    fs.writeFileSync(path.join(root, "node_modules", "pkg", "index.js"), `const token = "${token}";\n`);
    const real = fs.realpathSync(root);
    const excludeFile = path.join(temp, "exclude-paths.txt");
    fs.writeFileSync(excludeFile, trufflehogExcludePatterns(real));
    const run = await runTool(
      trufflehog as string,
      ["filesystem", real, "--json", "--no-update", "--no-verification", `--exclude-paths=${excludeFile}`],
      { cwd: real, timeoutMs: 120_000 },
    );
    expect(run.exitCode).toBe(0);
    const files = run.stdout
      .split("\n")
      .filter((line) => line.startsWith("{"))
      .map((line) => (JSON.parse(line) as { SourceMetadata?: { Data?: { Filesystem?: { file?: string } } } }).SourceMetadata?.Data?.Filesystem?.file ?? "");
    expect(files.some((file) => file.endsWith("/build/proj/client.js") || file === "client.js")).toBe(true);
    expect(files.some((file) => file.includes("node_modules"))).toBe(false);
  }, 180_000);

  // Review LOW-4: TruffleHog alone (no gitleaks on PATH).
  const trufflehogOnlyPath = (): string => {
    const dir = path.join(temp, "trufflehog-only-bin");
    fs.mkdirSync(dir, { recursive: true });
    const link = path.join(dir, "trufflehog");
    if (!fs.existsSync(link)) fs.symlinkSync(trufflehog as string, link);
    return [dir, process.env.PATH ?? ""].join(path.delimiter);
  };

  it("--history=<sha>: TruffleHog scans from a commit id (--branch=<sha>) and finds a secret added before it", async () => {
    const repo = newHistoryRepo(temp, "trufflehog-sha");
    write(repo, "config/client.js", `const token = "${token}";\n`);
    commitAll(repo, "add");
    fs.rmSync(path.join(repo, "config/client.js"));
    write(repo, "README.md", "clean\n");
    const head = commitAll(repo, "remove");
    const result = await scanProject({
      root: repo, offline: true, engines: ["builtin", "trufflehog"], history: head, pathEnv: trufflehogOnlyPath(),
    });
    expect(result.coverage.engines.find((entry) => entry.name === TRUFFLEHOG_HISTORY_ENGINE)?.status).toBe("ok");
    const found = result.findings.filter((finding) => finding.file === "config/client.js");
    expect(found).toHaveLength(1);
    expect(found[0]?.provenance.engine).toBe(TRUFFLEHOG_HISTORY_ENGINE);
  }, 300_000);

  it("all refs: a secret only on another branch is found; one only under refs/pull/* makes the TruffleHog part partial", async () => {
    const repo = newHistoryRepo(temp, "trufflehog-refs");
    write(repo, "README.md", "main\n");
    const base = commitAll(repo, "main");
    spawnSync("git", ["checkout", "-q", "-b", "side"], { cwd: repo, env: GIT_TEST_ENV });
    write(repo, "side/client.js", `const token = "${token}";\n`);
    commitAll(repo, "side");
    spawnSync("git", ["checkout", "-q", "main"], { cwd: repo, env: GIT_TEST_ENV });
    const result = await scanProject({
      root: repo, offline: true, engines: ["builtin", "trufflehog"], history: true, pathEnv: trufflehogOnlyPath(),
    });
    expect(result.coverage.engines.find((entry) => entry.name === TRUFFLEHOG_HISTORY_ENGINE)?.status).toBe("ok");
    expect(result.findings.some((finding) => finding.file === "side/client.js")).toBe(true);
    // The same secret only under refs/pull/1/head.
    const pull = newHistoryRepo(temp, "trufflehog-pull");
    write(pull, "README.md", "main\n");
    commitAll(pull, "main");
    spawnSync("git", ["checkout", "-q", "-b", "pr"], { cwd: pull, env: GIT_TEST_ENV });
    write(pull, "pr/client.js", `const token = "${token}";\n`);
    const prCommit = commitAll(pull, "pr");
    spawnSync("git", ["checkout", "-q", "main"], { cwd: pull, env: GIT_TEST_ENV });
    spawnSync("git", ["update-ref", "refs/pull/1/head", prCommit], { cwd: pull, env: GIT_TEST_ENV });
    spawnSync("git", ["branch", "-q", "-D", "pr"], { cwd: pull, env: GIT_TEST_ENV });
    const partial = await scanProject({
      root: pull, offline: true, engines: ["builtin", "trufflehog"], history: true, pathEnv: trufflehogOnlyPath(),
    });
    const engine = partial.coverage.engines.find((entry) => entry.name === TRUFFLEHOG_HISTORY_ENGINE);
    expect(engine?.status).toBe("partial");
    expect(engine?.detail).toContain("refs/pull/*");
    expect(base).toMatch(/^[0-9a-f]{40}$/);
  }, 300_000);
});

describe.skipIf(!trivy)("real trivy: misconfigurations and licenses", () => {
  /** The IaC fixtures and a lockfile, copied so that only they are scanned. */
  function project(name: string): string {
    const root = path.join(temp, name);
    fs.cpSync(path.join(VULNERABLE, "iac"), path.join(root, "iac"), { recursive: true });
    fs.cpSync(path.join(VULNERABLE, "sca"), path.join(root, "sca"), { recursive: true });
    return fs.realpathSync(root);
  }

  it("runs offline and untrusted with the documented flags", async () => {
    const root = project("trivy-run");
    const version = spawnSync(trivy as string, ["--version"], { encoding: "utf8" }).stdout.split("\n")[0];
    const result = await runTrivy({ root, toolPath: trivy as string, version, offline: true, untrusted: true, timeoutMs: 300_000 });
    expect(result.warnings.filter((warning) => warning.startsWith("trivy exited"))).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.findings.length).toBeGreaterThan(0);
    for (const finding of result.findings) {
      expect(finding.ruleId.startsWith("trivy:")).toBe(true);
      expect(finding.provenance.engine).toBe("trivy");
      expect(fs.existsSync(path.join(root, finding.file))).toBe(true);
    }
    expect(result.findings.some((finding) => finding.ruleId === "trivy:KSV-0017")).toBe(true);
    // Terraform is left to the built-in rules without network.
    expect(result.findings.some((finding) => finding.file.endsWith(".tf"))).toBe(false);
  }, 330_000);

  it("merges Trivy results into the built-in IaC findings in a scan", async () => {
    const root = project("trivy-scan");
    const result = await scanProject({
      root,
      out: path.join(temp, "trivy-scan-out"),
      offline: true,
      formats: ["json"],
      engines: ["builtin", "trivy"],
      pathEnv,
    });
    const engine = result.coverage.engines.find((entry) => entry.name === "trivy");
    expect(engine?.status).toBe("ok");
    const privileged = result.findings.filter((finding) => finding.ruleId === "k8s-privileged-container");
    expect(privileged.some((finding) => finding.provenance.engines?.includes("trivy"))).toBe(true);
  }, 330_000);
});
