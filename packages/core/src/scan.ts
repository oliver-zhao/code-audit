import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { CoverageReport, CoverageEngine } from "./coverage.js";
import {
  ADJUSTMENT_DEV_DEPENDENCY,
  ADJUSTMENT_OPTIONAL_DEPENDENCY,
  ADJUSTMENT_PATH_CONTEXT_PREFIX,
  ADJUSTMENT_COMMENT_CONTEXT,
  ADJUSTMENT_PLACEHOLDER,
  MAX_IDENTICAL_FILE_BYTES,
  SECRET_VALUE_ADJUSTMENTS,
  markIdenticalFiles,
  PATH_CONTEXTS,
  assignFindingIds,
  assignHotspotIds,
  createFinding,
  lowerConfidence,
  restoreConfidence,
  dedupeFindings,
  disambiguateFingerprints,
  sortFindings,
  type Confidence,
  type Finding,
  type FindingFix,
  type Severity,
} from "./finding.js";
import { scanBinaryRules } from "./binaryRules.js";
import { inventory, MAX_TEXT_FILE_BYTES, type InventoryResult } from "./inventory.js";
import { suggestFix } from "./fix.js";
import {
  buildLineSnapshot,
  LINE_SNAPSHOT_FILE,
  recordsDigest,
  secretValueKey,
  sha256Hex,
  toolConfigHashes,
} from "./lineSnapshot.js";
import { secretHash } from "./external/gitleaks.js";
import { printable, readFileNoFollow } from "./safeFs.js";
import { extractSurface, loadSurfaceRules, SURFACE_FILE, type SurfaceDocument } from "./surface.js";
import { entryCoverageReport, surfaceCoverageOfDocument } from "./surfaceLedger.js";
import { SOURCE_LIKE_LANGUAGES, type Language } from "./language.js";
import { defaultRulesDir, TOOL_NAME, TOOL_VERSION } from "./meta.js";
import { validateAuditRoot } from "./pathJail.js";
import {
  applyPathContext,
  countPathContexts,
  type PathContextFile,
} from "./pathContext.js";
import {
  buildReportContext,
  countAdjustments,
  findingsJsonRun,
  renderFindingsJson,
  renderMarkdown,
  renderSarif,
  singleLineText,
  summarizeRun,
  summaryCountFields,
  type FindingSummary,
  type ReportLang,
  type RepositoryControls,
} from "./report.js";
import { renderHtml } from "./reportHtml.js";
import {
  loadRules,
  scanRules,
  redactionsForFile,
  type LoadedRule,
  type RuleHit,
  type RuleScanResult,
  type RuleSet,
} from "./rules.js";
import { isCredentialFinding, redactText, scrubValues, splitLines } from "./redact.js";
import {
  prepareRunOutput,
  registerRunIndex,
  ruleSetHash,
  writeLatestCopies,
  writeRunFile,
  writeRunState,
  assertRunFilesFit,
} from "./runstore.js";
import { MAVEN_DIRECT_ONLY } from "./pom.js";
import { collectDependencies, runSca, manifestLockfileIssues, type HttpClient, type ScaResult } from "./sca.js";
import { markKnownMalicious, runTyposquat } from "./typosquat.js";
import { scanSecrets } from "./secrets.js";
import {
  BASELINE_FILE_NAME,
  loadIgnoreFile,
  matchIgnoreEntry,
  resolveIgnoreFile,
  type IgnoreEntry,
} from "./ignore.js";
import {
  buildBaseline,
  compareBaseline,
  readBaseline,
  serializeBaseline,
  type BaselineComparison,
  type BaselineDocument,
  type BaselineEntry,
} from "./baseline.js";
import {
  gitWorkTreeRoot,
  listChangedFiles,
  listChangedLines,
  repositoryBoundary,
  type FileLineChanges,
} from "./git.js";
import {
  HISTORY_ENGINE,
  sweepStaleTempEntries,
  withHistoryNote,
  crossEngineDedupe,
  mergeImportedInto,
  defaultOpengrepRulesDir,
  findTool,
  historyMaxCommits,
  mergeScaFindings,
  parseHistoryOption,
  prepareHistoryTarget,
  runGitleaks,
  runGitleaksHistory,
  runTrufflehog,
  mergeSecretsByValue,
  maskTokenRuns,
  holdsSecretWindow,
  secretPieces,
  verifySecretsRefusal,
  isHistoryEngine,
  TRUFFLEHOG_HISTORY_ENGINE,
  type ValuedFinding,
  runOsvScanner,
  runSemgrep,
  runTrivy,
  parseTrivyVersion,
  mergeTrivyIntoBuiltin,
  terraformResourceAt,
  filesWithTrivyIgnore,
  selectSastTool,
  type ExternalLicenseRecord,
  type HistoryCandidate,
  type HistoryScanResult,
  type HistoryTarget,
  type ToolInfo,
} from "./external/index.js";

import { SarifImportError, importSarifFiles, importedToken } from "./sarifImport.js";
import { classifyPath, isHeuristicSecretFinding } from "./pathContext.js";
import { analyzeDependencies, externalLicenseInputs, loadLicensePolicy, type DependencyAnalysis } from "./dependencies.js";
import { LICENSE_ENGINE, type LicenseInput } from "./licenses.js";
import { SBOM_FORMATS, type SbomFormat } from "./sbom.js";
import {
  DEFAULT_VEX_MAX_AGE_DAYS,
  applyVex,
  loadVexFiles,
  repositoryVexFiles,
  type VexSource,
} from "./vex.js";
import type { RedactRange } from "./redact.js";

export { defaultRulesDir, TOOL_NAME, TOOL_VERSION };
export type { RepositoryControls };

export type ReportFormat = "md" | "json" | "sarif" | "html";
/** Every report format; all of them are written when none is named. */
export const ALL_FORMATS: ReportFormat[] = ["md", "json", "sarif", "html"];

/** The steps of a scan, in order, as `onProgress` reports them. */
export const SCAN_PHASES = ["inventory", "rules", "secrets", "external", "dependencies", "report"] as const;
export type ScanPhase = (typeof SCAN_PHASES)[number];
export interface ScanProgress {
  phase: ScanPhase;
  /** 1-based position of the phase in `SCAN_PHASES`. */
  step: number;
  steps: number;
  /** A count for the phase, when there is one (files, tools). */
  count?: number;
  /**
   * How many of `count` are done, for the steps that go file by file. Such a
   * step is reported again as it advances (a few times a second at most).
   */
  done?: number;
}

export type EngineName =
  | "builtin"
  | "opengrep"
  | "semgrep"
  | "osv-scanner"
  | "gitleaks"
  | "trivy"
  | "trufflehog";

export const ALL_ENGINES: EngineName[] = [
  "builtin",
  "opengrep",
  "semgrep",
  "osv-scanner",
  "gitleaks",
  "trivy",
  "trufflehog",
];

export interface ScanOptions {
  root: string;
  /**
   * Called when a step of the scan starts (a step that does not run is not
   * reported). For display only: what it throws is ignored.
   */
  onProgress?: (progress: ScanProgress) => void;
  profile?: "quick" | "standard";
  formats?: ReportFormat[];
  out?: string;
  offline?: boolean;
  failOn?: Severity;
  minConfidence?: Confidence;
  lang?: ReportLang;
  rulesDir?: string;
  /** Opengrep/Semgrep rules directory; defaults to rules/opengrep. */
  opengrepRulesDir?: string;
  /** Explicit engine list; defaults to every engine. */
  engines?: EngineName[];
  /** Override PATH used to discover external tools (testing). */
  pathEnv?: string;
  http?: HttpClient;
  now?: () => Date;
  /** Pre-allocated run id, used by the MCP server to answer before scanning. */
  runId?: string;
  /** Path to a `.code-audit-ignore` file; defaults to `<root>/.code-audit-ignore`. */
  ignoreFile?: string;
  /** Disable the ignore file entirely (audits that must see everything). */
  noIgnoreFile?: boolean;
  /**
   * Do not honour inline `code-audit:ignore` comments. The comments come from
   * the audited repository; an audit that must see everything sets this.
   */
  noInlineIgnore?: boolean;
  /** Path to a baseline file; defaults to `<root>/.code-audit-baseline.json`. */
  baseline?: string;
  /** Disable the automatic baseline file. */
  noBaseline?: boolean;
  /** Treat existing (baseline) findings as failing too. */
  failOnExisting?: boolean;
  /** Only report findings in files changed since this git ref. */
  since?: string;
  /**
   * With `since`: keep only findings whose line range touches a line that is
   * new or changed since the ref (Myers line diff). Dependency and secret
   * findings are kept per file. Requires `since`.
   */
  diffLines?: boolean;
  /** Write the baseline to this path instead of the default location. */
  baselineOutput?: string;
  /** Copy the produced report files to `<out>/latest/` after a successful write. */
  latestLink?: boolean;
  /**
   * Do not lower the confidence of findings in test, docs, example, vendored
   * and generated files. The path context is still recorded on each finding.
   */
  includeTests?: boolean;
  /** Do not lower the confidence of advisories in dev-only dependencies. */
  includeDev?: boolean;
  /**
   * Report secrets whose value looks like a placeholder (`changeme`,
   * `AKIA...EXAMPLE`) at the detector's normal confidence.
   */
  includePlaceholders?: boolean;
  /**
   * Audit of a repository that is not trusted. Turns off everything the
   * audited repository could use to lower what counts toward the exit code:
   * implies `noIgnoreFile`, `noBaseline`, `noInlineIgnore`, `includeTests`,
   * `includeDev` and `includePlaceholders`, scans default-excluded directories
   * (all but `.git`) and the tool's own adapter files.
   */
  untrusted?: boolean;
  /**
   * Also scan the git history for secrets with Gitleaks (`--history`): true
   * for every commit reachable from any ref, or a revision range `<ref>`,
   * `<ref>..<ref>` or `<ref>...<ref>`. Needs gitleaks; skipped without it.
   */
  history?: boolean | string;
  /** Time limit of the history scan in milliseconds (testing). */
  historyTimeoutMs?: number;
  /**
   * Let TruffleHog verify the secrets it finds with their providers
   * (`--verify-secrets`, CLI only). This sends the secrets over the network
   * to third parties; refused with `offline`, `untrusted` and `mcp`.
   * Without it TruffleHog runs with `--no-verification`.
   */
  verifySecrets?: boolean;
  /** The scan was started over MCP: `verifySecrets` is refused. */
  mcp?: boolean;
  /**
   * Findings and hotspots produced by a caller-specific check over the
   * inventory (the skill-package capability check). They are merged with the
   * built-in rule results and go through the same dedupe, path context,
   * suppression and reporting. Called only when the builtin engine runs.
   */
  extraFindings?: (inventory: InventoryResult, existing: readonly Finding[]) => Finding[];
  /**
   * Adjust the loaded rule set before matching (skill mode widens the
   * instruction-file rules to every Markdown file of a package).
   */
  transformRules?: (ruleSet: RuleSet) => RuleSet;
  /**
   * SARIF 2.1.0 files written by other scanners whose results are imported
   * into the run (`scan --import`, `code-audit import`). They are read and
   * checked before anything is written; see `sarifImport.ts`.
   */
  imports?: string[];
  /** Engine name for every imported file instead of the SARIF tool name. */
  importToolName?: string;
  /** Every imported file must be inside the root when it is read (MCP). */
  importsInsideRoot?: boolean;
  /** Bytes of all imported SARIF files together (CLI `--max-sarif-mib`). */
  importMaxTotalBytes?: number;
  /**
   * Write a software bill of materials of the parsed dependencies into the
   * run directory (`sbom.cdx.json` / `sbom.spdx.json`); see sbom.ts.
   */
  sbom?: SbomFormat;
  /**
   * License policy file (`--license-policy`). Without it the audited
   * repository's `.code-audit-license.yml` is used (never with `untrusted`).
   */
  licensePolicy?: string;
  /** Read license metadata of installed dependencies (`--license-from-installed`). */
  licenseFromInstalled?: boolean;
  /** License policy findings count toward the exit code (`--fail-on-license`). */
  failOnLicense?: boolean;
  /** License statements of other engines (Trivy), see `LicenseInput`. */
  licenseInputs?: LicenseInput[];
  /**
   * Keep lockfiles in test, example and docs paths in the SBOM and the
   * license policy (`--sbom-include-tests`; implied by `untrusted`).
   */
  sbomIncludeTests?: boolean;
  /**
   * VEX documents (OpenVEX v0.2.0 or CycloneDX VEX) named by whoever runs
   * the scan (`--vex`, repeatable). A relative path is taken from the root.
   * With `untrusted` only a file outside the audited repository is applied.
   */
  vex?: string[];
  /** Do not read `vex.json` and `.vex/*.json` of the audited repository. */
  noRepoVex?: boolean;
  /**
   * Every `vex` file must be inside the root when the scan reads it (MCP):
   * it is then read through the path jail, never through a link.
   */
  vexInsideRoot?: boolean;
  /** Statements older than this many days are named in a warning (0: never). */
  vexMaxAgeDays?: number;
  /**
   * Also run Trivy's Terraform misconfiguration scanner (`--trivy-terraform`).
   * Off by default: it downloads remote modules named in the scanned files.
   * Refused with `offline` and `untrusted`.
   */
  trivyTerraform?: boolean;
  /**
   * Typosquatting check (`dep-typosquat`): also compare the transitive
   * dependencies of lockfiles, not only the direct ones
   * (`--typosquat-transitive`).
   */
  typosquatTransitive?: boolean;
  /** Popular-packages list of the typosquatting check (testing); defaults to the bundled one. */
  popularPackagesFile?: string;
}

/** True when `file` is `root` or lies below it (both absolute). */
function isInsideRoot(root: string, file: string): boolean {
  let real = file;
  try {
    real = fs.realpathSync(file);
  } catch {
    real = path.resolve(file);
  }
  const relative = path.relative(root, real);
  return relative === "" || (!(relative === ".." || relative.startsWith("../") || relative.startsWith("..\\")) && !path.isAbsolute(relative));
}

/** Real path with the file system's own spelling (case), or the resolved path. */
function canonicalPath(file: string): string {
  try {
    return fs.realpathSync.native(file);
  } catch {
    // A missing file: canonicalise the nearest existing parent.
    const parent = path.dirname(path.resolve(file));
    if (parent === path.resolve(file)) return path.resolve(file);
    return path.join(canonicalPath(parent), path.basename(file));
  }
}

/** True when `file` is `tree` or lies below it, compared canonically. */
function isInsideTree(tree: string, file: string, caseInsensitive: boolean): boolean {
  const fold = (value: string): string => {
    const normalized = value.normalize("NFC");
    return caseInsensitive ? normalized.toLowerCase() : normalized;
  };
  const relative = path.relative(fold(canonicalPath(tree)), fold(canonicalPath(file)));
  return relative === "" || (!(relative === ".." || relative.startsWith("../") || relative.startsWith("..\\")) && !path.isAbsolute(relative));
}

/**
 * Whether the file system that holds `dir` ignores letter case: the same
 * path with its case swapped names the same file. Decided by looking, not by
 * platform; when it cannot be decided (no letter in the path) the answer is
 * "insensitive", which only ever refuses more operator files.
 */
function isCaseInsensitiveFileSystem(dir: string): boolean {
  let real: string;
  try {
    real = fs.realpathSync.native(dir);
  } catch {
    return true;
  }
  const swapped = [...real]
    .map((char) => (char === char.toLowerCase() ? char.toUpperCase() : char.toLowerCase()))
    .join("");
  if (swapped === real) return true;
  try {
    const a = fs.statSync(real);
    const b = fs.statSync(swapped);
    return a.dev === b.dev && a.ino === b.ino;
  } catch {
    return false;
  }
}

/**
 * Configuration files of the external engines. Each engine reads its own from
 * the directory it scans, so the audited repository can narrow what that
 * engine reports; the scan says so when one is present.
 */
const EXTERNAL_CONTROL_FILES: ReadonlyArray<{
  engines: EngineName[];
  files: string[];
  /** The engine is told not to read the files with `--untrusted`. */
  notReadUntrusted?: boolean;
}> = [
  { engines: ["gitleaks"], files: [".gitleaks.toml", ".gitleaksignore"] },
  { engines: ["opengrep", "semgrep"], files: [".semgrepignore"] },
  { engines: ["osv-scanner"], files: ["osv-scanner.toml"] },
  { engines: ["trivy"], files: ["trivy.yaml", ".trivyignore"], notReadUntrusted: true },
];

export interface ScanResult {
  runId: string;
  runDir: string;
  findings: Finding[];
  hotspots: Finding[];
  coverage: CoverageReport;
  warnings: string[];
  run: Record<string, unknown>;
  /**
   * The counting model applied with the policy recorded in `run.args`; the
   * same object as `run.summary` and `run.summary` in findings.json.
   */
  summary: FindingSummary;
  durationMs: number;
  /**
   * License results of external engines (Trivy), one record per package or
   * license file. In memory only: not written to the run, no policy applied.
   */
  externalLicenses: ExternalLicenseRecord[];
}

/** Added to the remediation of every finding of a rule that matches a credential (`redactEvidence`). */
export const CODE_SECRET_ROTATE =
  "Remove the credential from the code and rotate it: deleting it is not enough, because it stays in the git history and in every copy of the code.";

export function makeRunId(date: Date): string {
  const stamp = date
    .toISOString()
    .replace(/[-:]/g, "")
    .replace(/\.\d{3}Z$/, "Z");
  return `${stamp}-${crypto.randomBytes(4).toString("hex")}`;
}

function categoryFor(rule: LoadedRule, language: Language): "sast" | "config" {
  return SOURCE_LIKE_LANGUAGES.includes(language) ? "sast" : "config";
}

function buildCoverage(
  inv: InventoryResult,
  ruleSet: RuleSet,
  ruleScannedFiles: number,
  secretScannedFiles: number,
  engines: CoverageEngine[],
  warnings: string[],
  suppressed: CoverageReport["suppressed"],
  scope?: {
    outOfScope: number;
    sinceRef?: string;
    changedFileCount: number;
    diffLines?: { filtered: number; wholeFiles: number };
  },
  pathContextLowering = true,
): CoverageReport {
  const pathContextFiles = Object.fromEntries(
    PATH_CONTEXTS.map((context) => [context, 0]),
  ) as NonNullable<CoverageReport["pathContext"]>["files"];
  for (const file of inv.files) {
    if (file.pathContext) pathContextFiles[file.pathContext] += 1;
  }
  const scannedFiles = inv.files.map((file) => {
    const fileEngines: string[] = [];
    if (file.isLockfile) fileEngines.push("sca");
    if (file.scannable) {
      fileEngines.push("builtin-secrets");
      if (file.language !== "unknown") fileEngines.push("builtin-rules");
    } else if (file.isLockfile) {
      // Generated lockfile: high-confidence secret detectors only, no rules.
      fileEngines.push("builtin-secrets:high-confidence");
    }
    return {
      path: file.relPath,
      language: file.language,
      loc: file.loc,
      engines: fileEngines,
      ...(file.pathContext ? { pathContext: file.pathContext } : {}),
    };
  });

  return {
    root: inv.root,
    stats: inv.stats,
    languages: inv.languages,
    scannedFiles,
    skipped: inv.skipped.map((entry) => ({
      path: entry.relPath,
      reason: entry.reason,
    })),
    manifests: inv.manifests,
    engines,
    rulesCount: ruleSet.rules.length,
    warnings,
    suppressed,
    pathContext: { lowering: pathContextLowering, files: pathContextFiles },
    ...(inv.binaryListIncomplete.length > 0 ? { binaryListIncomplete: inv.binaryListIncomplete } : {}),
    ...(scope
      ? {
          scope: {
            since: scope.sinceRef ?? null,
            changedFiles: scope.changedFileCount,
            outOfScope: scope.outOfScope,
            ...(scope.diffLines
              ? {
                  diffLines: true,
                  diffLinesFiltered: scope.diffLines.filtered,
                  diffLinesWholeFiles: scope.diffLines.wholeFiles,
                }
              : {}),
          },
        }
      : {}),
  };
}

function emptyRuleScan(): RuleScanResult {
  return {
    hits: [],
    suppressedHits: [],
    suppressed: [],
    warnings: [],
    scannedFiles: 0,
    redactions: new Map(),
  };
}

function emptySecretScan(): { findings: Finding[]; warnings: string[]; scannedFiles: number } {
  return { findings: [], warnings: [], scannedFiles: 0 };
}

function emptySca(): ScaResult {
  return {
    findings: [],
    warnings: [],
    packages: [],
    queriedPackages: 0,
    vulnIds: [],
    unresolvedManifests: [],
    degraded: false,
  };
}

function resolveEngines(options: ScanOptions): Set<EngineName> {
  if (options.engines) return new Set(options.engines);
  if (options.profile === "quick") return new Set<EngineName>(["builtin"]);
  return new Set(ALL_ENGINES);
}

interface ExternalToolRecord {
  name: string;
  path: string;
  version?: string;
}

/**
 * Evidence from an external engine is text of the audited repository like any
 * other: it goes through the shared line redaction. On a line where a
 * `redactEvidence` rule matched, or for a credential finding, every string
 * literal is masked (the column ranges of the built-in match cannot be mapped
 * onto the external tool's snippet).
 */
function redactExternalEvidence(finding: Finding, ruleScan: RuleScanResult): Finding {
  const lines = ruleScan.redactions.get(finding.file);
  let onRedactedLine = false;
  if (lines) {
    for (let line = finding.startLine; line <= finding.endLine; line += 1) {
      if (lines.has(line)) onRedactedLine = true;
      if (line - finding.startLine > 50) break;
    }
  }
  const evidence = redactText(finding.evidence, {
    file: finding.file,
    maskAllStrings: onRedactedLine || isCredentialFinding(finding),
  });
  return evidence === finding.evidence ? finding : { ...finding, evidence };
}

/** `0.67.2` from the first line of `trivy --version` (`Version: 0.67.2`). */
function trivyVersionText(probe: string | undefined): string | undefined {
  const parsed = parseTrivyVersion(probe);
  return parsed ? `${parsed.major}.${parsed.minor}.${parsed.patch}` : probe;
}

/** True when the first 8 KiB of a file hold a NUL byte (an executable, an archive, an image). */
function startsBinary(absolute: string): boolean {
  let fd: number | undefined;
  try {
    fd = fs.openSync(absolute, "r");
    const buffer = Buffer.alloc(8192);
    const read = fs.readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, read).includes(0);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/**
 * The version number in a tool's `--version` text (`trufflehog 3.100.1`,
 * `osv-scanner version: 2.7.1`), for engine details; the text itself when
 * it has none.
 */
function toolVersionText(probe: string | undefined): string | undefined {
  if (probe === undefined) return undefined;
  const match = /(?:^|[^\d.])v?(\d{1,4}\.\d{1,4}\.\d{1,6}(?:-[0-9A-Za-z.]{1,40})?)/.exec(probe);
  return match ? match[1] : probe;
}

/**
 * True for a file (relative, POSIX) that the scan does not cover: below a
 * directory the inventory skipped as default-excluded (none with
 * --untrusted but `.git`), below any `.audit/` or `.git/` directory, inside
 * the run output, or recognised as code-audit output.
 */
function trivyScopeFilter(
  inv: InventoryResult,
  root: string,
  outputDirs: readonly string[],
): (file: string) => boolean {
  const excluded = new Set(
    inv.skipped
      .filter((entry) => entry.reason === "default-excluded directory")
      .map((entry) => entry.relPath.replace(/\/+$/, "")),
  );
  const outputs = outputDirs
    .map((dir) => path.relative(root, dir).split(path.sep).join("/"))
    .filter((rel) => rel !== "" && rel !== ".." && !rel.startsWith("../") && !path.isAbsolute(rel));
  const toolOutput = new Set(inv.toolOutput.map((file) => file.relPath));
  return (file) => {
    if (toolOutput.has(file)) return true;
    if (outputs.some((dir) => file === dir || file.startsWith(`${dir}/`))) return true;
    const parts = file.split("/");
    let prefix = "";
    for (let index = 0; index < parts.length - 1; index += 1) {
      const part = parts[index] as string;
      if (part === ".audit" || part === ".git") return true;
      prefix = prefix ? `${prefix}/${part}` : part;
      if (excluded.has(prefix)) return true;
    }
    return false;
  };
}

export async function scanProject(options: ScanOptions): Promise<ScanResult> {
  const reportProgress = (phase: ScanPhase, count?: number, done?: number): void => {
    if (!options.onProgress) return;
    try {
      options.onProgress({
        phase,
        step: SCAN_PHASES.indexOf(phase) + 1,
        steps: SCAN_PHASES.length,
        ...(count !== undefined ? { count } : {}),
        ...(done !== undefined ? { done } : {}),
      });
    } catch {
      // Display only.
    }
  };
  // Progress inside a step: at most one report every 100 ms.
  let lastProgressMs = 0;
  const fileProgress = (phase: ScanPhase) =>
    options.onProgress
      ? (position: number, total: number): void => {
          const now = Date.now();
          if (now - lastProgressMs < 100) return;
          lastProgressMs = now;
          reportProgress(phase, total, position - 1);
        }
      : undefined;
  const withFileProgress = (phase: ScanPhase): { onFile?: (position: number, total: number) => void } => {
    const onFile = fileProgress(phase);
    return onFile ? { onFile } : {};
  };
  const started = (options.now ?? (() => new Date()))();
  const startedMs = Date.now();
  const validated = validateAuditRoot(options.root);
  if (options.diffLines === true && !options.since) {
    throw new Error("--diff-lines requires --since <git-ref>");
  }
  const formats = options.formats ?? ALL_FORMATS;
  const profile = options.profile ?? "standard";
  const lang = options.lang ?? "en";
  // `quick`: built-in engines only and no network, so a scan finishes in
  // seconds (pre-commit hooks, editor saves). An explicit engine list still
  // wins; `standard` runs every installed engine and queries OSV.dev.
  const offline = options.offline === true || profile === "quick";
  const failOn = options.failOn ?? "high";
  const minConfidence = options.minConfidence ?? "medium";
  const loadedRules = loadRules(options.rulesDir ?? defaultRulesDir());
  const ruleSet = options.transformRules ? options.transformRules(loadedRules) : loadedRules;
  const selected = resolveEngines(options);
  // `--untrusted`: nothing the audited repository contains may lower the result.
  const untrusted = options.untrusted === true;
  // `--verify-secrets` sends secrets to third parties: never offline, never
  // for an untrusted repository, never over MCP.
  const verifySecrets = options.verifySecrets === true;
  if (verifySecrets) {
    const refusal = verifySecretsRefusal({ offline, untrusted, mcp: options.mcp === true });
    if (refusal) throw new Error(refusal);
  }
  if (options.trivyTerraform === true && (offline || untrusted)) {
    throw new Error(
      "--trivy-terraform cannot be combined with --offline, --profile quick or --untrusted: Trivy's Terraform scanner downloads remote modules",
    );
  }
  // An ignore file named explicitly (`--ignore-file`) by whoever runs the scan
  // still applies under `--untrusted` when it lies OUTSIDE the audited
  // repository (a CI maintainer's file, e.g. taken from the base commit of a
  // pull request). One inside the audit root, or inside the git work tree
  // that contains the root (a monorepo checkout scanned in a subdirectory),
  // belongs to the repository and is not read. Symbolic links are resolved.
  const explicitIgnoreFile =
    options.noIgnoreFile !== true && typeof options.ignoreFile === "string" && options.ignoreFile !== ""
      ? options.ignoreFile
      : undefined;
  const explicitBaseline =
    options.noBaseline !== true && typeof options.baseline === "string" && options.baseline !== ""
      ? options.baseline
      : undefined;
  const explicitVex = (options.vex ?? []).filter((file) => typeof file === "string" && file !== "");
  const operatorFilesGiven =
    explicitIgnoreFile !== undefined || explicitBaseline !== undefined || explicitVex.length > 0;
  const operatorFileNotes: string[] = [];
  const explicitLicensePolicy =
    typeof options.licensePolicy === "string" && options.licensePolicy !== ""
      ? options.licensePolicy
      : undefined;
  // The repository boundary is needed for every operator file named under
  // `--untrusted` (`--license-policy` too).
  const boundaryNeeded = untrusted && (operatorFilesGiven || explicitLicensePolicy !== undefined);
  const workTree = boundaryNeeded
    ? await gitWorkTreeRoot(validated.root, { pathEnv: options.pathEnv })
    : undefined;
  // A `.git` FILE (a gitfile) marks a linked worktree or a submodule. It is
  // read as text and checked (`readGitFile`); the directory that holds a
  // valid one is a work-tree top, and so is every such directory above it up
  // to the first `.git` directory. A gitfile that points anywhere else (at
  // another repository, at nothing) makes the boundary unknowable: operator
  // files are refused, as they were for every gitfile before 0.7.2.
  const boundary = boundaryNeeded ? repositoryBoundary(validated.root) : undefined;
  const workTreeTops = boundary?.tops ?? [];
  const gitFileAt = boundary?.refused?.gitFile;
  if (boundary?.refused !== undefined && operatorFilesGiven) {
    operatorFileNotes.push(
      `--ignore-file, --baseline and --vex are not applied with --untrusted: ${boundary.refused.gitFile} is a file (a gitfile) and ${boundary.refused.reason}, so the boundary of the audited repository cannot be determined`,
    );
  }
  // Paths are compared in canonical form (real path with the file system's
  // spelling); on a case-insensitive file system also without case.
  const caseInsensitive = boundaryNeeded ? isCaseInsensitiveFileSystem(validated.root) : false;
  const outsideRepository = (file: string): boolean =>
    gitFileAt === undefined &&
    path.isAbsolute(file) &&
    !isInsideTree(validated.root, file, caseInsensitive) &&
    (workTree === undefined || !isInsideTree(workTree, file, caseInsensitive)) &&
    workTreeTops.every((top) => !isInsideTree(top, file, caseInsensitive));
  const operatorIgnoreFile =
    untrusted && explicitIgnoreFile !== undefined && outsideRepository(explicitIgnoreFile);
  const refusedIgnoreFile = untrusted && explicitIgnoreFile !== undefined && !operatorIgnoreFile;
  const noIgnoreFile = options.noIgnoreFile === true || (untrusted && !operatorIgnoreFile);
  // The same for a baseline named explicitly (`--baseline`): applied under
  // `--untrusted` only when it is an absolute path outside the repository.
  const operatorBaseline =
    untrusted && explicitBaseline !== undefined && outsideRepository(explicitBaseline);
  const refusedBaseline = untrusted && explicitBaseline !== undefined && !operatorBaseline;
  const noBaseline = options.noBaseline === true || (untrusted && !operatorBaseline);
  // A file named explicitly that will be used must exist and be readable: it
  // is never reported as applied when nothing was loaded. (A baseline named
  // without --untrusted keeps its own error from readBaseline.)
  const assertReadable = (file: string, flag: string): void => {
    try {
      if (!fs.statSync(file).isFile()) throw new Error("not a file");
      fs.accessSync(file, fs.constants.R_OK);
    } catch {
      throw new Error(`${flag} file not found or not readable: ${file}`);
    }
  };
  if (explicitIgnoreFile !== undefined && (!untrusted || operatorIgnoreFile)) {
    const candidate = path.isAbsolute(explicitIgnoreFile)
      ? path.resolve(explicitIgnoreFile)
      : path.resolve(validated.root, explicitIgnoreFile);
    assertReadable(candidate, "--ignore-file");
  }
  if (operatorBaseline && explicitBaseline !== undefined) {
    assertReadable(path.resolve(explicitBaseline), "--baseline");
  }
  // A file the operator named by an absolute path outside the audited root
  // may be a symbolic link and is followed; a file of the repository (its
  // own default file, or a path inside the root) is never read through one.
  // Where the name itself is: the directory resolved, the last component as
  // it is written (a link there is what the question is about).
  const operatorNamed = (file: string | undefined, resolved: string): boolean => {
    if (file === undefined || !path.isAbsolute(file)) return false;
    let dir = path.dirname(resolved);
    try {
      dir = fs.realpathSync(dir);
    } catch {
      // judged as written
    }
    const relative = path.relative(validated.root, path.join(dir, path.basename(resolved)));
    return relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative);
  };
  // The ignore file and the baseline are read and checked here, before any
  // engine runs: a file that cannot be used ends the scan at once, not after
  // minutes of work.
  {
    const early = resolveIgnoreFile({ root: validated.root, ignoreFile: options.ignoreFile, noIgnoreFile });
    if (early !== undefined) loadIgnoreFile(early, { operatorNamed: operatorNamed(explicitIgnoreFile, early) });
    if (!noBaseline) {
      const explicit = options.baseline
        ? path.isAbsolute(options.baseline)
          ? path.resolve(options.baseline)
          : path.resolve(validated.root, options.baseline)
        : undefined;
      const defaultPath = path.join(validated.root, BASELINE_FILE_NAME);
      const resolved = explicit ?? (fs.lstatSync(defaultPath, { throwIfNoEntry: false }) ? defaultPath : undefined);
      if (resolved !== undefined) readBaseline(resolved, { operatorNamed: operatorNamed(options.baseline, resolved) });
    }
  }
  // The license policy, read (and checked) before anything is written.
  const licensePolicy = loadLicensePolicy({
    root: validated.root,
    ...(explicitLicensePolicy !== undefined ? { explicit: explicitLicensePolicy } : {}),
    untrusted,
    isOutsideRepository: outsideRepository,
  });
  if (options.sbom !== undefined && !SBOM_FORMATS.includes(options.sbom)) {
    throw new Error(`unknown SBOM format: ${String(options.sbom)} (supported: ${SBOM_FORMATS.join(", ")})`);
  }
  // `--vex <file>`: VEX documents named by whoever runs the scan. With
  // `--untrusted` only a file outside the repository (absolute path) is
  // read, like --ignore-file; a file inside it belongs to the repository.
  const vexSources: VexSource[] = [];
  const refusedVex: string[] = [];
  for (const file of explicitVex) {
    if (untrusted && !outsideRepository(file)) {
      refusedVex.push(file);
      continue;
    }
    const abs = path.isAbsolute(file) ? path.resolve(file) : path.resolve(validated.root, file);
    assertReadable(abs, "--vex");
    const inside = isInsideRoot(validated.root, abs);
    if (options.vexInsideRoot === true && !inside) {
      throw new Error(`PATH_OUTSIDE_ROOT: VEX file is not inside the audit root: ${file}`);
    }
    vexSources.push({
      abs,
      display: inside ? path.relative(fs.realpathSync(validated.root), fs.realpathSync(abs)).split(path.sep).join("/") : abs,
      origin:
        inside ||
        (workTree !== undefined && isInsideTree(workTree, abs, caseInsensitive)) ||
        workTreeTops.some((top) => isInsideTree(top, abs, caseInsensitive))
          ? "repository"
          : "operator",
    });
  }
  // The repository's own VEX files: never with --untrusted.
  const repositoryVex = options.noRepoVex === true ? [] : repositoryVexFiles(validated.root);
  if (!untrusted) {
    for (const rel of repositoryVex) {
      vexSources.push({ abs: path.join(validated.root, rel), display: rel, origin: "repository" });
    }
  }
  const vexMaxAgeDays =
    options.vexMaxAgeDays !== undefined && Number.isFinite(options.vexMaxAgeDays) && options.vexMaxAgeDays >= 0
      ? Math.floor(options.vexMaxAgeDays)
      : DEFAULT_VEX_MAX_AGE_DAYS;
  const noInlineIgnore = untrusted || options.noInlineIgnore === true;
  const builtinEnabled = selected.has("builtin");
  const pathEnv = options.pathEnv;
  // `--history[=<range>]`, validated before anything is written.
  const historyOption = parseHistoryOption(options.history);
  // `--import <sarif>`: every file is read, checked and mapped before the run
  // directory is created, so a broken file fails the scan with its code. A
  // suppression recorded in the file lowers the result: not honoured with
  // `--untrusted`.
  const imported =
    options.imports && options.imports.length > 0
      ? importSarifFiles(options.imports, {
          root: validated.root,
          ...(options.importToolName ? { toolName: options.importToolName } : {}),
          ignoreSuppressions: untrusted,
          ...(options.importsInsideRoot ? { filesInsideRoot: true } : {}),
          ...(options.importMaxTotalBytes !== undefined ? { limits: { maxTotalBytes: options.importMaxTotalBytes } } : {}),
        })
      : undefined;

  const runId = options.runId ?? makeRunId(started);
  // The run directory is created below the audit root (or below an `--out`
  // outside it) one component at a time: a `.audit`, `--out` or `latest` that
  // is a symbolic link leaving that directory is refused, and every file is
  // written without following a link at its path.
  const output = prepareRunOutput(validated.root, options.out, runId);
  const runDir = output.runDir;
  // Runs in the project's own `.audit` are listed in `.audit/index.json`.
  const indexed = ((): boolean => {
    try {
      return fs.realpathSync.native(path.join(validated.root, ".audit")) === output.outDir;
    } catch {
      return false;
    }
  })();
  const outputWarnings: string[] = [];
  writeRunState(runDir, {
    schemaVersion: 1,
    runId,
    root: validated.root,
    runDir,
    phase: "running",
    startedAt: started.toISOString(),
    updatedAt: started.toISOString(),
    progress: { engine: "inventory" },
  });
  if (indexed) {
    outputWarnings.push(
      ...registerRunIndex(validated.root, {
        runId,
        runDir,
        root: validated.root,
        phase: "running",
        startedAt: started.toISOString(),
        updatedAt: started.toISOString(),
      }),
    );
  }

  try {
    return await executeScan();
  } catch (error) {
    writeRunState(runDir, {
      schemaVersion: 1,
      runId,
      root: validated.root,
      runDir,
      phase: "failed",
      startedAt: started.toISOString(),
      updatedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      error: error instanceof Error ? error.message : String(error),
    });
    if (indexed) {
      registerRunIndex(validated.root, {
        runId,
        runDir,
        root: validated.root,
        phase: "failed",
        startedAt: started.toISOString(),
        updatedAt: new Date().toISOString(),
      });
    }
    throw error;
  }

  async function executeScan(): Promise<ScanResult> {
    // History scan: the repository and the refs are checked first, so that a
    // wrong range fails before the scan does any work. Without gitleaks the
    // history scan is skipped (recorded in coverage), not an error.
    // Gitleaks scans the history whenever it is installed; TruffleHog too
    // when it is installed and selected (both run on the same copy).
    let historyPlan: { info?: ToolInfo; trufflehog?: ToolInfo; target: HistoryTarget } | undefined;
    if (historyOption) {
      const info = await findTool("gitleaks", { pathEnv });
      const trufflehog = selected.has("trufflehog") ? await findTool("trufflehog", { pathEnv }) : undefined;
      if (info || trufflehog) {
        historyPlan = {
          ...(info ? { info } : {}),
          ...(trufflehog ? { trufflehog } : {}),
          target: await prepareHistoryTarget(validated.root, historyOption.range, { pathEnv }),
        };
      }
    }
    // The SARIF files of `--import` are input, not source: never inventoried.
    reportProgress("inventory");
    const inv = inventory(validated.root, {
      ...(options.onProgress
        ? {
            onDirectory: (filesSoFar: number): void => {
              const now = Date.now();
              if (now - lastProgressMs < 100) return;
              lastProgressMs = now;
              reportProgress("inventory", filesSoFar);
            },
          }
        : {}),
      ownRunDirs: [runDir],
      untrusted,
      ...(options.imports && options.imports.length > 0
        ? { excludeFiles: options.imports.map((file) => path.resolve(file)) }
        : {}),
    });
    if (builtinEnabled) reportProgress("rules", inv.files.length);
    const ruleScan = builtinEnabled
      ? scanRules(inv.files, ruleSet, { inlineIgnore: !noInlineIgnore, ...withFileProgress("rules") })
      : emptyRuleScan();
    // Files recognised as the tool's own output are not matched against rules
    // but still go through the secret detectors.
    // Secret values by (rule, file, line), in memory only: their SHA-256 for
    // the run's line snapshot and the values for fragment hashes. One key can
    // hold several values (two secrets of one detector on one line); each is
    // kept, by hash.
    const secretValuesByKey = new Map<string, Map<string, string | undefined>>();
    const rememberSecret = (key: string, hash: string, value?: string): void => {
      const values = secretValuesByKey.get(key) ?? new Map<string, string | undefined>();
      if (value !== undefined || !values.has(hash)) values.set(hash, value ?? values.get(hash));
      secretValuesByKey.set(key, values);
    };
    /** The one value of a key; undefined when there is none or several. */
    const singleSecretValue = (key: string): string | undefined => {
      const values = secretValuesByKey.get(key);
      if (!values || values.size !== 1) return undefined;
      return values.values().next().value;
    };
    if (builtinEnabled) reportProgress("secrets", inv.files.length + inv.toolOutput.length);
    const secretScan = builtinEnabled
      ? scanSecrets([...inv.files, ...inv.toolOutput], {
          ...withFileProgress("secrets"),
          lineRedactions: (file) => ruleScan.redactions.get(file),
          onValue: (finding, value) => {
            if (value !== undefined) {
              rememberSecret(secretValueKey(finding.ruleId, finding.file, finding.startLine), secretHash(value), value);
            }
          },
        })
      : emptySecretScan();

    // Fix templates (`fix` of a rule): the suggested replacement is computed
    // on the physical line of the hit, read again here (only for rules with
    // a `fix.replace`; a few files at a time are kept).
    const fixLines = new Map<string, string[] | undefined>();
    const hitLine = (hit: RuleHit): string | undefined => {
      if (!hit.rule.fix?.replace) return undefined;
      const key = hit.file.absPath;
      if (!fixLines.has(key)) {
        if (fixLines.size >= 16) fixLines.clear();
        let lines: string[] | undefined;
        try {
          const buffer = readFileNoFollow(key, MAX_TEXT_FILE_BYTES);
          lines = buffer === undefined ? undefined : splitLines(buffer.toString("utf8"));
        } catch {
          lines = undefined;
        }
        fixLines.set(key, lines);
      }
      return fixLines.get(key)?.[hit.line - 1];
    };
    const fixOfHit = (hit: RuleHit): { fix?: FindingFix } => {
      if (!hit.rule.fix) return {};
      const fix = suggestFix(hit.rule, hitLine(hit), hit.line);
      return fix ? { fix } : {};
    };
    // `confidenceByMatch`: the first entry whose pattern matches the evidence.
    const variantOfHit = (hit: RuleHit): { confidence: Confidence; message?: string } => {
      const entries = hit.rule.confidenceByMatch ?? [];
      const compiled = hit.rule.compiled.confidenceByMatch ?? [];
      for (let index = 0; index < entries.length; index += 1) {
        const entry = entries[index];
        const pattern = compiled[index];
        if (entry && pattern?.test(hit.evidence)) return { confidence: entry.confidence, ...(entry.message ? { message: entry.message } : {}) };
      }
      return { confidence: hit.rule.confidence };
    };
    const findingOfHit = (hit: RuleHit): Finding =>
      createFinding({
        ruleId: hit.rule.id,
        title: hit.rule.title,
        category: categoryFor(hit.rule, hit.file.language),
        severity: hit.rule.severity,
        confidence: variantOfHit(hit).confidence,
        kind: hit.rule.kind,
        cwe: hit.rule.cwe,
        owasp: hit.rule.owasp,
        language: hit.file.language,
        file: hit.file.relPath,
        startLine: hit.line,
        evidence: hit.evidence,
        message: variantOfHit(hit).message ?? hit.rule.message,
        // A credential found by a code rule gets the advice of the secret engines.
        remediation: hit.rule.redactEvidence ? `${hit.rule.remediation} ${CODE_SECRET_ROTATE}` : hit.rule.remediation,
        references: hit.rule.references ?? [
          hit.rule.cwe,
          ...(hit.rule.owasp ? [hit.rule.owasp] : []),
        ],
        provenance: { engine: "builtin-rules", rule: hit.rule.id, version: TOOL_VERSION },
        ...(hit.tags ?? hit.rule.tags ? { tags: hit.tags ?? hit.rule.tags } : {}),
        ...fixOfHit(hit),
      });

    const ruleFindings: Finding[] = [];
    const ruleHotspots: Finding[] = [];
    // Binary files in skill and plugin directories (see `binaryRules.ts`).
    const binaryHits = builtinEnabled ? scanBinaryRules(inv.binaries, ruleSet) : [];
    for (const hit of [...ruleScan.hits, ...binaryHits]) {
      const finding = findingOfHit(hit);
      if (hit.rule.kind === "hotspot") ruleHotspots.push(finding);
      else ruleFindings.push(finding);
    }
    if (builtinEnabled && options.extraFindings) {
      // `existing`: what the built-in rules and secret detectors already
      // reported, so the caller can avoid reporting the same thing twice.
      const existing = [...ruleFindings, ...ruleHotspots, ...secretScan.findings];
      for (const finding of options.extraFindings(inv, existing)) {
        if (finding.kind === "hotspot") ruleHotspots.push(finding);
        else ruleFindings.push(finding);
      }
    }
    // Candidates that an inline `code-audit:ignore` comment suppressed stay in
    // the results, marked as suppressed: the comment comes from the audited
    // repository, so what it hides must remain visible to the reviewer.
    const inlineSuppressedFindings: Finding[] = [];
    const inlineSuppressedHotspots: Finding[] = [];
    for (const hit of ruleScan.suppressedHits) {
      const finding: Finding = {
        ...findingOfHit(hit),
        status: "suppressed",
        suppression: { source: "inline", reason: hit.suppressedBy ?? "" },
      };
      if (hit.rule.kind === "hotspot") inlineSuppressedHotspots.push(finding);
      else inlineSuppressedFindings.push(finding);
    }

    // Manifest hygiene: one low-confidence hotspot per manifest that has no
    // lockfile next to it. This reuses the inventory detection that already
    // produces the "no matching lockfile found" warning.
    const lockfileHotspots: Finding[] = builtinEnabled
      ? manifestLockfileIssues(inv).map((issue) =>
          createFinding({
            ruleId: "dep-missing-lockfile",
            title: "Manifest has no lockfile next to it",
            category: "config",
            severity: "low",
            confidence: "low",
            kind: "hotspot",
            cwe: "CWE-1104",
            owasp: "A06:2021",
            language: issue.manifest === "package.json" ? "json" : "yaml",
            file: issue.file,
            startLine: issue.line,
            evidence: `no lockfile next to ${issue.manifest}`,
            message:
              "A manifest without a lockfile resolves floating versions, so builds are not reproducible.",
            remediation: /\.(?:cs|fs|vb)proj$/i.test(issue.manifest)
              ? "Set RestorePackagesWithLockFile to true (in the project or Directory.Build.props), commit packages.lock.json and restore with --locked-mode."
              : "Commit a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, poetry.lock or requirements.txt) and install with it.",
            provenance: {
              engine: "builtin-rules",
              rule: "dep-missing-lockfile",
              version: TOOL_VERSION,
            },
          }),
        )
      : [];

    const warnings = [...inv.warnings, ...ruleScan.warnings, ...secretScan.warnings];
    for (const warning of outputWarnings) warnings.push(warning);
    // Temporary entries that killed Gitleaks / history runs left behind.
    if (historyOption || selected.has("gitleaks") || selected.has("trivy") || selected.has("trufflehog")) {
      const swept = sweepStaleTempEntries();
      if (swept > 0) {
        warnings.push(
          `removed ${swept} stale temporary entr${swept === 1 ? "y" : "ies"} of earlier code-audit runs (code-audit-history-* / code-audit-gitleaks-* / code-audit-trivy-* / code-audit-trufflehog-*) from the system temporary directory`,
        );
      }
    }
    if (ruleScan.suppressed.length > 0) {
      warnings.push(
        `${ruleScan.suppressed.length} candidate(s) suppressed by inline code-audit:ignore comments in the audited repository; they are listed under suppressed findings (use --no-inline-ignore to report them as active)`,
      );
    }

    const engines: CoverageEngine[] = [];
    const externalTools: ExternalToolRecord[] = [];
    const externalSastSecrets: Finding[] = [];
    const externalSca: Finding[] = [];
    // Trivy misconfigurations: folded into the built-in IaC findings they
    // duplicate before the cross-engine dedupe.
    const externalTrivy: Finding[] = [];
    const externalLicenses: ExternalLicenseRecord[] = [];
    let osvReportedFiles: string[] = [];

    if (builtinEnabled) {
      engines.push({
        name: "builtin-rules",
        enabled: true,
        status: "ok",
        detail: `${ruleSet.rules.length} YAML rules, scanned ${ruleScan.scannedFiles} files`,
      });
      engines.push({
        name: "builtin-secrets",
        enabled: true,
        status: "ok",
        detail: `scanned ${secretScan.scannedFiles} text files`,
      });
    } else {
      engines.push({
        name: "builtin-rules",
        enabled: false,
        status: "disabled",
        detail: "not selected by --engines",
      });
      engines.push({
        name: "builtin-secrets",
        enabled: false,
        status: "disabled",
        detail: "not selected by --engines",
      });
    }

    if (!selected.has("opengrep") && !selected.has("semgrep")) {
      engines.push({
        name: "opengrep",
        enabled: false,
        status: "disabled",
        detail: "not selected by --engines",
      });
    }
    if (!selected.has("osv-scanner")) {
      engines.push({
        name: "osv-scanner",
        enabled: false,
        status: "disabled",
        detail: "not selected by --engines",
      });
    }
    if (!selected.has("gitleaks")) {
      engines.push({
        name: "gitleaks",
        enabled: false,
        status: "disabled",
        detail: "not selected by --engines",
      });
    }
    if (!selected.has("trivy")) {
      engines.push({
        name: "trivy",
        enabled: false,
        status: "disabled",
        detail: "not selected by --engines",
      });
    }
    if (!selected.has("trufflehog")) {
      engines.push({
        name: "trufflehog",
        enabled: false,
        status: "disabled",
        detail: "not selected by --engines",
      });
    }
    if (verifySecrets && !selected.has("trufflehog")) {
      warnings.push("--verify-secrets has no effect: the trufflehog engine is not selected");
    }
    if (options.trivyTerraform === true && !selected.has("trivy")) {
      warnings.push("--trivy-terraform has no effect: the trivy engine is not selected");
    }

    // ---- External engines (Opengrep/Semgrep, OSV-Scanner, Gitleaks) ----
    // The three tools are independent, so they run concurrently. Each returns a
    // normalized outcome; a missing, failing or slow tool never fails the scan.
    interface EngineOutcome {
      engine: CoverageEngine;
      findings: Finding[];
      warnings: string[];
      reportedFiles: string[];
      tool?: ExternalToolRecord;
      /** Gitleaks: SHA-256 of the secret of each finding (memory only). */
      secretHashes?: Map<Finding, string>;
      /** TruffleHog: the secret of each finding (memory only). */
      secretValues?: Map<Finding, string>;
      /** Trivy: license records. */
      licenses?: ExternalLicenseRecord[];
    }

    const runSastEngine = async (): Promise<EngineOutcome> => {
      let selection: Awaited<ReturnType<typeof selectSastTool>> | undefined;
      if (selected.has("opengrep")) {
        selection = await selectSastTool({ pathEnv });
      } else {
        const semgrep = await findTool("semgrep", { pathEnv });
        selection = semgrep ? { engine: "semgrep", info: semgrep } : undefined;
      }
      if (!selection) {
        return {
          engine: { name: "opengrep", enabled: false, status: "missing", detail: "not found on PATH" },
          findings: [],
          warnings: ["external SAST tool not found (opengrep/semgrep); skipped"],
          reportedFiles: [],
        };
      }
      const info: ToolInfo = selection.info;
      const version = info.version ?? "unknown";
      const tool: ExternalToolRecord = {
        name: selection.engine,
        path: info.path,
        ...(info.version ? { version: info.version } : {}),
      };
      const startedAt = Date.now();
      const result = await runSemgrep({
        root: validated.root,
        toolPath: info.path,
        engine: selection.engine,
        rulesDir: options.opengrepRulesDir ?? defaultOpengrepRulesDir(),
        version: info.version,
      });
      const durationMs = Date.now() - startedAt;
      const base = { name: selection.engine, enabled: true, durationMs };
      if (result.ok) {
        return {
          engine: { ...base, status: "ok", detail: `${result.findings.length} results, version ${version} (${durationMs} ms)` },
          findings: result.findings,
          warnings: result.warnings,
          reportedFiles: [],
          tool,
        };
      }
      if (result.outcome.timedOut) {
        return { engine: { ...base, status: "timeout", detail: "timed out" }, findings: [], warnings: result.warnings, reportedFiles: [], tool };
      }
      return { engine: { ...base, status: "failed", detail: `exit code ${result.outcome.exitCode}` }, findings: [], warnings: result.warnings, reportedFiles: [], tool };
    };

    const runOsvEngine = async (): Promise<EngineOutcome> => {
      const info = await findTool("osv-scanner", { pathEnv });
      if (!info) {
        return {
          engine: { name: "osv-scanner", enabled: false, status: "missing", detail: "not found on PATH" },
          findings: [],
          warnings: ["external tool not found: osv-scanner (skipped)"],
          reportedFiles: [],
        };
      }
      const version = toolVersionText(info.version) ?? "unknown";
      const tool: ExternalToolRecord = {
        name: "osv-scanner",
        path: info.path,
        ...(info.version ? { version: info.version } : {}),
      };
      const startedAt = Date.now();
      const result = await runOsvScanner({
        root: validated.root,
        toolPath: info.path,
        version: info.version,
        offline,
      });
      const durationMs = Date.now() - startedAt;
      const base = { name: "osv-scanner", enabled: true, durationMs };
      if (result.ok) {
        return {
          engine: { ...base, status: "ok", detail: `${result.findings.length} results, version ${version}${result.detail ? `, ${result.detail}` : ""} (${durationMs} ms)` },
          findings: result.findings,
          warnings: result.warnings,
          reportedFiles: result.reportedFiles,
          tool,
        };
      }
      if (result.outcome.timedOut) {
        return { engine: { ...base, status: "timeout", detail: "timed out" }, findings: [], warnings: result.warnings, reportedFiles: [], tool };
      }
      return { engine: { ...base, status: "failed", detail: `exit code ${result.outcome.exitCode}` }, findings: [], warnings: result.warnings, reportedFiles: [], tool };
    };

    const runGitleaksEngine = async (): Promise<EngineOutcome> => {
      const info = await findTool("gitleaks", { pathEnv });
      if (!info) {
        return {
          engine: { name: "gitleaks", enabled: false, status: "missing", detail: "not found on PATH" },
          findings: [],
          warnings: ["external tool not found: gitleaks (skipped)"],
          reportedFiles: [],
        };
      }
      const version = info.version ?? "unknown";
      const tool: ExternalToolRecord = {
        name: "gitleaks",
        path: info.path,
        ...(info.version ? { version: info.version } : {}),
      };
      const startedAt = Date.now();
      const result = await runGitleaks({
        root: validated.root,
        toolPath: info.path,
        version: info.version,
        onSecret: (finding, value) =>
          rememberSecret(secretValueKey(finding.ruleId, finding.file, finding.startLine), secretHash(value), value),
      });
      const durationMs = Date.now() - startedAt;
      const base = { name: "gitleaks", enabled: true, durationMs };
      if (result.outcome.timedOut) {
        return { engine: { ...base, status: "timeout", detail: "timed out" }, findings: [], warnings: result.warnings, reportedFiles: [], tool };
      }
      if (result.outcome.exitCode !== 0) {
        return { engine: { ...base, status: "failed", detail: `exit code ${result.outcome.exitCode}` }, findings: [], warnings: result.warnings, reportedFiles: [], tool };
      }
      return {
        engine: { ...base, status: "ok", detail: `${result.findings.length} results, version ${version} (${durationMs} ms)` },
        findings: result.findings,
        warnings: result.warnings,
        reportedFiles: [],
        tool,
        secretHashes: result.secretHashes,
      };
    };

    // What the inventory knows of the files TruffleHog may report on: a
    // generated lockfile (read for high-confidence secrets only) or a
    // binary or archive file (not read as text).
    const trufflehogKinds = new Map<string, "lockfile" | "binary">();
    for (const file of inv.files) if (file.isLockfile && !file.scannable) trufflehogKinds.set(file.relPath, "lockfile");
    // Files over the size limit were not looked into: one TruffleHog reports
    // on is checked for binary content then.
    const oversized = new Set<string>();
    for (const entry of inv.skipped) {
      if (entry.reason === "binary extension" || entry.reason.startsWith("binary content")) {
        trufflehogKinds.set(entry.relPath, "binary");
      } else if (entry.reason.startsWith("file exceeds")) {
        oversized.add(entry.relPath);
      }
    }
    const runTrufflehogEngine = async (): Promise<EngineOutcome> => {
      const info = await findTool("trufflehog", { pathEnv });
      if (!info) {
        return {
          engine: { name: "trufflehog", enabled: false, status: "missing", detail: "not found on PATH" },
          findings: [],
          warnings: [
            "external tool not found: trufflehog (skipped)",
            ...(verifySecrets ? ["--verify-secrets: trufflehog is not installed; no secret was verified"] : []),
          ],
          reportedFiles: [],
        };
      }
      const version = toolVersionText(info.version) ?? "unknown";
      const tool: ExternalToolRecord = {
        name: "trufflehog",
        path: info.path,
        ...(info.version ? { version: info.version } : {}),
      };
      const startedAt = Date.now();
      const result = await runTrufflehog({
        root: validated.root,
        toolPath: info.path,
        version: info.version,
        verify: verifySecrets,
        untrusted,
        fileKind: (relative) => trufflehogKinds.get(relative) ?? (oversized.has(relative) && startsBinary(path.join(validated.root, relative)) ? "binary" : undefined),
      });
      const durationMs = Date.now() - startedAt;
      const base = { name: "trufflehog", enabled: true, durationMs };
      if (result.status === "timeout" || result.status === "failed") {
        return {
          engine: { ...base, status: result.status, detail: result.detail },
          findings: [],
          warnings: result.warnings,
          reportedFiles: [],
          tool,
        };
      }
      const verification = verifySecrets ? "live verification on" : "no verification";
      const ignoreTags = result.ignoreTagsOff ? "trufflehog:ignore comments not honoured" : "trufflehog:ignore comments honoured";
      return {
        engine: {
          ...base,
          status: result.status,
          detail: `${result.findings.length} results, version ${version}, ${verification}, ${ignoreTags}${result.detail ? `; ${result.detail}` : ""} (${durationMs} ms)`,
        },
        findings: result.findings,
        warnings: result.warnings,
        reportedFiles: [],
        tool,
        secretHashes: result.secretHashes,
        secretValues: result.secretValues,
      };
    };

    const runTrivyEngine = async (): Promise<EngineOutcome> => {
      const info = await findTool("trivy", { pathEnv });
      if (!info) {
        return {
          engine: { name: "trivy", enabled: false, status: "missing", detail: "not found on PATH" },
          findings: [],
          warnings: ["external tool not found: trivy (skipped)"],
          reportedFiles: [],
        };
      }
      const version = trivyVersionText(info.version) ?? "unknown";
      const tool: ExternalToolRecord = {
        name: "trivy",
        path: info.path,
        ...(info.version ? { version } : {}),
      };
      const extraWarnings: string[] = [];
      const ignored = filesWithTrivyIgnore(inv.files);
      if (ignored.length > 0) {
        extraWarnings.push(
          `${ignored.length} file(s) of the audited repository carry trivy:ignore comments (${ignored.slice(0, 3).join(", ")}${ignored.length > 3 ? ", ..." : ""}): trivy honours them and may report less because of them (the built-in rules do not)`,
        );
      }
      const startedAt = Date.now();
      const result = await runTrivy({
        root: validated.root,
        toolPath: info.path,
        ...(info.version ? { version } : {}),
        offline,
        untrusted,
        ...(options.trivyTerraform === true ? { terraform: true } : {}),
      });
      const durationMs = Date.now() - startedAt;
      const base = { name: "trivy", enabled: true, durationMs };
      // Results in files the scan does not cover (default-excluded
      // directories unless --untrusted, `.audit/`, the run output) are not
      // findings: the built-in engines do not read those files either.
      const outside = trivyScopeFilter(inv, validated.root, [runDir, output.outDir]);
      const inScope = result.findings.filter((finding) => !outside(finding.file));
      const outOfScope = result.findings.length - inScope.length;
      const mode = untrusted
        ? "; --untrusted: repository trivy.yaml/.trivyignore not read, no network"
        : offline
          ? "; offline: checks bundle not updated"
          : "";
      const scanners =
        options.trivyTerraform === true
          ? "; terraform scanner on (--trivy-terraform)"
          : "; terraform scanner off (built-in Terraform rules)";
      // Why a part gave nothing: a timeout, the exit code or signal, or a
      // report that was missing or of an unknown shape (exit code 0).
      const partWhy = (part: typeof result.license): string =>
        part.outcome.timedOut
          ? "timed out"
          : part.outcome.signal
            ? `killed by signal ${part.outcome.signal}`
            : part.outcome.exitCode !== 0
              ? `exit code ${part.outcome.exitCode}`
              : "report not usable";
      const licensePart = result.license.ok
        ? `${result.licenses.length} license records`
        : `license scan failed (${partWhy(result.license)})`;
      const warningsOut = [...extraWarnings, ...result.warnings];
      if (outOfScope > 0) {
        warningsOut.push(
          `${outOfScope} trivy result(s) in files outside the scan's scope (default-excluded directories, .audit/, the run output) were not used`,
        );
      }
      if (result.ok) {
        return {
          engine: {
            ...base,
            status: result.license.ok ? "ok" : "partial",
            detail: `${inScope.length} misconfigurations in ${result.configFiles} config files${outOfScope > 0 ? ` (${outOfScope} outside the scan scope not used)` : ""}, ${licensePart}, version ${version} (${durationMs} ms)${mode}${scanners}`,
          },
          findings: inScope,
          warnings: warningsOut,
          reportedFiles: [],
          tool,
          licenses: result.licenses,
        };
      }
      const why = partWhy(result.misconfig);
      return {
        engine: { ...base, status: result.outcome.timedOut ? "timeout" : "failed", detail: `misconfiguration scan: ${why}; ${licensePart}` },
        findings: [],
        warnings: warningsOut,
        reportedFiles: [],
        tool,
        licenses: result.licenses,
      };
    };

    const externalTasks: Array<() => Promise<EngineOutcome>> = [];
    if (selected.has("opengrep") || selected.has("semgrep")) externalTasks.push(runSastEngine);
    if (selected.has("osv-scanner")) externalTasks.push(runOsvEngine);
    if (selected.has("gitleaks")) externalTasks.push(runGitleaksEngine);
    if (selected.has("trivy")) externalTasks.push(runTrivyEngine);
    if (selected.has("trufflehog")) externalTasks.push(runTrufflehogEngine);
    // The history scan runs alongside the other external engines.
    const historyStarted = Date.now();
    const historyPromise: Promise<HistoryScanResult> | undefined = historyPlan
      ? (() => {
          const limit = historyMaxCommits();
          if (limit.warning) warnings.push(limit.warning);
          return runGitleaksHistory({
            root: validated.root,
            target: historyPlan.target,
            ...(historyPlan.info ? { toolPath: historyPlan.info.path, version: historyPlan.info.version } : {}),
            ...(historyPlan.trufflehog
              ? { trufflehog: { toolPath: historyPlan.trufflehog.path, version: historyPlan.trufflehog.version } }
              : {}),
            range: historyOption?.range ?? null,
            untrusted,
            maxCommits: limit.value,
            timeoutMs: options.historyTimeoutMs,
            pathEnv,
          });
        })()
      : undefined;
    if (externalTasks.length > 0) reportProgress("external", externalTasks.length);
    const outcomes = await Promise.all(externalTasks.map((task) => task()));
    // Current Gitleaks results by rule, file and secret (hash, in memory),
    // so that a secret of the history that is still there is reported once.
    const currentSecretIndex = new Map<string, number[]>();
    // Current secrets by file and value (hash, in memory), for history
    // results of another tool or rule: Gitleaks ("ext") and TruffleHog ("th").
    const currentValueIndex = new Map<string, Array<{ list: "ext" | "th"; index: number }>>();
    const indexValue = (file: string, hash: string, entry: { list: "ext" | "th"; index: number }): void => {
      const key = `${file}\0${hash}`;
      const list = currentValueIndex.get(key) ?? [];
      list.push(entry);
      currentValueIndex.set(key, list);
    };
    // TruffleHog results, kept apart: they are merged with the other secret
    // engines by value, never by line (below).
    const trufflehogSecrets: ValuedFinding[] = [];
    for (const outcome of outcomes) {
      engines.push(outcome.engine);
      for (const warning of outcome.warnings) warnings.push(warning);
      if (outcome.tool) externalTools.push(outcome.tool);
      // Trivy's license run stands on its own: its records count even when
      // the misconfiguration run failed.
      if (outcome.engine.name === "trivy") for (const record of outcome.licenses ?? []) externalLicenses.push(record);
      if (
        outcome.engine.status !== "ok" &&
        !((outcome.engine.name === "trivy" || outcome.engine.name === "trufflehog") && outcome.engine.status === "partial")
      ) {
        continue;
      }
      if (outcome.engine.name === "trufflehog") {
        for (const finding of outcome.findings) {
          const hash = outcome.secretHashes?.get(finding);
          const value = outcome.secretValues?.get(finding);
          if (hash !== undefined && value !== undefined) {
            rememberSecret(secretValueKey(finding.ruleId, finding.file, finding.startLine), hash, value);
            indexValue(finding.file, hash, { list: "th", index: trufflehogSecrets.length });
          }
          trufflehogSecrets.push({
            finding: redactExternalEvidence(finding, ruleScan),
            ...(value !== undefined ? { value } : {}),
          });
        }
        continue;
      }
      if (outcome.engine.name === "osv-scanner") {
        for (const finding of outcome.findings) externalSca.push(finding);
        osvReportedFiles = outcome.reportedFiles;
      } else if (outcome.engine.name === "trivy") {
        for (const finding of outcome.findings) externalTrivy.push(redactExternalEvidence(finding, ruleScan));
      } else {
        for (const finding of outcome.findings) {
          const hash = outcome.secretHashes?.get(finding);
          if (hash !== undefined) rememberSecret(secretValueKey(finding.ruleId, finding.file, finding.startLine), hash);
          if (hash !== undefined) {
            const key = `${finding.ruleId}\0${finding.file}\0${hash}`;
            const list = currentSecretIndex.get(key) ?? [];
            list.push(externalSastSecrets.length);
            currentSecretIndex.set(key, list);
            indexValue(finding.file, hash, { list: "ext", index: externalSastSecrets.length });
          }
          externalSastSecrets.push(redactExternalEvidence(finding, ruleScan));
        }
      }
    }

    // ---- Imported SARIF results (`--import`) ----
    // Active results join the cross-engine dedupe (a code-audit finding keeps
    // its identity when one is merged into it); results the producing tool
    // suppressed are kept apart, like inline-suppressed candidates, so that a
    // suppression in an imported file can never suppress another engine's
    // finding.
    const importedActive: Finding[] = [];
    const importedSuppressed: Finding[] = [];
    if (imported) {
      for (const warning of imported.warnings) warnings.push(warning);
      for (const source of imported.sources) {
        const dropped = Object.values(source.dropped).reduce((sum, count) => sum + (count ?? 0), 0);
        for (const engine of source.engines) {
          engines.push({
            name: engine,
            enabled: true,
            status: dropped > 0 || source.partial === true ? "partial" : "ok",
            detail: `imported ${source.imported} of ${source.results} result(s) from ${importedToken(path.basename(source.file), 120)}${
              dropped > 0 ? ` (${dropped} dropped)` : ""
            }${source.suppressed > 0 ? `; ${source.suppressed} suppressed by the producing tool` : ""}`,
          });
        }
      }
      // Without the builtin engine no rule ran over the files: the
      // `redactEvidence` rules are run here on the files the import names,
      // so the evidence is masked as in any other run.
      let redactions = ruleScan;
      if (!builtinEnabled) {
        const files = new Set(imported.findings.map((finding) => finding.file));
        const map = new Map<string, Map<number, RedactRange[]>>();
        for (const entry of inv.files) {
          if (!files.has(entry.relPath) || !entry.scannable) continue;
          try {
            map.set(entry.relPath, redactionsForFile(entry, ruleSet));
          } catch {
            // A file the rules cannot read keeps the shared line redaction.
          }
        }
        redactions = { ...ruleScan, redactions: map };
      }
      for (const finding of imported.findings) {
        const redacted = redactExternalEvidence(finding, redactions);
        if (redacted.status === "suppressed") importedSuppressed.push(redacted);
        else importedActive.push(redacted);
      }
    }

    // ---- Git history (`--history`) ----
    // A secret the current scan reported again gets the history on that
    // finding; every other one is a finding of its own. They never take part
    // in the cross-engine merge: a removed secret shares only a file name
    // and a line number with whatever is on that line today. First pass: the
    // same Gitleaks rule for the same value in the same file (by hash).
    const unmatchedHistory: HistoryCandidate[] = [];
    let historyCoverage: CoverageReport["history"];
    if (historyOption && !historyPromise) {
      const missing = selected.has("trufflehog")
        ? "gitleaks and trufflehog not found on PATH"
        : "gitleaks not found on PATH";
      historyCoverage = {
        status: "skipped",
        range: historyOption.range,
        detail: missing,
        commits: 0,
        maxCommits: 0,
        results: 0,
        findings: 0,
        annotated: 0,
      };
      engines.push({
        name: HISTORY_ENGINE,
        enabled: false,
        status: "skipped",
        detail: missing,
      });
      warnings.push(
        selected.has("trufflehog")
          ? "external tools not found: gitleaks, trufflehog (history scan skipped)"
          : "external tool not found: gitleaks (history scan skipped)",
      );
    } else if (historyOption && historyPromise) {
      const history = await historyPromise;
      const durationMs = Date.now() - historyStarted;
      let annotated = 0;
      for (const candidate of history.candidates) {
        const indexes = candidate.matchKey ? currentSecretIndex.get(candidate.matchKey) : undefined;
        if (indexes && indexes.length > 0) {
          for (const index of indexes) {
            const current = externalSastSecrets[index];
            if (!current) continue;
            externalSastSecrets[index] = withHistoryNote(current, candidate.history);
          }
          annotated += 1;
          continue;
        }
        // The same value in the same file, reported today by the other tool
        // (or another rule): that finding gets the history.
        const sameValue = candidate.valueKey ? currentValueIndex.get(candidate.valueKey) : undefined;
        if (sameValue && sameValue.length > 0) {
          for (const entry of sameValue) {
            if (entry.list === "ext") {
              const current = externalSastSecrets[entry.index];
              if (current) externalSastSecrets[entry.index] = withHistoryNote(current, candidate.history);
            } else {
              const current = trufflehogSecrets[entry.index];
              if (current) {
                trufflehogSecrets[entry.index] = {
                  ...current,
                  finding: withHistoryNote(current.finding, candidate.history),
                };
              }
            }
          }
          annotated += 1;
          continue;
        }
        unmatchedHistory.push(candidate);
      }
      for (const warning of history.warnings) warnings.push(warning);
      if (history.status !== "ok") {
        warnings.push(`history scan ${history.status}: ${history.detail}`);
      }
      historyCoverage = {
        status: history.status,
        range: history.range,
        detail: singleLineText(history.detail, 500),
        commits: history.commits,
        maxCommits: history.maxCommits,
        results: history.results,
        findings: unmatchedHistory.length,
        annotated,
      };
      // One coverage entry per tool; with one tool it carries the overall
      // status and detail.
      const toolParts = history.tools ?? [];
      const both = Boolean(historyPlan?.info && historyPlan?.trufflehog);
      const partOf = (name: "gitleaks" | "trufflehog") => toolParts.find((part) => part.name === name);
      if (!historyPlan || historyPlan.info) {
        const part = both ? partOf("gitleaks") : undefined;
        engines.push({
          name: HISTORY_ENGINE,
          enabled: true,
          status: part ? part.status : history.status,
          detail: singleLineText(part ? part.detail : history.detail, 500),
          durationMs,
        });
      }
      if (historyPlan?.trufflehog) {
        const part = both ? partOf("trufflehog") : undefined;
        engines.push({
          name: TRUFFLEHOG_HISTORY_ENGINE,
          enabled: true,
          status: part ? part.status : history.status,
          detail: singleLineText(part ? part.detail : history.detail, 500),
          durationMs,
        });
      }
      if (historyPlan?.info && !externalTools.some((entry) => entry.name === "gitleaks")) {
        externalTools.push({
          name: "gitleaks",
          path: historyPlan.info.path,
          ...(historyPlan.info.version ? { version: historyPlan.info.version } : {}),
        });
      }
      if (historyPlan?.trufflehog && !externalTools.some((entry) => entry.name === "trufflehog")) {
        externalTools.push({
          name: "trufflehog",
          path: historyPlan.trufflehog.path,
          ...(historyPlan.trufflehog.version ? { version: historyPlan.trufflehog.version } : {}),
        });
      }
    }

    reportProgress("dependencies");
    // ---- Built-in SCA (skips lockfiles already covered by OSV-Scanner) ----
    const scaResult = builtinEnabled
      ? await runSca({
          root: validated.root,
          inventory: inv,
          offline,
          http: options.http,
          timeoutMs: 10_000,
          skipLockfiles: osvReportedFiles,
          parseSkippedLockfiles: true,
        })
      : emptySca();
    for (const warning of scaResult.warnings) warnings.push(warning);
    // ---- Typosquatting check over the same dependency names (offline) ----
    const typosquatTransitive = options.typosquatTransitive === true;
    const typosquat = builtinEnabled
      ? runTyposquat({
          root: validated.root,
          inventory: inv,
          packages: [...scaResult.packages, ...(scaResult.coveredPackages ?? [])],
          transitive: typosquatTransitive,
          dataFile: options.popularPackagesFile,
        })
      : undefined;
    for (const warning of typosquat?.warnings ?? []) warnings.push(warning);
    engines.push({
      name: "typosquat",
      enabled: builtinEnabled && typosquat?.status === "ok",
      status: typosquat ? typosquat.status : "disabled",
      detail: typosquat ? typosquat.detail : "builtin engine not selected",
    });
    engines.push({
      name: "osv",
      enabled: builtinEnabled && !offline,
      status: !builtinEnabled
        ? "disabled"
        : offline
          ? "offline"
          : scaResult.degraded
            ? "degraded"
            : "ok",
      detail: !builtinEnabled
        ? "builtin engine not selected"
        : offline
          ? "offline mode; queries skipped"
          : `${scaResult.packages.length} dependency entries in the dependency files, ${scaResult.queriedPackages} distinct package versions queried` +
            (scaResult.unresolvedManifests.length > 0
              ? `; ${scaResult.unresolvedManifests.length} file(s) with entries that were not resolved or not checked (see Warnings)`
              : ""),
    });

    // ---- Dependencies and licenses: policy findings and the SBOM ----
    // Computed from code-audit's own lockfile parsers (never from an external
    // tool), so the result is the same with or without osv-scanner.
    let dependencyAnalysis: DependencyAnalysis | undefined;
    if (
      options.sbom !== undefined ||
      licensePolicy.policy !== undefined ||
      options.licenseFromInstalled === true ||
      (options.licenseInputs?.length ?? 0) > 0
    ) {
      // Parsed again without the files osv-scanner covered: the SBOM and
      // the policy see every dependency file.
      const collected = collectDependencies({
        root: validated.root,
        inventory: inv,
        // Maven: the parent POMs and BOMs the dependency check fetched.
        ...(scaResult.mavenPoms ? { mavenPoms: scaResult.mavenPoms } : {}),
      });
      const packages = collected.packages;
      const known = new Set(warnings);
      for (const warning of collected.warnings) if (!known.has(warning)) warnings.push(warning);
      const contexts = new Map(inv.files.map((file) => [file.relPath, file.pathContext] as const));
      const dependencyStarted = Date.now();
      dependencyAnalysis = analyzeDependencies({
        root: validated.root,
        packages,
        ...(licensePolicy.policy ? { policy: licensePolicy.policy } : {}),
        licenseFromInstalled: options.licenseFromInstalled === true,
        licenseInputs: [...(options.licenseInputs ?? []), ...externalLicenseInputs(externalLicenses)],
        ...(options.sbom ? { sbom: options.sbom } : {}),
        timestamp: started,
        incomplete: collected.incomplete,
        pathContextOf: (file) => (contexts.has(file) ? contexts.get(file) : classifyPath(file)),
        includeTests: untrusted || options.sbomIncludeTests === true,
      });
      for (const warning of dependencyAnalysis.warnings) warnings.push(warning);
      engines.push({
        name: LICENSE_ENGINE,
        enabled: dependencyAnalysis.licenses !== undefined,
        status: dependencyAnalysis.licenses !== undefined ? "ok" : "disabled",
        detail:
          dependencyAnalysis.licenses !== undefined
            ? `license policy (${licensePolicy.policy?.source?.origin ?? "?"}): ${dependencyAnalysis.summary.components} packages, ${dependencyAnalysis.summary.licenses.declared} with a license`
            : "no license policy",
        durationMs: Math.max(0, Date.now() - dependencyStarted),
      });
    }
    // The built-in parser reads only direct Maven dependencies; where
    // osv-scanner resolved a pom.xml's transitives, say so in its warnings.
    const osvResolved = new Set(externalSca.filter((finding) => finding.resolvedBy).map((finding) => finding.file));
    for (let index = 0; index < warnings.length; index += 1) {
      const warning = warnings[index] as string;
      const file = [...osvResolved].find(
        (name) => warning.startsWith(`${name}: ${MAVEN_DIRECT_ONLY}`),
      );
      if (file) warnings[index] = `${warning} (built-in parser; osv-scanner resolved the transitive dependencies of ${file}: see "resolved by osv-scanner")`;
    }
    for (const warning of licensePolicy.warnings) warnings.push(warning);
    if (options.failOnLicense === true && licensePolicy.policy === undefined) {
      warnings.push(
        untrusted
          ? "--fail-on-license: no license policy is in force (with --untrusted the repository's .code-audit-license.yml is not read; name one outside the repository with --license-policy), so no license finding can count"
          : "--fail-on-license: no license policy is in force (no .code-audit-license.yml and no --license-policy), so no license finding can count",
      );
    } else if (options.failOnLicense === true && dependencyAnalysis && !dependencyAnalysis.summary.complete) {
      warnings.push(
        `--fail-on-license: the dependency inventory is incomplete (${dependencyAnalysis.summary.incomplete.length} dependency file(s) missing or partly read, e.g. ${dependencyAnalysis.summary.incomplete
          .slice(0, 3)
          .map((item) => item.file)
          .join(", ")}); packages missing from it were not checked against the license policy`,
      );
    }

    // ---- Confidence adjustments (never drop, always say why) ----
    // Path context: what the inventory knows about each file. A file reported
    // only by an external engine (the inventory skipped it) is classified by
    // its path alone.
    const fileInfo = new Map<string, PathContextFile>();
    for (const file of inv.files) {
      fileInfo.set(file.relPath, {
        pathContext: file.pathContext,
        pathContextSource: file.pathContextSource,
        kind: file.kind,
        language: file.language,
      });
    }
    const includeTests = untrusted || options.includeTests === true;
    // The heuristic secret detectors: `--untrusted` alone keeps the lowering.
    const includeTestsHeuristic = options.includeTests === true;
    const includeDev = untrusted || options.includeDev === true;
    const includePlaceholders = untrusted || options.includePlaceholders === true;
    // Placeholder classification is made by the secret detectors; with
    // `--include-placeholders` the detector's own confidence is kept.
    // The heuristic secret detectors keep their own judgements of the value
    // and the name (placeholder, prose, made-up data, a mock name) under
    // `--untrusted` too; only an explicit `--include-placeholders` undoes
    // them. See "Heuristic secret detectors" in docs/security-model.md.
    const explicitPlaceholders = options.includePlaceholders === true;
    const withPlaceholderPolicy = (finding: Finding): Finding => {
      const adjustments = finding.adjustments;
      if (!includePlaceholders || !adjustments?.some((reason) => SECRET_VALUE_ADJUSTMENTS.includes(reason))) {
        return finding;
      }
      if (!explicitPlaceholders && isHeuristicSecretFinding(finding)) return finding;
      // A provider-format finding carries the placeholder judgement only.
      if (!explicitPlaceholders && !adjustments.includes(ADJUSTMENT_PLACEHOLDER)) return finding;
      const restored = restoreConfidence(finding);
      // Where the match is does not depend on the value: kept.
      return adjustments.includes(ADJUSTMENT_COMMENT_CONTEXT)
        ? lowerConfidence(restored, ADJUSTMENT_COMMENT_CONTEXT, "step")
        : restored;
    };
    // A finding inside a Rust `#[cfg(test)]` module of a file that has no
    // path context of its own is treated like one in a test path.
    const testRegions = ruleScan.testRegions;
    const inTestRegion = (finding: Finding): boolean =>
      testRegions?.get(finding.file)?.some(
        (region) => finding.startLine >= region.from && finding.startLine <= region.to,
      ) === true;
    const withPathContext = (finding: Finding, extra: { ignoreSeverityExemption?: boolean } = {}): Finding => {
      // Applied once: Trivy findings and the hits they may fold into get it
      // before the fold. (A merge restores the engines' confidences and
      // drops the adjustment: it is then applied again.)
      if (finding.adjustments?.some((reason) => reason.startsWith(ADJUSTMENT_PATH_CONTEXT_PREFIX))) return finding;
      const info = fileInfo.get(finding.file);
      if (!info?.pathContext && inTestRegion(finding)) {
        return applyPathContext(
          finding,
          { ...info, pathContext: "test", pathContextSource: "region" },
          { includeTests, includeTestsHeuristic, ...extra },
        );
      }
      return applyPathContext(finding, info, { includeTests, includeTestsHeuristic, ...extra });
    };
    // Dev-only dependencies: an advisory in build or test tooling rarely
    // affects what is shipped. It becomes a low-confidence candidate (out of
    // the headline and the exit code at the default threshold) and stays
    // listed with full data; an optional dependency is lowered one step.
    // `--include-dev` restores full weight for both. A malicious package is
    // never lowered: install scripts run for dev and optional dependencies
    // too, on developer machines and in CI.
    const withDevScope = (finding: Finding): Finding => {
      if (includeDev || finding.category !== "sca") return finding;
      if (finding.advisoryKind === "malicious-package") return finding;
      if (finding.dependencyScope === "dev") {
        return lowerConfidence(finding, ADJUSTMENT_DEV_DEPENDENCY, "low");
      }
      if (finding.dependencyScope === "optional") {
        return lowerConfidence(finding, ADJUSTMENT_OPTIONAL_DEPENDENCY, "step");
      }
      return finding;
    };

    const mergedSca = mergeScaFindings(scaResult.findings, externalSca).map(withDevScope);
    // TruffleHog: merged into the built-in and Gitleaks secrets by value
    // first; what is left is reported on its own, after the line-based
    // cross-engine merge (a different value on the same line is a different
    // secret).
    // Built-in rule findings about a hard-coded credential have no value: a
    // TruffleHog result on their lines merges into them.
    const ruleCount = ruleFindings.length;
    const byValue = mergeSecretsByValue(
      [...ruleFindings, ...secretScan.findings, ...externalSastSecrets],
      (finding) =>
        finding.category === "secrets"
          ? singleSecretValue(secretValueKey(finding.ruleId, finding.file, finding.startLine))
          : undefined,
      trufflehogSecrets,
    );
    // A finding TruffleHog took part in: every TruffleHog value of its file
    // and every token-like run are masked in its evidence too (the evidence
    // may be another engine's, which knew only its own value).
    const trufflehogPieces = new Map<string, string[]>();
    const trufflehogValues = new Map<string, string[]>();
    for (const entry of trufflehogSecrets) {
      if (entry.value === undefined) continue;
      const list = trufflehogPieces.get(entry.finding.file) ?? [];
      for (const piece of secretPieces([entry.value])) list.push(piece);
      trufflehogPieces.set(entry.finding.file, list);
      const values = trufflehogValues.get(entry.finding.file) ?? [];
      values.push(entry.value);
      trufflehogValues.set(entry.finding.file, values);
    }
    // Any other finding of such a file: TruffleHog's values are masked in it
    // as well (a second secret on its line that only TruffleHog reported).
    const withTrufflehogMasking = (finding: Finding): Finding => {
      const pieces = trufflehogPieces.get(finding.file);
      if (!pieces) return finding;
      let evidence = scrubValues(finding.evidence, pieces);
      if (finding.provenance.engine === "trufflehog" || finding.provenance.engines?.includes("trufflehog")) {
        evidence = maskTokenRuns(evidence);
      }
      // Fail-safe: any 8-character window of a TruffleHog value left.
      if (holdsSecretWindow(evidence, trufflehogValues.get(finding.file) ?? [])) evidence = "[redacted secret]";
      return evidence === finding.evidence ? finding : { ...finding, evidence };
    };
    let mergedSastSecrets = [
      ...crossEngineDedupe([
        ...byValue.findings.slice(0, ruleCount),
        ...byValue.findings.slice(ruleCount).map(withPlaceholderPolicy),
      ]),
      ...byValue.unmatched.map((entry) => withPlaceholderPolicy(entry.finding)),
    ].map(withTrufflehogMasking);
    // Imported results among themselves now; into the code-audit findings
    // after the ignore file is applied (below), with the rule of
    // `import --into`: a suppressed finding takes in only a result that
    // starts inside its own lines.
    const importedDeduped = crossEngineDedupe(importedActive);
    // Second pass of the history: a value that is still in the file, on a
    // line where the current scan reports a secret (any engine, for example
    // the built-in detectors when Gitleaks did not run on the working tree),
    // is that finding.
    const historyFindings: Finding[] = [];
    let historyLineMatches = 0;
    for (const candidate of unmatchedHistory) {
      const lines = candidate.workingLines;
      let matched = false;
      if (lines.length > 0) {
        mergedSastSecrets = mergedSastSecrets.map((finding) => {
          if (
            matched ||
            finding.history ||
            finding.category !== "secrets" ||
            finding.file !== candidate.finding.file ||
            !lines.some((line) => line >= finding.startLine && line <= finding.endLine)
          ) {
            return finding;
          }
          matched = true;
          return withHistoryNote(finding, candidate.history);
        });
      }
      if (matched) historyLineMatches += 1;
      else historyFindings.push(candidate.finding);
    }
    if (historyCoverage) {
      historyCoverage.findings = historyFindings.length;
      historyCoverage.annotated += historyLineMatches;
    }
    // Trivy results take no part in the cross-engine dedupe. After every
    // other merge and after path context (the same lowering as built-in hits;
    // Trivy's own "critical" does not exempt a result), a result of a check
    // the map pairs with a built-in rule is recorded on a counted built-in
    // finding of that rule at the same place, which keeps its identity; every
    // other result is a finding of its own.
    const contextFindings = mergedSastSecrets.map((finding) => withPathContext(finding));
    const contextHotspots = ruleHotspots.map((finding) => withPathContext(finding));
    const contextTrivy = externalTrivy.map((finding) => withPathContext(finding, { ignoreSeverityExemption: true }));
    const terraformTexts = new Map<string, string | undefined>();
    const trivyMerge = mergeTrivyIntoBuiltin(contextFindings, contextHotspots, contextTrivy, {
      minConfidence,
      resourceAt: (file, line) => {
        if (!/\.tf$/i.test(file)) return undefined;
        if (!terraformTexts.has(file)) {
          let text: string | undefined;
          try {
            const abs = path.join(validated.root, file);
            if (fs.statSync(abs).size <= MAX_TEXT_FILE_BYTES) text = fs.readFileSync(abs, "utf8");
          } catch {
            text = undefined;
          }
          terraformTexts.set(file, text);
        }
        const text = terraformTexts.get(file);
        return text === undefined ? undefined : terraformResourceAt(text, line);
      },
    });
    const merged = dedupeFindings(
      disambiguateFingerprints([
        ...trivyMerge.findings,
        ...trivyMerge.remaining,
        ...historyFindings.map(withPlaceholderPolicy),
        ...mergedSca,
        ...(dependencyAnalysis?.licenses?.findings ?? []),
        ...inlineSuppressedFindings,
      ]),
    ).map((finding) => withPathContext(finding));
    const sorted = sortFindings(merged);
    let findings = assignFindingIds(sorted, started.getUTCFullYear());
    let hotspots = assignHotspotIds(
      sortFindings(
        dedupeFindings(
          disambiguateFingerprints([
            ...contextHotspots,
            ...lockfileHotspots,
            ...markKnownMalicious(typosquat?.hotspots ?? [], mergedSca),
            ...inlineSuppressedHotspots,
          ]),
        ).map((finding) => withPathContext(finding)),
      ),
      started.getUTCFullYear(),
    );

    // ---- VEX: statements about dependency advisories ----
    // Applied before the ignore file; a suppressed finding stays listed.
    const loadedVex = loadVexFiles(vexSources, { now: started, maxAgeDays: vexMaxAgeDays, root: validated.root });
    for (const warning of loadedVex.warnings) warnings.push(warning);
    if (untrusted && options.noRepoVex !== true && repositoryVex.length > 0) {
      warnings.push(
        `--untrusted: ${repositoryVex.length} VEX file(s) of the audited repository (${repositoryVex.slice(0, 3).join(", ")}${repositoryVex.length > 3 ? ", ..." : ""}) were not read`,
      );
    }
    for (const file of refusedVex) {
      warnings.push(
        `--vex is not applied with --untrusted: ${file} is inside the audited directory or its git work tree, or not an absolute path (name a file outside the repository)`,
      );
    }
    for (const source of vexSources) {
      if (untrusted && source.origin === "operator") {
        warnings.push(`--untrusted: applied the VEX file given with --vex: ${source.abs}`);
      }
    }
    const vexResult = applyVex(findings, loadedVex.statements);
    findings = vexResult.findings;
    for (const warning of vexResult.warnings) warnings.push(warning);

    // ---- Ignore file: mark matching findings and hotspots as suppressed ----
    const ignorePath = resolveIgnoreFile({
      root: validated.root,
      ignoreFile: options.ignoreFile,
      noIgnoreFile,
    });
    let ignoreEntries: IgnoreEntry[] = [];
    for (const note of operatorFileNotes) warnings.push(note);
    if (refusedBaseline) {
      warnings.push(
        "--baseline is not applied with --untrusted: it is inside the audited directory or its git work tree, or not an absolute path (name a file outside the repository)",
      );
    }
    if (refusedIgnoreFile) {
      warnings.push(
        "--ignore-file is not applied with --untrusted: it is inside the audited directory or its git work tree, or not an absolute path (name a file outside the repository)",
      );
    }
    // An operator file that lowers the result under --untrusted is always
    // named, so a reader of the run sees why findings are suppressed or
    // counted as existing.
    if (operatorIgnoreFile && explicitIgnoreFile) {
      warnings.push(
        `--untrusted: applied the ignore file given with --ignore-file: ${path.resolve(explicitIgnoreFile)}`,
      );
    }
    if (operatorBaseline && explicitBaseline) {
      warnings.push(
        `--untrusted: applied the baseline given with --baseline: ${path.resolve(explicitBaseline)}`,
      );
    }
    const today = started.toISOString().slice(0, 10);
    const matchedEntries = new Set<number>();
    let applySuppression = (finding: Finding): Finding => finding;
    if (ignorePath) {
      const loaded = loadIgnoreFile(ignorePath, { operatorNamed: operatorNamed(explicitIgnoreFile, ignorePath) });
      ignoreEntries = loaded?.entries ?? [];
      applySuppression = (finding: Finding): Finding => {
        if (finding.suppression) return finding;
        const match = matchIgnoreEntry(
          ignoreEntries,
          {
            fingerprint: finding.fingerprint,
            ruleId: finding.ruleId,
            file: finding.file,
            advisoryId: finding.advisoryId,
            aliases: finding.aliases,
            packageName: finding.package,
          },
          today,
        );
        if (!match) return finding;
        matchedEntries.add(match.entry);
        const matchedEntry = ignoreEntries[match.entry];
        return {
          ...finding,
          status: "suppressed",
          suppression: {
            source: "ignore-file",
            entry: match.entry,
            reason: match.reason,
            ...(matchedEntry?.expires ? { expires: matchedEntry.expires } : {}),
          },
        };
      };
      findings = findings.map(applySuppression);
      hotspots = hotspots.map(applySuppression);
    }
    // ---- Imported SARIF results into the findings (see above) ----
    if (imported) {
      const folded = mergeImportedInto(findings, importedDeduped);
      const addedImported = dedupeFindings(disambiguateFingerprints([...folded.added, ...importedSuppressed]))
        .map((finding) => withPathContext(finding))
        .map(applySuppression);
      // A merge works on the confidences the engines reported: the path
      // context is applied to the merged finding again.
      const foldedFindings = folded.findings.map((finding) =>
        folded.merged.has(finding.fingerprint) ? withPathContext(finding) : finding,
      );
      findings = assignFindingIds(sortFindings([...foldedFindings, ...addedImported]), started.getUTCFullYear());
    }
    // ---- The same result in files with identical content -----------------
    // A script kept twice in a repository (scripts/agent.py and
    // public/agent/agent.py) gives every result twice. The records stay as
    // they are, one per file with its own fingerprint; each one names the
    // other files, and the reports list the result once with every path.
    {
      const absOf = new Map(inv.files.map((file) => [file.relPath, file] as const));
      const marked = markIdenticalFiles([...findings, ...hotspots], (rel) => {
        const file = absOf.get(rel);
        if (!file || file.size > MAX_IDENTICAL_FILE_BYTES) return undefined;
        try {
          return crypto.createHash("sha256").update(fs.readFileSync(file.absPath)).digest("hex");
        } catch {
          return undefined;
        }
      });
      if (marked.size > 0) {
        const apply = <T extends Finding>(finding: T): T => {
          const others = marked.get(finding);
          return others ? { ...finding, identicalFiles: others } : finding;
        };
        findings = findings.map(apply);
        hotspots = hotspots.map(apply);
      }
    }
    if (ignorePath) {
      for (let index = 0; index < ignoreEntries.length; index += 1) {
        const entry = ignoreEntries[index];
        if (!entry) continue;
        if (entry.expires && entry.expires < today) {
          warnings.push(`ignore entry #${index} expired on ${entry.expires}`);
        } else if (!matchedEntries.has(index)) {
          warnings.push(`ignore entry #${index} matched no finding`);
        }
      }
    }

    // ---- Incremental scope: keep only findings in files changed since <ref> --
    let changedFiles: Set<string> | undefined;
    let sinceRef: string | undefined;
    let outOfScope = 0;
    let diffLinesFiltered = 0;
    // Findings left out only because they are on unchanged lines: they are
    // still in the file, so a baseline entry for them is not "fixed".
    const diffFilteredFingerprints = new Set<string>();
    let diffLinesWholeFiles = 0;
    if (options.since) {
      const scope = await listChangedFiles(validated.root, options.since, {
        pathEnv,
        outputDir: path.dirname(runDir),
      });
      sinceRef = scope.ref;
      for (const warning of scope.warnings) warnings.push(warning);
      changedFiles = new Set(scope.files);
      // Paths from git and paths from the directory walk can spell one file
      // differently: Unicode normalisation (macOS), and letter case on a
      // case-insensitive file system. Compared in one canonical form, so
      // that a spelling difference never takes a changed file out of scope.
      const caseInsensitive = process.platform === "darwin" || process.platform === "win32";
      const canonical = (file: string): string => {
        const normalized = file.normalize("NFC");
        return caseInsensitive ? normalized.toLowerCase() : normalized;
      };
      const changedCanonical = new Set(scope.files.map(canonical));
      // Submodules and nested repositories are not compared file by file:
      // everything below them is in scope.
      const scopeDirectories = scope.directories.map((dir) => `${canonical(dir)}/`);
      const inScope = (file: string): boolean => {
        const name = canonical(file);
        return changedCanonical.has(name) || scopeDirectories.some((dir) => name.startsWith(dir));
      };
      const beforeFindings = findings.length;
      const beforeHotspots = hotspots.length;
      // History results have their own scope: the range of `--history`.
      findings = findings.filter(
        (finding) => isHistoryEngine(finding.provenance.engine) || inScope(finding.file),
      );
      hotspots = hotspots.filter((hotspot) => inScope(hotspot.file));
      outOfScope =
        beforeFindings - findings.length + (beforeHotspots - hotspots.length);

      // ---- --diff-lines: keep findings that touch a new or changed line ----
      if (options.diffLines === true) {
        const lineScope = await listChangedLines(validated.root, scope.ref, scope.files, {
          pathEnv,
        });
        for (const warning of lineScope.warnings) warnings.push(warning);
        const lineChanges = new Map<string, FileLineChanges>();
        for (const [file, change] of lineScope.files) lineChanges.set(canonical(file), change);
        const touchesChange = (finding: Finding): boolean => {
          // Dependencies and secrets: per file (a manifest or lockfile line
          // is rarely where the risk is introduced; a secret must never be
          // dropped because a neighbouring line changed).
          if (finding.category === "sca" || finding.category === "license" || isCredentialFinding(finding)) return true;
          const change = lineChanges.get(canonical(finding.file));
          // In scope without a line diff (submodule or nested repository).
          if (!change?.lines) return true;
          const start = Math.max(1, finding.startLine);
          const end = Math.max(start, finding.endLine);
          // A file-level finding (line 0 or no range) is kept.
          if (finding.startLine < 1) return true;
          for (let line = start; line <= end; line += 1) {
            if (change.lines.has(line)) return true;
            if (line - start > 10_000) return true;
          }
          return false;
        };
        const beforeLineFindings = findings.length;
        const beforeLineHotspots = hotspots.length;
        findings = findings.filter((finding) => {
          if (touchesChange(finding)) return true;
          diffFilteredFingerprints.add(finding.fingerprint);
          return false;
        });
        hotspots = hotspots.filter(touchesChange);
        diffLinesFiltered =
          beforeLineFindings - findings.length + (beforeLineHotspots - hotspots.length);
        diffLinesWholeFiles = [...lineScope.files.values()].filter((change) => !change.lines).length;
      }
    }

    // ---- Baseline: mark new/existing and compute fixed ----
    let baselineDoc: BaselineDocument | undefined;
    let baselinePath: string | undefined;
    let baselineCounts: BaselineComparison | undefined;
    let baselineFixed: BaselineEntry[] = [];
    if (!noBaseline) {
      const explicit = options.baseline
        ? path.isAbsolute(options.baseline)
          ? path.resolve(options.baseline)
          : path.resolve(validated.root, options.baseline)
        : undefined;
      const defaultPath = path.join(validated.root, ".code-audit-baseline.json");
      const resolved = explicit ?? (fs.lstatSync(defaultPath, { throwIfNoEntry: false }) ? defaultPath : undefined);
      if (resolved) {
        baselineDoc = readBaseline(resolved, { operatorNamed: operatorNamed(options.baseline, resolved) });
        baselinePath = resolved;
        const comparison = compareBaseline(baselineDoc, findings);
        baselineFixed = comparison.fixed.filter(
          (entry) => !diffFilteredFingerprints.has(entry.fingerprint),
        );
        baselineCounts = { ...comparison.counts, fixed: baselineFixed.length };
        findings = findings.map((finding) => {
          const state = comparison.states.get(finding.fingerprint);
          return state ? { ...finding, baselineState: state } : finding;
        });
      }
    }

    // ---- What the audited repository itself contributed to the result ----
    const repositoryControls: RepositoryControls = {
      untrusted,
      baselineFromRepository: baselinePath !== undefined && isInsideRoot(validated.root, baselinePath),
      ignoreFileFromRepository:
        ignorePath !== undefined &&
        fs.existsSync(ignorePath) &&
        isInsideRoot(validated.root, ignorePath),
      // With `--untrusted` only the tool's own `.audit/` directory is left.
      toolOutputFiles: untrusted ? 0 : inv.toolOutput.length + inv.toolOutputUnread,
      vexFromRepository: loadedVex.files.some((file) => file.origin === "repository" && file.statements > 0),
      excludedSourceFiles: inv.excludedSource,
    };
    if (inv.toolOutputUnread > 0) {
      warnings.push(
        `${inv.toolOutputUnread} file(s) recognised as code-audit output were too large or unreadable and were not scanned for secrets`,
      );
    }
    for (const control of EXTERNAL_CONTROL_FILES) {
      // The history scan reads the project's Gitleaks files too (not with
      // --untrusted).
      const historyReads =
        historyPlan?.info !== undefined && !untrusted && control.engines.includes("gitleaks");
      if (untrusted && control.notReadUntrusted) continue;
      if (!control.engines.some((engine) => selected.has(engine)) && !historyReads) continue;
      const present = control.files.filter((name) => fs.existsSync(path.join(validated.root, name)));
      if (present.length > 0) {
        warnings.push(
          `the audited repository supplies ${present.join(" and ")}: ${control.engines.join(" / ")} reads it and may report less because of it (run with --engines builtin, or remove the file from a copy, to rule that out)`,
        );
      }
    }

    // Warnings quote file names of the audited repository: one line each,
    // control characters replaced, capped. (In place: coverage and the run
    // record share this array.)
    for (let index = 0; index < warnings.length; index += 1) {
      warnings[index] = singleLineText(warnings[index] as string, 500);
    }

    const coverage = buildCoverage(
      inv,
      ruleSet,
      ruleScan.scannedFiles,
      secretScan.scannedFiles,
      engines,
      warnings,
      ruleScan.suppressed,
      {
        outOfScope,
        sinceRef,
        changedFileCount: changedFiles?.size ?? 0,
        ...(options.diffLines === true && sinceRef
          ? { diffLines: { filtered: diffLinesFiltered, wholeFiles: diffLinesWholeFiles } }
          : {}),
      },
      !includeTests,
    );
    if (historyCoverage) coverage.history = historyCoverage;
    if (vexSources.length > 0 || refusedVex.length > 0 || (untrusted && repositoryVex.length > 0)) {
      coverage.vex = {
        files: loadedVex.files,
        statements: loadedVex.statements.length,
        suppressed: vexResult.suppressed,
        annotated: vexResult.annotated,
        underInvestigation: vexResult.underInvestigation,
        maxAgeDays: vexMaxAgeDays,
        repositoryFilesRead: !untrusted && options.noRepoVex !== true,
      };
    }

    // The path classification comes from the audited repository. Counts go
    // into the run so every report can show how much it changed.
    const pathContextCounts = countPathContexts(findings);
    const adjustmentCounts = countAdjustments(findings);
    const sourceFiles = inv.files.filter((file) => file.kind === "source");
    const contextSourceFiles = sourceFiles.filter((file) => file.pathContext).length;
    // A project whose code mostly sits in such paths is either laid out
    // unusually or laid out to be overlooked: say it once, in words.
    if (
      !includeTests &&
      pathContextCounts.lowered > 0 &&
      sourceFiles.length >= 4 &&
      contextSourceFiles * 2 > sourceFiles.length
    ) {
      warnings.push(
        `${contextSourceFiles} of ${sourceFiles.length} source files are classified as test, docs, example, vendored or generated by their path; the confidence of ${pathContextCounts.lowered} finding(s) was lowered for that reason (use --include-tests to keep the reported confidence)`,
      );
    }

    const finished = new Date();
    const durationMs = Math.max(0, Date.now() - startedMs);

    // Everything a later `report` / `status` needs to print the same numbers
    // is recorded here: the effective policy in `args`, the baseline result.
    const baselineUsed = Boolean(baselineDoc && baselinePath && baselineCounts);
    const runRecord: Record<string, unknown> = {
      runId,
      tool: {
        name: TOOL_NAME,
        version: TOOL_VERSION,
        node: process.version,
      },
      args: {
        root: validated.input,
        resolvedRoot: validated.root,
        profile,
        formats,
        out: options.out ?? null,
        offline,
        failOn,
        minConfidence,
        failOnExisting: options.failOnExisting === true,
        baselineUsed,
        lang,
        engines: [...selected, ...(imported?.engines ?? [])],
        // The ignore file that was applied (read again by `import --into`).
        ignoreFileApplied: ignorePath ?? null,
        ...(imported
          ? {
              imports: imported.sources.map((source) => ({
                file: path.resolve(source.file),
                sha256: source.sha256,
                bytes: source.bytes,
                engines: source.engines,
                results: source.results,
                imported: source.imported,
                suppressed: source.suppressed,
                dropped: source.dropped,
                rules: source.rules,
              })),
            }
          : {}),
        inlineIgnore: !noInlineIgnore,
        noInlineIgnore,
        includeTests,
        includeDev,
        includePlaceholders,
        untrusted,
        ...(typosquatTransitive ? { typosquatTransitive: true } : {}),
        history: historyOption ? (historyOption.range ?? true) : false,
        ...(verifySecrets ? { verifySecrets: true } : {}),
        // `--untrusted` with an operator's ignore file outside the repository.
        ...(operatorIgnoreFile && explicitIgnoreFile
          ? { operatorIgnoreFile: path.resolve(explicitIgnoreFile) }
          : {}),
        ...(operatorBaseline && explicitBaseline
          ? { operatorBaseline: path.resolve(explicitBaseline) }
          : {}),
        ...(options.diffLines === true ? { diffLines: true } : {}),
        ...(options.failOnLicense === true ? { failOnLicense: true } : {}),
        ...(options.licenseFromInstalled === true ? { licenseFromInstalled: true } : {}),
        ...(options.sbomIncludeTests === true ? { sbomIncludeTests: true } : {}),
        ...(options.sbom ? { sbom: options.sbom } : {}),
        ...(licensePolicy.policy?.source ? { licensePolicy: licensePolicy.policy.source } : {}),
        // VEX files that were read (explicit and from the repository).
        ...(vexSources.length > 0
          ? {
              vex: vexSources.map((source) => ({ file: source.display, origin: source.origin })),
            }
          : {}),
        ...(options.noRepoVex === true ? { noRepoVex: true } : {}),
        ...(untrusted && vexSources.some((source) => source.origin === "operator")
          ? { operatorVex: vexSources.filter((source) => source.origin === "operator").map((source) => source.abs) }
          : {}),
      },
      startedAt: started.toISOString(),
      finishedAt: finished.toISOString(),
      durationMs,
      rulesCount: ruleSet.rules.length,
      rulesDir: ruleSet.rulesDir,
      rulesHash: ruleSetHash(ruleSet),
      repositoryControls,
      externalTools,
      inventory: {
        files: inv.stats.files,
        scannedFiles: inv.stats.scannedFiles,
        partialFiles: inv.stats.partialFiles,
        skippedFiles: inv.stats.skippedFiles,
        loc: inv.stats.loc,
      },
      sca: {
        packages: scaResult.packages.length,
        queriedPackages: scaResult.queriedPackages,
        vulnIds: scaResult.vulnIds,
        unresolvedManifests: scaResult.unresolvedManifests,
        // Counts from the parsers; the report summary is built from these.
        unchecked: scaResult.unchecked ?? [],
        degraded: scaResult.degraded,
      },
      ...(dependencyAnalysis ? { dependencies: dependencyAnalysis.summary } : {}),
      ...(baselineDoc && baselinePath && baselineCounts
        ? {
            baseline: {
              path: baselinePath,
              entries: baselineDoc.entries.length,
              new: baselineCounts.new,
              existing: baselineCounts.existing,
              fixed: baselineCounts.fixed,
            },
            baselineFixed,
          }
        : {}),
      ...(sinceRef
        ? {
            scope: {
              since: sinceRef,
              changedFiles: changedFiles?.size ?? 0,
              ...(options.diffLines === true
                ? {
                    diffLines: true,
                    diffLinesFiltered,
                    diffLinesWholeFiles,
                  }
                : {}),
            },
          }
        : {}),
      warnings,
    };
    // One summary for run.json, findings.json, the reports and the caller.
    const summary = summarizeRun(runRecord, findings, hotspots);
    const { findings: _headlineTotal, ...countFields } = summaryCountFields(summary);
    const run: Record<string, unknown> = {
      ...runRecord,
      ...countFields,
      pathContext: pathContextCounts,
      adjustments: adjustmentCounts,
    };

    // The entry inventory: where the project takes requests. It is not a
    // finding list and feeds no count; a failure leaves a document that says
    // so instead of failing the scan.
    let surfaceDocument: SurfaceDocument;
    try {
      const customRules = options.rulesDir !== undefined ? loadSurfaceRules(options.rulesDir) : undefined;
      // A custom rules directory without entry rules keeps the bundled ones.
      const surfaceRules = customRules && customRules.dir !== undefined ? customRules : loadSurfaceRules(defaultRulesDir());
      surfaceDocument = extractSurface(inv.files, surfaceRules, { runId });
    } catch (error) {
      surfaceDocument = extractSurface([], { rules: [], files: [] }, { runId });
      surfaceDocument.truncated = { reason: "the entry inventory could not be built", droppedEntries: 0, unreadFiles: 0 };
      surfaceDocument.warnings.push(printable(error instanceof Error ? error.message : String(error), 300));
    }
    const entryCoverage = entryCoverageReport(surfaceCoverageOfDocument(surfaceDocument));

    const reportContext = buildReportContext(run, {
      findings,
      hotspots,
      coverage,
      rules: ruleSet.rules,
      ...(entryCoverage ? { entryCoverage } : {}),
    });

    // Line hashes of the files with findings and salted secret value hashes,
    // for `verify-fix` (no source text, no secret). The tool configuration
    // and a digest of what was reported go into run.json.
    // A key with one value: its hash and fragments. A key with several (two
    // secrets of one rule on one line): no whole-value hash, since which
    // finding holds which value is not known (verify-fix is then
    // inconclusive), and the fragments of every value (conservative).
    const secretValueHashes = new Map<string, string>();
    const secretValues = new Map<string, string>();
    for (const [key, values] of secretValuesByKey) {
      if (values.size === 1) {
        const [hash, value] = values.entries().next().value as [string, string | undefined];
        secretValueHashes.set(key, hash);
        if (value !== undefined) secretValues.set(key, value);
      } else {
        const known = [...values.values()].filter((value): value is string => value !== undefined);
        if (known.length > 0) secretValues.set(key, known.join("\n"));
      }
    }
    const snapshotText = `${JSON.stringify(buildLineSnapshot(validated.root, [...findings, ...hotspots], secretValueHashes, undefined, secretValues, inv.files))}\n`;
    run.toolConfig = toolConfigHashes(validated.root, [
      ...(explicitIgnoreFile !== undefined ? [explicitIgnoreFile] : []),
      ...(explicitBaseline !== undefined ? [explicitBaseline] : []),
      ...(licensePolicy.file !== undefined ? [licensePolicy.file] : []),
      // Explicit VEX files outside the root by absolute path; those inside by
      // their relative path (the repository ones are listed by toolConfigHashes).
      ...vexSources.filter((source) => source.origin === "operator" || path.isAbsolute(source.display)).map((source) => source.abs),
      ...vexSources.filter((source) => !path.isAbsolute(source.display)).map((source) => source.display),
    ]);
    run.integrity = {
      records: recordsDigest([...findings, ...hotspots]),
      lines: sha256Hex(snapshotText),
    };
    reportProgress("report");
    // Every file of the run is rendered before the first one is written.
    // With imported results none may exceed what the run store reads
    // (findings.json: half of it); otherwise the import is refused and
    // nothing of the run is written.
    const runFiles: Array<[string, string]> = [
      [LINE_SNAPSHOT_FILE, snapshotText],
      [SURFACE_FILE, `${JSON.stringify(surfaceDocument, null, 2)}\n`],
      ["run.json", `${JSON.stringify(run, null, 2)}\n`],
      ["coverage.json", `${JSON.stringify(coverage, null, 2)}\n`],
      ["findings.json", renderFindingsJson(findingsJsonRun(run), findings, hotspots)],
    ];
    const markdownText =
      formats.includes("md") || formats.includes("html") ? renderMarkdown(reportContext) : "";
    if (formats.includes("md")) runFiles.push(["report.md", markdownText]);
    if (formats.includes("sarif")) runFiles.push(["results.sarif", renderSarif(reportContext)]);
    if (formats.includes("html")) runFiles.push(["report.html", renderHtml(reportContext, markdownText)]);
    if (dependencyAnalysis?.sbom) runFiles.push([dependencyAnalysis.sbom.file, dependencyAnalysis.sbom.text]);
    if (imported) {
      try {
        assertRunFilesFit(runFiles, { readBack: false });
      } catch (error) {
        throw new SarifImportError(
          `${error instanceof Error ? error.message.replace(/^SARIF_RUN_TOO_LARGE: /, "") : "a run file is too large"}`,
          "SARIF_RUN_TOO_LARGE",
        );
      }
    }
    for (const [name, text] of runFiles) writeRunFile(runDir, name, text);

    // --latest-link: plain copies (never a symlink) of the produced report
    // files under `<out>/latest/`, so CI can reference a stable path.
    if (options.latestLink) {
      const produced = ["findings.json"];
      if (formats.includes("md")) produced.push("report.md");
      if (formats.includes("sarif")) produced.push("results.sarif");
      if (formats.includes("html")) produced.push("report.html");
      writeLatestCopies(output, produced);
    }

    const completedState = {
      schemaVersion: 1 as const,
      runId,
      root: validated.root,
      runDir,
      phase: "complete" as const,
      startedAt: started.toISOString(),
      updatedAt: finished.toISOString(),
      finishedAt: finished.toISOString(),
      progress: {
        engine: "complete",
        files: inv.stats.scannedFiles,
        rules: ruleSet.rules.length,
        dependencies: scaResult.packages.length,
      },
      warnings,
    };
    writeRunState(runDir, completedState);
    if (indexed) {
      registerRunIndex(validated.root, {
        runId,
        runDir,
        root: validated.root,
        phase: "complete",
        startedAt: started.toISOString(),
        updatedAt: finished.toISOString(),
      });
    }

    return { runId, runDir, findings, hotspots, coverage, warnings, run, summary, durationMs, externalLicenses };
  }
}