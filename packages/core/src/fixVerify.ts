/**
 * `code-audit verify-fix` / MCP `audit_verify_fix`: after an agent changed
 * the code for a finding, run the engine that reported it again on the
 * working tree and say, objectively, whether the finding is gone.
 *
 * - `fixed`: the file no longer has a hit of the same rule, and the region
 *   around the original lines (their position in the new file, found with a
 *   line diff against the run's line snapshot, +-20 lines) has no hit of a
 *   rule of the same group either; the same vulnerable text was not moved to
 *   another file.
 * - `still_vulnerable`: the same fingerprint is still reported, or the same
 *   rule matches inside the region (a renamed variable, a moved line), or the
 *   same text moved to another file.
 * - `inconclusive`: everything that is neither, with a reason: the file was
 *   removed, is a symbolic link now, is too large or binary, the engine is
 *   not available, the rule now matches elsewhere in the file (a new
 *   finding), only an inline suppression comment hides the hit
 *   (`suppressed-not-fixed`), and so on.
 *
 * code-audit never changes a file and never calls an LLM. Files are read
 * without following symbolic links, paths stay inside the audit root, and
 * external tools run with the same hardening and time limits as in a scan.
 * The result is appended to verdicts.json (`fixes`); the verdicts are not
 * changed.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import {
  createFinding,
  disambiguateFingerprints,
  type Finding,
} from "./finding.js";
import { inventory, MAX_TEXT_FILE_BYTES, type InventoryFile, type InventoryResult } from "./inventory.js";
import { SOURCE_LIKE_LANGUAGES } from "./language.js";
import {
  LINE_SNAPSHOT_FILE,
  LineSnapshotSchema,
  hashLines,
  mapLineRange,
  sha256Hex,
  snapshotHashes,
  type LineSnapshot,
} from "./lineSnapshot.js";
import { TOOL_VERSION } from "./meta.js";
import { PathJailError, resolveInside } from "./pathJail.js";
import { MAX_PATTERN_LINE_LENGTH, redactionsForFile, ruleMatchesFile, scanRules, type LoadedRule, type RuleHit, type RuleSet } from "./rules.js";
import { parseRunFile, MAX_RUN_FILE_BYTES } from "./runSchemas.js";
import {
  RunStoreError,
  effectiveFindings,
  loadRun,
  recordFixChecks,
  requireAuditRoot,
  ruleSetOfRun,
  type FixRecord,
  type LoadedRun,
  type ResolveRunOptions,
} from "./runstore.js";
import { readFileNoFollow, SafeFsError, printable } from "./safeFs.js";
import { runSca, type HttpClient } from "./sca.js";
import { scanSecrets } from "./secrets.js";
import { splitLines } from "./redact.js";
import { findTool } from "./external/discover.js";
import { runGitleaks } from "./external/gitleaks.js";
import { HISTORY_ENGINE } from "./external/gitleaksHistory.js";
import { defaultOpengrepRulesDir } from "./external/opengrepRules.js";
import { runOsvScanner } from "./external/osvScanner.js";
import { runSemgrep } from "./external/semgrep.js";

export const FIX_RESULTS = ["fixed", "still_vulnerable", "inconclusive"] as const;
export type FixResult = (typeof FIX_RESULTS)[number];

/** Lines around the original location that count as "nearby". */
export const FIX_NEARBY_LINES = 20;

/** Machine-readable reasons of a check, with the result each one gives. */
export const FIX_REASONS = {
  "no-match": "fixed",
  "same-fingerprint": "still_vulnerable",
  "nearby-match": "still_vulnerable",
  moved: "still_vulnerable",
  "same-rule-elsewhere": "inconclusive",
  "group-rule-nearby": "inconclusive",
  "suppressed-not-fixed": "inconclusive",
  "rule-no-longer-applies": "inconclusive",
  "engine-config-changed": "inconclusive",
  removed: "inconclusive",
  symlink: "inconclusive",
  "not-a-file": "inconclusive",
  "too-large": "inconclusive",
  binary: "inconclusive",
  "not-scannable": "inconclusive",
  "outside-root": "inconclusive",
  "rule-not-available": "inconclusive",
  "engine-unavailable": "inconclusive",
  "engine-failed": "inconclusive",
  offline: "inconclusive",
  "history-finding": "inconclusive",
  "no-engine": "inconclusive",
} as const satisfies Record<string, FixResult>;
export type FixReason = keyof typeof FIX_REASONS;

export interface FixCheck {
  findingId: string;
  fingerprint: string;
  ruleId: string;
  file: string;
  startLine: number;
  engine: string;
  result: FixResult;
  reason: FixReason;
  /** One line for a person; names the rule, lines and files involved. */
  detail: string;
  /** Fingerprint of the hit that stands where the finding was, when there is one. */
  newFingerprint?: string;
  /** Hits of the re-run that decided the result (at most 5). */
  matches?: Array<{ ruleId: string; file: string; line: number; fingerprint: string }>;
}

export interface VerifyFixOptions extends ResolveRunOptions {
  /** Check every finding of the run whose status is confirmed or likely. */
  all?: boolean;
  /** PATH used to find external tools (default: the process PATH). */
  pathEnv?: string;
  /** No OSV.dev queries: dependency findings are inconclusive. */
  offline?: boolean;
  /** OSV.dev client (tests). */
  http?: HttpClient;
  /** Time limit of each external tool run, in milliseconds. */
  timeoutMs?: number;
  /** Do not append the results to verdicts.json. */
  noRecord?: boolean;
}

export interface VerifyFixResult {
  runId: string;
  runDir: string;
  root: string;
  checks: FixCheck[];
  summary: Record<FixResult, number>;
  /** Records appended to verdicts.json. */
  recorded: number;
  refreshed: string[];
  notices: string[];
}

/** Status of the verdicts `--all` checks. */
const ALL_STATUSES = new Set(["confirmed", "likely"]);

interface CheckHit {
  ruleId: string;
  file: string;
  startLine: number;
  endLine: number;
  fingerprint: string;
  evidence: string;
  /** Hits that may never count (placeholder secrets): only an equal fingerprint does. */
  weak?: boolean;
}

interface Decision {
  result: FixResult;
  reason: FixReason;
  detail: string;
  newFingerprint?: string;
  matches?: CheckHit[];
}

type FileState =
  | { kind: "ok"; abs: string; text: string; buffer: Buffer }
  | { kind: Exclude<FixReason, "no-match">; detail: string };

interface Context {
  run: LoadedRun;
  root: string;
  ruleSet: RuleSet | null;
  snapshot: LineSnapshot | undefined;
  untrusted: boolean;
  scanStartedMs: number;
  options: VerifyFixOptions;
  inventory?: InventoryResult;
  notices: string[];
}

function decision(reason: FixReason, detail: string, extra: Partial<Decision> = {}): Decision {
  return { result: FIX_REASONS[reason], reason, detail, ...extra };
}

/** Whitespace-free evidence: the part of a fingerprint that is not the path. */
function evidenceKey(ruleId: string, evidence: string): string {
  return `${ruleId}\n${evidence.replace(/\s+/g, "")}`;
}

function location(hit: CheckHit): string {
  return `${printable(hit.file, 200)}:${hit.startLine}`;
}

function inventoryOf(context: Context): InventoryResult {
  context.inventory ??= inventory(context.root, { ownRunDirs: [context.run.runDir], untrusted: context.untrusted });
  return context.inventory;
}

/**
 * The file of a finding as it is now: read without following a symbolic
 * link at its path or in a parent that leaves the root, at most the size the
 * inventory reads.
 */
function readCurrentFile(root: string, file: string): FileState {
  if (path.isAbsolute(file) || file.split("/").includes("..")) {
    return { kind: "outside-root", detail: `${printable(file, 200)} is not a path inside the audit root` };
  }
  const abs = path.join(root, ...file.split("/"));
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(abs);
  } catch {
    return { kind: "removed", detail: `${printable(file, 200)} no longer exists (a removed file is not counted as fixed)` };
  }
  if (stat.isSymbolicLink()) {
    return { kind: "symlink", detail: `${printable(file, 200)} is now a symbolic link; it is not followed` };
  }
  if (!stat.isFile()) return { kind: "not-a-file", detail: `${printable(file, 200)} is no longer a regular file` };
  try {
    const resolved = resolveInside(root, file);
    if (path.resolve(resolved) !== path.resolve(abs)) {
      return { kind: "symlink", detail: `a directory on the path of ${printable(file, 200)} is a symbolic link; it is not followed` };
    }
  } catch (error) {
    if (error instanceof PathJailError) {
      return { kind: "outside-root", detail: `${printable(file, 200)} resolves outside the audit root` };
    }
    throw error;
  }
  if (stat.size > MAX_TEXT_FILE_BYTES) {
    return { kind: "too-large", detail: `${printable(file, 200)} is ${stat.size} bytes now, over the ${MAX_TEXT_FILE_BYTES} byte limit of the scan` };
  }
  let buffer: Buffer | undefined;
  try {
    buffer = readFileNoFollow(abs, MAX_TEXT_FILE_BYTES);
  } catch (error) {
    if (error instanceof SafeFsError) {
      const kind = error.code === "SYMLINK" ? "symlink" : error.code === "TOO_LARGE" ? "too-large" : "not-a-file";
      return { kind, detail: `${printable(file, 200)}: ${printable(error.message, 200)}` };
    }
    throw error;
  }
  if (buffer === undefined) {
    return { kind: "removed", detail: `${printable(file, 200)} no longer exists (a removed file is not counted as fixed)` };
  }
  const head = buffer.subarray(0, 8192);
  if (head.includes(0)) return { kind: "binary", detail: `${printable(file, 200)} is a binary file now` };
  return { kind: "ok", abs, text: buffer.toString("utf8"), buffer };
}

function readSnapshot(runDir: string, notices: string[]): LineSnapshot | undefined {
  try {
    const buffer = readFileNoFollow(path.join(runDir, LINE_SNAPSHOT_FILE), MAX_RUN_FILE_BYTES);
    if (buffer === undefined) return undefined;
    return parseRunFile(buffer.toString("utf8"), LineSnapshotSchema, `${LINE_SNAPSHOT_FILE} in ${runDir}`);
  } catch (error) {
    notices.push(`${LINE_SNAPSHOT_FILE} of the run is not usable (${printable(error instanceof Error ? error.message : String(error), 200)}); every finding is checked against its whole file`);
    return undefined;
  }
}

/** The new lines around the finding's original lines; undefined: unknown (no snapshot or no diff). */
function nearbyRegion(context: Context, finding: Finding, text: string): { from: number; to: number } | undefined {
  const entry = context.snapshot?.files[finding.file];
  const salt = context.snapshot?.salt;
  if (!entry || salt === undefined) return undefined;
  const oldHashes = snapshotHashes(entry);
  if (!oldHashes) return undefined;
  const newHashes = hashLines(text, salt);
  let mapped = mapLineRange(oldHashes, newHashes, finding.startLine, finding.endLine);
  if (sha256Hex(text) === entry.sha256) mapped = { from: finding.startLine, to: finding.endLine, exact: true };
  if (!mapped) return undefined;
  return { from: Math.max(1, mapped.from - FIX_NEARBY_LINES), to: mapped.to + FIX_NEARBY_LINES };
}

function overlaps(hit: CheckHit, region: { from: number; to: number }): boolean {
  return hit.endLine >= region.from && hit.startLine <= region.to;
}

/**
 * The verdict on one file from the hits of the re-run there. `hits` are the
 * hits of the rule and of the rules of its group; `region` is the mapped
 * nearby region, or undefined when the lines could not be mapped (then the
 * original lines +-20 decide "nearby" for the same rule, and a group hit
 * anywhere in the file blocks "fixed"). `fileLevel`: dependency findings,
 * where any hit of the same rule in the file is the same finding.
 */
function decide(
  finding: Finding,
  hits: readonly CheckHit[],
  region: { from: number; to: number } | undefined,
  fileLevel = false,
): Decision {
  const same = hits.filter((hit) => hit.ruleId === finding.ruleId);
  const exact = same.find((hit) => hit.fingerprint === finding.fingerprint);
  if (exact) {
    return decision("same-fingerprint", `${finding.ruleId} still reports the same finding at ${location(exact)}`, {
      newFingerprint: exact.fingerprint,
      matches: [exact],
    });
  }
  const strong = same.filter((hit) => !hit.weak);
  const others = hits.filter((hit) => hit.ruleId !== finding.ruleId && !hit.weak);
  if (fileLevel && strong.length > 0) {
    const first = strong[0] as CheckHit;
    return decision("nearby-match", `${finding.ruleId} still matches in ${printable(finding.file, 200)} (${printable(first.evidence, 120)})`, {
      newFingerprint: first.fingerprint,
      matches: strong.slice(0, 5),
    });
  }
  const near = region ?? {
    from: Math.max(1, finding.startLine - FIX_NEARBY_LINES),
    to: finding.endLine + FIX_NEARBY_LINES,
  };
  const nearby = strong.find((hit) => overlaps(hit, near));
  if (nearby) {
    return decision(
      "nearby-match",
      `${finding.ruleId} still matches at ${location(nearby)}, near the original lines ${finding.startLine}-${finding.endLine}` +
        (region ? "" : " (lines not mapped: the run has no line snapshot of the file or the diff was too large)"),
      { newFingerprint: nearby.fingerprint, matches: [nearby] },
    );
  }
  if (strong.length > 0) {
    return decision(
      "same-rule-elsewhere",
      `${finding.ruleId} no longer matches near the original lines but matches elsewhere in the file: ${strong
        .slice(0, 3)
        .map(location)
        .join(", ")} (a new or moved finding; check it)`,
      { matches: strong.slice(0, 5) },
    );
  }
  const group = region ? others.filter((hit) => overlaps(hit, region)) : others;
  if (group.length > 0 && !fileLevel) {
    const first = group[0] as CheckHit;
    return decision(
      "group-rule-nearby",
      `${finding.ruleId} no longer matches, but ${first.ruleId} of the same group matches at ${location(first)}` +
        (region ? "" : " (lines not mapped: every hit of the group in the file counts)"),
      { matches: group.slice(0, 5) },
    );
  }
  if (group.length > 0 && fileLevel) {
    const first = group[0] as CheckHit;
    return decision("group-rule-nearby", `${finding.ruleId} is gone, but ${first.ruleId} is reported for the same dependency in ${printable(finding.file, 200)}`, {
      matches: group.slice(0, 5),
    });
  }
  return decision("no-match", `${finding.ruleId} no longer matches ${printable(finding.file, 200)}${region || fileLevel ? "" : " (checked against the whole file)"}`);
}

/** Built-in rule hits as the scan turns them into fingerprints. */
function hitsToChecks(hits: readonly RuleHit[]): CheckHit[] {
  const findings = hits.map((hit) =>
    createFinding({
      ruleId: hit.rule.id,
      title: hit.rule.title,
      category: SOURCE_LIKE_LANGUAGES.includes(hit.file.language) ? "sast" : "config",
      severity: hit.rule.severity,
      kind: hit.rule.kind,
      file: hit.file.relPath,
      startLine: hit.line,
      evidence: hit.evidence,
      remediation: hit.rule.remediation,
      provenance: { engine: "builtin-rules", rule: hit.rule.id, version: TOOL_VERSION },
    }),
  );
  return disambiguateFingerprints(findings).map((finding) => ({
    ruleId: finding.ruleId,
    file: finding.file,
    startLine: finding.startLine,
    endLine: finding.endLine,
    fingerprint: finding.fingerprint,
    evidence: finding.evidence,
  }));
}

function findingsToChecks(findings: readonly Finding[]): CheckHit[] {
  return disambiguateFingerprints([...findings]).map((finding) => ({
    ruleId: finding.ruleId,
    file: finding.file,
    startLine: finding.startLine,
    endLine: finding.endLine,
    fingerprint: finding.fingerprint,
    evidence: finding.evidence,
    ...(finding.adjustments?.includes("placeholder-value") ? { weak: true } : {}),
  }));
}

/** The same rule and the same text in another file: the code was moved, not fixed. */
function movedTo(finding: Finding, elsewhere: readonly CheckHit[]): Decision | undefined {
  const key = evidenceKey(finding.ruleId, finding.evidence);
  const moved = elsewhere.find((hit) => hit.file !== finding.file && evidenceKey(hit.ruleId, hit.evidence) === key);
  if (!moved) return undefined;
  return decision("moved", `${finding.ruleId} reports the same code in another file: ${location(moved)}`, {
    newFingerprint: moved.fingerprint,
    matches: [moved],
  });
}

/** True when a line of `lines` matches `pattern` (over-long lines fail open: true). */
function anyLine(lines: readonly string[], pattern: RegExp): boolean {
  return lines.some((line) => line.length > MAX_PATTERN_LINE_LENGTH || pattern.test(line));
}

/** Why the rule no longer applies to the file, or undefined when it does. */
function ruleGate(rule: LoadedRule, entry: InventoryFile, text: string): string | undefined {
  if (!ruleMatchesFile(rule, entry)) {
    return `${rule.id} no longer applies to ${printable(entry.relPath, 200)} (its language, path or skill tree changed)`;
  }
  const lines = splitLines(text);
  if (rule.compiled.filePattern && !anyLine(lines, rule.compiled.filePattern)) {
    return `${rule.id} no longer applies to ${printable(entry.relPath, 200)}: no line matches the rule's filePattern any more; check by hand that the change fixed the code rather than the file-level condition`;
  }
  if (rule.compiled.fileAbsentPattern && anyLine(lines, rule.compiled.fileAbsentPattern)) {
    return `${rule.id} no longer applies to ${printable(entry.relPath, 200)}: a line now matches the rule's fileAbsentPattern; check by hand that the change fixed the code rather than the file-level condition`;
  }
  return undefined;
}

/** An inventory entry for the file, or the decision when the scan would not read it now. */
function inventoryEntry(context: Context, finding: Finding): InventoryFile | Decision {
  const inv = inventoryOf(context);
  const entry = inv.files.find((candidate) => candidate.relPath === finding.file);
  if (entry) return entry;
  const skipped = inv.skipped.find((candidate) => candidate.relPath === finding.file);
  return decision(
    "not-scannable",
    `the scan would not read ${printable(finding.file, 200)} now${skipped ? ` (${printable(skipped.reason, 120)})` : ""}`,
  );
}

async function checkBuiltinRule(context: Context, finding: Finding, file: FileState & { kind: "ok" }): Promise<Decision> {
  const ruleSet = context.ruleSet;
  const rule = ruleSet?.rules.find((candidate) => candidate.id === finding.ruleId);
  if (!ruleSet || !rule) {
    return decision("rule-not-available", `rule ${printable(finding.ruleId, 100)} is not in the rule set in use`);
  }
  const entryOrDecision = inventoryEntry(context, finding);
  if (!("relPath" in entryOrDecision)) return entryOrDecision;
  const entry = entryOrDecision;
  if (!entry.scannable || entry.language === "unknown") {
    return decision("not-scannable", `${printable(finding.file, 200)} is not matched against rules now`);
  }
  const group = rule.group
    ? ruleSet.rules.filter((candidate) => candidate.group === rule.group)
    : [rule];
  const restricted: RuleSet = { ...ruleSet, rules: group };
  const raw = scanRules([entry], restricted, { inlineIgnore: false });
  const region = nearbyRegion(context, finding, file.text);
  const plain = decide(finding, hitsToChecks(raw.hits), region);
  if (plain.result !== "fixed") {
    // Suppression is not a fix: the same scan with the comments honoured.
    const honoured = scanRules([entry], restricted, { inlineIgnore: true });
    const withComments = decide(finding, hitsToChecks(honoured.hits), region);
    if (withComments.result === "fixed") {
      return decision(
        "suppressed-not-fixed",
        `${finding.ruleId} still matches ${printable(finding.file, 200)}; only a code-audit:ignore comment hides it (a suppression is not a fix)`,
        { matches: plain.matches, ...(plain.newFingerprint ? { newFingerprint: plain.newFingerprint } : {}) },
      );
    }
    return plain;
  }
  const gate = ruleGate(rule, entry, file.text);
  if (gate) return decision("rule-no-longer-applies", gate);
  // Moved to another file: the rule (only) over the rest of the tree.
  const inv = inventoryOf(context);
  const others = inv.files.filter((candidate) => candidate.relPath !== entry.relPath);
  const elsewhere = scanRules(others, { ...ruleSet, rules: [rule] }, { inlineIgnore: false });
  return movedTo(finding, hitsToChecks(elsewhere.hits)) ?? plain;
}

async function checkBuiltinSecret(context: Context, finding: Finding, file: FileState & { kind: "ok" }): Promise<Decision> {
  const entryOrDecision = inventoryEntry(context, finding);
  if (!("relPath" in entryOrDecision)) return entryOrDecision;
  const entry = entryOrDecision;
  const ruleSet = context.ruleSet;
  const redactions = (target: InventoryFile): ReturnType<typeof redactionsForFile> | undefined =>
    ruleSet ? redactionsForFile(target, ruleSet) : undefined;
  const result = scanSecrets([entry], { lineRedactions: () => redactions(entry) });
  const hits = findingsToChecks(result.findings);
  const region = nearbyRegion(context, finding, file.text);
  const plain = decide(finding, hits, region);
  if (plain.result !== "fixed") return plain;
  const inv = inventoryOf(context);
  const others = inv.files.filter((candidate) => candidate.relPath !== entry.relPath);
  const byPath = new Map(others.map((candidate) => [candidate.relPath, candidate]));
  const elsewhere = scanSecrets(others, {
    lineRedactions: (relPath) => {
      const target = byPath.get(relPath);
      return target ? redactions(target) : undefined;
    },
  });
  const moved = movedTo(finding, findingsToChecks(elsewhere.findings));
  if (moved) return moved;
  return { ...plain, detail: `${plain.detail}; a secret that was committed stays in the git history: rotate it` };
}

/** An engine configuration file of the repository changed after the scan. */
function configChangedSince(context: Context, names: readonly string[]): string | undefined {
  for (const name of names) {
    try {
      const stat = fs.lstatSync(path.join(context.root, name));
      if (stat.mtimeMs > context.scanStartedMs) return name;
    } catch {
      // not present
    }
  }
  return undefined;
}

async function checkGitleaks(context: Context, finding: Finding, file: FileState & { kind: "ok" }): Promise<Decision> {
  const info = await findTool("gitleaks", { pathEnv: context.options.pathEnv });
  if (!info) return decision("engine-unavailable", "gitleaks is not installed (not found on PATH)");
  const result = await runGitleaks({
    root: context.root,
    toolPath: info.path,
    version: info.version,
    timeoutMs: context.options.timeoutMs,
  });
  if (result.outcome.timedOut || result.outcome.exitCode !== 0) {
    return decision("engine-failed", `gitleaks ${result.outcome.timedOut ? "timed out" : `exited with code ${result.outcome.exitCode}`}`);
  }
  const inFile = result.findings.filter((candidate) => candidate.file === finding.file);
  const region = nearbyRegion(context, finding, file.text);
  const plain = decide(finding, findingsToChecks(inFile), region);
  if (plain.result !== "fixed") return plain;
  if (/gitleaks:allow/i.test(file.text)) {
    return decision("suppressed-not-fixed", `${printable(finding.file, 200)} holds a gitleaks:allow comment; a suppression is not a fix`);
  }
  const changed = configChangedSince(context, [".gitleaks.toml", ".gitleaksignore"]);
  if (changed) {
    return decision("engine-config-changed", `${changed} was changed after the scan; gitleaks reads it, so the finding may only be hidden`);
  }
  const moved = movedTo(finding, findingsToChecks(result.findings.filter((candidate) => candidate.file !== finding.file)));
  if (moved) return moved;
  return { ...plain, detail: `${plain.detail}; a secret that was committed stays in the git history: rotate it` };
}

/** The raw rule with this id from the Opengrep rules directory, or undefined. */
function opengrepRule(rulesDir: string, ruleId: string): unknown {
  const walk = (dir: string): string[] => {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        for (const nested of walk(abs)) out.push(nested);
      }
      else if (entry.isFile() && /\.ya?ml$/.test(entry.name)) out.push(abs);
    }
    return out;
  };
  let files: string[];
  try {
    files = walk(rulesDir).sort();
  } catch {
    return undefined;
  }
  for (const file of files) {
    let document: unknown;
    try {
      document = parseYaml(fs.readFileSync(file, "utf8"));
    } catch {
      continue;
    }
    const rules = (document as { rules?: unknown } | null)?.rules;
    if (!Array.isArray(rules)) continue;
    const found = rules.find((rule) => (rule as { id?: unknown } | null)?.id === ruleId);
    if (found) return found;
  }
  return undefined;
}

async function checkSast(
  context: Context,
  finding: Finding,
  file: FileState & { kind: "ok" },
  engine: "opengrep" | "semgrep",
): Promise<Decision> {
  const info = await findTool(engine, { pathEnv: context.options.pathEnv });
  if (!info) return decision("engine-unavailable", `${engine} is not installed (not found on PATH)`);
  const rule = opengrepRule(defaultOpengrepRulesDir(), finding.ruleId);
  if (!rule) return decision("rule-not-available", `rule ${printable(finding.ruleId, 100)} is not in the Opengrep rules in use`);
  // Only this rule, only this file.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-verify-"));
  try {
    fs.writeFileSync(path.join(dir, "rule.yml"), stringifyYaml({ rules: [rule] }), { mode: 0o600 });
    const result = await runSemgrep({
      root: context.root,
      toolPath: info.path,
      engine,
      rulesDir: dir,
      version: info.version,
      targets: [file.abs],
      timeoutMs: context.options.timeoutMs,
    });
    if (!result.ok) {
      return decision("engine-failed", `${engine} ${result.outcome.timedOut ? "timed out" : `exited with code ${result.outcome.exitCode}`}`);
    }
    const inFile = result.findings.filter((candidate) => candidate.file === finding.file && candidate.ruleId === finding.ruleId);
    const region = nearbyRegion(context, finding, file.text);
    const plain = decide(finding, findingsToChecks(inFile), region);
    if (plain.result !== "fixed") return plain;
    if (/\bnosem(?:grep)?\b/i.test(file.text)) {
      return decision("suppressed-not-fixed", `${printable(finding.file, 200)} holds a nosemgrep comment; a suppression is not a fix`);
    }
    const changed = configChangedSince(context, [".semgrepignore"]);
    if (changed) {
      return decision("engine-config-changed", `${changed} was changed after the scan; ${engine} reads it, so the finding may only be hidden`);
    }
    return plain;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Dependency findings of the same package in the same file. */
function samePackage(finding: Finding, candidates: readonly Finding[]): Finding[] {
  const name = (finding.package ?? "").toLowerCase();
  return candidates.filter(
    (candidate) => candidate.file === finding.file && (candidate.package ?? "").toLowerCase() === name,
  );
}

async function checkSca(context: Context, finding: Finding): Promise<Decision> {
  if (context.options.offline) {
    return decision("offline", "dependency advisories need OSV.dev, and this check runs offline");
  }
  const inv = inventoryOf(context);
  const restricted: InventoryResult = {
    ...inv,
    files: inv.files.filter((candidate) => candidate.relPath === finding.file),
    lockfiles: inv.lockfiles.filter((candidate) => candidate.relPath === finding.file),
    manifests: inv.manifests.filter((candidate) => candidate.relPath === finding.file),
  };
  if (restricted.lockfiles.length === 0 && restricted.manifests.length === 0) {
    return decision("not-scannable", `${printable(finding.file, 200)} is no longer read as a dependency file`);
  }
  const result = await runSca({
    root: context.root,
    inventory: restricted,
    offline: false,
    http: context.options.http,
    timeoutMs: context.options.timeoutMs ?? 10_000,
  });
  if (result.degraded) return decision("engine-failed", "the OSV.dev queries did not complete");
  const hits = findingsToChecks(samePackage(finding, result.findings));
  const present = result.packages.some(
    (pkg) => pkg.file === finding.file && pkg.name.toLowerCase() === (finding.package ?? "").toLowerCase(),
  );
  const outcome = decide(finding, hits, undefined, true);
  if (outcome.result === "fixed") {
    return {
      ...outcome,
      detail: present
        ? `${printable(finding.package ?? "", 100)} in ${printable(finding.file, 200)} has no advisory ${printable(finding.advisoryId ?? finding.ruleId, 60)} any more`
        : `${printable(finding.package ?? "", 100)} is no longer listed in ${printable(finding.file, 200)}`,
    };
  }
  return outcome;
}

async function checkOsvScanner(context: Context, finding: Finding): Promise<Decision> {
  if (context.options.offline) {
    return decision("offline", "dependency advisories need OSV.dev, and this check runs offline");
  }
  const info = await findTool("osv-scanner", { pathEnv: context.options.pathEnv });
  if (!info) return decision("engine-unavailable", "osv-scanner is not installed (not found on PATH)");
  const result = await runOsvScanner({
    root: context.root,
    toolPath: info.path,
    version: info.version,
    offline: false,
    timeoutMs: context.options.timeoutMs,
  });
  if (!result.ok) return decision("engine-failed", `osv-scanner ${result.outcome.timedOut ? "timed out" : `exited with code ${result.outcome.exitCode}`}`);
  const changed = configChangedSince(context, ["osv-scanner.toml"]);
  const outcome = decide(finding, findingsToChecks(samePackage(finding, result.findings)), undefined, true);
  if (outcome.result === "fixed" && changed) {
    return decision("engine-config-changed", `${changed} was changed after the scan; osv-scanner reads it, so the finding may only be hidden`);
  }
  return outcome;
}

async function checkFinding(context: Context, finding: Finding): Promise<Decision> {
  const engine = finding.provenance.engine;
  if (engine === HISTORY_ENGINE) {
    return decision(
      "history-finding",
      "the secret was found in the git history; changing the working tree does not remove it: rotate the credential",
    );
  }
  const known = new Set(["builtin-rules", "builtin-secrets", "gitleaks", "opengrep", "semgrep", "osv", "osv-scanner"]);
  const agentRule =
    engine === "agent" && context.ruleSet?.rules.some((rule) => rule.id === finding.ruleId) === true;
  if (!known.has(engine) && !agentRule) {
    return decision("no-engine", `no engine to re-run for a finding of ${printable(engine, 60)}`);
  }
  if (finding.kind === "finding" && finding.startLine < 1) {
    return decision("no-engine", "the finding has no line to check");
  }
  const file = readCurrentFile(context.root, finding.file);
  if (file.kind !== "ok") {
    // A removed file: the same code may have moved elsewhere.
    if (file.kind === "removed" && (engine === "builtin-rules" || agentRule)) {
      const rule = context.ruleSet?.rules.find((candidate) => candidate.id === finding.ruleId);
      if (rule && context.ruleSet) {
        const elsewhere = scanRules(inventoryOf(context).files, { ...context.ruleSet, rules: [rule] }, { inlineIgnore: false });
        const moved = movedTo(finding, hitsToChecks(elsewhere.hits));
        if (moved) return moved;
      }
    }
    return decision(file.kind, file.detail);
  }
  switch (engine) {
    case "builtin-secrets":
      return checkBuiltinSecret(context, finding, file);
    case "gitleaks":
      return checkGitleaks(context, finding, file);
    case "opengrep":
    case "semgrep":
      return checkSast(context, finding, file, engine);
    case "osv":
      return checkSca(context, finding);
    case "osv-scanner":
      return checkOsvScanner(context, finding);
    default:
      return checkBuiltinRule(context, finding, file);
  }
}

function findTarget(run: LoadedRun, target: string): Finding {
  const records = [...effectiveFindings(run), ...run.hotspots];
  const found =
    records.find((finding) => finding.id === target) ??
    records.find((finding) => finding.fingerprint === target);
  if (!found) throw new RunStoreError(`finding not found by id or fingerprint: ${printable(target, 100)}`, "FINDING_NOT_FOUND");
  return found;
}

/**
 * Verify the fix of one finding (`target`: id or fingerprint) or, with
 * `all`, of every finding of the run whose status is confirmed or likely.
 */
export async function verifyFix(
  ref: string,
  target: string | undefined,
  options: VerifyFixOptions = {},
): Promise<VerifyFixResult> {
  if ((target === undefined || target === "") === (options.all !== true)) {
    throw new RunStoreError("name one finding id, or pass --all (MCP: all: true), not both", "INVALID_ARGUMENT");
  }
  const run = loadRun(ref, options);
  if (run.state && run.state.phase !== "complete") {
    throw new RunStoreError(`run ${run.runId} is ${run.state.phase}; verify a finished run`, "RUN_NOT_READY");
  }
  const root = requireAuditRoot(run);
  const notices = [...run.notices];
  const args = (run.run.args ?? {}) as Record<string, unknown>;
  const started = typeof run.run.startedAt === "string" ? Date.parse(run.run.startedAt) : Number.NaN;
  const context: Context = {
    run,
    root,
    ruleSet: ruleSetOfRun(run),
    snapshot: readSnapshot(run.runDir, notices),
    untrusted: args.untrusted === true,
    scanStartedMs: Number.isFinite(started) ? started : 0,
    options,
    notices,
  };
  if (!context.snapshot) {
    notices.push(
      `the run has no ${LINE_SNAPSHOT_FILE} (written by code-audit 0.5.0 and later): lines are not mapped, so a hit of the group anywhere in a file keeps a finding from counting as fixed`,
    );
  }
  const targets = options.all
    ? effectiveFindings(run).filter((finding) => ALL_STATUSES.has(finding.status))
    : [findTarget(run, target as string)];
  const checks: FixCheck[] = [];
  for (const finding of targets) {
    const outcome = await checkFinding(context, finding);
    checks.push({
      findingId: finding.id,
      fingerprint: finding.fingerprint,
      ruleId: finding.ruleId,
      file: finding.file,
      startLine: finding.startLine,
      engine: finding.provenance.engine,
      result: outcome.result,
      reason: outcome.reason,
      detail: outcome.detail,
      ...(outcome.newFingerprint && outcome.newFingerprint !== finding.fingerprint
        ? { newFingerprint: outcome.newFingerprint }
        : {}),
      ...(outcome.matches?.length
        ? {
            matches: outcome.matches.slice(0, 5).map((hit) => ({
              ruleId: hit.ruleId,
              file: hit.file,
              line: hit.startLine,
              fingerprint: hit.fingerprint,
            })),
          }
        : {}),
    });
  }
  const summary: Record<FixResult, number> = { fixed: 0, still_vulnerable: 0, inconclusive: 0 };
  for (const check of checks) summary[check.result] += 1;
  let recorded = 0;
  let refreshed: string[] = [];
  if (!options.noRecord && checks.length > 0) {
    const checkedAt = new Date().toISOString();
    const records: FixRecord[] = checks.map((check) => ({
      type: "fix",
      fingerprint: check.fingerprint,
      findingId: check.findingId,
      ruleId: check.ruleId,
      file: check.file,
      result: check.result,
      reason: check.reason,
      checkedAt,
      engine: check.engine,
      detail: check.detail,
      ...(check.newFingerprint ? { newFingerprint: check.newFingerprint } : {}),
    }));
    const written = recordFixChecks(ref, records, options);
    recorded = written.recorded;
    refreshed = written.refreshed;
    for (const notice of written.notices) notices.push(notice);
  }
  return {
    runId: run.runId,
    runDir: run.runDir,
    root,
    checks,
    summary,
    recorded,
    refreshed,
    notices: [...new Set(notices)],
  };
}
