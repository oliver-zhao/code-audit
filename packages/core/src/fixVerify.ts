/**
 * `code-audit verify-fix` / MCP `audit_verify_fix`: after an agent changed
 * the code for a finding, run the engine that reported it again and say what
 * the scanner sees now. A pattern re-scan can never prove a fix, so the
 * results are:
 *
 * - `still_vulnerable`: the same finding is still reported, the rule (or a
 *   rule of its group) matches near the original lines, a hit of the rule or
 *   its group that the run did not report appears anywhere in the project
 *   (moved or new code), the same secret value is anywhere in the project
 *   (also base64 or hex encoded), or the dependency is still present at an
 *   affected version.
 * - `not_detected`: the scanner no longer finds it. That is NOT proof of a
 *   fix: whoever changed the code must read the change and say what it
 *   changed. A `residue` warning (the API the rule is about still appears
 *   near the original lines, or the file aliases it) makes it fail too.
 * - `inconclusive`: neither could be shown, with a reason.
 *
 * This command never changes a file of the audited project (the one command
 * that does is `code-audit fix --apply`, see dependencyFix.ts) and never
 * calls an LLM. Files are read
 * without following symbolic links, paths stay inside the audit root,
 * external tools run with the hardening and time limits of a scan. Results
 * are appended to verdicts.json (`fixes`); the verdicts are not changed.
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
import { detectLanguage, SOURCE_LIKE_LANGUAGES } from "./language.js";
import {
  FragmentHasher,
  LINE_SNAPSHOT_FILE,
  LineSnapshotSchema,
  hashLines,
  mapLineRange,
  recordsDigest,
  saltedSecretHash,
  sha256Hex,
  snapshotHashes,
  toolConfigHashes,
  type LineSnapshot,
} from "./lineSnapshot.js";
import { TOOL_VERSION } from "./meta.js";
import { PathJailError, resolveInside } from "./pathJail.js";
import {
  MAX_PATTERN_LINE_LENGTH,
  redactionsForFile,
  ruleMatchesFile,
  scanRules,
  type LoadedRule,
  type RuleHit,
  type RuleSet,
} from "./rules.js";
import { parseRunFile, MAX_RUN_FILE_BYTES } from "./runSchemas.js";
import {
  RunStoreError,
  effectiveFindings,
  loadRun,
  recordFixChecks,
  requireAuditRoot,
  ruleSetHash,
  ruleSetOfRun,
  scanRecordsOf,
  type FixRecord,
  type LoadedRun,
  type ResolveRunOptions,
} from "./runstore.js";
import { readFileNoFollow, SafeFsError, printable } from "./safeFs.js";
import { isMavenResolvedListName } from "./mavenResolved.js";
import { normalizePackageName, runSca, versionComparator, type HttpClient } from "./sca.js";
import { scanSecrets } from "./secrets.js";
import { redactText, splitLines } from "./redact.js";
import { findTool } from "./external/discover.js";
import { runGitleaks, secretHash } from "./external/gitleaks.js";
import { isHistoryEngine } from "./external/gitleaksHistory.js";
import { runTrufflehog } from "./external/trufflehog.js";
import { runOsvScanner } from "./external/osvScanner.js";
import { defaultOpengrepRulesDir } from "./external/opengrepRules.js";
import { runSemgrep } from "./external/semgrep.js";

export const FIX_RESULTS = ["still_vulnerable", "not_detected", "inconclusive"] as const;
export type FixResult = (typeof FIX_RESULTS)[number];

/** Lines around the original location that count as "nearby". */
export const FIX_NEARBY_LINES = 20;
/** Files read for the project-wide passes at most this large; larger ones make a check inconclusive. */
export const VERIFY_MAX_FILE_BYTES = 16 * 1024 * 1024;

/** Machine-readable reasons of a check, with the result each one gives. */
export const FIX_REASONS = {
  "no-match": "not_detected",
  "same-fingerprint": "still_vulnerable",
  "nearby-match": "still_vulnerable",
  "moved-or-new": "still_vulnerable",
  "value-still-present": "still_vulnerable",
  "dependency-still-affected": "still_vulnerable",
  "group-rule-nearby": "inconclusive",
  "suppressed-not-fixed": "inconclusive",
  "rule-no-longer-applies": "inconclusive",
  "tool-config-changed": "inconclusive",
  "run-files-modified": "inconclusive",
  "rules-changed": "inconclusive",
  "unread-files": "inconclusive",
  "no-value-hash": "inconclusive",
  unpinned: "inconclusive",
  "pinned-outside-manifests": "inconclusive",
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
  "hotspot-rule": "inconclusive",
} as const satisfies Record<string, FixResult>;
export type FixReason = keyof typeof FIX_REASONS;

/** A trace of the dangerous API near a finding the rule no longer matches. */
export interface ResidueWarning {
  /** `token`: a residue token in the region; `indirection`: aliasing or dynamic access of it in the file. */
  kind: "token" | "indirection";
  token: string;
  line: number;
  /** Set when the warning is about another file than the finding's. */
  file?: string;
}

export interface FixCheck {
  findingId: string;
  fingerprint: string;
  ruleId: string;
  file: string;
  /** For a `resolvedBy` record only the manifest's first line: print the file alone. */
  startLine: number;
  /** The record is a dependency version this engine resolved from the manifest (no line of its own). */
  resolvedBy?: string;
  engine: string;
  result: FixResult;
  reason: FixReason;
  /** One line for a person; names the rule, lines and files involved. */
  detail: string;
  /** SHA-256 of the file as it was checked (absent when it could not be read). */
  fileSha256?: string;
  /** Fingerprint of the hit that stands where the finding was, when there is one. */
  newFingerprint?: string;
  /** Hits that decided the result (at most 5). */
  matches?: Array<{ ruleId: string; file: string; line: number; fingerprint: string }>;
  /** `not_detected` only: what of the rule's API is still there (at most 10). */
  residue?: ResidueWarning[];
  /** True only for `not_detected` without residue: the check has nothing more to say. */
  passed: boolean;
}

export interface VerifyFixOptions extends ResolveRunOptions {
  /** Check every finding of the run whose status is confirmed or likely. */
  all?: boolean;
  /** PATH used to find external tools (default: the process PATH). */
  pathEnv?: string;
  /** No OSV.dev queries. */
  offline?: boolean;
  /** OSV.dev client (tests). */
  http?: HttpClient;
  /** Time limit of each external tool run, in milliseconds. */
  timeoutMs?: number;
  /** Do not append the results to verdicts.json. */
  noRecord?: boolean;
  /** Accept a rule set that differs from the one the run was scanned with. */
  allowRulesChange?: boolean;
}

export interface VerifyFixResult {
  runId: string;
  /** Set when `--all` had nothing to check: what to do instead. */
  hint?: string;
  runDir: string;
  root: string;
  checks: FixCheck[];
  summary: Record<FixResult, number> & { residue: number };
  /** True when every check is `not_detected` without residue (the CLI's exit code 0). */
  passed: boolean;
  /** Records appended to verdicts.json. */
  recorded: number;
  refreshed: string[];
  notices: string[];
}

const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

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
  residue?: ResidueWarning[];
}

type FileState =
  | { kind: "ok"; abs: string; text: string; sha256: string }
  | { kind: Exclude<FixReason, "no-match">; detail: string };

interface Context {
  run: LoadedRun;
  root: string;
  ruleSet: RuleSet | null;
  snapshot: LineSnapshot | undefined;
  options: VerifyFixOptions;
  /** Inventory built like `--untrusted` (default-excluded directories included). */
  inventory?: InventoryResult;
  /** `extendedFiles`: the inventory plus shebang scripts and backup copies. */
  extended?: InventoryFile[];
  /** Fingerprints of every record of the run (any status). */
  reported: Set<string>;
  notices: string[];
  /**
   * The one osv-scanner run of this verify-fix call, shared by every
   * resolved record (started by the first one that needs it).
   */
  osvScan?: Promise<OsvRerun>;
}

type OsvRerun =
  | { kind: "unavailable" }
  | { kind: "done"; result: Awaited<ReturnType<typeof runOsvScanner>> };

function decision(reason: FixReason, detail: string, extra: Partial<Decision> = {}): Decision {
  return { result: FIX_REASONS[reason], reason, detail, ...extra };
}

function location(hit: CheckHit): string {
  return `${printable(hit.file, 200)}:${hit.startLine}`;
}

function inventoryOf(context: Context): InventoryResult {
  context.inventory ??= inventory(context.root, { ownRunDirs: [context.run.runDir], untrusted: true });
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
    return { kind: "removed", detail: `${printable(file, 200)} no longer exists (a removed file is not counted as not detected)` };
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
    return { kind: "removed", detail: `${printable(file, 200)} no longer exists (a removed file is not counted as not detected)` };
  }
  if (buffer.subarray(0, 8192).includes(0)) return { kind: "binary", detail: `${printable(file, 200)} is a binary file now` };
  return { kind: "ok", abs, text: buffer.toString("utf8"), sha256: sha256Hex(buffer.toString("utf8")) };
}

/** lines.json of a run, validated; undefined (with a notice) when missing or unusable. */
export function readLineSnapshot(runDir: string, notices: string[]): LineSnapshot | undefined {
  return readSnapshot(runDir, notices);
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
  let mapped = mapLineRange(oldHashes, hashLines(text, salt), finding.startLine, finding.endLine);
  if (sha256Hex(text) === entry.sha256) mapped = { from: finding.startLine, to: finding.endLine, exact: true };
  if (!mapped) return undefined;
  return { from: Math.max(1, mapped.from - FIX_NEARBY_LINES), to: mapped.to + FIX_NEARBY_LINES };
}

/** The region used when the lines cannot be mapped: the original lines +-20. */
function unmappedRegion(finding: Finding): { from: number; to: number } {
  return { from: Math.max(1, finding.startLine - FIX_NEARBY_LINES), to: finding.endLine + FIX_NEARBY_LINES };
}

function overlaps(hit: CheckHit, region: { from: number; to: number }): boolean {
  return hit.endLine >= region.from && hit.startLine <= region.to;
}

/**
 * The verdict on the finding's own file from the hits of the re-run there
 * (the rule and the rules of its group). Hits of other findings the run
 * reported are not this finding; a new hit elsewhere in the file is left to
 * the project-wide pass (`newHits`).
 */
function decideInFile(
  context: Context,
  finding: Finding,
  hits: readonly CheckHit[],
  region: { from: number; to: number } | undefined,
): Decision {
  const same = hits.filter((hit) => hit.ruleId === finding.ruleId);
  const exact = same.find((hit) => hit.fingerprint === finding.fingerprint);
  if (exact) {
    return decision("same-fingerprint", `${finding.ruleId} still reports the same finding at ${location(exact)}`, {
      newFingerprint: exact.fingerprint,
      matches: [exact],
    });
  }
  const near = region ?? unmappedRegion(finding);
  const nearby = same.find((hit) => !hit.weak && overlaps(hit, near) && !context.reported.has(hit.fingerprint));
  if (nearby) {
    return decision(
      "nearby-match",
      `${finding.ruleId} still matches at ${location(nearby)}, near the original lines ${finding.startLine}-${finding.endLine}` +
        (region ? "" : " (lines not mapped: the run has no line snapshot of the file or the diff was too large)"),
      { newFingerprint: nearby.fingerprint, matches: [nearby] },
    );
  }
  const group = hits.filter(
    (hit) => hit.ruleId !== finding.ruleId && !hit.weak && overlaps(hit, near) && !context.reported.has(hit.fingerprint),
  );
  if (group.length > 0) {
    const first = group[0] as CheckHit;
    return decision("nearby-match", `${finding.ruleId} no longer matches, but ${first.ruleId} of the same group matches at ${location(first)}`, {
      newFingerprint: first.fingerprint,
      matches: group.slice(0, 5),
    });
  }
  const sibling = hits.find((hit) => !hit.weak && overlaps(hit, near) && hit.ruleId !== finding.ruleId);
  if (sibling) {
    return decision(
      "group-rule-nearby",
      `${finding.ruleId} no longer matches; ${sibling.ruleId} of the same group, reported by the run as another finding, matches at ${location(sibling)}`,
      { matches: [sibling] },
    );
  }
  return decision("no-match", `${finding.ruleId} no longer finds it in ${printable(finding.file, 200)}${region ? "" : " (lines not mapped)"}`);
}

/** Hits anywhere that the run did not report: moved or new code. */
function newHits(context: Context, finding: Finding, hits: readonly CheckHit[]): Decision | undefined {
  const fresh = hits.filter((hit) => !hit.weak && hit.fingerprint !== finding.fingerprint && !context.reported.has(hit.fingerprint));
  if (fresh.length === 0) return undefined;
  const first = fresh[0] as CheckHit;
  return decision(
    "moved-or-new",
    `${first.ruleId} matches code the run did not report: ${fresh.slice(0, 3).map(location).join(", ")}${fresh.length > 3 ? ` and ${fresh.length - 3} more` : ""} (moved or new code)`,
    { newFingerprint: first.fingerprint, matches: fresh.slice(0, 5) },
  );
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
  return findingsToChecks(findings);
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
    return `${rule.id} no longer applies to ${printable(entry.relPath, 200)}: no line matches the rule's filePattern any more; the file-level condition changed, not necessarily the code`;
  }
  if (rule.compiled.fileAbsentPattern && anyLine(lines, rule.compiled.fileAbsentPattern)) {
    return `${rule.id} no longer applies to ${printable(entry.relPath, 200)}: a line now matches the rule's fileAbsentPattern; the file-level condition changed, not necessarily the code`;
  }
  return undefined;
}

// ---- Residue ---------------------------------------------------------------

const RESIDUE_STOPWORDS = new Set(["true", "false", "none", "null", "nil", "undefined"]);

/**
 * The literal tokens a rule is about: its `residue` field, or the literals of
 * its prefilter (edge punctuation removed, short and keyword-like ones left out).
 */
export function residueTokens(rule: LoadedRule): string[] {
  if (rule.residue) return [...rule.residue];
  const literals = rule.compiled.prefilter?.literals ?? [];
  const tokens = new Set<string>();
  for (const literal of literals) {
    const token = literal.replace(/^[^A-Za-z0-9_$]+|[^A-Za-z0-9_$]+$/g, "");
    if (token.length >= 3 && !RESIDUE_STOPWORDS.has(token.toLowerCase())) tokens.add(token);
  }
  return [...tokens];
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&");
}

/** A token as a word: not preceded or followed by a letter, digit or `_`. */
/** Safe forms for every rule: a plain module import (`import yaml`, `import os, sys`), no alias. */
const DEFAULT_RESIDUE_SAFE: readonly RegExp[] = [/^\s*import\s+[\w.]+(?:\s*,\s*[\w.]+){0,20}\s*(?:#.*)?$/gi];

/**
 * True when `pattern` (a residue token) occurs on the line outside every
 * match of the rule's `residueSafe` patterns.
 */
function tokenOutsideSafe(line: string, pattern: RegExp, safe: readonly RegExp[]): boolean {
  const covered: Array<[number, number]> = [];
  for (const source of safe) {
    const regex = new RegExp(source.source, source.flags.includes("g") ? source.flags : `${source.flags}g`);
    for (const match of line.matchAll(regex)) {
      if (match[0].length === 0) continue;
      covered.push([match.index, match.index + match[0].length]);
      if (covered.length > 200) break;
    }
  }
  const global = new RegExp(pattern.source, `${pattern.flags.replace("g", "")}g`);
  for (const match of line.matchAll(global)) {
    const start = match.index;
    const end = start + match[0].length;
    if (!covered.some(([from, to]) => start >= from && end <= to)) return true;
  }
  return false;
}

function tokenPattern(token: string): RegExp {
  return new RegExp(`(?<![A-Za-z0-9_])${escapeRegExp(token)}(?![A-Za-z0-9_])`, "i");
}

/** Parts of a token that an alias or a dynamic lookup would name (`os.system` -> os, system). */
function tokenParts(token: string): string[] {
  return token.split(/[^A-Za-z0-9_$]+/).filter((part) => part.length >= 2);
}

/** Aliasing and dynamic access: an import alias, getattr, __import__, string-built eval/exec, ** spreading, base64. */
const INDIRECTION = new RegExp(
  [
    String.raw`\bimport\s+[\w.]{1,200}\s+as\s+\w`,
    String.raw`\bfrom\s+[\w.]{1,200}\s+import\s[^\n]{0,300}\bas\s+\w`,
    String.raw`\bgetattr\s*\(`,
    String.raw`\b__import__\b`,
    String.raw`\bimportlib\b`,
    String.raw`\b__builtins__\b`,
    String.raw`\b__dict__\b`,
    String.raw`\bvars\s*\(`,
    String.raw`\b(?:methodcaller|attrgetter)\b`,
    // The builtin compile(), not re.compile() or another method of that name.
    String.raw`(?<![.\w])compile\s*\(`,
    String.raw`\b(?:eval|exec)\s*\([^\n]{0,300}(?:\+|%|\.format\(|\bf["'])`,
    String.raw`\*\*\s*[{\w]`,
    String.raw`\b(?:b64decode|b32decode|b16decode|a85decode|base64|atob|fromCharCode|unhexlify|fromhex|codecs\.decode|decompress)\b`,
    String.raw`\bchr\s*[(,)\]]`,
    "\\brequire\\s*\\(\\s*[^\"'\\x60)\\s]",
    // \x / \u escapes inside a string literal that spells an identifier.
    String.raw`["'][^"'\n]{0,100}\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]{1,6}\}|N\{)`,
  ].join("|"),
);

/** Residue token of an indirection on a changed line (it names nothing). */
const CHANGED_LINE = "(changed line)";

/** The text as Python and most tools read identifiers: NFKC (fullwidth letters become ASCII). */
function normalizeText(text: string): string {
  return text.normalize("NFKC");
}

/**
 * What of the rule's API is still there after its pattern stopped matching:
 * a residue token in the region, or an aliasing or dynamic-access construct
 * in the file next to (within 2 lines of) a part of one.
 */
function residueOf(
  rule: LoadedRule,
  group: readonly LoadedRule[],
  rawText: string,
  region: { from: number; to: number },
  changed: (line: number) => boolean,
): ResidueWarning[] {
  const tokens = new Set<string>();
  for (const member of group) for (const token of residueTokens(member)) tokens.add(token);
  if (tokens.size === 0) for (const token of residueTokens(rule)) tokens.add(token);
  const lines = splitLines(normalizeText(rawText));
  const warnings: ResidueWarning[] = [];
  const seen = new Set<string>();
  const add = (warning: ResidueWarning): void => {
    const key = `${warning.kind}\0${warning.token}\0${warning.line}\0${warning.file ?? ""}`;
    if (seen.has(key) || warnings.length >= 10) return;
    seen.add(key);
    warnings.push(warning);
  };
  const patterns = [...tokens].map((token) => ({ token, pattern: tokenPattern(token) }));
  const safe = [...DEFAULT_RESIDUE_SAFE, ...group.flatMap((member) => member.compiled.residueSafe ?? [])];
  const parts = [...new Set([...tokens].flatMap(tokenParts))].map((part) => ({ part, pattern: tokenPattern(part) }));
  for (let line = region.from; line <= Math.min(region.to, lines.length); line += 1) {
    const textLine = (lines[line - 1] ?? "").slice(0, MAX_PATTERN_LINE_LENGTH * 10);
    for (const { token, pattern } of patterns) {
      if (tokenOutsideSafe(textLine, pattern, safe)) add({ kind: "token", token, line });
    }
    // Indirection on a changed line near the finding counts on its own.
    if (changed(line) && INDIRECTION.test(textLine)) add({ kind: "indirection", token: CHANGED_LINE, line });
  }
  for (let index = 0; index < lines.length; index += 1) {
    const textLine = (lines[index] ?? "").slice(0, MAX_PATTERN_LINE_LENGTH * 10);
    if (!INDIRECTION.test(textLine)) continue;
    const window = lines.slice(Math.max(0, index - 2), index + 3).join("\n").slice(0, MAX_PATTERN_LINE_LENGTH * 10);
    const named = parts.find(({ pattern }) => pattern.test(window));
    if (named) add({ kind: "indirection", token: named.part, line: index + 1 });
  }
  return warnings;
}

/** Which lines of the new text are not in the scan's snapshot of the file (every line when unknown). */
function changedLinesOf(context: Context, file: string, text: string): (line: number) => boolean {
  const entry = context.snapshot?.files[file];
  const salt = context.snapshot?.salt;
  const old = entry && salt !== undefined ? snapshotHashes(entry) : undefined;
  if (!old || salt === undefined) return () => true;
  const known = new Set(old);
  const current = hashLines(text, salt);
  return (line) => !known.has(current[line - 1] ?? "");
}

/**
 * Indirection anywhere in a project file of the rule's languages that is new
 * or changed since the scan (by the content hashes in lines.json). A file the
 * scan did not have counts as changed.
 */
function changedFileIndirection(context: Context, rule: LoadedRule, skip: string, tokens: readonly string[]): ResidueWarning[] {
  const recorded = context.snapshot?.inventory;
  if (!recorded) return [];
  // In another existing file an indirection counts only near something the
  // rule is about (a token of the rule within five lines); in a new file it
  // counts on its own.
  const near = tokens.map((token) => tokenPattern(token));
  const warnings: ResidueWarning[] = [];
  for (const entry of extendedFiles(context)) {
    if (warnings.length >= 5) break;
    if (entry.relPath === skip || !rule.languages.includes(entry.language as never)) continue;
    let text: string | undefined;
    try {
      text = readFileNoFollow(entry.absPath, VERIFY_MAX_FILE_BYTES)?.toString("utf8");
    } catch {
      text = undefined;
    }
    if (text === undefined) continue;
    if (recorded[entry.relPath] === sha256Hex(text).slice(0, 16)) continue;
    const lines = splitLines(normalizeText(text));
    const index = lines.findIndex((line, at) => {
      if (!INDIRECTION.test(line.slice(0, MAX_PATTERN_LINE_LENGTH * 10))) return false;
      // A file the scan did not have (a new helper) counts on its own.
      if (near.length === 0 || recorded[entry.relPath] === undefined) return true;
      for (let other = Math.max(0, at - 5); other <= Math.min(lines.length - 1, at + 5); other += 1) {
        const text = (lines[other] ?? "").slice(0, MAX_PATTERN_LINE_LENGTH * 10);
        if (near.some((pattern) => pattern.test(text))) return true;
      }
      return false;
    });
    if (index >= 0) {
      warnings.push({
        kind: "indirection",
        token: recorded[entry.relPath] === undefined ? "(new file)" : "(changed file)",
        line: index + 1,
        file: entry.relPath,
      });
    }
  }
  return warnings;
}

function withResidue(outcome: Decision, residue: ResidueWarning[]): Decision {
  if (residue.length === 0) return outcome;
  const text = residue
    .slice(0, 5)
    .map((item) => `${item.kind === "token" ? "" : "indirection "}${item.token} at ${item.file ? `${printable(item.file, 200)}:` : "line "}${item.line}`)
    .join(", ");
  return { ...outcome, residue, detail: `${outcome.detail}; residue: ${text} (read the change: the API the rule is about is still there)` };
}

// ---- Files the project-wide passes cannot read -----------------------------

/** Extensions of a language the inventory does not read as that language. */
const UNREAD_EXTENSIONS: Partial<Record<string, readonly string[]>> = {
  python: [".pyi", ".pyx", ".pxd", ".pxi", ".py3", ".rpy"],
  javascript: [".es", ".es6", ".jsm", ".gs"],
  typescript: [".d.mts", ".d.cts"],
  shell: [".command", ".bashrc", ".profile"],
  java: [".jsp", ".jspx"],
  csharp: [".csx"],
};

/**
 * Files the rule covers that the project pass could not read: over the size
 * limit, or with an extension of a covered language the inventory does not
 * classify. Such a file counts only when it holds a residue token of the
 * rule (or cannot be read to tell).
 */
function unreadFiles(context: Context, rule: LoadedRule, tokens: readonly string[]): string[] {
  const inv = inventoryOf(context);
  const candidates: string[] = [];
  for (const entry of inv.skipped) {
    if (!/exceeds the .* limit/.test(entry.reason)) continue;
    if (rule.languages.includes(detectLanguage(entry.relPath) as never)) candidates.push(entry.relPath);
  }
  const extensions = rule.languages.flatMap((language) => UNREAD_EXTENSIONS[language] ?? []);
  if (extensions.length > 0) {
    for (const entry of inv.files) {
      if (entry.language !== "unknown") continue;
      const lower = entry.relPath.toLowerCase();
      if (extensions.some((extension) => lower.endsWith(extension))) candidates.push(entry.relPath);
    }
  }
  const patterns = tokens.map(tokenPattern);
  const result: string[] = [];
  for (const relPath of candidates) {
    let text: string | undefined;
    try {
      text = readFileNoFollow(path.join(context.root, ...relPath.split("/")), VERIFY_MAX_FILE_BYTES)?.toString("utf8");
    } catch {
      text = undefined;
    }
    if (text === undefined || patterns.length === 0 || patterns.some((pattern) => pattern.test(text as string))) result.push(relPath);
  }
  return result;
}

// ---- Engines ---------------------------------------------------------------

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

function ruleOf(context: Context, finding: Finding): { rule: LoadedRule; group: LoadedRule[]; ruleSet: RuleSet } | Decision {
  const ruleSet = context.ruleSet;
  const rule = ruleSet?.rules.find((candidate) => candidate.id === finding.ruleId);
  if (!ruleSet || !rule) return decision("rule-not-available", `rule ${printable(finding.ruleId, 100)} is not in the rule set in use`);
  const group = rule.group ? ruleSet.rules.filter((candidate) => candidate.group === rule.group) : [rule];
  return { rule, group, ruleSet };
}

const SHEBANG_LANGUAGE: ReadonlyArray<[RegExp, string]> = [
  [/^#!.*\b(?:python[0-9.]*|pypy[0-9.]*)\b/, "python"],
  [/^#!.*\b(?:node|nodejs|deno|bun|tsx|ts-node)\b/, "javascript"],
  [/^#!.*\b(?:bash|sh|zsh|ksh|dash)\b/, "shell"],
];
const BACKUP_SUFFIX = /(?:\.(?:bak|orig|old|save|prev|backup)|~)$/i;

/**
 * The inventory files, plus files the inventory has no language for that
 * still hold code: an extensionless script with a `#!` line, and backup
 * copies (`app.py.bak`, `app.py.orig`, `app.py~`) read as their original.
 */
function extendedFiles(context: Context): InventoryFile[] {
  context.extended ??= inventoryOf(context).files.map((entry) => {
    if (entry.language !== "unknown" || !entry.scannable) return entry;
    if (BACKUP_SUFFIX.test(entry.relPath)) {
      const language = detectLanguage(entry.relPath.replace(BACKUP_SUFFIX, ""));
      if (language !== "unknown") return { ...entry, language };
    }
    if (!/\.[A-Za-z0-9]{1,8}$/.test(path.basename(entry.relPath))) {
      let head = "";
      try {
        head = readFileNoFollow(entry.absPath, VERIFY_MAX_FILE_BYTES)?.subarray(0, 200).toString("utf8") ?? "";
      } catch {
        head = "";
      }
      const shebang = SHEBANG_LANGUAGE.find(([pattern]) => pattern.test(head.split("\n")[0] ?? ""));
      if (shebang) return { ...entry, language: shebang[1] as InventoryFile["language"] };
    }
    return entry;
  });
  return context.extended;
}

/** The rule and its group over the whole project (untrusted inventory, comments disabled). */
function projectHits(context: Context, ruleSet: RuleSet, group: readonly LoadedRule[]): CheckHit[] {
  return hitsToChecks(scanRules(extendedFiles(context), { ...ruleSet, rules: [...group] }, { inlineIgnore: false }).hits);
}

/** Symbolic links to directories outside the root: code behind them is never seen. */
function linksLeavingRoot(context: Context): string[] {
  const result: string[] = [];
  for (const entry of inventoryOf(context).skipped) {
    if (!entry.reason.startsWith("symbolic link")) continue;
    try {
      const target = fs.realpathSync(path.join(context.root, ...entry.relPath.replace(/\/$/, "").split("/")));
      const relative = path.relative(context.root, target);
      if (((relative === ".." || relative.startsWith("../") || relative.startsWith("..\\")) || path.isAbsolute(relative)) && fs.statSync(target).isDirectory()) result.push(entry.relPath);
    } catch {
      // a dangling link holds nothing
    }
  }
  return result;
}

function linksDecision(context: Context): Decision | undefined {
  const links = linksLeavingRoot(context);
  if (links.length === 0) return undefined;
  return decision(
    "unread-files",
    `symbolic links to directories outside the root are not followed, and code moved behind them would not be seen: ${links
      .slice(0, 3)
      .map((item) => printable(item, 200))
      .join(", ")}`,
  );
}

async function checkBuiltinRule(context: Context, finding: Finding, file: FileState): Promise<Decision> {
  const resolved = ruleOf(context, finding);
  if (!("rule" in resolved)) return resolved;
  const { rule, group, ruleSet } = resolved;
  const all = projectHits(context, ruleSet, group);
  // Moved or new code anywhere is decided first: it holds whatever the file says.
  if (file.kind !== "ok") {
    return newHits(context, finding, all) ?? decision(file.kind, file.detail);
  }
  const entryOrDecision = inventoryEntry(context, finding);
  if (!("relPath" in entryOrDecision)) return newHits(context, finding, all) ?? entryOrDecision;
  const entry = entryOrDecision;
  if (!entry.scannable || entry.language === "unknown") {
    return newHits(context, finding, all) ?? decision("not-scannable", `${printable(finding.file, 200)} is not matched against rules now`);
  }
  const region = nearbyRegion(context, finding, file.text);
  const inFile = all.filter((hit) => hit.file === finding.file);
  const plain = decideInFile(context, finding, inFile, region);
  if (plain.result === "still_vulnerable") {
    // Suppression is not a fix: the same scan with the comments honoured.
    const honoured = hitsToChecks(scanRules([entry], { ...ruleSet, rules: group }, { inlineIgnore: true }).hits);
    if (decideInFile(context, finding, honoured, region).result === "not_detected" && !newHits(context, finding, honoured)) {
      return decision(
        "suppressed-not-fixed",
        `${finding.ruleId} still matches ${printable(finding.file, 200)}; only a code-audit:ignore comment hides it (a suppression is not a fix)`,
        { matches: plain.matches, ...(plain.newFingerprint ? { newFingerprint: plain.newFingerprint } : {}) },
      );
    }
    if (rule.kind === "hotspot") {
      // A hotspot rule flags the API wherever it is called; a check before
      // the call (an allowlist, a parser) cannot make it go away.
      return decision(
        "hotspot-rule",
        "the rule is a hotspot: it reports every call of the API, so a check added before the call cannot be seen by it; review the change yourself",
        { matches: plain.matches },
      );
    }
    return plain;
  }
  const moved = newHits(context, finding, all);
  if (moved) return moved;
  const tokens = [...new Set(group.flatMap(residueTokens))];
  const unread = unreadFiles(context, rule, tokens);
  if (unread.length > 0) {
    return decision(
      "unread-files",
      `files the rule covers could not be checked (over the size limit or of an extension the scan does not read) and mention what the rule is about: ${unread
        .slice(0, 3)
        .map((item) => printable(item, 200))
        .join(", ")}${unread.length > 3 ? ` and ${unread.length - 3} more` : ""}`,
    );
  }
  if (plain.result !== "not_detected") return plain;
  const gate = ruleGate(rule, entry, file.text);
  if (gate) return decision("rule-no-longer-applies", gate);
  const links = linksDecision(context);
  if (links) return links;
  const rotated = rule.redactEvidence
    ? { ...plain, detail: `${plain.detail}; a credential that was committed stays in the git history: remove it and rotate it, deleting is not enough` }
    : plain;
  return withResidue(rotated, [
    ...residueOf(rule, group, file.text, region ?? unmappedRegion(finding), changedLinesOf(context, finding.file, file.text)),
    ...changedFileIndirection(context, rule, finding.file, tokens),
  ]);
}

// ---- Secrets ---------------------------------------------------------------

/** Strings a secret value may appear as: words, quoted strings, assignment values, and their base64 and hex decodings. */
function* candidateValues(text: string): Generator<string> {
  const patterns = [
    /[A-Za-z0-9_\-.~+/]{8,}={0,2}/g,
    /"([^"\n]{4,512})"/g,
    /'([^'\n]{4,512})'/g,
    /`([^`\n]{4,512})`/g,
    /[=:]\s*([^\s"'`,;]{4,512})/g,
  ];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      const value = match[1] ?? match[0];
      yield value;
      if (/^[A-Za-z0-9+/_-]{12,}={0,2}$/.test(value)) {
        const decoded = Buffer.from(value.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
        if (decoded.length >= 4 && !decoded.includes("�")) yield decoded;
      }
      if (/^(?:[0-9a-fA-F]{2}){4,}$/.test(value)) {
        const decoded = Buffer.from(value, "hex").toString("utf8");
        if (!decoded.includes("�")) yield decoded;
      }
    }
  }
}

/**
 * Where the secret value of `finding` (its salted hash in lines.json) still
 * is: every text file of the untrusted inventory, dotfiles and `.env`
 * included, plain or base64/hex encoded. Returns undefined when not found.
 */
function valueLocation(context: Context, target: string): { file: string; line: number } | "unreadable" | undefined {
  const salt = context.snapshot?.salt as string;
  const inv = inventoryOf(context);
  const matches = (value: string): boolean => saltedSecretHash(salt, secretHash(value)) === target;
  for (const entry of [...inv.files, ...inv.toolOutput]) {
    if (entry.toolOutput) continue;
    let text: string | undefined;
    try {
      text = readFileNoFollow(entry.absPath, VERIFY_MAX_FILE_BYTES)?.toString("utf8");
    } catch {
      text = undefined;
    }
    if (text === undefined) continue;
    const lines = splitLines(text);
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index] as string;
      if (line.length > 64 * 1024) continue;
      for (const candidate of candidateValues(line)) {
        if (matches(candidate)) return { file: entry.relPath, line: index + 1 };
      }
    }
  }
  for (const entry of inv.skipped) {
    if (/exceeds the .* limit/.test(entry.reason)) return "unreadable";
  }
  return undefined;
}

/** The common part of the secret checks after the detector ran on the file. */
/** Most bytes the fragment search reads over the whole project. */
const FRAGMENT_SEARCH_MAX_BYTES = 512 * 1024 * 1024;

/**
 * Where a fragment of the secret (any 12-byte window of the value or of its
 * reverse, by the keyed rolling hashes in lines.json) is: every regular file
 * below the root, binary ones included, without following links; `.git` and
 * the run's own directory are left out. "unreadable" when a file over the
 * size limit, or the byte budget, kept part of the project from being read.
 */
function fragmentLocation(context: Context, packed: string): { file: string } | "unreadable" | undefined {
  const salt = context.snapshot?.salt as string;
  const wanted = new Set<string>();
  for (let index = 0; index + 13 <= packed.length; index += 13) wanted.add(packed.slice(index, index + 13));
  if (wanted.size === 0) return undefined;
  const hasher = new FragmentHasher(salt);
  const runDir = path.resolve(context.run.runDir);
  let budget = FRAGMENT_SEARCH_MAX_BYTES;
  let unreadable = false;
  const stack = [context.root];
  while (stack.length > 0) {
    const dir = stack.pop() as string;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (entry.name === ".git" || path.resolve(abs) === runDir) continue;
        stack.push(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      let buffer: Buffer | undefined;
      try {
        buffer = readFileNoFollow(abs, VERIFY_MAX_FILE_BYTES);
      } catch {
        unreadable = true;
        continue;
      }
      if (buffer === undefined) continue;
      budget -= buffer.length;
      if (budget < 0) return "unreadable";
      if (hasher.scan(buffer, (hash) => wanted.has(hash))) {
        return { file: path.relative(context.root, abs).split(path.sep).join("/") };
      }
    }
  }
  return unreadable ? "unreadable" : undefined;
}

/** Indirection on a changed line near the original secret (a decoder, chr lists, rot13). */
function secretIndirection(context: Context, finding: Finding, file: FileState): ResidueWarning[] {
  if (file.kind !== "ok") return [];
  const region = nearbyRegion(context, finding, file.text) ?? unmappedRegion(finding);
  const changed = changedLinesOf(context, finding.file, file.text);
  const lines = splitLines(normalizeText(file.text));
  const warnings: ResidueWarning[] = [];
  for (let line = region.from; line <= Math.min(region.to, lines.length) && warnings.length < 10; line += 1) {
    if (changed(line) && INDIRECTION.test((lines[line - 1] ?? "").slice(0, MAX_PATTERN_LINE_LENGTH * 10))) {
      warnings.push({ kind: "indirection", token: CHANGED_LINE, line });
    }
  }
  return warnings;
}

/** The common part of the secret checks after the detector ran on the project. */
function secretOutcome(context: Context, finding: Finding, plain: Decision, fresh: Decision | undefined, file: FileState): Decision {
  if (plain.result === "still_vulnerable") return plain;
  const target = context.snapshot?.secrets?.[finding.fingerprint];
  if (target !== undefined) {
    const where = valueLocation(context, target);
    if (where === "unreadable") {
      return decision("unread-files", "files over the size limit could not be searched for the same secret value");
    }
    if (where) {
      return decision(
        "value-still-present",
        `the same secret value is still in the project at ${printable(where.file, 200)}:${where.line} (possibly re-quoted, renamed or encoded)`,
      );
    }
  }
  const packed = context.snapshot?.fragments?.[finding.fingerprint];
  if (packed) {
    const where = fragmentLocation(context, packed);
    if (where === "unreadable") {
      return decision("unread-files", "part of the project could not be searched for fragments of the secret (a file over the size limit or the byte budget)");
    }
    if (where) {
      return decision(
        "value-still-present",
        `a piece of at least 12 bytes of the secret value (or of its reverse) is still in ${printable(where.file, 200)} (split, reversed or moved into a binary file)`,
      );
    }
  }
  if (fresh) return fresh;
  if (target === undefined) {
    return decision(
      "no-value-hash",
      "the run did not record a hash of the secret value (an older run or a private key block), so a copy of it elsewhere cannot be ruled out",
    );
  }
  const links = linksDecision(context);
  if (links) return links;
  return withResidue(
    { ...plain, detail: `${plain.detail}; a secret that was committed stays in the git history: rotate it` },
    secretIndirection(context, finding, file),
  );
}

async function checkBuiltinSecret(context: Context, finding: Finding, file: FileState): Promise<Decision> {
  const inv = inventoryOf(context);
  const ruleSet = context.ruleSet;
  const byPath = new Map(inv.files.map((candidate) => [candidate.relPath, candidate]));
  const result = scanSecrets(inv.files, {
    lineRedactions: (relPath) => {
      const target = byPath.get(relPath);
      return target && ruleSet ? redactionsForFile(target, ruleSet) : undefined;
    },
  });
  const all = findingsToChecks(result.findings.filter((candidate) => candidate.ruleId === finding.ruleId));
  const fresh = newHits(context, finding, all);
  if (file.kind !== "ok") {
    return secretOutcome(context, finding, decision(file.kind, file.detail), fresh, file);
  }
  const region = nearbyRegion(context, finding, file.text);
  const plain = decideInFile(context, finding, all.filter((hit) => hit.file === finding.file), region);
  return secretOutcome(context, finding, plain, fresh, file);
}

async function checkGitleaks(context: Context, finding: Finding, file: FileState): Promise<Decision> {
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
  const all = findingsToChecks(result.findings.filter((candidate) => candidate.ruleId === finding.ruleId));
  const fresh = newHits(context, finding, all);
  if (file.kind !== "ok") return secretOutcome(context, finding, decision(file.kind, file.detail), fresh, file);
  const region = nearbyRegion(context, finding, file.text);
  const plain = decideInFile(context, finding, all.filter((hit) => hit.file === finding.file), region);
  const outcome = secretOutcome(context, finding, plain, fresh, file);
  if (outcome.result === "not_detected" && /gitleaks:allow/i.test(file.text)) {
    return decision("suppressed-not-fixed", `${printable(finding.file, 200)} holds a gitleaks:allow comment; a suppression is not a fix`);
  }
  return outcome;
}

/**
 * A TruffleHog finding: TruffleHog runs again over the project, never with
 * verification, and with `--no-ignore-tag` where it is supported, so that a
 * `trufflehog:ignore` comment does not pass for a fix.
 */
async function checkTrufflehog(context: Context, finding: Finding, file: FileState): Promise<Decision> {
  const info = await findTool("trufflehog", { pathEnv: context.options.pathEnv });
  if (!info) return decision("engine-unavailable", "trufflehog is not installed (not found on PATH)");
  const result = await runTrufflehog({
    root: context.root,
    toolPath: info.path,
    version: info.version,
    verify: false,
    untrusted: true,
    timeoutMs: context.options.timeoutMs,
  });
  if (result.status === "timeout" || result.status === "failed") {
    return decision("engine-failed", `trufflehog ${result.status === "timeout" ? "timed out" : result.detail}`);
  }
  const all = findingsToChecks(result.findings.filter((candidate) => candidate.ruleId === finding.ruleId));
  // A TruffleHog result is often merged (by value) into another engine's
  // finding and reported under that finding's fingerprint: a hit on the
  // lines of another reported secret finding is not new.
  const reportedSecrets = context.run.findings.filter(
    (candidate) => candidate.category === "secrets" && candidate.fingerprint !== finding.fingerprint,
  );
  const coveredElsewhere = (hit: CheckHit): boolean =>
    reportedSecrets.some(
      (candidate) => candidate.file === hit.file && hit.startLine >= candidate.startLine && hit.startLine <= candidate.endLine,
    );
  const fresh = newHits(context, finding, all.filter((hit) => !coveredElsewhere(hit)));
  if (file.kind !== "ok") return secretOutcome(context, finding, decision(file.kind, file.detail), fresh, file);
  const region = nearbyRegion(context, finding, file.text);
  const plain = decideInFile(context, finding, all.filter((hit) => hit.file === finding.file), region);
  const outcome = secretOutcome(context, finding, plain, fresh, file);
  if (outcome.result === "not_detected" && /trufflehog:ignore/i.test(file.text)) {
    return decision("suppressed-not-fixed", `${printable(finding.file, 200)} holds a trufflehog:ignore comment; a suppression is not a fix`);
  }
  return outcome;
}

/** The raw rule with this id from the Opengrep rules directory, or undefined. */
function opengrepRule(rulesDir: string, ruleId: string): unknown {
  const walk = (dir: string): string[] => {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        for (const nested of walk(abs)) out.push(nested);
      } else if (entry.isFile() && /\.ya?ml$/.test(entry.name)) out.push(abs);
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

async function checkSast(context: Context, finding: Finding, file: FileState, engine: "opengrep" | "semgrep"): Promise<Decision> {
  const info = await findTool(engine, { pathEnv: context.options.pathEnv });
  if (!info) return decision("engine-unavailable", `${engine} is not installed (not found on PATH)`);
  const rule = opengrepRule(defaultOpengrepRulesDir(), finding.ruleId);
  if (!rule) return decision("rule-not-available", `rule ${printable(finding.ruleId, 100)} is not in the Opengrep rules in use`);
  // Only this rule, over the whole project (moved or new code counts).
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-verify-"));
  try {
    fs.writeFileSync(path.join(dir, "rule.yml"), stringifyYaml({ rules: [rule] }), { mode: 0o600 });
    const result = await runSemgrep({
      root: context.root,
      toolPath: info.path,
      engine,
      rulesDir: dir,
      version: info.version,
      timeoutMs: context.options.timeoutMs,
    });
    if (!result.ok) {
      return decision("engine-failed", `${engine} ${result.outcome.timedOut ? "timed out" : `exited with code ${result.outcome.exitCode}`}`);
    }
    const all = findingsToChecks(result.findings.filter((candidate) => candidate.ruleId === finding.ruleId));
    const fresh = newHits(context, finding, all);
    if (file.kind !== "ok") return fresh ?? decision(file.kind, file.detail);
    const region = nearbyRegion(context, finding, file.text);
    const plain = decideInFile(context, finding, all.filter((hit) => hit.file === finding.file), region);
    if (plain.result === "still_vulnerable") return plain;
    if (fresh) return fresh;
    if (plain.result === "not_detected" && /\bnosem(?:grep)?\b/i.test(file.text)) {
      return decision("suppressed-not-fixed", `${printable(finding.file, 200)} holds a nosemgrep comment; a suppression is not a fix`);
    }
    return plain;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---- Dependencies -------------------------------------------------------

/** Files that may declare a dependency, besides the manifests and lockfiles the inventory knows. */
const DEPENDENCY_FILE =
  /(?:^|\/)(?:requirements[^/]*\.(?:txt|in)|constraints[^/]*\.txt|requirements\/[^/]+\.txt|pyproject\.toml|Pipfile(?:\.lock)?|setup\.(?:cfg|py)|poetry\.lock|uv\.lock|pdm\.lock|pylock[^/]*\.toml|package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|go\.(?:mod|sum)|Cargo\.(?:toml|lock)|pom\.xml|build\.gradle(?:\.kts)?|[^/]+\.(?:csproj|fsproj|vbproj)|packages\.(?:config|lock\.json)|Directory\.Packages\.props|Gemfile(?:\.lock)?|composer\.(?:json|lock)|environment\.ya?ml)$/i;

/** A package name inside dependency text (PyPI spellings `a-b`, `a_b`, `a.b` are one name). */
function packageNamePattern(name: string, ecosystem: string | undefined): RegExp {
  const parts = name.split(/[-_.]+/).map(escapeRegExp);
  const body = ecosystem?.toLowerCase() === "pypi" ? parts.join("[-_.]+") : escapeRegExp(name);
  return new RegExp(`(?<![A-Za-z0-9_.@/-])${body}(?![A-Za-z0-9_-])`, "i");
}

/**
 * The package named with a version specifier (`name==1.2`, `name@1.2`,
 * `name>=1`, `"name": "^1.2"`) or in an install command (`pip install`,
 * `npm i`, `go get`, ...) anywhere in the project's text: Dockerfiles, CI
 * files, scripts, tox.ini, any *.txt.
 */
function pinnedOutsideManifests(context: Context, name: string, ecosystem: string | undefined): { file: string; line: number } | undefined {
  const base = packageNamePattern(name, ecosystem).source;
  const versioned = new RegExp(`${base}\\s*(?:\\[[^\\]\\n]{0,100}\\])?\\s*(?:===?|>=|<=|~=|!=|\\^|~|@|>|<)\\s*v?[0-9]|${base}["']?\\s*:\\s*["']?[~^>=<]{0,2}\\s*v?[0-9]`, "i");
  const install = new RegExp(
    `\\b(?:pip[0-9.]*|pipx|uv(?:\\s+pip)?|poetry|pipenv|pdm|conda|mamba|npm|npx|yarn|pnpm|bun|gem|bundle|go|cargo|composer|dotnet|nuget|apk|apt(?:-get)?|brew)\\s+(?:[\\w-]+\\s+){0,3}(?:install|add|get|i)\\b[^\\n]{0,300}${base}`,
    "i",
  );
  for (const entry of inventoryOf(context).files) {
    let text: string | undefined;
    try {
      text = readFileNoFollow(entry.absPath, VERIFY_MAX_FILE_BYTES)?.toString("utf8");
    } catch {
      text = undefined;
    }
    if (text === undefined || !new RegExp(base, "i").test(text)) continue;
    const lines = splitLines(text);
    for (let index = 0; index < lines.length; index += 1) {
      const line = (lines[index] as string).slice(0, MAX_PATTERN_LINE_LENGTH * 10);
      if (versioned.test(line) || install.test(line)) return { file: entry.relPath, line: index + 1 };
    }
  }
  return undefined;
}

/**
 * A transitive version osv-scanner resolved from a manifest (`resolvedBy`):
 * no project file lists it, so "no longer listed" proves nothing. The
 * manifest is resolved again with osv-scanner; only its answer decides. A fix
 * through dependencyManagement, a parent or BOM version, or an exclusion is
 * detected that way. Without osv-scanner, offline, or when it does not
 * resolve the manifest again, the check is inconclusive. A floating
 * resolution (PyPI) is never `not_detected`: the next resolution may pick
 * another version without any change in the project.
 */
async function checkResolvedDependency(context: Context, finding: Finding): Promise<Decision> {
  const name = finding.package ?? "";
  const manifest = printable(finding.file, 200);
  const what = `${printable(name, 100)}@${printable(finding.installedVersion ?? "", 60)} was resolved by osv-scanner from ${manifest}, not listed in a project file`;
  if (context.options.offline) {
    return decision("offline", `${what}; checking it needs osv-scanner to resolve ${manifest} again, which needs the network`);
  }
  // One osv-scanner run per verify-fix call decides every resolved record.
  context.osvScan ??= (async (): Promise<OsvRerun> => {
    const info = await findTool("osv-scanner", { pathEnv: context.options.pathEnv });
    if (!info) return { kind: "unavailable" };
    return {
      kind: "done",
      result: await runOsvScanner({
        root: context.root,
        toolPath: info.path,
        version: info.version,
        timeoutMs: context.options.timeoutMs ?? 120_000,
        // Without it osv-scanner leaves a manifest with nothing vulnerable
        // out of its report: a complete fix would look like a failed run.
        allPackages: true,
      }),
    };
  })();
  const rerun = await context.osvScan;
  if (rerun.kind === "unavailable") {
    return decision("engine-unavailable", `${what}; osv-scanner is not installed (not found on PATH), so the resolution cannot be checked: change the manifest and re-scan`);
  }
  const result = rerun.result;
  if (!result.ok) return decision("engine-failed", `${what}; osv-scanner did not complete (${printable(result.warnings[0] ?? "no report", 200)})`);
  if (!result.reportedFiles.includes(finding.file)) {
    return decision("engine-failed", `${what}; osv-scanner (--all-packages) did not list ${manifest}, so the resolution cannot be checked`);
  }
  const normalized = normalizePackageName(name, finding.ecosystem);
  const still = result.findings.find(
    (candidate) =>
      normalizePackageName(candidate.package ?? "", candidate.ecosystem) === normalized &&
      (candidate.advisoryId === finding.advisoryId || candidate.ruleId === finding.ruleId),
  );
  if (still) {
    return decision(
      "dependency-still-affected",
      `osv-scanner still resolves ${printable(name, 100)}@${printable(still.installedVersion ?? "", 60)} from ${printable(still.file, 200)}, affected by ${printable(finding.advisoryId ?? finding.ruleId, 60)}`,
    );
  }
  if (/not pinned/.test(finding.dependencyPath ?? "")) {
    return decision(
      "unpinned",
      `osv-scanner no longer resolves an affected ${printable(name, 100)} from ${manifest}, but the version floats with the newest release (not pinned in this project); pin it in a lockfile to verify the fix`,
    );
  }
  const vulnerableLeft = result.findings.some((candidate) => candidate.file === finding.file);
  return decision(
    "no-match",
    vulnerableLeft
      ? `osv-scanner resolved ${manifest} again and no longer reports ${printable(finding.advisoryId ?? finding.ruleId, 60)} for ${printable(name, 100)}`
      : `osv-scanner resolved ${manifest} again and reports nothing vulnerable`,
  );
}

async function checkDependency(context: Context, finding: Finding): Promise<Decision> {
  if (finding.resolvedBy) return checkResolvedDependency(context, finding);
  const name = finding.package;
  if (!name) return decision("no-engine", "the dependency finding names no package");
  const ecosystem = finding.ecosystem;
  const normalized = normalizePackageName(name, ecosystem);
  const inv = inventoryOf(context);
  // Every resolved occurrence of the package in every dependency file.
  const parsed = await runSca({ root: context.root, inventory: inv, offline: true });
  const occurrences = parsed.packages.filter(
    (pkg) => normalizePackageName(pkg.name, pkg.ecosystem) === normalized && (!ecosystem || pkg.ecosystem.toLowerCase() === ecosystem.toLowerCase()),
  );
  // Files that name the package without a resolved, pinned version (a range, a moved entry, a file the parser does not read).
  const resolvedFiles = new Set(occurrences.map((pkg) => pkg.file));
  const pattern = packageNamePattern(name, ecosystem);
  const named: string[] = [];
  const pinnedAffected: string[] = [];
  for (const entry of inv.files) {
    if (!DEPENDENCY_FILE.test(entry.relPath) && !inv.manifests.some((manifest) => manifest.relPath === entry.relPath)) continue;
    if (resolvedFiles.has(entry.relPath)) continue;
    let text: string | undefined;
    try {
      text = readFileNoFollow(entry.absPath, VERIFY_MAX_FILE_BYTES)?.toString("utf8");
    } catch {
      text = undefined;
    }
    if (text !== undefined && pattern.test(text)) {
      named.push(entry.relPath);
      // A pin the parser did not resolve (pyproject.toml dependencies, setup.cfg): name==version.
      const pin = new RegExp(`${pattern.source}\\s*(?:\\[[^\\]\\n]{0,100}\\])?\\s*(?:==|===|@)\\s*v?${escapeRegExp(finding.installedVersion ?? "\u0000")}(?![0-9A-Za-z.])`, "i");
      if (finding.installedVersion && pin.test(text)) pinnedAffected.push(entry.relPath);
    }
  }
  const compare = versionComparator(ecosystem);
  const vulnerable = occurrences.filter((pkg) => pkg.version === finding.installedVersion);
  if (vulnerable.length > 0) {
    const first = vulnerable[0] as (typeof vulnerable)[number];
    return decision(
      "dependency-still-affected",
      `${printable(name, 100)}@${printable(first.version, 60)} is still in ${printable(first.file, 200)}`,
    );
  }
  if (pinnedAffected.length > 0) {
    return decision(
      "dependency-still-affected",
      `${printable(name, 100)} is still pinned to ${printable(finding.installedVersion ?? "", 60)} in ${printable(pinnedAffected[0] as string, 200)}`,
    );
  }
  if (named.length > 0) {
    return decision(
      "unpinned",
      `${printable(name, 100)} is named in ${named.slice(0, 3).map((item) => printable(item, 200)).join(", ")} without a resolved pinned version; a range may still admit an affected version`,
    );
  }
  if (occurrences.length === 0) {
    const outside = pinnedOutsideManifests(context, name, ecosystem);
    if (outside) {
      return decision(
        "pinned-outside-manifests",
        `${printable(name, 100)} is no longer in a dependency file, but ${printable(outside.file, 200)}:${outside.line} names it with a version or in an install command (a Dockerfile, CI file, script or other text)`,
      );
    }
    return decision("no-match", `${printable(name, 100)} is no longer listed in any dependency file of the project, nor installed or pinned in other project text`);
  }
  // Pinned elsewhere or to another version: affected?
  const unknown: typeof occurrences = [];
  for (const pkg of occurrences) {
    if (finding.fixedVersion && compare(pkg.version, finding.fixedVersion) >= 0) continue;
    unknown.push(pkg);
  }
  if (unknown.length === 0) {
    return decision(
      "no-match",
      `every occurrence of ${printable(name, 100)} is pinned at or above ${printable(finding.fixedVersion ?? "", 60)} (${occurrences
        .slice(0, 3)
        .map((pkg) => `${printable(pkg.file, 200)}: ${printable(pkg.version, 60)}`)
        .join(", ")})`,
    );
  }
  if (context.options.offline) {
    return decision("offline", `${printable(name, 100)} is pinned to versions not known to be fixed; an OSV.dev query is needed and this check runs offline`);
  }
  const files = new Set(unknown.map((pkg) => pkg.file));
  // A resolved Maven dependency list is read with the pom.xml next to it.
  for (const file of [...files]) {
    if (!isMavenResolvedListName(path.posix.basename(file))) continue;
    const dir = path.posix.dirname(file);
    files.add(dir === "." ? "pom.xml" : `${dir}/pom.xml`);
  }
  const restricted: InventoryResult = {
    ...inv,
    files: inv.files.filter((entry) => files.has(entry.relPath)),
    lockfiles: inv.lockfiles.filter((entry) => files.has(entry.relPath)),
    manifests: inv.manifests.filter((entry) => files.has(entry.relPath)),
  };
  const queried = await runSca({
    root: context.root,
    inventory: restricted.lockfiles.length + restricted.manifests.length > 0 ? restricted : inv,
    offline: false,
    http: context.options.http,
    timeoutMs: context.options.timeoutMs ?? 10_000,
  });
  if (queried.degraded) return decision("engine-failed", "the OSV.dev queries did not complete");
  const affected = queried.findings.find(
    (candidate) =>
      normalizePackageName(candidate.package ?? "", candidate.ecosystem) === normalized &&
      (candidate.advisoryId === finding.advisoryId || candidate.ruleId === finding.ruleId),
  );
  if (affected) {
    return decision(
      "dependency-still-affected",
      `${printable(name, 100)}@${printable(affected.installedVersion ?? "", 60)} in ${printable(affected.file, 200)} is still affected by ${printable(finding.advisoryId ?? finding.ruleId, 60)}`,
    );
  }
  return decision("no-match", `no occurrence of ${printable(name, 100)} is affected by ${printable(finding.advisoryId ?? finding.ruleId, 60)} any more`);
}

// ---- Run-level checks ------------------------------------------------------

/** Why no finding of this run can be checked now, or undefined. */
function runProblem(context: Context): Decision | undefined {
  return runFilesProblem(context);
}

/**
 * The run-level checks of `verify-fix`, for other commands that act on a run
 * (`fix --apply`): findings.json and lines.json are what the scan wrote, the
 * rule set is the one of the scan (unless `allowRulesChange`), and no tool
 * configuration file was added, removed or changed since.
 */
export function runFilesProblem(context: {
  run: LoadedRun;
  root: string;
  ruleSet: RuleSet | null;
  snapshot: LineSnapshot | undefined;
  options: { allowRulesChange?: boolean };
}): { result: FixResult; reason: FixReason; detail: string } | undefined {
  const run = context.run.run;
  const integrity = run.integrity as { records?: unknown; lines?: unknown } | undefined;
  const stored = context.run.verdictsDocument.runFiles;
  // Runs written with a line snapshot (code-audit 0.5.0 and later) always carry the digest.
  const version = typeof (run.tool as { version?: unknown } | undefined)?.version === "string" ? String((run.tool as { version: string }).version) : "";
  const newRun = context.snapshot !== undefined || /^(?:0\.(?:[5-9]|\d{2,})|[1-9]\d*)\./.test(version);
  if ((!integrity || typeof integrity.records !== "string") && newRun) {
    return decision("run-files-modified", "run.json has no integrity record, which every run with a line snapshot has; scan again");
  }
  if (integrity && typeof integrity.records === "string") {
    const records = recordsDigest(scanRecordsOf(context.run));
    let lines: string | undefined;
    try {
      lines = readFileNoFollow(path.join(context.run.runDir, LINE_SNAPSHOT_FILE), MAX_RUN_FILE_BYTES)?.toString("utf8");
    } catch {
      lines = undefined;
    }
    const linesHash = lines === undefined ? undefined : sha256Hex(lines);
    const changed =
      records !== integrity.records ||
      (typeof integrity.lines === "string" && linesHash !== integrity.lines) ||
      (stored !== undefined && (stored.records !== records || stored.lines !== (linesHash ?? null)));
    if (changed) {
      return decision(
        "run-files-modified",
        "findings.json or lines.json of the run no longer match what the scan wrote (run files are not integrity-protected; scan again)",
      );
    }
  }
  const ruleSet = context.ruleSet;
  if (!context.options.allowRulesChange && ruleSet && typeof run.rulesHash === "string" && run.rulesHash !== ruleSetHash(ruleSet)) {
    return decision(
      "rules-changed",
      "the rule set in use is not the one the run was scanned with; scan again, or pass --allow-rules-change to check with it anyway",
    );
  }
  const recorded = run.toolConfig as Record<string, string | null> | undefined;
  // Absolute operator files, and relative ones the scan recorded beyond the
  // fixed list (VEX files: `.vex/*.json`, an explicit --vex inside the root),
  // so that one removed since is noticed.
  const extra = recorded
    ? Object.keys(recorded).filter(
        (name) => path.isAbsolute(name) || !name.split(/[\\/]/).includes(".."),
      )
    : [];
  const current = toolConfigHashes(context.root, extra);
  for (const [name, hash] of Object.entries(current)) {
    const before = recorded ? (recorded[name] ?? null) : null;
    if (hash !== before) {
      return decision(
        "tool-config-changed",
        recorded
          ? `${printable(name, 200)} was ${before === null ? "added" : hash === null ? "removed" : "changed"} after the scan; it changes what an engine reports`
          : `${printable(name, 200)} exists and the run did not record the tool configuration (an older run); scan again`,
      );
    }
  }
  return undefined;
}

async function checkFinding(context: Context, finding: Finding): Promise<{ outcome: Decision; fileSha256?: string }> {
  const engine = finding.provenance.engine;
  if (isHistoryEngine(engine)) {
    return {
      outcome: decision(
        "history-finding",
        "the secret was found in the git history; changing the working tree does not remove it: rotate the credential",
      ),
    };
  }
  const known = new Set(["builtin-rules", "builtin-secrets", "gitleaks", "trufflehog", "opengrep", "semgrep", "osv", "osv-scanner"]);
  const agentRule = engine === "agent" && context.ruleSet?.rules.some((rule) => rule.id === finding.ruleId) === true;
  if (!known.has(engine) && !agentRule) {
    return { outcome: decision("no-engine", `no engine to re-run for a finding of ${printable(engine, 60)}`) };
  }
  const file = readCurrentFile(context.root, finding.file);
  const fileSha256 = file.kind === "ok" ? file.sha256 : undefined;
  let outcome: Decision;
  switch (engine) {
    case "builtin-secrets":
      outcome = await checkBuiltinSecret(context, finding, file);
      break;
    case "gitleaks":
      outcome = await checkGitleaks(context, finding, file);
      break;
    case "trufflehog":
      outcome = await checkTrufflehog(context, finding, file);
      break;
    case "opengrep":
    case "semgrep":
      outcome = await checkSast(context, finding, file, engine);
      break;
    case "osv":
    case "osv-scanner":
      outcome = await checkDependency(context, finding);
      break;
    default:
      outcome = await checkBuiltinRule(context, finding, file);
  }
  return { outcome, ...(fileSha256 ? { fileSha256 } : {}) };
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
 * Check one finding (`target`: id or fingerprint) or, with `all`, every
 * finding of the run whose status is confirmed or likely.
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
  // A run scanned offline (`--offline`, `--profile quick`) is verified
  // offline: the call may only make it stricter, never turn the network on.
  const args = (run.run as { args?: { offline?: unknown; profile?: unknown } }).args ?? {};
  if (options.offline !== true && (args.offline === true || args.profile === "quick")) {
    options = { ...options, offline: true };
    notices.push("the run was scanned offline, so this check runs offline too (no OSV.dev query, no osv-scanner resolution); re-scan online to check online");
  }
  const context: Context = {
    run,
    root,
    ruleSet: ruleSetOfRun(run),
    snapshot: readSnapshot(run.runDir, notices),
    options,
    reported: new Set([...run.findings, ...run.hotspots].map((finding) => finding.fingerprint)),
    notices,
  };
  if (!context.snapshot) {
    notices.push(
      `the run has no ${LINE_SNAPSHOT_FILE} (written by code-audit 0.5.0 and later): lines are not mapped and secret values cannot be compared`,
    );
  }
  const targets = options.all
    ? effectiveFindings(run).filter((finding) => ALL_STATUSES.has(finding.status))
    : [findTarget(run, target as string)];
  let hint: string | undefined;
  if (options.all && targets.length === 0) {
    const candidates = effectiveFindings(run)
      .filter((finding) => finding.kind === "finding" && finding.status !== "false_positive" && finding.status !== "suppressed")
      .sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0))
      .slice(0, 5)
      .map((finding) => finding.id);
    hint =
      "nothing to check: --all checks findings with a confirmed or likely verdict; pass finding ids to check others" +
      (candidates.length > 0 ? ` (for example ${candidates.join(", ")})` : "");
    notices.push(hint);
  }
  const problem = runProblem(context);
  const checks: FixCheck[] = [];
  for (const finding of targets) {
    const { outcome, fileSha256 } = problem ? { outcome: problem, fileSha256: undefined } : await checkFinding(context, finding);
    const detail = redactText(outcome.detail);
    checks.push({
      findingId: finding.id,
      fingerprint: finding.fingerprint,
      ruleId: finding.ruleId,
      file: finding.file,
      startLine: finding.startLine,
      ...(finding.resolvedBy ? { resolvedBy: finding.resolvedBy } : {}),
      engine: finding.provenance.engine,
      result: outcome.result,
      reason: outcome.reason,
      detail,
      ...(fileSha256 ? { fileSha256 } : {}),
      ...(outcome.newFingerprint && outcome.newFingerprint !== finding.fingerprint ? { newFingerprint: outcome.newFingerprint } : {}),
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
      ...(outcome.residue?.length ? { residue: outcome.residue } : {}),
      passed: outcome.result === "not_detected" && !outcome.residue?.length,
    });
  }
  const summary = { still_vulnerable: 0, not_detected: 0, inconclusive: 0, residue: 0 };
  for (const check of checks) {
    summary[check.result] += 1;
    if (check.residue?.length) summary.residue += 1;
  }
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
      ...(check.fileSha256 ? { fileSha256: check.fileSha256 } : {}),
      ...(check.newFingerprint ? { newFingerprint: check.newFingerprint } : {}),
      ...(check.residue?.length ? { residue: check.residue.map((item) => `${item.kind}:${item.token}:${item.line}`) } : {}),
    }));
    const integrity = run.run.integrity as { records?: unknown; lines?: unknown } | undefined;
    const written = recordFixChecks(ref, records, options, {
      ...(typeof integrity?.records === "string"
        ? { records: integrity.records, lines: typeof integrity.lines === "string" ? integrity.lines : null }
        : {}),
    });
    recorded = written.recorded;
    refreshed = written.refreshed;
    for (const notice of written.notices) notices.push(notice);
  }
  return {
    runId: run.runId,
    runDir: run.runDir,
    root,
    ...(hint ? { hint } : {}),
    checks,
    summary,
    passed: checks.length > 0 && checks.every((check) => check.passed),
    recorded,
    refreshed,
    notices: [...new Set(notices)],
  };
}
