/*
 * TruffleHog as an optional secrets engine
 * ----------------------------------------
 * TruffleHog (AGPL-3.0) is only ever run as a separate executable that the
 * user installed; none of its code, detector list or patterns is part of
 * code-audit. What is used is its documented command line and the fields of
 * its `--json` output (one JSON object per line on stdout):
 *
 *   trufflehog filesystem <root> --json --no-update --no-verification
 *
 * `--no-verification` is dropped only for `scan --verify-secrets` (CLI only;
 * refused with --offline, --untrusted and over MCP). `--no-ignore-tag` is
 * added with --untrusted when the installed version knows it, so that
 * `trufflehog:ignore` comments of the audited repository cannot hide a
 * secret.
 *
 * The secret value (`Raw`, else `RawV2`) is read from the output only to be
 * hashed, compared and classified in memory: it never reaches a finding, a
 * warning, a file or a log. The JSON stays in the pipe (nothing is written to
 * disk by code-audit); TruffleHog's own temporary files go to a private
 * directory (mode 0700) that is removed when it exits and swept by a later
 * run if this one is killed.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ADJUSTMENT_PLACEHOLDER,
  createFinding,
  lowerConfidence,
  type Confidence,
  type Finding,
} from "../finding.js";
import { isPlaceholderSecret } from "../placeholder.js";
import { redactEvidence, scrubValues, splitLines } from "../redact.js";
import { PathJailError, resolveInside, toPosixRelative } from "../pathJail.js";
import { registerCleanup } from "./cleanup.js";
import { safeLine } from "./lines.js";
import { mergeFindingPair } from "./merge.js";
import { runTool } from "./run.js";
import { secretHash } from "./gitleaks.js";

/** Engine name of working-tree results. */
export const TRUFFLEHOG_ENGINE = "trufflehog";
/** Engine name of results of the git history scan (`--history`). */
export const TRUFFLEHOG_HISTORY_ENGINE = "trufflehog-history";

/** Results read from one TruffleHog run at most. */
export const MAX_TRUFFLEHOG_RESULTS = 10_000;
/** Bytes of TruffleHog output read at most (it stays in memory, never on disk). */
export const MAX_TRUFFLEHOG_OUTPUT_BYTES = 64 * 1024 * 1024;
/** An output line longer than this is not parsed. */
const MAX_LINE_CHARS = 1024 * 1024;
/** A secret longer than this is not kept for hashing (a whole file, say). */
const MAX_SECRET_CHARS = 64 * 1024;
/** Files larger than this are not read to place a result on its line. */
const MAX_LOOKUP_BYTES = 5 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;

/** Text shown by the CLI whenever `--verify-secrets` is used. */
export const VERIFY_SECRETS_NOTICE =
  "--verify-secrets: TruffleHog will send every credential it finds to the service the credential belongs to (and to TruffleHog's verification endpoints for some detectors) to check whether it is live. This discloses the secrets to third parties over the network. Use it only on code you own, and never on untrusted code; it is refused with --offline, --untrusted and over MCP.";

/** Why `--verify-secrets` is refused, or undefined when it is allowed. */
export function verifySecretsRefusal(options: {
  offline?: boolean;
  untrusted?: boolean;
  mcp?: boolean;
}): string | undefined {
  if (options.mcp) return "--verify-secrets is not available over MCP";
  if (options.offline) return "--verify-secrets cannot be combined with --offline (or --profile quick): verification needs the network";
  if (options.untrusted) return "--verify-secrets cannot be combined with --untrusted: the audited repository could plant credentials whose verification reaches hosts it chooses";
  return undefined;
}

/** One TruffleHog result, reduced to what code-audit uses. */
export interface TrufflehogRecord {
  detector: string;
  decoder: string;
  /** File as TruffleHog reported it (absolute for filesystem, repository-relative for git). */
  file: string;
  line: number | undefined;
  /** Git results: commit id and date. */
  commit?: string;
  timestamp?: string;
  verified: boolean;
  verificationError: boolean;
  /** The secret (`Raw`, else `RawV2`): in memory only, never written anywhere. */
  secret?: string;
  /** `RawV2` when it differs from `Raw` (evidence scrubbing): in memory only. */
  secretAlt?: string;
}

export interface ParsedTrufflehogOutput {
  records: TrufflehogRecord[];
  /** Result lines seen (before the limit). */
  results: number;
  /** Lines that were not valid result objects. */
  malformed: number;
  /** More than `maxResults` results: the rest was not read. */
  truncated: boolean;
}

function stringField(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  return value.length > max ? value.slice(0, max) : value;
}

/**
 * Parse TruffleHog `--json` output (one object per line). Each line is parsed
 * on its own; a broken line is counted, never quoted (it can hold a secret).
 * `source` selects `SourceMetadata.Data.Filesystem` or `.Git`.
 */
export function parseTrufflehogOutput(
  text: string,
  source: "filesystem" | "git",
  maxResults = MAX_TRUFFLEHOG_RESULTS,
): ParsedTrufflehogOutput {
  const records: TrufflehogRecord[] = [];
  let results = 0;
  let malformed = 0;
  let truncated = false;
  let from = 0;
  while (from < text.length) {
    let end = text.indexOf("\n", from);
    if (end < 0) end = text.length;
    const start = from;
    from = end + 1;
    if (end - start > MAX_LINE_CHARS) {
      malformed += 1;
      continue;
    }
    const line = text.slice(start, end).trim();
    if (!line.startsWith("{")) continue;
    let entry: unknown;
    try {
      entry = JSON.parse(line);
    } catch {
      malformed += 1;
      continue;
    }
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      malformed += 1;
      continue;
    }
    const object = entry as Record<string, unknown>;
    const metadata = object.SourceMetadata as { Data?: Record<string, unknown> } | null | undefined;
    const data = metadata && typeof metadata === "object" ? metadata.Data : undefined;
    const where =
      data && typeof data === "object"
        ? (data[source === "filesystem" ? "Filesystem" : "Git"] as Record<string, unknown> | undefined)
        : undefined;
    if (!where || typeof where !== "object") {
      // Not a result of this source (a log line printed as JSON, say).
      if (typeof object.DetectorName === "string" || typeof object.DetectorType !== "undefined") malformed += 1;
      continue;
    }
    results += 1;
    if (records.length >= maxResults) {
      truncated = true;
      continue;
    }
    const raw = stringField(object.Raw, MAX_SECRET_CHARS + 1);
    const rawV2 = stringField(object.RawV2, MAX_SECRET_CHARS + 1);
    const usable = (value: string): string | undefined =>
      value.length > 0 && value.length <= MAX_SECRET_CHARS ? value : undefined;
    const secret = usable(raw) ?? usable(rawV2);
    const alt = usable(rawV2);
    const lineValue = where.line;
    records.push({
      detector: stringField(object.DetectorName, 200),
      decoder: stringField(object.DecoderName, 40),
      file: stringField(where.file, 8192),
      line: safeLine(typeof lineValue === "string" ? Number(lineValue) : lineValue),
      ...(source === "git"
        ? {
            commit: stringField(where.commit, 80).toLowerCase(),
            timestamp: stringField(where.timestamp, 64),
          }
        : {}),
      verified: object.Verified === true,
      verificationError:
        typeof object.VerificationError === "string" && object.VerificationError.length > 0,
      ...(secret !== undefined ? { secret } : {}),
      ...(alt !== undefined && alt !== secret ? { secretAlt: alt } : {}),
    });
  }
  return { records, results, malformed, truncated };
}

/** Rule id part for a TruffleHog detector name (`AWS` -> `aws`). */
export function trufflehogRuleSlug(detector: string): string {
  const slug = detector
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64)
    .replace(/-+$/g, "");
  return slug || "detector";
}

/** A detector name fit for a title (letters, digits and a few separators). */
function detectorLabel(detector: string): string {
  const label = detector.replace(/[^A-Za-z0-9 ._-]+/g, "").trim().slice(0, 64);
  return label || "unknown detector";
}

/** True when a TruffleHog result's value is an obvious placeholder. */
export function isTrufflehogPlaceholder(secret: string): boolean {
  return isPlaceholderSecret(secret);
}

/** Pieces of a secret to mask wherever they appear (the value, its lines). */
function secretPieces(record: TrufflehogRecord): string[] {
  const values = [record.secret, record.secretAlt].filter(
    (value): value is string => typeof value === "string" && value.length > 0,
  );
  const pieces: string[] = [];
  for (const value of values) {
    pieces.push(value);
    for (const line of value.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed.length >= 4) pieces.push(trimmed);
    }
  }
  return pieces.filter((piece) => piece.length >= 4);
}

/**
 * Evidence of a result: its source line with the secret (and every string
 * literal) masked. A result TruffleHog found through a decoder (base64,
 * UTF-16, escapes) is not visible on the line as such: its evidence is a
 * fixed text.
 */
export function trufflehogEvidence(
  record: TrufflehogRecord,
  sourceLine: string | undefined,
  file: string,
): string {
  const plain = record.decoder === "" || record.decoder.toUpperCase() === "PLAIN";
  if (!plain || sourceLine === undefined || record.secret === undefined) return "[redacted secret]";
  const pieces = secretPieces(record);
  // The value is masked on the whole line first: a cut of a long line must
  // never leave a piece of it.
  const scrubbed = scrubValues(sourceLine, pieces);
  const evidence = scrubValues(redactEvidence(scrubbed, { file, maskAllStrings: true }), pieces);
  return pieces.some((piece) => piece.length >= 8 && evidence.includes(piece))
    ? "[redacted secret]"
    : evidence;
}

/**
 * Lines (1-based) of a result: where its value starts in `lines`, at the
 * reported line when the value is there, else at the occurrence nearest to
 * it; the reported line when the value is not in the file as such.
 */
export function locateTrufflehogResult(
  record: TrufflehogRecord,
  lines: readonly string[] | undefined,
): { startLine: number; endLine: number; located: boolean } {
  const reported = record.line;
  const span = record.secret ? (record.secret.match(/\n/g) ?? []).length : 0;
  const first = record.secret?.split(/\r?\n/)[0]?.trim() ?? "";
  if (lines && first.length >= 4) {
    if (reported !== undefined && reported <= lines.length && (lines[reported - 1] ?? "").includes(first)) {
      return { startLine: reported, endLine: Math.min(lines.length, reported + span), located: true };
    }
    let best = -1;
    let bestDistance = Number.POSITIVE_INFINITY;
    const limit = Math.min(lines.length, 500_000);
    for (let index = 0; index < limit; index += 1) {
      if (!(lines[index] as string).includes(first)) continue;
      const distance = reported === undefined ? index : Math.abs(index + 1 - reported);
      if (distance < bestDistance) {
        best = index;
        bestDistance = distance;
        if (distance === 0) break;
      }
    }
    if (best >= 0) {
      return { startLine: best + 1, endLine: Math.min(lines.length, best + 1 + span), located: true };
    }
  }
  const line = reported !== undefined && (!lines || reported <= Math.max(1, lines.length)) ? reported : 1;
  return { startLine: line, endLine: line, located: false };
}

export interface TrufflehogFindings {
  findings: Finding[];
  /** SHA-256 of the secret of each finding (memory only). */
  secretHashes: Map<Finding, string>;
  /** The secret of each finding (memory only; never written). */
  secretValues: Map<Finding, string>;
  warnings: string[];
}

/**
 * Turn working-tree records into findings: one per secret value and file
 * (two detectors reporting the same value are one finding listing both
 * rules). `verify` says whether TruffleHog ran with verification, which
 * decides whether a result is marked `verified` / `unverified` at all.
 */
export function trufflehogFindings(
  records: readonly TrufflehogRecord[],
  options: {
    root: string;
    version?: string;
    verify: boolean;
    readLines?: (absolute: string) => readonly string[] | undefined;
  },
): TrufflehogFindings {
  const warnings = new Set<string>();
  const findings: Finding[] = [];
  const secretHashes = new Map<Finding, string>();
  const secretValues = new Map<Finding, string>();
  const byKey = new Map<string, number>();
  const cache = new Map<string, readonly string[] | undefined>();
  const readLines =
    options.readLines ??
    ((absolute: string): readonly string[] | undefined => {
      try {
        const stat = fs.statSync(absolute);
        if (!stat.isFile() || stat.size > MAX_LOOKUP_BYTES) return undefined;
        return splitLines(fs.readFileSync(absolute, "utf8"));
      } catch {
        return undefined;
      }
    });
  const linesOf = (absolute: string): readonly string[] | undefined => {
    if (cache.has(absolute)) return cache.get(absolute);
    if (cache.size >= 8) cache.clear();
    const lines = readLines(absolute);
    cache.set(absolute, lines);
    return lines;
  };
  let outside = 0;
  let withoutFile = 0;

  for (const record of records) {
    if (!record.file) {
      withoutFile += 1;
      continue;
    }
    let resolved: string;
    try {
      resolved = resolveInside(options.root, record.file);
    } catch (error) {
      if (error instanceof PathJailError) {
        outside += 1;
        continue;
      }
      throw error;
    }
    const relative = toPosixRelative(options.root, resolved);
    if (!relative || relative.startsWith("..")) {
      outside += 1;
      continue;
    }
    const lines = linesOf(resolved);
    const { startLine, endLine } = locateTrufflehogResult(record, lines);
    const slug = trufflehogRuleSlug(record.detector);
    const ruleId = `trufflehog-${slug}`;
    const label = detectorLabel(record.detector);
    const verified = options.verify && record.verified;
    const secretVerification = options.verify ? (verified ? "verified" : "unverified") : undefined;
    const message = verified
      ? "TruffleHog confirmed with the provider that this credential is live (--verify-secrets); the value is redacted in every output."
      : options.verify
        ? `A credential was detected by TruffleHog and checked with the provider, which did not confirm it as live${record.verificationError ? " (the check failed with an error)" : ""}; it may still be valid. The value is redacted in every output.`
        : "A credential was detected by TruffleHog (live verification is off); the value is redacted in every output.";
    const confidence: Confidence = verified ? "high" : "medium";
    const finding = createFinding({
      ruleId,
      title: `TruffleHog: ${label} credential`,
      category: "secrets",
      severity: "high",
      confidence,
      cwe: "CWE-798",
      owasp: "A07:2021",
      file: relative,
      startLine,
      endLine,
      evidence: trufflehogEvidence(record, lines?.[startLine - 1], relative),
      message,
      remediation:
        "Revoke and rotate the credential, move it to a secrets manager, and purge it from version control history.",
      references: ["CWE-798", "OWASP A07:2021"],
      provenance: {
        engine: TRUFFLEHOG_ENGINE,
        rule: slug,
        ...(options.version ? { version: options.version } : {}),
      },
      ...(secretVerification ? { secretVerification } : {}),
    });
    const placeholder =
      !verified && record.secret !== undefined && isTrufflehogPlaceholder(record.secret);
    const result = placeholder ? lowerConfidence(finding, ADJUSTMENT_PLACEHOLDER, "low") : finding;
    const hash = record.secret !== undefined ? secretHash(record.secret) : undefined;
    // One finding per value and file (or per rule, file and line without a value).
    const key = hash ? `${relative}\0${hash}` : `${ruleId}\0${relative}\0${startLine}`;
    const existing = byKey.get(key);
    if (existing !== undefined) {
      const before = findings[existing] as Finding;
      const merged = mergeFindingPair(before, result);
      findings[existing] = merged;
      const value = secretValues.get(before);
      const previousHash = secretHashes.get(before);
      secretValues.delete(before);
      secretHashes.delete(before);
      if (value !== undefined) secretValues.set(merged, value);
      if (previousHash !== undefined) secretHashes.set(merged, previousHash);
      continue;
    }
    byKey.set(key, findings.length);
    findings.push(result);
    if (hash !== undefined && record.secret !== undefined) {
      secretHashes.set(result, hash);
      secretValues.set(result, record.secret);
    }
  }
  if (outside > 0) warnings.add(`${outside} TruffleHog result(s) outside the audit root were dropped`);
  if (withoutFile > 0) warnings.add(`${withoutFile} TruffleHog result(s) without a file path were dropped`);
  return { findings, secretHashes, secretValues, warnings: [...warnings] };
}

/** Whether a TruffleHog binary knows `--no-ignore-tag` (asked once per path). */
const ignoreTagSupport = new Map<string, boolean>();

/**
 * True when `trufflehog --help` lists `--no-ignore-tag`. Older releases do
 * not have it and stop at an unknown flag, so it is only passed when listed.
 */
export async function trufflehogSupportsNoIgnoreTag(toolPath: string): Promise<boolean> {
  const known = ignoreTagSupport.get(toolPath);
  if (known !== undefined) return known;
  const result = await runTool(toolPath, ["--help"], { timeoutMs: 15_000, maxOutputBytes: 1024 * 1024 });
  const supported = /--(?:\[no-\])?no-ignore-tag\b/.test(`${result.stdout}\n${result.stderr}`);
  ignoreTagSupport.set(toolPath, supported);
  return supported;
}

/** Forget probed flag support (tests). */
export function resetTrufflehogProbeCache(): void {
  ignoreTagSupport.clear();
}

/** Proxy settings forwarded to TruffleHog when it verifies (only then). */
const PROXY_ENV_KEYS = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"];

export interface TrufflehogRunOutcome {
  exitCode: number;
  timedOut: boolean;
  truncated: boolean;
}

export interface TrufflehogResult extends TrufflehogFindings {
  status: "ok" | "partial" | "failed" | "timeout";
  detail: string;
  outcome: TrufflehogRunOutcome;
  /** Result lines in the output (before deduplication). */
  results: number;
  /** `--no-ignore-tag` was passed. */
  ignoreTagsOff: boolean;
}

/**
 * Run `trufflehog filesystem` over the audit root and convert its results.
 * Never throws for a tool failure; the status says what happened. Neither
 * stdout nor stderr is ever quoted: both can hold secrets.
 */
export async function runTrufflehog(options: {
  root: string;
  toolPath: string;
  version?: string;
  /** Live verification (`--verify-secrets`). */
  verify?: boolean;
  /** `--untrusted`: `trufflehog:ignore` comments must not hide anything. */
  untrusted?: boolean;
  timeoutMs?: number;
  maxOutputBytes?: number;
}): Promise<TrufflehogResult> {
  const verify = options.verify === true;
  const warnings: string[] = [];
  let ignoreTagsOff = false;
  if (options.untrusted) {
    ignoreTagsOff = await trufflehogSupportsNoIgnoreTag(options.toolPath);
    if (!ignoreTagsOff) {
      warnings.push(
        "--untrusted: this TruffleHog version does not support --no-ignore-tag, so trufflehog:ignore comments in the audited repository were honoured by TruffleHog (the built-in detectors and Gitleaks still see those lines)",
      );
    }
  }
  const args = [
    "filesystem",
    options.root,
    "--json",
    "--no-update",
    ...(verify ? [] : ["--no-verification"]),
    ...(ignoreTagsOff ? ["--no-ignore-tag"] : []),
  ];
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-trufflehog-"));
  fs.chmodSync(tmp, 0o700);
  const cleanup = registerCleanup([tmp]);
  const proxy: Record<string, string | undefined> = {};
  if (verify) for (const key of PROXY_ENV_KEYS) proxy[key] = process.env[key];
  let run: Awaited<ReturnType<typeof runTool>>;
  try {
    run = await runTool(options.toolPath, args, {
      cwd: options.root,
      timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxOutputBytes: options.maxOutputBytes ?? MAX_TRUFFLEHOG_OUTPUT_BYTES,
      env: { TMPDIR: tmp, ...proxy },
      onSpawn: cleanup.track,
    });
  } finally {
    cleanup.release();
  }
  const outcome: TrufflehogRunOutcome = {
    exitCode: run.exitCode,
    timedOut: run.timedOut,
    truncated: run.truncated,
  };
  const empty = {
    findings: [],
    secretHashes: new Map<Finding, string>(),
    secretValues: new Map<Finding, string>(),
    results: 0,
    ignoreTagsOff,
    outcome,
  };
  if (run.timedOut) return { ...empty, warnings, status: "timeout", detail: "timed out" };
  if (run.exitCode !== 0) {
    return { ...empty, warnings, status: "failed", detail: `exit code ${run.exitCode}` };
  }
  const parsed = parseTrufflehogOutput(run.stdout, "filesystem");
  // The output (with every secret in it) is not kept beyond this point.
  run = { ...run, stdout: "", stderr: "" };
  const converted = trufflehogFindings(parsed.records, {
    root: options.root,
    version: options.version,
    verify,
  });
  const results = parsed.results;
  const partial: string[] = [];
  if (parsed.malformed > 0) warnings.push(`${parsed.malformed} TruffleHog output line(s) could not be read and were skipped`);
  if (parsed.truncated) {
    warnings.push(`TruffleHog reported ${results} results; only the first ${MAX_TRUFFLEHOG_RESULTS} were read`);
    partial.push(`only the first ${MAX_TRUFFLEHOG_RESULTS} of ${results} results were read`);
  }
  if (outcome.truncated) {
    warnings.push(`TruffleHog output exceeded ${Math.round((options.maxOutputBytes ?? MAX_TRUFFLEHOG_OUTPUT_BYTES) / (1024 * 1024))} MB; the rest was not read`);
    partial.push("output size limit reached");
  }
  if (options.untrusted && !ignoreTagsOff) partial.push("trufflehog:ignore comments honoured (no --no-ignore-tag)");
  parsed.records.length = 0;
  for (const warning of converted.warnings) warnings.push(warning);
  return {
    ...converted,
    warnings,
    results,
    ignoreTagsOff,
    outcome,
    status: partial.length > 0 ? "partial" : "ok",
    detail: partial.join("; "),
  };
}

/** A finding with the secret behind it (memory only). */
export interface ValuedFinding {
  finding: Finding;
  value?: string;
}

/** Shortest value two findings may share by containment. */
const MIN_CONTAINED_VALUE = 8;

/**
 * Fold TruffleHog findings into the findings of the other secret engines
 * (built-in detectors, Gitleaks) by the secret VALUE, not by line: two
 * different secrets on one line stay two findings, and the same secret on a
 * line TruffleHog reports differently is one. A TruffleHog finding merges
 * into a finding of the same file whose value is the same (by SHA-256), or
 * where one value contains the other (a URL with a password, a key reported
 * with its prefix); when the other finding's value is not known (a private
 * key block, say) or the TruffleHog result carried none, overlapping lines
 * decide. What does not merge is returned in `unmatched`, to be reported on
 * its own (never merged by line with a finding of a known, different value).
 * Targets are secret findings and other findings for CWE-798 (a built-in
 * rule about a hard-coded credential, whose value is never known).
 */
export function mergeSecretsByValue(
  targets: readonly Finding[],
  valueOf: (finding: Finding) => string | undefined,
  extras: readonly ValuedFinding[],
): { findings: Finding[]; unmatched: ValuedFinding[]; merged: number } {
  const findings = [...targets];
  interface Entry {
    index: number;
    value?: string;
    hash?: string;
  }
  const byFile = new Map<string, Entry[]>();
  findings.forEach((finding, index) => {
    if (finding.kind === "hotspot") return;
    if (finding.category !== "secrets" && (finding.cwe ?? "").toUpperCase() !== "CWE-798") return;
    const value = valueOf(finding);
    const list = byFile.get(finding.file) ?? [];
    list.push({ index, ...(value !== undefined ? { value } : {}) });
    byFile.set(finding.file, list);
  });
  const unmatched: ValuedFinding[] = [];
  let merged = 0;
  for (const extra of extras) {
    const entries = byFile.get(extra.finding.file) ?? [];
    let target: Entry | undefined;
    if (extra.value !== undefined) {
      const hash = secretHash(extra.value);
      target = entries.find((entry) => {
        if (entry.value === undefined) return false;
        entry.hash ??= secretHash(entry.value);
        return entry.hash === hash;
      });
      target ??= entries.find(
        (entry) =>
          entry.value !== undefined &&
          Math.min(entry.value.length, (extra.value as string).length) >= MIN_CONTAINED_VALUE &&
          (entry.value.includes(extra.value as string) || (extra.value as string).includes(entry.value)),
      );
    }
    target ??= entries.find((entry) => {
      if (entry.value !== undefined && extra.value !== undefined) return false;
      const existing = findings[entry.index] as Finding;
      return existing.startLine <= extra.finding.endLine && extra.finding.startLine <= existing.endLine;
    });
    if (!target) {
      unmatched.push(extra);
      continue;
    }
    findings[target.index] = mergeFindingPair(findings[target.index] as Finding, extra.finding);
    merged += 1;
  }
  return { findings, unmatched, merged };
}
