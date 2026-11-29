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
  computeFingerprint,
  createFinding,
  lowerConfidence,
  type Confidence,
  type Finding,
} from "../finding.js";
import { isPlaceholderSecret } from "../placeholder.js";
import { maskSecret, redactEvidence, scrubValues, splitLines } from "../redact.js";
import { DEFAULT_EXCLUDED_DIRS } from "../inventory.js";
import { PathJailError, resolveInside, toPosixRelative } from "../pathJail.js";
import { registerCleanup } from "./cleanup.js";
import { safeLine } from "./lines.js";
import { mergeFindingPair } from "./merge.js";
import { exitDescription, runTool } from "./run.js";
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

/** Separators a multi-part credential is joined with (`id:secret`, CSV, ...). */
const PIECE_SEPARATORS = /[:,;|=\s"'`]+/;
/** Shortest part of a value that is masked wherever it occurs. */
const MIN_PIECE = 6;

/**
 * Pieces of secret values to mask wherever they appear: each value whole,
 * its lines, and every part of at least six characters when it is split on
 * the separators multi-part credentials use (TruffleHog's `RawV2` joins an
 * id and its secret, for example).
 */
export function secretPieces(values: readonly (string | undefined)[]): string[] {
  const pieces = new Set<string>();
  for (const value of values) {
    if (typeof value !== "string" || value.length === 0) continue;
    if (value.trim().length >= 4) pieces.add(value);
    for (const line of value.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed.length >= 4) pieces.add(trimmed);
    }
    for (const part of value.split(PIECE_SEPARATORS)) {
      if (part.length >= MIN_PIECE) pieces.add(part);
    }
  }
  // A value that contains another (`RawV2` = id + secret, joined with or
  // without a separator): what is left beside the contained one is a secret
  // part of its own, masked from four characters on.
  const strings = values.filter((value): value is string => typeof value === "string" && value.length >= 4);
  for (const outer of strings) {
    for (const inner of strings) {
      if (inner === outer || !outer.includes(inner)) continue;
      for (const rest of outer.split(inner)) {
        const trimmed = rest.replace(/^[:,;|=\s"'`]+|[:,;|=\s"'`]+$/g, "");
        if (trimmed.length >= 4) pieces.add(trimmed);
      }
    }
  }
  return [...pieces];
}

/** Every 8-character window of a value (the fail-safe check of evidence). */
function windowsOf(value: string): string[] {
  const out: string[] = [];
  for (let at = 0; at + 8 <= value.length && out.length < 4096; at += 1) out.push(value.slice(at, at + 8));
  return out;
}

/**
 * True when `text` still holds a value whole or any 8-character window of
 * it: the evidence is then replaced by the fixed text.
 */
export function holdsSecretWindow(text: string, values: readonly (string | undefined)[]): boolean {
  for (const value of values) {
    if (typeof value !== "string" || value.length === 0) continue;
    if (value.length >= 4 && text.includes(value)) return true;
    if (windowsOf(value).some((window) => text.includes(window))) return true;
  }
  return false;
}

/** A run of token characters long enough to be a credential. */
const TOKEN_RUN = /[A-Za-z0-9+/_.-]{16,}={0,2}/g;

/**
 * True for a run that is recognisably not a secret: a path, a dotted,
 * dashed or snake_case name, or a single-case word, made of letters only
 * (`src/components/button.js`, `aws_access_key_id`).
 */
function isNonSecretRun(run: string): boolean {
  if (!/^[A-Za-z._/-]+$/.test(run)) return false;
  // A name with separators (snake_case, a path, a dotted name), or one word
  // in a single case.
  if (!/[._/-]/.test(run) && run !== run.toLowerCase() && run !== run.toUpperCase()) return false;
  return run.split(/[./_-]+/).every((segment) => segment.length <= 20);
}

/**
 * The second layer of TruffleHog evidence redaction: every token-like run of
 * 16 or more characters is masked, except a path or dotted name without
 * digits. A credential TruffleHog reported only in part, or another secret
 * on the same line, is masked this way even when no value names it.
 */
export function maskTokenRuns(text: string): string {
  return text.replace(TOKEN_RUN, (run) => (isNonSecretRun(run) ? run : maskSecret(run)));
}

/**
 * Evidence of a result: its source line with every known secret value of
 * that line (`pieces`: this result's and every other result's on the line)
 * masked, then every string literal, then every token-like run. A result
 * TruffleHog found through a decoder (base64, UTF-16, escapes) is not visible
 * on the line as such: its evidence is a fixed text.
 */
export function trufflehogEvidence(
  record: TrufflehogRecord,
  sourceLine: string | undefined,
  file: string,
  linePieces: readonly string[] = [],
): string {
  const plain = record.decoder === "" || record.decoder.toUpperCase() === "PLAIN";
  if (!plain || sourceLine === undefined || record.secret === undefined) return "[redacted secret]";
  const pieces = [...new Set([...secretPieces([record.secret, record.secretAlt]), ...linePieces])];
  // The values are masked on the whole line first: a cut of a long line must
  // never leave a piece of them.
  const scrubbed = scrubValues(sourceLine, pieces);
  const evidence = maskTokenRuns(scrubValues(redactEvidence(scrubbed, { file, maskAllStrings: true }), pieces));
  // Fail-safe: anything left of this result's values (whole, or any
  // 8-character window), or a piece of another value of the line.
  return holdsSecretWindow(evidence, [record.secret, record.secretAlt]) ||
    pieces.some((piece) => piece.length >= MIN_PIECE && evidence.includes(piece))
    ? "[redacted secret]"
    : evidence;
}

/** Directories whose results are dropped (`.git` always; the rest unless untrusted). */
export function trufflehogExcludedPath(relative: string, untrusted: boolean): boolean {
  const directories = relative.split("/").slice(0, -1).map((segment) => segment.toLowerCase());
  if (directories.includes(".git")) return true;
  if (untrusted) return false;
  const excluded = new Set(DEFAULT_EXCLUDED_DIRS.map((name) => name.toLowerCase()));
  return directories.some(
    (segment, index) => excluded.has(segment) && !(segment === "bin" && directories[index - 1] === "src"),
  );
}

/** A literal for a Go (RE2) regular expression. */
function goRegexLiteral(text: string): string {
  return text.replace(/[\\.+*?()|[\]{}^$]/g, "\\$&");
}

/**
 * Regular expressions (one per line) for TruffleHog's `--exclude-paths`:
 * `.git` and the scan's default-excluded directories BELOW the scan root.
 * TruffleHog walks the absolute root it is given and matches the patterns
 * against the paths it reaches (which start with that root), so each pattern
 * is anchored at the escaped root: a project that itself lies under a
 * directory named `build/` or `vendor/` is still scanned. A second form of
 * each pattern matches only relative paths (in case a version matches paths
 * relative to the root); it can never match an absolute path.
 */
export function trufflehogExcludePatterns(root: string): string {
  const prefix = goRegexLiteral(root.replace(/\/+$/, ""));
  const names = [...new Set([".git", ...DEFAULT_EXCLUDED_DIRS])];
  const lines: string[] = [];
  for (const name of names) {
    const dir = `(?i:${goRegexLiteral(name)})`;
    // An absolute path below the root, and (should a version match paths
    // relative to the root) a relative path, never an absolute one.
    lines.push(`^${prefix}/(?:.*/)?${dir}/`, `^(?:[^/].*/)?${dir}/`);
  }
  return `${lines.join("\n")}\n`;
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

/** Adjustment of a TruffleHog result in a generated lockfile. */
export const ADJUSTMENT_GENERATED_LOCKFILE = "generated-lockfile";

/**
 * True when `secret` lies inside the value of a lockfile's package-hash
 * field on `line`, in one of the known forms:
 *   - npm / yarn / pnpm `integrity` (`"integrity": "sha512-..."`,
 *     `integrity sha512-...`, `resolution: {integrity: sha512-...}`);
 *   - the `#<sha>` of a `resolved` URL (npm, yarn);
 *   - yarn berry and Cargo `checksum`, npm `shasum`;
 *   - poetry, uv, pdm `hash = "sha256:..."`, a Pipfile.lock `hashes` entry
 *     (`"sha256:..."`);
 *   - go.sum `h1:...`.
 * A line with credentials in a URL (`scheme://user@host`, with or without a
 * password) never qualifies: a token there is a secret, not a hash.
 */
export function isLockfileHash(line: string, secret: string | undefined): boolean {
  if (secret === undefined || secret.length === 0 || !line.includes(secret)) return false;
  if (/:\/\/[^\s/"'@]*@/.test(line)) return false;
  const values: string[] = [];
  for (const match of line.matchAll(/\b(?:integrity|checksum|shasum|hash)"?\s*[:=]?\s*"?((?:sha(?:1|256|384|512)[-:])?[A-Za-z0-9+/=_-]{16,})/gi)) {
    values.push(match[1] as string);
  }
  if (/^\s*"?resolved"?\s*[:\s]/.test(line)) {
    for (const match of line.matchAll(/#([a-fA-F0-9]{40,64})\b/g)) values.push(match[1] as string);
  }
  const listed = /^\s*"(sha(?:256|384|512)[:-][A-Za-z0-9+/=]{16,})",?\s*$/.exec(line);
  if (listed) values.push(listed[1] as string);
  const goSum = /^\S+ \S+ (h1:[A-Za-z0-9+/=]{20,})\s*$/.exec(line);
  if (goSum) values.push(goSum[1] as string);
  return values.some((value) => value.includes(secret));
}

/**
 * The password of a connection string (`scheme://user:password@host`, or a
 * `password=` parameter as in JDBC URLs), when it has one of at least four
 * characters.
 */
export function connectionPassword(value: string): string | undefined {
  const userinfo = /^[A-Za-z][A-Za-z0-9+.:-]{0,40}:\/\/[^:/@\s]*:([^@\s"'`]{4,})@/.exec(value);
  if (userinfo) return userinfo[1];
  // A quote or backtick that closes the string is not part of the password.
  const parameter = /[?&;]password=([^&;\s"'`]{4,})/i.exec(value);
  return parameter ? parameter[1] : undefined;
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
    /** `--untrusted`: default-excluded directories are not dropped (`.git` always is). */
    untrusted?: boolean;
    readLines?: (absolute: string) => readonly string[] | undefined;
    /**
     * What the scan's inventory knows of a file (relative path): a generated
     * lockfile (read for high-confidence secrets only), or a binary or
     * archive file (not read as text at all).
     */
    fileKind?: (relative: string) => "lockfile" | "binary" | undefined;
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
  let unusable = 0;
  let excludedResults = 0;

  // First pass: where each result is. Every secret value of a line is masked
  // in the evidence of every result on that line.
  interface Placed {
    record: TrufflehogRecord;
    resolved: string;
    relative: string;
    startLine: number;
    endLine: number;
    kind: "lockfile" | "binary" | undefined;
  }
  const placed: Placed[] = [];
  const piecesByLine = new Map<string, Set<string>>();
  for (const record of records) {
    if (!record.file) {
      withoutFile += 1;
      continue;
    }
    // A URL (`file://...`) or anything else that is not a plain path.
    if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(record.file) || record.file.includes("\0")) {
      unusable += 1;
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
    if (trufflehogExcludedPath(relative, options.untrusted === true)) {
      excludedResults += 1;
      continue;
    }
    const kind = options.fileKind?.(relative);
    // In an archive or a binary, TruffleHog's line refers to a decompressed
    // member or to newline bytes of the binary: not a line of the file.
    const { startLine, endLine } =
      kind === "binary" ? { startLine: 1, endLine: 1 } : locateTrufflehogResult(record, linesOf(resolved));
    placed.push({ record, resolved, relative, startLine, endLine, kind });
    for (let line = startLine; line <= endLine && line - startLine < 50; line += 1) {
      const key = `${relative}\0${line}`;
      const set = piecesByLine.get(key) ?? new Set<string>();
      for (const piece of secretPieces([record.secret, record.secretAlt])) set.add(piece);
      piecesByLine.set(key, set);
    }
  }

  // Findings with a value by file and start line (for the containment merge).
  const valuedAt = new Map<string, number[]>();
  for (const { record, resolved, relative, startLine, endLine, kind } of placed) {
    const lines = kind === "binary" ? undefined : linesOf(resolved);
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
    const where =
      kind === "binary"
        ? " It is inside an archive or binary file: TruffleHog's line number there is not a line of the file, so line 1 is reported."
        : "";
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
      evidence: trufflehogEvidence(record, lines?.[startLine - 1], relative, [
        ...(piecesByLine.get(`${relative}\0${startLine}`) ?? []),
      ]),
      message: `${message}${where}`,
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
    // The evidence masks every value of the line, so two secrets of one
    // detector on one line would have the same fingerprint: the masked form
    // of the value (its length and, from 16 characters, its first and last
    // two characters, as the evidence of other engines shows) tells them apart.
    const identified: Finding =
      record.secret !== undefined
        ? {
            ...finding,
            fingerprint: computeFingerprint(ruleId, relative, `${finding.evidence}\n${maskSecret(record.secret)}`),
          }
        : finding;
    const placeholder =
      !verified && record.secret !== undefined && isTrufflehogPlaceholder(record.secret);
    let result = placeholder ? lowerConfidence(identified, ADJUSTMENT_PLACEHOLDER, "low") : identified;
    if (!verified && kind === "lockfile" && isLockfileHash(lines?.[startLine - 1] ?? "", record.secret)) {
      // A package hash in a generated lockfile (`"integrity": "sha512-..."`)
      // that a detector took for a token: low confidence, still listed.
      // Any other result there (a URL with a password, say) is unchanged.
      result = lowerConfidence(result, ADJUSTMENT_GENERATED_LOCKFILE, "low");
    }
    // In an archive or binary only the line moves (to 1, with a note); the
    // confidence stays, so a secret only TruffleHog can see there still counts.
    const hash = record.secret !== undefined ? secretHash(record.secret) : undefined;
    // One finding per value, file and line (or per rule, file and line
    // without a value): two detectors reporting the same value there.
    const key = hash ? `${relative}\0${startLine}\0${hash}` : `${ruleId}\0${relative}\0${startLine}`;
    let existing = byKey.get(key);
    // Two detectors reporting one credential on the same line in two forms:
    // one value contains the other, or both are connection strings with the
    // same password (JDBC's `jdbc:postgresql://h/db?user=u&password=p` and
    // Postgres' rebuilt `postgresql://u:p@h`). One finding as well, keeping
    // the longer value. Never for a verified result (a verification belongs
    // to the value that was verified).
    let longer: string | undefined;
    if (existing === undefined && record.secret !== undefined && record.secret.length >= MIN_CONTAINED_VALUE && !verified) {
      const own = record.secret;
      existing = (valuedAt.get(`${relative}\0${startLine}`) ?? []).find((index) => {
        const other = findings[index] as Finding;
        const value = secretValues.get(other);
        if (value === undefined || other.secretVerification === "verified") return false;
        if (value.length >= MIN_CONTAINED_VALUE && (value.includes(own) || own.includes(value))) return true;
        const password = connectionPassword(own);
        return password !== undefined && password === connectionPassword(value);
      });
      if (existing !== undefined) {
        const value = secretValues.get(findings[existing] as Finding) as string;
        longer = own.length > value.length ? own : undefined;
      }
    }
    if (existing !== undefined) {
      const before = findings[existing] as Finding;
      const merged = mergeFindingPair(before, result);
      findings[existing] = merged;
      const value = longer ?? secretValues.get(before);
      const previousHash = longer !== undefined ? secretHash(longer) : secretHashes.get(before);
      secretValues.delete(before);
      secretHashes.delete(before);
      if (value !== undefined) secretValues.set(merged, value);
      if (previousHash !== undefined) secretHashes.set(merged, previousHash);
      if (hash !== undefined) byKey.set(key, existing);
      continue;
    }
    byKey.set(key, findings.length);
    if (hash !== undefined) {
      const at = `${relative}\0${startLine}`;
      valuedAt.set(at, [...(valuedAt.get(at) ?? []), findings.length]);
    }
    findings.push(result);
    if (hash !== undefined && record.secret !== undefined) {
      secretHashes.set(result, hash);
      secretValues.set(result, record.secret);
    }
  }
  if (outside > 0) warnings.add(`${outside} TruffleHog result(s) outside the audit root were dropped`);
  if (withoutFile > 0) warnings.add(`${withoutFile} TruffleHog result(s) without a file path were dropped`);
  if (unusable > 0) warnings.add(`${unusable} TruffleHog result(s) with an unusable file path (a URL) were dropped`);
  if (excludedResults > 0) {
    warnings.add(
      `${excludedResults} TruffleHog result(s) in .git/ or in directories the scan excludes by default were dropped${options.untrusted ? "" : " (--untrusted reports the excluded directories, never .git/)"}`,
    );
  }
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
  /** What the inventory knows of a file; see `trufflehogFindings`. */
  fileKind?: (relative: string) => "lockfile" | "binary" | undefined;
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
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-trufflehog-"));
  fs.chmodSync(tmp, 0o700);
  const cleanup = registerCleanup([tmp]);
  // With verification nothing outside what the scan inventories (`.git/`,
  // default-excluded directories such as node_modules/) may be read, so
  // nothing there is ever sent to a provider.
  let excludeFile: string | undefined;
  if (verify) {
    excludeFile = path.join(tmp, "exclude-paths.txt");
    fs.writeFileSync(excludeFile, trufflehogExcludePatterns(options.root), { mode: 0o600 });
  }
  const args = [
    "filesystem",
    options.root,
    "--json",
    "--no-update",
    ...(verify ? [] : ["--no-verification"]),
    ...(excludeFile ? [`--exclude-paths=${excludeFile}`] : []),
    ...(ignoreTagsOff ? ["--no-ignore-tag"] : []),
  ];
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
  // A failure is a warning like that of every other engine; neither stream
  // is quoted (both can hold secrets).
  if (run.timedOut) {
    warnings.push("trufflehog timed out; its results were not used");
    return { ...empty, warnings, status: "timeout", detail: "timed out" };
  }
  if (run.exitCode !== 0) {
    warnings.push(`trufflehog ${exitDescription(run)}; its results were not used`);
    return {
      ...empty,
      warnings,
      status: "failed",
      detail: run.signal ? `killed by signal ${run.signal}` : `exit code ${run.exitCode}`,
    };
  }
  const parsed = parseTrufflehogOutput(run.stdout, "filesystem");
  // The output (with every secret in it) is not kept beyond this point.
  run = { ...run, stdout: "", stderr: "" };
  const converted = trufflehogFindings(parsed.records, {
    root: options.root,
    version: options.version,
    verify,
    untrusted: options.untrusted === true,
    ...(options.fileKind ? { fileKind: options.fileKind } : {}),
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
 * (built-in detectors, Gitleaks) by the secret VALUE on the same lines: two
 * different secrets on one line stay two findings, and the same value on
 * another line is another occurrence. A TruffleHog finding merges into a
 * finding of the same file whose lines overlap and whose value is the same
 * (by SHA-256), or where one value contains the other (a URL with a
 * password, a key reported with its prefix); when the other finding's value
 * is not known (a private key block, say) or the TruffleHog result carried
 * none, the overlapping lines alone decide. A verification state is carried
 * only into a finding of the identical value: a verified result whose value
 * is not identical stays its own finding. What does not merge is returned in `unmatched`, to be reported on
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
    // Only findings on overlapping lines: the same value elsewhere in the
    // file is another occurrence, reported on its own line.
    const entries = (byFile.get(extra.finding.file) ?? []).filter((entry) => {
      const existing = findings[entry.index] as Finding;
      return existing.startLine <= extra.finding.endLine && extra.finding.startLine <= existing.endLine;
    });
    let target: Entry | undefined;
    let identical = false;
    if (extra.value !== undefined) {
      const hash = secretHash(extra.value);
      target = entries.find((entry) => {
        if (entry.value === undefined) return false;
        entry.hash ??= secretHash(entry.value);
        return entry.hash === hash;
      });
      identical = target !== undefined;
      target ??= entries.find(
        (entry) =>
          entry.value !== undefined &&
          Math.min(entry.value.length, (extra.value as string).length) >= MIN_CONTAINED_VALUE &&
          (entry.value.includes(extra.value as string) || (extra.value as string).includes(entry.value)),
      );
    }
    target ??= entries.find((entry) => entry.value === undefined || extra.value === undefined);
    // A verification result belongs to the value that was verified: a
    // verified result is merged only into a finding of the same value.
    if (!target || (!identical && extra.finding.secretVerification === "verified")) {
      unmatched.push(extra);
      continue;
    }
    let incoming = extra.finding;
    // `unverified` (checked, not confirmed live) is carried into a finding of
    // a related value, so the report still shows that it was checked; a
    // `verified` result never gets here unless the value is identical.
    if (!identical && incoming.secretVerification !== undefined && incoming.secretVerification !== "unverified") {
      const { secretVerification: _dropped, ...rest } = incoming;
      incoming = rest as Finding;
    }
    findings[target.index] = mergeFindingPair(findings[target.index] as Finding, incoming);
    merged += 1;
  }
  return { findings, unmatched, merged };
}
