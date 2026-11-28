/**
 * Line snapshot of a run (`lines.json`): for every file a finding or hotspot
 * is reported in, a salted hash of each of its lines at scan time. The run
 * keeps no source text; the hashes let `verify-fix` map the lines of a
 * finding onto the file as it is after a fix (`mapLineRange`), with the line
 * diff of `lineDiff.ts`.
 *
 * A hash is the first 12 hex digits of SHA-256(salt + line), with a random
 * salt per run, so equal lines of two runs do not have equal hashes.
 */
import crypto from "node:crypto";
import { z } from "zod";
import path from "node:path";
import type { Finding } from "./finding.js";
import { MAX_TEXT_FILE_BYTES } from "./inventory.js";
import { hasAmbiguousLineBreaks, lineMatches, splitDiffLines } from "./lineDiff.js";
import { readFileNoFollow } from "./safeFs.js";

export const LINE_SNAPSHOT_FILE = "lines.json";
/** Hex digits kept of each line hash. */
export const LINE_HASH_LENGTH = 12;
/** Files and lines a snapshot holds at most; files beyond are left out. */
export const LINE_SNAPSHOT_MAX_FILES = 2000;
export const LINE_SNAPSHOT_MAX_LINES = 400_000;
/** Lines of one file at most (the line diff's own limit). */
export const LINE_SNAPSHOT_MAX_FILE_LINES = 20_000;

export const LineSnapshotFileSchema = z.object({
  /** SHA-256 of the whole file. */
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
  lineCount: z.number().int().nonnegative(),
  /** `LINE_HASH_LENGTH` hex digits per line, concatenated; absent when not hashed. */
  hashes: z.string().regex(/^[a-f0-9]*$/).optional(),
  /** Why the lines were not hashed: `ambiguous-line-breaks` or `too-many-lines`. */
  unhashed: z.enum(["ambiguous-line-breaks", "too-many-lines"]).optional(),
});

export const LineSnapshotSchema = z.object({
  schemaVersion: z.literal(1),
  salt: z.string().regex(/^[a-f0-9]{16,64}$/),
  files: z.record(z.string(), LineSnapshotFileSchema),
  /** Files with findings that are not in the snapshot (unreadable, over a limit). */
  omitted: z.number().int().nonnegative().optional(),
  /**
   * Secret findings: fingerprint -> SHA-256(salt + SHA-256(value)) of the
   * secret value, so `verify-fix` can find the same value anywhere in the
   * tree. The value itself is never stored.
   */
  secrets: z.record(z.string().regex(/^[a-f0-9]{64}$/), z.string().regex(/^[a-f0-9]{64}$/)).optional(),
});

export type LineSnapshot = z.infer<typeof LineSnapshotSchema>;
export type LineSnapshotFile = z.infer<typeof LineSnapshotFileSchema>;

export function newSnapshotSalt(): string {
  return crypto.randomBytes(16).toString("hex");
}

export function sha256Hex(text: string | Buffer): string {
  return crypto.createHash("sha256").update(text).digest("hex");
}

/** The salted hash of every line of `text` (lines as `splitDiffLines` counts them). */
export function hashLines(text: string, salt: string): string[] {
  return splitDiffLines(text).map((line) =>
    crypto.createHash("sha256").update(salt).update("\0").update(line).digest("hex").slice(0, LINE_HASH_LENGTH),
  );
}

/** The snapshot entry of one file; `budget` is the number of lines still allowed. */
export function snapshotFile(text: string, salt: string, budget: number): LineSnapshotFile | undefined {
  const lines = splitDiffLines(text);
  const base = { sha256: sha256Hex(text), lineCount: lines.length };
  if (hasAmbiguousLineBreaks(text)) return { ...base, unhashed: "ambiguous-line-breaks" };
  if (lines.length > LINE_SNAPSHOT_MAX_FILE_LINES) return { ...base, unhashed: "too-many-lines" };
  if (lines.length > budget) return undefined;
  return { ...base, hashes: hashLines(text, salt).join("") };
}

/** The line hashes of a snapshot entry, or undefined when it has none. */
export function snapshotHashes(entry: LineSnapshotFile): string[] | undefined {
  if (entry.hashes === undefined || entry.hashes.length !== entry.lineCount * LINE_HASH_LENGTH) return undefined;
  const result: string[] = [];
  for (let index = 0; index < entry.hashes.length; index += LINE_HASH_LENGTH) {
    result.push(entry.hashes.slice(index, index + LINE_HASH_LENGTH));
  }
  return result;
}

export interface MappedRange {
  /** 1-based first and last line of the new text the old range corresponds to. */
  from: number;
  to: number;
  /** True when an old line of the range is unchanged in the new text. */
  exact: boolean;
}

/**
 * The lines of the new text that correspond to the old lines `start..end`
 * (1-based): the new positions of the old lines that are unchanged, or, when
 * all of them changed, the new lines between the nearest unchanged lines
 * above and below. Undefined when the diff is not computed (too many lines
 * or edits): the caller must then treat the whole file as the region.
 */
export function mapLineRange(
  oldHashes: readonly string[],
  newHashes: readonly string[],
  start: number,
  end: number,
): MappedRange | undefined {
  const matches = lineMatches(oldHashes, newHashes);
  if (matches === undefined) return undefined;
  const newCount = newHashes.length;
  if (newCount === 0) return { from: 1, to: 1, exact: false };
  const first = Math.max(1, start);
  const last = Math.max(first, Math.min(end, oldHashes.length));
  let lo = Infinity;
  let hi = -Infinity;
  for (let line = first; line <= last; line += 1) {
    const mapped = matches[line - 1];
    if (mapped !== undefined && mapped >= 0) {
      lo = Math.min(lo, mapped + 1);
      hi = Math.max(hi, mapped + 1);
    }
  }
  if (lo !== Infinity) return { from: lo, to: hi, exact: true };
  let above = 0;
  for (let line = first - 1; line >= 1; line -= 1) {
    const mapped = matches[line - 1];
    if (mapped !== undefined && mapped >= 0) {
      above = mapped + 1;
      break;
    }
  }
  let below = newCount + 1;
  for (let line = last + 1; line <= oldHashes.length; line += 1) {
    const mapped = matches[line - 1];
    if (mapped !== undefined && mapped >= 0) {
      below = mapped + 1;
      break;
    }
  }
  let from = above + 1;
  let to = below - 1;
  // A pure deletion: the old lines sat between two unchanged new lines.
  if (from > to) {
    from = Math.max(1, above);
    to = Math.min(newCount, Math.max(from, below));
  }
  return { from: Math.max(1, from), to: Math.min(newCount, Math.max(1, to)), exact: false };
}

/**
 * The snapshot of a scan: every file a finding or hotspot is reported in
 * (dependency findings and git history results excluded), read without
 * following a symbolic link, within the limits above.
 */
export function buildLineSnapshot(
  root: string,
  records: readonly Finding[],
  secretValueHashes: ReadonlyMap<string, string> = new Map(),
  salt: string = newSnapshotSalt(),
): LineSnapshot {
  const files: Record<string, LineSnapshotFile> = Object.create(null) as Record<string, LineSnapshotFile>;
  const wanted = new Set<string>();
  for (const record of records) {
    if (record.category === "sca" || record.provenance.engine === "gitleaks-history") continue;
    if (!record.file || path.isAbsolute(record.file) || record.file.split("/").includes("..")) continue;
    wanted.add(record.file);
  }
  let omitted = 0;
  let budget = LINE_SNAPSHOT_MAX_LINES;
  for (const file of [...wanted].sort()) {
    if (Object.keys(files).length >= LINE_SNAPSHOT_MAX_FILES) {
      omitted += 1;
      continue;
    }
    let buffer: Buffer | undefined;
    try {
      buffer = readFileNoFollow(path.join(root, ...file.split("/")), MAX_TEXT_FILE_BYTES);
    } catch {
      buffer = undefined;
    }
    if (buffer === undefined) {
      omitted += 1;
      continue;
    }
    const entry = snapshotFile(buffer.toString("utf8"), salt, budget);
    if (!entry) {
      omitted += 1;
      continue;
    }
    if (entry.hashes !== undefined) budget -= entry.lineCount;
    files[file] = entry;
  }
  const secrets: Record<string, string> = {};
  for (const record of records) {
    if (record.category !== "secrets") continue;
    const hash = secretValueHashes.get(secretValueKey(record.ruleId, record.file, record.startLine));
    if (hash !== undefined) secrets[record.fingerprint] = saltedSecretHash(salt, hash);
  }
  return {
    schemaVersion: 1,
    salt,
    files: { ...files },
    ...(omitted > 0 ? { omitted } : {}),
    ...(Object.keys(secrets).length > 0 ? { secrets } : {}),
  };
}

/** Key of a secret finding before ids and fingerprints are final. */
export function secretValueKey(ruleId: string, file: string, line: number): string {
  return `${ruleId}\0${file}\0${line}`;
}

/** The stored form of a secret value: `valueHash` is SHA-256 of the value (`secretHash`). */
export function saltedSecretHash(salt: string, valueHash: string): string {
  return sha256Hex(`${salt}\0${valueHash}`);
}

/** Configuration and ignore files that change what an engine reports, relative to the root. */
export const TOOL_CONFIG_FILES = [
  ".gitleaks.toml",
  ".gitleaksignore",
  ".semgrepignore",
  "osv-scanner.toml",
  ".code-audit-ignore",
  ".code-audit-baseline.json",
] as const;

/**
 * SHA-256 of each tool configuration file (null when absent), by the path
 * given (relative to `root`, or absolute for an operator file). Read
 * without following a symbolic link; a link or unreadable file is "unreadable".
 */
export function toolConfigHashes(root: string, extra: readonly string[] = []): Record<string, string | null> {
  const result: Record<string, string | null> = {};
  for (const name of [...TOOL_CONFIG_FILES, ...extra]) {
    const abs = path.isAbsolute(name) ? name : path.join(root, name);
    try {
      const buffer = readFileNoFollow(abs, 64 * 1024 * 1024);
      result[name] = buffer === undefined ? null : sha256Hex(buffer);
    } catch {
      result[name] = "unreadable";
    }
  }
  return result;
}

/**
 * A digest of what the scan reported: fingerprint, rule, location, evidence
 * and engine of every record, so `verify-fix` can tell that findings.json was
 * edited. Verdicts, agent-added findings and promotions do not change it.
 */
export function recordsDigest(records: readonly Finding[]): string {
  const rows = records
    .filter((record) => record.provenance.engine !== "agent" || record.source === "hotspot promotion")
    .map((record) =>
      JSON.stringify([
        record.fingerprint,
        record.ruleId,
        record.file,
        record.startLine,
        record.endLine,
        record.evidence,
        record.category,
        record.provenance.engine === "agent" ? "" : record.provenance.engine,
        record.package ?? "",
        record.installedVersion ?? "",
        record.advisoryId ?? "",
      ]),
    )
    .sort();
  return sha256Hex(rows.join("\n"));
}
