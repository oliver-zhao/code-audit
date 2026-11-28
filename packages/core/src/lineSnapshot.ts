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
import { repositoryVexFiles } from "./vex.js";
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
  /**
   * Secret findings: fingerprint -> keyed rolling hashes (13 hex digits
   * each, concatenated) of every `FRAGMENT_LENGTH`-byte window of the value
   * and of the reversed value, after a provider prefix. No plaintext.
   */
  fragments: z.record(z.string().regex(/^[a-f0-9]{64}$/), z.string().regex(/^[a-f0-9]*$/)).optional(),
  /**
   * Every file the scan inventoried: relative path -> the first 16 hex
   * digits of SHA-256 of its content, so `verify-fix` can tell new and
   * changed files.
   */
  inventory: z.record(z.string(), z.string().regex(/^[a-f0-9]{16}$/)).optional(),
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
  secretValues: ReadonlyMap<string, string> = new Map(),
  inventoryFiles: ReadonlyArray<{ relPath: string; absPath: string }> = [],
): LineSnapshot {
  const files: Record<string, LineSnapshotFile> = Object.create(null) as Record<string, LineSnapshotFile>;
  const wanted = new Set<string>();
  for (const record of records) {
    if (record.category === "sca" || record.category === "license" || record.provenance.engine === "gitleaks-history" || record.provenance.engine === "trufflehog-history") continue;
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
  const fragments: Record<string, string> = {};
  for (const record of records) {
    if (record.category !== "secrets") continue;
    const key = secretValueKey(record.ruleId, record.file, record.startLine);
    const hash = secretValueHashes.get(key);
    if (hash !== undefined) secrets[record.fingerprint] = saltedSecretHash(salt, hash);
    const value = secretValues.get(key);
    if (value !== undefined) {
      const hashes = secretFragmentHashes(salt, value);
      if (hashes.length > 0) fragments[record.fingerprint] = hashes.join("");
    }
  }
  const inventoryHashes: Record<string, string> = {};
  let hashed = 0;
  for (const file of inventoryFiles) {
    if (hashed >= SNAPSHOT_INVENTORY_MAX_FILES) break;
    try {
      const buffer = readFileNoFollow(file.absPath, MAX_TEXT_FILE_BYTES);
      if (buffer === undefined) continue;
      inventoryHashes[file.relPath] = sha256Hex(buffer.toString("utf8")).slice(0, 16);
      hashed += 1;
    } catch {
      // unreadable now: not recorded, so it counts as changed
    }
  }
  return {
    schemaVersion: 1,
    salt,
    files: { ...files },
    ...(omitted > 0 ? { omitted } : {}),
    ...(Object.keys(secrets).length > 0 ? { secrets } : {}),
    ...(Object.keys(fragments).length > 0 ? { fragments } : {}),
    ...(inventoryFiles.length > 0 ? { inventory: inventoryHashes } : {}),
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
  "trivy.yaml",
  ".trivyignore",
  ".trivyignore.yaml",
  ".code-audit-ignore",
  ".code-audit-baseline.json",
  "vex.json",
] as const;

/**
 * SHA-256 of each tool configuration file (null when absent), by the path
 * given (relative to `root`, or absolute for an operator file). Read
 * without following a symbolic link; a link or unreadable file is "unreadable".
 */
export function toolConfigHashes(root: string, extra: readonly string[] = []): Record<string, string | null> {
  const result: Record<string, string | null> = {};
  // `.vex/*.json` of the repository: a VEX file added or removed after the
  // scan changes which dependency findings are suppressed.
  const vexFiles = repositoryVexFiles(root).filter((name) => name !== "vex.json");
  for (const name of [...TOOL_CONFIG_FILES, ...vexFiles, ...extra]) {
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
 * A digest of what the scan itself reported: fingerprint, rule, file,
 * evidence and the dependency fields of every record the scan wrote. The
 * caller passes exactly that subset (see `scanRecordsOf` in runstore.ts):
 * verdicts, agent-added findings, hotspot promotions and `import --into`
 * do not change it. Fields a merge or a promotion may rewrite (engine,
 * severity, confidence, kind, lines) are not part of it.
 */
export function recordsDigest(records: readonly Finding[]): string {
  const rows = records
    .map((record) =>
      JSON.stringify([
        record.fingerprint,
        record.ruleId,
        record.file,
        record.evidence,
        record.package ?? "",
        record.installedVersion ?? "",
        record.advisoryId ?? "",
      ]),
    )
    .sort();
  return sha256Hex(rows.join("\n"));
}

/** Files whose content hash the snapshot records at most. */
export const SNAPSHOT_INVENTORY_MAX_FILES = 50_000;

/** Bytes of a secret fragment: a split piece of at least this length is found. */
export const FRAGMENT_LENGTH = 12;

/** A provider prefix (`ghp_`, `AKIA`, `xoxb-`, `sk-`) is not random: fragments start after it. */
const SECRET_PREFIX = /^(?:github_pat_|gh[pousr]_|xox[abposr]-|sk-(?:proj-|live-|test-)?|pk_(?:live|test)_|rk_(?:live|test)_|AKIA|ASIA|AIza|glpat-|npm_|[A-Za-z]{2,8}[_-])/;

/**
 * Two keyed polynomial hashes modulo primes below 2^26 (exact in double
 * arithmetic), from bases derived from the run's salt: 52 bits per window.
 */
export class FragmentHasher {
  private static readonly P1 = 67_108_859;
  private static readonly P2 = 67_108_837;
  readonly length: number;
  private readonly b1: number;
  private readonly b2: number;
  private readonly top1: number;
  private readonly top2: number;

  constructor(salt: string, length = FRAGMENT_LENGTH) {
    const seed = crypto.createHash("sha256").update(`fragment\0${salt}`).digest();
    this.length = length;
    this.b1 = 257 + (seed.readUInt32BE(0) % (FragmentHasher.P1 - 300));
    this.b2 = 257 + (seed.readUInt32BE(4) % (FragmentHasher.P2 - 300));
    let top1 = 1;
    let top2 = 1;
    for (let index = 1; index < length; index += 1) {
      top1 = (top1 * this.b1) % FragmentHasher.P1;
      top2 = (top2 * this.b2) % FragmentHasher.P2;
    }
    this.top1 = top1;
    this.top2 = top2;
  }

  private static hex(h1: number, h2: number): string {
    return (h1.toString(16).padStart(7, "0") + h2.toString(16).padStart(7, "0")).slice(1);
  }

  /** The hashes of every window of `bytes` (13 hex digits each). */
  windows(bytes: Uint8Array): string[] {
    const result: string[] = [];
    this.scan(bytes, (hash) => {
      result.push(hash);
      return false;
    });
    return result;
  }

  /** Calls `visit` with each window hash; stops when it returns true. Returns whether it stopped. */
  scan(bytes: Uint8Array, visit: (hash: string, end: number) => boolean): boolean {
    const n = this.length;
    if (bytes.length < n) return false;
    const P1 = FragmentHasher.P1;
    const P2 = FragmentHasher.P2;
    let h1 = 0;
    let h2 = 0;
    for (let index = 0; index < bytes.length; index += 1) {
      if (index >= n) {
        const out = bytes[index - n] as number;
        h1 = (h1 - ((out * this.top1) % P1) + P1) % P1;
        h2 = (h2 - ((out * this.top2) % P2) + P2) % P2;
      }
      const byte = bytes[index] as number;
      h1 = (h1 * this.b1 + byte) % P1;
      h2 = (h2 * this.b2 + byte) % P2;
      if (index >= n - 1 && visit(FragmentHasher.hex(h1, h2), index + 1)) return true;
    }
    return false;
  }
}

/** Fragment hashes of a secret value and of its reverse (after a provider prefix). */
export function secretFragmentHashes(salt: string, value: string): string[] {
  const prefix = SECRET_PREFIX.exec(value)?.[0].length ?? 0;
  const body = value.slice(prefix);
  const hasher = new FragmentHasher(salt);
  if (Buffer.byteLength(body, "utf8") < FRAGMENT_LENGTH) return [];
  const forward = hasher.windows(Buffer.from(body, "utf8"));
  const reverse = hasher.windows(Buffer.from([...value].reverse().join("").slice(0, body.length), "utf8"));
  return [...new Set([...forward, ...reverse])];
}
