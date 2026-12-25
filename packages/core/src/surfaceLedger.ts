/*
 * Coverage ledger of the entry inventory
 * --------------------------------------
 * `surface.json` lists the entries of a run (see `surface.ts`). This module
 * keeps what a reviewer concluded about them:
 *
 * - `surface-ledger.json`: conclusions per entry and check area, and entries
 *   a reviewer added by hand. Append-only; the last record of an entry and
 *   area is the current one.
 * - `read-receipts.json`: which lines of which files the tool handed out
 *   through `audit_read` / `audit_search` (and the CLI `read` / `search`).
 *
 * Rules:
 *
 * - an entry and area without a record is UNEXAMINED. Nothing here ever
 *   turns "nobody looked" into "no problem";
 * - `no_issue` needs the location of the code that handles or protects the
 *   entry, checked like the evidence of a verdict (a scanned file, a line
 *   that holds code). When that line, or the entry's own line, was never
 *   handed out by the tool in this run, the record is kept and marked
 *   self-reported: the reviewer may have read the file with other tools, so
 *   it is not refused, but nothing shows that it was fetched;
 * - `reported` names a finding of the run, `not_applicable` gives the reason,
 *   `follow_up` the fact that is missing.
 *
 * Trust: both files live in the run directory, which anyone who can write
 * the project can write. They are a working record for the reviewer and the
 * reader of the report, not proof. They never change a count, the exit code,
 * findings.json, SARIF or the upload. A file that is not valid is not used:
 * every entry is then shown as unexamined, with a notice.
 */
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { EvidenceFile } from "./evidenceCheck.js";
import { compileGlob } from "./glob.js";
import { MAX_TEXT_FILE_BYTES } from "./inventory.js";
import { PathJailError, resolveInside, toPosixRelative } from "./pathJail.js";
import { redactText } from "./redact.js";
import type { EntryCoverageReport } from "./report.js";
import { parseRunFile, RunFileError } from "./runSchemas.js";
import {
  loadRun,
  requireAuditRoot,
  resolveRun,
  RunStoreError,
  withRunLock,
  writeRunFile,
  type LoadedRun,
  type ResolveRunOptions,
} from "./runstore.js";
import { printable, readFileNoFollow, SafeFsError } from "./safeFs.js";
import {
  MAX_SURFACE_ENTRIES,
  isPlainRelativePath,
  SURFACE_FILE,
  SURFACE_KINDS,
  SurfaceDocumentSchema,
  surfaceEntryPath,
  surfaceText,
  type SurfaceDocument,
  type SurfaceEntry,
  type SurfaceKind,
} from "./surface.js";

export const LEDGER_FILE = "surface-ledger.json";
export const RECEIPTS_FILE = "read-receipts.json";
export const LEDGER_SCHEMA_VERSION = 1;

/** What is checked for every entry. */
export const CHECK_AREAS = ["access", "injection", "output", "files", "outbound", "data"] as const;
export type CheckArea = (typeof CHECK_AREAS)[number];

/** What each area asks. Shown by the tools. */
export const CHECK_AREA_TEXT: Readonly<Record<CheckArea, string>> = {
  access: "login, permission, ownership of the resource, checks that can be skipped",
  injection: "SQL, command, template, code execution, deserialization, XXE",
  output: "cross-site scripting, open redirect, response headers",
  files: "path traversal, upload, temporary files",
  outbound: "server-side request forgery, certificate checks",
  data: "sensitive data exposure, error details, mass assignment, logging",
};

/** The entry for what belongs to no single entry, and its areas. */
export const PROJECT_ENTRY = "project";
export const PROJECT_AREAS = ["secrets", "crypto", "config"] as const;
export type ProjectArea = (typeof PROJECT_AREAS)[number];
export const PROJECT_AREA_TEXT: Readonly<Record<ProjectArea, string>> = {
  secrets: "hard-coded credentials, keys and tokens",
  crypto: "algorithms, key sizes, randomness, TLS settings",
  config: "global settings: CORS, cookies, debug modes, security headers, deployment files",
};

export const COVER_CONCLUSIONS = ["reported", "no_issue", "not_applicable", "follow_up"] as const;
export type CoverConclusion = (typeof COVER_CONCLUSIONS)[number];

export const MAX_COVER_ROWS = 20;
export const MAX_COVER_NOTE = 300;
export const MIN_NOT_APPLICABLE_NOTE = 10;
export const MIN_NO_ISSUE_NOTE = 10;
export const MIN_FOLLOW_UP_NOTE = 20;
export const MAX_ADDED_ENTRIES = 500;
/** Records kept per entry and area; older ones are dropped and counted. */
export const MAX_RECORDS_PER_CELL = 10;
export const MAX_LEDGER_RECORDS = 80_000;
/** The ledger and the receipts are small files; a larger one is not read. */
export const MAX_LEDGER_BYTES = 48 * 1024 * 1024;
export const MAX_RECEIPT_FILES = 20_000;
export const MAX_RECEIPT_RANGES_PER_FILE = 2000;

const AREA = z.enum([...CHECK_AREAS, ...PROJECT_AREAS]);
const ENTRY_ID = z.string().regex(/^(?:E[1-9][0-9]{0,5}|A[1-9][0-9]{0,3}|project)$/);
const TEXT = z.string().max(MAX_COVER_NOTE * 8);
const RELATIVE_PATH = z.string().refine(isPlainRelativePath, "must be a relative path inside the audit root");
const LocationSchema = z.object({ file: RELATIVE_PATH, line: z.number().int().min(1) });

const LedgerRecordSchema = z.object({
  entry: ENTRY_ID,
  area: AREA,
  conclusion: z.enum(COVER_CONCLUSIONS),
  note: TEXT,
  finding: z.string().max(200).optional(),
  location: LocationSchema.optional(),
  /**
   * Was the code the conclusion rests on handed out by the tool in this run:
   * the entry's own line, and for `no_issue` the cited line. Not set for
   * `follow_up` and for the project entry without a location.
   */
  basis: z.enum(["read", "self_reported"]).optional(),
  reviewer: z.string().max(200).optional(),
  at: z.string().max(40),
});
export type LedgerRecord = z.infer<typeof LedgerRecordSchema>;

const AddedEntrySchema = z.object({
  id: z.string().regex(/^A[1-9][0-9]{0,3}$/),
  kind: z.enum(SURFACE_KINDS),
  method: z.string().max(80),
  path: TEXT,
  file: RELATIVE_PATH,
  line: z.number().int().min(1),
  handler: TEXT.optional(),
  note: TEXT.optional(),
  reviewer: z.string().max(200).optional(),
  at: z.string().max(40),
});
export type AddedEntry = z.infer<typeof AddedEntrySchema>;

const LedgerSchema = z.object({
  schemaVersion: z.literal(LEDGER_SCHEMA_VERSION),
  runId: z.string().max(200),
  added: z.array(AddedEntrySchema).max(MAX_ADDED_ENTRIES),
  records: z.array(LedgerRecordSchema).max(MAX_LEDGER_RECORDS),
  /** Records left out because an entry and area had more than `MAX_RECORDS_PER_CELL`. */
  dropped: z.number().int().min(0).optional(),
});
export type LedgerDocument = z.infer<typeof LedgerSchema>;

const ReceiptsSchema = z.object({
  schemaVersion: z.literal(LEDGER_SCHEMA_VERSION),
  runId: z.string().max(200),
  files: z.record(z.string().max(4096), z.array(z.tuple([z.number().int().min(1), z.number().int().min(1)])).max(MAX_RECEIPT_RANGES_PER_FILE)),
  /** Set when a read could not be added (a limit was reached): coverage may be understated. */
  incomplete: z.boolean().optional(),
});
export type ReceiptsDocument = z.infer<typeof ReceiptsSchema>;

function readSmallRunFile<S extends z.ZodTypeAny>(runDir: string, name: string, schema: S, maxBytes: number): z.infer<S> | undefined {
  let buffer: Buffer | undefined;
  try {
    // Only a regular file is opened: a FIFO planted under this name would
    // block the open, a directory or device is not a run file.
    const stat = fs.lstatSync(path.join(runDir, name), { throwIfNoEntry: false });
    if (stat === undefined) return undefined;
    if (!stat.isFile()) throw new RunStoreError(`cannot use ${name}: it is not a regular file`, "RUN_STORE_READ");
    buffer = readFileNoFollow(path.join(runDir, name), maxBytes);
  } catch (error) {
    if (error instanceof SafeFsError) throw new RunStoreError(`cannot use ${name}: ${error.message}`, "RUN_STORE_READ");
    throw error;
  }
  if (buffer === undefined) return undefined;
  try {
    return parseRunFile(buffer.toString("utf8"), schema, name);
  } catch (error) {
    // Without the detail of what is wrong: it quotes keys and values of the
    // file, which is text an agent would read as the tool's own words.
    if (error instanceof RunFileError) throw new RunStoreError(error.message.replace(/ \([\s\S]*$/, ""), "RUN_STORE_CORRUPT");
    throw error;
  }
}

/** A value read from a run file, or the problem that kept it from being used. */
interface Loaded<T> {
  value: T | undefined;
  problem?: string;
}

function tolerant<T>(read: () => T | undefined): Loaded<T> {
  try {
    return { value: read() };
  } catch (error) {
    if (!(error instanceof RunStoreError)) throw error;
    return { value: undefined, problem: error.message };
  }
}

function loadSurface(runDir: string): Loaded<SurfaceDocument> {
  return tolerant(() => readSmallRunFile(runDir, SURFACE_FILE, SurfaceDocumentSchema, MAX_LEDGER_BYTES) as SurfaceDocument | undefined);
}

/**
 * The run id the ledger and the receipts of a run directory must carry: the
 * one of its entry inventory (entry ids mean something only together with
 * it), else the directory name. A ledger copied from another run is not used.
 */
function runIdOf(runDir: string, surface?: SurfaceDocument): string {
  return (surface ?? loadSurface(runDir).value)?.runId ?? path.basename(runDir);
}

function emptyLedger(runDir: string): LedgerDocument {
  return { schemaVersion: LEDGER_SCHEMA_VERSION, runId: runIdOf(runDir), added: [], records: [] };
}

function readLedger(runDir: string): LedgerDocument | undefined {
  const document = readSmallRunFile(runDir, LEDGER_FILE, LedgerSchema, MAX_LEDGER_BYTES);
  if (document && document.runId !== runIdOf(runDir)) {
    throw new RunStoreError(`${LEDGER_FILE} belongs to another run`, "RUN_STORE_CORRUPT");
  }
  return document;
}

function readReceipts(runDir: string, runId = runIdOf(runDir)): ReceiptsDocument | undefined {
  const document = readSmallRunFile(runDir, RECEIPTS_FILE, ReceiptsSchema, MAX_LEDGER_BYTES);
  if (document && document.runId !== runId) {
    throw new RunStoreError(`${RECEIPTS_FILE} belongs to another run`, "RUN_STORE_CORRUPT");
  }
  return document;
}

function writeJsonFile(runDir: string, name: string, value: unknown): void {
  writeRunFile(runDir, name, `${JSON.stringify(value)}\n`);
}

/** Merge `[start, end]` into sorted, non-overlapping ranges. Adjacent ranges join. */
export function mergeRange(ranges: Array<[number, number]>, start: number, end: number): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  let from = start;
  let to = end;
  let placed = false;
  for (const [a, b] of ranges) {
    if (b < from - 1) out.push([a, b]);
    else if (a > to + 1) {
      if (!placed) {
        out.push([from, to]);
        placed = true;
      }
      out.push([a, b]);
    } else {
      from = Math.min(from, a);
      to = Math.max(to, b);
    }
  }
  if (!placed) out.push([from, to]);
  return out;
}

function wasRead(receipts: ReceiptsDocument | undefined, file: string, line: number): boolean {
  const ranges = receipts?.files[file];
  if (!ranges) return false;
  return ranges.some(([start, end]) => start <= line && line <= end);
}

export interface ReadReceipt {
  file: string;
  startLine: number;
  endLine: number;
}

/**
 * Record that the tool handed out these lines of this run's files. Called
 * by `audit_read` and `audit_search` after they produced their result. It
 * never fails the read: a problem (read-only run directory, invalid file)
 * is returned as a notice.
 */
export function recordReadReceipts(ref: string, reads: readonly ReadReceipt[], options: ResolveRunOptions = {}): string | undefined {
  if (reads.length === 0) return undefined;
  try {
    const runDir = resolveRun(ref, options).runDir;
    return withRunLock(runDir, () => {
      const runId = runIdOf(runDir);
      const loaded = tolerant(() => readReceipts(runDir, runId));
      // An invalid receipts file is replaced: it proves nothing either way.
      const document: ReceiptsDocument = loaded.value ?? { schemaVersion: LEDGER_SCHEMA_VERSION, runId, files: {} };
      const files = new Map(Object.entries(document.files));
      let incomplete = document.incomplete === true;
      for (const read of reads) {
        const start = Math.trunc(read.startLine);
        const end = Math.trunc(read.endLine);
        if (!Number.isFinite(start) || !Number.isFinite(end) || start < 1 || end < start || read.file.length > 4096) continue;
        const current = files.get(read.file);
        if (current === undefined && files.size >= MAX_RECEIPT_FILES) {
          incomplete = true;
          continue;
        }
        const merged = mergeRange(current ?? [], start, end);
        if (merged.length > MAX_RECEIPT_RANGES_PER_FILE) {
          incomplete = true;
          continue;
        }
        files.set(read.file, merged);
      }
      writeJsonFile(runDir, RECEIPTS_FILE, {
        schemaVersion: LEDGER_SCHEMA_VERSION,
        runId,
        files: Object.fromEntries(files),
        ...(incomplete ? { incomplete: true } : {}),
      } satisfies ReceiptsDocument);
      return undefined;
    });
  } catch (error) {
    const code = typeof error === "object" && error !== null && "code" in error ? String((error as { code: unknown }).code) : "error";
    return `the read was not added to ${RECEIPTS_FILE} (${printable(code, 40)}); a later conclusion about this code is marked self-reported`;
  }
}

export type EntryOrigin = "scan" | "reviewer";

/** An entry of a run as the ledger sees it: from the scan, or added by a reviewer. */
export interface LedgerEntry {
  id: string;
  origin: EntryOrigin;
  kind: SurfaceKind | "project";
  framework?: string;
  method?: string;
  /** Prefix and path joined. */
  path?: string;
  file?: string;
  line?: number;
  handler?: string;
  authHints?: string[];
  note?: string;
}

export interface AreaState {
  area: string;
  /** `unexamined` until a conclusion is recorded. */
  state: "unexamined" | CoverConclusion;
  selfReported?: boolean;
  note?: string;
  finding?: string;
  location?: { file: string; line: number };
  reviewer?: string;
  at?: string;
}

export type EntryStatus = "complete" | "partial" | "unexamined";

export interface EntryCoverage {
  entry: LedgerEntry;
  status: EntryStatus;
  areas: AreaState[];
}

export interface SurfaceCoverageSummary {
  /** Entries without the project entry. */
  entries: number;
  complete: number;
  partial: number;
  unexamined: number;
  /** Entries with at least one self-reported `no_issue`. */
  selfReported: number;
  /** Entries with at least one `follow_up`. */
  followUp: number;
  addedByReviewer: number;
  /** Entry and area pairs without a conclusion, the project entry included. */
  openAreas: number;
}

export interface SurfaceCoverage {
  /** False for a run without surface.json (made by a version before the inventory). */
  available: boolean;
  /** Warnings of the scan about the inventory. They quote file names: repository text. */
  scanWarnings?: string[];
  /** surface.json is there and cannot be used: coverage is unknown, not absent. */
  unusable?: boolean;
  summary: SurfaceCoverageSummary;
  project: EntryCoverage;
  entries: EntryCoverage[];
  languages: SurfaceDocument["languages"];
  unsupportedLanguages: string[];
  truncated?: SurfaceDocument["truncated"];
  /** Languages with source files and no recognised entry: not "zero entries". */
  unrecognised: string[];
  notices: string[];
}

function entryOfScan(entry: SurfaceEntry): LedgerEntry {
  return {
    id: entry.id,
    origin: "scan",
    kind: entry.kind,
    framework: entry.framework,
    method: entry.method,
    path: surfaceEntryPath(entry),
    file: entry.file,
    line: entry.line,
    ...(entry.handler !== undefined ? { handler: entry.handler } : {}),
    ...(entry.authHints ? { authHints: entry.authHints } : {}),
    ...(entry.note ? { note: entry.note } : {}),
  };
}

function entryOfReviewer(entry: AddedEntry): LedgerEntry {
  return {
    id: entry.id,
    origin: "reviewer",
    kind: entry.kind,
    method: entry.method,
    path: entry.path,
    file: entry.file,
    line: entry.line,
    ...(entry.handler !== undefined ? { handler: entry.handler } : {}),
    ...(entry.note ? { note: entry.note } : {}),
  };
}

function areasOf(entryId: string): readonly string[] {
  return entryId === PROJECT_ENTRY ? PROJECT_AREAS : CHECK_AREAS;
}

function coverageOf(entry: LedgerEntry, latest: Map<string, LedgerRecord>): EntryCoverage {
  const areas: AreaState[] = areasOf(entry.id).map((area) => {
    const record = latest.get(`${entry.id}\u0000${area}`);
    if (!record) return { area, state: "unexamined" };
    return {
      area,
      state: record.conclusion,
      // Only a recorded "read" counts as read: a record without a basis (a
      // hand-written one) is self-reported, except for the project entry,
      // which has no line of its own.
      ...(record.conclusion !== "follow_up" && record.basis !== "read" && (record.conclusion === "no_issue" || entry.file !== undefined || record.basis === "self_reported")
        ? { selfReported: true }
        : {}),
      ...(record.note ? { note: record.note } : {}),
      ...(record.finding ? { finding: record.finding } : {}),
      ...(record.location ? { location: record.location } : {}),
      ...(record.reviewer ? { reviewer: record.reviewer } : {}),
      at: record.at,
    };
  });
  const recorded = areas.filter((item) => item.state !== "unexamined").length;
  const settled = areas.filter((item) => item.state !== "unexamined" && item.state !== "follow_up").length;
  return {
    entry,
    status: recorded === 0 ? "unexamined" : settled === areas.length ? "complete" : "partial",
    areas,
  };
}

function buildCoverage(runDir: string): SurfaceCoverage {
  const notices: string[] = [];
  const surface = loadSurface(runDir);
  if (surface.problem) notices.push(`the entry inventory of this run cannot be used: ${surface.problem}`);
  const ledger = tolerant(() => readLedger(runDir));
  if (ledger.problem) {
    notices.push(`the coverage ledger of this run cannot be used, every entry is shown as unexamined: ${ledger.problem}`);
  }
  if (ledger.value?.dropped) notices.push(`${ledger.value.dropped} older record(s) of the coverage ledger were dropped (history limit)`);
  if (tolerant(() => readReceipts(runDir)).value?.incomplete) {
    notices.push("the record of what was read is incomplete (a limit was reached): some conclusions may be marked self-reported although the code was fetched");
  }
  const coverage = assembleCoverage(surface.value, ledger, notices);
  // What the scan could not do (a file that took too long, over-long lines).
  // These lines name files of the repository: data, kept apart from notices.
  const scanWarnings = (surface.value?.warnings ?? []).slice(0, 10).map((warning) => surfaceText(warning, 200));
  return { ...coverage, ...(scanWarnings.length > 0 ? { scanWarnings } : {}), ...(surface.problem ? { unusable: true } : {}) };
}

/** The coverage of an inventory nobody has recorded anything about (scan time). */
export function surfaceCoverageOfDocument(document: SurfaceDocument): SurfaceCoverage {
  return assembleCoverage(document, { value: undefined }, []);
}

function assembleCoverage(document: SurfaceDocument | undefined, ledger: Loaded<LedgerDocument>, notices: string[]): SurfaceCoverage {
  const scanEntries = (document?.entries ?? []).map(entryOfScan);
  const known = new Set(scanEntries.map((entry) => entry.id));
  const added = (ledger.value?.added ?? []).filter((entry) => !known.has(entry.id)).map(entryOfReviewer);
  for (const entry of added) known.add(entry.id);
  known.add(PROJECT_ENTRY);
  // The last valid record of an entry and area is the current one. A record
  // for an entry this run does not have, or an area the entry does not have,
  // is ignored (a hand-edited or copied ledger).
  const latest = new Map<string, LedgerRecord>();
  let ignored = 0;
  for (const record of ledger.value?.records ?? []) {
    if (!known.has(record.entry) || !areasOf(record.entry).includes(record.area)) {
      ignored += 1;
      continue;
    }
    latest.set(`${record.entry}\u0000${record.area}`, record);
  }
  if (ignored > 0) notices.push(`${ignored} record(s) of the coverage ledger name an entry or area this run does not have and are ignored`);
  const entries = [...scanEntries, ...added].map((entry) => coverageOf(entry, latest));
  const project = coverageOf({ id: PROJECT_ENTRY, origin: "scan", kind: "project" }, latest);
  const open = (item: EntryCoverage): number => item.areas.filter((area) => area.state === "unexamined").length;
  const languages = document?.languages ?? {};
  return {
    available: document !== undefined,
    summary: {
      entries: entries.length,
      complete: entries.filter((item) => item.status === "complete").length,
      partial: entries.filter((item) => item.status === "partial").length,
      unexamined: entries.filter((item) => item.status === "unexamined").length,
      selfReported: entries.filter((item) => item.areas.some((area) => area.selfReported)).length,
      followUp: entries.filter((item) => item.areas.some((area) => area.state === "follow_up")).length,
      addedByReviewer: added.length,
      openAreas: entries.reduce((sum, item) => sum + open(item), 0) + open(project),
    },
    project,
    entries,
    languages,
    unsupportedLanguages: document?.unsupportedLanguages ?? [],
    ...(document?.truncated ? { truncated: document.truncated } : {}),
    unrecognised: Object.entries(languages)
      .filter(([, value]) => value.files > 0 && value.entries === 0)
      .map(([language]) => language),
    notices,
  };
}

/** Entries named in the report section; the rest is counted. */
const REPORT_ENTRY_SAMPLE = 5;

/**
 * What the report says about entry coverage, or undefined when there is
 * nothing to say (a run without an inventory, or a project without source in
 * a language the inventory knows).
 */
export function entryCoverageReport(coverage: SurfaceCoverage): EntryCoverageReport | undefined {
  const none: EntryCoverageReport = {
    entries: 0,
    complete: 0,
    partial: 0,
    unexamined: 0,
    selfReported: 0,
    followUp: 0,
    addedByReviewer: 0,
    unexaminedSample: [],
    selfReportedSample: [],
    unrecognised: [],
    projectOpen: [],
  };
  if (coverage.unusable) return { ...none, unusable: true };
  if (!coverage.available) return undefined;
  if (coverage.entries.length === 0 && coverage.unrecognised.length === 0 && coverage.unsupportedLanguages.length === 0 && !coverage.truncated) return undefined;
  const sample = (items: EntryCoverage[]): EntryCoverageReport["unexaminedSample"] =>
    items.slice(0, REPORT_ENTRY_SAMPLE).map((item) => ({
      id: item.entry.id,
      text: `${item.entry.method ?? ""} ${item.entry.path ?? ""}`.trim(),
      file: item.entry.file ?? "",
      line: item.entry.line ?? 0,
    }));
  const hinted = (item: EntryCoverage): number => Number((item.entry.authHints?.length ?? 0) > 0);
  const unexamined = coverage.entries.filter((item) => item.status === "unexamined").sort((a, b) => hinted(a) - hinted(b));
  const summary = coverage.summary;
  return {
    entries: summary.entries,
    complete: summary.complete,
    partial: summary.partial,
    unexamined: summary.unexamined,
    selfReported: summary.selfReported,
    followUp: summary.followUp,
    addedByReviewer: summary.addedByReviewer,
    unexaminedSample: sample(unexamined),
    selfReportedSample: sample(coverage.entries.filter((item) => item.areas.some((area) => area.selfReported))),
    unrecognised: coverage.unrecognised,
    ...(coverage.unsupportedLanguages.length > 0 ? { unsupportedLanguages: coverage.unsupportedLanguages } : {}),
    ...(coverage.truncated ? { truncated: coverage.truncated.reason } : {}),
    // Only once the review has started: at scan time everything is open.
    projectOpen:
      summary.complete + summary.partial > 0 || coverage.project.status !== "unexamined"
        ? coverage.project.areas.filter((area) => area.state === "unexamined").map((area) => area.area)
        : [],
  };
}

/** Entries of a run with the current conclusion of every check area. */
export function surfaceCoverage(ref: string, options: ResolveRunOptions = {}): SurfaceCoverage {
  return buildCoverage(resolveRun(ref, options).runDir);
}

/** Same, for a run directory already resolved (the report). */
export function surfaceCoverageOfRunDir(runDir: string): SurfaceCoverage {
  return buildCoverage(runDir);
}

export interface SurfaceFilter {
  /** `open`: entries with an unexamined area or a follow-up. */
  state?: "all" | "open" | "unexamined" | "self_reported";
  kind?: string;
  /** Glob on the file of the entry. */
  file?: string;
  /** Only entries without an access hint. */
  withoutHint?: boolean;
}

export function filterSurfaceCoverage(coverage: SurfaceCoverage, filter: SurfaceFilter): EntryCoverage[] {
  let glob: ((relativePath: string) => boolean) | undefined;
  if (filter.file) {
    try {
      glob = compileGlob(filter.file);
    } catch (error) {
      throw new RunStoreError(error instanceof Error ? error.message : String(error), "INVALID_GLOB");
    }
  }
  return coverage.entries.filter((item) => {
    if (filter.state === "open" && item.status === "complete") return false;
    if (filter.state === "unexamined" && item.status !== "unexamined") return false;
    if (filter.state === "self_reported" && !item.areas.some((area) => area.selfReported)) return false;
    if (filter.kind && item.entry.kind !== filter.kind) return false;
    if (glob && !(item.entry.file !== undefined && glob(item.entry.file))) return false;
    // A hint that only says "something earlier in this file" does not take
    // an entry off the list of those to look at first.
    if (filter.withoutHint && (item.entry.authHints ?? []).some((hint) => !/ \((?:file|earlier in file)\)$/.test(hint))) return false;
    return true;
  });
}

function storedNote(value: string, max = MAX_COVER_NOTE): string {
  return surfaceText(redactText(value.trim()).replace(/\s+/g, " "), max);
}

function reviewerLabel(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const label = surfaceText(value.trim().replace(/\s+/g, " "), 80);
  return label === "" ? undefined : label;
}

/** A location a reviewer cites, resolved to a scanned file and a line that holds code. */
interface CheckedLocation {
  file: string;
  line: number;
}

class LocationChecker {
  private readonly root: string;
  private readonly scanned: Map<string, string>;
  private readonly opened = new Map<string, EvidenceFile>();

  constructor(run: LoadedRun) {
    this.root = requireAuditRoot(run);
    const files = (run.coverage as { scannedFiles?: Array<{ path: string; language: string }> }).scannedFiles;
    if (!Array.isArray(files)) {
      throw new RunStoreError(run.session.coverageProblem ?? "coverage.json of this run lists no scanned files", "RUN_STORE_CORRUPT");
    }
    this.scanned = new Map(files.map((entry) => [entry.path, entry.language]));
  }

  /** `needCode`: the line must hold code (not be blank or only a comment). */
  check(what: string, file: string, line: number, needCode: boolean): CheckedLocation {
    const shown = `${what} (${printable(file, 200)}:${line})`;
    const fail = (reason: string): never => {
      throw new RunStoreError(`${shown}: ${reason}`, "COVER_LOCATION_INVALID");
    };
    if (!Number.isInteger(line) || line < 1) fail("the line must be a positive integer");
    if (file === "" || file.includes("\u0000")) fail("a file path relative to the audit root is required");
    if (path.isAbsolute(file) || path.win32.isAbsolute(file)) fail("an absolute path is not accepted, use the path relative to the audit root");
    let resolved = "";
    try {
      resolved = resolveInside(this.root, file);
    } catch (error) {
      fail(error instanceof PathJailError ? "the path leaves the audit root" : "the path cannot be resolved inside the audit root");
    }
    const relPath = toPosixRelative(this.root, resolved);
    const language = this.scanned.get(relPath);
    if (language === undefined) fail("not a file this run scanned (missing, excluded, binary, oversized or created after the scan)");
    let target = this.opened.get(relPath);
    if (target === undefined) {
      let stat: fs.Stats | undefined;
      try {
        stat = fs.statSync(resolved);
      } catch {
        fail("no such file under the audit root");
      }
      if (!stat?.isFile() || stat.size > MAX_TEXT_FILE_BYTES) fail("not a regular text file within the read limit");
      target = new EvidenceFile(relPath, fs.readFileSync(resolved, "utf8"), language ?? "unknown");
      this.opened.set(relPath, target);
    }
    if (line > target.lineCount) fail(`line ${line} is beyond the end of the file (${target.lineCount} lines)`);
    if (needCode) {
      // Prose is not the code that handles an entry.
      if (language === "markdown" || language === "unknown") fail("documentation or a file of an unknown kind is not evidence; cite the code or configuration that handles or protects the entry");
      const kind = target.lineKind(line);
      if (kind === "blank") fail("the line is empty; cite the line of the code that handles or protects the entry");
      if (kind === "comment") fail("the line holds only a comment; a comment is not evidence, cite the code");
    }
    return { file: relPath, line };
  }
}

export interface CoverRowInput {
  entry: string;
  /** Area names, or `all` for every area of the entry. */
  areas: readonly string[];
  conclusion: string;
  note?: string;
  /** `reported`: id or fingerprint of the finding. */
  finding?: string;
  /** `no_issue`: where the handling or protecting code is. */
  file?: string;
  line?: number;
}

export interface CoverRowResult {
  entry: string;
  areas: string[];
  conclusion: CoverConclusion;
  /** `no_issue`: `read` or `self_reported`. */
  basis?: "read" | "self_reported";
  finding?: string;
}

export interface RecordCoverageResult {
  recorded: CoverRowResult[];
  /** Rows recorded as self-reported, with the reason. */
  selfReported: string[];
  summary: SurfaceCoverageSummary;
  notices: string[];
}

function rowError(index: number, message: string, code: string): never {
  throw new RunStoreError(`rows[${index}]: ${message}. Nothing was recorded`, code);
}

/**
 * Record conclusions (`audit_cover`). All rows are checked first; when one is
 * refused nothing is written, and the error names the row.
 */
export function recordCoverage(
  ref: string,
  rows: readonly CoverRowInput[],
  settings: { reviewer?: string } = {},
  options: ResolveRunOptions = {},
): RecordCoverageResult {
  if (rows.length === 0) throw new RunStoreError("at least one row is required", "COVER_ROWS_INVALID");
  if (rows.length > MAX_COVER_ROWS) {
    throw new RunStoreError(`at most ${MAX_COVER_ROWS} rows per call (received ${rows.length}); send the rest in another call`, "COVER_ROWS_INVALID");
  }
  const run = loadRun(ref, options);
  const runDir = run.runDir;
  const reviewer = reviewerLabel(settings.reviewer);
  const records = [...run.findings, ...run.hotspots];
  return withRunLock(runDir, () => {
    const surface = loadSurface(runDir);
    const scanEntries = (surface.value?.entries ?? []).map(entryOfScan);
    let ledger: LedgerDocument;
    try {
      ledger = readLedger(runDir) ?? emptyLedger(runDir);
    } catch (error) {
      throw new RunStoreError(
        `${error instanceof Error ? error.message : String(error)}. The coverage ledger of this run is not valid, so nothing was recorded; a person can remove ${LEDGER_FILE} from the run directory to start it again`,
        "COVER_LEDGER_INVALID",
      );
    }
    const entries = new Map<string, LedgerEntry>();
    for (const entry of scanEntries) entries.set(entry.id, entry);
    for (const entry of ledger.added) if (!entries.has(entry.id)) entries.set(entry.id, entryOfReviewer(entry));
    const receipts = tolerant(() => readReceipts(runDir)).value;
    let checker: LocationChecker | undefined;
    const at = new Date().toISOString();
    const fresh: LedgerRecord[] = [];
    const results: CoverRowResult[] = [];
    const selfReported: string[] = [];
    rows.forEach((row, index) => {
      const entryId = String(row.entry ?? "").trim();
      const entry = entryId === PROJECT_ENTRY ? undefined : entries.get(entryId);
      if (entryId !== PROJECT_ENTRY && !entry) {
        rowError(index, `unknown entry ${printable(entryId, 40)}; use an id that audit_surface lists, or "${PROJECT_ENTRY}"`, "COVER_ENTRY_UNKNOWN");
      }
      const allowed = areasOf(entryId);
      const wanted = [...new Set((Array.isArray(row.areas) ? row.areas : []).map((area) => String(area).trim()))];
      const areas = wanted.includes("all") ? [...allowed] : wanted;
      if (areas.length === 0) rowError(index, `areas is required: one or more of ${allowed.join(", ")}, or all`, "COVER_AREA_INVALID");
      for (const area of areas) {
        if (!allowed.includes(area)) {
          rowError(index, `unknown area ${printable(area, 40)} for ${entryId}; its areas are ${allowed.join(", ")}`, "COVER_AREA_INVALID");
        }
      }
      const conclusion = String(row.conclusion ?? "");
      if (!(COVER_CONCLUSIONS as readonly string[]).includes(conclusion)) {
        rowError(index, `conclusion must be one of ${COVER_CONCLUSIONS.join(", ")}`, "COVER_CONCLUSION_INVALID");
      }
      const note = storedNote(typeof row.note === "string" ? row.note : "");
      const base = { conclusion: conclusion as CoverConclusion, note, ...(reviewer ? { reviewer } : {}), at };
      let extra: Pick<LedgerRecord, "finding" | "location" | "basis"> = {};
      if (conclusion === "reported") {
        const wantedFinding = String(row.finding ?? "").trim();
        const finding = records.find((item) => item.id === wantedFinding || item.fingerprint === wantedFinding);
        if (wantedFinding === "" || !finding) {
          rowError(
            index,
            `reported needs finding: the id of a finding or hotspot of this run${wantedFinding ? ` (${printable(wantedFinding, 60)} is not one)` : ""}; add it with audit_add_finding first`,
            "COVER_FINDING_UNKNOWN",
          );
        }
        extra = { finding: finding?.id };
        if (entry?.file !== undefined && entry.line !== undefined) {
          const fetched = wasRead(receipts, entry.file, entry.line);
          extra.basis = fetched ? "read" : "self_reported";
          if (!fetched) selfReported.push(`rows[${index}] ${entryId}: not fetched with audit_read or audit_search in this run: the entry itself (${entry.file}:${entry.line})`);
        }
      } else if (conclusion === "no_issue") {
        if (typeof row.file !== "string" || typeof row.line !== "number") {
          rowError(index, "no_issue needs file and line: the code that handles or protects the entry, as you read it", "COVER_LOCATION_REQUIRED");
        }
        checker ??= new LocationChecker(run);
        let location: CheckedLocation;
        try {
          location = checker.check("location", row.file as string, row.line as number, true);
        } catch (error) {
          if (error instanceof RunStoreError) rowError(index, error.message, error.code);
          throw error;
        }
        if (note.length < MIN_NO_ISSUE_NOTE) {
          rowError(index, `no_issue needs a note of at least ${MIN_NO_ISSUE_NOTE} characters saying what the cited code does for this area`, "COVER_NOTE_REQUIRED");
        }
        const missing: string[] = [];
        if (!wasRead(receipts, location.file, location.line)) missing.push(`${location.file}:${location.line}`);
        if (entry?.file !== undefined && entry.line !== undefined && !wasRead(receipts, entry.file, entry.line)) {
          missing.push(`the entry itself (${entry.file}:${entry.line})`);
        }
        extra = { location, basis: missing.length === 0 ? "read" : "self_reported" };
        if (missing.length > 0) {
          selfReported.push(`rows[${index}] ${entryId}: not fetched with audit_read or audit_search in this run: ${missing.join(" and ")}`);
        }
      } else if (conclusion === "not_applicable") {
        if (note.length < MIN_NOT_APPLICABLE_NOTE) {
          rowError(index, `not_applicable needs a note of at least ${MIN_NOT_APPLICABLE_NOTE} characters saying why the area does not apply`, "COVER_NOTE_REQUIRED");
        }
        // Saying that an area cannot apply still takes a look at the entry.
        if (entry?.file !== undefined && entry.line !== undefined) {
          const fetched = wasRead(receipts, entry.file, entry.line);
          extra = { basis: fetched ? "read" : "self_reported" };
          if (!fetched) selfReported.push(`rows[${index}] ${entryId}: not fetched with audit_read or audit_search in this run: the entry itself (${entry.file}:${entry.line})`);
        }
      } else if (note.length < MIN_FOLLOW_UP_NOTE) {
        rowError(index, `follow_up needs a note of at least ${MIN_FOLLOW_UP_NOTE} characters naming the fact that is missing`, "COVER_NOTE_REQUIRED");
      }
      for (const area of areas) fresh.push({ entry: entryId, area: area as LedgerRecord["area"], ...base, ...extra });
      results.push({
        entry: entryId,
        areas,
        conclusion: conclusion as CoverConclusion,
        ...(extra.basis ? { basis: extra.basis } : {}),
        ...(extra.finding ? { finding: extra.finding } : {}),
      });
    });
    // Keep the newest records of every entry and area; when the ledger is
    // full, history goes first so that a first record is never refused.
    const all = [...ledger.records, ...fresh];
    let dropped = ledger.dropped ?? 0;
    let kept: LedgerRecord[] = [];
    for (const perCell of [MAX_RECORDS_PER_CELL, 2, 1]) {
      const count = new Map<string, number>();
      let left = 0;
      kept = [];
      for (let index = all.length - 1; index >= 0; index -= 1) {
        const record = all[index] as LedgerRecord;
        const key = `${record.entry}\u0000${record.area}`;
        const seen = count.get(key) ?? 0;
        if (seen >= perCell) {
          left += 1;
          continue;
        }
        count.set(key, seen + 1);
        kept.push(record);
      }
      kept.reverse();
      if (kept.length <= MAX_LEDGER_RECORDS) {
        dropped += left;
        break;
      }
    }
    if (kept.length > MAX_LEDGER_RECORDS) {
      throw new RunStoreError(`the coverage ledger holds ${MAX_LEDGER_RECORDS} records and takes no more`, "COVER_LEDGER_FULL");
    }
    writeJsonFile(runDir, LEDGER_FILE, {
      schemaVersion: LEDGER_SCHEMA_VERSION,
      runId: runIdOf(runDir),
      added: ledger.added,
      records: kept,
      ...(dropped > 0 ? { dropped } : {}),
    } satisfies LedgerDocument);
    const coverage = buildCoverage(runDir);
    return { recorded: results, selfReported, summary: coverage.summary, notices: [...run.notices, ...coverage.notices] };
  });
}

export interface AddEntryInput {
  kind?: string;
  method?: string;
  path: string;
  file: string;
  line: number;
  handler?: string;
  note?: string;
  reviewer?: string;
}

/**
 * Add an entry the scan did not list (an unsupported framework, a route
 * built at run time). The location must be a line of a scanned file.
 */
export function addSurfaceEntry(ref: string, input: AddEntryInput, options: ResolveRunOptions = {}): { entry: LedgerEntry; notices: string[] } {
  const run = loadRun(ref, options);
  const runDir = run.runDir;
  const kind = input.kind ?? "route";
  if (!(SURFACE_KINDS as readonly string[]).includes(kind)) {
    throw new RunStoreError(`kind must be one of ${SURFACE_KINDS.join(", ")}`, "SURFACE_ENTRY_INVALID");
  }
  const entryPath = storedNote(String(input.path ?? ""), 200);
  if (entryPath === "") throw new RunStoreError("path is required: the route path or tool name of the entry", "SURFACE_ENTRY_INVALID");
  const method = String(input.method ?? "ANY").trim().toUpperCase();
  if (!/^[A-Z]{2,10}(?:,[A-Z]{2,10}){0,7}$/.test(method)) {
    throw new RunStoreError("method must be an HTTP method (GET, POST, ...), ANY, TOOL, or several joined with a comma", "SURFACE_ENTRY_INVALID");
  }
  const location = new LocationChecker(run).check("entry", String(input.file ?? ""), Number(input.line), false);
  return withRunLock(runDir, () => {
    let ledger: LedgerDocument;
    try {
      ledger = readLedger(runDir) ?? emptyLedger(runDir);
    } catch (error) {
      throw new RunStoreError(
        `${error instanceof Error ? error.message : String(error)}. The coverage ledger of this run is not valid, so nothing was added`,
        "COVER_LEDGER_INVALID",
      );
    }
    const surface = loadSurface(runDir).value;
    const existing = [...(surface?.entries ?? []).map(entryOfScan), ...ledger.added.map(entryOfReviewer)].find(
      (entry) => entry.file === location.file && entry.line === location.line && entry.kind === kind,
    );
    if (existing) {
      throw new RunStoreError(`entry ${existing.id} is already at ${location.file}:${location.line}; record conclusions on it`, "SURFACE_ENTRY_DUPLICATE");
    }
    if (ledger.added.length >= MAX_ADDED_ENTRIES || (surface?.entries.length ?? 0) + ledger.added.length >= MAX_SURFACE_ENTRIES + MAX_ADDED_ENTRIES) {
      throw new RunStoreError(`a run takes at most ${MAX_ADDED_ENTRIES} added entries`, "SURFACE_ENTRY_LIMIT");
    }
    const numbers = ledger.added.map((entry) => Number(entry.id.slice(1)));
    if (Math.max(0, ...numbers) >= 9999) {
      throw new RunStoreError("the ids of added entries are used up for this run", "SURFACE_ENTRY_LIMIT");
    }
    const reviewer = reviewerLabel(input.reviewer);
    const added: AddedEntry = {
      id: `A${Math.max(0, ...numbers) + 1}`,
      kind: kind as SurfaceKind,
      method,
      path: entryPath,
      file: location.file,
      line: location.line,
      ...(input.handler ? { handler: storedNote(input.handler, 120) } : {}),
      ...(input.note ? { note: storedNote(input.note) } : {}),
      ...(reviewer ? { reviewer } : {}),
      at: new Date().toISOString(),
    };
    writeJsonFile(runDir, LEDGER_FILE, { ...ledger, runId: runIdOf(runDir), added: [...ledger.added, added] } satisfies LedgerDocument);
    return { entry: entryOfReviewer(added), notices: run.notices };
  });
}
