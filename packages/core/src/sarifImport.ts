/**
 * Import of SARIF 2.1.0 results written by other scanners (CodeQL, Semgrep,
 * Trivy, Snyk, Checkov, ...) as code-audit findings.
 *
 * Everything in a SARIF file is untrusted data:
 *
 * - the file is read with size, nesting-depth and result-count limits, and a
 *   file that is not UTF-8 JSON is refused with an error code;
 * - only locations inside the audit root are accepted (the real path, with
 *   every symbolic link followed); anything else is dropped and counted;
 * - the evidence is the line of the audited file itself, read and redacted
 *   here; a `snippet` in the SARIF file is never used;
 * - messages and help texts are redacted, made one line, freed of the MCP
 *   wrapper delimiters and of mentions, and cut to `maxMessageChars`;
 * - rule ids and tool names are reduced to the id character set, and the
 *   title of an imported finding is built from them only;
 * - tags from the file are never copied into `tags` (a SARIF file must not be
 *   able to set `malicious-intent` or any other classification label).
 *
 * Nothing here executes anything or reaches the network.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import {
  createFinding,
  type Confidence,
  type Finding,
  type FindingCategory,
  type Severity,
} from "./finding.js";
import { detectLanguage } from "./language.js";
import { PathJailError, resolveInside, toPosixRelative, validateAuditRoot } from "./pathJail.js";
import {
  LINE_MASK_ALL,
  LINE_MASK_STRINGS,
  isCredentialFinding,
  redactEvidence,
  redactText,
  sensitiveLines,
  splitLines,
} from "./redact.js";
import { singleLineText } from "./report.js";
import { SafeFsError, readFileNoFollow } from "./safeFs.js";

/** Prefix of the engine name of every imported finding: `import:<tool>`. */
export const IMPORT_ENGINE_PREFIX = "import:";

export interface SarifImportLimits {
  /** Largest SARIF file read, in bytes. */
  maxFileBytes: number;
  /** Results taken from all files of one import together. */
  maxResults: number;
  /** Longest message, help text or justification kept, in characters. */
  maxMessageChars: number;
  /** Deepest nesting of arrays and objects accepted in a SARIF file. */
  maxDepth: number;
  /** Largest audited file whose lines are read for evidence, in bytes. */
  maxSourceBytes: number;
  /** SARIF files in one import. */
  maxFiles: number;
}

export const SARIF_IMPORT_LIMITS: Readonly<SarifImportLimits> = {
  maxFileBytes: 64 * 1024 * 1024,
  maxResults: 50_000,
  maxMessageChars: 2_000,
  maxDepth: 64,
  maxSourceBytes: 8 * 1024 * 1024,
  maxFiles: 20,
};

export type SarifImportErrorCode =
  | "SARIF_NOT_FOUND"
  | "SARIF_UNREADABLE"
  | "SARIF_TOO_LARGE"
  | "SARIF_NOT_UTF8"
  | "SARIF_TOO_DEEP"
  | "SARIF_INVALID_JSON"
  | "SARIF_INVALID"
  | "SARIF_TOO_MANY_FILES";

export class SarifImportError extends Error {
  constructor(
    message: string,
    readonly code: SarifImportErrorCode,
  ) {
    super(`${code}: ${message}`);
    this.name = "SarifImportError";
  }
}

// ---------------------------------------------------------------------------
// Lenient schema: what is read from a SARIF file. A field of the wrong type is
// treated as absent (`.catch(undefined)`), unknown fields are ignored. Only
// the shape of the top level (an object with a `runs` array) is required.

const optString = z.string().optional().catch(undefined);
const optNumber = z.number().optional().catch(undefined);
const optRecord = z.record(z.string(), z.unknown()).optional().catch(undefined);
const optArray = z.array(z.unknown()).optional().catch(undefined);

const MultiformatMessageSchema = z
  .object({ text: optString, markdown: optString })
  .loose()
  .optional()
  .catch(undefined);

const ReportingDescriptorSchema = z
  .object({
    id: optString,
    name: optString,
    shortDescription: MultiformatMessageSchema,
    fullDescription: MultiformatMessageSchema,
    help: MultiformatMessageSchema,
    helpUri: optString,
    messageStrings: optRecord,
    defaultConfiguration: z
      .object({ level: optString })
      .loose()
      .optional()
      .catch(undefined),
    properties: optRecord,
    relationships: optArray,
  })
  .loose();
type ReportingDescriptor = z.infer<typeof ReportingDescriptorSchema>;

const ToolComponentSchema = z
  .object({
    name: optString,
    version: optString,
    semanticVersion: optString,
    rules: optArray,
  })
  .loose();

const ResultSchema = z
  .object({
    ruleId: optString,
    ruleIndex: optNumber,
    rule: z
      .object({ id: optString, index: optNumber })
      .loose()
      .optional()
      .catch(undefined),
    kind: optString,
    level: optString,
    message: z
      .object({ text: optString, markdown: optString, id: optString, arguments: optArray })
      .loose()
      .optional()
      .catch(undefined),
    locations: optArray,
    suppressions: optArray,
    baselineState: optString,
    properties: optRecord,
  })
  .loose();
type SarifResult = z.infer<typeof ResultSchema>;

const RunSchema = z
  .object({
    tool: z
      .object({
        driver: ToolComponentSchema.optional().catch(undefined),
        extensions: optArray,
      })
      .loose()
      .optional()
      .catch(undefined),
    originalUriBaseIds: optRecord,
    artifacts: optArray,
    results: optArray,
  })
  .loose();
type SarifRun = z.infer<typeof RunSchema>;

const LogSchema = z
  .object({
    version: optString,
    runs: z.array(z.unknown()),
  })
  .loose();

// ---------------------------------------------------------------------------
// Reading the file.

/**
 * Deepest nesting of arrays and objects in a JSON text, stopping early once
 * `limit` is exceeded. Strings (with escapes) are skipped, so brackets inside
 * them do not count. Linear in the length of the text.
 */
export function jsonNestingDepth(text: string, limit = Number.POSITIVE_INFINITY): number {
  let depth = 0;
  let max = 0;
  let inString = false;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (inString) {
      if (code === 0x5c) index += 1; // backslash: skip the escaped character
      else if (code === 0x22) inString = false;
      continue;
    }
    if (code === 0x22) inString = true;
    else if (code === 0x5b || code === 0x7b) {
      depth += 1;
      if (depth > max) {
        max = depth;
        if (max > limit) return max;
      }
    } else if (code === 0x5d || code === 0x7d) depth -= 1;
  }
  return max;
}

/** Read and parse one SARIF file; every failure is a `SarifImportError`. */
export function readSarifDocument(
  file: string,
  limits: Pick<SarifImportLimits, "maxFileBytes" | "maxDepth"> = SARIF_IMPORT_LIMITS,
): { log: z.infer<typeof LogSchema>; sha256: string; bytes: number } {
  const shown = singleLineText(file, 300);
  let real: string;
  try {
    real = fs.realpathSync(path.resolve(file));
  } catch {
    throw new SarifImportError(`SARIF file not found: ${shown}`, "SARIF_NOT_FOUND");
  }
  let buffer: Buffer | undefined;
  try {
    // The real path has no symbolic link left in it.
    buffer = readFileNoFollow(real, limits.maxFileBytes);
  } catch (error) {
    if (error instanceof SafeFsError && error.code === "TOO_LARGE") {
      throw new SarifImportError(
        `SARIF file ${shown} is larger than the ${limits.maxFileBytes} byte limit`,
        "SARIF_TOO_LARGE",
      );
    }
    throw new SarifImportError(
      `SARIF file ${shown} cannot be read: ${error instanceof Error ? error.message : String(error)}`,
      "SARIF_UNREADABLE",
    );
  }
  if (!buffer) throw new SarifImportError(`SARIF file not found: ${shown}`, "SARIF_NOT_FOUND");
  const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");
  // SARIF files are UTF-8 (SARIF 2.1.0 §3.1). UTF-16 and other encodings
  // are refused rather than guessed.
  if (
    (buffer[0] === 0xff && buffer[1] === 0xfe) ||
    (buffer[0] === 0xfe && buffer[1] === 0xff)
  ) {
    throw new SarifImportError(`SARIF file ${shown} is UTF-16; only UTF-8 is accepted`, "SARIF_NOT_UTF8");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(buffer);
  } catch {
    throw new SarifImportError(`SARIF file ${shown} is not valid UTF-8`, "SARIF_NOT_UTF8");
  }
  const depth = jsonNestingDepth(text, limits.maxDepth);
  if (depth > limits.maxDepth) {
    throw new SarifImportError(
      `SARIF file ${shown} nests deeper than ${limits.maxDepth} levels`,
      "SARIF_TOO_DEEP",
    );
  }
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    throw new SarifImportError(
      `SARIF file ${shown} is not valid JSON: ${singleLineText(error instanceof Error ? error.message : String(error), 200)}`,
      "SARIF_INVALID_JSON",
    );
  }
  const parsed = LogSchema.safeParse(document);
  if (!parsed.success) {
    throw new SarifImportError(
      `SARIF file ${shown} is not a SARIF log (an object with a "runs" array is required)`,
      "SARIF_INVALID",
    );
  }
  const version = parsed.data.version;
  if (version !== undefined && !/^2\.1\./.test(version)) {
    throw new SarifImportError(
      `SARIF file ${shown} has version ${singleLineText(version, 20)}; only SARIF 2.1.x is read`,
      "SARIF_INVALID",
    );
  }
  return { log: parsed.data, sha256, bytes: buffer.length };
}

// ---------------------------------------------------------------------------
// Text from the file.

/**
 * Text from a SARIF file as it may appear in a finding: secrets masked, one
 * line, no control or bidi characters, no `<<<` / `>>>` runs (the MCP
 * wrapper delimiters cannot be spelled), no `@name` mentions, capped.
 */
export function importedText(value: unknown, max: number = SARIF_IMPORT_LIMITS.maxMessageChars): string {
  if (typeof value !== "string") return "";
  // Cut a very long text before the (line-based) redaction runs on it.
  const head = value.length > max * 4 ? value.slice(0, max * 4) : value;
  const redacted = redactText(head);
  const flat = singleLineText(redacted.replace(/\r\n|[\n\r\u000b\u000c\u0085\u2028\u2029]/g, " "), Number.MAX_SAFE_INTEGER)
    .replace(/([<>])\1{2,}/g, "$1$1")
    .replace(/@(?=[A-Za-z0-9_-])/g, "@\u200b")
    .replace(/\s{2,}/g, " ")
    .trim();
  return flat.length > max ? `${flat.slice(0, max)}…` : flat;
}

/**
 * A short token from the file (an original rule id, a version, a location
 * quoted in a warning): only characters that occur in identifiers, versions
 * and paths are kept, everything else becomes `?`, so no sentence can be
 * smuggled through it into a place that is not wrapped as untrusted content.
 */
export function importedToken(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  const token = value.replace(/[^A-Za-z0-9._/:%+@-]/g, "?").replace(/@(?=[A-Za-z0-9_-])/g, "@?");
  return token.length > max ? `${token.slice(0, max)}…` : token;
}

/** A tool or rule name reduced to the id character set (`[a-z0-9-]`). */
export function importIdPart(value: string | undefined, max: number, fallback: string): string {
  const id = (value ?? "")
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, max)
    .replace(/-+$/g, "");
  return id || fallback;
}

/** Engine name of findings imported from `tool`. */
export function importEngineName(tool: string): string {
  return `${IMPORT_ENGINE_PREFIX}${importIdPart(tool, 40, "sarif")}`;
}

// ---------------------------------------------------------------------------
// Mapping.

const SEVERITY_WORDS: Record<string, Severity> = {
  critical: "critical",
  high: "high",
  error: "high",
  medium: "medium",
  moderate: "medium",
  warning: "medium",
  low: "low",
  note: "low",
  recommendation: "low",
  info: "info",
  informational: "info",
  none: "info",
};

/** CVSS-style score (SARIF `security-severity`) to a severity. */
export function importSeverityFromScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "info";
}

function scoreOf(value: unknown): number | undefined {
  const number =
    typeof value === "number"
      ? value
      : typeof value === "string" && /^\s*\d{1,2}(?:\.\d{1,3})?\s*$/.test(value)
        ? Number(value)
        : Number.NaN;
  return Number.isFinite(number) && number >= 0 && number <= 10 ? number : undefined;
}

/**
 * Severity of a result. The most specific statement wins:
 * 1. `security-severity` (a CVSS score, result then rule properties);
 * 2. a `severity` property naming a level (result then rule properties);
 * 3. the SARIF `level` (result, then the rule's default configuration,
 *    then the SARIF default `warning`).
 */
export function importedSeverity(
  result: { level?: string; properties?: Record<string, unknown> },
  rule: { defaultConfiguration?: { level?: string }; properties?: Record<string, unknown> } | undefined,
): { severity: Severity; cvss?: number; basis: "security-severity" | "severity" | "level" } {
  for (const properties of [result.properties, rule?.properties]) {
    const score = scoreOf(properties?.["security-severity"]);
    if (score !== undefined) return { severity: importSeverityFromScore(score), cvss: score, basis: "security-severity" };
  }
  for (const properties of [result.properties, rule?.properties]) {
    const word = properties?.severity;
    if (typeof word === "string") {
      const severity = SEVERITY_WORDS[word.trim().toLowerCase()];
      if (severity) return { severity, basis: "severity" };
    }
  }
  const level = (result.level ?? rule?.defaultConfiguration?.level ?? "warning").toLowerCase();
  const severity: Severity =
    level === "error" ? "high" : level === "note" ? "low" : level === "none" ? "info" : "medium";
  return { severity, basis: "level" };
}

/** Confidence from a `precision` property (CodeQL); medium by default. */
export function importedConfidence(
  result: { properties?: Record<string, unknown> },
  rule: { properties?: Record<string, unknown> } | undefined,
): Confidence {
  for (const properties of [result.properties, rule?.properties]) {
    const precision = properties?.precision;
    if (typeof precision !== "string") continue;
    switch (precision.trim().toLowerCase()) {
      case "very-high":
      case "high":
        return "high";
      case "medium":
        return "medium";
      case "low":
      case "very-low":
        return "low";
      default:
        break;
    }
  }
  return "medium";
}

const CWE_TAG = /^(?:external\/cwe\/)?cwe[-_ :]?(\d{1,7})(?!\d)/i;

function cweFromText(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const match = CWE_TAG.exec(value.trim());
  const number = match?.[1] ? Number(match[1]) : 0;
  return number > 0 ? `CWE-${number}` : undefined;
}

/**
 * CWE of a result: from `tags` (`external/cwe/cwe-89`, `CWE-89`,
 * `CWE-89: ...`) of the result or the rule, a `cwe` property, or a rule
 * relationship whose target is in a CWE taxonomy.
 */
export function importedCwe(
  result: { properties?: Record<string, unknown> },
  rule: ReportingDescriptor | undefined,
): string | undefined {
  for (const properties of [result.properties, rule?.properties]) {
    const tags = properties?.tags;
    if (Array.isArray(tags)) {
      for (const tag of tags.slice(0, 200)) {
        const cwe = cweFromText(tag);
        if (cwe) return cwe;
      }
    }
    const direct = properties?.cwe;
    for (const value of Array.isArray(direct) ? direct.slice(0, 20) : [direct]) {
      const cwe = cweFromText(value) ?? (typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? `CWE-${value}` : undefined);
      if (cwe) return cwe;
    }
  }
  for (const relationship of (rule?.relationships ?? []).slice(0, 50)) {
    if (typeof relationship !== "object" || relationship === null) continue;
    const target = (relationship as { target?: unknown }).target as
      | { id?: unknown; toolComponent?: { name?: unknown } }
      | undefined;
    if (!target || typeof target !== "object") continue;
    const component = typeof target.toolComponent?.name === "string" ? target.toolComponent.name : "";
    const id = typeof target.id === "string" ? target.id.trim() : "";
    const fromId = cweFromText(id);
    if (fromId) return fromId;
    if (/^cwe$/i.test(component) && /^\d{1,6}$/.test(id)) return `CWE-${Number(id)}`;
  }
  return undefined;
}

const CONFIG_TOOLS = new Set(["checkov", "trivy", "kics", "tfsec", "terrascan", "hadolint", "kube-linter", "kubescape"]);

function importedCategory(tool: string, ruleId: string, rule: ReportingDescriptor | undefined, result: SarifResult): FindingCategory {
  const tags = [
    ...(Array.isArray(result.properties?.tags) ? result.properties.tags : []),
    ...(Array.isArray(rule?.properties?.tags) ? rule.properties.tags : []),
  ]
    .slice(0, 200)
    .filter((tag): tag is string => typeof tag === "string")
    .map((tag) => tag.toLowerCase());
  if (tags.some((tag) => tag === "secret" || tag === "secrets") || /(?:^|-)secrets?(?:-|$)/.test(ruleId)) {
    return "secrets";
  }
  if (
    CONFIG_TOOLS.has(tool) ||
    tags.some((tag) => tag === "iac" || tag === "misconfiguration" || tag === "terraform" || tag === "kubernetes" || tag === "dockerfile")
  ) {
    return "config";
  }
  return "sast";
}

/** The `{0}` placeholders of a SARIF message string, filled in. */
function fillArguments(template: string, args: unknown[] | undefined): string {
  return template.replace(/\{(\d{1,2})\}/g, (match, index: string) => {
    const value = args?.[Number(index)];
    return typeof value === "string" || typeof value === "number" ? String(value) : match;
  });
}

function messageOf(result: SarifResult, rule: ReportingDescriptor | undefined): string {
  const message = result.message;
  if (message?.text) return fillArguments(message.text, message.arguments);
  if (message?.markdown) return fillArguments(message.markdown, message.arguments);
  if (message?.id && rule?.messageStrings) {
    const entry = rule.messageStrings[message.id] as { text?: unknown } | undefined;
    if (entry && typeof entry.text === "string") return fillArguments(entry.text, message.arguments);
  }
  return rule?.shortDescription?.text ?? rule?.name ?? "";
}

function safeHelpUri(value: string | undefined): string | undefined {
  if (!value) return undefined;
  return /^https:\/\/[A-Za-z0-9.-]{1,253}(?:[/?#][A-Za-z0-9\-._~/?#%=&+:,;!$*@]{0,300})?$/.test(value) ? value : undefined;
}

// ---------------------------------------------------------------------------
// Locations.

interface UriBase {
  uri?: unknown;
  uriBaseId?: unknown;
}

/** Path of a `file:` URI; undefined for another host or a malformed URI. */
function filePathOfUri(uri: string): string | undefined {
  try {
    const url = new URL(uri);
    if (url.protocol !== "file:") return undefined;
    if (url.hostname !== "" && url.hostname !== "localhost") return undefined;
    return fileURLToPath(url);
  } catch {
    return undefined;
  }
}

function decodeUriPath(uri: string): string {
  if (!uri.includes("%")) return uri;
  try {
    return decodeURIComponent(uri);
  } catch {
    return uri;
  }
}

const SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*:/;
const WINDOWS_DRIVE = /^[A-Za-z]:[\\/]/;

/**
 * Absolute directory a `uriBaseId` stands for, from `originalUriBaseIds`
 * (following its own `uriBaseId` a few levels). An id that is not defined
 * (`%SRCROOT%` without a definition) is the audit root.
 */
function baseDirectory(
  id: string | undefined,
  bases: Record<string, unknown> | undefined,
  root: string,
  depth = 0,
): string | undefined {
  if (id === undefined || depth > 4) return root;
  const entry = bases?.[id] as UriBase | undefined;
  if (!entry || typeof entry !== "object" || typeof entry.uri !== "string" || entry.uri === "") return root;
  const uri = entry.uri;
  if (/^file:/i.test(uri)) return filePathOfUri(uri);
  if (SCHEME.test(uri) && !WINDOWS_DRIVE.test(uri)) return undefined;
  const decoded = decodeUriPath(uri);
  if (path.isAbsolute(decoded)) return decoded;
  const parent = baseDirectory(typeof entry.uriBaseId === "string" ? entry.uriBaseId : undefined, bases, root, depth + 1);
  return parent === undefined ? undefined : path.resolve(parent, decoded);
}

type DropReason =
  | "no-location"
  | "not-a-file-uri"
  | "outside-root"
  | "not-a-file"
  | "line-past-end"
  | "not-applicable"
  | "absent"
  | "malformed"
  | "over-limit";

const DROP_TEXT: Record<DropReason, string> = {
  "no-location": "without a file location",
  "not-a-file-uri": "with a location that is not a local file",
  "outside-root": "outside the audit root",
  "not-a-file": "naming a file that does not exist in the audit root",
  "line-past-end": "on a line past the end of the file",
  "not-applicable": "of kind pass or notApplicable",
  absent: "with baselineState absent (no longer present)",
  malformed: "that are not SARIF result objects",
  "over-limit": "beyond the result limit",
};

interface LocatedResult {
  relPath: string;
  absolute: string;
  startLine: number;
  endLine: number;
  startColumn?: number;
}

/** The real path of `absolute` inside the root, when it is a regular file there. */
function checkPath(root: string, absolute: string): { resolved: string; relPath: string } | DropReason {
  let resolved: string;
  try {
    resolved = resolveInside(root, absolute);
  } catch (error) {
    if (error instanceof PathJailError) return "outside-root";
    throw error;
  }
  const relPath = toPosixRelative(root, resolved);
  if (relPath === "") return "not-a-file";
  try {
    if (!fs.statSync(resolved).isFile()) return "not-a-file";
  } catch {
    return "not-a-file";
  }
  return { resolved, relPath };
}

/** Absolute path -> where it resolved inside the root (or why not), per import. */
type PathCache = Map<string, { resolved: string; relPath: string } | DropReason>;

function locate(
  result: SarifResult,
  run: SarifRun,
  root: string,
  cache: PathCache,
): LocatedResult | { drop: DropReason; detail?: string } {
  const first = (result.locations ?? []).find(
    (location) =>
      typeof location === "object" &&
      location !== null &&
      typeof (location as { physicalLocation?: unknown }).physicalLocation === "object",
  ) as { physicalLocation?: Record<string, unknown> } | undefined;
  const physical = first?.physicalLocation;
  let artifact = physical?.artifactLocation as { uri?: unknown; uriBaseId?: unknown; index?: unknown } | undefined;
  if (artifact && typeof artifact.uri !== "string" && typeof artifact.index === "number") {
    const listed = (run.artifacts ?? [])[artifact.index] as { location?: typeof artifact } | undefined;
    if (listed && typeof listed.location === "object" && listed.location !== null) artifact = listed.location;
  }
  if (!artifact || typeof artifact.uri !== "string" || artifact.uri.trim() === "") return { drop: "no-location" };
  const uri = artifact.uri.trim();
  let absolute: string | undefined;
  if (/^file:/i.test(uri)) {
    absolute = filePathOfUri(uri);
    if (absolute === undefined) return { drop: "not-a-file-uri", detail: uri };
  } else if (SCHEME.test(uri) && !WINDOWS_DRIVE.test(uri)) {
    return { drop: "not-a-file-uri", detail: uri };
  } else {
    const decoded = decodeUriPath(uri);
    if (decoded.includes("\u0000")) return { drop: "not-a-file-uri", detail: uri };
    if (path.isAbsolute(decoded)) absolute = decoded;
    else {
      const base = baseDirectory(
        typeof artifact.uriBaseId === "string" ? artifact.uriBaseId : undefined,
        run.originalUriBaseIds,
        root,
      );
      if (base === undefined) return { drop: "not-a-file-uri", detail: uri };
      absolute = path.resolve(base, decoded);
    }
  }
  let target = cache.get(absolute);
  if (target === undefined) {
    target = checkPath(root, absolute);
    if (cache.size >= 10_000) cache.clear();
    cache.set(absolute, target);
  }
  if (typeof target === "string") return { drop: target, detail: uri };
  const { resolved, relPath } = target;
  const region = (physical?.region ?? {}) as {
    startLine?: unknown;
    endLine?: unknown;
    startColumn?: unknown;
  };
  const line = (value: unknown): number | undefined =>
    typeof value === "number" && Number.isSafeInteger(value) && value >= 1 ? value : undefined;
  const startLine = line(region.startLine) ?? 1;
  const end = line(region.endLine);
  const endLine = end !== undefined && end >= startLine ? end : startLine;
  const column = line(region.startColumn);
  return { relPath, absolute: resolved, startLine, endLine, ...(column !== undefined ? { startColumn: column } : {}) };
}

// ---------------------------------------------------------------------------
// Evidence.

/**
 * Redaction of one line of an audited file for the evidence of an imported
 * finding. The default masks what the shared line redaction masks; the run
 * store passes one that also applies the `redactEvidence` rules.
 */
export type ImportLineRedactor = (
  relPath: string,
  lines: string[],
  index: number,
  options: { maskAllStrings: boolean; column?: number },
) => string;

export const defaultImportLineRedactor: ImportLineRedactor = (() => {
  const flagsCache = new WeakMap<string[], Uint8Array>();
  return (relPath: string, lines: string[], index: number, options: { maskAllStrings: boolean; column?: number }): string => {
    let flags = flagsCache.get(lines);
    if (!flags) {
      flags = sensitiveLines(lines);
      flagsCache.set(lines, flags);
    }
    if (flags[index] === LINE_MASK_ALL) return "[private key content redacted]";
    return redactEvidence(lines[index] ?? "", {
      file: relPath,
      maskAllStrings: options.maskAllStrings || flags[index] === LINE_MASK_STRINGS,
      ...(options.column !== undefined ? { column: options.column } : {}),
    });
  };
})();

type SourceLines = { lines: string[] } | { problem: "too-large" | "binary" | "unreadable" };

class SourceCache {
  private readonly cache = new Map<string, SourceLines>();
  constructor(private readonly maxBytes: number) {}

  get(absolute: string): SourceLines {
    const cached = this.cache.get(absolute);
    if (cached) return cached;
    let entry: SourceLines;
    try {
      const buffer = readFileNoFollow(absolute, this.maxBytes);
      if (!buffer) entry = { problem: "unreadable" };
      else if (buffer.subarray(0, 8192).includes(0)) entry = { problem: "binary" };
      else entry = { lines: splitLines(buffer.toString("utf8")) };
    } catch (error) {
      entry = { problem: error instanceof SafeFsError && error.code === "TOO_LARGE" ? "too-large" : "unreadable" };
    }
    // A bounded cache: results are usually grouped by file.
    if (this.cache.size >= 64) this.cache.clear();
    this.cache.set(absolute, entry);
    return entry;
  }
}

// ---------------------------------------------------------------------------
// Import.

export interface SarifImportOptions {
  /** The audit root; every accepted location is inside it. */
  root: string;
  /** Name used for every run of the files instead of `tool.driver.name`. */
  toolName?: string;
  /**
   * Import results the producing tool marked as suppressed as active
   * findings (`--untrusted`): a suppression in the file is not honoured.
   */
  ignoreSuppressions?: boolean;
  /** Redaction of evidence lines; see `ImportLineRedactor`. */
  redactLine?: ImportLineRedactor;
  limits?: Partial<SarifImportLimits>;
}

export interface SarifImportSource {
  /** The SARIF file as named by the caller. */
  file: string;
  sha256: string;
  bytes: number;
  /** Engine names (`import:<tool>`) of the runs of the file. */
  engines: string[];
  /** Results read from the file (before any were dropped). */
  results: number;
  /** Findings made from them. */
  imported: number;
  /** Of those, findings the producing tool marked as suppressed. */
  suppressed: number;
  /** Results dropped, by reason. */
  dropped: Partial<Record<DropReason, number>>;
}

export interface SarifImportResult {
  findings: Finding[];
  warnings: string[];
  sources: SarifImportSource[];
  /** Every engine name of the import, in order of appearance. */
  engines: string[];
}

function suppressionOf(result: SarifResult, maxChars: number): { reason: string } | undefined {
  const entries = (result.suppressions ?? []).filter(
    (entry): entry is Record<string, unknown> => typeof entry === "object" && entry !== null,
  );
  // SARIF 3.34: a suppression without a status is accepted; one that is
  // rejected or under review does not suppress.
  const accepted = entries.find((entry) => entry.status === undefined || entry.status === "accepted");
  if (!accepted) return undefined;
  const justification = importedText(accepted.justification, Math.min(300, maxChars));
  const kind = accepted.kind === "inSource" ? "in source" : "externally";
  return { reason: justification || `suppressed ${kind} by the producing tool` };
}

function ruleLookup(run: SarifRun): {
  byIndex: (index: number | undefined) => ReportingDescriptor | undefined;
  byId: (id: string | undefined) => ReportingDescriptor | undefined;
} {
  const driverRules = (run.tool?.driver?.rules ?? []).slice(0, 100_000);
  const parsed: Array<ReportingDescriptor | undefined> = driverRules.map((rule) => {
    const result = ReportingDescriptorSchema.safeParse(rule);
    return result.success ? result.data : undefined;
  });
  const byId = new Map<string, ReportingDescriptor>();
  for (const rule of parsed) if (rule?.id && !byId.has(rule.id)) byId.set(rule.id, rule);
  // Rules of extensions (CodeQL query packs) by id only.
  for (const extension of (run.tool?.extensions ?? []).slice(0, 100)) {
    const component = ToolComponentSchema.safeParse(extension);
    if (!component.success) continue;
    for (const rule of (component.data.rules ?? []).slice(0, 100_000)) {
      const descriptor = ReportingDescriptorSchema.safeParse(rule);
      if (descriptor.success && descriptor.data.id && !byId.has(descriptor.data.id)) {
        byId.set(descriptor.data.id, descriptor.data);
      }
    }
  }
  return {
    byIndex: (index) =>
      typeof index === "number" && Number.isSafeInteger(index) && index >= 0 ? parsed[index] : undefined,
    byId: (id) => (id === undefined ? undefined : byId.get(id)),
  };
}

/**
 * Import the results of one or more SARIF files as findings. Throws
 * `SarifImportError` when a file cannot be read or is not a SARIF 2.1 log;
 * individual results that cannot be used are dropped and counted.
 */
export function importSarifFiles(files: readonly string[], options: SarifImportOptions): SarifImportResult {
  const limits: SarifImportLimits = { ...SARIF_IMPORT_LIMITS, ...(options.limits ?? {}) };
  if (files.length > limits.maxFiles) {
    throw new SarifImportError(
      `at most ${limits.maxFiles} SARIF files can be imported at once (${files.length} given)`,
      "SARIF_TOO_MANY_FILES",
    );
  }
  const root = validateAuditRoot(options.root, { allowSensitive: true }).root;
  // Every file is read and checked before any result is mapped.
  const documents = files.map((file) => ({ file, ...readSarifDocument(file, limits) }));
  const redactLine = options.redactLine ?? defaultImportLineRedactor;
  const sourceCache = new SourceCache(limits.maxSourceBytes);
  const pathCache: PathCache = new Map();
  const findings: Finding[] = [];
  const warnings: string[] = [];
  const sources: SarifImportSource[] = [];
  const allEngines: string[] = [];
  let taken = 0;

  for (const document of documents) {
    const source: SarifImportSource = {
      file: document.file,
      sha256: document.sha256,
      bytes: document.bytes,
      engines: [],
      results: 0,
      imported: 0,
      suppressed: 0,
      dropped: {},
    };
    const examples: string[] = [];
    const evidenceProblems = new Map<string, string>();
    const drop = (reason: DropReason, detail?: string): void => {
      source.dropped[reason] = (source.dropped[reason] ?? 0) + 1;
      if (detail !== undefined && examples.length < 3) examples.push(importedToken(detail, 80));
    };
    for (const rawRun of document.log.runs) {
      const parsedRun = RunSchema.safeParse(rawRun);
      if (!parsedRun.success) continue;
      const run = parsedRun.data;
      const toolLabel = options.toolName ?? run.tool?.driver?.name;
      const tool = importIdPart(toolLabel, 40, "sarif");
      const engine = `${IMPORT_ENGINE_PREFIX}${tool}`;
      if (!source.engines.includes(engine)) source.engines.push(engine);
      if (!allEngines.includes(engine)) allEngines.push(engine);
      const driver = run.tool?.driver;
      const versionText = importedToken(driver?.semanticVersion ?? driver?.version, 40);
      const rules = ruleLookup(run);
      for (const raw of run.results ?? []) {
        source.results += 1;
        if (taken >= limits.maxResults) {
          drop("over-limit");
          continue;
        }
        const parsed = ResultSchema.safeParse(raw);
        if (!parsed.success) {
          drop("malformed");
          continue;
        }
        const result = parsed.data;
        if (result.kind === "pass" || result.kind === "notApplicable") {
          drop("not-applicable");
          continue;
        }
        if (result.baselineState === "absent") {
          drop("absent");
          continue;
        }
        const rule =
          rules.byIndex(result.ruleIndex ?? result.rule?.index) ?? rules.byId(result.ruleId ?? result.rule?.id);
        const originalRule = result.ruleId ?? result.rule?.id ?? rule?.id;
        const located = locate(result, run, root, pathCache);
        if ("drop" in located) {
          drop(located.drop, located.detail);
          continue;
        }
        const ruleIdPart = importIdPart(originalRule, 100, "unknown");
        const ruleId = `${engine}:${ruleIdPart}`;
        const cwe = importedCwe(result, rule);
        const category = importedCategory(tool, ruleIdPart, rule, result);
        const { severity, cvss } = importedSeverity(result, rule);
        const credential = isCredentialFinding({ cwe, ruleId, category });
        const lines = sourceCache.get(located.absolute);
        let evidence: string;
        if ("lines" in lines) {
          // A final line break does not start another line.
          const count = lines.lines.length - (lines.lines[lines.lines.length - 1] === "" ? 1 : 0);
          if (located.startLine > count) {
            drop("line-past-end", `${located.relPath}:${located.startLine}`);
            continue;
          }
          const endLine = Math.min(located.endLine, count);
          located.endLine = endLine;
          evidence = redactLine(located.relPath, lines.lines, located.startLine - 1, {
            maskAllStrings: credential,
            ...(located.startColumn !== undefined ? { column: located.startColumn - 1 } : {}),
          });
        } else {
          evidence = `[evidence not read: ${lines.problem === "too-large" ? "file larger than the import limit" : lines.problem === "binary" ? "binary file" : "file unreadable"}]`;
          if (!evidenceProblems.has(located.relPath)) evidenceProblems.set(located.relPath, lines.problem);
        }
        if (evidence.trim() === "") evidence = `[empty line ${located.startLine}]`;
        const message = importedText(messageOf(result, rule), limits.maxMessageChars) || ruleId;
        const help = importedText(rule?.help?.text ?? rule?.fullDescription?.text, limits.maxMessageChars);
        const helpUri = safeHelpUri(rule?.helpUri);
        const references = [...(helpUri ? [helpUri] : []), ...(cwe ? [cwe] : [])];
        const suppression = suppressionOf(result, limits.maxMessageChars);
        const honoured = suppression !== undefined && options.ignoreSuppressions !== true;
        const baselineState =
          result.baselineState === "new" || result.baselineState === "unchanged" || result.baselineState === "updated"
            ? result.baselineState
            : undefined;
        const finding = createFinding({
          ruleId,
          // Built only from the id parts: a title is shown outside the
          // untrusted-content wrapper.
          title: `${tool}: ${ruleIdPart}`,
          category,
          severity,
          confidence: importedConfidence(result, rule),
          ...(cwe ? { cwe } : {}),
          ...(cvss !== undefined ? { cvss } : {}),
          language: detectLanguage(located.relPath),
          file: located.relPath,
          startLine: located.startLine,
          endLine: located.endLine,
          evidence,
          message,
          remediation:
            help ||
            `Review the result reported by ${tool} and apply the fix its rule describes; code-audit did not verify it.`,
          ...(references.length > 0 ? { references } : {}),
          ...(honoured ? { status: "suppressed" as const } : {}),
          provenance: {
            engine,
            rule: importedToken(originalRule ?? ruleIdPart, 200) || ruleIdPart,
            ...(versionText ? { version: versionText } : {}),
          },
        });
        const extra: Record<string, unknown> = {};
        if (baselineState) extra.sarifBaselineState = baselineState;
        if (suppression && !honoured) extra.sarifSuppressed = true;
        const withExtras: Finding = {
          ...finding,
          ...(honoured ? { suppression: { source: "sarif" as const, reason: suppression.reason } } : {}),
          provenance: { ...finding.provenance, ...extra },
        };
        findings.push(withExtras);
        taken += 1;
        source.imported += 1;
        if (honoured) source.suppressed += 1;
      }
    }
    sources.push(source);
    const label = importedToken(path.basename(document.file), 120);
    const dropped = Object.entries(source.dropped) as Array<[DropReason, number]>;
    if (dropped.length > 0) {
      warnings.push(
        `${label}: dropped ${dropped.map(([reason, count]) => `${count} result(s) ${DROP_TEXT[reason]}`).join(", ")}` +
          (examples.length > 0 ? ` (e.g. ${examples.join("; ")})` : ""),
      );
    }
    if (evidenceProblems.size > 0) {
      const shown = [...evidenceProblems.keys()].slice(0, 3).map((file) => importedToken(file, 120));
      warnings.push(
        `${label}: the evidence of results in ${evidenceProblems.size} file(s) could not be read (binary, unreadable or larger than ${limits.maxSourceBytes} bytes): ${shown.join("; ")}`,
      );
    }
    if (source.suppressed > 0) {
      warnings.push(
        `${label}: ${source.suppressed} result(s) were suppressed by the producing tool and are listed as suppressed (an untrusted audit imports them as active)`,
      );
    }
  }
  if (taken >= limits.maxResults && sources.some((source) => (source.dropped["over-limit"] ?? 0) > 0)) {
    warnings.push(
      `the import stopped at ${limits.maxResults} results; the remaining results were not imported`,
    );
  }
  return { findings, warnings, sources, engines: allEngines };
}

/** True when the finding (or any finding merged into it) came from an import. */
export function isImportedFinding(finding: Finding): boolean {
  if (finding.provenance.engine.startsWith(IMPORT_ENGINE_PREFIX)) return true;
  return (finding.provenance.engines ?? []).some((engine) => engine.startsWith(IMPORT_ENGINE_PREFIX));
}
