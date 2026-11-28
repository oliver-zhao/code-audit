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
import {
  PathJailError,
  isInsideCanonical,
  resolveInside,
  toPosixRelative,
  validateAuditRoot,
} from "./pathJail.js";
import { DEFAULT_EXCLUDED_DIRS } from "./inventory.js";
import {
  LINE_MASK_ALL,
  LINE_MASK_STRINGS,
  PRIVATE_KEY_MAX_LINES,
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
  /** Bytes of all SARIF files of one import together. */
  maxTotalBytes: number;
  /** JSON values (containers, elements, members) of one file. */
  maxNodes: number;
  /** Longest `rules` array of a file. */
  maxRulesArray: number;
  /** Longest `locations` array of a file. */
  maxLocations: number;
  /** UTF-8 bytes of the help text recorded for one rule. */
  maxHelpBytesPerRule: number;
  /** UTF-8 bytes of all help text recorded by one import. */
  maxHelpBytes: number;
  /** SARIF runs read from all files of one import together. */
  maxRuns: number;
  /** Distinct tools (engines `import:<tool>`) in one import. */
  maxTools: number;
  /** Rules whose help text is recorded, per file. */
  maxRules: number;
  /** Bytes of audited-file text the evidence cache holds at most. */
  maxCacheBytes: number;
  /** Estimated JSON bytes of all imported findings; more refuses the import. */
  maxImportBytes: number;
  /** Time the mapping of results may take; then the import stops, partial. */
  timeBudgetMs: number;
}

export const SARIF_IMPORT_LIMITS: Readonly<SarifImportLimits> = {
  maxFileBytes: 64 * 1024 * 1024,
  maxResults: 50_000,
  maxMessageChars: 2_000,
  maxDepth: 64,
  maxSourceBytes: 8 * 1024 * 1024,
  maxFiles: 20,
  maxTotalBytes: 64 * 1024 * 1024,
  maxNodes: 2_000_000,
  maxRulesArray: 50_000,
  maxLocations: 1_000,
  maxHelpBytesPerRule: 8 * 1024,
  maxHelpBytes: 4 * 1024 * 1024,
  maxRuns: 1_000,
  maxTools: 20,
  maxRules: 5_000,
  maxCacheBytes: 64 * 1024 * 1024,
  maxImportBytes: 40 * 1024 * 1024,
  timeBudgetMs: 60_000,
};

export type SarifImportErrorCode =
  | "SARIF_NOT_FOUND"
  | "SARIF_UNREADABLE"
  | "SARIF_TOO_LARGE"
  | "SARIF_NOT_UTF8"
  | "SARIF_TOO_DEEP"
  | "SARIF_INVALID_JSON"
  | "SARIF_INVALID"
  | "SARIF_TOO_MANY_FILES"
  | "SARIF_OUTSIDE_ROOT"
  | "SARIF_TOO_COMPLEX"
  | "SARIF_TOO_MANY_ELEMENTS"
  | "SARIF_RUN_TOO_LARGE";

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

/** Element limits of named arrays, checked on the text before it is parsed. */
export interface SarifStructureLimits {
  maxDepth: number;
  /** Containers plus array elements and object members of the whole file. */
  maxNodes: number;
  /** Longest `results` array. */
  maxResults: number;
  /** Longest `runs` array. */
  maxRuns: number;
  /** Longest `rules` array. */
  maxRulesArray: number;
  /** Longest `locations` array. */
  maxLocations: number;
}

/**
 * One linear pass over a JSON text before `JSON.parse`: nesting depth, the
 * number of nodes, and the length of the arrays named `results`, `runs`,
 * `rules` and `locations`. A file over a limit is refused here, before
 * anything is built from it, so its cost is one pass over the text.
 */
export function checkSarifStructure(text: string, limits: SarifStructureLimits, shown: string): void {
  interface Frame {
    array: boolean;
    cap: number;
    name: string;
    elements: number;
  }
  const stack: Frame[] = [];
  let nodes = 0;
  let inString = false;
  let stringStart = 0;
  let lastString = "";
  let pendingKey: string | undefined;
  const capOf = (key: string | undefined): number =>
    key === "results"
      ? limits.maxResults
      : key === "runs"
        ? limits.maxRuns
        : key === "rules"
          ? limits.maxRulesArray
          : key === "locations"
            ? limits.maxLocations
            : Number.POSITIVE_INFINITY;
  const countNode = (): void => {
    nodes += 1;
    if (nodes > limits.maxNodes) {
      throw new SarifImportError(
        `SARIF file ${shown} has more than ${limits.maxNodes} JSON values; it is refused before it is parsed`,
        "SARIF_TOO_COMPLEX",
      );
    }
  };
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (inString) {
      if (code === 0x5c) index += 1;
      else if (code === 0x22) {
        inString = false;
        lastString = index - stringStart <= 32 ? text.slice(stringStart + 1, index) : "";
      }
      continue;
    }
    switch (code) {
      case 0x22:
        inString = true;
        stringStart = index;
        break;
      case 0x3a: // ':' after a member name
        pendingKey = lastString;
        break;
      case 0x7b: // {
      case 0x5b: {
        // [
        countNode();
        const parent = stack[stack.length - 1];
        const key = parent && !parent.array ? pendingKey : undefined;
        pendingKey = undefined;
        if (parent?.array && parent.elements === 0) parent.elements = 1;
        stack.push({ array: code === 0x5b, cap: code === 0x5b ? capOf(key) : Number.POSITIVE_INFINITY, name: key ?? "", elements: 0 });
        if (stack.length > limits.maxDepth) {
          throw new SarifImportError(`SARIF file ${shown} nests deeper than ${limits.maxDepth} levels`, "SARIF_TOO_DEEP");
        }
        break;
      }
      case 0x7d:
      case 0x5d:
        stack.pop();
        pendingKey = undefined;
        break;
      case 0x2c: {
        // ',': one more element or member
        countNode();
        const top = stack[stack.length - 1];
        if (top?.array) {
          top.elements += 1;
          if (top.elements > top.cap) {
            throw new SarifImportError(
              `SARIF file ${shown} has a "${top.name}" array longer than ${top.cap}; it is refused before it is parsed`,
              "SARIF_TOO_MANY_ELEMENTS",
            );
          }
        }
        pendingKey = undefined;
        break;
      }
      case 0x20:
      case 0x0a:
      case 0x0d:
      case 0x09:
        break;
      default: {
        // The first character of a number or literal: an element.
        const top = stack[stack.length - 1];
        if (top?.array && top.elements === 0) top.elements = 1;
      }
    }
    if (code === 0x22) {
      const top = stack[stack.length - 1];
      if (top?.array && top.elements === 0) top.elements = 1;
    }
  }
}

/** Read and parse one SARIF file; every failure is a `SarifImportError`. */
export function readSarifDocument(
  file: string,
  limits: Pick<
    SarifImportLimits,
    "maxFileBytes" | "maxDepth" | "maxNodes" | "maxResults" | "maxRuns" | "maxRulesArray" | "maxLocations"
  > = SARIF_IMPORT_LIMITS,
  insideRoot?: string,
): { log: z.infer<typeof LogSchema>; sha256: string; bytes: number } {
  const structure: SarifStructureLimits = limits;
  const shown = importedToken(file, 300);
  let real: string;
  try {
    real = fs.realpathSync(path.resolve(file));
  } catch {
    throw new SarifImportError(`SARIF file not found: ${shown}`, "SARIF_NOT_FOUND");
  }
  // MCP: the file must still be inside the audit root at the moment it is read.
  if (insideRoot !== undefined && !isInsideCanonical(insideRoot, real)) {
    throw new SarifImportError(`SARIF file ${shown} is outside the audit root`, "SARIF_OUTSIDE_ROOT");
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
    const code = error instanceof SafeFsError ? error.code : (error as NodeJS.ErrnoException).code;
    throw new SarifImportError(`SARIF file ${shown} cannot be read (${importedToken(String(code ?? "error"), 40)})`, "SARIF_UNREADABLE");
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
  checkSarifStructure(text, structure, shown);
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    // Only the position: the engine's message quotes the text around the
    // error, which can be any file of the audited repository.
    const position = /position (\d+)/.exec(error instanceof Error ? error.message : "")?.[1];
    throw new SarifImportError(
      `SARIF file ${shown} is not valid JSON${position !== undefined ? ` (at position ${position})` : ""}`,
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
  if (version !== undefined && !/^2\.1\.\d{1,4}$/.test(version)) {
    throw new SarifImportError(
      `SARIF file ${shown} has version ${importedToken(version, 20)}; only SARIF 2.1.x is read`,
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
  // Each array is cut before anything else touches it: a file can hold a
  // million tags on one rule.
  const tags = [
    ...(Array.isArray(result.properties?.tags) ? result.properties.tags.slice(0, 200) : []),
    ...(Array.isArray(rule?.properties?.tags) ? rule.properties.tags.slice(0, 200) : []),
  ]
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

/** Longest argument substituted into a message template. */
const MAX_ARGUMENT_CHARS = 500;
/** Placeholders of one template that are expanded at most. */
const MAX_PLACEHOLDERS = 200;

/**
 * The `{0}` placeholders of a SARIF message string, filled in, with a budget:
 * the output stops growing once it reaches `budget` characters, each argument
 * is cut to 500 characters, and at most 200 placeholders are expanded. A
 * template stored once in a rule and reused by every result (with long
 * arguments) can therefore not amplify into a huge string.
 */
export function fillArguments(template: string, args: unknown[] | undefined, budget: number): string {
  const pattern = /\{(\d{1,2})\}/g;
  let output = "";
  let cursor = 0;
  let placeholders = 0;
  let match: RegExpExecArray | null;
  while (output.length < budget && (match = pattern.exec(template)) !== null) {
    output += template.slice(cursor, Math.min(match.index, cursor + budget - output.length));
    cursor = match.index + match[0].length;
    if (output.length >= budget) break;
    placeholders += 1;
    if (placeholders > MAX_PLACEHOLDERS) {
      cursor = match.index;
      break;
    }
    const value = args?.[Number(match[1])];
    const text = typeof value === "string" || typeof value === "number" ? String(value) : match[0];
    output += text.slice(0, Math.min(MAX_ARGUMENT_CHARS, budget - output.length));
  }
  if (output.length < budget) output += template.slice(cursor, cursor + budget - output.length);
  return output.slice(0, budget);
}

function messageOf(result: SarifResult, rule: ReportingDescriptor | undefined, budget: number): string {
  const message = result.message;
  if (message?.text) return fillArguments(message.text, message.arguments, budget);
  if (message?.markdown) return fillArguments(message.markdown, message.arguments, budget);
  if (message?.id && rule?.messageStrings) {
    const entry = rule.messageStrings[message.id] as { text?: unknown } | undefined;
    if (entry && typeof entry.text === "string") return fillArguments(entry.text, message.arguments, budget);
  }
  return (rule?.shortDescription?.text ?? rule?.name ?? "").slice(0, budget);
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
  | "bad-path"
  | "excluded-path"
  | "bad-region"
  | "line-past-end"
  | "not-applicable"
  | "absent"
  | "malformed"
  | "error"
  | "too-many-tools"
  | "over-limit"
  | "time-limit";

const DROP_TEXT: Record<DropReason, string> = {
  "no-location": "without a file location",
  "not-a-file-uri": "with a location that is not a local file",
  "outside-root": "outside the audit root",
  "not-a-file": "naming a file that does not exist in the audit root",
  "bad-path": "with a path that cannot be resolved (too long, a link loop, no permission)",
  "excluded-path": "in a directory the scan does not read (.git, .audit, node_modules, build output, ...)",
  "bad-region": "with an invalid start line",
  "line-past-end": "on a line past the end of the file",
  "not-applicable": "of kind pass or notApplicable",
  absent: "with baselineState absent (no longer present)",
  malformed: "that are not SARIF result objects",
  error: "that could not be mapped",
  "too-many-tools": "of runs beyond the run or tool limit",
  "over-limit": "beyond the result limit",
  "time-limit": "not read before the time limit of the import",
};

interface LocatedResult {
  relPath: string;
  absolute: string;
  startLine: number;
  endLine: number;
  startColumn?: number;
}

/** Directories never read for evidence; the default-excluded ones too unless the audit is untrusted. */
function excludedDirectories(untrusted: boolean): Set<string> {
  const names = untrusted ? [".git", ".audit"] : [...DEFAULT_EXCLUDED_DIRS];
  return new Set(names.map((name) => name.toLowerCase()));
}

/**
 * The real path of `absolute` inside the root, when it is a regular file
 * there that the scan would read. Every error (a path too long, a link
 * loop, no permission) is a fixed reason: no error text, which could quote
 * the file, leaves this function.
 */
function checkPath(
  root: string,
  absolute: string,
  excluded: Set<string>,
): { resolved: string; relPath: string } | DropReason {
  let resolved: string;
  try {
    resolved = resolveInside(root, absolute);
  } catch (error) {
    return error instanceof PathJailError ? "outside-root" : "bad-path";
  }
  const relPath = toPosixRelative(root, resolved);
  if (relPath === "") return "not-a-file";
  const directories = relPath.split("/").slice(0, -1);
  if (directories.some((name) => excluded.has(name.toLowerCase()))) return "excluded-path";
  try {
    if (!fs.statSync(resolved).isFile()) return "not-a-file";
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return code === "ENOENT" || code === "ENOTDIR" ? "not-a-file" : "bad-path";
  }
  return { resolved, relPath };
}

/** Absolute path -> where it resolved inside the root (or why not), per import. */
type PathCache = Map<string, { resolved: string; relPath: string } | DropReason>;

const NUL = String.fromCharCode(0);

function locate(
  result: SarifResult,
  run: SarifRun,
  root: string,
  cache: PathCache,
  excluded: Set<string>,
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
    if (decoded.includes(NUL)) return { drop: "not-a-file-uri", detail: uri };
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
  if (absolute.includes(NUL)) return { drop: "not-a-file-uri", detail: uri };
  let target = cache.get(absolute);
  if (target === undefined) {
    target = checkPath(root, absolute, excluded);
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
  // No start line: the result is about the file (line 1). A start line that
  // is there but not a positive integer is not guessed at.
  if (region.startLine !== undefined && line(region.startLine) === undefined) {
    return { drop: "bad-region", detail: uri };
  }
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
 *
 * `lines` is the whole file, or, for a large file, a window of lines that
 * ends with the evidence line and starts `lineOffset` lines into the file
 * (long enough for the multi-line private-key state of `sensitiveLines`).
 */
export type ImportLineRedactor = (
  relPath: string,
  lines: string[],
  index: number,
  options: { maskAllStrings: boolean; column?: number; lineOffset?: number },
) => string;

export const defaultImportLineRedactor: ImportLineRedactor = (() => {
  const flagsCache = new WeakMap<string[], Uint8Array>();
  return (relPath, lines, index, options): string => {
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

/** A file up to this size is kept as an array of lines; a larger one as text with line offsets. */
const SPLIT_FILE_BYTES = 1024 * 1024;
/** Lines before the evidence line given to the redactor of a large file. */
const WINDOW_LINES = PRIVATE_KEY_MAX_LINES + 2;

type SourceEntry =
  | { kind: "lines"; lines: string[]; count: number; bytes: number }
  | { kind: "text"; text: string; starts: Uint32Array; lineCount: number; count: number; bytes: number }
  | { kind: "problem"; problem: "too-large" | "binary" | "unreadable"; bytes: number };

/** Start offsets of the lines of `text`, split as `splitLines` splits. */
function lineStarts(text: string): Uint32Array {
  let starts = new Uint32Array(1024);
  let count = 1;
  starts[0] = 0;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code !== 10 && code !== 13) continue;
    if (code === 13 && text.charCodeAt(index + 1) === 10) index += 1;
    if (count === starts.length) {
      const grown = new Uint32Array(starts.length * 2);
      grown.set(starts);
      starts = grown;
    }
    starts[count] = index + 1;
    count += 1;
  }
  return starts.subarray(0, count);
}

function lineAt(text: string, starts: Uint32Array, index: number): string {
  const start = starts[index] ?? text.length;
  let end = index + 1 < starts.length ? (starts[index + 1] as number) : text.length;
  if (end > start && text.charCodeAt(end - 1) === 10) end -= 1;
  if (end > start && text.charCodeAt(end - 1) === 13) end -= 1;
  return text.slice(start, end);
}

/** The lines of a file without the empty "line" after a final line break. */
function countWithoutFinalBreak(total: number, last: string): number {
  return total - (last === "" ? 1 : 0);
}

/**
 * Lines of audited files for evidence. Bounded by the bytes it holds (not by
 * the number of files), least recently used first out; a large file is kept
 * as text plus line offsets and only a window of lines is ever built.
 */
class SourceCache {
  private readonly cache = new Map<string, SourceEntry>();
  private total = 0;
  constructor(
    private readonly maxFileBytes: number,
    private readonly maxCacheBytes: number,
  ) {}

  private load(absolute: string): SourceEntry {
    try {
      const buffer = readFileNoFollow(absolute, this.maxFileBytes);
      if (!buffer) return { kind: "problem", problem: "unreadable", bytes: 64 };
      if (buffer.subarray(0, 8192).includes(0)) return { kind: "problem", problem: "binary", bytes: 64 };
      const text = buffer.toString("utf8");
      if (buffer.length <= SPLIT_FILE_BYTES) {
        const lines = splitLines(text);
        return {
          kind: "lines",
          lines,
          count: countWithoutFinalBreak(lines.length, lines[lines.length - 1] ?? ""),
          bytes: text.length * 2 + lines.length * 48,
        };
      }
      const starts = lineStarts(text);
      const last = lineAt(text, starts, starts.length - 1);
      return {
        kind: "text",
        text,
        starts,
        lineCount: starts.length,
        count: countWithoutFinalBreak(starts.length, last),
        bytes: text.length * 2 + starts.byteLength,
      };
    } catch (error) {
      return {
        kind: "problem",
        problem: error instanceof SafeFsError && error.code === "TOO_LARGE" ? "too-large" : "unreadable",
        bytes: 64,
      };
    }
  }

  get(absolute: string): SourceEntry {
    const cached = this.cache.get(absolute);
    if (cached) {
      this.cache.delete(absolute);
      this.cache.set(absolute, cached);
      return cached;
    }
    const entry = this.load(absolute);
    this.cache.set(absolute, entry);
    this.total += entry.bytes;
    for (const [key, value] of this.cache) {
      if (this.total <= this.maxCacheBytes || key === absolute) break;
      this.cache.delete(key);
      this.total -= value.bytes;
    }
    if (this.total > this.peak) this.peak = this.total;
    return entry;
  }

  /** Most bytes held at any time. */
  peak = 0;
}

// ---------------------------------------------------------------------------
// Import.

export interface SarifImportOptions {
  /** The audit root; every accepted location is inside it. */
  root: string;
  /** Name used for every run of the files instead of `tool.driver.name`. */
  toolName?: string;
  /**
   * An untrusted audit: results the producing tool marked as suppressed are
   * imported as active findings, and evidence is read from the directories a
   * trusted scan skips (`node_modules`, `build`, ...; never `.git`, `.audit`).
   */
  ignoreSuppressions?: boolean;
  /** Redaction of evidence lines; see `ImportLineRedactor`. */
  redactLine?: ImportLineRedactor;
  /** Every SARIF file must be inside the root when it is read (MCP). */
  filesInsideRoot?: boolean;
  limits?: Partial<SarifImportLimits>;
  /** Clock for the time limit (testing). */
  now?: () => number;
}

/** Help text of one rule, recorded once per import (`args.imports[].rules`). */
export interface ImportedRuleHelp {
  help?: string;
  helpUri?: string;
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
  /** Help text by rule id (`import:<tool>:<rule>`), once per rule, within the help budget. */
  rules: Record<string, ImportedRuleHelp>;
  /** Rules whose help was not recorded because the help budget was used up. */
  rulesNotRecorded?: number;
  /** SARIF runs not read because of the run or tool limit. */
  runsDropped?: number;
  /** A limit cut this file's results short. */
  partial?: boolean;
}

export interface SarifImportResult {
  findings: Finding[];
  warnings: string[];
  sources: SarifImportSource[];
  /** Every engine name of the import, in order of appearance. */
  engines: string[];
  /** True when a limit (results, runs, tools, time) cut the import short. */
  partial: boolean;
  /** Estimated bytes of the imported findings as JSON. */
  findingBytes: number;
  /** Most bytes of audited-file text the evidence cache held. */
  evidenceCachePeakBytes: number;
}

/** A located result waiting for its evidence. */
interface Prepared {
  result: SarifResult;
  rule: ReportingDescriptor | undefined;
  originalRule: string | undefined;
  located: LocatedResult;
  ruleIdPart: string;
  ruleId: string;
  cwe: string | undefined;
  category: FindingCategory;
  credential: boolean;
  evidence: string;
  dropped?: DropReason;
}

/** Remediation text kept in each finding; a longer help text is recorded once per rule. */
const REMEDIATION_IN_FINDING = 300;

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
 * `SarifImportError` when a file cannot be read or is not a SARIF 2.1 log,
 * or when the findings would be larger than `maxImportBytes`; individual
 * results that cannot be used are dropped and counted, and nothing about a
 * single result can abort the import.
 */
export function importSarifFiles(files: readonly string[], options: SarifImportOptions): SarifImportResult {
  const limits: SarifImportLimits = { ...SARIF_IMPORT_LIMITS, ...(options.limits ?? {}) };
  if (files.length > limits.maxFiles) {
    throw new SarifImportError(
      `at most ${limits.maxFiles} SARIF files can be imported at once (${files.length} given)`,
      "SARIF_TOO_MANY_FILES",
    );
  }
  const now = options.now ?? Date.now;
  const started = now();
  const root = validateAuditRoot(options.root, { allowSensitive: true }).root;
  // The total size of all files first (no file is read when they are too
  // large together); then one file at a time: read, check, parse, map, and
  // let it go before the next one is read.
  let totalBytes = 0;
  for (const file of files) {
    try {
      totalBytes += fs.statSync(file).size;
    } catch {
      throw new SarifImportError(`SARIF file not found: ${importedToken(file, 300)}`, "SARIF_NOT_FOUND");
    }
  }
  if (totalBytes > limits.maxTotalBytes) {
    throw new SarifImportError(
      `the SARIF files of one import may hold ${limits.maxTotalBytes} bytes together (${totalBytes} given)`,
      "SARIF_TOO_LARGE",
    );
  }
  const redactLine = options.redactLine ?? defaultImportLineRedactor;
  const sourceCache = new SourceCache(limits.maxSourceBytes, limits.maxCacheBytes);
  const pathCache: PathCache = new Map();
  const excluded = excludedDirectories(options.ignoreSuppressions === true);
  const findings: Finding[] = [];
  const warnings: string[] = [];
  const sources: SarifImportSource[] = [];
  const allEngines = new Set<string>();
  const categoryCache = new WeakMap<ReportingDescriptor, FindingCategory>();
  let taken = 0;
  let runsSeen = 0;
  let findingBytes = 0;
  let helpBytesTotal = 0;
  let partial = false;
  let timedOut = false;

  for (const file of files) {
    const document = {
      file,
      ...readSarifDocument(file, limits, options.filesInsideRoot === true ? root : undefined),
    };
    const source: SarifImportSource = {
      file: document.file,
      sha256: document.sha256,
      bytes: document.bytes,
      engines: [],
      results: 0,
      imported: 0,
      suppressed: 0,
      dropped: {},
      rules: {},
    };
    const sourceEngines = new Set<string>();
    let ruleHelpCount = 0;
    const evidenceProblems = new Map<string, string>();
    // Warnings name reasons and counts only: no text of the SARIF file (a
    // location can be any sentence) reaches them.
    const drop = (reason: DropReason, _detail?: string, count = 1): void => {
      if (count <= 0) return;
      source.dropped[reason] = (source.dropped[reason] ?? 0) + count;
      if (reason === "over-limit" || reason === "time-limit" || reason === "too-many-tools") source.partial = true;
    };
    for (const rawRun of document.log.runs) {
      const runResults = (rawRun as { results?: unknown } | null)?.results;
      const resultCount = Array.isArray(runResults) ? runResults.length : 0;
      runsSeen += 1;
      if (timedOut) {
        source.results += resultCount;
        drop("time-limit", undefined, resultCount);
        continue;
      }
      const parsedRun = RunSchema.safeParse(rawRun);
      if (!parsedRun.success) continue;
      const run = parsedRun.data;
      const toolLabel = options.toolName ?? run.tool?.driver?.name;
      const tool = importIdPart(toolLabel, 40, "sarif");
      const engine = `${IMPORT_ENGINE_PREFIX}${tool}`;
      if (runsSeen > limits.maxRuns || (!allEngines.has(engine) && allEngines.size >= limits.maxTools)) {
        source.results += resultCount;
        drop("too-many-tools", undefined, resultCount);
        source.runsDropped = (source.runsDropped ?? 0) + 1;
        source.partial = true;
        partial = true;
        continue;
      }
      if (!sourceEngines.has(engine)) {
        sourceEngines.add(engine);
        source.engines.push(engine);
      }
      allEngines.add(engine);
      const driver = run.tool?.driver;
      const versionText = importedToken(driver?.semanticVersion ?? driver?.version, 40);
      const rules = ruleLookup(run);
      const results = run.results ?? [];
      // Three passes: locate every result; read the evidence file by file
      // (each audited file is read once per run, however the results are
      // ordered); build the findings in the order of the file.
      const pending: Prepared[] = [];
      for (let position = 0; position < results.length; position += 1) {
        source.results += 1;
        if (taken + pending.length >= limits.maxResults) {
          drop("over-limit");
          partial = true;
          continue;
        }
        if (position % 64 === 0 && now() - started > limits.timeBudgetMs) {
          timedOut = true;
          partial = true;
          const rest = results.length - position;
          source.results += rest - 1;
          drop("time-limit", undefined, rest);
          break;
        }
        try {
          const outcome = prepare(results[position]);
          if ("reason" in outcome) drop(outcome.reason, outcome.detail);
          else pending.push(outcome);
        } catch {
          drop("error");
        }
      }
      const byFile = new Map<string, Prepared[]>();
      for (const item of pending) {
        const list = byFile.get(item.located.absolute);
        if (list) list.push(item);
        else byFile.set(item.located.absolute, [item]);
      }
      for (const [absolute, items] of byFile) {
        const lines = sourceCache.get(absolute);
        for (const item of items) {
          try {
            readEvidence(item, lines);
          } catch {
            item.dropped = "error";
          }
        }
      }
      for (const item of pending) {
        if (item.dropped !== undefined) {
          drop(item.dropped);
          continue;
        }
        try {
          finish(item);
        } catch (error) {
          // The run budget refuses the whole import; anything else is about
          // this result only.
          if (error instanceof SarifImportError) throw error;
          drop("error");
        }
      }

      /** Parse and locate one result. */
      function prepare(raw: unknown): Prepared | { reason: DropReason; detail?: string } {
        const parsed = ResultSchema.safeParse(raw);
        if (!parsed.success) return { reason: "malformed" };
        const result = parsed.data;
        if (result.kind === "pass" || result.kind === "notApplicable") return { reason: "not-applicable" };
        if (result.baselineState === "absent") return { reason: "absent" };
        const rule =
          rules.byIndex(result.ruleIndex ?? result.rule?.index) ?? rules.byId(result.ruleId ?? result.rule?.id);
        const originalRule = result.ruleId ?? result.rule?.id ?? rule?.id;
        const located = locate(result, run, root, pathCache, excluded);
        if ("drop" in located) return { reason: located.drop, ...(located.detail !== undefined ? { detail: located.detail } : {}) };
        const ruleIdPart = importIdPart(originalRule, 100, "unknown");
        const ruleId = `${engine}:${ruleIdPart}`;
        const cwe = importedCwe(result, rule);
        // The category of a rule's results is decided by the rule's tags and
        // the result's own; the rule part is cached.
        let category: FindingCategory;
        const hasResultTags = Array.isArray(result.properties?.tags) && result.properties.tags.length > 0;
        if (rule && !hasResultTags) {
          const cached = categoryCache.get(rule);
          category = cached ?? importedCategory(tool, ruleIdPart, rule, result);
          if (cached === undefined) categoryCache.set(rule, category);
        } else {
          category = importedCategory(tool, ruleIdPart, rule, result);
        }
        return {
          result,
          rule,
          originalRule,
          located,
          ruleIdPart,
          ruleId,
          cwe,
          category,
          credential: isCredentialFinding({ cwe, ruleId, category }),
          evidence: "",
        };
      }

      /** The evidence of one located result, from the lines of its file. */
      function readEvidence(item: Prepared, lines: SourceEntry): void {
        const located = item.located;
        let evidence: string;
        if (lines.kind === "problem") {
          evidence = `[evidence not read: ${lines.problem === "too-large" ? "file larger than the import limit" : lines.problem === "binary" ? "binary file" : "file unreadable"}]`;
          if (!evidenceProblems.has(located.relPath)) evidenceProblems.set(located.relPath, lines.problem);
        } else {
          if (located.startLine > lines.count) {
            item.dropped = "line-past-end";
            return;
          }
          located.endLine = Math.min(located.endLine, lines.count);
          const column = located.startColumn !== undefined ? { column: located.startColumn - 1 } : {};
          if (lines.kind === "lines") {
            evidence = redactLine(located.relPath, lines.lines, located.startLine - 1, {
              maskAllStrings: item.credential,
              ...column,
            });
          } else {
            const from = Math.max(0, located.startLine - 1 - WINDOW_LINES);
            const window: string[] = [];
            for (let index = from; index < located.startLine; index += 1) window.push(lineAt(lines.text, lines.starts, index));
            evidence = redactLine(located.relPath, window, located.startLine - 1 - from, {
              maskAllStrings: item.credential,
              lineOffset: from,
              ...column,
            });
          }
        }
        item.evidence = evidence.trim() === "" ? `[empty line ${located.startLine}]` : evidence;
      }

      /** The finding of one result with its evidence. */
      function finish(item: Prepared): void {
        const { result, rule, originalRule, located, ruleIdPart, ruleId, cwe, category, evidence } = item;
        const { severity, cvss } = importedSeverity(result, rule);
        const message =
          importedText(messageOf(result, rule, limits.maxMessageChars * 4), limits.maxMessageChars) || ruleId;
        const helpUri = safeHelpUri(rule?.helpUri);
        // The full help text once per rule; each finding keeps a short form.
        let help = "";
        if (rule?.help?.text !== undefined || rule?.fullDescription?.text !== undefined) {
          const recorded = source.rules[ruleId];
          if (recorded) help = recorded.help ?? "";
          else {
            help = importedText(rule?.help?.text ?? rule?.fullDescription?.text, limits.maxMessageChars);
            // Recorded in run.json: counted in UTF-8 bytes, per rule and for
            // the whole import.
            let recordedHelp = help;
            while (recordedHelp && Buffer.byteLength(recordedHelp, "utf8") > limits.maxHelpBytesPerRule) {
              recordedHelp = `${recordedHelp.slice(0, Math.floor(recordedHelp.length * 0.9))}…`;
            }
            const helpBytes = Buffer.byteLength(recordedHelp, "utf8") + Buffer.byteLength(helpUri ?? "", "utf8");
            if (ruleHelpCount < limits.maxRules && helpBytesTotal + helpBytes <= limits.maxHelpBytes) {
              source.rules[ruleId] = { ...(recordedHelp ? { help: recordedHelp } : {}), ...(helpUri ? { helpUri } : {}) };
              ruleHelpCount += 1;
              helpBytesTotal += helpBytes;
            } else {
              source.rulesNotRecorded = (source.rulesNotRecorded ?? 0) + 1;
            }
          }
        }
        const remediation = help
          ? help.length <= REMEDIATION_IN_FINDING
            ? help
            : `${help.slice(0, REMEDIATION_IN_FINDING)}… (the help text of ${ruleId} is recorded once in run.json, args.imports[].rules, within the import's help budget)`
          : `Review the result reported by ${tool} and apply the fix its rule describes; code-audit did not verify it.`;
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
          remediation,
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
        // The run budget: the findings of an import must leave findings.json
        // well inside what the run store reads.
        findingBytes += Buffer.byteLength(JSON.stringify(withExtras), "utf8");
        if (findingBytes > limits.maxImportBytes) {
          throw new SarifImportError(
            `the imported findings would take more than ${limits.maxImportBytes} bytes in the run (after ${taken} results); import fewer results or files with shorter messages`,
            "SARIF_RUN_TOO_LARGE",
          );
        }
        findings.push(withExtras);
        taken += 1;
        source.imported += 1;
        if (honoured) source.suppressed += 1;
      }
    }
    sources.push(source);
    const label = importedToken(path.basename(document.file), 60);
    const dropped = Object.entries(source.dropped) as Array<[DropReason, number]>;
    if (dropped.length > 0) {
      warnings.push(
        `${label}: dropped ${dropped.map(([reason, count]) => `${count} result(s) ${DROP_TEXT[reason]} (${reason})`).join(", ")}`,
      );
    }
    if (evidenceProblems.size > 0) {
      warnings.push(
        `${label}: the evidence of results in ${evidenceProblems.size} file(s) could not be read (binary, unreadable or larger than ${limits.maxSourceBytes} bytes); those findings say so in their evidence`,
      );
    }
    if ((source.runsDropped ?? 0) > 0) {
      warnings.push(`${label}: ${source.runsDropped} SARIF run(s) were not read (at most ${limits.maxRuns} runs and ${limits.maxTools} tools per import)`);
    }
    if ((source.rulesNotRecorded ?? 0) > 0) {
      warnings.push(
        `${label}: the help text of ${source.rulesNotRecorded} rule(s) was not recorded in run.json (help budget of ${limits.maxHelpBytes} bytes per import used up); their findings keep a short form`,
      );
    }
    if (source.suppressed > 0) {
      warnings.push(
        `${label}: ${source.suppressed} result(s) were suppressed by the producing tool and are listed as suppressed (an untrusted audit imports them as active)`,
      );
    }
  }
  if (partial) {
    warnings.push(
      `the import is partial: a limit was reached (at most ${limits.maxResults} results, ${limits.maxRuns} runs and ${limits.maxTools} tools, ${Math.round(limits.timeBudgetMs / 1000)} s); the remaining results were not imported`,
    );
  }
  return {
    findings,
    warnings,
    sources,
    engines: [...allEngines],
    partial,
    findingBytes,
    evidenceCachePeakBytes: sourceCache.peak,
  };
}

/** True when the finding (or any finding merged into it) came from an import. */
export function isImportedFinding(finding: Finding): boolean {
  if (finding.provenance.engine.startsWith(IMPORT_ENGINE_PREFIX)) return true;
  return (finding.provenance.engines ?? []).some((engine) => engine.startsWith(IMPORT_ENGINE_PREFIX));
}
