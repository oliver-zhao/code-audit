/**
 * VEX (Vulnerability Exploitability eXchange) documents: statements by a
 * supplier or the project itself that a known vulnerability does or does
 * not affect a product. Two formats are read:
 *
 * - OpenVEX v0.2.0 (JSON, `@context` https://openvex.dev/ns/v0.2.0);
 * - CycloneDX VEX (a CycloneDX 1.4-1.6 JSON BOM whose `vulnerabilities[]`
 *   carry an `analysis`).
 *
 * A statement is applied to dependency (SCA) findings only. It matches a
 * finding by vulnerability id (the advisory id or any of its OSV aliases)
 * and by product (a package URL, with an exact version, no version, or a
 * `vers:` range). `not_affected` suppresses the finding (it stays listed),
 * `fixed` suppresses it only when the statement names the installed version
 * as fixed and warns otherwise, `affected` changes nothing, and
 * `under_investigation` keeps the finding and notes it in the report.
 *
 * VEX files are untrusted input: size, count and length limits, strict
 * validation per statement (an invalid statement is skipped with a warning),
 * and every text that reaches a report is made single-line, capped and
 * redacted.
 */
import fs from "node:fs";
import path from "node:path";
import type { Finding } from "./finding.js";
import { compareSemver, normalizePackageName, versionComparator } from "./sca.js";
import { comparePypiVersions } from "./pypi.js";
import { redactText } from "./redact.js";
import { readFileNoFollow } from "./safeFs.js";
import { resolveInside } from "./pathJail.js";

export const OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0";
export const REPOSITORY_VEX_DIR = ".vex";
export const REPOSITORY_VEX_FILE = "vex.json";

/** Limits for VEX documents (each one is untrusted input). */
export const VEX_LIMITS = {
  /** Bytes of one VEX file. */
  maxFileBytes: 8 * 1024 * 1024,
  /** VEX files of one scan (explicit and from the repository together). */
  maxFiles: 64,
  /** Statements of one scan, all files together. */
  maxStatements: 50_000,
  /** Products (and subcomponents, or affects entries) of one statement. */
  maxProductsPerStatement: 2_000,
  /** CycloneDX components walked to resolve bom-refs, per file. */
  maxComponents: 100_000,
  /** Nesting depth of CycloneDX components. */
  maxComponentDepth: 16,
  /** Aliases of one vulnerability. */
  maxAliases: 64,
  /** Characters of an identifier (vulnerability id, purl, bom-ref). */
  maxIdChars: 2_048,
  /** Characters kept of a free-text field (impact statement, detail). */
  maxTextChars: 1_000,
  /** Constraints of one `vers:` range. */
  maxRangeConstraints: 64,
} as const;

/** Default `--vex-max-age`: statements older than this many days are named in a warning. */
export const DEFAULT_VEX_MAX_AGE_DAYS = 365;

export type VexStatus = "not_affected" | "affected" | "fixed" | "under_investigation";
export type VexFormat = "openvex" | "cyclonedx";
/** `repository`: found in the audited repository; `operator`: named with `--vex`. */
export type VexOrigin = "repository" | "operator";

export const OPENVEX_JUSTIFICATIONS = [
  "component_not_present",
  "vulnerable_code_not_present",
  "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary",
  "inline_mitigations_already_exist",
] as const;

export const CYCLONEDX_STATES = [
  "resolved",
  "resolved_with_pedigree",
  "exploitable",
  "in_triage",
  "false_positive",
  "not_affected",
] as const;

export const CYCLONEDX_JUSTIFICATIONS = [
  "code_not_present",
  "code_not_reachable",
  "requires_configuration",
  "requires_dependency",
  "requires_environment",
  "protected_by_compiler",
  "protected_at_runtime",
  "protected_at_perimeter",
  "protected_by_mitigating_control",
] as const;

/** A package URL, split. `name` is the full package name in its ecosystem's spelling. */
export interface Purl {
  type: string;
  /** OSV ecosystem of `type`, or the type itself when it has none. */
  ecosystem: string;
  name: string;
  version?: string;
}

/** One product a statement is about. */
export interface VexProduct {
  purl: Purl;
  /** Exact version (from the purl or a CycloneDX `versions[].version`). */
  version?: string;
  /** `vers:` range (CycloneDX `versions[].range`, OpenVEX product `version_range`). */
  range?: string;
  /** CycloneDX `versions[].status`; absent for OpenVEX. */
  versionStatus?: "affected" | "unaffected" | "unknown";
}

export interface VexStatement {
  /** Path as shown: relative to the root for a repository file, absolute otherwise. */
  file: string;
  origin: VexOrigin;
  format: VexFormat;
  /** Index of the statement (OpenVEX) or vulnerability (CycloneDX) in its file. */
  index: number;
  /** Where in the file: `statements[3]` or `vulnerabilities[3]`. */
  pointer: string;
  /** Vulnerability name as written. */
  vulnerability: string;
  /**
   * The upper-cased vulnerability name only. Aliases written in the VEX file
   * are not used for matching: the aliases of an advisory come from OSV.
   */
  ids: string[];
  status: VexStatus;
  /** Status as written in the file (CycloneDX `analysis.state`). */
  rawStatus: string;
  justification?: string;
  /** OpenVEX `impact_statement` or CycloneDX `analysis.detail` (sanitised). */
  impact?: string;
  /** OpenVEX `action_statement` or CycloneDX `analysis.response` (sanitised). */
  action?: string;
  /** Effective timestamp (ISO), if any; dropped when it lies in the future. */
  timestamp?: string;
  /** The statement was dated after the scan started (+1 day): its timestamp is ignored. */
  future?: boolean;
  products: VexProduct[];
}

export interface VexFileSummary {
  file: string;
  origin: VexOrigin;
  format?: VexFormat;
  /** Statements read and valid. */
  statements: number;
  /** Statements skipped as invalid. */
  invalid: number;
  /** Statements whose timestamp is older than the maximum age. */
  stale: number;
  /** Statements dated after the scan (their timestamp is ignored). */
  future?: number;
  /** Set when the whole file was not used. */
  error?: string;
}

export interface LoadedVex {
  statements: VexStatement[];
  files: VexFileSummary[];
  warnings: string[];
}

export interface VexSource {
  /** Absolute path to read. */
  abs: string;
  /** Path as shown in reports. */
  display: string;
  origin: VexOrigin;
}

/** What the scan records on a finding that a VEX statement applied to. */
export interface VexAnnotation {
  status: VexStatus;
  format: VexFormat;
  file: string;
  origin: VexOrigin;
  /** `statements[3]` / `vulnerabilities[3]`. */
  statement: string;
  vulnerability: string;
  justification?: string;
  impact?: string;
  action?: string;
  timestamp?: string;
  /** True when the statement suppressed the finding. */
  suppressed: boolean;
  /** Vulnerability ids covered by suppressing statements. */
  coveredIds?: string[];
  /** Advisories no suppressing statement covers (the finding stays active). */
  uncoveredIds?: string[];
}

// ---------------------------------------------------------------------------
// Text handling

/** One line, control characters replaced, capped, redacted. */
export function vexText(value: string, max: number = VEX_LIMITS.maxTextChars): string {
  const flat = value
    .replace(/\r\n|[\n\r\u000b\u000c\u0085\u2028\u2029]/g, " ")
    .replace(/\t/g, " ")
    .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "\ufffd")
    .trim();
  const capped = flat.length > max ? `${flat.slice(0, max)}…` : flat;
  return redactText(capped);
}

// Characters that render as nothing: Hangul fillers and the braille blank.
const BLANK_LOOKALIKES = new RegExp(`[${[0x115f, 0x1160, 0x3164, 0xffa0, 0x2800].map((code) => String.fromCharCode(code)).join("")}]`, "g");

/** Visible characters of a text: without white space, control, format and combining marks. */
export function visibleLength(value: string): number {
  return value.replace(/[\s\p{Cc}\p{Cf}\p{Z}\p{Mn}\p{Me}]/gu, "").replace(BLANK_LOOKALIKES, "").length;
}

/** A free text that says something: at least 3 visible characters, sanitised. */
function meaningfulText(value: string): string | undefined {
  if (visibleLength(value) < 3) return undefined;
  const text = vexText(value);
  return text || undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function idString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > VEX_LIMITS.maxIdChars) return undefined;
  return trimmed;
}

/** ISO 8601 date-time (or date) that `Date` can read; undefined otherwise. */
function isoTimestamp(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > 64) return undefined;
  if (!/^\d{4}-\d{2}-\d{2}(?:[Tt ][0-9:.]+(?:[Zz]|[+-]\d{2}:?\d{2})?)?$/.test(value.trim())) {
    return undefined;
  }
  const time = Date.parse(value.trim());
  return Number.isNaN(time) ? undefined : new Date(time).toISOString();
}

// ---------------------------------------------------------------------------
// Package URLs and version ranges

const PURL_ECOSYSTEM: Record<string, string> = {
  npm: "npm",
  pypi: "PyPI",
  golang: "Go",
  maven: "Maven",
  nuget: "NuGet",
  cargo: "crates.io",
  gem: "RubyGems",
  composer: "Packagist",
  hex: "Hex",
  pub: "Pub",
};

function decodeComponent(value: string): string | undefined {
  try {
    return decodeURIComponent(value);
  } catch {
    return undefined;
  }
}

/**
 * Parse `pkg:type/namespace/name@version?qualifiers#subpath`. The name is
 * given in the ecosystem's own spelling: `@scope/name` (npm), `group:artifact`
 * (Maven), the full module path (Go). Returns undefined for anything else.
 */
export function parsePurl(input: string): Purl | undefined {
  if (typeof input !== "string" || input.length > VEX_LIMITS.maxIdChars) return undefined;
  let rest = input.trim();
  if (!/^pkg:/i.test(rest)) return undefined;
  rest = rest.slice(4).replace(/^\/+/, "");
  const hash = rest.indexOf("#");
  if (hash >= 0) rest = rest.slice(0, hash);
  const query = rest.indexOf("?");
  if (query >= 0) rest = rest.slice(0, query);
  const slash = rest.indexOf("/");
  if (slash <= 0) return undefined;
  const type = rest.slice(0, slash).toLowerCase();
  if (!/^[a-z][a-z0-9.+-]*$/.test(type)) return undefined;
  let remainder = rest.slice(slash + 1).replace(/\/+$/, "");
  // The version separator is the `@` in the last path segment.
  const lastSlash = remainder.lastIndexOf("/");
  const at = remainder.indexOf("@", lastSlash + 1);
  let version: string | undefined;
  if (at >= 0) {
    const decoded = decodeComponent(remainder.slice(at + 1));
    if (decoded === undefined) return undefined;
    version = decoded || undefined;
    remainder = remainder.slice(0, at);
  }
  const segments: string[] = [];
  for (const segment of remainder.split("/")) {
    if (!segment) continue;
    const decoded = decodeComponent(segment);
    if (decoded === undefined || decoded === "" || decoded === "." || decoded === "..") return undefined;
    segments.push(decoded);
  }
  if (segments.length === 0) return undefined;
  const base = segments[segments.length - 1] as string;
  const namespace = segments.slice(0, -1);
  let name: string;
  if (type === "maven") {
    if (namespace.length === 0) return undefined;
    name = `${namespace.join(".")}:${base}`;
  } else {
    name = [...namespace, base].join("/");
  }
  return {
    type,
    ecosystem: PURL_ECOSYSTEM[type] ?? type,
    name,
    ...(version !== undefined ? { version } : {}),
  };
}

function sameEcosystem(a: string | undefined, b: string | undefined): boolean {
  return (a ?? "").toLowerCase() === (b ?? "").toLowerCase();
}

/** Package name as compared: PEP 503 for PyPI, lower case for npm, Composer and NuGet. */
export function vexPackageKey(ecosystem: string | undefined, name: string): string {
  const eco = (ecosystem ?? "").toLowerCase();
  const normalized = normalizePackageName(name, ecosystem);
  // Go: the purl golang type lower-cases module paths (code-audit's SBOM
  // writes them so), so a VEX made from it must match a mixed-case module.
  if (eco === "npm" || eco === "packagist" || eco === "nuget" || eco === "go") return `${eco}\u0000${normalized.toLowerCase()}`;
  return `${eco}\u0000${normalized}`;
}

function samePackage(purl: Purl, finding: { package?: string; ecosystem?: string }): boolean {
  if (!finding.package || !sameEcosystem(purl.ecosystem, finding.ecosystem)) return false;
  return vexPackageKey(purl.ecosystem, purl.name) === vexPackageKey(finding.ecosystem, finding.package);
}

/** Ordering of versions in an ecosystem: PEP 440, SemVer for npm and crates.io, dotted otherwise. */
function orderOf(ecosystem: string | undefined): (a: string, b: string) => number {
  const eco = (ecosystem ?? "").toLowerCase();
  if (eco === "pypi") return comparePypiVersions;
  if (eco === "npm" || eco === "crates.io") return compareSemver;
  return versionComparator(ecosystem);
}

/**
 * Exact version equality: the same string, except that PyPI compares by PEP
 * 440 (1.0 == 1.0.0), Go ignores a leading `v` only when both are module
 * versions, and NuGet ignores case. No other normalisation: `1-0-0` is not
 * `1.0.0`, and `1.0.0+a` is not `1.0.0-a`.
 */
export function sameVersion(a: string, b: string, ecosystem: string | undefined): boolean {
  if (a === b) return true;
  const eco = (ecosystem ?? "").toLowerCase();
  if (eco === "pypi") {
    try {
      return comparePypiVersions(a, b) === 0;
    } catch {
      return false;
    }
  }
  if (eco === "nuget") return a.toLowerCase() === b.toLowerCase();
  if (eco === "go") return a.replace(/^v/, "") === b.replace(/^v/, "");
  return false;
}

type VersOp = "=" | "!=" | "<" | "<=" | ">" | ">=";

interface VersConstraint {
  op: VersOp;
  version: string;
}

/** A version in a `vers:` constraint: version characters only, with at least one digit. */
const VERS_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+~_:-]*$/;

/**
 * Parse a `vers:<scheme>/<constraint>|<constraint>...` range (the Package URL
 * version range syntax). `*` alone matches every version. Returns undefined
 * when the range is not valid.
 */
export function parseVers(
  input: string,
): { scheme: string; any: boolean; constraints: VersConstraint[] } | undefined {
  if (typeof input !== "string" || input.length > 4096) return undefined;
  const match = /^vers:([a-z0-9.+-]+)\/(.+)$/i.exec(input.trim());
  if (!match) return undefined;
  const scheme = (match[1] as string).toLowerCase();
  const body = (match[2] as string).trim();
  if (body === "*") return { scheme, any: true, constraints: [] };
  const parts = body.split("|");
  if (parts.length > VEX_LIMITS.maxRangeConstraints) return undefined;
  const constraints: VersConstraint[] = [];
  for (const raw of parts) {
    const part = raw.trim();
    if (!part) return undefined;
    const opMatch = /^(!=|<=|>=|<|>|=)?(.*)$/.exec(part);
    const op = (opMatch?.[1] ?? "=") as VersOp;
    const version = decodeComponent((opMatch?.[2] ?? "").trim());
    if (!version || version.length > 256 || !VERS_VERSION.test(version) || !/\d/.test(version)) return undefined;
    constraints.push({ op, version });
  }
  return { scheme, any: false, constraints };
}

function satisfies(compare: (a: string, b: string) => number, version: string, constraint: VersConstraint): boolean {
  const order = compare(version, constraint.version);
  switch (constraint.op) {
    case "=":
      return order === 0;
    case "!=":
      return order !== 0;
    case "<":
      return order < 0;
    case "<=":
      return order <= 0;
    case ">":
      return order > 0;
    case ">=":
      return order >= 0;
  }
}

/**
 * Whether `version` is inside a `vers:` range, following the containment
 * algorithm of the vers specification: an `=` constraint that equals the
 * version contains it and a `!=` one excludes it; the remaining constraints,
 * sorted by version, form intervals (an initial `<`/`<=`, a final `>`/`>=`,
 * and `>`/`>=` followed by `<`/`<=` pairs). A range whose scheme is not the
 * ecosystem's purl type contains nothing.
 */
export function versContains(range: string, version: string, ecosystem: string | undefined): boolean {
  const parsed = parseVers(range);
  if (!parsed) return false;
  if (!sameEcosystem(PURL_ECOSYSTEM[parsed.scheme] ?? parsed.scheme, ecosystem)) return false;
  if (parsed.any) return true;
  const compare = orderOf(ecosystem);
  try {
    for (const constraint of parsed.constraints) {
      if (constraint.op === "=" && sameVersion(version, constraint.version, ecosystem)) return true;
      if (constraint.op === "!=" && compare(version, constraint.version) === 0) return false;
    }
    const rest = parsed.constraints
      .filter((constraint) => constraint.op !== "=" && constraint.op !== "!=")
      .sort((a, b) => compare(a.version, b.version));
    if (rest.length === 0) {
      // Only `!=` constraints (none excluded the version): every other version.
      return parsed.constraints.some((constraint) => constraint.op === "!=");
    }
    const isLower = (op: VersOp): boolean => op === ">" || op === ">=";
    const isUpper = (op: VersOp): boolean => op === "<" || op === "<=";
    const first = rest[0] as VersConstraint;
    const last = rest[rest.length - 1] as VersConstraint;
    if (isUpper(first.op) && satisfies(compare, version, first)) return true;
    if (isLower(last.op) && satisfies(compare, version, last)) return true;
    for (let index = 0; index + 1 < rest.length; index += 1) {
      const lower = rest[index] as VersConstraint;
      const upper = rest[index + 1] as VersConstraint;
      if (!isLower(lower.op) || !isUpper(upper.op)) continue;
      if (satisfies(compare, version, lower) && satisfies(compare, version, upper)) return true;
    }
  } catch {
    return false;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Reading documents

interface ParseContext {
  file: string;
  origin: VexOrigin;
  warnings: string[];
  summary: VexFileSummary;
  /** Statements still allowed in this scan. */
  budget: number;
}

function warnStatement(context: ParseContext, pointer: string, problem: string): void {
  context.summary.invalid += 1;
  // At most a few lines per file; the rest are counted in the summary.
  if (context.summary.invalid <= 5) {
    context.warnings.push(`VEX ${context.file} ${pointer}: ${problem}; the statement is ignored`);
  }
}

function productsOf(value: unknown, out: VexProduct[]): boolean {
  // Returns false when the entry is malformed.
  if (!isRecord(value)) return false;
  const candidates: string[] = [];
  const id = value["@id"];
  if (id !== undefined) {
    const text = idString(id);
    if (text === undefined) return false;
    candidates.push(text);
  }
  const identifiers = value.identifiers;
  if (identifiers !== undefined) {
    if (!isRecord(identifiers)) return false;
    for (const key of ["purl", "cpe22", "cpe23"]) {
      const entry = identifiers[key];
      if (entry === undefined) continue;
      const text = idString(entry);
      if (text === undefined) return false;
      if (key === "purl") candidates.push(text);
    }
  }
  if (value.hashes !== undefined && !isRecord(value.hashes)) return false;
  // Not part of OpenVEX v0.2.0: an explicit `vers:` range for a product
  // whose purl has no version (a version-less purl alone applies to no
  // version for not_affected / fixed).
  let range: string | undefined;
  if (value.version_range !== undefined) {
    const text = idString(value.version_range);
    if (text === undefined || !parseVers(text)) return false;
    range = text;
  }
  const seen = new Set<string>();
  for (const candidate of candidates) {
    const purl = parsePurl(candidate);
    if (!purl) continue;
    if (range !== undefined) {
      if (purl.version !== undefined) return false;
      const scheme = parseVers(range)?.scheme ?? "";
      if (scheme !== purl.type) return false;
    }
    const key = `${purl.ecosystem}\u0000${purl.name}\u0000${purl.version ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      purl,
      ...(purl.version !== undefined ? { version: purl.version } : {}),
      ...(range !== undefined ? { range } : {}),
    });
  }
  return true;
}

function parseOpenVex(document: Record<string, unknown>, context: ParseContext, statements: VexStatement[]): void {
  const problems: string[] = [];
  if (idString(document["@id"]) === undefined) problems.push("@id is missing");
  if (idString(document.author) === undefined) problems.push("author is missing");
  const documentTimestamp = isoTimestamp(document.timestamp);
  if (documentTimestamp === undefined) problems.push("timestamp is missing or not an ISO 8601 date-time");
  if (typeof document.version !== "number" || !Number.isInteger(document.version) || document.version < 0) {
    problems.push("version must be an integer");
  }
  if (!Array.isArray(document.statements)) problems.push("statements must be an array");
  if (problems.length > 0) {
    throw new VexDocumentError(`not a valid OpenVEX v0.2.0 document (${problems.join("; ")})`);
  }
  const documentUpdated = isoTimestamp(document.last_updated) ?? documentTimestamp;
  const list = document.statements as unknown[];
  for (let index = 0; index < list.length; index += 1) {
    const pointer = `statements[${index}]`;
    if (context.budget <= 0) {
      context.warnings.push(
        `VEX: more than ${VEX_LIMITS.maxStatements} statements in this scan; the rest of ${context.file} and later files are not read`,
      );
      return;
    }
    const raw = list[index];
    if (!isRecord(raw)) {
      warnStatement(context, pointer, "not an object");
      continue;
    }
    const vulnerability = raw.vulnerability;
    if (!isRecord(vulnerability)) {
      warnStatement(context, pointer, "vulnerability must be an object with a name (OpenVEX v0.2.0)");
      continue;
    }
    const name = idString(vulnerability.name);
    if (!name) {
      warnStatement(context, pointer, "vulnerability.name is missing");
      continue;
    }
    const ids = [name];
    if (vulnerability.aliases !== undefined) {
      if (
        !Array.isArray(vulnerability.aliases) ||
        vulnerability.aliases.length > VEX_LIMITS.maxAliases ||
        vulnerability.aliases.some((alias) => idString(alias) === undefined)
      ) {
        warnStatement(context, pointer, "vulnerability.aliases must be a list of identifiers");
        continue;
      }
      // Validated, but not used for matching (the aliases come from OSV).
    }
    const status = raw.status;
    if (status !== "not_affected" && status !== "affected" && status !== "fixed" && status !== "under_investigation") {
      warnStatement(context, pointer, "status must be not_affected, affected, fixed or under_investigation");
      continue;
    }
    const justification = raw.justification;
    if (
      justification !== undefined &&
      (typeof justification !== "string" || !(OPENVEX_JUSTIFICATIONS as readonly string[]).includes(justification))
    ) {
      warnStatement(context, pointer, "justification is not an OpenVEX justification");
      continue;
    }
    const textField = (key: string): string | undefined | null => {
      const value = raw[key];
      if (value === undefined) return undefined;
      if (typeof value !== "string") return null;
      return meaningfulText(value);
    };
    const impact = textField("impact_statement");
    const action = textField("action_statement");
    const notes = textField("status_notes");
    if (impact === null || action === null || notes === null) {
      warnStatement(context, pointer, "impact_statement, action_statement and status_notes must be strings");
      continue;
    }
    if (status === "not_affected" && !justification && !impact) {
      warnStatement(context, pointer, "not_affected needs a justification or an impact_statement (of at least 3 visible characters)");
      continue;
    }
    if (status === "affected" && !action) {
      warnStatement(context, pointer, "affected needs an action_statement");
      continue;
    }
    for (const key of ["timestamp", "last_updated", "action_statement_timestamp"]) {
      if (raw[key] !== undefined && isoTimestamp(raw[key]) === undefined) {
        problems.push(key);
      }
    }
    if (problems.length > 0) {
      warnStatement(context, pointer, `${problems.join(", ")} is not an ISO 8601 date-time`);
      problems.length = 0;
      continue;
    }
    if (!Array.isArray(raw.products) || raw.products.length === 0) {
      warnStatement(context, pointer, "products must name at least one product");
      continue;
    }
    const products: VexProduct[] = [];
    let malformed = false;
    let count = 0;
    for (const product of raw.products as unknown[]) {
      count += 1;
      if (!productsOf(product, products)) {
        malformed = true;
        break;
      }
      const subcomponents = (product as Record<string, unknown>).subcomponents;
      if (subcomponents !== undefined) {
        if (!Array.isArray(subcomponents)) {
          malformed = true;
          break;
        }
        for (const sub of subcomponents) {
          count += 1;
          if (count > VEX_LIMITS.maxProductsPerStatement) break;
          if (!productsOf(sub, products)) {
            malformed = true;
            break;
          }
        }
      }
      if (malformed || count > VEX_LIMITS.maxProductsPerStatement) break;
    }
    if (malformed) {
      warnStatement(context, pointer, "a product is not an object with @id, identifiers and subcomponents");
      continue;
    }
    if (count > VEX_LIMITS.maxProductsPerStatement) {
      warnStatement(context, pointer, `more than ${VEX_LIMITS.maxProductsPerStatement} products`);
      continue;
    }
    const timestamp =
      isoTimestamp(raw.last_updated) ?? isoTimestamp(raw.timestamp) ?? documentUpdated;
    statements.push({
      file: context.file,
      origin: context.origin,
      format: "openvex",
      index,
      pointer,
      vulnerability: vexText(name, 200),
      ids: [...new Set(ids.map((id) => id.toUpperCase()))],
      status,
      rawStatus: status,
      ...(justification ? { justification: justification as string } : {}),
      ...(impact ? { impact } : {}),
      ...(action ? { action } : notes ? { action: notes } : {}),
      ...(timestamp ? { timestamp } : {}),
      products,
    });
    context.summary.statements += 1;
    context.budget -= 1;
  }
}

function collectComponents(document: Record<string, unknown>, map: Map<string, string>): void {
  let visited = 0;
  const walk = (list: unknown, depth: number): void => {
    if (!Array.isArray(list) || depth > VEX_LIMITS.maxComponentDepth) return;
    for (const component of list) {
      visited += 1;
      if (visited > VEX_LIMITS.maxComponents) {
        throw new VexDocumentError(`more than ${VEX_LIMITS.maxComponents} components`);
      }
      if (!isRecord(component)) continue;
      const ref = idString(component["bom-ref"]);
      const purl = idString(component.purl);
      if (ref && purl && !map.has(ref)) map.set(ref, purl);
      walk(component.components, depth + 1);
    }
  };
  const metadata = document.metadata;
  if (isRecord(metadata) && isRecord(metadata.component)) walk([metadata.component], 0);
  walk(document.components, 0);
}

/** A bom-ref, BOM-Link (`urn:cdx:<serial>/<version>#<bom-ref>`) or purl, as a purl. */
/**
 * An `affects[].ref` as the purl of the component it names: a bom-ref of a
 * component in this file, or a BOM-Link (`urn:cdx:<serial>/<version>#<bom-ref>`)
 * into this same BOM (its serialNumber). A ref is only ever a bom-ref: one
 * spelled like a purl is not read as a purl, and a link into another BOM is
 * not resolved.
 */
function resolveRef(ref: string, components: Map<string, string>, serial: string | undefined): Purl | undefined {
  const link = /^urn:cdx:([^/#]+)\/[1-9][0-9]*#(.+)$/i.exec(ref);
  if (link) {
    if (!serial || `urn:uuid:${(link[1] as string).toLowerCase()}` !== serial.toLowerCase()) return undefined;
    const fragment = decodeComponent(link[2] as string);
    if (fragment === undefined) return undefined;
    const target = components.get(fragment);
    return target ? parsePurl(target) : undefined;
  }
  const direct = components.get(ref);
  return direct ? parsePurl(direct) : undefined;
}

function parseCycloneDx(document: Record<string, unknown>, context: ParseContext, statements: VexStatement[]): void {
  const spec = document.specVersion;
  if (spec !== "1.4" && spec !== "1.5" && spec !== "1.6") {
    throw new VexDocumentError("CycloneDX VEX needs specVersion 1.4, 1.5 or 1.6");
  }
  if (!Array.isArray(document.vulnerabilities)) {
    throw new VexDocumentError("a CycloneDX VEX document needs a vulnerabilities array");
  }
  const components = new Map<string, string>();
  collectComponents(document, components);
  const metadata = isRecord(document.metadata) ? document.metadata : {};
  const documentTimestamp = isoTimestamp(metadata.timestamp);
  const serial = typeof document.serialNumber === "string" ? document.serialNumber : undefined;
  const list = document.vulnerabilities as unknown[];
  let withoutAnalysis = 0;
  for (let index = 0; index < list.length; index += 1) {
    const pointer = `vulnerabilities[${index}]`;
    if (context.budget <= 0) {
      context.warnings.push(
        `VEX: more than ${VEX_LIMITS.maxStatements} statements in this scan; the rest of ${context.file} and later files are not read`,
      );
      return;
    }
    const raw = list[index];
    if (!isRecord(raw)) {
      warnStatement(context, pointer, "not an object");
      continue;
    }
    const id = idString(raw.id);
    if (!id) {
      warnStatement(context, pointer, "id is missing");
      continue;
    }
    if (raw.analysis === undefined) {
      // A plain vulnerability listing, not a VEX statement.
      withoutAnalysis += 1;
      continue;
    }
    const analysis = raw.analysis;
    if (!isRecord(analysis)) {
      warnStatement(context, pointer, "analysis must be an object");
      continue;
    }
    // `references[].id` are validated but not used for matching: the
    // aliases of an advisory come from OSV, not from the VEX file.
    const ids = [id];
    if (raw.references !== undefined) {
      if (!Array.isArray(raw.references) || raw.references.length > VEX_LIMITS.maxAliases) {
        warnStatement(context, pointer, "references must be a list");
        continue;
      }
      let bad = false;
      for (const reference of raw.references) {
        const refId = isRecord(reference) ? idString(reference.id) : undefined;
        if (!refId) {
          bad = true;
          break;
        }
      }
      if (bad) {
        warnStatement(context, pointer, "every reference needs an id");
        continue;
      }
    }
    const state = analysis.state;
    if (typeof state !== "string" || !(CYCLONEDX_STATES as readonly string[]).includes(state)) {
      warnStatement(context, pointer, "analysis.state is missing or not a CycloneDX impact analysis state");
      continue;
    }
    const justification = analysis.justification;
    if (
      justification !== undefined &&
      (typeof justification !== "string" || !(CYCLONEDX_JUSTIFICATIONS as readonly string[]).includes(justification))
    ) {
      warnStatement(context, pointer, "analysis.justification is not a CycloneDX justification");
      continue;
    }
    if (analysis.detail !== undefined && typeof analysis.detail !== "string") {
      warnStatement(context, pointer, "analysis.detail must be a string");
      continue;
    }
    const detail = typeof analysis.detail === "string" ? meaningfulText(analysis.detail) : undefined;
    let response: string | undefined;
    if (analysis.response !== undefined) {
      if (!Array.isArray(analysis.response) || analysis.response.some((item) => typeof item !== "string")) {
        warnStatement(context, pointer, "analysis.response must be a list of strings");
        continue;
      }
      response = meaningfulText((analysis.response as string[]).slice(0, 8).join(", ").slice(0, 400));
    }
    if (
      (analysis.firstIssued !== undefined && isoTimestamp(analysis.firstIssued) === undefined) ||
      (analysis.lastUpdated !== undefined && isoTimestamp(analysis.lastUpdated) === undefined)
    ) {
      warnStatement(context, pointer, "analysis.firstIssued / lastUpdated is not an ISO 8601 date-time");
      continue;
    }
    const status: VexStatus =
      state === "not_affected" || state === "false_positive"
        ? "not_affected"
        : state === "exploitable"
          ? "affected"
          : state === "in_triage"
            ? "under_investigation"
            : "fixed";
    if (status === "not_affected" && !justification && !detail) {
      warnStatement(context, pointer, `${state} needs analysis.justification or analysis.detail (of at least 3 visible characters)`);
      continue;
    }
    if (!Array.isArray(raw.affects) || raw.affects.length === 0) {
      warnStatement(context, pointer, "affects must name at least one component");
      continue;
    }
    const products: VexProduct[] = [];
    let problem: string | undefined;
    let count = 0;
    let unresolved = 0;
    for (const affect of raw.affects as unknown[]) {
      if (!isRecord(affect)) {
        problem = "an affects entry is not an object";
        break;
      }
      const ref = idString(affect.ref);
      if (!ref) {
        problem = "an affects entry has no ref";
        break;
      }
      const purl = resolveRef(ref, components, serial);
      if (affect.versions !== undefined && !Array.isArray(affect.versions)) {
        problem = "affects[].versions must be a list";
        break;
      }
      const versions = (affect.versions as unknown[] | undefined) ?? [];
      const entries: VexProduct[] = [];
      for (const entry of versions) {
        if (!isRecord(entry)) {
          problem = "an affects version is not an object";
          break;
        }
        const version = entry.version;
        const range = entry.range;
        if ((version === undefined) === (range === undefined)) {
          problem = "an affects version needs exactly one of version and range";
          break;
        }
        const versionStatus = entry.status ?? "affected";
        if (versionStatus !== "affected" && versionStatus !== "unaffected" && versionStatus !== "unknown") {
          problem = "affects[].versions[].status must be affected, unaffected or unknown";
          break;
        }
        if (status === "not_affected" && entry.status === "affected") {
          problem = `analysis.state ${state} contradicts a version with status affected`;
          break;
        }
        if (version !== undefined) {
          const text = idString(version);
          if (!text) {
            problem = "an affects version is empty or too long";
            break;
          }
          if (purl) entries.push({ purl, version: text, versionStatus });
        } else {
          const text = idString(range);
          if (!text || !parseVers(text)) {
            problem = "an affects range is not a vers: range";
            break;
          }
          if (purl) entries.push({ purl, range: text, versionStatus });
        }
      }
      if (problem) break;
      if (!purl) {
        unresolved += 1;
        continue;
      }
      if (entries.length === 0) {
        products.push({ purl, ...(purl.version !== undefined ? { version: purl.version } : {}) });
        count += 1;
      } else {
        for (const entry of entries) products.push(entry);
        count += entries.length;
      }
      if (count > VEX_LIMITS.maxProductsPerStatement) {
        problem = `more than ${VEX_LIMITS.maxProductsPerStatement} affected components`;
        break;
      }
    }
    if (problem) {
      warnStatement(context, pointer, problem);
      continue;
    }
    if (products.length === 0) {
      warnStatement(
        context,
        pointer,
        `no affects ref resolves to a package URL (${unresolved} unresolved: a bom-ref needs a component with a purl in the same file)`,
      );
      continue;
    }
    const timestamp =
      isoTimestamp(analysis.lastUpdated) ?? isoTimestamp(analysis.firstIssued) ?? documentTimestamp;
    statements.push({
      file: context.file,
      origin: context.origin,
      format: "cyclonedx",
      index,
      pointer,
      vulnerability: vexText(id, 200),
      ids: [...new Set(ids.map((value) => value.toUpperCase()))],
      status,
      rawStatus: state,
      ...(justification ? { justification: justification as string } : state === "false_positive" ? { justification: "false_positive" } : {}),
      ...(detail ? { impact: detail } : {}),
      ...(response ? { action: response } : {}),
      ...(timestamp ? { timestamp } : {}),
      products,
    });
    context.summary.statements += 1;
    context.budget -= 1;
  }
  if (withoutAnalysis > 0 && context.summary.statements === 0 && context.summary.invalid === 0) {
    context.warnings.push(
      `VEX ${context.file}: ${withoutAnalysis} vulnerabilities without an analysis; a CycloneDX file is a VEX only when its vulnerabilities carry analysis.state`,
    );
  }
}

export class VexDocumentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VexDocumentError";
  }
}

/** Which format a parsed JSON document is, or undefined. */
export function detectVexFormat(document: unknown): VexFormat | undefined {
  if (!isRecord(document)) return undefined;
  const context = document["@context"];
  if (typeof context === "string" && /^https:\/\/openvex\.dev\/ns/.test(context)) return "openvex";
  if (document.bomFormat === "CycloneDX") return "cyclonedx";
  return undefined;
}

/**
 * Parse the text of one VEX file. Throws `VexDocumentError` when the file as a
 * whole is not a usable document; statements that are invalid are skipped
 * with a warning.
 */
export function parseVexDocument(
  text: string,
  source: { file: string; origin: VexOrigin },
  options: { budget?: number; now?: Date } = {},
): { statements: VexStatement[]; summary: VexFileSummary; warnings: string[] } {
  const summary: VexFileSummary = { file: source.file, origin: source.origin, statements: 0, invalid: 0, stale: 0 };
  const warnings: string[] = [];
  let document: unknown;
  try {
    document = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
  } catch (error) {
    // The parser's message can quote the file's text: only the position is kept.
    const position = error instanceof Error ? /position (\d+)/.exec(error.message)?.[1] : undefined;
    throw new VexDocumentError(`not valid JSON${position !== undefined ? ` (at character ${position})` : ""}`);
  }
  const format = detectVexFormat(document);
  if (!format) {
    throw new VexDocumentError(
      `neither OpenVEX (@context ${OPENVEX_CONTEXT}) nor CycloneDX (bomFormat CycloneDX)`,
    );
  }
  summary.format = format;
  const record = document as Record<string, unknown>;
  if (format === "openvex" && record["@context"] !== OPENVEX_CONTEXT) {
    throw new VexDocumentError(
      `this OpenVEX @context is not supported (only ${OPENVEX_CONTEXT})`,
    );
  }
  const statements: VexStatement[] = [];
  const context: ParseContext = {
    file: source.file,
    origin: source.origin,
    warnings,
    summary,
    budget: options.budget ?? VEX_LIMITS.maxStatements,
  };
  if (format === "openvex") parseOpenVex(record, context, statements);
  else parseCycloneDx(record, context, statements);
  if (summary.invalid > 5) {
    warnings.push(`VEX ${source.file}: ${summary.invalid} statements in all are invalid and ignored`);
  }
  // A date after the scan (one day of clock skew allowed) cannot be right:
  // such a statement is used without a timestamp, so it never outranks a
  // dated one by being "newer".
  const latest = (options.now ?? new Date()).getTime() + 86_400_000;
  let future = 0;
  let versionless = 0;
  for (const statement of statements) {
    if (statement.timestamp && Date.parse(statement.timestamp) > latest) {
      delete statement.timestamp;
      statement.future = true;
      future += 1;
    }
    if (
      (statement.status === "not_affected" || statement.status === "fixed") &&
      statement.products.every((product) => product.version === undefined && product.range === undefined)
    ) {
      versionless += 1;
    }
  }
  if (future > 0) {
    summary.future = future;
    warnings.push(
      `VEX ${source.file}: ${future} statement(s) are dated in the future; their timestamps are ignored when statements are compared`,
    );
  }
  if (versionless > 0) {
    warnings.push(
      `VEX ${source.file}: ${versionless} not_affected/fixed statement(s) name products without a version or version_range; they suppress nothing`,
    );
  }
  return { statements, summary, warnings };
}

/**
 * The VEX files of the audited repository: `<root>/vex.json` and
 * `<root>/.vex/*.json` (not recursive), sorted. Symbolic links are not
 * followed (reading refuses them).
 */
export function repositoryVexFiles(root: string): string[] {
  const found: string[] = [];
  try {
    const stat = fs.lstatSync(path.join(root, REPOSITORY_VEX_FILE));
    if (!stat.isDirectory()) found.push(REPOSITORY_VEX_FILE);
  } catch {
    // none
  }
  try {
    const dir = path.join(root, REPOSITORY_VEX_DIR);
    if (fs.lstatSync(dir).isDirectory()) {
      const names = fs
        .readdirSync(dir)
        .filter((name) => name.toLowerCase().endsWith(".json"))
        .sort();
      // One more than the limit, so the caller can say that files were left out.
      for (const name of names.slice(0, VEX_LIMITS.maxFiles + 1)) {
        found.push(`${REPOSITORY_VEX_DIR}/${name}`);
      }
    }
  } catch {
    // none
  }
  return found;
}

/**
 * Read and parse VEX files. A file that cannot be read or is not a VEX
 * document is reported in a warning and skipped; nothing here throws.
 */
export function loadVexFiles(
  sources: readonly VexSource[],
  options: { now?: Date; maxAgeDays?: number; root?: string } = {},
): LoadedVex {
  const warnings: string[] = [];
  const files: VexFileSummary[] = [];
  const statements: VexStatement[] = [];
  const now = (options.now ?? new Date()).getTime();
  const maxAgeDays = options.maxAgeDays ?? DEFAULT_VEX_MAX_AGE_DAYS;
  let budget: number = VEX_LIMITS.maxStatements;
  const seen = new Set<string>();
  let used = 0;
  for (const source of sources) {
    if (seen.has(source.abs)) continue;
    seen.add(source.abs);
    if (used >= VEX_LIMITS.maxFiles) {
      warnings.push(`VEX: more than ${VEX_LIMITS.maxFiles} VEX files; ${source.display} and later files are not read`);
      break;
    }
    used += 1;
    const summary: VexFileSummary = { file: source.display, origin: source.origin, statements: 0, invalid: 0, stale: 0 };
    let text: string;
    try {
      // A repository file is read through the path jail and never through a link.
      const abs = source.origin === "repository" && options.root ? resolveInside(options.root, source.display) : source.abs;
      const buffer = readFileNoFollow(abs, VEX_LIMITS.maxFileBytes);
      if (buffer === undefined) throw new Error("file not found");
      text = buffer.toString("utf8");
    } catch (error) {
      summary.error = vexText(error instanceof Error ? error.message : String(error), 300);
      files.push(summary);
      warnings.push(`VEX ${source.display} was not read: ${summary.error}`);
      continue;
    }
    try {
      const parsed = parseVexDocument(text, { file: source.display, origin: source.origin }, { budget, now: options.now ?? new Date() });
      Object.assign(summary, parsed.summary);
      for (const warning of parsed.warnings) warnings.push(warning);
      for (const statement of parsed.statements) {
        statements.push(statement);
        if (maxAgeDays > 0 && statement.timestamp) {
          const age = (now - Date.parse(statement.timestamp)) / 86_400_000;
          if (age > maxAgeDays) summary.stale += 1;
        }
      }
      budget -= parsed.summary.statements;
      if (summary.stale > 0) {
        warnings.push(
          `VEX ${source.display}: ${summary.stale} statement(s) are older than ${maxAgeDays} days (--vex-max-age); they are still applied, review whether they are current`,
        );
      }
    } catch (error) {
      summary.error = vexText(error instanceof Error ? error.message : String(error), 300);
      warnings.push(`VEX ${source.display} is not used: ${summary.error}`);
    }
    files.push(summary);
    if (budget <= 0) break;
  }
  return { statements, files, warnings };
}

// ---------------------------------------------------------------------------
// Applying statements

/** How cautious an outcome is: higher never suppresses. */
type Outcome = "affected" | "under_investigation" | "fixed-other" | "suppress";
const OUTCOME_CAUTION: Record<Outcome, number> = {
  affected: 3,
  under_investigation: 2,
  "fixed-other": 1,
  suppress: 0,
};

interface StatementMatch {
  statement: VexStatement;
  outcome: Outcome;
}

/** The statement that decides one vulnerability id for one package version. */
interface Decision extends StatementMatch {
  /** Statements that disagreed with the decision (for the warning). */
  conflicts: StatementMatch[];
}

/**
 * Whether `statement` is about this package version, and what it says about
 * it. not_affected needs the installed version (exact, or inside a
 * `vers:` range); affected and under_investigation also apply to a product
 * without a version; fixed is matched on the package alone, so a statement
 * that names another version can be reported.
 */
function matchStatement(
  statement: VexStatement,
  finding: { package?: string; ecosystem?: string; installedVersion?: string },
): StatementMatch | undefined {
  const installed = finding.installedVersion;
  let packageMatch = false;
  let versionMatch = false;
  let installedFixed = false;
  for (const product of statement.products) {
    if (!samePackage(product.purl, finding)) continue;
    packageMatch = true;
    let inVersion: boolean;
    if (product.range !== undefined) {
      inVersion = installed !== undefined && versContains(product.range, installed, finding.ecosystem);
    } else if (product.version !== undefined) {
      inVersion = installed !== undefined && sameVersion(product.version, installed, finding.ecosystem);
    } else {
      // A product without a version: only the cautious statuses apply.
      inVersion = statement.status === "affected" || statement.status === "under_investigation";
    }
    if (!inVersion) continue;
    versionMatch = true;
    if (statement.status === "fixed") {
      if (statement.format === "openvex") {
        if (product.version !== undefined || product.range !== undefined) installedFixed = true;
      } else if (product.versionStatus === "unaffected") {
        installedFixed = true;
      }
    }
  }
  if (!packageMatch) return undefined;
  if (statement.status === "fixed") return { statement, outcome: installedFixed ? "suppress" : "fixed-other" };
  if (!versionMatch) return undefined;
  if (statement.status === "not_affected") return { statement, outcome: "suppress" };
  return { statement, outcome: statement.status };
}

function timeOf(match: StatementMatch): number {
  return match.statement.timestamp ? Date.parse(match.statement.timestamp) : Number.NEGATIVE_INFINITY;
}

/** Newest wins; among the newest, the most cautious (and the tie is a conflict). */
function decideWithin(matches: StatementMatch[]): Decision {
  const sorted = [...matches].sort(
    (a, b) =>
      timeOf(b) - timeOf(a) ||
      OUTCOME_CAUTION[b.outcome] - OUTCOME_CAUTION[a.outcome] ||
      a.statement.file.localeCompare(b.statement.file) ||
      a.statement.index - b.statement.index,
  );
  const chosen = sorted[0] as StatementMatch;
  const conflicts = sorted.filter((match) => timeOf(match) === timeOf(chosen) && match.outcome !== chosen.outcome);
  return { ...chosen, conflicts };
}

/**
 * Operator statements (`--vex` outside the repository) and repository
 * statements are decided separately. A repository statement never overrides
 * an operator one by being newer: when the two disagree, the more cautious
 * outcome wins and the disagreement is reported.
 */
function decide(matches: StatementMatch[]): Decision | undefined {
  if (matches.length === 0) return undefined;
  const operator = matches.filter((match) => match.statement.origin === "operator");
  const repository = matches.filter((match) => match.statement.origin !== "operator");
  const fromOperator = operator.length > 0 ? decideWithin(operator) : undefined;
  const fromRepository = repository.length > 0 ? decideWithin(repository) : undefined;
  if (!fromOperator) return fromRepository;
  if (!fromRepository) return fromOperator;
  if (fromOperator.outcome === fromRepository.outcome) return fromOperator;
  const [winner, loser] =
    OUTCOME_CAUTION[fromRepository.outcome] > OUTCOME_CAUTION[fromOperator.outcome]
      ? [fromRepository, fromOperator]
      : [fromOperator, fromRepository];
  return { ...winner, conflicts: [...winner.conflicts, loser] };
}

const CVE_ID = /^CVE-\d{4}-\d{4,}$/;

/** One advisory record of a finding with its OSV aliases (upper case). */
interface Member {
  id: string;
  names: string[];
}

/**
 * The advisory records of a finding; `truncated` when the list or an alias
 * list was cut at a cap (by the SCA engine, recorded on the finding, or
 * here), so coverage of the whole group cannot be checked.
 */
function membersOf(finding: Finding): { members: Member[]; truncated: boolean } {
  const upper = (value: string): string => value.toUpperCase();
  const raw = finding.advisoryMembers;
  let truncated = finding.advisoryMembersTruncated === true;
  if (Array.isArray(raw) && raw.length > 0) {
    if (raw.length > 64) truncated = true;
    const members = raw.slice(0, 64).map((member) => {
      if (member.aliases.length > 64) truncated = true;
      return {
        id: upper(member.id),
        names: [...new Set([member.id, ...member.aliases.slice(0, 64)].map(upper))],
      };
    });
    return { members, truncated };
  }
  // An older record without its group: the advisory and every alias as one
  // record, so every CVE among them must be covered.
  const id = finding.advisoryId ?? "";
  return {
    members: id ? [{ id: upper(id), names: [...new Set([id, ...(finding.aliases ?? [])].map(upper))] }] : [],
    truncated,
  };
}

export interface VexApplyResult {
  findings: Finding[];
  warnings: string[];
  /** Findings the statements suppressed. */
  suppressed: number;
  /** Findings with any VEX annotation. */
  annotated: number;
  underInvestigation: number;
}

function annotationOf(statement: VexStatement, status: VexStatus, suppressed: boolean): VexAnnotation {
  return {
    status,
    format: statement.format,
    file: statement.file,
    origin: statement.origin,
    statement: statement.pointer,
    vulnerability: statement.vulnerability,
    ...(statement.justification ? { justification: statement.justification } : {}),
    ...(statement.impact ? { impact: statement.impact } : {}),
    ...(statement.action ? { action: statement.action } : {}),
    ...(statement.timestamp ? { timestamp: statement.timestamp } : {}),
    suppressed,
  };
}

/** The reason text of a VEX suppression: what, why, which ids, and where it was stated. */
export function vexSuppressionReason(statements: readonly VexStatement[], coveredIds: readonly string[]): string {
  const first = statements[0];
  if (!first) return "VEX";
  const why = [first.justification, first.impact].filter(Boolean).join(": ");
  const what = first.status === "fixed" ? `fixed in the installed version (${first.rawStatus})` : first.rawStatus;
  const where = [...new Set(statements.map((statement) => `${statement.file} ${statement.pointer}`))];
  return vexText(
    `VEX ${what}${why ? ` — ${why}` : ""}; covers ${coveredIds.slice(0, 8).join(", ")}${coveredIds.length > 8 ? ", ..." : ""} [${where.slice(0, 3).join("; ")}${where.length > 3 ? "; ..." : ""}]`,
    1_200,
  );
}

/**
 * Apply VEX statements to the dependency findings.
 *
 * A statement names one vulnerability; it covers an advisory record of the
 * finding when it names the record's id or one of the record's OSV aliases.
 * A record whose names include several CVE ids is covered only when every
 * one of them is (or when the record's own id is named). The finding is
 * suppressed only when every advisory record grouped into it is covered by a
 * suppressing statement (not_affected, or fixed in the installed version);
 * a partly covered finding stays active and the run names what was not
 * covered. Any matching affected / under_investigation / fixed-in-another-
 * version decision keeps the finding active.
 *
 * Statements are indexed by vulnerability id and package, and decisions are
 * cached per (id, package, version), so the work is bounded by the number of
 * distinct packages, not by statements x findings.
 */
export function applyVex(findings: readonly Finding[], statements: readonly VexStatement[]): VexApplyResult {
  const warnings: string[] = [];
  if (statements.length === 0) {
    return { findings: [...findings], warnings, suppressed: 0, annotated: 0, underInvestigation: 0 };
  }
  // id + package -> statements naming that id for that package.
  const index = new Map<string, Set<VexStatement>>();
  for (const statement of statements) {
    for (const product of statement.products) {
      for (const id of statement.ids) {
        const key = `${id}\u0000${vexPackageKey(product.purl.ecosystem, product.purl.name)}`;
        let set = index.get(key);
        if (!set) {
          set = new Set();
          index.set(key, set);
        }
        set.add(statement);
      }
    }
  }
  const cache = new Map<string, Decision | null>();
  const decisionFor = (id: string, finding: Finding): Decision | undefined => {
    const packageKey = vexPackageKey(finding.ecosystem, finding.package ?? "");
    const cacheKey = `${id}\u0000${packageKey}\u0000${finding.installedVersion ?? ""}`;
    const cached = cache.get(cacheKey);
    if (cached !== undefined) return cached ?? undefined;
    const matches: StatementMatch[] = [];
    for (const statement of index.get(`${id}\u0000${packageKey}`) ?? []) {
      const match = matchStatement(statement, finding);
      if (match) matches.push(match);
    }
    const decision = decide(matches);
    cache.set(cacheKey, decision ?? null);
    return decision;
  };

  let suppressed = 0;
  let annotated = 0;
  let underInvestigation = 0;
  let fixedWarnings = 0;
  let conflictWarnings = 0;
  let partialWarnings = 0;
  const reportedConflicts = new Set<string>();
  const result = findings.map((finding): Finding => {
    if (finding.category !== "sca" || !finding.package || finding.status === "suppressed") return finding;
    const { members, truncated } = membersOf(finding);
    if (members.length === 0) return finding;
    const label = `${finding.package}@${finding.installedVersion ?? "?"} ${finding.advisoryId ?? finding.ruleId}`;
    const decisions = new Map<string, Decision>();
    for (const member of members) {
      for (const name of member.names) {
        if (decisions.has(name)) continue;
        const decision = decisionFor(name, finding);
        if (decision) decisions.set(name, decision);
      }
    }
    if (decisions.size === 0) return finding;
    annotated += 1;
    for (const [name, decision] of decisions) {
      if (decision.conflicts.length === 0) continue;
      const key = `${name}\u0000${finding.package}\u0000${finding.installedVersion ?? ""}`;
      if (reportedConflicts.has(key)) continue;
      reportedConflicts.add(key);
      if (conflictWarnings < 20) {
        warnings.push(
          `VEX: conflicting statements for ${finding.package}@${finding.installedVersion ?? "?"} ${name} (${[decision, ...decision.conflicts]
            .slice(0, 4)
            .map((match) => `${match.statement.status} in ${match.statement.file} ${match.statement.pointer} (${match.statement.origin})`)
            .join("; ")}); the more cautious one, ${decision.statement.status}, is applied`,
        );
      }
      conflictWarnings += 1;
    }
    // The most cautious decision that is not a suppression, if any.
    const blocking = [...decisions.values()]
      .filter((decision) => decision.outcome !== "suppress")
      .sort((a, b) => OUTCOME_CAUTION[b.outcome] - OUTCOME_CAUTION[a.outcome])[0];
    if (blocking) {
      if (blocking.outcome === "fixed-other") {
        if (fixedWarnings < 50) {
          warnings.push(
            `VEX says fixed but installed version is affected: ${label} (${blocking.statement.file} ${blocking.statement.pointer}); the finding stays active`,
          );
        }
        fixedWarnings += 1;
      }
      if (blocking.outcome === "under_investigation") underInvestigation += 1;
      return { ...finding, vex: annotationOf(blocking.statement, blocking.statement.status, false) };
    }
    // Every decision suppresses: is every advisory record covered?
    const covered: string[] = [];
    const uncovered: string[] = [];
    for (const member of members) {
      const named = member.names.filter((name) => decisions.has(name));
      const cves = member.names.filter((name) => CVE_ID.test(name));
      const ok = decisions.has(member.id) || (named.length > 0 && cves.every((cve) => decisions.has(cve)));
      if (ok) {
        for (const name of named) if (!covered.includes(name)) covered.push(name);
      } else {
        const missing = cves.filter((cve) => !decisions.has(cve));
        uncovered.push(...(missing.length > 0 ? missing : [member.id]).filter((id) => !uncovered.includes(id)));
      }
    }
    const used = [...new Set(covered.map((name) => (decisions.get(name) as Decision).statement))];
    const first = (used[0] ?? (decisions.values().next().value as Decision).statement) as VexStatement;
    if (truncated) {
      // Records or aliases beyond the caps are unknown here: never suppress.
      if (partialWarnings < 50) {
        warnings.push(
          `VEX: the advisory group of ${label} is too large to verify coverage (records or aliases were truncated); the finding stays active`,
        );
      }
      partialWarnings += 1;
      return {
        ...finding,
        vex: {
          ...annotationOf(first, first.status, false),
          coveredIds: covered,
          ...(uncovered.length > 0 ? { uncoveredIds: uncovered.slice(0, 32) } : {}),
        },
      };
    }
    if (uncovered.length === 0) {
      suppressed += 1;
      return {
        ...finding,
        status: "suppressed",
        suppression: { source: "vex", reason: vexSuppressionReason(used, covered) },
        vex: { ...annotationOf(first, first.status, true), coveredIds: covered },
      };
    }
    if (partialWarnings < 50) {
      warnings.push(
        `VEX covers ${covered.join(", ") || "nothing"} but not ${uncovered.slice(0, 8).join(", ")} for ${label}; the finding stays active. OSV groups these records as one advisory: add the missing ids (for example the CVE) to the statement to suppress it (docs/vex.md)`,
      );
    }
    partialWarnings += 1;
    return {
      ...finding,
      vex: { ...annotationOf(first, first.status, false), coveredIds: covered, uncoveredIds: uncovered.slice(0, 32) },
    };
  });
  if (fixedWarnings > 50) {
    warnings.push(`VEX says fixed but installed version is affected: ${fixedWarnings - 50} more finding(s)`);
  }
  if (conflictWarnings > 20) warnings.push(`VEX: ${conflictWarnings - 20} more conflicting statement(s)`);
  if (partialWarnings > 50) warnings.push(`VEX: ${partialWarnings - 50} more partly covered finding(s)`);
  return { findings: result, warnings: warnings.map((warning) => vexText(warning, 600)), suppressed, annotated, underInvestigation };
}
