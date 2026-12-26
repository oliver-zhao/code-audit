import { splitLines } from "./redact.js";
import fs from "node:fs";
import path from "node:path";
import { parse as parseYaml } from "yaml";
import {
  createFinding,
  SEVERITY_ORDER,
  type Finding,
  type FindingInit,
  type Severity,
} from "./finding.js";
import type { InventoryResult, ManifestRef } from "./inventory.js";
import { isRequirementsLockfilePath } from "./inventory.js";
import { comparePypiVersions } from "./pypi.js";
import {
  PathJailError,
  resolveInside,
  toPosixRelative,
  validateAuditRoot,
} from "./pathJail.js";
import { parsePomModel, parsePomXml, type ParsedPom } from "./pom.js";
import { MAVEN_RELOCATED_HINT, MAVEN_RESOLVED_LIST_NAMES, isMavenResolvedListName, mavenListMismatches, parseMavenResolvedList, type MavenResolvedList } from "./mavenResolved.js";
import { coordinateKey, mavenCentralPomUrl, pomSources, type MavenPomStore } from "./pomResolve.js";
import { mergeScope, parsePackageLock, parsePnpmLock, parseYarnLock, workspacePatterns } from "./jsLockfiles.js";
import { parseTomlSubset, type TomlTable, type TomlValue } from "./toml.js";
import { compileGlob } from "./glob.js";
import {
  NO_NUGET_LOCKFILE_WARNING,
  NUGET_PROJECT_FILE,
  evaluateNuGetProject,
  isNuGetImportedFile,
  isNuGetLockfileName,
  isPackagesConfigName,
  lockfileOwner,
  parseNuGetLock,
  parsePackagesConfig,
  projectLockfileCandidates,
  type NuGetCache,
} from "./nuget.js";

export type OsvEcosystem = "npm" | "PyPI" | "Go" | "Maven" | "NuGet" | "crates.io";

/**
 * How a package is used by the project, when the lockfile or manifest makes
 * that knowable: a runtime dependency, an optional extra, a development /
 * dependency-group dependency, or unknown.
 */
export type DependencyScope = "runtime" | "optional" | "dev" | "unknown";

export interface ScaPackage {
  name: string;
  version: string;
  ecosystem: OsvEcosystem;
  file: string;
  line: number;
  manager: string;
  direct: boolean;
  /** Dependency scope; absent means the parser does not determine it. */
  scope?: DependencyScope;
  /** True for development-only dependencies (same as `scope === "dev"`). */
  dev?: boolean;
  /**
   * Project the dependency was declared for, when `file` is a shared file
   * (a NuGet central version in Directory.Packages.props, a reference in
   * Directory.Build.props): the first project that uses it.
   */
  via?: string;
  /**
   * License as the lockfile states it (package-lock.json `license`), when the
   * format records one. See licenses.ts.
   */
  license?: string;
  /** npm: the package-lock key (`node_modules/a/node_modules/b`), where it is installed. */
  installPath?: string;
  /**
   * A git or remote-tarball source (yarn): not a registry package, so it is
   * not checked against OSV; the SBOM records the source.
   */
  sourceUrl?: string;
}

export interface ParsedDependencies {
  packages: ScaPackage[];
  warnings: string[];
  /** Names of the entries of a requirements file that give no exact version. */
  unpinnedNames?: string[];
  /**
   * How many entries of the file were not checked because they have no
   * version (a range; a Maven version that a parent POM or BOM would give).
   * A number from the parser: the report summary is built from it, never
   * from the text of a warning, which holds a path of the audited tree.
   */
  unchecked?: { count: number; kind: UncheckedKind };
}

export type UncheckedKind = "no-exact-version" | "maven-unresolved";

/** One dependency file with entries that were not checked for advisories. */
export interface UncheckedDependencies {
  file: string;
  count: number;
  kind: UncheckedKind;
}

/** The sentence of the report summary for one such file (the path is not escaped here). */
export function uncheckedDependenciesText(entry: UncheckedDependencies): string {
  // A path cannot bring a ": " of its own in front of the count.
  const file = entry.file.split(": ").join(":");
  return entry.kind === "maven-unresolved"
    ? `${file}: ${mavenUncheckedText(entry.count)}`
    : `${file}: ${uncheckedVersions(entry.count)}`;
}

export function mavenUncheckedText(count: number): string {
  return `${count} Maven ${count === 1 ? "dependency" : "dependencies"} without a resolvable version (parent POM, BOM or dependencyManagement) ${count === 1 ? "is" : "are"} not listed and ${count === 1 ? "was" : "were"} not checked for known vulnerabilities`;
}

export interface HttpClient {
  postJson(
    url: string,
    body: unknown,
    options?: { timeoutMs?: number },
  ): Promise<unknown>;
  getJson(url: string, options?: { timeoutMs?: number }): Promise<unknown>;
  /**
   * GET a text document of at most `maxBytes` (Maven POMs). Optional: a
   * client without it fetches no POM, and the scan says so.
   */
  getText?(url: string, options?: { timeoutMs?: number; maxBytes?: number }): Promise<string>;
}

export const fetchHttpClient: HttpClient = {
  async postJson(url, body, options = {}) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
    });
    if (!response.ok) {
      throw new HttpError(response.status, response.statusText);
    }
    return response.json();
  },
  async getJson(url, options = {}) {
    const response = await fetch(url, {
      method: "GET",
      headers: { accept: "application/json" },
      signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
    });
    if (!response.ok) {
      throw new HttpError(response.status, response.statusText);
    }
    return response.json();
  },
  async getText(url, options = {}) {
    const maxBytes = options.maxBytes ?? 2 * 1024 * 1024;
    const response = await fetch(url, {
      method: "GET",
      headers: { accept: "application/xml, text/xml, text/plain" },
      // The URL is built from coordinates of the audited repository: the
      // request goes to the one host it names and nowhere else.
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
    });
    if (!response.ok) {
      throw new HttpError(response.status, response.statusText);
    }
    const declared = Number(response.headers.get("content-length") ?? "0");
    if (declared > maxBytes) throw new Error(`response larger than ${maxBytes} bytes`);
    const reader = response.body?.getReader();
    if (!reader) return "";
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`response larger than ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString("utf8");
  },
};

export class HttpError extends Error {
  readonly status: number;

  constructor(status: number, statusText = "") {
    super(`HTTP ${status}${statusText ? ` ${statusText}` : ""}`);
    this.name = "HttpError";
    this.status = status;
  }
}

/**
 * Upper bounds on what one (untrusted) repository can make the SCA engine
 * hold in memory. A dependency file with more pins than this is not a real
 * project; the extra entries are dropped with a warning instead of being
 * queried.
 */
export const MAX_DEPENDENCIES_PER_FILE = 50_000;
export const MAX_DEPENDENCIES_PER_SCAN = 200_000;

/**
 * Append `items` to `target` one by one. `target.push(...items)` passes every
 * element as a call argument and throws "Maximum call stack size exceeded"
 * once `items` has roughly 100k entries, which an untrusted input can reach.
 */
function appendAll<T>(target: T[], items: readonly T[]): void {
  for (const item of items) target.push(item);
}

function findLine(content: string, needle: string, fallback = 1): number {
  const index = content.indexOf(needle);
  if (index < 0) return fallback;
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function lineAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

/**
 * Normalize a package name for matching against OSV advisories.
 *
 * PyPI follows PEP 503: compare case-insensitively and treat any run of
 * `-`, `_`, and `.` as a single `-`. NuGet is case-insensitive. npm, Go and
 * Maven names are case-sensitive and are returned unchanged.
 */
export function normalizePackageName(name: string, ecosystem?: string): string {
  const eco = ecosystem?.toLowerCase();
  if (eco === "pypi") return name.toLowerCase().replace(/[-_.]+/g, "-");
  if (eco === "nuget") return name.toLowerCase();
  return name;
}

function packageKey(pkg: { name: string; version: string; ecosystem: string }): string {
  return `${pkg.ecosystem}\u0000${normalizePackageName(pkg.name, pkg.ecosystem)}\u0000${pkg.version}`;
}

/**
 * One entry per (file, ecosystem, name, version). When the same declaration
 * is reached more than once (a NuGet central version used by several
 * projects), the kept entry is direct if any occurrence is, and its scope is
 * merged with `mergeScope`, so nothing used at run time is labelled dev.
 */
function uniqueOccurrences(packages: ScaPackage[]): ScaPackage[] {
  const seen = new Map<string, number>();
  const result: ScaPackage[] = [];
  for (const pkg of packages) {
    const key = `${pkg.file}\u0000${packageKey(pkg)}`;
    const index = seen.get(key);
    if (index === undefined) {
      seen.set(key, result.length);
      result.push(pkg);
      continue;
    }
    const kept = result[index] as ScaPackage;
    const direct = kept.direct || pkg.direct;
    // dev only when every copy is dev, optional only when every copy is
    // optional; otherwise used at run time (see `mergeScope`).
    const scope =
      kept.scope !== undefined && pkg.scope !== undefined
        ? mergeScope(kept.scope, pkg.scope)
        : kept.scope;
    if (direct !== kept.direct || scope !== kept.scope) {
      const merged: ScaPackage = { ...kept, direct };
      if (scope !== undefined) {
        merged.scope = scope;
        if (scope === "dev") merged.dev = true;
        else delete merged.dev;
      }
      result[index] = merged;
    }
  }
  return result;
}

export { parsePackageLock, parsePnpmLock, parseYarnLock } from "./jsLockfiles.js";

function pushUnique(packages: ScaPackage[]): ScaPackage[] {
  const seen = new Set<string>();
  const result: ScaPackage[] = [];
  for (const pkg of packages) {
    const key = packageKey(pkg);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(pkg);
  }
  return result;
}

/** Remove a UTF-8 byte order mark. */
function stripBom(content: string): string {
  return content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
}

const SCOPE_RANK: Record<DependencyScope, number> = {
  runtime: 3,
  optional: 2,
  dev: 1,
  unknown: 0,
};

function betterScope(
  a: DependencyScope | undefined,
  b: DependencyScope,
): DependencyScope {
  return a !== undefined && SCOPE_RANK[a] >= SCOPE_RANK[b] ? a : b;
}

function pypiKey(name: string): string {
  return normalizePackageName(name, "PyPI");
}

/** Leading distribution name of a PEP 508 requirement string. */
function requirementName(line: string): string | undefined {
  return /^\s*([A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?)/.exec(line)?.[1];
}

/** Extras of a PEP 508 requirement string (`name[a,b]>=1` -> `["a", "b"]`). */
function requirementExtras(line: string): string[] {
  const match = /^\s*[A-Za-z0-9][A-Za-z0-9_.-]*\s*\[([^\]]*)\]/.exec(line);
  if (!match?.[1]) return [];
  return match[1]
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part.length > 0);
}

/** Files larger than this are not followed as `-r` includes or manifests. */
const MAX_SIDE_FILE_BYTES = 8 * 1024 * 1024;
const MAX_INCLUDE_DEPTH = 32;

/**
 * Read a text file that is referenced from inside the audit root (an `-r`
 * include or a sibling manifest). The target must resolve, after following
 * symbolic links, to a regular file inside the root.
 */
export function readJailedFile(
  root: string,
  relPath: string,
): { rel: string; content: string } | { error: string } {
  let abs: string;
  let realRoot: string;
  try {
    realRoot = validateAuditRoot(root).root;
    abs = resolveInside(realRoot, relPath);
  } catch (error) {
    return {
      error:
        error instanceof PathJailError
          ? "outside the audit root"
          : error instanceof Error
            ? error.message
            : String(error),
    };
  }
  try {
    const stat = fs.statSync(abs);
    if (!stat.isFile()) return { error: "not a regular file" };
    if (stat.size > MAX_SIDE_FILE_BYTES) return { error: "file is too large" };
    return {
      rel: toPosixRelative(realRoot, abs),
      content: fs.readFileSync(abs, "utf8"),
    };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return { error: code ?? (error instanceof Error ? error.message : String(error)) };
  }
}

/**
 * Resolve the target of a `-r` include relative to the including file.
 * Absolute paths, drive letters, URLs and anything that leaves the audit root
 * are refused without touching the filesystem outside the root.
 */
function includeTargetPath(file: string, target: string): string | undefined {
  if (!target || target.includes("\u0000")) return undefined;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(target)) return undefined; // URL or C:\
  const posixTarget = target.split("\\").join("/");
  if (posixTarget.startsWith("/") || posixTarget.startsWith("~")) return undefined;
  const baseDir = path.posix.dirname(file.split(path.sep).join("/"));
  const joined = path.posix.normalize(path.posix.join(baseDir, posixTarget));
  if (joined === ".." || joined.startsWith("../") || path.posix.isAbsolute(joined)) {
    return undefined;
  }
  return joined;
}

export interface RequirementsOptions {
  /** Audit root, required to resolve `-r` includes through the path jail. */
  root?: string;
  /** Already-visited files, used to break include cycles and double counts. */
  visited?: Set<string>;
  /** Include nesting depth (internal). */
  depth?: number;
}

/** Strip a pip inline comment: `#` at the start or preceded by whitespace. */
function stripRequirementComment(line: string): string {
  for (let index = line.indexOf("#"); index >= 0; index = line.indexOf("#", index + 1)) {
    if (index === 0 || /\s/.test(line[index - 1] ?? "")) {
      return line.slice(0, index);
    }
  }
  return line;
}

/** Value of a pip option written as `-r x`, `-rx`, `--requirement x` or `--requirement=x`. */
function pipOptionValue(
  line: string,
  short: string,
  long: string,
): string | undefined {
  let rest: string | undefined;
  if (line === long || line.startsWith(`${long} `) || line.startsWith(`${long}\t`)) {
    rest = line.slice(long.length);
  } else if (line.startsWith(`${long}=`)) {
    rest = line.slice(long.length + 1);
  } else if (line.startsWith(short) && !line.startsWith("--")) {
    rest = line.slice(short.length);
  }
  if (rest === undefined) return undefined;
  let value = rest.trim();
  const quoted = /^(["'])(.*)\1$/.exec(value);
  if (quoted) value = quoted[2] ?? "";
  return value;
}

type RequirementLine =
  | { kind: "pinned"; name: string; version: string }
  | { kind: "unpinned"; name: string }
  | { kind: "url" }
  | { kind: "other" };

const REQUIREMENT_HEAD =
  /^([A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*/;

function classifyRequirement(line: string): RequirementLine {
  if (/^(?:[A-Za-z][A-Za-z0-9+.-]*:|\.{0,2}[\\/]|~)/.test(line)) return { kind: "url" };
  const head = REQUIREMENT_HEAD.exec(line);
  if (!head) return { kind: "other" };
  const name = head[1] ?? "";
  let rest = line.slice(head[0].length);
  if (rest.startsWith("@")) return { kind: "url" };
  // A bare local archive such as `./pkg.whl` was handled above; `pkg.whl`
  // and `dir/pkg` are paths too.
  if (/^[\\/]/.test(rest) || /\.(?:whl|tar\.gz|zip|tgz)$/i.test(name)) return { kind: "url" };
  const markerIndex = rest.indexOf(";");
  if (markerIndex >= 0) rest = rest.slice(0, markerIndex);
  const optionIndex = rest.search(/\s--?[A-Za-z]/);
  if (optionIndex >= 0) rest = rest.slice(0, optionIndex);
  rest = rest.trim();
  if (rest.startsWith("(") && rest.endsWith(")")) rest = rest.slice(1, -1).trim();
  if (rest === "") return { kind: "unpinned", name };
  if (!/^(?:===|==|~=|!=|<=|>=|<|>)/.test(rest)) return { kind: "other" };
  for (const clause of rest.split(",")) {
    const pinned = /^\s*(===|==)\s*([^\s,;]+)\s*$/.exec(clause);
    if (!pinned) continue;
    const version = pinned[2] ?? "";
    if (!version || version.includes("*") || version.length > 128) continue;
    return { kind: "pinned", name, version };
  }
  return { kind: "unpinned", name };
}

function uncheckedVersions(count: number): string {
  return `${count} ${count === 1 ? "entry has" : "entries have"} no exact version (a range such as >=, or none) and ${count === 1 ? "was" : "were"} not checked for known vulnerabilities`;
}

const UNCHECKED_ADVICE =
  "; to cover them and their transitive dependencies, scan a file with exact versions next to it (`pip freeze > requirements-lock.txt` in the project's environment, or uv.lock / poetry.lock)";
const UNCHECKED_WARNING =
  /^(?:(?!: )[^\n]){1,160}: \d+ (?:entry has|entries have) no exact version \(a range such as >=, or none\) and (?:was|were) not checked for known vulnerabilities$/s;

/**
 * For the warning about dependency entries without an exact version: its
 * text without the advice. Undefined for any other warning, also for one
 * that only quotes these words in a file name: the whole text must have the
 * form, so the report lifts nothing else into its summary.
 */
export function uncheckedDependenciesWarning(warning: string): string | undefined {
  const head = warning.endsWith(UNCHECKED_ADVICE) ? warning.slice(0, -UNCHECKED_ADVICE.length) : warning;
  return UNCHECKED_WARNING.test(head) ? head : undefined;
}

/** True for the warning of pom.ts about dependencies that got no version (for `unresolvedManifests`). */
function isMavenUncheckedWarning(warning: string): boolean {
  return / Maven dependenc(?:y|ies) without a resolvable version \(parent POM, BOM or dependencyManagement\) (?:is|are) not listed and (?:was|were) not checked for known vulnerabilities: /.test(warning);
}

export function parseRequirements(
  content: string,
  file: string,
  options: RequirementsOptions = {},
): ParsedDependencies {
  const warnings: string[] = [];
  const packages: ScaPackage[] = [];
  let unpinned = 0;
  const unpinnedNames: string[] = [];
  let urlEntries = 0;
  const root = options.root;
  const visited = options.visited ?? new Set<string>();
  const depth = options.depth ?? 0;

  if (root && visited.has(file)) return { packages: [], warnings };
  if (root) visited.add(file);

  // Join backslash line continuations, remembering the first physical line.
  // A comment line never continues (pip behaves the same way).
  const logical: Array<{ text: string; line: number }> = [];
  let acc = "";
  let accLine = 1;
  const physical = splitLines(stripBom(content));
  for (let index = 0; index < physical.length; index += 1) {
    const raw = (physical[index] ?? "").trimEnd();
    const isComment = raw.trimStart().startsWith("#");
    if (raw.endsWith("\\") && !isComment) {
      if (acc.length === 0) accLine = index + 1;
      acc += `${raw.slice(0, -1)} `;
      continue;
    }
    if (acc.length > 0) {
      logical.push({ text: isComment ? acc : acc + raw, line: accLine });
      acc = "";
    } else {
      logical.push({ text: raw, line: index + 1 });
    }
  }
  if (acc.length > 0) logical.push({ text: acc, line: accLine });

  for (const entry of logical) {
    const line = stripRequirementComment(entry.text).trim();
    if (!line) continue;

    if (line.startsWith("-")) {
      const target = pipOptionValue(line, "-r", "--requirement");
      if (target !== undefined) {
        if (!target || !root) continue;
        const candidate = includeTargetPath(file, target);
        if (!candidate) {
          warnings.push(
            `${file}: include ${target} is outside the audit root and was not read`,
          );
          continue;
        }
        if (visited.has(candidate)) continue;
        if (depth >= MAX_INCLUDE_DEPTH) {
          warnings.push(`${file}: include ${target} is nested too deeply and was not read`);
          continue;
        }
        const included = readJailedFile(root, candidate);
        if ("error" in included) {
          warnings.push(
            included.error === "outside the audit root"
              ? `${file}: include ${target} is outside the audit root and was not read`
              : `${file}: cannot read include ${target} (${included.error})`,
          );
          continue;
        }
        if (visited.has(included.rel)) continue;
        if (included.rel !== candidate) visited.add(candidate);
        const nested = parseRequirements(included.content, included.rel, {
          root,
          visited,
          depth: depth + 1,
        });
        appendAll(packages, nested.packages);
        appendAll(warnings, nested.warnings);
        continue;
      }
      // Editable installs point at a path or VCS URL and carry no version.
      if (pipOptionValue(line, "-e", "--editable") !== undefined) {
        urlEntries += 1;
        continue;
      }
      // Constraints only restrict versions; other pip options (--hash,
      // --index-url, --find-links, ...) carry no package at all.
      continue;
    }

    const classified = classifyRequirement(line);
    if (classified.kind === "url") {
      urlEntries += 1;
    } else if (classified.kind === "unpinned") {
      unpinned += 1;
      if (unpinnedNames.length < 2000) unpinnedNames.push(classified.name);
    } else if (classified.kind === "pinned") {
      packages.push({
        name: classified.name,
        version: classified.version,
        ecosystem: "PyPI",
        file,
        line: entry.line,
        manager: "requirements",
        direct: true,
        scope: "unknown",
      });
    }
  }

  if (urlEntries > 0) {
    warnings.push(
      `${file}: ${urlEntries} direct URL/VCS entries cannot be checked against OSV`,
    );
  }
  if (unpinned > 0) {
    warnings.push(
      `${file.split(": ").join(":")}: ${uncheckedVersions(unpinned)}${UNCHECKED_ADVICE}`,
    );
  }
  return {
    packages: pushUnique(packages),
    warnings,
    ...(unpinnedNames.length > 0 ? { unpinnedNames } : {}),
    ...(unpinned > 0 ? { unchecked: { count: unpinned, kind: "no-exact-version" as const } } : {}),
  };
}

/** Dependencies declared by a project manifest (pyproject.toml or Pipfile). */
export interface ManifestDependencies {
  /** Normalized names of every declared dependency, in any group. */
  names: Set<string>;
  /** Normalized name -> strongest scope it is declared with. */
  scopes: Map<string, DependencyScope>;
  /** Names of optional-dependency (extras) groups. */
  optionalGroups: Set<string>;
  /**
   * Cargo only: keys of the local crates whose own Cargo.toml was read, so
   * their declared dependencies (with scope) are already in `names`.
   */
  localCrates?: Set<string>;
  warning?: string;
}

/** Either plain direct names (legacy) or full manifest information. */
export type DirectInfo = Set<string> | ManifestDependencies;

function manifestOf(info: DirectInfo | undefined): ManifestDependencies | undefined {
  if (!info) return undefined;
  if (info instanceof Set) {
    return { names: info, scopes: new Map(), optionalGroups: new Set() };
  }
  return info;
}

function asTable(value: TomlValue | undefined): TomlTable | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as TomlTable)
    : undefined;
}

function asString(value: TomlValue | undefined): string | undefined {
  return typeof value === "string" ? value : undefined;
}

type TomlLockManager = "poetry" | "uv" | "pdm" | "pylock";

interface PackageBlockOptions {
  manager: TomlLockManager;
  manifest?: ManifestDependencies;
  /** Table name inside `[[...]]`; defaults to `package`. */
  header?: string;
}

interface DependencyRef {
  key: string;
  extras: string[];
}

/** Dependency references of a lock entry, for every supported lock shape. */
function dependencyRefs(value: TomlValue | undefined): DependencyRef[] {
  const refs: DependencyRef[] = [];
  if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === "string") {
        // pdm: PEP 508 strings.
        const name = requirementName(item);
        if (name) refs.push({ key: pypiKey(name), extras: requirementExtras(item) });
        continue;
      }
      const table = asTable(item);
      const name = asString(table?.name);
      if (!name) continue;
      const extra = table?.extra;
      refs.push({
        key: pypiKey(name),
        extras: Array.isArray(extra)
          ? extra.filter((x): x is string => typeof x === "string").map((x) => x.toLowerCase())
          : [],
      });
    }
    return refs;
  }
  // poetry: a table keyed by dependency name.
  const table = asTable(value);
  if (table) for (const key of Object.keys(table)) refs.push({ key: pypiKey(key), extras: [] });
  return refs;
}

/** True for the project itself or a local workspace member: not a PyPI release. */
function isLocalProject(table: TomlTable, manager: TomlLockManager): boolean {
  const source = asTable(table.source);
  if (source) {
    if (
      typeof source.virtual === "string" ||
      typeof source.editable === "string" ||
      typeof source.directory === "string"
    ) {
      return true;
    }
    // poetry: [package.source] type = "directory"
    if (source.type === "directory") return true;
  }
  if (manager === "pylock" && asTable(table.directory)) return true;
  if (manager === "pdm") {
    if (table.editable === true) return true;
    const localPath = asString(table.path);
    if (localPath !== undefined && !/\.(?:whl|tar\.gz|zip|tgz)$/i.test(localPath)) return true;
  }
  return false;
}

/** Scope stated by the lock entry itself, when the format records one. */
function explicitScope(
  table: TomlTable,
  manager: TomlLockManager,
  manifest: ManifestDependencies | undefined,
): DependencyScope | undefined {
  if (manager === "poetry") {
    const optional = table.optional === true;
    const category = asString(table.category);
    if (category === "dev") return "dev";
    if (category === "main") return optional ? "optional" : "runtime";
    if (Array.isArray(table.groups)) {
      const groups = table.groups.filter((g): g is string => typeof g === "string");
      if (groups.includes("main")) return optional ? "optional" : "runtime";
      if (groups.length > 0) return "dev";
    }
    return optional ? "optional" : undefined;
  }
  if (manager === "pdm" && Array.isArray(table.groups)) {
    const groups = table.groups.filter((g): g is string => typeof g === "string");
    if (groups.includes("default")) return "runtime";
    if (groups.length === 0 || !manifest) return undefined;
    return groups.some((group) => manifest.optionalGroups.has(group.toLowerCase()))
      ? "optional"
      : "dev";
  }
  return undefined;
}

/**
 * Line-based scan used only when the TOML reader rejects a lockfile. It finds
 * `name` / `version` directly below each `[[package]]` header so a file with
 * one unreadable construct still yields its packages.
 */
function scanPackageBlocks(
  content: string,
  file: string,
  options: PackageBlockOptions,
): ScaPackage[] {
  const header = `[[${options.header ?? "package"}]]`;
  const packages: ScaPackage[] = [];
  const lines = splitLines(stripBom(content));
  let current: { line: number; name?: string; version?: string; local: boolean } | undefined;
  let inHead = false;
  const flush = (): void => {
    if (current?.name && current.version && !current.local) {
      packages.push({
        name: current.name,
        version: current.version,
        ecosystem: "PyPI",
        file,
        line: current.line,
        manager: options.manager,
        direct: options.manifest
          ? options.manifest.names.has(pypiKey(current.name))
          : true,
        scope: "unknown",
      });
    }
    current = undefined;
  };
  for (let index = 0; index < lines.length; index += 1) {
    const text = (lines[index] ?? "").trim();
    if (text.startsWith("[")) {
      if (text.startsWith(header)) {
        flush();
        current = { line: index + 1, local: false };
        inHead = true;
      } else if (/^\[{1,2}[A-Za-z0-9_."'-]+\]{1,2}/.test(text)) {
        inHead = false;
      }
      continue;
    }
    if (!current || !inHead || text.length > 4096) continue;
    const pair = /^(name|version)\s*=\s*(?:"([^"\\]*)"|'([^']*)')/.exec(text);
    if (pair) {
      const value = pair[2] ?? pair[3] ?? "";
      if (pair[1] === "name") current.name ??= value;
      else current.version ??= value;
    } else if (/^source\s*=\s*\{\s*(?:virtual|editable|directory)\s*=/.test(text)) {
      current.local = true;
    }
  }
  flush();
  return packages;
}

const NO_MANIFEST_WARNING =
  "no pyproject.toml found; all dependencies are treated as direct (unresolved transitive dependencies)";

function parsePackageBlocks(
  content: string,
  file: string,
  options: PackageBlockOptions,
): ParsedDependencies {
  const warnings: string[] = [];
  const manager = options.manager;
  const manifest = options.manifest;
  const parsed = parseTomlSubset(content, file);

  if (parsed.error) {
    const scanned = pushUnique(scanPackageBlocks(content, file, options));
    warnings.push(
      `${parsed.error}; used a line-based fallback (${scanned.length} packages, dependency scope unknown)`,
    );
    if (scanned.length === 0) {
      warnings.push(`${file}: no parseable ${manager} dependencies found`);
    }
    return { packages: scanned, warnings };
  }

  interface Entry {
    table: TomlTable;
    name: string;
    key: string;
    version?: string;
    line: number;
    local: boolean;
  }
  const entries: Entry[] = [];
  const rawEntries = parsed.data[options.header ?? "package"];
  if (Array.isArray(rawEntries)) {
    for (const raw of rawEntries) {
      const table = asTable(raw);
      const name = asString(table?.name);
      if (!table || !name) continue;
      entries.push({
        table,
        name,
        key: pypiKey(name),
        version: asString(table.version),
        line: parsed.lineOf(table) ?? 1,
        local: isLocalProject(table, manager),
      });
    }
  }

  // Seeds: what the project itself declares, from the lockfile's own root
  // entries (uv) and from the sibling manifest.
  const seeds = new Map<string, DependencyScope>();
  const seedExtras = new Map<string, Set<string>>();
  const addSeed = (ref: DependencyRef, scope: DependencyScope): void => {
    seeds.set(ref.key, betterScope(seeds.get(ref.key), scope));
    if (ref.extras.length > 0) {
      const set = seedExtras.get(ref.key) ?? new Set<string>();
      for (const extra of ref.extras) set.add(extra);
      seedExtras.set(ref.key, set);
    }
  };
  const groupRefs = (value: TomlValue | undefined): DependencyRef[] => {
    const table = asTable(value);
    if (!table) return [];
    return Object.keys(table).flatMap((group) => dependencyRefs(table[group]));
  };
  for (const entry of entries) {
    if (!entry.local) continue;
    for (const ref of dependencyRefs(entry.table.dependencies)) addSeed(ref, "runtime");
    for (const ref of groupRefs(entry.table["optional-dependencies"])) addSeed(ref, "optional");
    for (const ref of groupRefs(entry.table["dev-dependencies"])) addSeed(ref, "dev");
  }
  if (manifest) {
    for (const key of manifest.names) {
      addSeed({ key, extras: [] }, manifest.scopes.get(key) ?? "unknown");
    }
  }
  const localKeys = new Set(entries.filter((e) => e.local).map((e) => e.key));
  for (const key of localKeys) seeds.delete(key);

  // Propagate scopes through the dependency graph: runtime first, so a
  // package reachable from a runtime dependency is never labelled dev.
  const byKey = new Map<string, Entry[]>();
  for (const entry of entries) {
    const list = byKey.get(entry.key) ?? [];
    list.push(entry);
    byKey.set(entry.key, list);
  }
  const reached = new Map<string, DependencyScope>();
  const expandedExtras = new Set<string>();
  for (const scope of ["runtime", "optional", "dev"] as const) {
    const queue: DependencyRef[] = [];
    for (const [key, seedScope] of seeds) {
      if (seedScope === scope) {
        queue.push({ key, extras: [...(seedExtras.get(key) ?? [])] });
      }
    }
    while (queue.length > 0) {
      const ref = queue.pop() as DependencyRef;
      const first = !reached.has(ref.key);
      if (first) reached.set(ref.key, scope);
      for (const entry of byKey.get(ref.key) ?? []) {
        if (first) appendAll(queue, dependencyRefs(entry.table.dependencies));
        const optional = asTable(entry.table["optional-dependencies"]);
        for (const extra of ref.extras) {
          const marker = `${ref.key}\u0000${extra}`;
          if (expandedExtras.has(marker)) continue;
          expandedExtras.add(marker);
          if (!optional) continue;
          for (const group of Object.keys(optional)) {
            if (group.toLowerCase() === extra) appendAll(queue, dependencyRefs(optional[group]));
          }
        }
      }
    }
  }

  const packages: ScaPackage[] = [];
  let noVersion = 0;
  for (const entry of entries) {
    if (entry.local) continue;
    if (!entry.version) {
      noVersion += 1;
      continue;
    }
    const scope =
      explicitScope(entry.table, manager, manifest) ?? reached.get(entry.key) ?? "unknown";
    const pkg: ScaPackage = {
      name: entry.name,
      version: entry.version,
      ecosystem: "PyPI",
      file,
      line: entry.line,
      manager,
      direct: seeds.size > 0 ? seeds.has(entry.key) : true,
      scope,
    };
    if (scope === "dev") pkg.dev = true;
    packages.push(pkg);
  }

  if (noVersion > 0) {
    warnings.push(
      `${file}: ${noVersion} entries without a version (VCS, URL or directory sources) cannot be checked against OSV`,
    );
  }
  if (packages.length > 0 && seeds.size === 0) {
    warnings.push(
      manifest
        ? `${file}: no dependencies could be read from the project manifest; all dependencies are treated as direct`
        : `${file}: ${NO_MANIFEST_WARNING}`,
    );
  }
  if (packages.length === 0) {
    warnings.push(`${file}: no parseable ${manager} dependencies found`);
  }
  return { packages: pushUnique(packages), warnings };
}

export function parsePoetryLock(
  content: string,
  file: string,
  direct?: DirectInfo,
): ParsedDependencies {
  return parsePackageBlocks(content, file, {
    manager: "poetry",
    manifest: manifestOf(direct),
  });
}

export function parseUvLock(
  content: string,
  file: string,
  direct?: DirectInfo,
): ParsedDependencies {
  return parsePackageBlocks(content, file, { manager: "uv", manifest: manifestOf(direct) });
}

export function parsePdmLock(
  content: string,
  file: string,
  direct?: DirectInfo,
): ParsedDependencies {
  return parsePackageBlocks(content, file, { manager: "pdm", manifest: manifestOf(direct) });
}

export function parsePylock(
  content: string,
  file: string,
  direct?: DirectInfo,
): ParsedDependencies {
  return parsePackageBlocks(content, file, {
    manager: "pylock",
    manifest: manifestOf(direct),
    header: "packages",
  });
}

/** First line of every `"name": {` entry per top-level Pipfile.lock section. */
function pipfileLockLines(content: string): Map<string, number> {
  const lines = new Map<string, number>();
  const physical = splitLines(content);
  let section = "";
  let sectionIndent = -1;
  for (let index = 0; index < physical.length; index += 1) {
    const text = physical[index] ?? "";
    if (text.length > 4096) continue;
    const match = /^(\s*)"((?:[^"\\]|\\.)*)"\s*:\s*\{/.exec(text);
    if (!match) continue;
    const indent = (match[1] ?? "").length;
    const key = match[2] ?? "";
    if (sectionIndent < 0 || indent <= sectionIndent) {
      section = key;
      sectionIndent = indent;
      continue;
    }
    const id = `${section}\u0000${key}`;
    if (!lines.has(id)) lines.set(id, index + 1);
  }
  return lines;
}

export function parsePipfileLock(
  content: string,
  file: string,
  direct?: DirectInfo,
): ParsedDependencies {
  const warnings: string[] = [];
  const packages: ScaPackage[] = [];
  const text = stripBom(content);
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    return {
      packages: [],
      warnings: [
        `Pipfile.lock parse failed (${file}): ${error instanceof Error ? error.message : String(error)}`,
      ],
    };
  }
  if (!document || typeof document !== "object" || Array.isArray(document)) {
    return { packages: [], warnings: [`${file}: no parseable Pipfile.lock dependencies found`] };
  }

  const manifest = manifestOf(direct);
  const lineIndex = pipfileLockLines(text);
  const sections = Object.keys(document).filter((key) => key !== "_meta");
  // `default` first so a package present in several categories is runtime.
  sections.sort((a, b) => Number(b === "default") - Number(a === "default"));

  let unpinned = 0;
  let unversioned = 0;
  for (const section of sections) {
    const group = (document as Record<string, unknown>)[section];
    if (!group || typeof group !== "object" || Array.isArray(group)) continue;
    const scope: DependencyScope = section === "default" ? "runtime" : "dev";
    for (const [name, value] of Object.entries(group as Record<string, unknown>)) {
      if (!value || typeof value !== "object") continue;
      const entry = value as Record<string, unknown>;
      if (typeof entry.version !== "string") {
        // git / file / path / editable entries have no version.
        unversioned += 1;
        continue;
      }
      const pinned = /^\s*={2,3}\s*([^\s,;*]+)\s*$/.exec(entry.version);
      if (!pinned?.[1]) {
        unpinned += 1;
        continue;
      }
      packages.push({
        name,
        version: pinned[1],
        ecosystem: "PyPI",
        file,
        line: lineIndex.get(`${section}\u0000${name}`) ?? 1,
        manager: "pipfile",
        direct: manifest && manifest.names.size > 0 ? manifest.names.has(pypiKey(name)) : true,
        scope,
        dev: scope === "dev",
      });
    }
  }

  if (unversioned > 0) {
    warnings.push(
      `${file}: ${unversioned} direct URL/VCS entries cannot be checked against OSV`,
    );
  }
  if (unpinned > 0) {
    warnings.push(`${file.split(": ").join(":")}: ${uncheckedVersions(unpinned)}`);
  }
  if (packages.length === 0) {
    warnings.push(`${file}: no parseable Pipfile.lock dependencies found`);
  }
  return {
    packages: pushUnique(packages),
    warnings,
    ...(unpinned > 0 ? { unchecked: { count: unpinned, kind: "no-exact-version" as const } } : {}),
  };
}

function emptyManifest(warning?: string): ManifestDependencies {
  return {
    names: new Set<string>(),
    scopes: new Map<string, DependencyScope>(),
    optionalGroups: new Set<string>(),
    ...(warning ? { warning } : {}),
  };
}

/**
 * Extract the dependencies a pyproject.toml declares, with the scope each one
 * is declared in: PEP 621 `[project]`, `[project.optional-dependencies]`,
 * PEP 735 `[dependency-groups]`, Poetry tables and groups (including the
 * legacy `dev-dependencies`), PDM and uv development dependencies.
 */
export function parsePyprojectDependencies(
  content: string,
  file: string,
): ManifestDependencies {
  const parsed = parseTomlSubset(content, file);
  if (parsed.error) return emptyManifest(parsed.error);

  const result = emptyManifest();
  const add = (name: string | undefined, scope: DependencyScope): void => {
    if (!name) return;
    const key = pypiKey(name);
    result.names.add(key);
    result.scopes.set(key, betterScope(result.scopes.get(key), scope));
  };
  const addArray = (value: TomlValue | undefined, scope: DependencyScope): void => {
    if (!Array.isArray(value)) return;
    for (const item of value) {
      // Tables such as `{ include-group = "x" }` are not requirements.
      if (typeof item === "string") add(requirementName(item), scope);
    }
  };
  const addGroups = (value: TomlValue | undefined, scope: DependencyScope): void => {
    const table = asTable(value);
    if (!table) return;
    for (const group of Object.keys(table)) {
      if (scope === "optional") result.optionalGroups.add(group.toLowerCase());
      addArray(table[group], scope);
    }
  };
  const addPoetryTable = (value: TomlValue | undefined, scope: DependencyScope): void => {
    const table = asTable(value);
    if (!table) return;
    for (const key of Object.keys(table)) {
      // `python` is a constraint key in Poetry, not a package.
      if (key.toLowerCase() === "python") continue;
      const spec = asTable(table[key]);
      add(key, scope === "runtime" && spec?.optional === true ? "optional" : scope);
    }
  };

  const project = asTable(parsed.data.project);
  addArray(project?.dependencies, "runtime");
  addGroups(project?.["optional-dependencies"], "optional");
  addGroups(parsed.data["dependency-groups"], "dev");

  const tool = asTable(parsed.data.tool);
  const poetry = asTable(tool?.poetry);
  addPoetryTable(poetry?.dependencies, "runtime");
  addPoetryTable(poetry?.["dev-dependencies"], "dev");
  const groups = asTable(poetry?.group);
  if (groups) {
    for (const key of Object.keys(groups)) {
      addPoetryTable(asTable(groups[key])?.dependencies, "dev");
    }
  }
  const extras = asTable(poetry?.extras);
  if (extras) for (const key of Object.keys(extras)) result.optionalGroups.add(key.toLowerCase());

  addGroups(asTable(tool?.pdm)?.["dev-dependencies"], "dev");
  addArray(asTable(tool?.uv)?.["dev-dependencies"], "dev");

  return result;
}

/** Extract the dependencies a Pipfile declares (`[packages]`, `[dev-packages]`, custom categories). */
export function parsePipfileDependencies(
  content: string,
  file: string,
): ManifestDependencies {
  const parsed = parseTomlSubset(content, file);
  if (parsed.error) return emptyManifest(parsed.error);
  const result = emptyManifest();
  const reserved = new Set(["source", "requires", "scripts", "pipenv", "pipfile"]);
  for (const section of Object.keys(parsed.data)) {
    if (reserved.has(section)) continue;
    const table = asTable(parsed.data[section]);
    if (!table) continue;
    const scope: DependencyScope = section === "packages" ? "runtime" : "dev";
    for (const name of Object.keys(table)) {
      const key = pypiKey(name);
      result.names.add(key);
      result.scopes.set(key, betterScope(result.scopes.get(key), scope));
    }
  }
  return result;
}

export function parseGoMod(content: string, file: string): ParsedDependencies {
  const warnings: string[] = [];
  const packages: ScaPackage[] = [];
  const lines = splitLines(content);
  let inRequireBlock = false;

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index] ?? "";
    const line = raw.replace(/\/\/.*$/, "").trim();
    if (!line) continue;

    if (/^require\s*\($/.test(line)) {
      inRequireBlock = true;
      continue;
    }
    if (inRequireBlock && line === ")") {
      inRequireBlock = false;
      continue;
    }

    const match = inRequireBlock
      ? /^(\S+)\s+(v\S+)/.exec(line)
      : /^require\s+(\S+)\s+(v\S+)/.exec(line);
    if (!match) continue;
    const name = match[1] ?? "";
    const version = match[2] ?? "";
    if (!name || !version) continue;
    packages.push({
      name,
      version,
      ecosystem: "Go",
      file,
      line: index + 1,
      manager: "go",
      direct: !/\/\/\s*indirect/.test(raw),
    });
  }

  if (packages.length === 0) {
    warnings.push(`${file}: no require dependencies found`);
  }
  return { packages: pushUnique(packages), warnings };
}

export { parsePomXml } from "./pom.js";

/**
 * Parse a NuGet packages.lock.json; see `parseNuGetLock`. `direct` carries the
 * references of the project the lockfile belongs to, when it was read.
 */
export function parsePackagesLock(
  content: string,
  file: string,
  direct?: DirectInfo,
): ParsedDependencies {
  return parseNuGetLock(content, file, manifestOf(direct));
}

// ---------------------------------------------------------------------------
// Rust: Cargo.lock with the sibling Cargo.toml (and workspace members).

/** Crate names compare case-insensitively with `-` and `_` treated as equal. */
function cargoKey(name: string): string {
  return name.toLowerCase().replace(/_/g, "-");
}

/** Index URLs of crates.io: the git index and the sparse index. */
const CRATES_IO_SOURCES = new Set([
  "registry+https://github.com/rust-lang/crates.io-index",
  "sparse+https://index.crates.io/",
]);

type CargoSourceKind = "crates.io" | "local" | "git" | "other-registry";

function cargoSourceKind(source: string | undefined): CargoSourceKind {
  if (source === undefined) return "local";
  if (CRATES_IO_SOURCES.has(source)) return "crates.io";
  if (source.startsWith("git+")) return "git";
  return "other-registry";
}

/** `name`, `name version` or `name version (source)` -> key of `name`. */
function cargoDependencyKey(entry: string): string | undefined {
  const name = /^\s*([A-Za-z0-9_-]+)/.exec(entry)?.[1];
  return name ? cargoKey(name) : undefined;
}

interface CargoManifest {
  manifest: ManifestDependencies;
  /** `[package] name`, when the manifest is a crate (not a virtual workspace). */
  crate?: string;
  /** `[workspace] members` / `exclude` globs, relative to the manifest. */
  members: string[];
  exclude: string[];
  /** Workspace dependency key -> real crate name (`package = "..."`). */
  workspaceRenames: Map<string, string>;
}

function stringArray(value: TomlValue | undefined): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

function readCargoManifest(
  content: string,
  file: string,
  inheritedRenames: Map<string, string> = new Map(),
): CargoManifest {
  const parsed = parseTomlSubset(stripBom(content), file);
  const empty: CargoManifest = {
    manifest: emptyManifest(parsed.error),
    members: [],
    exclude: [],
    workspaceRenames: new Map(),
  };
  if (parsed.error) return empty;

  const result = emptyManifest();
  const add = (name: string, scope: DependencyScope): void => {
    const key = cargoKey(name);
    result.names.add(key);
    result.scopes.set(key, betterScope(result.scopes.get(key), scope));
  };
  const workspace = asTable(parsed.data.workspace);
  const workspaceDeps = asTable(workspace?.dependencies);
  const workspaceRenames = new Map(inheritedRenames);
  if (workspaceDeps) {
    for (const key of Object.keys(workspaceDeps)) {
      const renamed = asString(asTable(workspaceDeps[key])?.package);
      if (renamed) workspaceRenames.set(key, renamed);
    }
  }
  // The crate a dependency key names: `package = "..."` renames it, and
  // `{ workspace = true }` takes the rename from `[workspace.dependencies]`.
  const crateName = (key: string, spec: TomlValue | undefined): string => {
    const table = asTable(spec);
    const renamed = asString(table?.package);
    if (renamed) return renamed;
    if (table?.workspace === true) return workspaceRenames.get(key) ?? key;
    return key;
  };
  const addTable = (value: TomlValue | undefined, scope: DependencyScope): void => {
    const table = asTable(value);
    if (!table) return;
    for (const key of Object.keys(table)) add(crateName(key, table[key]), scope);
  };
  // Cargo also accepts the legacy spellings with an underscore.
  const addSections = (container: TomlTable | undefined): void => {
    if (!container) return;
    addTable(container.dependencies, "runtime");
    addTable(container["build-dependencies"], "runtime");
    addTable(container.build_dependencies, "runtime");
    addTable(container["dev-dependencies"], "dev");
    addTable(container.dev_dependencies, "dev");
  };

  addSections(parsed.data);
  const target = asTable(parsed.data.target);
  if (target) for (const cfg of Object.keys(target)) addSections(asTable(target[cfg]));
  // Workspace dependencies are declared for the members; how a member uses
  // one is not known here.
  if (workspaceDeps) {
    for (const key of Object.keys(workspaceDeps)) add(crateName(key, workspaceDeps[key]), "unknown");
  }

  return {
    manifest: result,
    crate: asString(asTable(parsed.data.package)?.name),
    members: stringArray(workspace?.members),
    exclude: stringArray(workspace?.exclude),
    workspaceRenames,
  };
}

/** Dependencies a single Cargo.toml declares, with their scope. */
export function parseCargoManifestDependencies(
  content: string,
  file: string,
): ManifestDependencies {
  const parsed = readCargoManifest(content, file);
  parsed.manifest.localCrates = new Set(parsed.crate ? [cargoKey(parsed.crate)] : []);
  return parsed.manifest;
}

function mergeManifest(target: ManifestDependencies, source: ManifestDependencies): void {
  for (const key of source.names) {
    target.names.add(key);
    const scope = source.scopes.get(key);
    if (scope) target.scopes.set(key, betterScope(target.scopes.get(key), scope));
  }
}

/** Upper bound on workspace member manifests read for one Cargo.lock. */
const MAX_CARGO_MEMBERS = 1000;
/** Upper bound on `members` / `exclude` patterns taken from one Cargo.toml. */
const MAX_CARGO_MEMBER_PATTERNS = 1000;

/** `./crates/x/` -> `crates/x`, the way Cargo joins it onto the workspace root. */
function normalizeMemberPath(value: string): string {
  let result = value.trim().replace(/\\/g, "/");
  while (result.startsWith("./")) result = result.slice(2);
  return result.replace(/\/+$/, "");
}

function isGlobPattern(value: string): boolean {
  return /[*?[\]{}]/.test(value);
}

interface WorkspaceMembers {
  /** True when a directory (relative to the workspace root) is a member. */
  matches(dir: string): boolean;
  /** Members written as plain paths (no glob characters). */
  literal: string[];
}

/**
 * Member matching as Cargo does it: `members` are globs, `exclude` entries
 * are path prefixes. Patterns are compiled once and capped in number.
 */
function workspaceMembers(members: string[], exclude: string[]): WorkspaceMembers {
  const include = members
    .slice(0, MAX_CARGO_MEMBER_PATTERNS)
    .map(normalizeMemberPath)
    .filter((member) => member.length > 0 && !member.startsWith("../") && member !== "..");
  const excluded = exclude
    .slice(0, MAX_CARGO_MEMBER_PATTERNS)
    .map(normalizeMemberPath)
    .filter((member) => member.length > 0);
  const compiled = include.map((pattern) => {
    try {
      return compileGlob(pattern);
    } catch {
      return () => false;
    }
  });
  return {
    matches: (dir) =>
      !excluded.some((prefix) => dir === prefix || dir.startsWith(`${prefix}/`)) &&
      compiled.some((match) => match(dir)),
    literal: include.filter((member) => !isGlobPattern(member)),
  };
}

/**
 * Read the Cargo.toml next to a Cargo.lock through the path jail, plus the
 * manifests of the workspace members it lists: members written as plain
 * paths are read directly, glob members are matched against `manifestPaths`
 * (the Cargo.toml files the inventory found). Returns undefined when there is
 * no Cargo.toml.
 */
function readCargoManifests(
  root: string,
  lockfileRel: string,
  manifestPaths: readonly string[],
): ManifestDependencies | undefined {
  const dir = dirOf(lockfileRel);
  const rel = dir === "." ? "Cargo.toml" : `${dir}/Cargo.toml`;
  const read = readJailedFile(root, rel);
  if ("error" in read) {
    if (read.error === "ENOENT" || read.error === "ENOTDIR") return undefined;
    return emptyManifest(`${rel}: manifest was not read (${read.error})`);
  }
  const top = readCargoManifest(read.content, rel);
  const combined = emptyManifest(top.manifest.warning);
  combined.localCrates = new Set<string>();
  mergeManifest(combined, top.manifest);
  if (top.crate) combined.localCrates.add(cargoKey(top.crate));
  if (top.members.length === 0) return combined;

  const prefix = dir === "." ? "" : `${dir}/`;
  const members = workspaceMembers(top.members, top.exclude);
  const candidates = new Set<string>();
  for (const member of members.literal) {
    if (members.matches(member)) candidates.add(`${prefix}${member}/Cargo.toml`);
  }
  for (const manifestPath of manifestPaths) {
    if (path.posix.basename(manifestPath) !== "Cargo.toml") continue;
    if (!manifestPath.startsWith(prefix)) continue;
    const memberDir = dirOf(manifestPath.slice(prefix.length));
    if (memberDir === "." || memberDir.startsWith("../")) continue;
    if (members.matches(memberDir)) candidates.add(manifestPath);
  }

  let count = 0;
  for (const manifestPath of candidates) {
    if (count >= MAX_CARGO_MEMBERS) {
      combined.warning ??= `${rel}: more than ${MAX_CARGO_MEMBERS} workspace members; the rest were not read`;
      break;
    }
    count += 1;
    const member = readJailedFile(root, manifestPath);
    if ("error" in member) {
      if (member.error !== "ENOENT" && member.error !== "ENOTDIR") {
        combined.warning ??= `${manifestPath}: manifest was not read (${member.error})`;
      }
      continue;
    }
    const parsed = readCargoManifest(member.content, manifestPath, top.workspaceRenames);
    if (parsed.manifest.warning) {
      combined.warning ??= parsed.manifest.warning;
      continue;
    }
    mergeManifest(combined, parsed.manifest);
    if (parsed.crate) combined.localCrates.add(cargoKey(parsed.crate));
  }
  return combined;
}

interface CargoWorkspaceInfo {
  members: WorkspaceMembers;
  /** Keys of the local crates the workspace Cargo.lock lists. */
  localCrates: Set<string>;
}

/** Parsed workspace information per directory, shared by one caller. */
type CargoWorkspaceCache = Map<string, CargoWorkspaceInfo | undefined>;

function cargoWorkspaceInfo(
  root: string,
  dir: string,
  cache: CargoWorkspaceCache,
): CargoWorkspaceInfo | undefined {
  if (cache.has(dir)) return cache.get(dir);
  const prefix = dir === "." ? "" : `${dir}/`;
  let info: CargoWorkspaceInfo | undefined;
  const manifest = readJailedFile(root, `${prefix}Cargo.toml`);
  const lock = readJailedFile(root, `${prefix}Cargo.lock`);
  if (!("error" in manifest) || !("error" in lock)) {
    const top = "error" in manifest ? undefined : readCargoManifest(manifest.content, `${prefix}Cargo.toml`);
    const localCrates = new Set<string>();
    if (!("error" in lock)) {
      const parsed = parseTomlSubset(stripBom(lock.content), `${prefix}Cargo.lock`);
      const packages = parsed.error ? [] : parsed.data.package;
      if (Array.isArray(packages)) {
        for (const item of packages) {
          const table = asTable(item);
          const name = asString(table?.name);
          if (table && name && table.source === undefined) localCrates.add(cargoKey(name));
        }
      }
    }
    info = { members: workspaceMembers(top?.members ?? [], top?.exclude ?? []), localCrates };
  }
  cache.set(dir, info);
  return info;
}

/**
 * True when the Cargo.toml at `manifestRel` belongs to the workspace of the
 * nearest enclosing directory that has a Cargo.lock, so it shares that
 * lockfile: either `[workspace] members` lists it, or the lockfile records
 * its crate as a local package (Cargo also makes path dependencies inside
 * the workspace members).
 */
function isCargoWorkspaceMember(
  root: string,
  manifestRel: string,
  byDir: Map<string, Set<string>>,
  cache: CargoWorkspaceCache,
): boolean {
  const dir = dirOf(manifestRel);
  let current = dir;
  while (current !== "." && current !== "" && current !== "/") {
    current = path.posix.dirname(current);
    const files = [...(byDir.get(current) ?? [])].map((rel) => path.posix.basename(rel));
    if (!files.includes("Cargo.lock")) continue;
    const info = cargoWorkspaceInfo(root, current, cache);
    if (!info) return false;
    const memberDir = current === "." ? dir : dir.slice(current.length + 1);
    if (info.members.matches(memberDir)) return true;
    const own = readJailedFile(root, manifestRel);
    if ("error" in own) return false;
    const crate = readCargoManifest(own.content, manifestRel).crate;
    return crate !== undefined && info.localCrates.has(cargoKey(crate));
  }
  return false;
}

const NO_CARGO_MANIFEST_WARNING =
  "no Cargo.toml found; all dependencies are treated as direct (unresolved transitive dependencies)";

/**
 * Line-based scan used only when the TOML reader rejects a Cargo.lock: the
 * `name`, `version` and `source` lines of each `[[package]]` block.
 */
function scanCargoBlocks(content: string): Array<{
  name: string;
  version?: string;
  source?: string;
  line: number;
}> {
  const blocks: Array<{ name?: string; version?: string; source?: string; line: number }> = [];
  let current: (typeof blocks)[number] | undefined;
  const lines = splitLines(stripBom(content));
  for (let index = 0; index < lines.length; index += 1) {
    const text = (lines[index] ?? "").trim();
    if (text.startsWith("[")) {
      current = text.startsWith("[[package]]") ? { line: index + 1 } : undefined;
      if (current) blocks.push(current);
      continue;
    }
    if (!current || text.length > 4096) continue;
    const pair = /^(name|version|source)\s*=\s*(?:"([^"\\]*)"|'([^']*)')/.exec(text);
    if (!pair) continue;
    const key = pair[1] as "name" | "version" | "source";
    current[key] ??= pair[2] ?? pair[3] ?? "";
  }
  return blocks.filter(
    (block): block is { name: string; version?: string; source?: string; line: number } =>
      typeof block.name === "string" && block.name.length > 0,
  );
}

/**
 * Parse a Cargo.lock. crates.io packages are returned with ecosystem
 * `crates.io`; local workspace and path crates are skipped; git and
 * alternative-registry crates cannot be checked against OSV and are counted in
 * one warning each. With the sibling manifest, a crate is direct when the
 * manifest names it, and scopes propagate through the lockfile's dependency
 * lists (runtime first, so nothing reachable at run time is labelled dev).
 */
export function parseCargoLock(
  content: string,
  file: string,
  direct?: DirectInfo,
): ParsedDependencies {
  const warnings: string[] = [];
  const manifest = manifestOf(direct);
  const parsed = parseTomlSubset(stripBom(content), file);

  interface Entry {
    name: string;
    key: string;
    version?: string;
    line: number;
    kind: CargoSourceKind;
    dependencies: string[];
  }
  const entries: Entry[] = [];
  if (parsed.error) {
    for (const block of scanCargoBlocks(content)) {
      entries.push({
        name: block.name,
        key: cargoKey(block.name),
        version: block.version,
        line: block.line,
        kind: cargoSourceKind(block.source),
        dependencies: [],
      });
    }
    warnings.push(
      `${parsed.error}; used a line-based fallback (${entries.length} packages, dependency scope unknown)`,
    );
  } else {
    const raw = parsed.data.package;
    if (Array.isArray(raw)) {
      for (const item of raw) {
        const table = asTable(item);
        const name = asString(table?.name);
        if (!table || !name) continue;
        entries.push({
          name,
          key: cargoKey(name),
          version: asString(table.version),
          line: parsed.lineOf(table) ?? 1,
          kind: cargoSourceKind(asString(table.source)),
          dependencies: stringArray(table.dependencies),
        });
      }
    }
  }

  // Seeds: what the manifests declare. A local (path) crate is part of the
  // project, so it is never a direct dependency itself, but what it depends
  // on is still reached through it.
  const seeds = new Map<string, DependencyScope>();
  if (manifest) {
    for (const key of manifest.names) seeds.set(key, manifest.scopes.get(key) ?? "unknown");
  }
  const directKeys = new Set(seeds.keys());
  const manifestKnown = seeds.size > 0;
  for (const entry of entries) if (entry.kind === "local") directKeys.delete(entry.key);
  // A local crate whose Cargo.toml was read is covered by its manifest seeds;
  // its lockfile list also holds its dev-dependencies, so it is not followed.
  // A local crate whose manifest was not read (a path dependency outside the
  // workspace, an unmatched member) contributes its lockfile list as runtime:
  // without the manifest nothing it uses may be labelled dev.
  const readCrates = manifest?.localCrates ?? new Set<string>();
  const followed = (entry: Entry): boolean =>
    entry.kind !== "local" || !readCrates.has(entry.key);
  if (manifest) {
    for (const entry of entries) {
      if (entry.kind !== "local" || readCrates.has(entry.key)) continue;
      for (const dependency of entry.dependencies) {
        const key = cargoDependencyKey(dependency);
        if (key) seeds.set(key, betterScope(seeds.get(key), "runtime"));
      }
    }
  }

  const byKey = new Map<string, Entry[]>();
  for (const entry of entries) {
    const list = byKey.get(entry.key) ?? [];
    list.push(entry);
    byKey.set(entry.key, list);
  }
  const reached = new Map<string, DependencyScope>();
  for (const scope of ["runtime", "dev"] as const) {
    const queue: string[] = [];
    for (const [key, seedScope] of seeds) if (seedScope === scope) queue.push(key);
    while (queue.length > 0) {
      const key = queue.pop() as string;
      if (reached.has(key)) continue;
      reached.set(key, scope);
      for (const entry of byKey.get(key) ?? []) {
        if (!followed(entry)) continue;
        for (const dependency of entry.dependencies) {
          const next = cargoDependencyKey(dependency);
          if (next && !reached.has(next)) queue.push(next);
        }
      }
    }
  }

  const packages: ScaPackage[] = [];
  let git = 0;
  let otherRegistry = 0;
  let noVersion = 0;
  for (const entry of entries) {
    if (entry.kind === "local") continue;
    if (entry.kind === "git") {
      git += 1;
      continue;
    }
    if (entry.kind === "other-registry") {
      otherRegistry += 1;
      continue;
    }
    if (!entry.version) {
      noVersion += 1;
      continue;
    }
    // Without the dependency graph (line-based fallback) a crate declared as
    // a dev-dependency may still be reached at run time: never label it dev.
    let scope = reached.get(entry.key) ?? seeds.get(entry.key) ?? "unknown";
    if (parsed.error && scope === "dev") scope = "unknown";
    const pkg: ScaPackage = {
      name: entry.name,
      version: entry.version,
      ecosystem: "crates.io",
      file,
      line: entry.line,
      manager: "cargo",
      direct: manifestKnown ? directKeys.has(entry.key) : true,
      scope,
    };
    if (scope === "dev") pkg.dev = true;
    packages.push(pkg);
  }

  if (git > 0) {
    warnings.push(
      `${file}: ${git} crate(s) from git repositories cannot be checked against OSV`,
    );
  }
  if (otherRegistry > 0) {
    warnings.push(
      `${file}: ${otherRegistry} crate(s) from registries other than crates.io were not checked against OSV`,
    );
  }
  if (noVersion > 0) {
    warnings.push(`${file}: ${noVersion} crates.io entries without a version were skipped`);
  }
  if (packages.length > 0 && !manifestKnown) {
    warnings.push(
      manifest
        ? `${file}: no dependencies could be read from Cargo.toml; all dependencies are treated as direct`
        : `${file}: ${NO_CARGO_MANIFEST_WARNING}`,
    );
  }
  if (entries.length === 0) {
    warnings.push(`${file}: no parseable cargo dependencies found`);
  }
  return { packages: pushUnique(packages), warnings };
}

export interface ParseLockfileOptions {
  /**
   * Audit root, used to resolve `-r` includes in requirements files and a
   * Maven parent POM in the audited tree.
   */
  root?: string;
  /** Maven: POMs of Maven Central that were fetched for this scan. */
  mavenPoms?: MavenPomStore;
  /** Maven: receives the POMs that were wanted and are not in `mavenPoms`. */
  mavenNeeded?: Set<string>;
  /**
   * Dependencies declared by the sibling manifest (pyproject.toml, Pipfile
   * or Cargo.toml), if present: plain direct names or full manifest
   * information.
   */
  directNames?: DirectInfo;
  /**
   * Requirements files already parsed in this scan. Sharing one set across
   * lockfiles keeps a file that is both scanned and `-r`-included from being
   * parsed (and warned about) twice.
   */
  visitedRequirements?: Set<string>;
  /**
   * Parsed `Directory.*` MSBuild files, shared by the NuGet projects of one
   * scan so each is read once.
   */
  nugetCache?: NuGetCache;
  /**
   * NuGet lockfile of each project file that has one (see
   * `nugetLockStates`). Without it a project is treated as having none.
   */
  nugetLocks?: ReadonlyMap<string, NuGetLockState>;
}

/** The lockfile that belongs to a NuGet project, and whether it was usable. */
export interface NuGetLockState {
  lockfile: string;
  /**
   * Lower-cased names of every package it lists, when it parsed to at least
   * one and covers the project.
   */
  names?: Set<string>;
  /** Why it could not be used. */
  problem?: string;
  /** Number of projects sharing an unattributed packages.lock.json. */
  sharedBy?: number;
}

/** Parse a NuGet lockfile of the inventory for precedence decisions. */
function readNuGetLockNames(root: string, rel: string): { names: Set<string> } | { problem: string } {
  let content: string;
  try {
    content = fs.readFileSync(path.join(root, rel), "utf8");
  } catch (error) {
    return { problem: `cannot be read (${(error as NodeJS.ErrnoException).code ?? String(error)})` };
  }
  const parsed = parsePackagesLock(content, rel);
  if (parsed.packages.length === 0) {
    return {
      problem: parsed.warnings[0]?.startsWith("packages.lock.json parse failed") ? "is not valid JSON" : "lists no packages",
    };
  }
  return { names: new Set(parsed.packages.map((pkg) => pkg.name.toLowerCase())) };
}

/** True when `rel` is a regular file inside the root (symbolic links resolved). */
function jailedFileExists(root: string, rel: string): boolean {
  try {
    const abs = resolveInside(validateAuditRoot(root).root, rel);
    return fs.statSync(abs).isFile();
  } catch {
    return false;
  }
}

/**
 * For each NuGet project of the inventory, the lockfile that belongs to it
 * (`packages.<Project>.lock.json`, or `packages.lock.json` when the project
 * is the only one in its directory) and whether that lockfile is usable: in
 * the inventory, readable, and parsed to at least one package. A lockfile
 * that exists but is not usable (too large for the inventory, malformed) is
 * recorded with the problem, so the project is read instead.
 */
export function nugetLockStates(
  root: string,
  inventory: InventoryResult,
  cache: NuGetCache = new Map(),
): Map<string, NuGetLockState> {
  const states = new Map<string, NuGetLockState>();
  const projects = inventory.lockfiles
    .map((entry) => entry.relPath)
    .filter((rel) => NUGET_PROJECT_FILE.test(path.posix.basename(rel)));
  for (const entry of inventory.lockfiles) {
    const base = path.posix.basename(entry.relPath);
    if (!isNuGetLockfileName(base)) continue;
    const owner = lockfileOwner(entry.relPath, projects);
    if (owner) {
      const read = readNuGetLockNames(root, entry.relPath);
      states.set(owner, { lockfile: entry.relPath, ...read });
      continue;
    }
    // A packages.lock.json next to several projects belongs to none of them.
    // When it lists every package those projects reference, it is taken as
    // covering all of them (reported once, from the lockfile); otherwise each
    // project is read, with a warning that says why.
    if (base !== "packages.lock.json") continue;
    const dir = dirOf(entry.relPath);
    const shared = projects.filter((rel) => dirOf(rel) === dir);
    if (shared.length < 2) continue;
    const read = readNuGetLockNames(root, entry.relPath);
    let covered = "names" in read;
    if ("names" in read) {
      for (const project of shared) {
        const source = readJailedFile(root, project);
        if ("error" in source) {
          covered = false;
          break;
        }
        const evaluated = evaluateNuGetProject(source.content, project, {
          read: (file) => readJailedFile(root, file),
          cache,
        });
        if (evaluated.packages.some((pkg) => !read.names.has(pkg.name.toLowerCase()))) {
          covered = false;
          break;
        }
      }
    }
    for (const project of shared) {
      if (states.has(project)) continue;
      states.set(
        project,
        covered && "names" in read
          ? { lockfile: entry.relPath, names: read.names, sharedBy: shared.length }
          : { lockfile: entry.relPath, sharedBy: shared.length },
      );
    }
  }
  // A lockfile on disk that the inventory did not take (too large, for
  // example) is said out loud.
  for (const project of projects) {
    if (states.has(project)) continue;
    for (const candidate of projectLockfileCandidates(project, projects)) {
      if (jailedFileExists(root, candidate)) {
        states.set(project, { lockfile: candidate, problem: "was not read (skipped by the inventory, e.g. too large)" });
        break;
      }
    }
  }
  return states;
}

/**
 * Parse a NuGet project file. A project whose own lockfile is usable is
 * covered by it (resolved versions and transitive dependencies); only
 * references the lockfile does not list (a stale lockfile) are reported from
 * the project. Otherwise every reference is reported from the project.
 */
function parseNuGetProjectFile(
  relPath: string,
  content: string,
  options: ParseLockfileOptions,
): ParsedDependencies {
  const root = options.root;
  const result = evaluateNuGetProject(content, relPath, {
    read: root ? (rel) => readJailedFile(root, rel) : undefined,
    cache: options.nugetCache,
  });
  const lock = options.nugetLocks?.get(relPath);
  if (lock?.names) {
    // Only a package the lockfile does not list at all is stale: a version
    // that differs may be a conditional candidate for another framework, or
    // a newer version NuGet resolved (NU1603).
    const listed = lock.names;
    const missing = result.packages.filter((pkg) => !listed.has(pkg.name.toLowerCase()));
    const warnings: string[] = [];
    if (missing.length > 0) {
      const names = [...new Set(missing.map((pkg) => `${pkg.name}@${pkg.version}`))];
      warnings.push(
        `${relPath}: ${names.length} package reference(s) not in ${lock.lockfile} (stale lockfile?), checked from the project file: ${names.slice(0, 10).join(", ")}${names.length > 10 ? ", ..." : ""}`,
      );
    }
    return { packages: missing, warnings };
  }
  const warnings = [...result.warnings];
  if (lock?.problem) {
    warnings.push(`${lock.lockfile}: ${lock.problem}; dependencies were read from ${relPath} instead`);
  }
  if (result.references > 0) {
    warnings.push(
      lock?.sharedBy
        ? `${relPath}: ${lock.lockfile} is shared by ${lock.sharedBy} projects in this directory and not attributed to this one; direct dependencies only (unresolved transitive dependencies)`
        : lock
          ? `${relPath}: ${lock.lockfile} not usable; direct dependencies only (unresolved transitive dependencies)`
          : `${relPath}: ${NO_NUGET_LOCKFILE_WARNING}`,
    );
  }
  return { packages: result.packages, warnings };
}

export function parseLockfile(
  relPath: string,
  content: string,
  options: ParseLockfileOptions = {},
): ParsedDependencies {
  const base = path.basename(relPath);
  const requirements = (): ParsedDependencies =>
    parseRequirements(content, relPath, {
      root: options.root,
      visited: options.visitedRequirements ?? new Set<string>(),
    });
  switch (base) {
    case "package-lock.json":
      return parsePackageLock(content, relPath);
    case "pnpm-lock.yaml":
      return parsePnpmLock(content, relPath);
    case "requirements.txt":
      return requirements();
    case "poetry.lock":
      return parsePoetryLock(content, relPath, options.directNames);
    case "uv.lock":
      return parseUvLock(content, relPath, options.directNames);
    case "pdm.lock":
      return parsePdmLock(content, relPath, options.directNames);
    case "Pipfile.lock":
      return parsePipfileLock(content, relPath, options.directNames);
    case "go.mod":
      return parseGoMod(content, relPath);
    case "pom.xml":
      return parsePomXml(content, relPath, {
        sources: (model) =>
          pomSources(model, {
            file: relPath.split("\\").join("/"),
            store: options.mavenPoms ?? new Map(),
            ...(options.mavenNeeded ? { needed: options.mavenNeeded } : {}),
            ...(options.root !== undefined
              ? {
                  readLocal: (rel: string): string | undefined => {
                    const read = readJailedFile(options.root as string, rel);
                    return "error" in read ? undefined : read.content;
                  },
                }
              : {}),
          }),
      });
    case "dependency-tree.json":
    case "lockfile.json": {
      // A resolved dependency list of a Maven project. In a scan it is read
      // together with the pom.xml next to it (collectDependencies).
      const list = parseMavenResolvedList(content, relPath);
      return "problem" in list
        ? { packages: [], warnings: [`${relPath}: not a resolved Maven dependency list that can be read: it ${list.problem}`] }
        : { packages: list.packages, warnings: [] };
    }
    case "packages.lock.json":
      return parsePackagesLock(content, relPath, options.directNames);
    case "Cargo.lock":
      return parseCargoLock(content, relPath, options.directNames);
    case "yarn.lock":
      return parseYarnLock(content, relPath, options.root ? readYarnManifests(options.root, relPath) : []);
    case "go.sum":
      return { packages: [], warnings: [] };
    default:
      if (NUGET_PROJECT_FILE.test(base)) return parseNuGetProjectFile(relPath, content, options);
      if (isPackagesConfigName(base)) return parsePackagesConfig(content, relPath);
      if (isNuGetLockfileName(base)) return parsePackagesLock(content, relPath, options.directNames);
      // Read through the projects that import them.
      if (isNuGetImportedFile(base)) return { packages: [], warnings: [] };
      if (base === "pylock.toml" || /^pylock\..+\.toml$/.test(base)) {
        return parsePylock(content, relPath, options.directNames);
      }
      if (isRequirementsLockfilePath(relPath)) return requirements();
      return { packages: [], warnings: [`${relPath}: unsupported lockfile type`] };
  }
}

function dirOf(relPath: string): string {
  return path.posix.dirname(relPath.split(path.sep).join("/"));
}

const EXPECTED_LOCKFILES: Record<string, string[]> = {
  "package.json": ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"],
  "pyproject.toml": [
    "poetry.lock",
    "uv.lock",
    "pdm.lock",
    "pylock.toml",
    "requirements.txt",
  ],
  "Pipfile": ["Pipfile.lock"],
  "Cargo.toml": ["Cargo.lock"],
  "composer.json": ["composer.lock"],
};

function hasRequiredLockfile(
  base: string,
  present: Set<string>,
  nested?: Set<string>,
  workspaceMember?: () => boolean,
): boolean {
  const names = new Set(
    [...present].map((relPath) => path.posix.basename(relPath)),
  );
  const required = EXPECTED_LOCKFILES[base];
  if (required?.some((candidate) => names.has(candidate))) return true;
  // A workspace member's Cargo.toml shares the Cargo.lock of its workspace.
  if (base === "Cargo.toml" && workspaceMember?.()) return true;
  if (base === "pyproject.toml") {
    if ([...names].some((name) => /^pylock\..+\.toml$/.test(name))) return true;
    if ([...present].some(isRequirementsLockfilePath)) return true;
    // `requirements/*.txt` next to the manifest also counts.
    if (nested && [...nested].some(isRequirementsLockfilePath)) return true;
  }
  return false;
}

function requirementsDirOf(dir: string): string {
  return dir === "." || dir === "" ? "requirements" : `${dir}/requirements`;
}

function manifestHygieneWarnings(inventory: InventoryResult): string[] {
  const cargoCache: CargoWorkspaceCache = new Map();
  const warnings: string[] = [];
  const byDir = new Map<string, Set<string>>();
  for (const manifest of inventory.manifests) {
    const dir = dirOf(manifest.relPath);
    const set = byDir.get(dir) ?? new Set<string>();
    set.add(manifest.relPath);
    byDir.set(dir, set);
  }

  for (const manifest of inventory.manifests) {
    if (manifest.isLockfile) continue;
    const base = path.basename(manifest.relPath);
    // Maven has no lockfile to miss: the pom.xml is read itself, and says
    // what it could not know (pom.ts) unless a resolved dependency list is
    // next to it (mavenResolved.ts).
    if (base === "pom.xml") continue;
    const dir = dirOf(manifest.relPath);
    const present = byDir.get(dir) ?? new Set<string>();
    if (
      !hasRequiredLockfile(
        base,
        present,
        byDir.get(requirementsDirOf(dir)),
        () => isCargoWorkspaceMember(inventory.root, manifest.relPath, byDir, cargoCache),
      )
    ) {
      warnings.push(
        `${manifest.relPath}: no matching lockfile found; direct dependencies only (unresolved transitive dependencies)`,
      );
    }
  }
  return warnings;
}

export interface ManifestLockfileIssue {
  /** Project-relative manifest path. */
  file: string;
  /** Line of the dependency declaration, or 1 when it cannot be found. */
  line: number;
  /** Manifest base name, e.g. package.json. */
  manifest: string;
}

function dependencyDeclarationLine(absPath: string, base: string): number {
  let content: string;
  try {
    content = fs.readFileSync(absPath, "utf8");
  } catch {
    return 1;
  }
  const patterns: RegExp[] =
    base === "package.json"
      ? [/"dependencies"\s*:/, /"devDependencies"\s*:/]
      : base === "pyproject.toml"
        ? [/^\s*dependencies\s*=/, /\[tool\.poetry\.dependencies\]/, /\[project\]/]
        : base === "Cargo.toml"
          ? [/^\s*\[(?:workspace\.)?dependencies\]/]
          : NUGET_PROJECT_FILE.test(base)
            ? [/<\s*PackageReference\b/i]
            : [];
  const lines = splitLines(content);
  for (let index = 0; index < lines.length; index += 1) {
    if (patterns.some((pattern) => pattern.test(lines[index] ?? ""))) {
      return index + 1;
    }
  }
  return 1;
}

/**
 * The same detection that produces the "no matching lockfile found" warning,
 * exposed as structured issues so the scanner can emit one low-confidence
 * hotspot per manifest that has no lockfile next to it.
 */
/** Package references of a NuGet project after evaluation; 0 when unreadable. */
function nugetReferenceCount(root: string, rel: string, cache: NuGetCache): number {
  const read = readJailedFile(root, rel);
  if ("error" in read) return 0;
  return evaluateNuGetProject(read.content, rel, { read: (file) => readJailedFile(root, file), cache })
    .references;
}

export function manifestLockfileIssues(
  inventory: InventoryResult,
): ManifestLockfileIssue[] {
  const cargoCache: CargoWorkspaceCache = new Map();
  const nugetCache: NuGetCache = new Map();
  const byDir = new Map<string, Set<string>>();
  for (const manifest of inventory.manifests) {
    const dir = dirOf(manifest.relPath);
    const set = byDir.get(dir) ?? new Set<string>();
    set.add(manifest.relPath);
    byDir.set(dir, set);
  }

  const issues: ManifestLockfileIssue[] = [];
  for (const manifest of inventory.manifests) {
    const base = path.basename(manifest.relPath);
    const dir = dirOf(manifest.relPath);
    const present = byDir.get(dir) ?? new Set<string>();
    let missing: boolean;
    if (NUGET_PROJECT_FILE.test(base)) {
      // A NuGet project is read for dependencies (so the inventory lists it
      // with the lockfiles), but its transitive dependencies float unless
      // NuGet's lockfile is committed. A packages.config project pins every
      // package, transitive ones included.
      // Only a project that has package references (after evaluating its
      // Directory.* files) and no lockfile of its own is flagged.
      const projects = [...present].filter((rel) => NUGET_PROJECT_FILE.test(path.posix.basename(rel)));
      const ownLock = [...present].some(
        (rel) => isNuGetLockfileName(path.posix.basename(rel)) && lockfileOwner(rel, projects) === manifest.relPath,
      );
      missing =
        !ownLock &&
        ![...present].some((rel) => isPackagesConfigName(path.posix.basename(rel))) &&
        nugetReferenceCount(inventory.root, manifest.relPath, nugetCache) > 0;
    } else {
      if (manifest.isLockfile) continue;
      const required = EXPECTED_LOCKFILES[base];
      missing = required
        ? !hasRequiredLockfile(
            base,
            present,
            byDir.get(requirementsDirOf(dir)),
            () => isCargoWorkspaceMember(inventory.root, manifest.relPath, byDir, cargoCache),
          )
        : false;
    }
    if (!missing) continue;
    issues.push({
      file: manifest.relPath,
      line: dependencyDeclarationLine(
        path.join(inventory.root, manifest.relPath),
        base,
      ),
      manifest: base,
    });
  }
  return issues;
}

export function parseCvssV3(vector: string): number | undefined {
  const metrics = new Map<string, string>();
  for (const part of vector.split("/")) {
    const [key, value] = part.split(":");
    if (key && value) metrics.set(key, value);
  }
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[metrics.get("AV") ?? ""];
  const ac = { L: 0.77, H: 0.44 }[metrics.get("AC") ?? ""];
  const ui = { N: 0.85, R: 0.62 }[metrics.get("UI") ?? ""];
  const scopeChanged = metrics.get("S") === "C";
  const pr = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }[metrics.get("PR") ?? ""]
    : { N: 0.85, L: 0.62, H: 0.27 }[metrics.get("PR") ?? ""];
  const impactMetric = { H: 0.56, L: 0.22, N: 0 } as Record<string, number>;
  const c = impactMetric[metrics.get("C") ?? ""];
  const i = impactMetric[metrics.get("I") ?? ""];
  const a = impactMetric[metrics.get("A") ?? ""];
  if (
    av === undefined ||
    ac === undefined ||
    ui === undefined ||
    pr === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return undefined;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  const base = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return Math.ceil(base * 10) / 10;
}

export function severityFromScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "info";
}

function severityFromText(value: string | undefined): Severity | undefined {
  if (!value) return undefined;
  const normalized = value.toUpperCase();
  if (normalized === "CRITICAL") return "critical";
  if (normalized === "HIGH") return "high";
  if (normalized === "MODERATE" || normalized === "MEDIUM") return "medium";
  if (normalized === "LOW") return "low";
  return undefined;
}

export interface OsvDetail {
  id?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type?: string; score?: string }>;
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string; last_affected?: string }>;
    }>;
    /** Malicious-package records (MAL-) list their CWEs here, per affected entry. */
    database_specific?: { cwes?: Array<{ cweId?: string }> };
  }>;
  database_specific?: {
    severity?: string;
    cwe_ids?: string[];
  };
  references?: Array<{ url?: string }>;
}

export function extractSeverity(detail: OsvDetail | undefined): {
  severity: Severity;
  cvss?: number;
} {
  if (!detail) return { severity: "medium" };
  const textSeverity = severityFromText(detail.database_specific?.severity);
  for (const item of detail.severity ?? []) {
    if (item.type?.startsWith("CVSS_V3") && item.score) {
      const score = parseCvssV3(item.score);
      if (score !== undefined) {
        return { severity: severityFromScore(score), cvss: score };
      }
    }
  }
  if (textSeverity) return { severity: textSeverity };
  return { severity: "medium" };
}

function versionTokens(value: string): Array<number | string> {
  return value
    .trim()
    .replace(/^v/i, "")
    .split(/[.+-]/)
    .filter((part) => part.length > 0)
    .map((part) => (/^\d+$/.test(part) ? Number(part) : part.toLowerCase()));
}

/** Compare dotted versions, treating numeric segments numerically. */
export function compareVersions(a: string, b: string): number {
  const left = versionTokens(a);
  const right = versionTokens(b);
  const length = Math.max(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    const l = left[index];
    const r = right[index];
    if (l === undefined) return r === undefined ? 0 : -1;
    if (r === undefined) return 1;
    if (typeof l === "number" && typeof r === "number") {
      if (l !== r) return l < r ? -1 : 1;
      continue;
    }
    if (typeof l === "number") return 1;
    if (typeof r === "number") return -1;
    const compared = l.localeCompare(r);
    if (compared !== 0) return compared < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * Compare Semantic Versioning 2.0 versions: build metadata is ignored and a
 * pre-release sorts before its release. Falls back to `compareVersions` when
 * either side is not `MAJOR.MINOR.PATCH`.
 */
export function compareSemver(a: string, b: string): number {
  const split = (value: string): { core: number[]; pre: string[] } | undefined => {
    const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
      value.trim(),
    );
    if (!match) return undefined;
    return {
      core: [Number(match[1]), Number(match[2]), Number(match[3])],
      pre: match[4] ? match[4].split(".") : [],
    };
  };
  const left = split(a);
  const right = split(b);
  if (!left || !right) return compareVersions(a, b);
  for (let index = 0; index < 3; index += 1) {
    const l = left.core[index] as number;
    const r = right.core[index] as number;
    if (l !== r) return l < r ? -1 : 1;
  }
  if (left.pre.length === 0 || right.pre.length === 0) {
    if (left.pre.length === right.pre.length) return 0;
    return left.pre.length === 0 ? 1 : -1;
  }
  const length = Math.max(left.pre.length, right.pre.length);
  for (let index = 0; index < length; index += 1) {
    const l = left.pre[index];
    const r = right.pre[index];
    if (l === undefined) return -1;
    if (r === undefined) return 1;
    const ln = /^\d+$/.test(l);
    const rn = /^\d+$/.test(r);
    if (ln && rn) {
      const diff = Number(l) - Number(r);
      if (diff !== 0) return diff < 0 ? -1 : 1;
      continue;
    }
    if (ln !== rn) return ln ? -1 : 1;
    if (l !== r) return l < r ? -1 : 1;
  }
  return 0;
}

/**
 * Version comparator for an ecosystem: PEP 440 for PyPI, SemVer for
 * crates.io, generic otherwise.
 */
export function versionComparator(
  ecosystem: string | undefined,
): (a: string, b: string) => number {
  const eco = ecosystem?.toLowerCase();
  if (eco === "pypi") return comparePypiVersions;
  if (eco === "crates.io") return compareSemver;
  return compareVersions;
}

/** True when an `affected` entry of an advisory is about `pkg` (or names no package). */
function affectsPackage(
  affected: NonNullable<OsvDetail["affected"]>[number],
  pkg: { name: string; ecosystem?: string },
): boolean {
  // Advisory records are data from the network: a field of another type is
  // treated like a missing one.
  if (!affected || typeof affected !== "object") return false;
  const name = affected.package?.name;
  const ecosystem = affected.package?.ecosystem;
  if (
    typeof name === "string" &&
    name &&
    normalizePackageName(name, pkg.ecosystem) !== normalizePackageName(pkg.name, pkg.ecosystem)
  ) {
    return false;
  }
  return !(
    typeof ecosystem === "string" &&
    ecosystem &&
    pkg.ecosystem &&
    ecosystem.toLowerCase() !== pkg.ecosystem.toLowerCase()
  );
}

/**
 * Pick the smallest fixed version that is greater than the installed version.
 * OSV may return multiple ranges and affected entries; entries for another
 * package are ignored, and advisories with only `last_affected` have no fix.
 */
export function extractFixedVersion(
  detail: OsvDetail | undefined,
  pkg: { name: string; version: string; ecosystem?: string },
): string | undefined {
  if (!detail) return undefined;
  const candidates: string[] = [];
  for (const affected of Array.isArray(detail.affected) ? detail.affected : []) {
    if (!affectsPackage(affected, pkg)) continue;
    for (const range of Array.isArray(affected.ranges) ? affected.ranges : []) {
      if (!range || typeof range !== "object") continue;
      // GIT ranges carry commit hashes, not release versions.
      if (typeof range.type === "string" && range.type.toUpperCase() === "GIT") continue;
      for (const event of Array.isArray(range.events) ? range.events : []) {
        if (event && typeof event.fixed === "string" && event.fixed) candidates.push(event.fixed);
      }
    }
  }
  const compare = versionComparator(pkg.ecosystem);
  const applicable = candidates
    .filter((candidate) => compare(candidate, pkg.version) > 0)
    .sort(compare);
  return applicable[0];
}

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns/";

export interface ScaOptions {
  root: string;
  inventory: InventoryResult;
  offline?: boolean;
  http?: HttpClient;
  batchSize?: number;
  timeoutMs?: number;
  detailConcurrency?: number;
  maxRetries?: number;
  retryBaseMs?: number;
  /** Lockfile relative paths already covered by an external scanner. */
  skipLockfiles?: string[];
  /**
   * Still parse the `skipLockfiles` (without querying OSV.dev for them) and
   * return their packages in `coveredPackages`, for checks that need every
   * dependency name (the typosquatting check).
   */
  parseSkippedLockfiles?: boolean;
  /** Injectable delay so tests do not wait for real backoff. */
  sleep?: (ms: number) => Promise<void>;
  /** Injectable dependency-file parser (tests); defaults to `parseLockfile`. */
  parseLockfile?: typeof parseLockfile;
  /** Maven POMs already fetched (a second pass of one scan); none are fetched then. */
  mavenPoms?: MavenPomStore;
}

function isRetryable(error: unknown): boolean {
  if (error instanceof HttpError) {
    return error.status === 429 || error.status >= 500;
  }
  const message = error instanceof Error ? error.message : String(error);
  return /HTTP (?:429|5\d\d)\b/.test(message);
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function requestWithRetry(
  request: () => Promise<unknown>,
  options: { maxRetries: number; retryBaseMs: number; sleep: (ms: number) => Promise<void> },
): Promise<unknown> {
  let attempt = 0;
  for (;;) {
    try {
      return await request();
    } catch (error) {
      if (attempt >= options.maxRetries || !isRetryable(error)) throw error;
      const delay = options.retryBaseMs * 2 ** attempt;
      attempt += 1;
      await options.sleep(delay);
    }
  }
}

/** Run tasks with a fixed concurrency limit, preserving input order. */
async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const lanes = Array.from(
    { length: Math.max(1, Math.min(limit, items.length)) },
    async () => {
      for (;;) {
        const index = next;
        next += 1;
        if (index >= items.length) return;
        results[index] = await worker(items[index] as T, index);
      }
    },
  );
  await Promise.all(lanes);
  return results;
}

export interface ScaResult {
  findings: Finding[];
  warnings: string[];
  packages: ScaPackage[];
  queriedPackages: number;
  vulnIds: string[];
  unresolvedManifests: string[];
  /** True only when an OSV query or detail request failed (partial failure). */
  degraded: boolean;
  /**
   * With `parseSkippedLockfiles`: packages of the lockfiles another scanner
   * covers. They are not queried and not in `packages`.
   */
  coveredPackages?: ScaPackage[];
  /** Maven POMs fetched for this scan; a later pass over the same files reuses them. */
  mavenPoms?: MavenPomStore;
  /** Files with entries that were not checked for advisories (counts from the parsers). */
  unchecked?: UncheckedDependencies[];
  /**
   * Keys (`osvAnswerKey`) of the packages OSV.dev answered completely: the
   * package had a result of its own in a batch answer with one result per
   * query, that result did not say "more on the next page"
   * (`next_page_token`), and the detail of every advisory it named was
   * fetched. Only set when OSV.dev was queried. `degraded` says that
   * something failed; this says for which packages nothing did.
   */
  answered?: ReadonlySet<string>;
}

/** The key of a package in `ScaResult.answered`. */
export function osvAnswerKey(pkg: { name: string; version: string; ecosystem: string }): string {
  return packageKey(pkg);
}

function truncate(value: string, max = 300): string {
  const singleLine = value.replace(/\s+/g, " ").trim();
  return singleLine.length > max ? `${singleLine.slice(0, max)}…` : singleLine;
}

/**
 * The package references of the project(s) a NuGet lockfile belongs to,
 * read through the path jail, or undefined when no project file is known.
 */
function readNuGetProjects(
  root: string,
  lockfileRel: string,
  manifestPaths: readonly string[],
): ManifestDependencies | undefined {
  const owner = lockfileOwner(lockfileRel, manifestPaths);
  if (!owner) return undefined;
  const projects = [owner];
  const combined = emptyManifest();
  const cache: NuGetCache = new Map();
  for (const rel of projects) {
    const read = readJailedFile(root, rel);
    if ("error" in read) {
      combined.warning ??= `${rel}: project file was not read (${read.error})`;
      continue;
    }
    const result = evaluateNuGetProject(read.content, rel, {
      read: (file) => readJailedFile(root, file),
      cache,
    });
    mergeManifest(combined, result.manifest);
  }
  return combined;
}

/**
 * Read the manifest next to a lockfile through the path jail: pyproject.toml
 * for the Python TOML lockfiles, Pipfile for Pipfile.lock, Cargo.toml (and the
 * workspace members among `manifestPaths`) for Cargo.lock. Returns undefined
 * when there is no sibling manifest so the caller keeps every package marked
 * direct.
 */
export function readSiblingManifest(
  root: string,
  lockfileRel: string,
  manifestPaths: readonly string[] = [],
): ManifestDependencies | undefined {
  const base = path.posix.basename(lockfileRel);
  if (base === "Cargo.lock") return readCargoManifests(root, lockfileRel, manifestPaths);
  if (isNuGetLockfileName(base)) return readNuGetProjects(root, lockfileRel, manifestPaths);
  const manifestName = base === "Pipfile.lock" ? "Pipfile" : "pyproject.toml";
  const isTomlLock =
    base === "poetry.lock" ||
    base === "uv.lock" ||
    base === "pdm.lock" ||
    base === "pylock.toml" ||
    /^pylock\..+\.toml$/.test(base);
  if (!isTomlLock && base !== "Pipfile.lock") return undefined;
  const dir = dirOf(lockfileRel);
  const rel = dir === "." ? manifestName : `${dir}/${manifestName}`;
  const read = readJailedFile(root, rel);
  if ("error" in read) {
    if (read.error === "ENOENT" || read.error === "ENOTDIR") return undefined;
    return emptyManifest(`${rel}: manifest was not read (${read.error})`);
  }
  return manifestName === "Pipfile"
    ? parsePipfileDependencies(read.content, rel)
    : parsePyprojectDependencies(read.content, rel);
}

const ADVISORY_ID_PREFERENCE = [/^GHSA-/i, /^CVE-/i];

/** Prefer a GHSA id, then a CVE id, then the first id. */
export function pickAdvisoryId(ids: string[]): string {
  for (const pattern of ADVISORY_ID_PREFERENCE) {
    const match = ids.find((id) => pattern.test(id));
    if (match) return match;
  }
  return ids[0] ?? "";
}

export interface AdvisoryEntry {
  id: string;
  detail?: OsvDetail;
}

/**
 * Group advisories that are the same vulnerability under different names
 * (PYSEC / GHSA / CVE). Two entries belong together when their id-plus-alias
 * sets intersect, or when an explicit group (OSV-Scanner `groups[].ids`)
 * lists both. Groups and their members keep first-seen order.
 */
export function groupAdvisories(
  entries: AdvisoryEntry[],
  explicitGroups: string[][] = [],
): AdvisoryEntry[][] {
  const unique: AdvisoryEntry[] = [];
  const indexById = new Map<string, number>();
  for (const entry of entries) {
    if (!entry.id || indexById.has(entry.id)) continue;
    indexById.set(entry.id, unique.length);
    unique.push(entry);
  }
  const parent = unique.map((_, index) => index);
  const find = (index: number): number => {
    let root = index;
    while (parent[root] !== root) root = parent[root] as number;
    while (parent[index] !== root) {
      const next = parent[index] as number;
      parent[index] = root;
      index = next;
    }
    return root;
  };
  const union = (a: number, b: number): void => {
    const ra = find(a);
    const rb = find(b);
    if (ra === rb) return;
    // Keep the earlier entry as the root so group order is stable.
    if (ra < rb) parent[rb] = ra;
    else parent[ra] = rb;
  };
  const owner = new Map<string, number>();
  const claim = (name: string, index: number): void => {
    const key = name.toUpperCase();
    const existing = owner.get(key);
    if (existing === undefined) owner.set(key, index);
    else union(existing, index);
  };
  unique.forEach((entry, index) => {
    claim(entry.id, index);
    for (const alias of entry.detail?.aliases ?? []) {
      if (typeof alias === "string" && alias) claim(alias, index);
    }
  });
  for (const ids of explicitGroups) {
    let first: number | undefined;
    for (const id of ids) {
      const index = indexById.get(id);
      if (index === undefined) continue;
      if (first === undefined) first = index;
      else union(first, index);
    }
  }
  const groups = new Map<number, AdvisoryEntry[]>();
  unique.forEach((entry, index) => {
    const root = find(index);
    const list = groups.get(root) ?? [];
    list.push(entry);
    groups.set(root, list);
  });
  return [...groups.values()];
}

/** `advisoryKind` of a finding about a malicious package. */
export const MALICIOUS_PACKAGE_KIND = "malicious-package";
/** Start of the title of such a finding. */
export const MALICIOUS_TITLE_PREFIX = "Malicious package: ";
/** OSV ids of the OpenSSF malicious-packages database. */
const MALICIOUS_ID = /^MAL-/i;
/** CWE-506, Embedded Malicious Code. */
const MALICIOUS_CWE = "CWE-506";

function isMaliciousCwe(value: unknown): boolean {
  return typeof value === "string" && value.trim().toUpperCase() === MALICIOUS_CWE;
}

/**
 * True when an advisory group says the package itself is malicious: an id or
 * alias of a member starts with `MAL-`, or a member lists CWE-506 (in
 * `database_specific.cwe_ids`, or in `affected[].database_specific.cwes` of
 * an entry about this package). Nothing else is read: no other CWE (CWE-912
 * alone is not enough), no package name and no advisory text.
 */
export function isMaliciousAdvisoryGroup(
  entries: AdvisoryEntry[],
  pkg: { name: string; ecosystem?: string },
  extraAliases: readonly unknown[] = [],
): boolean {
  const isMaliciousId = (value: unknown): boolean =>
    typeof value === "string" && MALICIOUS_ID.test(value.trim());
  if (extraAliases.some(isMaliciousId)) return true;
  for (const entry of entries) {
    if (isMaliciousId(entry.id)) return true;
    const detail = entry.detail;
    if (!detail || typeof detail !== "object") continue;
    if (Array.isArray(detail.aliases) && detail.aliases.some(isMaliciousId)) return true;
    const cweIds = detail.database_specific?.cwe_ids;
    if (Array.isArray(cweIds) && cweIds.some(isMaliciousCwe)) return true;
    if (!Array.isArray(detail.affected)) continue;
    for (const affected of detail.affected) {
      if (!affectsPackage(affected, pkg)) continue;
      const cwes = affected.database_specific?.cwes;
      if (Array.isArray(cwes) && cwes.some((cwe) => isMaliciousCwe(cwe?.cweId))) return true;
    }
  }
  return false;
}

export interface AdvisorySummary {
  advisoryId: string;
  /**
   * The package itself is malicious (see `isMaliciousAdvisoryGroup`): the
   * severity is critical and no upgrade is suggested.
   */
  malicious?: true;
  /** Every other id and alias of the same vulnerability. */
  aliases: string[];
  severity: Severity;
  cvss?: number;
  fixedVersion?: string;
  summary: string;
  details: string;
  cwe: string;
  references: string[];
  /**
   * Every advisory record of the group with its own OSV aliases (at most
   * 32 records of 32 aliases): a VEX statement must cover each of them.
   */
  members: AdvisoryMember[];
  /** True when `members` or an alias list of a member was cut at the caps. */
  membersTruncated?: boolean;
}

/** One advisory record of a group and the aliases OSV gives for it. */
export interface AdvisoryMember {
  id: string;
  aliases: string[];
}

/**
 * Collapse one advisory group into a single description: the preferred id,
 * the highest severity, and the fixed version that satisfies every entry of
 * the group (the highest of the per-entry minimum fixes). A group about a
 * malicious package is always critical, whatever score its records carry.
 */
export function summarizeAdvisoryGroup(
  entries: AdvisoryEntry[],
  pkg: { name: string; version: string; ecosystem?: string },
  extra: { aliases?: string[]; maxSeverityScore?: number } = {},
): AdvisorySummary {
  const advisoryId = pickAdvisoryId(entries.map((entry) => entry.id));
  const primary = entries.find((entry) => entry.id === advisoryId);
  const ordered = primary ? [primary, ...entries.filter((e) => e !== primary)] : entries;

  let severity: Severity | undefined;
  let cvss: number | undefined;
  const raise = (candidate: Severity): void => {
    if (!severity || SEVERITY_ORDER[candidate] > SEVERITY_ORDER[severity]) {
      severity = candidate;
    }
  };
  for (const entry of ordered) {
    const detail = entry.detail;
    if (!detail) continue;
    const extracted = extractSeverity(detail);
    const informative =
      extracted.cvss !== undefined ||
      severityFromText(detail.database_specific?.severity) !== undefined;
    if (!informative) continue;
    raise(extracted.severity);
    if (extracted.cvss !== undefined && (cvss === undefined || extracted.cvss > cvss)) {
      cvss = extracted.cvss;
    }
  }
  const score = extra.maxSeverityScore;
  if (score !== undefined && Number.isFinite(score) && score > 0 && score <= 10) {
    raise(severityFromScore(score));
    if (cvss === undefined || score > cvss) cvss = score;
  }

  const compare = versionComparator(pkg.ecosystem);
  let fixedVersion: string | undefined;
  for (const entry of ordered) {
    const fixed = extractFixedVersion(entry.detail, pkg);
    if (fixed && (!fixedVersion || compare(fixed, fixedVersion) > 0)) fixedVersion = fixed;
  }

  const seen = new Set<string>([advisoryId.toUpperCase()]);
  const aliases: string[] = [];
  const addAlias = (value: unknown): void => {
    if (typeof value !== "string" || !value) return;
    const key = value.toUpperCase();
    if (seen.has(key)) return;
    seen.add(key);
    aliases.push(value);
  };
  for (const entry of ordered) addAlias(entry.id);
  for (const entry of ordered) for (const alias of entry.detail?.aliases ?? []) addAlias(alias);
  for (const alias of extra.aliases ?? []) addAlias(alias);

  const summary =
    ordered.map((entry) => entry.detail?.summary).find((text) => Boolean(text)) ??
    `OSV advisory ${advisoryId}`;
  const details =
    ordered.map((entry) => entry.detail?.details).find((text) => Boolean(text)) ?? summary;
  const malicious = isMaliciousAdvisoryGroup(ordered, pkg, extra.aliases ?? []);
  if (malicious) severity = "critical";
  const cwe =
    ordered
      .map((entry) => entry.detail?.database_specific?.cwe_ids?.[0])
      .find((value) => Boolean(value)) ?? (malicious ? MALICIOUS_CWE : "CWE-1104");
  const references = [
    ...new Set([
      `https://osv.dev/vulnerability/${advisoryId}`,
      ...ordered.flatMap((entry) =>
        (entry.detail?.references ?? [])
          .map((reference) => reference.url)
          .filter((url): url is string => Boolean(url)),
      ),
    ]),
  ].slice(0, 5);

  let membersTruncated = ordered.length > 32;
  const members: AdvisoryMember[] = ordered.slice(0, 32).map((entry) => {
    const all = (entry.detail?.aliases ?? []).filter(
      (alias): alias is string => typeof alias === "string" && alias.length > 0,
    );
    const kept = all.filter((alias) => alias.length <= 200);
    if (kept.length !== all.length || kept.length > 32) membersTruncated = true;
    return { id: entry.id, aliases: kept.slice(0, 32) };
  });

  return {
    advisoryId,
    ...(malicious ? { malicious: true as const } : {}),
    aliases,
    members,
    ...(membersTruncated ? { membersTruncated: true } : {}),
    severity: severity ?? "medium",
    ...(cvss !== undefined ? { cvss } : {}),
    ...(fixedVersion ? { fixedVersion } : {}),
    summary,
    details,
    cwe,
    references,
  };
}

/** Human-readable dependency path used in SCA findings. */
export function describeDependencyPath(pkg: {
  manager: string;
  direct: boolean;
  scope?: DependencyScope;
  dev?: boolean;
  via?: string;
}): string {
  const via = pkg.via ? ` (declared for ${pkg.via})` : "";
  if (pkg.dev || pkg.scope === "dev") return `${pkg.manager} dev dependency${via}`;
  return pkg.direct
    ? `${pkg.manager} direct dependency${via}`
    : `${pkg.manager} transitive dependency (from lockfile)`;
}

/** Remediation text of an SCA finding; always names `fixedVersion` when given. */
export function scaRemediation(name: string, fixedVersion: string | undefined): string {
  return fixedVersion
    ? `Upgrade ${name} to ${fixedVersion} or later; rerun the dependency audit and regression tests.`
    : `Upgrade ${name} to the latest stable or vendor-recommended version; confirm the impact before choosing mitigations.`;
}

/**
 * Remediation text for a malicious package. There is nothing to upgrade to:
 * the package is removed and its installs are looked for. A fixed version
 * (a compromised release of a legitimate package) is named after that, as
 * what OSV says, never as the action.
 */
export function maliciousRemediation(
  name: string,
  version: string | undefined,
  fixedVersion: string | undefined,
): string {
  const target = version ? `${name}@${version}` : name;
  return (
    `Remove ${target}: the package is malicious, so installing it is already the compromise. ` +
    "Check whether it was already installed or executed (lockfiles, CI runs, developer machines) " +
    "and rotate every credential it could reach." +
    (fixedVersion
      ? ` OSV lists ${fixedVersion} as the first version without the malicious code.`
      : "")
  );
}

/** Build the SCA finding for one advisory group of one package. */
export function buildScaFinding(input: {
  advisory: AdvisorySummary;
  name: string;
  version: string;
  ecosystem: string;
  file: string;
  line: number;
  dependencyPath: string;
  scope?: DependencyScope;
  provenance: { engine: string; rule?: string; version?: string };
}): Finding {
  const { advisory, name, version } = input;
  // `dependencyScope` is an additive SCA field; the finding schema passes
  // unknown keys through, so it reaches the JSON report unchanged.
  const init: FindingInit & {
    dependencyScope: DependencyScope;
    advisoryMembers: AdvisoryMember[];
    advisoryMembersTruncated?: boolean;
  } = {
    ruleId: `sca-${advisory.advisoryId.toLowerCase()}`,
    title: truncate(
      `${advisory.malicious ? MALICIOUS_TITLE_PREFIX : ""}${name}@${version}: ${advisory.summary}`,
      160,
    ),
    category: "sca",
    severity: advisory.severity,
    confidence: "high",
    cvss: advisory.cvss,
    cwe: advisory.cwe,
    owasp: "A06:2021",
    file: input.file,
    startLine: input.line,
    evidence: `${name}@${version}`,
    message: truncate(advisory.details, 500),
    remediation: advisory.malicious
      ? maliciousRemediation(name, version, advisory.fixedVersion)
      : scaRemediation(name, advisory.fixedVersion),
    references: advisory.references,
    package: name,
    ecosystem: input.ecosystem,
    installedVersion: version,
    fixedVersion: advisory.fixedVersion,
    advisoryId: advisory.advisoryId,
    ...(advisory.malicious ? { advisoryKind: MALICIOUS_PACKAGE_KIND } : {}),
    aliases: advisory.aliases,
    dependencyPath: input.dependencyPath,
    dependencyScope: input.scope ?? "unknown",
    advisoryMembers: advisory.members,
    // VEX never suppresses a group it cannot see in full.
    ...(advisory.membersTruncated ? { advisoryMembersTruncated: true } : {}),
    reachable: "unknown",
    provenance: input.provenance,
  };
  return createFinding(init);
}

export interface CollectDependenciesOptions {
  root: string;
  inventory: InventoryResult;
  /** Lockfile relative paths already covered by an external scanner. */
  skipLockfiles?: string[];
  /** Injectable dependency-file parser (tests); defaults to `parseLockfile`. */
  parseLockfile?: typeof parseLockfile;
  /** Also parse the `skipLockfiles` and return their packages in `coveredPackages`. */
  parseSkippedLockfiles?: boolean;
  /**
   * Maven: POMs of Maven Central fetched for this scan (`fetchMavenPoms`),
   * from which a pom.xml takes the versions its parent POMs and BOMs manage.
   */
  mavenPoms?: MavenPomStore;
}

export interface CollectedDependencies {
  /** Packages of the `skipLockfiles` (with `parseSkippedLockfiles`; names only, no warnings). */
  coveredPackages: ScaPackage[];
  /** One entry per (file, ecosystem, name, version). */
  packages: ScaPackage[];
  warnings: string[];
  unresolvedManifests: string[];
  /**
   * Dependency files whose dependencies are missing or only partly read: a
   * manifest without a lockfile, a file that yielded nothing, a pom.xml
   * (direct dependencies only). The SBOM and the license check say so.
   */
  incomplete: Array<{ file: string; reason: string }>;
  /** Files with entries that were not checked, as the parsers counted them. */
  unchecked: UncheckedDependencies[];
}

/** The package.json next to a yarn.lock and those of its (classic) workspaces. */
function readYarnManifests(root: string, lockfileRel: string): unknown[] {
  const dir = dirOf(lockfileRel);
  const rel = (name: string): string => (dir === "." ? name : `${dir}/${name}`);
  const parse = (file: string): unknown => {
    const read = readJailedFile(root, file);
    if ("error" in read) return undefined;
    try {
      return JSON.parse(read.content) as unknown;
    } catch {
      return undefined;
    }
  };
  const rootManifest = parse(rel("package.json"));
  if (rootManifest === undefined) return [];
  const manifests: unknown[] = [rootManifest];
  let budget = 1000;
  for (const pattern of workspacePatterns(rootManifest)) {
    const dirs: string[] = [];
    if (pattern.endsWith("/*") && !pattern.slice(0, -2).includes("*")) {
      const parent = pattern.slice(0, -2);
      try {
        const abs = resolveInside(validateAuditRoot(root).root, rel(parent));
        for (const entry of fs.readdirSync(abs).sort()) dirs.push(`${parent}/${entry}`);
      } catch {
        continue;
      }
    } else if (!pattern.includes("*")) {
      dirs.push(pattern);
    }
    for (const member of dirs) {
      if (budget <= 0) break;
      budget -= 1;
      const manifest = parse(rel(`${member}/package.json`));
      if (manifest !== undefined) manifests.push(manifest);
    }
  }
  return manifests;
}

/**
 * Parse every dependency file of the inventory (the same parsers, caps and
 * warnings as the dependency audit), without querying anything. Used by the
 * advisory check, the SBOM and the license policy.
 */
export function collectDependencies(options: CollectDependenciesOptions): CollectedDependencies {
  const warnings = manifestHygieneWarnings(options.inventory);
  const packages: ScaPackage[] = [];
  const skipLockfiles = new Set(options.skipLockfiles ?? []);
  const visitedRequirements = new Set<string>();
  const manifestPaths = options.inventory.manifests.map((manifest) => manifest.relPath);
  const seenWarnings = new Set<string>(warnings);
  const perFileCount = new Map<string, number>();
  const overCap = new Map<string, number>();
  let scanCapExceeded = false;
  const nugetCache: NuGetCache = new Map();
  const nugetLocks = nugetLockStates(options.root, options.inventory, nugetCache);

  const incomplete: CollectedDependencies["incomplete"] = [];
  const coveredPackages: ScaPackage[] = [];
  const incompleteFiles = new Set<string>();
  const unpinnedFiles: Array<{ file: string; names: string[]; warning: string }> = [];
  const unchecked: UncheckedDependencies[] = [];
  const markIncomplete = (file: string, reason: string): void => {
    if (incompleteFiles.has(file) || incomplete.length >= 1000) return;
    incompleteFiles.add(file);
    incomplete.push({ file, reason });
  };
  // A workspace member's package.json is covered by the JS lockfile of an
  // enclosing directory (npm, pnpm and yarn workspaces).
  const jsLockDirs = new Set(
    options.inventory.lockfiles
      .map((entry) => entry.relPath)
      .filter((rel) => ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"].includes(path.posix.basename(rel)))
      .map(dirOf),
  );
  const coveredByAncestorLock = (manifest: string): boolean => {
    if (path.posix.basename(manifest) !== "package.json") return false;
    let dir = dirOf(manifest);
    for (let depth = 0; depth < 100; depth += 1) {
      if (jsLockDirs.has(dir)) return true;
      if (dir === "." || dir === "") return false;
      dir = dirOf(dir);
    }
    return false;
  };
  for (const warning of warnings) {
    const at = warning.indexOf(": no matching lockfile found");
    if (at > 0 && coveredByAncestorLock(warning.slice(0, at))) continue;
    if (at > 0) markIncomplete(warning.slice(0, at), "manifest without a lockfile: its dependencies are not listed");
  }
  // Maven: the resolved dependency list next to a pom.xml, the first of the
  // known names that the inventory took as one.
  const mavenLists = new Map<string, string[]>();
  for (const name of MAVEN_RESOLVED_LIST_NAMES) {
    for (const entry of options.inventory.lockfiles) {
      if (path.posix.basename(entry.relPath) !== name) continue;
      const dir = dirOf(entry.relPath);
      mavenLists.set(dir, [...(mavenLists.get(dir) ?? []), entry.relPath]);
    }
  }
  const pomDirs = new Set(
    options.inventory.manifests.filter((manifest) => path.posix.basename(manifest.relPath) === "pom.xml").map((manifest) => dirOf(manifest.relPath)),
  );
  /**
   * A pom.xml with a resolved dependency list next to it: the list gives
   * the dependencies, transitive ones included, when it matches the pom.
   * A list that cannot be read leaves the pom as it is read without one; a
   * list that does not match is read as well, and the result is incomplete.
   */
  const withMavenList = (pom: string, content: string, parsed: ParsedDependencies): { parsed: ParsedDependencies; incomplete?: string } => {
    const directOnly = "Maven: direct dependencies of this pom.xml only (no transitive resolution)";
    const shownPom = pom.split(": ").join(":");
    const dir = dirOf(pom);
    // A file of one of the names that is there and was not taken as a list
    // is said out loud.
    const notes: string[] = [];
    for (const name of MAVEN_RESOLVED_LIST_NAMES) {
      const rel = dir === "." || dir === "" ? name : `${dir}/${name}`;
      const skipped = options.inventory.skipped.find((entry) => entry.relPath === rel);
      if (skipped) {
        notes.push(`${rel.split(": ").join(":")}: not read as the resolved dependency list of ${shownPom} (${skipped.reason})`);
      } else if (name === "dependency-tree.json" && !(mavenLists.get(dir) ?? []).includes(rel) && options.inventory.files.some((file) => file.relPath === rel)) {
        notes.push(`${rel.split(": ").join(":")}: not read as the resolved dependency list of ${shownPom}: it is not the JSON output of mvn dependency:tree`);
      }
    }
    // The first list that can be read is the one that counts.
    let list: MavenResolvedList | undefined;
    let listRel = "";
    for (const candidate of mavenLists.get(dir) ?? []) {
      const read = readJailedFile(options.root, candidate);
      const result = "error" in read ? { problem: `could not be read (${read.error})` } : parseMavenResolvedList(read.content, candidate);
      if ("problem" in result) {
        notes.push(`${candidate.split(": ").join(":")}: not used as the resolved dependency list of ${shownPom}: it ${result.problem}`);
        continue;
      }
      list = result;
      listRel = candidate;
      break;
    }
    if (list === undefined) {
      return { parsed: notes.length > 0 ? { ...parsed, warnings: [...parsed.warnings, ...notes] } : parsed, incomplete: directOnly };
    }
    const pomInfo = parsed as Partial<ParsedPom>;
    const model = parsePomModel(content);
    const mismatches = mavenListMismatches(list, {
      ...(model.groupId ?? model.parent?.groupId ? { groupId: (model.groupId ?? model.parent?.groupId) as string } : {}),
      ...(model.artifactId ? { artifactId: model.artifactId } : {}),
      packages: parsed.packages,
      unresolved: pomInfo.unresolved ?? [],
    });
    const resolution = pomInfo.resolutionWarnings ?? [];
    if (mismatches.length === 0) {
      // The list answers what the pom alone could not.
      return { parsed: { packages: list.packages, warnings: [...parsed.warnings.filter((warning) => !resolution.includes(warning)), ...notes] } };
    }
    const base = path.posix.basename(listRel);
    const listed = new Set(list.packages.map((pkg) => `${pkg.name}@${pkg.version}`));
    const stale = `${shownPom}: ${base} does not match this pom.xml (unresolved transitive dependencies): ${mismatches.slice(0, 3).join("; ")}${
      mismatches.length > 3 ? `; and ${mismatches.length - 3} more` : ""
    }. Generate the list again and commit it (docs/maven.md); until then the list and the direct dependencies of the pom.xml are both checked${
      mismatches.some((text) => text.endsWith(" is not in it")) ? `. Note: ${MAVEN_RELOCATED_HINT}` : ""
    }`;
    return {
      parsed: {
        ...parsed,
        packages: [...list.packages, ...parsed.packages.filter((pkg) => !listed.has(`${pkg.name}@${pkg.version}`))],
        warnings: [stale, ...parsed.warnings.filter((warning) => warning !== resolution[0]), ...notes],
      },
      incomplete: `Maven: ${base} does not match this pom.xml (out of date?); the dependencies taken from it may not be the ones of the build`,
    };
  };
  // Lockfiles, and the pom.xml manifests (Maven has no lockfile).
  const dependencyFiles = [
    ...options.inventory.lockfiles,
    ...options.inventory.manifests.filter((manifest) => path.posix.basename(manifest.relPath) === "pom.xml"),
  ];
  const seenFiles = new Set<string>();
  for (const lockfile of dependencyFiles) {
    if (seenFiles.has(lockfile.relPath)) continue;
    seenFiles.add(lockfile.relPath);
    const covered = skipLockfiles.has(lockfile.relPath);
    if (covered && options.parseSkippedLockfiles !== true) continue;
    const base = path.basename(lockfile.relPath);
    if (base === "go.sum") continue;
    // Read with the pom.xml of its directory.
    if (isMavenResolvedListName(base)) continue;
    // Directory.Build.props and friends are read through the projects.
    if (isNuGetImportedFile(base)) continue;
    const abs = path.join(options.root, lockfile.relPath);
    let content: string;
    try {
      content = fs.readFileSync(abs, "utf8");
    } catch (error) {
      if (!covered) {
        warnings.push(
          `${lockfile.relPath}: cannot read lockfile (${error instanceof Error ? error.message : String(error)})`,
        );
        markIncomplete(lockfile.relPath, "could not be read");
      }
      continue;
    }
    // One hostile or broken dependency file must never abort the scan: any
    // exception while parsing it becomes a warning and the next file is read.
    let parsed: ParsedDependencies;
    try {
      const manifest = readSiblingManifest(options.root, lockfile.relPath, manifestPaths);
      if (manifest?.warning && !covered && !seenWarnings.has(manifest.warning)) {
        seenWarnings.add(manifest.warning);
        warnings.push(manifest.warning);
      }
      parsed = (options.parseLockfile ?? parseLockfile)(lockfile.relPath, content, {
        root: options.root,
        directNames: manifest,
        // A covered file must not mark an `-r` include as read for the
        // files that are queried.
        visitedRequirements: covered ? new Set<string>() : visitedRequirements,
        nugetCache,
        nugetLocks,
        ...(options.mavenPoms ? { mavenPoms: options.mavenPoms } : {}),
      });
    } catch (error) {
      if (covered) continue;
      warnings.push(
        `${lockfile.relPath}: dependency file could not be parsed and was skipped (${
          error instanceof Error ? error.message : String(error)
        })`,
      );
      markIncomplete(lockfile.relPath, "could not be parsed");
      continue;
    }
    if (covered) {
      // Names only (another scanner reports the advisories): same caps, no
      // warnings, since that scanner reads the file itself.
      if (base === "pom.xml") {
        // A pom.xml says, as it always has, that the built-in parser knows
        // its direct dependencies only, unless a list that matches is next
        // to it; the names of that list are the names of the pom then.
        const merged = withMavenList(lockfile.relPath, content, parsed);
        parsed = merged.parsed;
        if (merged.incomplete) {
          for (const warning of parsed.warnings) {
            if (!(warning.includes("unresolved transitive dependencies") || warning.includes("resolved dependency list of")) || seenWarnings.has(warning)) continue;
            seenWarnings.add(warning);
            warnings.push(warning);
          }
        }
      }
      for (const pkg of parsed.packages) {
        if (coveredPackages.length >= MAX_DEPENDENCIES_PER_SCAN) break;
        coveredPackages.push(pkg);
      }
      continue;
    }
    if (base === "pom.xml") {
      const merged = withMavenList(lockfile.relPath, content, parsed);
      parsed = merged.parsed;
      if (merged.incomplete) markIncomplete(lockfile.relPath, merged.incomplete);
    } else if (
      parsed.packages.length === 0 &&
      !isNuGetImportedFile(base) &&
      // A NuGet project covered by its lockfile is read from the lockfile.
      !(NUGET_PROJECT_FILE.test(base) && nugetLocks.get(lockfile.relPath)?.names)
    ) {
      const note = `${lockfile.relPath}: no dependencies were read from this file; it is not in the SBOM or the license check`;
      if (!seenWarnings.has(note)) {
        seenWarnings.add(note);
        warnings.push(note);
      }
      markIncomplete(lockfile.relPath, "no dependencies were read");
    }
    // Caps are counted per declaring file (an `-r` include is its own file).
    for (const pkg of parsed.packages) {
      if (packages.length >= MAX_DEPENDENCIES_PER_SCAN) {
        scanCapExceeded = true;
        break;
      }
      const count = perFileCount.get(pkg.file) ?? 0;
      if (count >= MAX_DEPENDENCIES_PER_FILE) {
        overCap.set(pkg.file, (overCap.get(pkg.file) ?? 0) + 1);
        continue;
      }
      perFileCount.set(pkg.file, count + 1);
      packages.push(pkg);
    }
    for (const warning of parsed.warnings) {
      if (!seenWarnings.has(warning)) {
        seenWarnings.add(warning);
        warnings.push(warning);
      }
    }
    if (parsed.unpinnedNames) {
      const warning = parsed.warnings.find((text) => uncheckedDependenciesWarning(text) !== undefined);
      if (warning) unpinnedFiles.push({ file: lockfile.relPath, names: parsed.unpinnedNames, warning });
    }
    if (parsed.unchecked && parsed.unchecked.count > 0 && unchecked.length < 1000) {
      unchecked.push({ file: lockfile.relPath, count: parsed.unchecked.count, kind: parsed.unchecked.kind });
    }
    if (scanCapExceeded) break;
  }
  // A requirements file with ranges next to a file that pins every one of
  // those names (a `pip freeze`, a uv.lock): the versions were checked there.
  for (const entry of unpinnedFiles) {
    const dir = dirOf(entry.file);
    const pinnedIn = new Map<string, string>();
    for (const pkg of packages) {
      if (pkg.ecosystem === "PyPI" && pkg.file !== entry.file && dirOf(pkg.file) === dir) {
        pinnedIn.set(normalizePackageName(pkg.name, "PyPI"), pkg.file);
      }
    }
    if (!entry.names.every((name) => pinnedIn.has(normalizePackageName(name, "PyPI")))) continue;
    // Checked in the file next to it: not an unchecked file.
    const at = unchecked.findIndex((item) => item.file === entry.file && item.kind === "no-exact-version");
    if (at >= 0) unchecked.splice(at, 1);
    const index = warnings.indexOf(entry.warning);
    if (index < 0) continue;
    const files = [...new Set(entry.names.map((name) => pinnedIn.get(normalizePackageName(name, "PyPI")) as string))].sort();
    warnings[index] = `${entry.file}: ${entry.names.length} ${entry.names.length === 1 ? "entry has" : "entries have"} no exact version; ${entry.names.length === 1 ? "it is" : "all of them are"} pinned in ${files.slice(0, 3).join(", ")}${files.length > 3 ? ", ..." : ""} in the same directory, whose versions were checked`;
  }
  // A resolved Maven dependency list is read with the pom.xml next to it.
  for (const entry of options.inventory.lockfiles) {
    if (!isMavenResolvedListName(path.posix.basename(entry.relPath)) || pomDirs.has(dirOf(entry.relPath))) continue;
    const dir = dirOf(entry.relPath);
    const pomRel = dir === "." || dir === "" ? "pom.xml" : `${dir}/pom.xml`;
    const skippedPom = options.inventory.skipped.find((item) => item.relPath === pomRel);
    warnings.push(
      `${entry.relPath.split(": ").join(":")}: ${ORPHAN_MAVEN_LIST}${skippedPom ? ` (${pomRel.split(": ").join(":")} was not read: ${skippedPom.reason})` : ""}; it was not read, and its dependencies were not checked (a list is read together with the pom.xml of its directory)`,
    );
    markIncomplete(entry.relPath, ORPHAN_MAVEN_LIST);
  }
  for (const [file, dropped] of overCap) {
    warnings.push(
      `${file}: more than ${MAX_DEPENDENCIES_PER_FILE} dependencies; ${dropped} further entries were not checked`,
    );
  }
  if (scanCapExceeded) {
    warnings.push(
      `more than ${MAX_DEPENDENCIES_PER_SCAN} dependencies in this scan; the remaining dependency files were not checked`,
    );
  }

  // Every (file, package, version) occurrence is kept so that each lockfile
  // pinning a vulnerable release gets its own finding.
  const uniquePackages = uniqueOccurrences(packages);
  const unresolvedManifests = warnings.filter(
    (warning) =>
      warning.includes("unresolved transitive dependencies") ||
      warning.includes(`: ${ORPHAN_MAVEN_LIST}`) ||
      uncheckedDependenciesWarning(warning) !== undefined ||
      isMavenUncheckedWarning(warning),
  );
  return { packages: uniquePackages, warnings, unresolvedManifests, incomplete, coveredPackages, unchecked };
}

/** A list that is not read, and so a dependency file that was not resolved. */
const ORPHAN_MAVEN_LIST = "a resolved Maven dependency list without a pom.xml next to it";

/** Bounds of the Maven Central lookups of one scan. */
export const MAVEN_POM_LIMITS = {
  /** POMs fetched in one scan, over all pom.xml files. */
  maxFetches: 250,
  /** Rounds of "parse, see what is missing, fetch". */
  maxRounds: 16,
  /** Largest POM that is read. */
  maxBytes: 2 * 1024 * 1024,
  concurrency: 8,
} as const;

export interface MavenFetchResult {
  store: MavenPomStore;
  fetched: number;
  warnings: string[];
}

/**
 * Fetch the parent POMs and BOMs that the pom.xml files of the inventory
 * take versions from, from Maven Central. Only `groupId:artifactId:version`
 * leaves the machine, as the path of a GET request to repo1.maven.org; the
 * coordinates are checked first (`isPlainCoordinate`), redirects are not
 * followed, and Maven itself is never run. Never throws: what cannot be
 * fetched is recorded as missing and the dependencies concerned stay
 * unresolved, with a warning from the parser.
 */
export async function fetchMavenPoms(options: {
  root: string;
  inventory: InventoryResult;
  http: HttpClient;
  timeoutMs?: number;
  skipLockfiles?: readonly string[];
}): Promise<MavenFetchResult> {
  const store: MavenPomStore = new Map();
  const warnings: string[] = [];
  const skip = new Set(options.skipLockfiles ?? []);
  const poms = [...options.inventory.manifests, ...options.inventory.lockfiles]
    .map((entry) => entry.relPath)
    .filter((rel, index, all) => path.posix.basename(rel) === "pom.xml" && all.indexOf(rel) === index && !skip.has(rel));
  if (poms.length === 0) return { store, fetched: 0, warnings };
  const getText = options.http.getText?.bind(options.http);
  let fetched = 0;
  let failures = 0;
  const gaveUp = new Set<string>();
  for (let round = 0; round < MAVEN_POM_LIMITS.maxRounds; round += 1) {
    const needed = new Set<string>();
    for (const rel of poms) {
      const read = readJailedFile(options.root, rel);
      if ("error" in read) continue;
      try {
        parseLockfile(rel, read.content, { root: options.root, mavenPoms: store, mavenNeeded: needed });
      } catch {
        // The collector reports a pom that cannot be parsed.
      }
    }
    const wanted = [...needed].filter((key) => !store.has(key) && !gaveUp.has(key)).sort();
    if (wanted.length === 0) break;
    if (!getText) {
      warnings.push(
        `Maven: ${wanted.length} parent POM(s) or BOM(s) were not fetched (this HTTP client cannot fetch documents); the versions they manage are unresolved`,
      );
      break;
    }
    const room = MAVEN_POM_LIMITS.maxFetches - fetched - failures;
    if (room <= 0) {
      warnings.push(
        `Maven: more than ${MAVEN_POM_LIMITS.maxFetches} parent POMs and BOMs would have to be fetched from Maven Central; ${wanted.length} were not, and the versions they manage are unresolved`,
      );
      break;
    }
    const batch = wanted.slice(0, room);
    await mapWithConcurrency(batch, MAVEN_POM_LIMITS.concurrency, async (key) => {
      const [groupId, artifactId, version] = key.split(":") as [string, string, string];
      const url = mavenCentralPomUrl({ groupId, artifactId, version });
      if (url === undefined) {
        store.set(key, null);
        return;
      }
      try {
        const text = await getText(url, { timeoutMs: options.timeoutMs ?? 10_000, maxBytes: MAVEN_POM_LIMITS.maxBytes });
        store.set(key, parsePomModel(text));
        fetched += 1;
      } catch (error) {
        failures += 1;
        // Not on Maven Central (a company parent, a snapshot): expected,
        // and an answer: that POM manages nothing here.
        if (error instanceof HttpError && error.status === 404) {
          store.set(key, null);
        } else {
          // No answer (a timeout, a 5xx): it stays unknown, so nothing
          // that comes after it in an import list is taken in its place.
          gaveUp.add(key);
          warnings.push(`Maven: ${key} could not be fetched from Maven Central (${truncate(error instanceof Error ? error.message : String(error), 120)})`);
        }
      }
    });
    if (round === MAVEN_POM_LIMITS.maxRounds - 1) {
      warnings.push(`Maven: parent and BOM chains were followed for ${MAVEN_POM_LIMITS.maxRounds} rounds and are not finished; some versions are unresolved`);
    }
  }
  return { store, fetched, warnings };
}

export async function runSca(options: ScaOptions): Promise<ScaResult> {
  const findings: Finding[] = [];
  // Maven: the POMs that pom.xml files inherit versions from, before the
  // dependency files are read for good. Never offline.
  let maven: MavenFetchResult | undefined;
  if (!options.offline && options.mavenPoms === undefined) {
    maven = await fetchMavenPoms({
      root: options.root,
      inventory: options.inventory,
      http: options.http ?? fetchHttpClient,
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      // A pom.xml that OSV-Scanner resolved needs no lookup here.
      ...(options.skipLockfiles ? { skipLockfiles: options.skipLockfiles } : {}),
    });
  }
  const mavenPoms = options.mavenPoms ?? maven?.store;
  const collected = collectDependencies({ ...options, ...(mavenPoms ? { mavenPoms } : {}) });
  if (maven) for (const warning of maven.warnings) collected.warnings.push(warning);
  const warnings = collected.warnings;
  const uniquePackages = collected.packages;
  // OSV is queried once per distinct (ecosystem, name, version).
  // Git and remote-tarball sources are not registry packages: not queried.
  const queryPackages = pushUnique(uniquePackages.filter((pkg) => pkg.sourceUrl === undefined));
  const unresolvedManifests = collected.unresolvedManifests;
  const coveredPackages = collected.coveredPackages;

  if (uniquePackages.length === 0) {
    return {
      findings,
      warnings,
      packages: [],
      queriedPackages: 0,
      vulnIds: [],
      unresolvedManifests,
      degraded: false,
      ...(options.parseSkippedLockfiles ? { coveredPackages } : {}),
      ...(mavenPoms ? { mavenPoms } : {}),
      unchecked: collected.unchecked,
    };
  }

  if (options.offline) {
    warnings.push(
      `offline mode: skipped OSV.dev queries (${queryPackages.length} dependencies were not checked for vulnerabilities)`,
    );
    return {
      findings,
      warnings,
      packages: uniquePackages,
      queriedPackages: 0,
      vulnIds: [],
      unresolvedManifests,
      degraded: false,
      ...(options.parseSkippedLockfiles ? { coveredPackages } : {}),
      ...(mavenPoms ? { mavenPoms } : {}),
      unchecked: collected.unchecked,
    };
  }

  const http = options.http ?? fetchHttpClient;
  const batchSize = options.batchSize ?? 100;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const detailConcurrency = Math.max(1, options.detailConcurrency ?? 8);
  const maxRetries = Math.max(0, options.maxRetries ?? 3);
  const retryBaseMs = options.retryBaseMs ?? 250;
  const sleep = options.sleep ?? defaultSleep;
  const retry = { maxRetries, retryBaseMs, sleep };
  const associations: Array<{ pkg: ScaPackage; vulnId: string }> = [];
  const idsByQuery = new Map<string, string[]>();
  let degraded = false;
  const answeredQueries = new Set<string>();

  for (let offset = 0; offset < queryPackages.length; offset += batchSize) {
    const batch = queryPackages.slice(offset, offset + batchSize);
    let response: unknown;
    try {
      response = await requestWithRetry(
        () =>
          http.postJson(
            OSV_BATCH_URL,
            {
              queries: batch.map((pkg) => ({
                package: {
                  name: normalizePackageName(pkg.name, pkg.ecosystem),
                  ecosystem: pkg.ecosystem,
                },
                version: pkg.version,
              })),
            },
            { timeoutMs },
          ),
        retry,
      );
    } catch (error) {
      degraded = true;
      warnings.push(
        `OSV batch query failed (batch ${Math.floor(offset / batchSize) + 1}): ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
      continue;
    }

    const results = (response as { results?: unknown } | null)?.results;
    if (!Array.isArray(results)) {
      degraded = true;
      warnings.push("OSV batch response had an unexpected shape; the batch was skipped");
      continue;
    }
    // One result per query, in the order of the queries. An answer of
    // another length is not complete: what it holds is still read, and the
    // scan says that it is partial.
    const complete = results.length === batch.length;
    if (!complete) {
      degraded = true;
      warnings.push(
        `OSV batch response (batch ${Math.floor(offset / batchSize) + 1}) had ${results.length} results for ${batch.length} queries; the answer is incomplete`,
      );
    }
    for (let index = 0; index < batch.length; index += 1) {
      const pkg = batch[index];
      if (!pkg) continue;
      const result = results[index] as
        | { vulns?: Array<{ id?: string }>; next_page_token?: unknown }
        | undefined;
      // Known limit: a result that continues on another page
      // (`next_page_token`) is read as far as this page goes; the next page
      // is not fetched. Such a package is not counted as answered.
      const paged = typeof result?.next_page_token === "string" && result.next_page_token !== "";
      if (complete && result !== null && typeof result === "object" && !Array.isArray(result) && !paged) {
        answeredQueries.add(packageKey(pkg));
      }
      for (const vuln of result?.vulns ?? []) {
        if (typeof vuln.id !== "string" || !vuln.id) continue;
        const ids = idsByQuery.get(packageKey(pkg)) ?? [];
        if (ids.includes(vuln.id)) continue;
        ids.push(vuln.id);
        idsByQuery.set(packageKey(pkg), ids);
        associations.push({ pkg, vulnId: vuln.id });
      }
    }
  }

  const vulnIds = [...new Set(associations.map((item) => item.vulnId))];
  const details = new Map<string, OsvDetail>();
  const detailWarnings = new Array<string | undefined>(vulnIds.length);

  await mapWithConcurrency(vulnIds, detailConcurrency, async (vulnId, index) => {
    try {
      const detail = (await requestWithRetry(
        () =>
          http.getJson(`${OSV_VULN_URL}${encodeURIComponent(vulnId)}`, {
            timeoutMs,
          }),
        retry,
      )) as OsvDetail;
      details.set(vulnId, detail);
    } catch (error) {
      degraded = true;
      detailWarnings[index] =
        `OSV vulnerability detail fetch failed ${vulnId}: ${
          error instanceof Error ? error.message : String(error)
        }`;
    }
  });
  for (const warning of detailWarnings) {
    if (warning) warnings.push(warning);
  }
  // A package is answered when the detail of each of its advisories is there too.
  const answered = new Set<string>();
  for (const key of answeredQueries) {
    if ((idsByQuery.get(key) ?? []).every((id) => details.has(id))) answered.add(key);
  }

  // One finding per vulnerability: the same advisory published as PYSEC-x and
  // GHSA-y (linked through a shared alias) is reported once.
  const advisoriesByQuery = new Map<string, AdvisorySummary[]>();
  for (const pkg of queryPackages) {
    const ids = idsByQuery.get(packageKey(pkg));
    if (!ids) continue;
    advisoriesByQuery.set(
      packageKey(pkg),
      groupAdvisories(ids.map((id) => ({ id, detail: details.get(id) }))).map((group) =>
        summarizeAdvisoryGroup(group, pkg),
      ),
    );
  }
  for (const pkg of uniquePackages) {
    for (const advisory of advisoriesByQuery.get(packageKey(pkg)) ?? []) {
      findings.push(
        buildScaFinding({
          advisory,
          name: pkg.name,
          version: pkg.version,
          ecosystem: pkg.ecosystem,
          file: pkg.file,
          line: pkg.line,
          dependencyPath: describeDependencyPath(pkg),
          scope: pkg.scope,
          provenance: { engine: "osv", rule: advisory.advisoryId },
        }),
      );
    }
  }

  return {
    findings,
    warnings,
    packages: uniquePackages,
    queriedPackages: queryPackages.length,
    vulnIds,
    unresolvedManifests,
    degraded,
    answered,
    ...(options.parseSkippedLockfiles ? { coveredPackages } : {}),
      ...(mavenPoms ? { mavenPoms } : {}),
      unchecked: collected.unchecked,
  };
}
