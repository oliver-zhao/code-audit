/**
 * What `code-audit fix` reads from an npm or pnpm lockfile and its manifests,
 * and the text edits it makes to a package.json.
 *
 * Everything here is parsing of untrusted text: sizes are bounded by the
 * callers, names and versions are checked before they are used as keys, and
 * nothing is executed.
 */
import { isMap, isNode, isScalar, parseAllDocuments } from "yaml";
import { isValidNpmName } from "./jsLockfiles.js";

export type FixManager = "npm" | "pnpm";

/** Where a lockfile entry comes from. */
export type LockSource = "registry" | "git" | "tarball" | "path" | "workspace" | "bundled" | "other";

export interface LockEntry {
  /** The key of the entry in the lockfile. */
  key: string;
  name: string;
  version: string;
  /** Download URL, when the lockfile records one. */
  resolved?: string;
  integrity?: string;
  source: LockSource;
}

/** A dependency a manifest of the project declares. */
export interface DirectDeclaration {
  /** package.json, relative to the directory of the lockfile (POSIX). */
  manifest: string;
  section: "dependencies" | "devDependencies" | "optionalDependencies";
  name: string;
  spec: string;
  /** The version the lockfile resolves this declaration to, when it says. */
  resolved?: string;
}

export interface LockInfo {
  manager: FixManager;
  /** `2`, `3` (npm) or `9.0` (pnpm). */
  lockfileVersion: string;
  /** Set when this version of the tool does not change such a lockfile. */
  unsupported?: string;
  entries: LockEntry[];
  /** Directories of the project and its workspaces, relative to the lockfile ("" is its own). */
  projectDirs: string[];
  direct: DirectDeclaration[];
  /** Dependencies that are not registry packages (git, tarball URL, local path), for the refusal. */
  nonRegistry: string[];
  /** pnpm: number of YAML documents in the file. */
  documents?: number;
  /** pnpm: the lockfile records patched dependencies (the patch files are not copied). */
  patched?: boolean;
  /** pnpm: the lockfile records the checksum of a pnpmfile (the file is not copied and not run). */
  pnpmfileChecksum?: boolean;
  /** pnpm: the `settings` block of the lockfile, in a canonical form for comparison. */
  settings?: string;
}

/** SemVer MAJOR.MINOR.PATCH with optional pre-release and build, nothing else. */
const EXACT_VERSION = /^(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})(?:-[0-9A-Za-z.-]{1,60})?(?:\+[0-9A-Za-z.-]{1,60})?$/;

/** A version that may be written into a manifest or an override: exact SemVer. */
export function isExactNpmVersion(version: string): boolean {
  return typeof version === "string" && version.length <= 100 && EXACT_VERSION.test(version);
}

/** One part of a name (the scope without `@`, or the name itself): URL-safe, starting with a letter or a digit. */
const NAME_PART = /^[A-Za-z0-9][A-Za-z0-9._~-]*$/;
/** Names npm never accepted, whatever their letters. */
const RESERVED_NAMES = new Set(["node_modules", "favicon.ico"]);

/**
 * A package name that may be written into a manifest or an override key:
 * the rules of npm's `validate-package-name` for new packages (at most 214
 * characters, URL-safe, no leading `.` or `_`, not `node_modules` or
 * `favicon.ico`), with two differences that are decided here. Capital
 * letters are accepted: names from before the lower-case rule are in real
 * lockfiles (`JSONStream`). The other legacy characters (`! ' ( ) *`, which
 * old names may have) are not: they mean something to YAML, to a glob and
 * to a shell, and a package with such a name is listed, not changed. A
 * leading `-` or `~` is refused too (an option, a home directory).
 */
export function isFixableNpmName(name: string): boolean {
  if (typeof name !== "string" || name.length === 0 || name.length > 214 || !isValidNpmName(name)) return false;
  const parts = name.startsWith("@") ? name.slice(1).split("/") : [name];
  if (parts.length !== (name.startsWith("@") ? 2 : 1)) return false;
  if (!parts.every((part) => NAME_PART.test(part))) return false;
  return !RESERVED_NAMES.has(name.toLowerCase());
}

const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"] as const;
const MAX_LISTED = 20;

function objectOf(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

/** A relative POSIX directory inside the project: no traversal, no absolute path. */
export function isSafeRelativeDir(dir: string): boolean {
  if (dir === "") return true;
  if (dir.length > 1000 || dir.startsWith("/") || dir.includes("\\") || /^[A-Za-z]:/.test(dir) || dir.includes("\0")) return false;
  return dir.split("/").every((part) => part !== "" && part !== "." && part !== "..");
}

// ---------------------------------------------------------------------------
// Dependency specs: an allow-list
// ---------------------------------------------------------------------------
//
// The package manager decides from a spec what to do: fetch metadata from the
// registry, or start git, download a URL, read a path. Only the first is
// wanted here, so a spec is accepted when it is one of the forms below and
// refused otherwise. Every accepted form is made of characters that neither
// npm (npm-package-arg) nor pnpm reads as a path (`/`, `\`, a leading `.` or
// `~/`), a protocol or a host (`:`), or a git shorthand (`user/repo`,
// `user@host:path`).

const MAX_SPEC_LENGTH = 512;
/** A file name npm takes for a local tarball, whatever else the text looks like. */
const TARBALL_NAME = /\.(?:tgz|tar|tar\.gz)$/i;
const XR = "(?:[xX*]|[0-9]{1,16})";
const IDENT = "[0-9A-Za-z-]+";
/** `1`, `1.2`, `1.2.3`, `1.x`, `v1.2.3`, `1.2.3-rc.1+build` (node-semver, loose). */
const PARTIAL = `[v=]*${XR}(?:\\.${XR}(?:\\.${XR}(?:(?:-${IDENT}|[A-Za-z][0-9A-Za-z-]*)(?:\\.${IDENT})*)?(?:\\+${IDENT}(?:\\.${IDENT})*)?)?)?`;
const COMPARATOR = new RegExp(`^(?:[<>]=?|~>?|\\^)?${PARTIAL}$`);
const HYPHEN_RANGE = new RegExp(`^${PARTIAL}[ \\t]+-[ \\t]+${PARTIAL}$`);
const DIST_TAG = /^[A-Za-z][A-Za-z0-9._-]{0,213}$/;
const CATALOG_SPEC = /^catalog:[A-Za-z0-9._-]{0,100}$/;

/**
 * A SemVer range as node-semver reads it: versions, `^` and `~`,
 * comparators, hyphen ranges, x-ranges, `||`, `*`, and the empty string.
 */
export function isSemverRange(text: string): boolean {
  if (typeof text !== "string" || text.length > MAX_SPEC_LENGTH || !/^[0-9A-Za-z.*+<>=~^| \t-]*$/.test(text)) return false;
  for (const part of text.split("||")) {
    // `>= 1.2.3`: white space may stand between an operator and its version.
    const range = part.replace(/^[ \t]+|[ \t]+$/g, "").replace(/([<>=~^])[ \t]+/g, "$1");
    if (range === "" || HYPHEN_RANGE.test(range)) continue;
    if (!range.split(/[ \t]+/).every((token) => COMPARATOR.test(token))) return false;
  }
  return true;
}

/** A range, or a dist-tag (`latest`, `next`): what the registry answers from the metadata of the package. */
function isRangeOrTag(text: string): boolean {
  return !TARBALL_NAME.test(text) && (isSemverRange(text) || DIST_TAG.test(text));
}

export interface SpecContext {
  /** `$name` (the spec of a direct dependency): a value of `overrides` only. */
  reference?: boolean;
  /** `-` (remove the dependency): a value of pnpm overrides only. */
  removal?: boolean;
}

/** What a refused spec looks like, for the message. */
function refusedKind(text: string): string {
  if (/^(?:git\+|git:|git@|github:|gitlab:|bitbucket:|gist:|sourcehut:|ssh:)/i.test(text)) return "git";
  if (/^https?:/i.test(text)) return "tarball URL";
  if (/^(?:file:|link:|portal:|workspace:)/i.test(text) || /^(?:\.|~[\\/]|[\\/]|[A-Za-z]:[\\/])/.test(text) || TARBALL_NAME.test(text)) return "local path";
  // `user/repo` (GitHub shorthand): a slash without a scope and without a protocol.
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#.*)?$/.test(text)) return "git";
  return "not a registry version, range or tag";
}

/**
 * Undefined for a dependency spec the package manager answers from the
 * registry alone; otherwise what the spec is taken for. Accepted: a SemVer
 * range (`isSemverRange`), a dist-tag, `npm:<name>` and
 * `npm:<name>@<range or tag>`, `workspace:` followed by `*`, `^`, `~` or a
 * range (never a path), `catalog:` and `catalog:<name>`. Everything else is
 * refused: git in any spelling (`git@host:path`, `sourcehut:`, `user/repo`),
 * URLs, paths (`/abs`, `~/x`, `./x`, `a/b/c`), tarball file names, `jsr:`
 * and every other protocol.
 */
export function nonRegistrySpec(spec: string, context: SpecContext = {}): string | undefined {
  if (typeof spec !== "string") return "not a registry version, range or tag";
  if (spec.length > MAX_SPEC_LENGTH) return "not a registry version, range or tag";
  const text = spec.replace(/^[ \t]+|[ \t]+$/g, "");
  if (isRangeOrTag(text)) return undefined;
  if (text.startsWith("npm:")) {
    const rest = text.slice("npm:".length);
    const at = rest.lastIndexOf("@");
    const name = at > 0 ? rest.slice(0, at) : rest;
    if (isFixableNpmName(name) && (at <= 0 || isRangeOrTag(rest.slice(at + 1)))) return undefined;
  } else if (text.startsWith("workspace:")) {
    const rest = text.slice("workspace:".length);
    if (rest === "*" || rest === "^" || rest === "~" || (rest !== "" && !TARBALL_NAME.test(rest) && isSemverRange(rest))) return undefined;
  } else if (CATALOG_SPEC.test(text)) return undefined;
  else if (context.reference && text.startsWith("$") && isFixableNpmName(text.slice(1))) return undefined;
  else if (context.removal && text === "-") return undefined;
  return refusedKind(text);
}

/** `name` or `name@<range or tag>`: what an override or a package extension applies to. */
export function isPackageSelector(text: string): boolean {
  if (typeof text !== "string" || text.length > MAX_SPEC_LENGTH) return false;
  const at = text.indexOf("@", 1);
  if (at < 0) return isFixableNpmName(text);
  const rest = text.slice(at + 1);
  return isFixableNpmName(text.slice(0, at)) && rest !== "" && isRangeOrTag(rest);
}

/** A key of pnpm overrides: a selector, or `parent>child` of two. */
function isPnpmOverrideKey(key: string): boolean {
  if (isPackageSelector(key)) return true;
  // The `>` between parent and child, not the one of a range (`a@>=1>b`): as pnpm finds it.
  const match = /[^ |@]>/.exec(key);
  if (!match) return false;
  const cut = match.index + 1;
  return isPackageSelector(key.slice(0, cut)) && isPackageSelector(key.slice(cut + 1));
}

/** A key of `resolutions`: a pnpm selector, or a Yarn pattern of package names (`parent/child`, `name@range`, `**` for any parents). */
function isResolutionKey(key: string): boolean {
  if (isPnpmOverrideKey(key)) return true;
  if (typeof key !== "string" || key.length > MAX_SPEC_LENGTH) return false;
  const segments = key.split("/");
  const last = segments[segments.length - 1] as string;
  const at = last.indexOf("@", 1);
  if (at > 0) {
    const rest = last.slice(at + 1);
    if (rest === "" || !isRangeOrTag(rest)) return false;
    segments[segments.length - 1] = last.slice(0, at);
  }
  return segments.length <= 10 && segments.every((segment) => /^(?:\*\*?|@?[A-Za-z0-9][A-Za-z0-9._~-]*)$/.test(segment));
}

const SPEC_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;
const UNREADABLE = "not a registry version, range or tag";
const MAX_SPEC_DEPTH = 20;

/** A spec, a name or a selector of a manifest that is refused. */
export interface SpecProblem {
  /** The package name or selector it stands at. */
  name: string;
  /** What it is taken for (`git`, `tarball URL`, `local path`, ...). */
  kind: string;
  /** The member of the document (`dependencies`, `pnpm.overrides`, ...). */
  where: string;
}

class SpecProblems {
  readonly found: SpecProblem[] = [];
  private seen = 0;

  add(name: string, kind: string, where: string): void {
    if (this.found.length < MAX_LISTED) this.found.push({ name: name.slice(0, 200), kind, where });
  }

  /** False when more was looked at than any real manifest holds. */
  step(): boolean {
    this.seen += 1;
    return this.seen <= 200_000;
  }
}

/** `{name: spec}`: every name a package name, every value an accepted spec. */
function checkSpecMap(value: unknown, where: string, problems: SpecProblems, context: SpecContext = {}): void {
  if (value === undefined || value === null) return;
  const record = objectOf(value);
  if (!record) return problems.add(where, "not an object", where);
  for (const [name, spec] of Object.entries(record)) {
    if (!problems.step()) return problems.add(where, "too large", where);
    if (!isFixableNpmName(name)) problems.add(name, "not a package name", where);
    const kind = typeof spec === "string" ? nonRegistrySpec(spec, context) : UNREADABLE;
    if (kind !== undefined) problems.add(name, kind, where);
  }
}

/** npm `overrides`: `{selector: spec | {".": spec, selector: ...}}`. */
function checkNpmOverrides(value: unknown, where: string, problems: SpecProblems, depth = 0): void {
  if (value === undefined || value === null) return;
  const record = objectOf(value);
  if (!record || depth > MAX_SPEC_DEPTH) return problems.add(where, "not an object", where);
  for (const [key, item] of Object.entries(record)) {
    if (!problems.step()) return problems.add(where, "too large", where);
    if (!(key === "." && depth > 0) && !isPackageSelector(key)) problems.add(key, "not a package selector", where);
    if (typeof item === "string") {
      const kind = nonRegistrySpec(item, { reference: true });
      if (kind !== undefined) problems.add(key, kind, where);
    } else if (objectOf(item)) checkNpmOverrides(item, where, problems, depth + 1);
    else problems.add(key, UNREADABLE, where);
  }
}

/** pnpm overrides and `resolutions`: `{selector: spec}`. */
function checkFlatOverrides(value: unknown, where: string, problems: SpecProblems, keyOk: (key: string) => boolean, context: SpecContext): void {
  if (value === undefined || value === null) return;
  const record = objectOf(value);
  if (!record) return problems.add(where, "not an object", where);
  for (const [key, item] of Object.entries(record)) {
    if (!problems.step()) return problems.add(where, "too large", where);
    if (!keyOk(key)) problems.add(key, "not a package selector", where);
    const kind = typeof item === "string" ? nonRegistrySpec(item, context) : UNREADABLE;
    if (kind !== undefined) problems.add(key, kind, where);
  }
}

/** Every string below `value` is an accepted spec (for members whose shape is not known here). */
function checkStringLeaves(value: unknown, name: string, where: string, problems: SpecProblems, depth = 0): void {
  if (!problems.step() || depth > MAX_SPEC_DEPTH) return problems.add(where, "too large", where);
  if (typeof value === "string") {
    const kind = nonRegistrySpec(value);
    if (kind !== undefined) problems.add(name, kind, where);
  } else if (Array.isArray(value)) for (const item of value) checkStringLeaves(item, name, where, problems, depth + 1);
  else for (const [key, item] of Object.entries(objectOf(value) ?? {})) checkStringLeaves(item, key, where, problems, depth + 1);
}

/** pnpm `packageExtensions`: `{selector: {dependencies: {name: spec}, ...}}`. */
function checkPackageExtensions(value: unknown, where: string, problems: SpecProblems): void {
  if (value === undefined || value === null) return;
  const record = objectOf(value);
  if (!record) return problems.add(where, "not an object", where);
  for (const [key, item] of Object.entries(record)) {
    if (!problems.step()) return problems.add(where, "too large", where);
    if (!isPackageSelector(key)) problems.add(key, "not a package selector", where);
    const extension = objectOf(item);
    if (!extension) {
      problems.add(key, "not an object", where);
      continue;
    }
    for (const [member, content] of Object.entries(extension)) {
      if (member === "dependencies" || member === "optionalDependencies" || member === "peerDependencies") checkSpecMap(content, where, problems);
      else checkStringLeaves(content, key, where, problems);
    }
  }
}

/**
 * What a `package.json` or a `pnpm-workspace.yaml` asks for that is not
 * answered from the registry alone: the package manager reads these files,
 * not the lockfile, to decide what to fetch. Every place a spec can stand is
 * read: the dependency sections, `overrides` (npm: nested, `$name` allowed),
 * `resolutions`, `pnpm.overrides`, `pnpm.packageExtensions`; in the
 * workspace file `overrides`, `packageExtensions`, `catalog`, `catalogs`.
 * The keys are checked too: package names, and the selectors of overrides.
 * At most 20 are returned.
 */
export function declaredNonRegistry(document: Record<string, unknown>, kind: "package-json" | "workspace-yaml"): SpecProblem[] {
  const problems = new SpecProblems();
  if (kind === "package-json") {
    for (const section of SPEC_SECTIONS) checkSpecMap(document[section], section, problems);
    checkNpmOverrides(document.overrides, "overrides", problems);
    checkFlatOverrides(document.resolutions, "resolutions", problems, isResolutionKey, {});
    const pnpm = objectOf(document.pnpm);
    checkFlatOverrides(pnpm?.overrides, "pnpm.overrides", problems, isPnpmOverrideKey, { reference: true, removal: true });
    checkPackageExtensions(pnpm?.packageExtensions, "pnpm.packageExtensions", problems);
  } else {
    checkFlatOverrides(document.overrides, "overrides", problems, isPnpmOverrideKey, { reference: true, removal: true });
    checkPackageExtensions(document.packageExtensions, "packageExtensions", problems);
    checkSpecMap(document.catalog, "catalog", problems);
    const catalogs = document.catalogs;
    if (catalogs !== undefined && catalogs !== null) {
      const record = objectOf(catalogs);
      if (!record) problems.add("catalogs", "not an object", "catalogs");
      for (const [name, catalog] of Object.entries(record ?? {})) {
        if (!/^[A-Za-z0-9._-]{1,100}$/.test(name)) problems.add(name, "not a catalog name", "catalogs");
        checkSpecMap(catalog, "catalogs", problems);
      }
    }
  }
  return problems.found;
}

// ---------------------------------------------------------------------------
// Workspace patterns
// ---------------------------------------------------------------------------

/**
 * Why a workspace pattern (`workspaces` of package.json, `packages` of
 * pnpm-workspace.yaml) is refused: it is absolute or has a `..` part, so the
 * package manager would load package.json files from outside the copy.
 * Undefined for a pattern that stays inside. A leading `!` (an exclusion) is
 * not part of the path.
 */
export function workspacePatternProblem(pattern: unknown): string | undefined {
  if (typeof pattern !== "string") return "is not a string";
  if (pattern.length > 1000 || pattern.includes("\0")) return "is not a path pattern";
  const text = pattern.replace(/^!+/, "");
  if (/^(?:[\\/]|~|[A-Za-z]:)/.test(text)) return "is absolute";
  if (text.split(/[\\/]/).some((part) => part === "..")) return "leaves the project";
  return undefined;
}

/**
 * The patterns of a `workspaces` member of package.json: an array, or
 * `{packages: [...]}`. Undefined when the member is neither.
 */
export function workspacePatternsOf(value: unknown): unknown[] | undefined {
  if (Array.isArray(value)) return value;
  const packages = objectOf(value)?.packages;
  return Array.isArray(packages) ? packages : objectOf(value) && packages === undefined ? [] : undefined;
}

/** A workspace directory that can be written as a pattern meaning itself alone: no glob character. */
export function isLiteralWorkspaceDir(dir: string): boolean {
  return isSafeRelativeDir(dir) && dir !== "" && !/[*?[\]{}()!\\]/.test(dir);
}

/** A version as a lockfile records it for a registry package. */
const LOCKED_VERSION = /^[0-9]{1,16}\.[0-9]{1,16}\.[0-9]{1,16}[0-9A-Za-z.+-]{0,100}$/;
const SOURCE_TEXT: Partial<Record<LockSource, string>> = { path: "local path", tarball: "tarball URL", git: "git", other: "not a registry package" };

function note(list: string[], text: string): void {
  if (list.length < MAX_LISTED && !list.includes(text)) list.push(text);
}

// ---------------------------------------------------------------------------
// npm package-lock.json
// ---------------------------------------------------------------------------

export function readNpmLock(content: string): LockInfo {
  const info: LockInfo = { manager: "npm", lockfileVersion: "", entries: [], projectDirs: [""], direct: [], nonRegistry: [] };
  let document: Record<string, unknown> | undefined;
  try {
    document = objectOf(JSON.parse(content));
  } catch {
    document = undefined;
  }
  if (!document) {
    info.unsupported = "package-lock.json is not valid JSON";
    return info;
  }
  const version = document.lockfileVersion;
  info.lockfileVersion = typeof version === "number" ? String(version) : "";
  const packages = objectOf(document.packages);
  if ((version !== 2 && version !== 3) || !packages) {
    info.unsupported = `package-lock.json has lockfileVersion ${info.lockfileVersion || "unknown"}; versions 2 and 3 are supported`;
    return info;
  }
  const workspaceDirs = new Set<string>();
  for (const key of Object.keys(packages)) {
    if (key === "" || key.includes("node_modules/") || key.startsWith("node_modules")) continue;
    if (!isSafeRelativeDir(key)) {
      info.unsupported = "package-lock.json names a workspace directory outside the project";
      return info;
    }
    workspaceDirs.add(key);
  }
  info.projectDirs = ["", ...workspaceDirs];
  const versionAt = (key: string): string | undefined => {
    const entry = objectOf(packages[key]);
    if (!entry || entry.link === true) return undefined;
    return typeof entry.version === "string" ? entry.version : undefined;
  };
  for (const [key, value] of Object.entries(packages)) {
    const entry = objectOf(value);
    if (!entry) continue;
    const marker = key.lastIndexOf("node_modules/");
    for (const section of [...SECTIONS, "peerDependencies"] as const) {
      const deps = objectOf(entry[section]);
      if (!deps) continue;
      for (const [name, spec] of Object.entries(deps)) {
        if (typeof spec !== "string") continue;
        const kind = nonRegistrySpec(spec);
        if (kind) note(info.nonRegistry, `${name} (${kind})`);
        if (marker >= 0 || section === "peerDependencies") continue;
        // A declaration of the project or of a workspace: where npm looks it up.
        let resolved: string | undefined;
        let dir = key;
        for (;;) {
          resolved = versionAt(dir === "" ? `node_modules/${name}` : `${dir}/node_modules/${name}`);
          if (resolved !== undefined || dir === "") break;
          const slash = dir.lastIndexOf("/");
          dir = slash < 0 ? "" : dir.slice(0, slash);
        }
        info.direct.push({
          manifest: key === "" ? "package.json" : `${key}/package.json`,
          section: section as DirectDeclaration["section"],
          name,
          spec,
          ...(resolved !== undefined ? { resolved } : {}),
        });
      }
    }
    if (marker < 0) continue;
    const keyName = key.slice(marker + "node_modules/".length);
    const name = typeof entry.name === "string" ? entry.name : keyName;
    const resolved = typeof entry.resolved === "string" ? entry.resolved : undefined;
    let source: LockSource = "registry";
    if (entry.link === true) {
      source = resolved !== undefined && workspaceDirs.has(resolved) ? "workspace" : "path";
    } else if (entry.inBundle === true) {
      source = "bundled";
    } else if (resolved !== undefined) {
      if (/^(?:git\+|git:|github:|ssh:)/i.test(resolved)) source = "git";
      else if (/^file:/i.test(resolved)) source = "path";
      else if (!/^https?:\/\//i.test(resolved)) source = "tarball";
    }
    if (source === "git" || source === "path" || source === "tarball") note(info.nonRegistry, `${name} (${SOURCE_TEXT[source] ?? "git"})`);
    if (source === "workspace") continue;
    const entryVersion = typeof entry.version === "string" ? entry.version : "";
    info.entries.push({
      key,
      name,
      version: entryVersion,
      ...(resolved !== undefined ? { resolved } : {}),
      ...(typeof entry.integrity === "string" ? { integrity: entry.integrity } : {}),
      source,
    });
  }
  return info;
}

// ---------------------------------------------------------------------------
// pnpm-lock.yaml
// ---------------------------------------------------------------------------

function stripPeers(value: string): string {
  const paren = value.indexOf("(");
  return paren >= 0 ? value.slice(0, paren) : value;
}

/** POSIX `path.join` + normalize for two relative directories; undefined when it leaves the project. */
function joinRelative(base: string, target: string): string | undefined {
  const parts = base === "" || base === "." ? [] : base.split("/");
  for (const part of target.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (parts.length === 0) return undefined;
      parts.pop();
    } else parts.push(part);
  }
  return parts.join("/");
}

export function readPnpmLock(content: string): LockInfo {
  const info: LockInfo = { manager: "pnpm", lockfileVersion: "", entries: [], projectDirs: [""], direct: [], nonRegistry: [] };
  let document: Record<string, unknown> | undefined;
  try {
    const documents = parseAllDocuments(content);
    const list = Array.isArray(documents) ? documents : [documents];
    info.documents = list.length;
    for (const doc of list) {
      if (doc.errors.length > 0) throw doc.errors[0];
      const value = objectOf(doc.toJS({ maxAliasCount: 100 }));
      if (value && ("lockfileVersion" in value || "packages" in value || "importers" in value)) document = value;
    }
  } catch {
    document = undefined;
  }
  if (!document) {
    info.unsupported = "pnpm-lock.yaml could not be parsed";
    return info;
  }
  const version = document.lockfileVersion;
  info.lockfileVersion = typeof version === "string" || typeof version === "number" ? String(version) : "";
  if (info.lockfileVersion !== "9.0") {
    info.unsupported = `pnpm-lock.yaml has lockfileVersion ${info.lockfileVersion.slice(0, 20) || "unknown"}; version 9.0 is supported`;
    return info;
  }
  if (document.patchedDependencies !== undefined) info.patched = true;
  if (document.pnpmfileChecksum !== undefined) info.pnpmfileChecksum = true;
  info.settings = canonical(document.settings ?? null);
  const importers = objectOf(document.importers) ?? {};
  const dirs: string[] = [];
  for (const key of Object.keys(importers)) {
    const dir = key === "." ? "" : key;
    if (!isSafeRelativeDir(dir)) {
      info.unsupported = "pnpm-lock.yaml names a project directory outside the project";
      return info;
    }
    dirs.push(dir);
  }
  info.projectDirs = [...new Set(["", ...dirs])];
  const known = new Set(info.projectDirs);
  for (const [key, value] of Object.entries(importers)) {
    const dir = key === "." ? "" : key;
    const importer = objectOf(value);
    if (!importer) continue;
    for (const section of SECTIONS) {
      const deps = objectOf(importer[section]);
      if (!deps) continue;
      for (const [name, raw] of Object.entries(deps)) {
        const dep = objectOf(raw);
        if (!dep) continue;
        const spec = typeof dep.specifier === "string" ? dep.specifier : "";
        const resolvedRaw = typeof dep.version === "string" ? dep.version : "";
        const kind = nonRegistrySpec(spec);
        if (/^link:/.test(resolvedRaw)) {
          // A workspace package: the link must lead to another project of this lockfile.
          const target = joinRelative(dir, resolvedRaw.slice("link:".length));
          if (target === undefined || !known.has(target)) note(info.nonRegistry, `${name} (local path)`);
          else if (kind) note(info.nonRegistry, `${name} (${kind})`);
          continue;
        }
        if (kind || /^(?:file:|https?:|git)/i.test(resolvedRaw)) note(info.nonRegistry, `${name} (${kind ?? "local path"})`);
        info.direct.push({
          manifest: dir === "" ? "package.json" : `${dir}/package.json`,
          section,
          name,
          spec,
          resolved: stripPeers(resolvedRaw),
        });
      }
    }
  }
  // The overrides and catalogs the lockfile records.
  for (const [selector, spec] of Object.entries(objectOf(document.overrides) ?? {})) {
    const kind = typeof spec === "string" ? nonRegistrySpec(spec, { reference: true, removal: true }) : UNREADABLE;
    if (kind) note(info.nonRegistry, `${selector.slice(0, 80)} (${kind})`);
  }
  for (const catalog of Object.values(objectOf(document.catalogs) ?? {})) {
    for (const [name, raw] of Object.entries(objectOf(catalog) ?? {})) {
      const spec = objectOf(raw)?.specifier;
      const kind = typeof spec === "string" ? nonRegistrySpec(spec) : undefined;
      if (kind) note(info.nonRegistry, `${name.slice(0, 80)} (${kind})`);
    }
  }
  const packages = objectOf(document.packages) ?? {};
  for (const [key, value] of Object.entries(packages)) {
    const entry = objectOf(value) ?? {};
    const at = key.indexOf("@", 1);
    const name = at > 0 ? key.slice(0, at) : key;
    const entryVersion = at > 0 ? stripPeers(key.slice(at + 1)) : "";
    const resolution = objectOf(entry.resolution) ?? {};
    const tarball = typeof resolution.tarball === "string" ? resolution.tarball : undefined;
    let source: LockSource = "registry";
    if (resolution.type === "git" || typeof resolution.repo === "string" || /^(?:git|github:)/i.test(entryVersion) || /^https?:/i.test(entryVersion)) source = /^https?:/i.test(entryVersion) && resolution.type !== "git" ? "tarball" : "git";
    else if (typeof resolution.directory === "string" || /^(?:file:|link:)/i.test(entryVersion)) source = "path";
    else if (tarball !== undefined && !/^https?:\/\//i.test(tarball)) source = "path";
    // What is left must look like a registry entry: `name@version`, and a
    // resolution of an integrity hash with at most a download URL.
    else if (!isFixableNpmName(name) || !LOCKED_VERSION.test(entryVersion) || Object.keys(resolution).some((member) => member !== "integrity" && member !== "tarball")) source = "other";
    if (source !== "registry") note(info.nonRegistry, `${name} (${SOURCE_TEXT[source] ?? "git"})`);
    info.entries.push({
      key,
      name,
      version: entryVersion,
      ...(tarball !== undefined ? { resolved: tarball } : {}),
      ...(typeof resolution.integrity === "string" ? { integrity: resolution.integrity } : {}),
      source,
    });
  }
  // The snapshots: which version each package gets for each of its
  // dependencies. pnpm writes a dependency that registry metadata names by a
  // path here (`file-child: link:../../outside/x`) and nowhere else, so
  // every reference is read: a registry version (with its peer suffix), an
  // alias (`name@version`), or a link to a project of this lockfile.
  const reference = (value: unknown): string | undefined => {
    if (typeof value !== "string") return UNREADABLE;
    const text = stripPeers(value);
    if (LOCKED_VERSION.test(text)) return undefined;
    const at = text.indexOf("@", 1);
    if (at > 0 && isFixableNpmName(text.slice(0, at)) && LOCKED_VERSION.test(text.slice(at + 1))) return undefined;
    if (text.startsWith("link:")) {
      const target = joinRelative("", text.slice("link:".length));
      return target !== undefined && known.has(target) ? undefined : "local path";
    }
    return refusedKind(text);
  };
  let seen = 0;
  for (const [key, value] of Object.entries(objectOf(document.snapshots) ?? {})) {
    const at = key.indexOf("@", 1);
    const name = at > 0 ? key.slice(0, at) : key;
    if (at <= 0 || !isFixableNpmName(name) || !LOCKED_VERSION.test(stripPeers(key.slice(at + 1)))) note(info.nonRegistry, `${key.slice(0, 80)} (${refusedKind(at > 0 ? key.slice(at + 1) : key)})`);
    const snapshot = objectOf(value) ?? {};
    for (const section of ["dependencies", "optionalDependencies"] as const) {
      for (const [dependency, target] of Object.entries(objectOf(snapshot[section]) ?? {})) {
        seen += 1;
        if (seen > 2_000_000) break;
        const kind = isFixableNpmName(dependency) ? reference(target) : "not a package name";
        if (kind !== undefined) note(info.nonRegistry, `${dependency.slice(0, 80)} (${kind})`);
      }
    }
    // Names only: the peers a package passes on.
    const peers = snapshot.transitivePeerDependencies;
    if (Array.isArray(peers)) for (const peer of peers) if (typeof peer !== "string" || !isFixableNpmName(peer)) note(info.nonRegistry, `${String(peer).slice(0, 80)} (not a package name)`);
  }
  return info;
}

export function readLock(manager: FixManager, content: string): LockInfo {
  return manager === "npm" ? readNpmLock(content) : readPnpmLock(content);
}

// ---------------------------------------------------------------------------
// Declared ranges
// ---------------------------------------------------------------------------

function numbersOf(version: string): [number, number, number] | undefined {
  const match = /^(\d{1,9})\.(\d{1,9})\.(\d{1,9})/.exec(version);
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : undefined;
}

function compareNumbers(a: readonly number[], b: readonly number[]): number {
  for (let index = 0; index < 3; index += 1) {
    const diff = (a[index] ?? 0) - (b[index] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * The spec a manifest gets so that it admits the release `target`: the spec
 * itself when it already does or when its form is not one of the three this
 * reads (an exact version, `^x.y.z`, `~x.y.z`); otherwise the same operator
 * with the target. Pre-release versions on either side are not reasoned
 * about: the spec is left alone.
 */
export function specAdmitting(spec: string, target: string): string {
  const match = /^(=|v|\^|~)?(\d{1,9}\.\d{1,9}\.\d{1,9})$/.exec(spec.trim());
  const wanted = numbersOf(target);
  if (!match || !wanted || !/^\d{1,9}\.\d{1,9}\.\d{1,9}$/.test(target)) return spec;
  const operator = match[1] ?? "";
  const base = numbersOf(match[2] as string) as [number, number, number];
  if (compareNumbers(wanted, base) < 0) return spec;
  let admits: boolean;
  if (operator === "^") {
    admits = base[0] > 0 ? wanted[0] === base[0] : base[1] > 0 ? wanted[0] === 0 && wanted[1] === base[1] : compareNumbers(wanted, base) === 0;
  } else if (operator === "~") {
    admits = wanted[0] === base[0] && wanted[1] === base[1];
  } else {
    admits = compareNumbers(wanted, base) === 0;
  }
  return admits ? spec : `${operator}${target}`;
}

// ---------------------------------------------------------------------------
// Editing package.json as text
// ---------------------------------------------------------------------------

interface JsonMember {
  key: string;
  keyStart: number;
  valueStart: number;
  valueEnd: number;
}

interface JsonObjectSpan {
  open: number;
  close: number;
  members: JsonMember[];
}

class JsonScanError extends Error {}

const MAX_JSON_DEPTH = 200;

function skipSpace(text: string, index: number): number {
  let at = index;
  while (at < text.length && (text[at] === " " || text[at] === "\n" || text[at] === "\r" || text[at] === "\t")) at += 1;
  return at;
}

function scanString(text: string, index: number): number {
  let at = index + 1;
  while (at < text.length) {
    const char = text[at];
    if (char === "\\") at += 2;
    else if (char === '"') return at + 1;
    else at += 1;
  }
  throw new JsonScanError("unterminated string");
}

function scanValue(text: string, index: number, depth: number): number {
  if (depth > MAX_JSON_DEPTH) throw new JsonScanError("too deep");
  const char = text[index];
  if (char === '"') return scanString(text, index);
  if (char === "{") return scanObject(text, index, depth + 1).close + 1;
  if (char === "[") {
    let at = skipSpace(text, index + 1);
    if (text[at] === "]") return at + 1;
    for (;;) {
      at = skipSpace(text, scanValue(text, at, depth + 1));
      if (text[at] === ",") at = skipSpace(text, at + 1);
      else if (text[at] === "]") return at + 1;
      else throw new JsonScanError("bad array");
    }
  }
  let at = index;
  while (at < text.length && /[-+0-9.eEa-z]/.test(text[at] as string)) at += 1;
  if (at === index) throw new JsonScanError("bad value");
  return at;
}

function scanObject(text: string, index: number, depth: number): JsonObjectSpan {
  if (text[index] !== "{") throw new JsonScanError("not an object");
  const members: JsonMember[] = [];
  let at = skipSpace(text, index + 1);
  if (text[at] === "}") return { open: index, close: at, members };
  for (;;) {
    if (text[at] !== '"') throw new JsonScanError("bad key");
    const keyStart = at;
    const keyEnd = scanString(text, at);
    at = skipSpace(text, keyEnd);
    if (text[at] !== ":") throw new JsonScanError("missing colon");
    const valueStart = skipSpace(text, at + 1);
    const valueEnd = scanValue(text, valueStart, depth);
    members.push({ key: JSON.parse(text.slice(keyStart, keyEnd)) as string, keyStart, valueStart, valueEnd });
    at = skipSpace(text, valueEnd);
    if (text[at] === ",") at = skipSpace(text, at + 1);
    else if (text[at] === "}") return { open: index, close: at, members };
    else throw new JsonScanError("bad object");
  }
}

function objectAt(text: string, path: readonly string[]): JsonObjectSpan | undefined {
  let span = scanObject(text, skipSpace(text, text.charCodeAt(0) === 0xfeff ? 1 : 0), 0);
  for (const key of path) {
    const member = span.members.filter((item) => item.key === key).pop();
    if (!member || text[member.valueStart] !== "{") return undefined;
    span = scanObject(text, member.valueStart, 0);
  }
  return span;
}

function indentBefore(text: string, index: number): string {
  const lineStart = text.lastIndexOf("\n", index - 1) + 1;
  const indent = text.slice(lineStart, index);
  return /^[ \t]*$/.test(indent) ? indent : "";
}

/** One edit of a package.json: a string member set at a path of object keys. */
export interface ManifestEdit {
  /** Keys of the objects that hold the member (`["dependencies"]`, `["pnpm", "overrides"]`). */
  path: string[];
  key: string;
  value: string;
}

function setMember(text: string, edit: ManifestEdit): string {
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  // The deepest object of the path that exists.
  let depth = edit.path.length;
  let span: JsonObjectSpan | undefined;
  for (; depth >= 0; depth -= 1) {
    span = objectAt(text, edit.path.slice(0, depth));
    if (span) break;
  }
  if (!span) throw new JsonScanError("no object to edit");
  // A member on the path that is there and is not an object (`"overrides": "x"`,
  // `"dependencies": []`): adding the object next to it would write the key twice.
  if (depth < edit.path.length && span.members.some((item) => item.key === edit.path[depth])) {
    throw new JsonScanError("a member of the path is not an object");
  }
  if (depth === edit.path.length) {
    const existing = span.members.filter((item) => item.key === edit.key).pop();
    if (existing) {
      if (text[existing.valueStart] !== '"') throw new JsonScanError("member is not a string");
      return text.slice(0, existing.valueStart) + JSON.stringify(edit.value) + text.slice(existing.valueEnd);
    }
  }
  // Indentation of the members of `span`, and one step of it.
  const last = span.members[span.members.length - 1];
  const closeIndent = indentBefore(text, span.close);
  const rootSpan = objectAt(text, []) as JsonObjectSpan;
  const rootFirst = rootSpan.members[0];
  const step = (rootFirst ? indentBefore(text, rootFirst.keyStart) : "") || "  ";
  const memberIndent = last ? indentBefore(text, last.keyStart) || `${closeIndent}${step}` : `${closeIndent}${step}`;
  // The member to add: the key itself, or the missing objects of the path around it.
  const missing = edit.path.slice(depth);
  let body = `${JSON.stringify(edit.key)}: ${JSON.stringify(edit.value)}`;
  for (let index = missing.length - 1; index >= 0; index -= 1) {
    const inner = `${memberIndent}${step.repeat(index + 1)}`;
    const outer = `${memberIndent}${step.repeat(index)}`;
    body = `${JSON.stringify(missing[index])}: {${eol}${inner}${body}${eol}${outer}}`;
  }
  if (last) {
    return `${text.slice(0, last.valueEnd)},${eol}${memberIndent}${body}${text.slice(last.valueEnd)}`;
  }
  return `${text.slice(0, span.open + 1)}${eol}${memberIndent}${body}${eol}${closeIndent}${text.slice(span.close)}`;
}

function applyToObject(target: Record<string, unknown>, edit: ManifestEdit): void {
  let holder = target;
  for (const key of edit.path) {
    const next = objectOf(holder[key]);
    if (next) holder = next;
    else {
      const created: Record<string, unknown> = {};
      holder[key] = created;
      holder = created;
    }
  }
  holder[edit.key] = edit.value;
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const record = objectOf(value);
  if (!record) return JSON.stringify(value) ?? "null";
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`)
    .join(",")}}`;
}

/**
 * `text` (a package.json) with the edits applied and everything else left
 * byte for byte as it is. The result is parsed and compared with the same
 * edits made on the parsed document: undefined when they do not agree (a
 * manifest with duplicate keys, a member that is not a string, text that is
 * not JSON) and when a member on the path of an edit is not an object, so a
 * wrong edit is never written.
 */
export function editManifestText(text: string, edits: readonly ManifestEdit[]): string | undefined {
  let result = text;
  try {
    const expected = objectOf(JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text));
    if (!expected) return undefined;
    for (const edit of edits) {
      result = setMember(result, edit);
      applyToObject(expected, edit);
    }
    const actual: unknown = JSON.parse(result.charCodeAt(0) === 0xfeff ? result.slice(1) : result);
    return canonical(actual) === canonical(expected) ? result : undefined;
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// The project entries of a package-lock.json
// ---------------------------------------------------------------------------

/**
 * Members of a project entry of package-lock.json (`packages[""]` and the
 * entries of the workspace directories) that npm writes from members of
 * package.json which the copy does not have: `hasInstallScript` from
 * `scripts`, the others from the member of the same name.
 */
export const KEPT_ENTRY_MEMBERS = ["hasInstallScript", "license", "bin", "engines", "os", "cpu", "libc", "funding", "acceptDependencies", "deprecated"] as const;

/** The keys of `packages` that are the project and its workspaces: no `node_modules` in them. */
function projectEntryKeys(packages: Record<string, unknown>): string[] {
  return Object.keys(packages).filter((key) => !key.includes("node_modules"));
}

/**
 * npm computes the entry of the project and of each workspace
 * (`packages[""]`, `packages["packages/a"]`) from their package.json, and the
 * copy it runs on has only the members resolution reads: no `scripts`, no
 * `license`, `bin`, `engines`, `os`, `cpu`, `funding`. `changed` (the
 * lockfile npm wrote) with those members of `KEPT_ENTRY_MEMBERS` put back,
 * each as the text `original` has for it and after the member that stood
 * before it there, into every project entry that both lockfiles have. A
 * member npm did write is left as npm wrote it. `changed` itself when there
 * is nothing to put back or the text cannot be edited safely (the result is
 * parsed and compared with the same change made on the parsed document).
 */
export function keepProjectEntryMembers(original: string, changed: string): string {
  try {
    const beforePackages = objectOf(objectOf(JSON.parse(original))?.packages);
    const parsed = objectOf(JSON.parse(changed));
    const afterPackages = objectOf(parsed?.packages);
    if (!beforePackages || !parsed || !afterPackages) return changed;
    const eol = changed.includes("\r\n") ? "\r\n" : "\n";
    let result = changed;
    let touched = false;
    for (const entryKey of projectEntryKeys(beforePackages)) {
      const before = objectOf(beforePackages[entryKey]);
      const after = objectOf(afterPackages[entryKey]);
      if (!before || !after) continue;
      const source = objectAt(original, ["packages", entryKey]);
      if (!source) continue;
      for (const member of Object.keys(before)) {
        if (!(KEPT_ENTRY_MEMBERS as readonly string[]).includes(member) || member in after) continue;
        const from = source.members.filter((item) => item.key === member).pop();
        const span = objectAt(result, ["packages", entryKey]);
        const first = span?.members[0];
        if (!from || !span || !first) return changed;
        // After the last member that stood before it in the original entry.
        const earlier = new Set<string>();
        for (const key of Object.keys(before)) {
          if (key === member) break;
          earlier.add(key);
        }
        let anchor: JsonMember | undefined;
        for (const item of span.members) if (earlier.has(item.key)) anchor = item;
        const indent = indentBefore(result, first.keyStart);
        const text = `${JSON.stringify(member)}: ${original.slice(from.valueStart, from.valueEnd)}`;
        result = anchor
          ? `${result.slice(0, anchor.valueEnd)},${eol}${indent}${text}${result.slice(anchor.valueEnd)}`
          : `${result.slice(0, first.keyStart)}${text},${eol}${indent}${result.slice(first.keyStart)}`;
        after[member] = before[member];
        touched = true;
      }
    }
    if (!touched) return changed;
    return canonical(JSON.parse(result)) === canonical(parsed) ? result : changed;
  } catch {
    return changed;
  }
}

/**
 * The copy npm runs on names its workspaces as the directories of the
 * lockfile, not with the patterns of the project, and npm records the
 * `workspaces` member of package.json in the root entry (`packages[""]`).
 * `changed` (the lockfile npm wrote) with that member as `original` has it;
 * `changed` itself when the two agree, when `original` has none, or when the
 * text cannot be edited safely.
 */
export function keepRootWorkspaces(original: string, changed: string): string {
  try {
    const before = objectOf(objectOf(objectOf(JSON.parse(original))?.packages)?.[""]);
    const parsed = objectOf(JSON.parse(changed));
    const after = objectOf(objectOf(parsed?.packages)?.[""]);
    if (!before || !parsed || !after || before.workspaces === undefined || after.workspaces === undefined) return changed;
    if (canonical(before.workspaces) === canonical(after.workspaces)) return changed;
    const source = objectAt(original, ["packages", ""])?.members.filter((item) => item.key === "workspaces").pop();
    const target = objectAt(changed, ["packages", ""])?.members.filter((item) => item.key === "workspaces").pop();
    if (!source || !target) return changed;
    const result = `${changed.slice(0, target.valueStart)}${original.slice(source.valueStart, source.valueEnd)}${changed.slice(target.valueEnd)}`;
    after.workspaces = before.workspaces;
    return canonical(JSON.parse(result)) === canonical(parsed) ? result : changed;
  } catch {
    return changed;
  }
}

// ---------------------------------------------------------------------------
// Editing pnpm-workspace.yaml as text
// ---------------------------------------------------------------------------

/** An override to add to `overrides` of pnpm-workspace.yaml. */
export interface WorkspaceOverride {
  selector: string;
  version: string;
}

function yamlKey(text: string): string {
  return `'${text.replace(/'/g, "''")}'`;
}

function yamlVersion(text: string): string {
  // `1.2.3` is a string for YAML (two dots); anything else is quoted.
  return /^[0-9]+\.[0-9]+\.[0-9]+$/.test(text) ? text : yamlKey(text);
}

/**
 * `text` (a pnpm-workspace.yaml, or undefined when the project has none)
 * with the overrides added and every other byte left as it is: line
 * endings, spacing, quoting, comments, folded strings and the way numbers
 * are written all stay. The lines are added after the last entry of a
 * block-style `overrides` mapping, or as a new `overrides` block at the end
 * of a document whose top level is a block mapping (or empty).
 *
 * Undefined when that minimal edit cannot be made: the file is not one YAML
 * document without errors, its top level is not a block mapping, `overrides`
 * has no value, is an alias, carries an anchor or a tag, is written in flow
 * style (`{...}`), is indented with something else than spaces, or already
 * has one of the selectors. The result is parsed and compared with the same
 * change made on the parsed document, so a wrong edit is never returned.
 */
export function editWorkspaceOverrides(text: string | undefined, overrides: readonly WorkspaceOverride[]): string | undefined {
  if (overrides.length === 0) return text;
  const line = (indent: string, item: WorkspaceOverride): string => `${indent}${yamlKey(item.selector)}: ${yamlVersion(item.version)}`;
  try {
    if (text === undefined) return `overrides:\n${overrides.map((item) => line("  ", item)).join("\n")}\n`;
    const documents = parseAllDocuments(text);
    if (!Array.isArray(documents) || documents.length > 1) return undefined;
    const document = documents[0];
    if (document && (document.errors.length > 0 || document.warnings.length > 0)) return undefined;
    const before: unknown = document ? document.toJS({ maxAliasCount: 100 }) : null;
    const expected = before === null || before === undefined ? {} : objectOf(JSON.parse(JSON.stringify(before)));
    if (!expected) return undefined;
    const eol = text.includes("\r\n") ? "\r\n" : "\n";
    const lineStartOf = (offset: number): number => Math.max(text.lastIndexOf("\n", offset - 1), text.lastIndexOf("\r", offset - 1)) + 1;
    const indentAt = (offset: number): string | undefined => {
      const indent = text.slice(lineStartOf(offset), offset);
      return /^ *$/.test(indent) ? indent : undefined;
    };
    let result: string;
    const contents = document?.contents ?? null;
    const empty = contents === null || (isScalar(contents) && contents.value === null && contents.range !== undefined && contents.range !== null && text.slice(contents.range[0], contents.range[1]).trim() === "");
    if (empty) {
      if (text.includes("---") || text.includes("...")) return undefined;
      const lead = text === "" || /[\r\n]$/.test(text) ? "" : eol;
      result = `${text}${lead}overrides:${eol}${overrides.map((item) => line("  ", item)).join(eol)}${eol}`;
    } else {
      if (!isMap(contents) || contents.flow === true || contents.anchor !== undefined || contents.tag !== undefined) return undefined;
      const firstPair = contents.items[0];
      const firstKey = firstPair && isScalar(firstPair.key) ? firstPair.key : undefined;
      if (!firstKey?.range || indentAt(firstKey.range[0]) !== "") return undefined;
      const pairs = contents.items.filter((pair) => isScalar(pair.key) && pair.key.value === "overrides");
      if (pairs.length > 1) return undefined;
      const pair = pairs[0];
      if (!pair) {
        // A new block at the end of the document.
        if (/^(?:---|\.\.\.)/m.test(text)) return undefined;
        const lead = /[\r\n]$/.test(text) ? "" : eol;
        result = `${text}${lead}overrides:${eol}${overrides.map((item) => line("  ", item)).join(eol)}${eol}`;
      } else {
        const value = pair.value;
        if (!isMap(value) || value.flow === true || value.anchor !== undefined || value.tag !== undefined || value.items.length === 0) return undefined;
        const key = pair.key;
        if (!isScalar(key) || key.anchor !== undefined || key.tag !== undefined) return undefined;
        const firstItem = value.items[0];
        const lastItem = value.items[value.items.length - 1];
        const firstItemKey = firstItem && isScalar(firstItem.key) ? firstItem.key : undefined;
        const lastValue = lastItem && isNode(lastItem.value) ? lastItem.value : undefined;
        if (!firstItemKey?.range || !lastValue?.range) return undefined;
        const indent = indentAt(firstItemKey.range[0]);
        if (indent === undefined || indent === "") return undefined;
        // The end of the line the last entry ends on. A block scalar ends
        // after the empty lines that follow it: the lines go before those.
        const end = text.slice(0, lastValue.range[1]).replace(/[ \t\r\n]+$/, "").length;
        const rest = text.slice(end);
        const lineEnd = /\r\n|[\r\n]/.exec(rest);
        const added = overrides.map((item) => line(indent, item));
        if (!lineEnd) result = `${text}${eol}${added.join(eol)}${eol}`;
        else {
          const at = end + lineEnd.index + lineEnd[0].length;
          result = `${text.slice(0, at)}${added.map((item) => `${item}${eol}`).join("")}${text.slice(at)}`;
        }
      }
    }
    const holder = objectOf(expected.overrides) ?? {};
    if (expected.overrides !== undefined && expected.overrides !== null && !objectOf(expected.overrides)) return undefined;
    for (const item of overrides) {
      if (Object.hasOwn(holder, item.selector)) return undefined;
      holder[item.selector] = item.version;
    }
    expected.overrides = holder;
    const after = parseAllDocuments(result);
    if (!Array.isArray(after) || after.length !== 1 || !after[0] || after[0].errors.length > 0 || after[0].warnings.length > 0) return undefined;
    const actual: unknown = after[0].toJS({ maxAliasCount: 100 });
    return canonical(JSON.parse(JSON.stringify(actual))) === canonical(expected) ? result : undefined;
  } catch {
    return undefined;
  }
}
