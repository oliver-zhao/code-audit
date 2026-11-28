/**
 * JavaScript lockfiles: npm `package-lock.json` (v1-v3), `pnpm-lock.yaml`
 * (v5-v9, including the two-document files of pnpm 11) and `yarn.lock`
 * (classic v1 and berry v2+).
 *
 * Every parser decides, from the lockfile and the project's own manifest(s):
 *
 * - `direct`: declared by the root manifest or a workspace manifest
 *   (dependencies, devDependencies, optionalDependencies, peerDependencies);
 *   everything else is transitive;
 * - `scope`: runtime / dev / optional where the format records it (npm
 *   flags, pnpm `dev`/`optional`, yarn by walking the dependency graph from
 *   the manifest's runtime and dev dependencies), else unknown.
 *
 * Workspace packages and links (the project's own sources) are not
 * dependencies and are left out. An alias (`"sw": "npm:string-width@4"`)
 * is reported under the real package name.
 */
import path from "node:path";
import { parseAllDocuments } from "yaml";
import type { DependencyScope, ParsedDependencies, ScaPackage } from "./sca.js";

/** A JSON-ish object, or undefined. */
function objectOf(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** Offsets of line starts, for line numbers by binary search. */
export class LineIndex {
  private readonly starts: number[] = [0];
  constructor(content: string) {
    for (let i = 0; i < content.length; i += 1) {
      if (content.charCodeAt(i) === 10) this.starts.push(i + 1);
    }
  }
  lineOf(offset: number): number {
    if (offset < 0) return 1;
    let lo = 0;
    let hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((this.starts[mid] as number) <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }
}

/**
 * Merge the scope of two copies of one name@version: `dev` only when every
 * copy is dev, `optional` only when every copy is optional, `unknown` when a
 * copy's scope is unknown and none is runtime; otherwise runtime.
 */
export function mergeScope(a: DependencyScope | undefined, b: DependencyScope | undefined): DependencyScope | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  if (a === b) return a;
  if (a === "runtime" || b === "runtime") return "runtime";
  if (a === "unknown" || b === "unknown") return "unknown";
  return "runtime";
}

/** One entry per name@version of one file, with merged scope and direct flag. */
export function mergeDuplicates(packages: readonly ScaPackage[]): ScaPackage[] {
  const index = new Map<string, number>();
  const result: ScaPackage[] = [];
  for (const pkg of packages) {
    const key = `${pkg.file}\u0000${pkg.ecosystem}\u0000${pkg.name}\u0000${pkg.version}`;
    const at = index.get(key);
    if (at === undefined) {
      index.set(key, result.length);
      result.push(pkg);
      continue;
    }
    const kept = result[at] as ScaPackage;
    const scope = mergeScope(kept.scope, pkg.scope);
    const merged: ScaPackage = {
      ...kept,
      direct: kept.direct || pkg.direct,
      ...(kept.license === undefined && pkg.license !== undefined ? { license: pkg.license } : {}),
    };
    if (scope !== undefined) {
      merged.scope = scope;
      if (scope === "dev") merged.dev = true;
      else delete merged.dev;
    }
    result[at] = merged;
  }
  return result;
}

function withScope(pkg: Omit<ScaPackage, "scope" | "dev">, scope: DependencyScope | undefined): ScaPackage {
  return {
    ...pkg,
    ...(scope !== undefined ? { scope } : {}),
    ...(scope === "dev" ? { dev: true } : {}),
  };
}

const NPM_NAME = /^(?:@[A-Za-z0-9._~-]+\/)?[A-Za-z0-9._~-]+$/;

/** A version string usable as one: no spaces, quotes or markup, bounded. */
export function isSaneVersion(version: string): boolean {
  return /^[^\s"'<>\\`]{1,128}$/.test(version);
}

/** A package name usable in a purl and a path: no traversal, no stray slashes. */
export function isValidNpmName(name: string): boolean {
  return NPM_NAME.test(name) && !name.split("/").some((part) => part === "." || part === "..");
}

const MANIFEST_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;

/** Direct dependencies declared by a manifest (package.json or a lock entry of it). */
export interface DirectDeclarations {
  /** name -> scope it is declared with (runtime beats optional beats dev). */
  names: Map<string, DependencyScope>;
}

export function addManifestDeclarations(target: DirectDeclarations, manifest: unknown): void {
  const record = objectOf(manifest);
  if (!record) return;
  for (const section of MANIFEST_SECTIONS) {
    const deps = objectOf(record[section]);
    if (!deps) continue;
    const scope: DependencyScope =
      section === "devDependencies" ? "dev" : section === "optionalDependencies" ? "optional" : "runtime";
    for (const name of Object.keys(deps)) {
      const previous = target.names.get(name);
      target.names.set(name, previous === undefined ? scope : mergeScope(previous, scope) ?? scope);
    }
  }
}

// ---------------------------------------------------------------------------
// npm package-lock.json
// ---------------------------------------------------------------------------

function npmLockScope(entry: Record<string, unknown>): DependencyScope {
  if (entry.dev === true) return "dev";
  if (entry.optional === true || entry.devOptional === true) return "optional";
  return "runtime";
}

/** The `license` of a lock entry or package.json: a string or the legacy `{ type }` object. */
export function lockfileLicense(value: unknown): string | undefined {
  if (typeof value === "string") return value.trim() ? value.slice(0, 1024) : undefined;
  const type = objectOf(value)?.type;
  if (typeof type === "string" && type.trim()) return type.slice(0, 1024);
  return undefined;
}

/** `npm:<name>@<version>` (an alias) -> the real name and version. */
function npmAlias(value: string): { name: string; version: string } | undefined {
  if (!value.startsWith("npm:")) return undefined;
  const spec = value.slice(4);
  const at = spec.lastIndexOf("@");
  if (at <= 0) return undefined;
  return { name: spec.slice(0, at), version: spec.slice(at + 1) };
}

export function parsePackageLock(content: string, file: string): ParsedDependencies {
  const warnings: string[] = [];
  let document: Record<string, unknown>;
  try {
    document = JSON.parse(content) as Record<string, unknown>;
  } catch (error) {
    return {
      packages: [],
      warnings: [
        `package-lock.json parse failed (${file}): ${error instanceof Error ? error.message : String(error)}`,
      ],
    };
  }
  const lines = new LineIndex(content);
  const packages: ScaPackage[] = [];
  const section = objectOf(document.packages);
  let skippedNames = 0;
  if (section) {
    // The root project and the workspace folders declare the direct
    // dependencies; the folders themselves are the project, not packages.
    const declared: DirectDeclarations = { names: new Map() };
    const workspaceDirs = new Set<string>();
    const hasRoot = objectOf(section[""]) !== undefined;
    for (const [key, value] of Object.entries(section)) {
      if (key === "") addManifestDeclarations(declared, value);
      else if (!key.includes("node_modules/")) {
        workspaceDirs.add(key);
        addManifestDeclarations(declared, value);
      }
    }
    let searchFrom = 0;
    for (const [key, value] of Object.entries(section)) {
      const entry = objectOf(value);
      if (!key || !entry) continue;
      const marker = key.lastIndexOf("node_modules/");
      // Workspace folder, or a link to one: the project's own source.
      if (marker < 0 || entry.link === true) continue;
      const keyName = key.slice(marker + "node_modules/".length);
      const parent = key.slice(0, marker).replace(/\/$/, "");
      const realName = typeof entry.name === "string" && isValidNpmName(entry.name) ? entry.name : keyName;
      if (!isValidNpmName(keyName) || key.split("/").some((part) => part === "..")) {
        skippedNames += 1;
        continue;
      }
      const version = entry.version;
      if (typeof version !== "string" || !version) continue;
      // Directly below the root or a workspace folder, and declared there.
      const topLevel = parent === "" || workspaceDirs.has(parent);
      const direct = hasRoot ? topLevel && declared.names.has(keyName) : parent === "";
      const quoted = `"${key}"`;
      let offset = content.indexOf(quoted, searchFrom);
      if (offset < 0) offset = content.indexOf(quoted);
      else searchFrom = offset + quoted.length;
      const license = lockfileLicense(entry.license);
      packages.push(
        withScope(
          {
            name: realName,
            version,
            ecosystem: "npm",
            file,
            line: lines.lineOf(offset),
            manager: "npm",
            direct,
            installPath: key,
            ...(license ? { license } : {}),
          },
          npmLockScope(entry),
        ),
      );
    }
  }

  const legacy = objectOf(document.dependencies);
  if (packages.length === 0 && legacy) {
    const walk = (deps: Record<string, unknown>, direct: boolean, depth: number): void => {
      if (depth > 200) return;
      for (const [name, value] of Object.entries(deps)) {
        const entry = objectOf(value);
        if (!entry) continue;
        if (typeof entry.version === "string" && isValidNpmName(name)) {
          const alias = npmAlias(entry.version);
          if (!(entry.version.startsWith("file:") || entry.version.startsWith("link:"))) {
            packages.push(
              withScope(
                {
                  name: alias && isValidNpmName(alias.name) ? alias.name : name,
                  version: alias ? alias.version : entry.version,
                  ecosystem: "npm",
                  file,
                  line: lines.lineOf(content.indexOf(`"${name}"`)),
                  manager: "npm",
                  direct,
                },
                npmLockScope(entry),
              ),
            );
          }
        }
        const nested = objectOf(entry.dependencies);
        if (nested) walk(nested, false, depth + 1);
      }
    };
    walk(legacy, true, 0);
  }
  if (skippedNames > 0) {
    warnings.push(`${file}: ${skippedNames} entries with an invalid package path were skipped`);
  }
  if (packages.length === 0) {
    warnings.push(`${file}: no parseable package-lock dependencies found`);
  }
  return { packages: mergeDuplicates(packages), warnings };
}

// ---------------------------------------------------------------------------
// pnpm-lock.yaml
// ---------------------------------------------------------------------------

/** A pnpm version string without its peer suffix: `1.2.3(react@18)` / `1.2.3_react@18`. */
function pnpmVersion(value: string): string {
  let version = value;
  const paren = version.indexOf("(");
  if (paren >= 0) version = version.slice(0, paren);
  const underscore = version.indexOf("_");
  if (underscore > 0) version = version.slice(0, underscore);
  return version;
}

function baseKey(key: string): string {
  const peer = key.indexOf("(");
  return peer >= 0 ? key.slice(0, peer) : key;
}

/**
 * The package key an importer or snapshot value points to: `1.2.3(peer)` is
 * `<name>@1.2.3(peer)`; `real@1.2.3(peer)` is an npm: alias of `real`; a
 * `/name@1.2.3` path is that key; links and workspaces are no package.
 */
function pnpmTarget(name: string, value: string): string | undefined {
  if (/^(?:link|workspace|file|portal):/.test(value)) return undefined;
  if (value.startsWith("/")) return value.slice(1);
  if (/^[0-9]/.test(value)) return `${name}@${value}`;
  return baseKey(value).indexOf("@", 1) > 0 ? value : undefined;
}

export function parsePnpmLock(content: string, file: string): ParsedDependencies {
  const warnings: string[] = [];
  let document: Record<string, unknown> | undefined;
  try {
    // pnpm 11 writes a leading environment document: take the lockfile one.
    const documents = parseAllDocuments(content);
    const list = Array.isArray(documents) ? documents : [documents];
    for (const doc of list) {
      if (doc.errors.length > 0) throw doc.errors[0];
      const value = objectOf(doc.toJS({ maxAliasCount: 100 }));
      if (value && ("lockfileVersion" in value || "packages" in value || "importers" in value)) document = value;
    }
  } catch (error) {
    return {
      packages: [],
      warnings: [
        `pnpm-lock.yaml parse failed (${file}): ${error instanceof Error ? error.message : String(error)}`,
      ],
    };
  }
  if (!document) {
    return { packages: [], warnings: [`${file}: no parseable pnpm dependencies found`] };
  }
  // Direct dependencies: every importer (workspace project); a lockfile
  // without importers (pnpm 5 single project) has them at the top level.
  const directs = new Map<string, { versions: Set<string>; scope: DependencyScope }>();
  // Graph walk starts: `name@version` keys (peer suffix kept) per scope.
  const runtimeStarts: string[] = [];
  const devStarts: string[] = [];
  const addImporter = (importer: Record<string, unknown>): void => {
    for (const section of ["dependencies", "devDependencies", "optionalDependencies"] as const) {
      const deps = objectOf(importer[section]);
      if (!deps) continue;
      const scope: DependencyScope = section === "devDependencies" ? "dev" : section === "optionalDependencies" ? "optional" : "runtime";
      for (const [declaredName, raw] of Object.entries(deps)) {
        const value = typeof raw === "string" ? raw : objectOf(raw)?.version;
        if (typeof value !== "string") continue;
        const target = pnpmTarget(declaredName, value);
        if (!target) continue;
        // An alias (`debug: obug@1.0.2`) is the aliased package.
        const base = baseKey(target);
        const at = base.lastIndexOf("@");
        if (at <= 0) continue;
        const name = base.slice(0, at);
        const version = pnpmVersion(base.slice(at + 1));
        const known = directs.get(name);
        (scope === "dev" ? devStarts : runtimeStarts).push(target);
        if (known) {
          known.versions.add(version);
          known.scope = mergeScope(known.scope, scope) ?? scope;
        } else {
          directs.set(name, { versions: new Set([version]), scope });
        }
      }
    }
  };
  const importers = objectOf(document.importers);
  if (importers) for (const value of Object.values(importers)) addImporter(objectOf(value) ?? {});
  else addImporter(document);

  // Scope of transitive packages: walk `dependencies` / `optionalDependencies`
  // of the snapshots (v9) or packages (v5-v8) from the importers.
  const edges = new Map<string, string[]>();
  for (const sectionName of ["packages", "snapshots"]) {
    const section = objectOf(document[sectionName]);
    if (!section) continue;
    for (const [rawKey, rawValue] of Object.entries(section)) {
      const entry = objectOf(rawValue);
      if (!entry) continue;
      const key = rawKey.startsWith("/") ? rawKey.slice(1) : rawKey;
      const list = edges.get(key) ?? [];
      for (const field of ["dependencies", "optionalDependencies"]) {
        for (const [dep, version] of Object.entries(objectOf(entry[field]) ?? {})) {
          if (typeof version !== "string") continue;
          const target = pnpmTarget(dep, version);
          if (target) list.push(target);
        }
      }
      edges.set(key, list);
    }
  }
  // An edge whose target is not in the lockfile makes the runtime walk
  // uncertain: then nothing is concluded to be dev-only from it.
  let runtimeMissed = false;
  const walk = (starts: readonly string[], runtime: boolean): Set<string> => {
    const reached = new Set<string>();
    const queue = [...starts];
    while (queue.length > 0 && reached.size < 500_000) {
      const key = queue.pop() as string;
      if (reached.has(key)) continue;
      reached.add(key);
      const next = edges.get(key);
      if (next === undefined) {
        if (runtime) runtimeMissed = true;
        continue;
      }
      for (const target of next) if (!reached.has(target)) queue.push(target);
    }
    return reached;
  };
  const reachedRuntime = new Set([...walk(runtimeStarts, true)].map(baseKey));
  const reachedDev = new Set([...walk(devStarts, false)].map(baseKey));
  const haveImporters = runtimeStarts.length + devStarts.length > 0;
  let notConcludedDev = 0;

  const lines = new LineIndex(content);
  const packages: ScaPackage[] = [];
  for (const sectionName of ["packages", "snapshots"]) {
    const section = objectOf(document[sectionName]);
    if (!section) continue;
    for (const [rawKey, rawValue] of Object.entries(section)) {
      let key = rawKey.startsWith("/") ? rawKey.slice(1) : rawKey;
      const peerIndex = key.indexOf("(");
      if (peerIndex >= 0) key = key.slice(0, peerIndex);
      let name = "";
      let version = "";
      const atIndex = key.lastIndexOf("@");
      if (atIndex > 0) {
        name = key.slice(0, atIndex);
        version = key.slice(atIndex + 1);
      } else {
        // Older pnpm lockfiles use /name/version keys.
        const slashIndex = key.lastIndexOf("/");
        if (slashIndex <= 0) continue;
        name = key.slice(0, slashIndex);
        version = key.slice(slashIndex + 1);
      }
      version = pnpmVersion(version);
      if (!name || !/^[0-9]/.test(version) || !isValidNpmName(name) || !isSaneVersion(version)) continue;
      const entry = objectOf(rawValue) ?? {};
      const declared = directs.get(name);
      const direct = declared !== undefined && (declared.versions.has(version) || declared.versions.size === 0);
      let scope: DependencyScope | undefined;
      if (entry.dev === true) scope = "dev";
      else if (entry.dev === false) scope = entry.optional === true ? "optional" : "runtime";
      else if (haveImporters && reachedRuntime.has(`${name}@${version}`)) {
        scope = entry.optional === true ? "optional" : "runtime";
      } else if (haveImporters && reachedDev.has(`${name}@${version}`)) {
        scope = runtimeMissed ? "unknown" : "dev";
        if (runtimeMissed) notConcludedDev += 1;
      }
      else if (direct) scope = declared?.scope;
      else scope = sectionName === "snapshots" ? undefined : "unknown";
      packages.push(
        withScope(
          {
            name,
            version,
            ecosystem: "npm",
            file,
            line: lines.lineOf(content.indexOf(rawKey)),
            manager: "pnpm",
            direct,
          },
          scope,
        ),
      );
    }
  }
  if (notConcludedDev > 0) {
    warnings.push(
      `${file}: some dependency edges point to packages the lockfile does not list; ${notConcludedDev} package(s) reached only from dev dependencies are reported with scope unknown`,
    );
  }
  if (packages.length === 0) warnings.push(`${file}: no parseable pnpm dependencies found`);
  return { packages: mergeDuplicates(packages), warnings };
}

// ---------------------------------------------------------------------------
// yarn.lock (classic v1 and berry)
// ---------------------------------------------------------------------------

interface YarnEntry {
  specs: string[];
  line: number;
  fields: Map<string, string>;
  /** Every `version` field (a hostile file can repeat it). */
  versions: string[];
  dependencies: Array<[string, string]>;
  optionalDependencies: Array<[string, string]>;
}

function unquote(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/\\"/g, '"');
  }
  return trimmed;
}

/** `key value` (classic) or `key: value` (berry); key may be quoted. */
const YARN_FIELD = /^("[^"]*"|[^\s"]+?):?(?:\s+(.*))?$/;

function splitField(text: string): [string, string] | undefined {
  const match = YARN_FIELD.exec(text);
  if (!match) return undefined;
  const key = unquote((match[1] as string).replace(/:$/, ""));
  return [key, unquote(match[2] ?? "")];
}

/**
 * The specifiers of an entry header. Classic quotes each one
 * (`"a@^1", "a@^2"`), berry quotes the whole list (`"a@npm:^1, a@npm:^2"`):
 * commas are split outside quotes, then inside each unquoted part.
 */
function splitHeader(header: string): string[] {
  const parts: string[] = [];
  let currentPart = "";
  let quoted = false;
  for (let i = 0; i < header.length; i += 1) {
    const char = header.charAt(i);
    if (char === "\\" && quoted && i + 1 < header.length) {
      currentPart += char + header.charAt(i + 1);
      i += 1;
    } else if (char === '"') {
      quoted = !quoted;
      currentPart += char;
    } else if (char === "," && !quoted) {
      parts.push(currentPart);
      currentPart = "";
    } else {
      currentPart += char;
    }
  }
  parts.push(currentPart);
  const specs: string[] = [];
  for (const part of parts) {
    for (const spec of unquote(part).split(",")) {
      const trimmed = spec.trim();
      if (trimmed) specs.push(trimmed);
    }
  }
  return specs;
}

/** The range of a `name@range` specifier. */
function specRange(spec: string): string {
  const name = specName(spec);
  return spec.length > name.length ? spec.slice(name.length + 1) : "";
}

/** Package name in a registry tarball URL (`.../@scope/name/-/name-1.0.0.tgz`). */
function registryUrlName(url: string): string | undefined {
  const match = /^https?:\/\/[^/]+\/((?:@[^/]+(?:\/|%2[fF]))?[^/@]+)\/-\//.exec(url);
  return match ? decodeURIComponent(match[1] as string) : undefined;
}

/** A git or remote-tarball source (not a registry package). */
const NON_REGISTRY = /^(?:git\+|git:|github:|gitlab:|bitbucket:|ssh:|https?:)/;

/** Name of a `name@range` specifier (`@scope/name@npm:^1`). */
function specName(spec: string): string {
  const at = spec.indexOf("@", 1);
  return at > 0 ? spec.slice(0, at) : spec;
}

function readYarnEntries(content: string): { entries: YarnEntry[]; berry: boolean } {
  const entries: YarnEntry[] = [];
  let current: YarnEntry | undefined;
  let section: string | undefined;
  let berry = false;
  const rows = content.split(/\r?\n/);
  for (let index = 0; index < rows.length; index += 1) {
    const row = rows[index] as string;
    if (row.trim() === "" || row.trimStart().startsWith("#")) continue;
    const indent = row.length - row.trimStart().length;
    const text = row.trim();
    if (indent === 0) {
      section = undefined;
      current = undefined;
      if (!text.endsWith(":")) continue;
      const header = text.slice(0, -1);
      if (header === "__metadata") {
        berry = true;
        continue;
      }
      const specs = splitHeader(header);
      current = { specs, line: index + 1, fields: new Map(), versions: [], dependencies: [], optionalDependencies: [] };
      entries.push(current);
      continue;
    }
    if (!current) continue;
    if (indent <= 2) {
      section = undefined;
      if (text.endsWith(":") && !text.includes(" ")) {
        section = unquote(text.slice(0, -1));
        continue;
      }
      const field = splitField(text);
      if (field) {
        if (field[0] === "version") current.versions.push(field[1]);
        current.fields.set(field[0], field[1]);
      }
      continue;
    }
    if (section === "dependencies" || section === "optionalDependencies") {
      const field = splitField(text);
      if (field) current[section].push(field);
    }
  }
  return { entries, berry };
}

const BERRY_SKIPPED = /^(?:workspace|patch|portal|link|file|exec):/;

/**
 * Parse a yarn.lock. `manifests` are the root package.json and the
 * workspace package.json files (classic; berry lists workspaces itself).
 */
export function parseYarnLock(content: string, file: string, manifests: readonly unknown[] = []): ParsedDependencies {
  const warnings: string[] = [];
  const { entries, berry } = readYarnEntries(content);
  const bySpec = new Map<string, number>();
  const byName = new Map<string, number[]>();
  interface Resolved {
    name: string;
    version: string;
    line: number;
    entry: YarnEntry;
    sourceUrl?: string;
  }
  const resolved: Array<Resolved | undefined> = [];
  const declared: DirectDeclarations = { names: new Map() };
  for (const manifest of manifests) addManifestDeclarations(declared, manifest);
  // Berry: the workspace entries list each project's dependencies (dev ones
  // included); the manifests, when read, say which are dev.
  const workspaceDeclared = new Set<string>();
  let skipped = 0;
  let insane = 0;
  let conflicting = 0;
  let remote = 0;
  for (const entry of entries) {
    const first = entry.specs[0] ?? "";
    const aliasName = specName(first);
    let name = aliasName;
    let sourceUrl: string | undefined;
    let keep = true;
    // The version: one `version` field, or the one the resolved URL names.
    const distinctVersions = [...new Set(entry.versions)];
    let version = distinctVersions[0] ?? "";
    if (distinctVersions.length > 1) {
      const resolvedUrl = entry.fields.get("resolved") ?? entry.fields.get("resolution") ?? "";
      const consistent = distinctVersions.filter((candidate) => resolvedUrl.includes(`-${candidate}.tgz`) || resolvedUrl.endsWith(`@npm:${candidate}`));
      if (consistent.length === 1) version = consistent[0] as string;
      else {
        conflicting += 1;
        keep = false;
      }
    }
    if (berry) {
      const resolution = entry.fields.get("resolution") ?? first;
      const at = resolution.indexOf("@", 1);
      const reference = at > 0 ? resolution.slice(at + 1) : "";
      if (at > 0) name = resolution.slice(0, at);
      if (BERRY_SKIPPED.test(reference)) {
        keep = false;
        skipped += 1;
        // A workspace lists the direct dependencies of that project.
        if (reference.startsWith("workspace:")) {
          for (const [dep] of entry.dependencies) workspaceDeclared.add(dep);
          for (const [dep] of entry.optionalDependencies) workspaceDeclared.add(dep);
        }
      } else if (reference.startsWith("npm:")) {
        version = reference.slice(4);
      } else if (NON_REGISTRY.test(reference)) {
        sourceUrl = reference;
      }
    } else {
      const resolvedUrl = entry.fields.get("resolved") ?? "";
      const range = specRange(first);
      if (/^(?:file|link|portal):/.test(resolvedUrl) || /^(?:file|link|portal):/.test(range)) {
        keep = false;
        skipped += 1;
      } else if (range.startsWith("npm:")) {
        // An alias: `sw@npm:string-width@4.2.3` is string-width.
        name = specName(range.slice(4)) || aliasName;
      } else if (NON_REGISTRY.test(range) || (NON_REGISTRY.test(resolvedUrl) && !registryUrlName(resolvedUrl))) {
        sourceUrl = resolvedUrl || range;
      }
      if (!range.startsWith("npm:") && !sourceUrl) {
        // The registry path names the real package when the header does not.
        const fromUrl = resolvedUrl ? registryUrlName(resolvedUrl) : undefined;
        if (fromUrl && isValidNpmName(fromUrl) && fromUrl !== name && entry.specs.some((spec) => specRange(spec).startsWith("npm:"))) {
          name = fromUrl;
        }
      }
    }
    if (keep && version && !isSaneVersion(version)) {
      insane += 1;
      keep = false;
    }
    if (keep && (!version || !isValidNpmName(name))) keep = false;
    if (keep && sourceUrl) remote += 1;
    const position = resolved.length;
    resolved.push(keep ? { name, version, line: entry.line, entry, ...(sourceUrl ? { sourceUrl } : {}) } : undefined);
    for (const spec of entry.specs) bySpec.set(spec, position);
    // Looked up by the declared (alias) name and by the real name.
    for (const key of new Set([aliasName, name])) {
      const list = byName.get(key) ?? [];
      list.push(position);
      byName.set(key, list);
    }
  }
  if (insane > 0) warnings.push(`${file}: ${insane} entries with an invalid version (spaces, quotes) were left out`);
  if (conflicting > 0) {
    warnings.push(`${file}: ${conflicting} entries with conflicting version fields (none matching the resolved URL) were left out as unresolved`);
  }
  if (remote > 0) {
    warnings.push(`${file}: ${remote} git or tarball dependencies are listed in the SBOM with their source but not checked against OSV`);
  }
  for (const dep of workspaceDeclared) if (!declared.names.has(dep)) declared.names.set(dep, "runtime");
  // Scope: walk the dependency graph from the manifest's declarations.
  const lookup = (dep: string, range: string): number | undefined => {
    const candidates = berry
      ? [`${dep}@${range}`, `${dep}@npm:${range}`]
      : [`${dep}@${range}`];
    for (const candidate of candidates) {
      const hit = bySpec.get(candidate);
      if (hit !== undefined) return hit;
    }
    const sameName = byName.get(dep);
    return sameName && sameName.length === 1 ? sameName[0] : undefined;
  };
  const reachedRuntime = new Set<number>();
  const reachedDev = new Set<number>();
  let runtimeMissed = false;
  const walk = (start: number[], reached: Set<number>, runtime: boolean): void => {
    const queue = [...start];
    while (queue.length > 0) {
      const position = queue.pop() as number;
      if (reached.has(position)) continue;
      reached.add(position);
      const entry = entries[position];
      if (!entry) continue;
      for (const [dep, range] of [...entry.dependencies, ...entry.optionalDependencies]) {
        const next = lookup(dep, range);
        if (next === undefined) {
          if (runtime) runtimeMissed = true;
        } else if (!reached.has(next)) queue.push(next);
      }
    }
  };
  const directPositions = new Set<number>();
  const runtimeStart: number[] = [];
  const devStart: number[] = [];
  for (const [name, scope] of declared.names) {
    for (const position of byName.get(name) ?? []) {
      directPositions.add(position);
      if (scope === "dev") devStart.push(position);
      else runtimeStart.push(position);
    }
  }
  walk(runtimeStart, reachedRuntime, true);
  walk(devStart, reachedDev, false);
  let notConcludedDev = 0;
  const haveManifest = declared.names.size > 0;
  const packages: ScaPackage[] = [];
  resolved.forEach((item, position) => {
    if (!item) return;
    // dev only when reached from dev and the runtime walk missed no edge.
    let scope: DependencyScope = !haveManifest
      ? "unknown"
      : reachedRuntime.has(position)
        ? "runtime"
        : reachedDev.has(position)
          ? "dev"
          : "unknown";
    if (scope === "dev" && runtimeMissed) {
      scope = "unknown";
      notConcludedDev += 1;
    }
    packages.push(
      withScope(
        {
          name: item.name,
          version: item.version,
          ecosystem: "npm",
          file,
          line: item.line,
          manager: "yarn",
          direct: directPositions.has(position),
          ...(item.sourceUrl ? { sourceUrl: item.sourceUrl } : {}),
        },
        scope,
      ),
    );
  });
  if (notConcludedDev > 0) {
    warnings.push(
      `${file}: some dependency ranges match no lockfile entry; ${notConcludedDev} package(s) reached only from dev dependencies are reported with scope unknown`,
    );
  }
  if (skipped > 0 && !berry) {
    warnings.push(`${file}: ${skipped} local (file:/link:) entries are the project's own sources and were left out`);
  }
  if (packages.length === 0) warnings.push(`${file}: no parseable yarn.lock dependencies found`);
  return { packages: mergeDuplicates(packages), warnings };
}

/** Workspace manifest paths of a package.json `workspaces` field (simple `dir/*` and exact entries). */
export function workspacePatterns(manifest: unknown): string[] {
  const record = objectOf(manifest);
  if (!record) return [];
  const raw = Array.isArray(record.workspaces)
    ? record.workspaces
    : Array.isArray(objectOf(record.workspaces)?.packages)
      ? (objectOf(record.workspaces)?.packages as unknown[])
      : [];
  return raw
    .filter((item): item is string => typeof item === "string")
    .slice(0, 200)
    .map((item) => path.posix.normalize(item.replace(/\\/g, "/")))
    .filter((item) => item && !item.startsWith("..") && !path.posix.isAbsolute(item));
}
