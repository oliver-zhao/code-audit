/**
 * License metadata of installed dependencies (`--license-from-installed`):
 *
 * - npm: `<lockfile dir>/node_modules/<name>/package.json` (`license`, or the
 *   legacy `licenses` array), only when its `version` is the locked one;
 * - PyPI: `*.dist-info/METADATA` in `<lockfile dir>/.venv` or `venv`
 *   (`License-Expression`, `License ::` classifiers, a short `License`).
 *
 * Nothing outside the audit root is read: every path is resolved through the
 * path jail (a symbolic link that leaves the root is refused) and read
 * without following a link at the file itself. Package registries and caches
 * of the machine (the Cargo registry, the NuGet global packages folder, the
 * Go module cache) are never read. The files are data only.
 */
import fs from "node:fs";
import path from "node:path";
import { classifierLicense, type LicenseInput } from "./licenses.js";
import { resolveInside, validateAuditRoot } from "./pathJail.js";
import { readFileNoFollow } from "./safeFs.js";
import { normalizePackageName, type ScaPackage } from "./sca.js";

/** Most metadata files one scan reads. */
export const MAX_INSTALLED_METADATA_FILES = 20_000;
const MAX_METADATA_BYTES = 1024 * 1024;
const NPM_NAME = /^(?:@[A-Za-z0-9._~-]+\/)?[A-Za-z0-9._~-]+$/;

export interface InstalledLicenseResult {
  inputs: LicenseInput[];
  warnings: string[];
  /** Metadata files read. */
  filesRead: number;
}

function dirOf(rel: string): string {
  const dir = path.posix.dirname(rel);
  return dir === "." ? "" : dir;
}

function joinRel(dir: string, ...parts: string[]): string {
  return dir ? path.posix.join(dir, ...parts) : path.posix.join(...parts);
}

/** Read a file of the root through the jail; undefined when absent or refused. */
function readJailed(root: string, rel: string): string | undefined {
  let abs: string;
  try {
    abs = resolveInside(root, rel);
  } catch {
    return undefined;
  }
  try {
    return readFileNoFollow(abs, MAX_METADATA_BYTES)?.toString("utf8");
  } catch {
    return undefined;
  }
}

function listJailedDir(root: string, rel: string): string[] {
  try {
    const abs = resolveInside(root, rel);
    if (!fs.statSync(abs).isDirectory()) return [];
    return fs.readdirSync(abs).sort();
  } catch {
    return [];
  }
}

/** The license of a package.json document. */
export function packageJsonLicense(document: unknown): string | undefined {
  if (!document || typeof document !== "object" || Array.isArray(document)) return undefined;
  const record = document as Record<string, unknown>;
  const typeOf = (value: unknown): string | undefined => {
    if (typeof value === "string" && value.trim()) return value.trim();
    if (value && typeof value === "object" && !Array.isArray(value)) {
      const type = (value as { type?: unknown }).type;
      if (typeof type === "string" && type.trim()) return type.trim();
    }
    return undefined;
  };
  const direct = typeOf(record.license);
  if (direct) return direct;
  if (Array.isArray(record.licenses)) {
    const types = record.licenses
      .slice(0, 8)
      .map(typeOf)
      .filter((value): value is string => value !== undefined);
    if (types.length === 1) return types[0];
    if (types.length > 1) return types.map((type) => (/\s/.test(type) ? `(${type})` : type)).join(" OR ");
  }
  return undefined;
}

/** The license of a Python core metadata document (METADATA / PKG-INFO). */
export function pythonMetadataLicense(text: string): string | undefined {
  let expression: string | undefined;
  let license: string | undefined;
  const classifiers: string[] = [];
  // Headers end at the first empty line; the long description follows.
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length && index < 2000; index += 1) {
    const line = lines[index] as string;
    if (line === "") break;
    const colon = line.indexOf(":");
    if (colon <= 0 || /^\s/.test(line)) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (name === "license-expression" && value) expression ??= value;
    else if (name === "license" && value) license ??= value;
    else if (name === "classifier") {
      const mapped = classifierLicense(value);
      if (mapped && !classifiers.includes(mapped)) classifiers.push(mapped);
    }
  }
  if (expression) return expression;
  if (classifiers.length === 1) return classifiers[0];
  if (classifiers.length > 1) return classifiers.slice(0, 8).map((item) => (/\s/.test(item) ? `(${item})` : item)).join(" OR ");
  // `License:` often holds the whole license text: only a short, one-line value.
  if (license && license.length <= 100 && license.toUpperCase() !== "UNKNOWN") return license;
  return undefined;
}

/** Name and version of a `<name>-<version>.dist-info` directory. */
function distInfoOf(entry: string): { name: string; version: string } | undefined {
  if (!entry.endsWith(".dist-info")) return undefined;
  const stem = entry.slice(0, -".dist-info".length);
  const dash = stem.lastIndexOf("-");
  if (dash <= 0 || dash === stem.length - 1) return undefined;
  return { name: stem.slice(0, dash), version: stem.slice(dash + 1) };
}

/**
 * License statements from the installed dependencies of `packages` (the
 * dependency occurrences of the scan). Only packages the lockfiles list are
 * looked up.
 */
export function installedLicenseInputs(
  rootInput: string,
  packages: readonly ScaPackage[],
  options: { maxFiles?: number } = {},
): InstalledLicenseResult {
  const root = validateAuditRoot(rootInput, { allowSensitive: true }).root;
  const maxFiles = options.maxFiles ?? MAX_INSTALLED_METADATA_FILES;
  const inputs: LicenseInput[] = [];
  const warnings: string[] = [];
  let filesRead = 0;
  let capped = false;
  const budget = (): boolean => {
    if (filesRead >= maxFiles) {
      capped = true;
      return false;
    }
    filesRead += 1;
    return true;
  };

  // npm: one lookup per (lockfile directory, name, version).
  const npmSeen = new Set<string>();
  for (const pkg of packages) {
    if (pkg.ecosystem !== "npm" || !NPM_NAME.test(pkg.name)) continue;
    if (pkg.name.split("/").some((part) => part === "." || part === "..")) continue;
    const dir = dirOf(pkg.file);
    // Where the lockfile says it is installed (nested copies included), else
    // the hoisted location.
    const installPath =
      pkg.installPath && pkg.installPath.includes("node_modules/") &&
      !pkg.installPath.split("/").some((part) => part === "" || part === "." || part === "..")
        ? pkg.installPath
        : `node_modules/${pkg.name}`;
    const key = `${dir}\u0000${installPath}\u0000${pkg.version}`;
    if (npmSeen.has(key)) continue;
    npmSeen.add(key);
    if (!budget()) break;
    const rel = joinRel(dir, installPath, "package.json");
    const text = readJailed(root, rel);
    if (text === undefined) continue;
    let document: unknown;
    try {
      document = JSON.parse(text);
    } catch {
      continue;
    }
    if ((document as { version?: unknown } | null)?.version !== pkg.version) continue;
    const license = packageJsonLicense(document);
    if (!license) continue;
    inputs.push({ ecosystem: "npm", name: pkg.name, version: pkg.version, license, source: "installed", file: rel });
  }

  // PyPI: the virtual environments next to each lockfile.
  const pythonDirs = new Set<string>();
  const wanted = new Set<string>();
  for (const pkg of packages) {
    if (pkg.ecosystem !== "PyPI") continue;
    pythonDirs.add(dirOf(pkg.file));
    wanted.add(`${normalizePackageName(pkg.name, "PyPI")}\u0000${pkg.version}`);
  }
  for (const dir of [...pythonDirs].sort()) {
    if (capped) break;
    const sitePackages: string[] = [];
    for (const venv of [".venv", "venv"]) {
      const venvRel = joinRel(dir, venv);
      for (const lib of ["lib", "lib64"]) {
        for (const python of listJailedDir(root, joinRel(venvRel, lib))) {
          if (/^python\d+(?:\.\d+)?t?$/.test(python)) sitePackages.push(joinRel(venvRel, lib, python, "site-packages"));
        }
      }
      sitePackages.push(joinRel(venvRel, "Lib", "site-packages"));
    }
    for (const site of sitePackages) {
      for (const entry of listJailedDir(root, site)) {
        const info = distInfoOf(entry);
        if (!info) continue;
        if (!wanted.has(`${normalizePackageName(info.name, "PyPI")}\u0000${info.version}`)) continue;
        if (!budget()) break;
        const rel = joinRel(site, entry, "METADATA");
        const text = readJailed(root, rel);
        if (text === undefined) continue;
        const license = pythonMetadataLicense(text);
        if (!license) continue;
        inputs.push({ ecosystem: "PyPI", name: info.name, version: info.version, license, source: "installed", file: rel });
      }
      if (capped) break;
    }
  }
  if (capped) {
    warnings.push(
      `--license-from-installed: stopped after ${maxFiles} metadata files; the licenses of the remaining installed dependencies were not read`,
    );
  }
  return { inputs, warnings, filesRead };
}
