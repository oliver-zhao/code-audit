import fs from "node:fs";
import type { Finding } from "../finding.js";
import {
  PathJailError,
  resolveInside,
  toPosixRelative,
  validateAuditRoot,
} from "../pathJail.js";
import {
  buildScaFinding,
  describeDependencyPath,
  groupAdvisories,
  normalizePackageName,
  parseLockfile,
  readSiblingManifest,
  summarizeAdvisoryGroup,
  type OsvDetail,
  type ScaPackage,
} from "../sca.js";
import { runTool } from "./run.js";
import type { ExternalRunOutcome } from "./gitleaks.js";

export interface OsvScannerResult {
  findings: Finding[];
  warnings: string[];
  /** Lockfile paths (relative to the root) the tool reported on. */
  reportedFiles: string[];
  outcome: ExternalRunOutcome;
  /** True when the tool ran and produced a usable report. */
  ok: boolean;
  /** A short note for the engine row of the coverage table (how it ran). */
  detail?: string;
}

/** `groups[]` entry: ids of one vulnerability under its different names. */
interface OsvScannerGroup {
  ids?: unknown;
  aliases?: unknown;
  max_severity?: unknown;
}

interface OsvScannerPackage {
  package?: { name?: string; version?: string; ecosystem?: string };
  vulnerabilities?: OsvDetail[];
  groups?: OsvScannerGroup[];
}

interface OsvScannerResultEntry {
  source?: { path?: string; type?: string };
  packages?: OsvScannerPackage[];
}

function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string" && item.length > 0)
    : [];
}

const MAX_LOCKFILE_BYTES = 32 * 1024 * 1024;

/**
 * Parse a lockfile OSV-Scanner reported on with the built-in parsers, to
 * recover what its JSON lacks: the line of each package, whether it is a
 * direct dependency, and its scope. Failure only loses that extra detail.
 *
 * OSV-Scanner follows `-r` includes and reports the included pins under the
 * top-level requirements file. The index therefore also holds packages from
 * included files (`pkg.file` differs from `rel`), so a finding can be placed
 * on the file and line where the pin really is. That is also where the
 * built-in engine reports it, which lets the two findings merge. A pin in the
 * reported file itself always wins over one in an include.
 */
function lockfilePackages(root: string, rel: string, abs: string): Map<string, ScaPackage> {
  const index = new Map<string, ScaPackage>();
  try {
    const stat = fs.statSync(abs);
    if (!stat.isFile() || stat.size > MAX_LOCKFILE_BYTES) return index;
    const parsed = parseLockfile(rel, fs.readFileSync(abs, "utf8"), {
      root,
      directNames: readSiblingManifest(root, rel),
    });
    const keyOf = (pkg: ScaPackage): string =>
      `${normalizePackageName(pkg.name, pkg.ecosystem)}\u0000${pkg.version}`;
    for (const pkg of parsed.packages) {
      if (pkg.file === rel && !index.has(keyOf(pkg))) index.set(keyOf(pkg), pkg);
    }
    for (const pkg of parsed.packages) {
      if (pkg.file !== rel && !index.has(keyOf(pkg))) index.set(keyOf(pkg), pkg);
    }
  } catch {
    // Unreadable or unsupported: fall back to line 1.
  }
  return index;
}

/**
 * Run OSV-Scanner over the audit root and convert its JSON output into SCA
 * findings. Exit code 1 means vulnerabilities were found and is not an error.
 *
 * OSV-Scanner 2.x resolves manifests that are not locks (requirements.txt,
 * pom.xml) through deps.dev and reports the sub-dependencies in a result
 * entry of type "unknown", at the versions it picked on the day of the scan.
 * Those are kept (for Maven they are the only transitive coverage there is),
 * but never as installed versions: a package of such an entry that no
 * project file pins becomes a record marked `resolvedBy` ("transitive,
 * resolved by osv-scanner from <manifest>"), with no line, not in the SBOM.
 * How much it counts depends on how deterministic the resolution is
 * (`DETERMINISTIC_RESOLUTION`): Maven resolves from the POM itself
 * (nearest-wins, dependencyManagement), so the version is what Maven would
 * install and the record keeps medium confidence and counts; an unpinned
 * PyPI sub-dependency floats with the newest release, so it is low
 * confidence, outside the headline and the exit code.
 */
export async function runOsvScanner(options: {
  root: string;
  toolPath: string;
  version?: string;
  offline?: boolean;
  /**
   * `--all-packages`: list every scanned source and package, also the clean
   * ones (verify-fix: a manifest with nothing vulnerable left is reported,
   * not left out). Packages without advisories never become findings.
   */
  allPackages?: boolean;
  timeoutMs?: number;
  maxOutputBytes?: number;
}): Promise<OsvScannerResult> {
  const warnings: string[] = [];
  const findings: Finding[] = [];
  const reportedFiles: string[] = [];
  const args = ["scan", "source", "--format", "json", "--recursive"];
  if (options.offline) args.push("--offline");
  if (options.allPackages) args.push("--all-packages");
  args.push(options.root);

  const result = await runTool(options.toolPath, args, {
    cwd: options.root,
    timeoutMs: options.timeoutMs,
    maxOutputBytes: options.maxOutputBytes,
  });
  const outcome: ExternalRunOutcome = {
    exitCode: result.exitCode,
    timedOut: result.timedOut,
    truncated: result.truncated,
    stdout: result.stdout,
    stderr: result.stderr,
  };

  if (result.timedOut) {
    warnings.push("osv-scanner timed out; its results were not used");
    return { findings, warnings, reportedFiles, outcome, ok: false };
  }
  // osv-scanner prints "No package sources found" and exits non-zero (128)
  // when the tree has no lockfiles. That is an empty result, not a failure.
  if (result.exitCode !== 0 && /no package sources found/i.test(result.stderr)) {
    return { findings, warnings, reportedFiles, outcome, ok: true };
  }
  // `--offline` makes OSV-Scanner match against its local databases only;
  // without them (never downloaded) it stops with 127 (seen with 2.7.1).
  if (options.offline && result.exitCode !== 0 && /no offline version of the OSV database/i.test(result.stderr)) {
    warnings.push(
      "osv-scanner --offline found no local vulnerability database (download one while online with `osv-scanner scan source --download-offline-databases --offline-vulnerabilities <dir>`); its results were not used",
    );
    return { findings, warnings, reportedFiles, outcome, ok: false };
  }
  if (result.exitCode >= 127) {
    warnings.push(
      `osv-scanner failed with exit code ${result.exitCode}; its results were not used`,
    );
    return { findings, warnings, reportedFiles, outcome, ok: false };
  }
  if (result.exitCode !== 0 && result.exitCode !== 1) {
    warnings.push(
      `osv-scanner exited with code ${result.exitCode}; its results were not used`,
    );
    return { findings, warnings, reportedFiles, outcome, ok: false };
  }

  let document: unknown;
  try {
    document = JSON.parse(result.stdout);
  } catch (error) {
    warnings.push(
      `osv-scanner output could not be parsed: ${error instanceof Error ? error.message : String(error)}`,
    );
    return { findings, warnings, reportedFiles, outcome, ok: false };
  }

  const results = (document as { results?: unknown } | null)?.results;
  if (!Array.isArray(results)) {
    warnings.push("osv-scanner output had an unexpected shape; no results were used");
    return { findings, warnings, reportedFiles, outcome, ok: false };
  }

  // OSV-Scanner prints absolute paths. Findings must carry a path relative
  // to the canonical audit root, and nothing outside the root is reported.
  let realRoot: string;
  try {
    realRoot = validateAuditRoot(options.root).root;
  } catch (error) {
    warnings.push(
      `osv-scanner results were not used: ${error instanceof Error ? error.message : String(error)}`,
    );
    return { findings, warnings, reportedFiles, outcome, ok: false };
  }

  const seen = new Set<string>();
  const lockfileCache = new Map<string, Map<string, ScaPackage>>();
  /** Packages OSV-Scanner resolved itself (not pinned in the project), by file. */
  const resolvedByTool = new Map<string, { names: Set<string>; deterministic: boolean }>();
  const keyOf = (name: string, ecosystem: string, version: string): string =>
    `${ecosystem.toLowerCase()}\u0000${normalizePackageName(name, ecosystem)}\u0000${version}`;
  // Every pin of every file OSV-Scanner reported on, project-wide: a version
  // it resolved from one manifest may be pinned in another file of the same
  // ecosystem (requirements-dev.txt). That file's own entry reports it.
  const pinnedIn = new Map<string, string>();
  for (const rawEntry of results as OsvScannerResultEntry[]) {
    const sourcePath = rawEntry?.source?.path;
    if (typeof sourcePath !== "string" || sourcePath.length === 0) continue;
    let abs: string;
    try {
      abs = resolveInside(realRoot, sourcePath);
    } catch {
      continue;
    }
    const file = toPosixRelative(realRoot, abs);
    if (lockfileCache.has(file)) continue;
    const known = lockfilePackages(realRoot, file, abs);
    lockfileCache.set(file, known);
    for (const pkg of known.values()) {
      const key = keyOf(pkg.name, pkg.ecosystem, pkg.version);
      if (!pinnedIn.has(key)) pinnedIn.set(key, pkg.file);
    }
  }
  for (const rawEntry of results as OsvScannerResultEntry[]) {
    if (!rawEntry || typeof rawEntry !== "object") continue;
    const sourcePath = rawEntry.source?.path;
    const packageEntries = Array.isArray(rawEntry.packages) ? rawEntry.packages : [];
    if (typeof sourcePath !== "string" || sourcePath.length === 0) {
      if (packageEntries.length > 0) {
        warnings.push(
          `osv-scanner reported ${packageEntries.length} package(s) without a source path; they were dropped`,
        );
      }
      continue;
    }
    let abs: string;
    try {
      abs = resolveInside(realRoot, sourcePath);
    } catch (error) {
      if (!(error instanceof PathJailError)) throw error;
      warnings.push(
        `osv-scanner reported a path outside the root: ${sourcePath}; its ${packageEntries.length} package(s) were dropped`,
      );
      continue;
    }
    const file = toPosixRelative(realRoot, abs);
    if (!reportedFiles.includes(file)) reportedFiles.push(file);

    let known = lockfileCache.get(file);
    if (!known) {
      known = lockfilePackages(realRoot, file, abs);
      lockfileCache.set(file, known);
    }

    for (const pkgEntry of packageEntries) {
      const name = pkgEntry?.package?.name;
      const version = pkgEntry?.package?.version;
      const ecosystem = pkgEntry?.package?.ecosystem ?? "";
      if (typeof name !== "string" || typeof version !== "string" || !name || !version) {
        continue;
      }
      const vulnerabilities = Array.isArray(pkgEntry.vulnerabilities)
        ? pkgEntry.vulnerabilities.filter(
            (vuln): vuln is OsvDetail & { id: string } =>
              Boolean(vuln) && typeof vuln.id === "string" && vuln.id.length > 0,
          )
        : [];
      // A clean package (listed with --all-packages): nothing to report.
      if (vulnerabilities.length === 0) continue;
      const scannerGroups = (Array.isArray(pkgEntry.groups) ? pkgEntry.groups : []).map(
        (group) => ({
          ids: stringList(group?.ids),
          aliases: stringList(group?.aliases),
          maxSeverity: Number.parseFloat(String(group?.max_severity ?? "")),
        }),
      );
      // One finding per group: `groups[].ids` are the same advisory under
      // its PYSEC / GHSA / CVE names. Without `groups`, shared aliases decide.
      const groups = groupAdvisories(
        vulnerabilities.map((vuln) => ({ id: vuln.id, detail: vuln })),
        scannerGroups.map((group) => group.ids),
      );
      const located = known.get(`${normalizePackageName(name, ecosystem)}\u0000${version}`);
      // A result entry of type "unknown" holds what the tool resolved from a
      // manifest itself; a package of it that no project file pins is a
      // version the resolver chose, not one the project installs.
      const resolvedHere = !located && rawEntry.source?.type === "unknown";
      // Pinned in another project file: reported there, not as resolved here.
      if (resolvedHere && pinnedIn.has(keyOf(name, ecosystem, version))) continue;
      const resolved = resolvedHere;
      if (resolved) {
        const entry = resolvedByTool.get(file) ?? { names: new Set<string>(), deterministic: deterministicResolution(ecosystem) };
        entry.names.add(`${name}@${version}`);
        resolvedByTool.set(file, entry);
      }
      for (const group of groups) {
        const ids = new Set(group.map((entry) => entry.id));
        const matching = scannerGroups.filter((candidate) =>
          candidate.ids.some((id) => ids.has(id)),
        );
        const scores = matching
          .map((candidate) => candidate.maxSeverity)
          .filter((score) => Number.isFinite(score));
        const advisory = summarizeAdvisoryGroup(
          group,
          { name, version, ecosystem },
          {
            aliases: matching.flatMap((candidate) => candidate.aliases),
            ...(scores.length > 0 ? { maxSeverityScore: scores.reduce((a, b) => Math.max(a, b)) } : {}),
          },
        );
        // Report the pin where it is declared (an `-r` include), if known.
        const findingFile = located?.file ?? file;
        // The same lockfile can appear in several result entries.
        const key = `${findingFile}\u0000${scaDedupeKey({
          ecosystem,
          package: name,
          installedVersion: version,
          advisoryId: advisory.advisoryId,
        })}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const finding = buildScaFinding({
          advisory,
          name,
          version,
          ecosystem,
          file: findingFile,
          line: located?.line ?? 1,
          dependencyPath: located
            ? describeDependencyPath(located)
            : resolved
              ? deterministicResolution(ecosystem)
                ? `transitive, resolved by osv-scanner from ${file}`
                : `transitive, resolved by osv-scanner from ${file}, not pinned in this project`
              : "osv-scanner",
          scope: located?.scope,
          provenance: {
            engine: "osv-scanner",
            rule: advisory.advisoryId,
            ...(options.version ? { version: options.version } : {}),
          },
        });
        findings.push(
          resolved
            ? { ...finding, confidence: deterministicResolution(ecosystem) ? "medium" : "low", resolvedBy: "osv-scanner" }
            : finding,
        );
      }
    }
  }

  let floating = 0;
  let fixed = 0;
  for (const [file, { names, deterministic }] of resolvedByTool) {
    const list = [...names];
    if (deterministic) fixed += list.length;
    else floating += list.length;
    const shown = `${list.slice(0, 5).join(", ")}${list.length > 5 ? `, ${list.length - 5} more` : ""}`;
    warnings.push(
      deterministic
        ? `osv-scanner resolved ${list.length} transitive package version(s) from ${file} (${shown}): counted like other dependency findings, shown without a line as "resolved by osv-scanner", and not in the SBOM`
        : `osv-scanner resolved ${list.length} package version(s) from ${file} that the project does not pin (${shown}): the newest release at scan time, so their advisories are low-confidence records marked "resolved by osv-scanner, not pinned", outside the headline and the exit code, and not in the SBOM`,
    );
  }
  const details = [
    ...(fixed > 0 ? [`${fixed} transitive package version(s) resolved from manifests`] : []),
    ...(floating > 0 ? [`${floating} package version(s) resolved from manifests, not pinned (low confidence)`] : []),
  ];
  return {
    findings,
    warnings,
    reportedFiles,
    outcome,
    ok: true,
    ...(details.length > 0 ? { detail: details.join(", ") } : {}),
  };
}

/**
 * Ecosystems whose manifest resolution OSV-Scanner 2.7.1 does from the
 * manifest itself, so the version is the one the build tool would install:
 * Maven (nearest-wins, parent and BOM dependencyManagement). OSV-Scanner
 * 2.7.1 resolves only pom.xml and requirements.txt (build.gradle, a lockless
 * package.json and pyproject.toml are not resolved); PyPI and anything else
 * counts as floating.
 */
const DETERMINISTIC_RESOLUTION = new Set(["maven"]);

function deterministicResolution(ecosystem: string): boolean {
  return DETERMINISTIC_RESOLUTION.has(ecosystem.toLowerCase());
}

/** Dedupe key shared by built-in and OSV-Scanner SCA findings. */
export function scaDedupeKey(finding: {
  ecosystem?: string;
  package?: string;
  installedVersion?: string;
  advisoryId?: string;
  aliases?: string[];
}): string {
  const ecosystem = (finding.ecosystem ?? "").toLowerCase();
  const name = normalizePackageName(finding.package ?? "", finding.ecosystem);
  const version = finding.installedVersion ?? "";
  const vuln = finding.advisoryId ?? finding.aliases?.[0] ?? "";
  return `${ecosystem}\u0000${name}\u0000${version}\u0000${vuln}`;
}