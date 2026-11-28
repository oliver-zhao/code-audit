/**
 * Dependencies and licenses of a scan: the license policy that applies, the
 * license statements of every dependency, the `license-*` findings, the SBOM
 * and the `dependencies` block of run.json that the reports summarise.
 */
import path from "node:path";
import { installedLicenseInputs } from "./licenseInstalled.js";
import {
  LICENSE_POLICY_FILE,
  LicenseIndex,
  LicensePolicyError,
  MAX_LICENSE_POLICY_BYTES,
  licenseFindings,
  lockfileLicenseInputs,
  parseLicensePolicy,
  policyDigest,
  type LicenseFindingsResult,
  type LicenseInput,
  type LicensePolicy,
  type LicensePolicyOrigin,
} from "./licenses.js";
import { SafeFsError, readFileNoFollow } from "./safeFs.js";
import { inventory } from "./inventory.js";
import { validateAuditRoot } from "./pathJail.js";
import { collectDependencies, type DependencyScope, type ScaPackage } from "./sca.js";
import {
  SBOM_RUN_FILE,
  buildSbomModel,
  renderSbom,
  type SbomFormat,
  type SbomModel,
} from "./sbom.js";

export interface LoadedLicensePolicy {
  policy?: LicensePolicy;
  /** Absolute path of the file that was read. */
  file?: string;
  warnings: string[];
}

/**
 * The license policy of a scan:
 *
 * - `explicit` (`--license-policy`): always read; a missing or invalid file
 *   is an error (the scan does not start). With `--untrusted` it must lie
 *   outside the audited repository (`isOutsideRepository`), like
 *   `--ignore-file`: otherwise the repository could relax its own policy.
 * - otherwise `<root>/.code-audit-license.yml`, never with `--untrusted`
 *   (said in a warning when one is present); an invalid file is a warning.
 */
export function loadLicensePolicy(options: {
  root: string;
  explicit?: string;
  untrusted: boolean;
  isOutsideRepository: (file: string) => boolean;
}): LoadedLicensePolicy {
  const warnings: string[] = [];
  if (options.explicit !== undefined) {
    const file = path.resolve(options.explicit);
    if (options.untrusted && !options.isOutsideRepository(options.explicit)) {
      throw new LicensePolicyError(
        `--license-policy is not applied with --untrusted: ${options.explicit} is inside the audited directory or its git work tree, or not an absolute path (name a file outside the repository)`,
      );
    }
    let bytes: Buffer | undefined;
    try {
      bytes = readFileNoFollow(file, MAX_LICENSE_POLICY_BYTES);
    } catch (error) {
      throw new LicensePolicyError(
        `--license-policy ${options.explicit}: ${error instanceof SafeFsError ? error.message : String(error)}`,
      );
    }
    if (bytes === undefined) throw new LicensePolicyError(`--license-policy file not found: ${options.explicit}`);
    const policy = parseLicensePolicy(bytes.toString("utf8"), `--license-policy ${options.explicit}`);
    const source: LicensePolicyOrigin = { origin: "cli", file, sha256: policyDigest(bytes) };
    if (options.untrusted) warnings.push(`--untrusted: applied the license policy given with --license-policy: ${file}`);
    return { policy: { ...policy, source }, file, warnings };
  }
  const file = path.join(options.root, LICENSE_POLICY_FILE);
  let bytes: Buffer | undefined;
  try {
    bytes = readFileNoFollow(file, MAX_LICENSE_POLICY_BYTES);
  } catch (error) {
    if (options.untrusted) return { warnings };
    warnings.push(
      `${LICENSE_POLICY_FILE} was not read (${error instanceof SafeFsError ? error.message : String(error)}); no license policy applied`,
    );
    return { warnings };
  }
  if (bytes === undefined) return { warnings };
  if (options.untrusted) {
    warnings.push(
      `--untrusted: the audited repository's ${LICENSE_POLICY_FILE} was not read; name a policy outside the repository with --license-policy`,
    );
    return { warnings };
  }
  try {
    const policy = parseLicensePolicy(bytes.toString("utf8"), LICENSE_POLICY_FILE);
    const source: LicensePolicyOrigin = { origin: "repository", file: LICENSE_POLICY_FILE, sha256: policyDigest(bytes) };
    return { policy: { ...policy, source }, file, warnings };
  } catch (error) {
    warnings.push(`${error instanceof Error ? error.message : String(error)}; no license policy applied`);
    return { warnings };
  }
}

/** The `dependencies` block of run.json. */
export interface DependencySummary {
  /** Dependency occurrences (one per lockfile and package version). */
  occurrences: number;
  /** Distinct packages (package URL). */
  components: number;
  direct: number;
  transitive: number;
  byEcosystem: Record<string, number>;
  byScope: Record<DependencyScope, number>;
  licenses: {
    /** Components with at least one license statement. */
    declared: number;
    /** Components without any. */
    missing: number;
    /** Components with a license text that is not an SPDX expression. */
    unparsed: number;
    /** License statements per source (`lockfile`, `installed`, `trivy`, ...). */
    bySource: Record<string, number>;
    /** Most common licenses (expression or text) by number of components. */
    top: Array<{ license: string; components: number }>;
  };
  licenseFromInstalled: boolean;
  policy: LicensePolicyOrigin | null;
  findings: LicenseFindingsResult["counts"] | null;
  sbom: { format: SbomFormat; file: string } | null;
}

const TOP_LICENSES = 15;

export function summarizeDependencies(
  model: SbomModel,
  occurrences: number,
  extra: Pick<DependencySummary, "licenseFromInstalled" | "policy" | "findings" | "sbom">,
): DependencySummary {
  const byEcosystem: Record<string, number> = {};
  const byScope: Record<DependencyScope, number> = { runtime: 0, optional: 0, dev: 0, unknown: 0 };
  const bySource: Record<string, number> = {};
  const licenseCounts = new Map<string, number>();
  let direct = 0;
  let declared = 0;
  let unparsed = 0;
  for (const component of model.components) {
    byEcosystem[component.ecosystem] = (byEcosystem[component.ecosystem] ?? 0) + 1;
    byScope[component.scope] += 1;
    if (component.direct) direct += 1;
    if (component.licenses.length > 0) declared += 1;
    if (component.licenses.some((item) => !item.license.parsed)) unparsed += 1;
    const names = new Set<string>();
    for (const item of component.licenses) {
      bySource[item.source] = (bySource[item.source] ?? 0) + 1;
      names.add(item.license.parsed ? item.license.expression : item.license.raw);
    }
    for (const name of names) licenseCounts.set(name, (licenseCounts.get(name) ?? 0) + 1);
  }
  const top = [...licenseCounts.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .slice(0, TOP_LICENSES)
    .map(([license, components]) => ({ license, components }));
  return {
    occurrences,
    components: model.components.length,
    direct,
    transitive: model.components.length - direct,
    byEcosystem,
    byScope,
    licenses: {
      declared,
      missing: model.components.length - declared,
      unparsed,
      bySource,
      top,
    },
    ...extra,
  };
}

export interface DependencyAnalysisOptions {
  /** Canonical audit root. */
  root: string;
  packages: readonly ScaPackage[];
  policy?: LicensePolicy;
  /** `--license-from-installed`. */
  licenseFromInstalled?: boolean;
  /** License statements of other engines (Trivy). */
  licenseInputs?: readonly LicenseInput[];
  /** Write an SBOM of this format. */
  sbom?: SbomFormat;
  timestamp?: Date;
}

export interface DependencyAnalysis {
  index: LicenseIndex;
  model: SbomModel;
  licenses?: LicenseFindingsResult;
  /** File name in the run directory and its text, when an SBOM was asked for. */
  sbom?: { format: SbomFormat; file: string; text: string };
  summary: DependencySummary;
  warnings: string[];
}

/** License statements, policy findings, SBOM and summary for one scan. */
export function analyzeDependencies(options: DependencyAnalysisOptions): DependencyAnalysis {
  const warnings: string[] = [];
  const index = new LicenseIndex(lockfileLicenseInputs(options.packages));
  if (options.licenseFromInstalled) {
    const installed = installedLicenseInputs(options.root, options.packages);
    for (const input of installed.inputs) index.add(input);
    for (const warning of installed.warnings) warnings.push(warning);
  }
  for (const input of options.licenseInputs ?? []) index.add(input);
  const model = buildSbomModel(path.basename(options.root), options.packages, index);
  const licenses = options.policy ? licenseFindings(options.packages, index, options.policy) : undefined;
  if (licenses) for (const warning of licenses.warnings) warnings.push(warning);
  const sbom = options.sbom
    ? {
        format: options.sbom,
        file: SBOM_RUN_FILE[options.sbom],
        text: renderSbom(options.sbom, model, options.timestamp ? { timestamp: options.timestamp } : {}),
      }
    : undefined;
  const summary = summarizeDependencies(model, options.packages.length, {
    licenseFromInstalled: options.licenseFromInstalled === true,
    policy: options.policy?.source ?? null,
    findings: licenses?.counts ?? null,
    sbom: sbom ? { format: sbom.format, file: sbom.file } : null,
  });
  return { index, model, ...(licenses ? { licenses } : {}), ...(sbom ? { sbom } : {}), summary, warnings };
}

export interface GenerateSbomOptions {
  root: string;
  format: SbomFormat;
  licenseFromInstalled?: boolean;
  /** License statements of other engines (Trivy). */
  licenseInputs?: readonly LicenseInput[];
  timestamp?: Date;
}

export interface GeneratedSbom {
  text: string;
  summary: DependencySummary;
  warnings: string[];
}

/**
 * `code-audit sbom <root>`: the SBOM of a directory without a scan. The same
 * inventory and lockfile parsers as `scan`; nothing is queried, no external
 * tool runs, nothing is written into the root.
 */
export function generateSbom(options: GenerateSbomOptions): GeneratedSbom {
  const root = validateAuditRoot(options.root).root;
  const inv = inventory(root);
  const collected = collectDependencies({ root, inventory: inv });
  const analysis = analyzeDependencies({
    root,
    packages: collected.packages,
    licenseFromInstalled: options.licenseFromInstalled === true,
    ...(options.licenseInputs ? { licenseInputs: options.licenseInputs } : {}),
    sbom: options.format,
    ...(options.timestamp ? { timestamp: options.timestamp } : {}),
  });
  return {
    text: analysis.sbom?.text ?? "",
    summary: analysis.summary,
    warnings: [...collected.warnings, ...analysis.warnings],
  };
}
