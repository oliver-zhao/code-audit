import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createFinding, type Confidence, type Finding, type Severity } from "../finding.js";
import { PathJailError, resolveInside, toPosixRelative, validateAuditRoot } from "../pathJail.js";
import { redactText } from "../redact.js";
import { normalizePackageName, parseLockfile } from "../sca.js";
import { registerCleanup } from "./cleanup.js";
import { safeLine, safeLineRange } from "./lines.js";
import { absorbInto } from "./merge.js";
import { runTool } from "./run.js";
import type { ExternalRunOutcome } from "./gitleaks.js";

/*
 * Trivy as an optional engine for misconfiguration and license results.
 *
 * Trivy is only ever run as an executable the user installed (never
 * downloaded or embedded). Vulnerability and secret scanning are off: the
 * OSV engines and Gitleaks / the built-in detectors cover them. The JSON
 * report is written to a private temporary directory and read back with
 * size and count limits; every value in it is treated as data.
 *
 * Flags (verified against the Trivy CLI reference, `trivy filesystem`, of
 * v0.50 to v0.76; see docs/engines.md):
 *   fs --scanners misconfig,license --format json --output <file>
 *      --exit-code 0 --quiet --timeout 5m
 *      --skip-db-update --skip-java-db-update --offline-scan
 *   without network (--offline or --untrusted):
 *      --skip-check-update (Trivy < 0.53: --skip-policy-update)
 *      --misconfig-scanners <every default scanner but terraform>
 *   --untrusted: --config <empty file> --ignorefile <empty file>
 *   Trivy >= 0.63: --disable-telemetry --skip-version-check (the same two
 *   are always set through TRIVY_DISABLE_TELEMETRY / TRIVY_SKIP_VERSION_CHECK,
 *   which older releases ignore).
 */

/** Largest report read back (bytes). */
const MAX_REPORT_BYTES = 64 * 1024 * 1024;
/** `Results[]` entries looked at, at most. */
const MAX_RESULTS = 100_000;
/** Misconfiguration findings kept, at most. */
const MAX_MISCONFIG_FINDINGS = 20_000;
/** License records kept, at most. */
const MAX_LICENSE_RECORDS = 50_000;
/** License strings per record, at most. */
const MAX_LICENSES_PER_RECORD = 32;
/** Lockfiles re-read to find package versions, at most. */
const MAX_VERSION_LOOKUP_FILES = 200;
const MAX_LOOKUP_FILE_BYTES = 32 * 1024 * 1024;
/** Default time limit of a Trivy run (milliseconds). */
export const TRIVY_TIMEOUT_MS = 330_000;

/**
 * Misconfiguration scanners used when Trivy must not reach the network: the
 * default list of every Trivy release from 0.50 to 0.76 without `terraform`
 * (and without `ansible`, added in 0.7x). Trivy's Terraform scanner fetches
 * remote modules named in the scanned files (git, https, registries) and has
 * no switch to turn that off; the built-in Terraform rules still run.
 */
export const TRIVY_OFFLINE_MISCONFIG_SCANNERS = [
  "azure-arm",
  "cloudformation",
  "dockerfile",
  "helm",
  "kubernetes",
  "terraformplan-json",
  "terraformplan-snapshot",
] as const;

/** Address no proxy listens on: any network request Trivy makes fails at once. */
const DEAD_PROXY = "http://127.0.0.1:9";

export interface TrivyVersion {
  major: number;
  minor: number;
  patch: number;
}

/** Parse the version line of `trivy --version` (`Version: 0.67.2`). */
export function parseTrivyVersion(text: string | undefined): TrivyVersion | undefined {
  if (!text) return undefined;
  const match = /(?:^|[^\d.])v?(\d{1,4})\.(\d{1,4})\.(\d{1,6})/.exec(text);
  if (!match) return undefined;
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) };
}

function atLeast(version: TrivyVersion | undefined, major: number, minor: number): boolean {
  if (!version) return false;
  return version.major > major || (version.major === major && version.minor >= minor);
}

export interface TrivyArgsOptions {
  root: string;
  reportPath: string;
  /** No network: `--offline`, or `--untrusted`. */
  noNetwork: boolean;
  /** Do not read the audited repository's trivy.yaml / .trivyignore. */
  untrusted: boolean;
  /** Empty configuration file passed with --config (untrusted). */
  emptyConfigPath?: string;
  /** Empty ignore file passed with --ignorefile (untrusted). */
  emptyIgnorePath?: string;
  /** Output of `trivy --version`, to pick flags the release has. */
  version?: string;
}

/** The argument list of a Trivy run; see the comment at the top of the file. */
export function trivyArgs(options: TrivyArgsOptions): string[] {
  const version = parseTrivyVersion(options.version);
  const args = [
    "fs",
    "--scanners",
    "misconfig,license",
    "--format",
    "json",
    "--output",
    options.reportPath,
    "--exit-code",
    "0",
    "--quiet",
    "--timeout",
    "5m",
    "--skip-db-update",
    "--skip-java-db-update",
    "--offline-scan",
  ];
  if (options.noNetwork) {
    // Renamed in 0.53; an unknown version is taken to be a current one.
    args.push(version && !atLeast(version, 0, 53) ? "--skip-policy-update" : "--skip-check-update");
    args.push("--misconfig-scanners", TRIVY_OFFLINE_MISCONFIG_SCANNERS.join(","));
  }
  if (options.untrusted) {
    if (!options.emptyConfigPath || !options.emptyIgnorePath) {
      throw new Error("trivyArgs: an untrusted run needs the empty configuration and ignore files");
    }
    args.push("--config", options.emptyConfigPath, "--ignorefile", options.emptyIgnorePath);
  }
  if (atLeast(version, 0, 63)) args.push("--disable-telemetry", "--skip-version-check");
  args.push(options.root);
  return args;
}

/** Environment of a Trivy run (on top of PATH/HOME/LANG/TMPDIR). */
export function trivyEnv(noNetwork: boolean): Record<string, string> {
  const env: Record<string, string> = {
    // Honoured as flags by every release that has them, ignored by others.
    TRIVY_DISABLE_TELEMETRY: "true",
    TRIVY_SKIP_VERSION_CHECK: "true",
    TRIVY_NO_PROGRESS: "true",
  };
  if (noNetwork) {
    // A second guard: should any code path still try the network, the
    // request goes to a closed local port and fails.
    for (const key of ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) {
      env[key] = DEAD_PROXY;
    }
    env.NO_PROXY = "";
    env.no_proxy = "";
  }
  return env;
}

// ---------------------------------------------------------------------------
// Check ids and the map to the built-in IaC rules
// ---------------------------------------------------------------------------

/**
 * The stable form of a Trivy check id. Trivy has reported the same check as
 * `KSV017` / `AVD-KSV-0017` (ID / AVDID, up to 0.67) and as `KSV-0017`
 * (later), `DS002` / `DS-0002`, `AVD-AWS-0086` / `AWS-0086`. All map to
 * `<PREFIX>-<digits>` with at least four digits (`KSV-0017`, `DS-0002`,
 * `AWS-0086`, `KSV-01010`). Another id (a custom check) is kept when it is a
 * short plain token, else undefined.
 */
export function canonicalTrivyId(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const value = raw.trim();
  if (value.length === 0 || value.length > 64) return undefined;
  const match = /^(?:AVD-)?([A-Za-z]{2,10})-?(\d{1,6})$/i.exec(value);
  if (match) {
    const prefix = (match[1] as string).toUpperCase();
    const digits = match[2] as string;
    return `${prefix}-${digits.length >= 4 ? digits : digits.padStart(4, "0")}`;
  }
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value) ? value : undefined;
}

export interface TrivyCheckMapping {
  /** Built-in rules that report the same weakness (any of them absorbs the result). */
  builtin: readonly string[];
  /** The CWE of those rules (they share one), given to the Trivy finding. */
  cwe: string;
}

/**
 * Trivy checks that report what a built-in IaC rule reports. A Trivy result
 * of one of these checks that overlaps a hit of a listed rule in the same
 * file is folded into the built-in finding, which keeps its rule id and
 * fingerprint (see `mergeTrivyIntoBuiltin`). Every other Trivy result is a
 * finding of its own with CWE-16 (Configuration), so it never merges with an
 * unrelated built-in finding that happens to share a CWE.
 *
 * Only pairs that test the same condition are listed; for example KSV-0030
 * ("seccomp profile not set") is not k8s-seccomp-unconfined ("explicitly
 * unconfined"). `trivy.test.ts` checks that each rule exists and has the CWE.
 */
export const TRIVY_BUILTIN_MAP: Readonly<Record<string, TrivyCheckMapping>> = {
  // Dockerfile
  "DS-0001": { builtin: ["dockerfile-latest-tag", "dockerfile-untagged-base-image"], cwe: "CWE-1104" },
  "DS-0002": { builtin: ["dockerfile-no-user", "dockerfile-user-root"], cwe: "CWE-250" },
  "DS-0004": { builtin: ["dockerfile-expose-ssh"], cwe: "CWE-284" },
  "DS-0010": { builtin: ["dockerfile-sudo"], cwe: "CWE-250" },
  "DS-0031": { builtin: ["dockerfile-secret-env"], cwe: "CWE-798" },
  // Kubernetes
  "KSV-0001": { builtin: ["k8s-allow-privilege-escalation"], cwe: "CWE-269" },
  "KSV-0003": { builtin: ["k8s-capabilities-not-dropped"], cwe: "CWE-250" },
  "KSV-0004": { builtin: ["k8s-capabilities-not-dropped"], cwe: "CWE-250" },
  "KSV-0005": { builtin: ["k8s-cap-add-critical"], cwe: "CWE-250" },
  "KSV-0006": { builtin: ["k8s-hostpath-mount"], cwe: "CWE-552" },
  "KSV-0008": { builtin: ["k8s-host-network"], cwe: "CWE-250" },
  "KSV-0009": { builtin: ["k8s-host-network"], cwe: "CWE-250" },
  "KSV-0010": { builtin: ["k8s-host-network"], cwe: "CWE-250" },
  "KSV-0011": { builtin: ["k8s-missing-resource-limits"], cwe: "CWE-770" },
  "KSV-0012": { builtin: ["k8s-run-as-root"], cwe: "CWE-250" },
  "KSV-0013": { builtin: ["k8s-image-latest-tag"], cwe: "CWE-1104" },
  "KSV-0014": { builtin: ["k8s-readonly-rootfs-disabled"], cwe: "CWE-732" },
  "KSV-0017": { builtin: ["k8s-privileged-container"], cwe: "CWE-250" },
  "KSV-0018": { builtin: ["k8s-missing-resource-limits"], cwe: "CWE-770" },
  "KSV-0022": { builtin: ["k8s-cap-add-elevated", "k8s-cap-add-critical"], cwe: "CWE-250" },
  "KSV-0023": { builtin: ["k8s-hostpath-mount", "k8s-hostpath-sensitive-dir"], cwe: "CWE-552" },
  "KSV-0026": { builtin: ["k8s-unsafe-sysctl"], cwe: "CWE-269" },
  "KSV-0027": { builtin: ["k8s-proc-mount-unmasked"], cwe: "CWE-200" },
  "KSV-0036": { builtin: ["k8s-automount-sa-token"], cwe: "CWE-269" },
  "KSV-0041": { builtin: ["k8s-rbac-secrets-access"], cwe: "CWE-732" },
  "KSV-0043": { builtin: ["k8s-rbac-escalation-verbs"], cwe: "CWE-269" },
  "KSV-0044": { builtin: ["k8s-rbac-wildcard"], cwe: "CWE-732" },
  "KSV-0045": { builtin: ["k8s-rbac-wildcard"], cwe: "CWE-732" },
  "KSV-0046": { builtin: ["k8s-rbac-wildcard"], cwe: "CWE-732" },
  "KSV-0050": { builtin: ["k8s-rbac-escalation-verbs"], cwe: "CWE-269" },
  "KSV-0104": { builtin: ["k8s-seccomp-unconfined"], cwe: "CWE-693" },
  "KSV-0105": { builtin: ["k8s-run-as-root"], cwe: "CWE-250" },
  "KSV-0111": { builtin: ["k8s-rbac-cluster-admin-binding"], cwe: "CWE-269" },
  "KSV-0112": { builtin: ["k8s-rbac-wildcard"], cwe: "CWE-732" },
  "KSV-0113": { builtin: ["k8s-rbac-secrets-access"], cwe: "CWE-732" },
  "KSV-0119": { builtin: ["k8s-cap-add-critical", "k8s-cap-add-elevated"], cwe: "CWE-250" },
  "KSV-0120": { builtin: ["k8s-cap-add-critical", "k8s-cap-add-elevated"], cwe: "CWE-250" },
  "KSV-0122": { builtin: ["k8s-rbac-anonymous-subject"], cwe: "CWE-306" },
  "KSV-01011": { builtin: ["k8s-rbac-authenticated-subject"], cwe: "CWE-285" },
  // Terraform: AWS
  "AWS-0012": { builtin: ["tf-cloudfront-allow-http"], cwe: "CWE-319" },
  "AWS-0013": { builtin: ["tf-cloudfront-outdated-tls"], cwe: "CWE-326" },
  "AWS-0016": { builtin: ["tf-cloudtrail-logging-disabled"], cwe: "CWE-778" },
  "AWS-0028": { builtin: ["tf-ec2-imdsv1"], cwe: "CWE-918" },
  "AWS-0047": { builtin: ["tf-lb-outdated-ssl-policy"], cwe: "CWE-326" },
  "AWS-0054": { builtin: ["tf-lb-http-listener"], cwe: "CWE-319" },
  "AWS-0057": {
    builtin: ["tf-iam-wildcard", "tf-iam-wildcard-with-deny", "tf-iam-service-wildcard"],
    cwe: "CWE-732",
  },
  "AWS-0065": { builtin: ["tf-kms-rotation-disabled", "tf-kms-rotation-not-enabled"], cwe: "CWE-320" },
  "AWS-0086": { builtin: ["tf-s3-public-access-block-disabled"], cwe: "CWE-732" },
  "AWS-0087": { builtin: ["tf-s3-public-access-block-disabled"], cwe: "CWE-732" },
  "AWS-0091": { builtin: ["tf-s3-public-access-block-disabled"], cwe: "CWE-732" },
  "AWS-0092": { builtin: ["tf-public-s3-acl"], cwe: "CWE-732" },
  "AWS-0093": { builtin: ["tf-s3-public-access-block-disabled"], cwe: "CWE-732" },
  "AWS-0107": { builtin: ["tf-sg-open-ssh", "tf-sg-admin-port-open"], cwe: "CWE-284" },
  "AWS-0130": { builtin: ["tf-ec2-imdsv1"], cwe: "CWE-918" },
  "AWS-0180": { builtin: ["tf-rds-publicly-accessible"], cwe: "CWE-668" },
  // Terraform: Azure
  "AZU-0007": { builtin: ["tf-azure-storage-public-access"], cwe: "CWE-732" },
  "AZU-0008": { builtin: ["tf-azure-https-only-disabled"], cwe: "CWE-319" },
  "AZU-0011": { builtin: ["tf-outdated-tls-version"], cwe: "CWE-326" },
  "AZU-0012": { builtin: ["tf-azure-network-default-allow"], cwe: "CWE-284" },
  // Terraform: Google Cloud
  "GCP-0001": { builtin: ["tf-gcp-public-bucket-acl", "tf-gcp-public-member"], cwe: "CWE-732" },
  "GCP-0015": { builtin: ["tf-db-ssl-not-required"], cwe: "CWE-319" },
};

/** CWE of a Trivy check that no built-in rule maps to: CWE-16, Configuration. */
export const TRIVY_DEFAULT_CWE = "CWE-16";

/** Rule id prefix of Trivy findings (`trivy:KSV-0017`). */
export const TRIVY_RULE_PREFIX = "trivy:";

/**
 * Fold Trivy findings of mapped checks into the built-in findings they
 * duplicate: same file, overlapping lines and a rule listed for the check.
 * The built-in finding keeps its rule id, fingerprint, location and
 * evidence; it takes the higher severity and confidence and lists both
 * engines (and rules). Trivy findings that found no partner are returned
 * unchanged in `remaining`.
 */
export function mergeTrivyIntoBuiltin(
  builtin: readonly Finding[],
  trivy: readonly Finding[],
): { builtin: Finding[]; remaining: Finding[]; merged: number } {
  const result = [...builtin];
  const byFile = new Map<string, number[]>();
  result.forEach((finding, index) => {
    if (finding.kind !== "finding" || finding.status === "suppressed") return;
    if (finding.provenance.engine !== "builtin-rules") return;
    const list = byFile.get(finding.file);
    if (list) list.push(index);
    else byFile.set(finding.file, [index]);
  });
  const remaining: Finding[] = [];
  let merged = 0;
  for (const finding of trivy) {
    const id = finding.ruleId.startsWith(TRIVY_RULE_PREFIX)
      ? finding.ruleId.slice(TRIVY_RULE_PREFIX.length)
      : finding.ruleId;
    const mapping = Object.prototype.hasOwnProperty.call(TRIVY_BUILTIN_MAP, id)
      ? TRIVY_BUILTIN_MAP[id]
      : undefined;
    const candidates = mapping ? byFile.get(finding.file) : undefined;
    let target = -1;
    if (mapping && candidates) {
      for (const index of candidates) {
        const existing = result[index] as Finding;
        if (!mapping.builtin.includes(existing.ruleId)) continue;
        if (existing.startLine <= finding.endLine && finding.startLine <= existing.endLine) {
          target = index;
          break;
        }
      }
    }
    if (target < 0) {
      remaining.push(finding);
      continue;
    }
    result[target] = absorbInto(result[target] as Finding, finding);
    merged += 1;
  }
  return { builtin: result, remaining, merged };
}

// ---------------------------------------------------------------------------
// License results (handed to the license model of F10)
// ---------------------------------------------------------------------------

/**
 * One package (or loose license file) with the licenses an external engine
 * reported for it. A plain record: no policy is applied here.
 */
export interface ExternalLicenseRecord {
  engine: "trivy";
  /** `package`: a dependency; `file`: a license text found in a file (`--license-full`). */
  kind: "package" | "file";
  /** Package name; absent for a loose license file and an OS package without a name. */
  package?: string;
  /**
   * Package version. Trivy's license results carry none: it is read from the
   * lockfile (or the package's own package.json) when exactly one version of
   * the package is pinned there, else absent.
   */
  version?: string;
  /** License strings as reported (SPDX ids or expressions, or `CUSTOM LICENSE: ...`), cleaned and capped. */
  licenses: string[];
  /** File relative to the audit root where the package was found, or the license file. */
  file?: string;
  /** Trivy's own category of each license (forbidden, restricted, ..., unknown): informational only. */
  categories?: string[];
}

// ---------------------------------------------------------------------------
// Report parsing
// ---------------------------------------------------------------------------

interface TrivyCodeLine {
  Number?: unknown;
  Content?: unknown;
  IsCause?: unknown;
}

interface TrivyOccurrence {
  Filename?: unknown;
  Location?: { StartLine?: unknown; EndLine?: unknown };
}

interface TrivyMisconfiguration {
  ID?: unknown;
  AVDID?: unknown;
  Title?: unknown;
  Description?: unknown;
  Message?: unknown;
  Resolution?: unknown;
  Severity?: unknown;
  PrimaryURL?: unknown;
  Status?: unknown;
  CauseMetadata?: {
    StartLine?: unknown;
    EndLine?: unknown;
    Code?: { Lines?: unknown };
    Occurrences?: unknown;
  };
}

interface TrivyLicense {
  Category?: unknown;
  PkgName?: unknown;
  FilePath?: unknown;
  Name?: unknown;
}

interface TrivyResultEntry {
  Target?: unknown;
  Class?: unknown;
  Type?: unknown;
  Misconfigurations?: unknown;
  Licenses?: unknown;
}

export interface TrivyParseResult {
  findings: Finding[];
  licenses: ExternalLicenseRecord[];
  warnings: string[];
  /** Config files Trivy reported on (relative paths), whether they had failures or not. */
  configFiles: number;
  /** Results Trivy reported but code-audit did not keep, by reason. */
  dropped: Record<string, number>;
}

/** One line of plain text: control characters replaced, whitespace collapsed, capped. */
export function cleanText(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  let text = "";
  for (const char of value.slice(0, max * 4)) {
    const code = char.codePointAt(0) ?? 0;
    text += code < 0x20 || code === 0x7f || (code >= 0x80 && code < 0xa0) || code === 0x2028 || code === 0x2029 ? " " : char;
  }
  text = text.replace(/\s+/g, " ").trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function severityOf(value: unknown): Severity {
  switch (typeof value === "string" ? value.toUpperCase() : "") {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "MEDIUM":
      return "medium";
    default:
      return "low";
  }
}

/** Hosts a reference URL of a Trivy result may point to. */
const REFERENCE_HOSTS = new Set(["avd.aquasec.com", "github.com"]);

/** `PrimaryURL` when it is an https URL on an allowed host, else undefined. */
export function trivyReference(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > 500) return undefined;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if (url.protocol !== "https:" || url.username || url.password || url.port) return undefined;
  if (!REFERENCE_HOSTS.has(url.hostname.toLowerCase())) return undefined;
  return url.toString();
}

const ARCHIVE_TARGET = /^(.+?\.(?:tgz|tar\.gz|tar|zip)):(.+)$/i;

function countLines(abs: string): number | undefined {
  try {
    const stat = fs.statSync(abs);
    if (!stat.isFile() || stat.size > 8 * 1024 * 1024) return undefined;
    const buffer = fs.readFileSync(abs);
    let lines = 1;
    for (let index = 0; index < buffer.length; index += 1) {
      if (buffer[index] === 0x0a && index < buffer.length - 1) lines += 1;
    }
    return lines;
  } catch {
    return undefined;
  }
}

/** A regular file inside the root, by a path Trivy reported; undefined otherwise. */
function fileInside(root: string, reported: string): { abs: string; rel: string } | "outside" | undefined {
  let abs: string;
  try {
    abs = resolveInside(root, reported);
  } catch (error) {
    if (error instanceof PathJailError) return "outside";
    return undefined;
  }
  try {
    if (!fs.statSync(abs).isFile()) return undefined;
  } catch {
    return undefined;
  }
  const rel = toPosixRelative(root, abs);
  if (rel === "" || rel === ".." || rel.startsWith("../") || path.isAbsolute(rel)) return "outside";
  return { abs, rel };
}

function evidenceOf(misconf: TrivyMisconfiguration, fallback: string): string {
  const lines = misconf.CauseMetadata?.Code?.Lines;
  if (Array.isArray(lines)) {
    for (const entry of lines.slice(0, 200) as TrivyCodeLine[]) {
      if (!entry || typeof entry !== "object" || entry.IsCause !== true) continue;
      const content = cleanText(entry.Content, 400);
      if (content) return content;
    }
  }
  return fallback;
}

/**
 * Convert a parsed Trivy JSON report into findings and license records.
 * `root` must be the canonical audit root. Every entry is checked on its
 * own; a malformed one is dropped (and counted), never fatal.
 */
export function parseTrivyReport(
  document: unknown,
  options: { root: string; version?: string },
): TrivyParseResult {
  const findings: Finding[] = [];
  const licenses: ExternalLicenseRecord[] = [];
  const warnings: string[] = [];
  const dropped: Record<string, number> = {};
  const drop = (reason: string, count = 1): void => {
    dropped[reason] = (dropped[reason] ?? 0) + count;
  };
  let configFiles = 0;

  const results = (document as { Results?: unknown } | null)?.Results;
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    warnings.push("trivy report had an unexpected shape; no results were used");
    return { findings, licenses, warnings, configFiles, dropped };
  }
  if (results === undefined || results === null) {
    // A tree without config files or packages: Trivy omits `Results`.
    return { findings, licenses, warnings, configFiles, dropped };
  }
  if (!Array.isArray(results)) {
    warnings.push("trivy report had no Results array; no results were used");
    return { findings, licenses, warnings, configFiles, dropped };
  }
  if (results.length > MAX_RESULTS) {
    warnings.push(`trivy reported ${results.length} result entries; only the first ${MAX_RESULTS} were read`);
  }

  const seen = new Set<string>();
  const lineCounts = new Map<string, number | undefined>();
  const licenseIndex = new Map<string, ExternalLicenseRecord>();
  const versionLookup = new VersionLookup(options.root);
  let findingLimitWarned = false;
  let licenseLimitWarned = false;

  for (const raw of results.slice(0, MAX_RESULTS) as TrivyResultEntry[]) {
    try {
      if (!raw || typeof raw !== "object") {
        drop("malformed");
        continue;
      }
      const resultClass = typeof raw.Class === "string" ? raw.Class : "";
      const target = typeof raw.Target === "string" ? raw.Target : "";

      if (resultClass === "config") {
        configFiles += 1;
        const misconfigurations = Array.isArray(raw.Misconfigurations) ? raw.Misconfigurations : [];
        for (const entry of misconfigurations as TrivyMisconfiguration[]) {
          if (findings.length >= MAX_MISCONFIG_FINDINGS) {
            if (!findingLimitWarned) {
              warnings.push(`trivy reported more than ${MAX_MISCONFIG_FINDINGS} misconfigurations; the rest were not used`);
              findingLimitWarned = true;
            }
            drop("limit");
            continue;
          }
          try {
            const finding = misconfigurationFinding(entry, target, options, lineCounts, drop);
            if (!finding) continue;
            const key = `${finding.ruleId}\u0000${finding.file}\u0000${finding.startLine}\u0000${finding.endLine}`;
            if (seen.has(key)) {
              drop("duplicate");
              continue;
            }
            seen.add(key);
            findings.push(finding);
          } catch {
            drop("malformed");
          }
        }
        continue;
      }

      if (resultClass === "license" || resultClass === "license-file") {
        const entries = Array.isArray(raw.Licenses) ? raw.Licenses : [];
        for (const entry of entries as TrivyLicense[]) {
          try {
            const outcome = addLicense(entry, target, resultClass, options.root, licenseIndex, versionLookup);
            if (outcome === "limit") {
              if (!licenseLimitWarned) {
                warnings.push(`trivy reported licenses for more than ${MAX_LICENSE_RECORDS} packages; the rest were not used`);
                licenseLimitWarned = true;
              }
              drop("limit");
            } else if (outcome !== "ok") {
              drop(outcome);
            }
          } catch {
            drop("malformed");
          }
        }
        continue;
      }
      // Other classes (vulnerabilities, secrets, custom) are not requested.
    } catch {
      drop("malformed");
    }
  }
  for (const record of licenseIndex.values()) {
    if (record.categories && record.categories.every((category) => category === "")) delete record.categories;
    licenses.push(record);
  }

  const outside = dropped.outside ?? 0;
  if (outside > 0) {
    warnings.push(`${outside} trivy result(s) for paths outside the audit root were dropped`);
  }
  const notInTree = dropped["not-in-tree"] ?? 0;
  if (notInTree > 0) {
    warnings.push(
      `${notInTree} trivy result(s) in files that are not in the audited tree (for example remote Terraform modules) were dropped`,
    );
  }
  return { findings, licenses, warnings, configFiles, dropped };

  function misconfigurationFinding(
    entry: TrivyMisconfiguration,
    target: string,
    context: { root: string; version?: string },
    counts: Map<string, number | undefined>,
    count: (reason: string) => void,
  ): Finding | undefined {
    if (!entry || typeof entry !== "object") {
      count("malformed");
      return undefined;
    }
    // Only failures: `--include-non-failures` in a trivy.yaml adds PASS and
    // EXCEPTION entries.
    if (entry.Status !== undefined && entry.Status !== "FAIL") {
      count("not-failed");
      return undefined;
    }
    const rawId = typeof entry.ID === "string" && entry.ID ? entry.ID : entry.AVDID;
    const id = canonicalTrivyId(rawId);
    if (!id) {
      count("malformed");
      return undefined;
    }

    let confidence: Confidence = "high";
    let note = "";
    let location = target ? fileInside(context.root, target) : undefined;
    let startLine: number | undefined;
    let endLine: number | undefined;
    let fromCause = true;

    if (location === undefined && target) {
      // A file inside an archive (a packaged Helm chart): report the archive.
      const archive = ARCHIVE_TARGET.exec(target);
      if (archive) {
        const outer = fileInside(context.root, archive[1] as string);
        if (outer && outer !== "outside") {
          location = outer;
          note = ` (in ${cleanText(archive[2], 200)} inside the archive)`;
          confidence = "medium";
          fromCause = false;
        }
      }
    }
    if (location === undefined) {
      // A file Trivy fetched (a remote Terraform module): report where the
      // audited tree uses it, when Trivy says so.
      const occurrences = entry.CauseMetadata?.Occurrences;
      if (Array.isArray(occurrences)) {
        for (const occurrence of occurrences.slice(0, 50) as TrivyOccurrence[]) {
          if (!occurrence || typeof occurrence.Filename !== "string") continue;
          const used = fileInside(context.root, occurrence.Filename);
          if (!used || used === "outside") continue;
          location = used;
          startLine = safeLine(occurrence.Location?.StartLine);
          endLine = safeLine(occurrence.Location?.EndLine);
          note = ` (in the module source ${cleanText(target, 200)}, used here)`;
          confidence = "medium";
          fromCause = false;
          break;
        }
      }
    }
    if (location === "outside") {
      count("outside");
      return undefined;
    }
    if (location === undefined) {
      count("not-in-tree");
      return undefined;
    }

    const lineWarnings: string[] = [];
    let range: { startLine: number; endLine: number };
    if (fromCause) {
      const hasStart = entry.CauseMetadata?.StartLine !== undefined && entry.CauseMetadata?.StartLine !== null;
      range = safeLineRange(entry.CauseMetadata?.StartLine, entry.CauseMetadata?.EndLine, (field, value) =>
        lineWarnings.push(`${field} ${String(value).slice(0, 40)}`),
      );
      if (!hasStart) {
        // A check about the file as a whole (no USER instruction): the
        // finding covers the file, so it overlaps a built-in hit anywhere.
        if (!counts.has(location.abs)) counts.set(location.abs, countLines(location.abs));
        const total = counts.get(location.abs);
        range = { startLine: 1, endLine: total ?? 1 };
      }
    } else {
      const start = startLine ?? 1;
      range = { startLine: start, endLine: endLine !== undefined && endLine >= start ? endLine : start };
    }
    if (lineWarnings.length > 0) {
      warnings.push(
        `trivy result ${id} in ${location.rel} has an invalid ${lineWarnings.join(", ")}; line 1 or the start line was used`,
      );
    }

    const mapping = Object.prototype.hasOwnProperty.call(TRIVY_BUILTIN_MAP, id) ? TRIVY_BUILTIN_MAP[id] : undefined;
    const cwe = mapping?.cwe ?? TRIVY_DEFAULT_CWE;
    const title = cleanText(entry.Title, 200) || id;
    const message = redactText(cleanText(entry.Message, 500) || cleanText(entry.Description, 500) || title);
    const reference = trivyReference(entry.PrimaryURL);
    return createFinding({
      ruleId: `${TRIVY_RULE_PREFIX}${id}`,
      title: `Trivy: ${title}`,
      category: "config",
      severity: severityOf(entry.Severity),
      confidence,
      cwe,
      file: location.rel,
      startLine: range.startLine,
      endLine: range.endLine,
      evidence: evidenceOf(entry, cleanText(entry.Message, 400) || id),
      message: `${message}${note}`,
      remediation:
        redactText(cleanText(entry.Resolution, 500)) ||
        "Change the configuration as the Trivy check describes.",
      references: [...(reference ? [reference] : []), cwe],
      provenance: {
        engine: "trivy",
        rule: cleanText(rawId, 64) || id,
        ...(context.version ? { version: context.version } : {}),
      },
    });
  }
}

/** Package versions by lockfile, read with the built-in parsers on demand. */
class VersionLookup {
  private readonly cache = new Map<string, Map<string, Set<string>> | undefined>();

  constructor(private readonly root: string) {}

  /** The single version of `name` pinned in `file`, if there is exactly one. */
  versionOf(file: string, name: string): string | undefined {
    let index = this.cache.get(file);
    if (!this.cache.has(file)) {
      index = this.cache.size < MAX_VERSION_LOOKUP_FILES ? this.read(file) : undefined;
      this.cache.set(file, index);
    }
    if (!index) return undefined;
    const versions = index.get(name) ?? index.get(name.toLowerCase());
    return versions && versions.size === 1 ? [...versions][0] : undefined;
  }

  private read(file: string): Map<string, Set<string>> | undefined {
    const located = fileInside(this.root, file);
    if (!located || located === "outside") return undefined;
    try {
      const stat = fs.statSync(located.abs);
      if (stat.size > MAX_LOOKUP_FILE_BYTES) return undefined;
      const content = fs.readFileSync(located.abs, "utf8");
      const index = new Map<string, Set<string>>();
      const add = (name: string, version: string): void => {
        for (const key of new Set([name, name.toLowerCase()])) {
          const set = index.get(key) ?? new Set<string>();
          set.add(version);
          index.set(key, set);
        }
      };
      if (path.posix.basename(located.rel) === "package.json") {
        // An installed package (node_modules/<name>/package.json).
        const manifest = JSON.parse(content) as { name?: unknown; version?: unknown };
        if (typeof manifest.name === "string" && typeof manifest.version === "string") {
          add(manifest.name, manifest.version);
        }
        return index;
      }
      const parsed = parseLockfile(located.rel, content, { root: this.root });
      for (const pkg of parsed.packages) {
        if (pkg.file !== located.rel) continue;
        add(normalizePackageName(pkg.name, pkg.ecosystem), pkg.version);
        add(pkg.name, pkg.version);
      }
      return index;
    } catch {
      return undefined;
    }
  }
}

function addLicense(
  entry: TrivyLicense,
  target: string,
  resultClass: string,
  root: string,
  index: Map<string, ExternalLicenseRecord>,
  versions: VersionLookup,
): "ok" | "limit" | "malformed" | "outside" {
  if (!entry || typeof entry !== "object") return "malformed";
  const name = cleanText(entry.Name, 200);
  if (!name) return "malformed";
  const kind: ExternalLicenseRecord["kind"] = resultClass === "license-file" ? "file" : "package";
  const pkg = cleanText(entry.PkgName, 214) || undefined;
  if (kind === "package" && !pkg) return "malformed";
  // The file: the license entry's own path, else the result's target when
  // it is a path (not a label such as "OS Packages" or "Node.js").
  const reported = typeof entry.FilePath === "string" && entry.FilePath ? entry.FilePath : target;
  let file: string | undefined;
  if (reported) {
    const located = fileInside(root, reported);
    if (located === "outside") return "outside";
    if (located) file = located.rel;
  }
  if (kind === "file" && !file) return "malformed";
  const key = `${kind}\u0000${file ?? ""}\u0000${pkg ?? ""}`;
  let record = index.get(key);
  if (!record) {
    if (index.size >= MAX_LICENSE_RECORDS) return "limit";
    const version = kind === "package" && file && pkg ? versions.versionOf(file, pkg) : undefined;
    record = {
      engine: "trivy",
      kind,
      ...(pkg ? { package: pkg } : {}),
      ...(version ? { version } : {}),
      licenses: [],
      ...(file ? { file } : {}),
    };
    index.set(key, record);
  }
  if (!record.licenses.includes(name) && record.licenses.length < MAX_LICENSES_PER_RECORD) {
    record.licenses.push(name);
    // Parallel to `licenses`; dropped at the end when Trivy gave none.
    (record.categories ??= []).push(cleanText(entry.Category, 40));
  }
  return "ok";
}

// ---------------------------------------------------------------------------
// trivy:ignore comments
// ---------------------------------------------------------------------------

const IAC_FILE = /(?:^|\/)(?:[^/]*dockerfile[^/]*|containerfile[^/]*|[^/]+\.(?:tf|tfvars|hcl|ya?ml|json|tpl))$/i;

/**
 * Files of the inventory that carry `trivy:ignore` comments, which Trivy
 * honours (no flag turns that off) and the built-in rules do not. At most
 * `maxFiles` IaC-looking files of at most 2 MiB each, `maxBytes` in all, are
 * read.
 */
export function filesWithTrivyIgnore(
  files: ReadonlyArray<{ relPath: string; absPath: string; size: number }>,
  maxFiles = 5_000,
  maxBytes = 64 * 1024 * 1024,
): string[] {
  const found: string[] = [];
  let read = 0;
  let bytes = 0;
  for (const file of files) {
    if (read >= maxFiles || bytes >= maxBytes) break;
    if (file.size > 2 * 1024 * 1024 || !IAC_FILE.test(file.relPath)) continue;
    read += 1;
    bytes += file.size;
    try {
      if (fs.readFileSync(file.absPath, "utf8").includes("trivy:ignore")) found.push(file.relPath);
    } catch {
      // unreadable: nothing to report
    }
  }
  return found;
}

// ---------------------------------------------------------------------------
// Running Trivy
// ---------------------------------------------------------------------------

export interface TrivyResult {
  findings: Finding[];
  licenses: ExternalLicenseRecord[];
  warnings: string[];
  outcome: ExternalRunOutcome;
  /** True when Trivy ran and its report was read. */
  ok: boolean;
  /** Config files Trivy reported on. */
  configFiles: number;
  /** The arguments Trivy was run with (the report path replaced by `<report>`). */
  args: string[];
}

/**
 * Run `trivy fs` over the audit root for misconfigurations and licenses and
 * convert its report. A failing, slow or missing tool never fails the scan:
 * `ok` is false and a warning says why.
 */
export async function runTrivy(options: {
  root: string;
  toolPath: string;
  version?: string;
  /** No network (`--offline`). */
  offline?: boolean;
  /** Do not read the repository's Trivy configuration; no network. */
  untrusted?: boolean;
  timeoutMs?: number;
  maxOutputBytes?: number;
}): Promise<TrivyResult> {
  const warnings: string[] = [];
  const untrusted = options.untrusted === true;
  const noNetwork = options.offline === true || untrusted;
  let realRoot: string;
  try {
    realRoot = validateAuditRoot(options.root, { allowSensitive: true }).root;
  } catch (error) {
    return {
      findings: [],
      licenses: [],
      warnings: [`trivy was not run: ${error instanceof Error ? error.message : String(error)}`],
      outcome: { exitCode: -1, timedOut: false, truncated: false, stdout: "", stderr: "" },
      ok: false,
      configFiles: 0,
      args: [],
    };
  }

  // A private directory (mode 0700) for the report and the empty
  // configuration files; swept by a later run if this one is killed.
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-trivy-"));
  const reportPath = path.join(workDir, "report.json");
  const emptyConfigPath = path.join(workDir, "trivy.yaml");
  const emptyIgnorePath = path.join(workDir, "trivyignore");
  const registration = registerCleanup([workDir]);
  let released = false;
  const cleanup = {
    track: registration.track,
    release: (): void => {
      if (released) return;
      released = true;
      registration.release();
    },
  };
  let args: string[];
  let result: Awaited<ReturnType<typeof runTool>>;
  try {
    if (untrusted) {
      fs.writeFileSync(emptyConfigPath, "{}\n", { mode: 0o600 });
      fs.writeFileSync(emptyIgnorePath, "", { mode: 0o600 });
    }
    args = trivyArgs({
      root: realRoot,
      reportPath,
      noNetwork,
      untrusted,
      ...(untrusted ? { emptyConfigPath, emptyIgnorePath } : {}),
      ...(options.version ? { version: options.version } : {}),
    });
    result = await runTool(options.toolPath, args, {
      // The repository's trivy.yaml and .trivyignore are read from the
      // working directory: the root normally, a private directory with
      // --untrusted (where --config and --ignorefile name empty files too).
      cwd: untrusted ? workDir : realRoot,
      timeoutMs: options.timeoutMs ?? TRIVY_TIMEOUT_MS,
      maxOutputBytes: options.maxOutputBytes ?? 1024 * 1024,
      env: trivyEnv(noNetwork),
      onSpawn: cleanup.track,
    });
  } catch (error) {
    cleanup.release();
    throw error;
  }
  const shownArgs = args.map((arg) =>
    arg === reportPath ? "<report>" : arg === emptyConfigPath ? "<empty-config>" : arg === emptyIgnorePath ? "<empty-ignorefile>" : arg,
  );
  const outcome: ExternalRunOutcome = {
    exitCode: result.exitCode,
    timedOut: result.timedOut,
    truncated: result.truncated,
    stdout: result.stdout,
    stderr: result.stderr,
  };
  const fail = (message: string): TrivyResult => {
    cleanup.release();
    warnings.push(message);
    return { findings: [], licenses: [], warnings, outcome, ok: false, configFiles: 0, args: shownArgs };
  };

  if (result.timedOut) return fail("trivy timed out; its results were not used");
  if (result.exitCode !== 0) {
    const detail = redactText(cleanText(lastLines(result.stderr), 300));
    return fail(
      `trivy exited with code ${result.exitCode}; its results were not used${detail ? ` (${detail})` : ""}`,
    );
  }

  let document: unknown;
  try {
    const stat = fs.lstatSync(reportPath);
    if (!stat.isFile()) return fail("trivy did not write a regular report file; its results were not used");
    if (stat.size > MAX_REPORT_BYTES) {
      return fail(`trivy report is larger than ${MAX_REPORT_BYTES / (1024 * 1024)} MiB; its results were not used`);
    }
    document = JSON.parse(fs.readFileSync(reportPath, "utf8"));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return fail(
      code === "ENOENT"
        ? "trivy wrote no report; its results were not used"
        : `trivy report could not be parsed: ${cleanText(error instanceof Error ? error.message : String(error), 200)}`,
    );
  } finally {
    // Removes the report and the empty configuration files.
    cleanup.release();
  }

  const parsed = parseTrivyReport(document, {
    root: realRoot,
    ...(options.version ? { version: options.version } : {}),
  });
  for (const warning of parsed.warnings) warnings.push(warning);
  return {
    findings: parsed.findings,
    licenses: parsed.licenses,
    warnings,
    outcome,
    ok: true,
    configFiles: parsed.configFiles,
    args: shownArgs,
  };
}

function lastLines(text: string): string {
  const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
  return lines.slice(-2).join(" ");
}
