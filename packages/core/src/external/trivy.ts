import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { computeFingerprint, createFinding, type Confidence, type Finding, type Severity } from "../finding.js";
import { PathJailError, resolveInside, toPosixRelative, validateAuditRoot } from "../pathJail.js";
import { redactText, splitLines } from "../redact.js";
import { normalizePackageName, parseLockfile } from "../sca.js";
import { registerCleanup } from "./cleanup.js";
import { safeLine, safeLineRange } from "./lines.js";
import { exitDescription, runTool } from "./run.js";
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
 * Trivy runs twice in parallel, one scanner each and each with its own time
 * limit, so that a failure or timeout of the license scan (for example Trivy
 * refusing to start the jar analyzer without its Java database) never costs
 * the misconfiguration results, and the other way round.
 *
 * Flags (verified against the Trivy CLI reference, `trivy filesystem`, of
 * v0.50 to v0.76; see docs/engines.md):
 *   fs --scanners misconfig|license --format json --output <file>
 *      --exit-code 0 --quiet --timeout 5m
 *      --skip-db-update --skip-java-db-update --offline-scan
 *   misconfig run: --misconfig-scanners <default scanners without terraform
 *      and ansible> (+ terraform with --trivy-terraform; + ansible online on
 *      Trivy >= 0.69)
 *   misconfig run without network (--offline or --untrusted):
 *      --skip-check-update (Trivy < 0.51: --skip-policy-update)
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
/** Files larger than this are not read to check or move a reported line. */
const MAX_LINE_LOOKUP_BYTES = 8 * 1024 * 1024;
/** Default time limit of a Trivy run (milliseconds). */
export const TRIVY_TIMEOUT_MS = 330_000;

/**
 * Misconfiguration scanners always passed: the default list of every Trivy
 * release from 0.50 to 0.76 without `terraform` (and without `ansible`, a
 * default since 0.69). Trivy's Terraform scanner fetches remote modules named
 * in the scanned files (git, https, ssh, registries) with the user's own git
 * and ssh configuration and has no switch to turn that off; the built-in
 * Terraform rules cover Terraform. `--trivy-terraform` adds it back (online,
 * trusted scans only).
 */
export const TRIVY_MISCONFIG_SCANNERS = [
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

export type TrivyScanner = "misconfig" | "license";

export interface TrivyArgsOptions {
  root: string;
  /** Which of the two runs. */
  scanner: TrivyScanner;
  /** Also run Trivy's Terraform scanner (`--trivy-terraform`; never without network). */
  terraform?: boolean;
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
  /** A cache directory of the run's own (`--cache-dir`). */
  cacheDir?: string;
}

/** The argument list of a Trivy run; see the comment at the top of the file. */
export function trivyArgs(options: TrivyArgsOptions): string[] {
  const version = parseTrivyVersion(options.version);
  if (options.terraform && (options.noNetwork || options.untrusted)) {
    throw new Error("trivyArgs: the Terraform scanner needs network and a trusted repository");
  }
  const args = [
    "fs",
    "--scanners",
    options.scanner,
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
  if (options.scanner === "misconfig") {
    const scanners: string[] = [...TRIVY_MISCONFIG_SCANNERS];
    if (options.terraform) scanners.push("terraform");
    // Ansible is a scanner since 0.69; only online and trusted, as it was
    // not reviewed for network use.
    if (!options.noNetwork && !options.untrusted && atLeast(version, 0, 69)) scanners.push("ansible");
    args.push("--misconfig-scanners", scanners.join(","));
    if (options.noNetwork) {
      // `--skip-check-update` exists since 0.51 (`--skip-policy-update`
      // remains a deprecated alias); an unknown version is taken to be a
      // current one.
      args.push(version && !atLeast(version, 0, 51) ? "--skip-policy-update" : "--skip-check-update");
    }
  }
  if (options.untrusted) {
    if (!options.emptyConfigPath || !options.emptyIgnorePath) {
      throw new Error("trivyArgs: an untrusted run needs the empty configuration and ignore files");
    }
    args.push("--config", options.emptyConfigPath, "--ignorefile", options.emptyIgnorePath);
  }
  if (options.cacheDir) args.push("--cache-dir", options.cacheDir);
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

/**
 * Trivy checks that test the same condition as a built-in IaC rule (a
 * finding or a hotspot rule). A Trivy result of one of these checks whose
 * lines overlap a hit of a listed rule in the same file is folded into that
 * hit (see `mergeTrivyIntoBuiltin`); nothing else is ever merged. Pairs that
 * only overlap in part are not listed: KSV-0030 ("seccomp profile not set")
 * is not k8s-seccomp-unconfined ("explicitly unconfined"), KSV-0023 (any
 * hostPath) is not k8s-hostpath-mount (host root or runtime socket), KSV-0050
 * (manage RBAC resources) is not k8s-rbac-escalation-verbs, AWS-0016 (log
 * validation) is not tf-cloudtrail-logging-disabled (logging or validation).
 * `trivy.test.ts` checks that each listed rule exists.
 */
export const TRIVY_BUILTIN_MAP: Readonly<Record<string, readonly string[]>> = {
  // Dockerfile
  "DS-0001": ["dockerfile-latest-tag", "dockerfile-untagged-base-image"],
  "DS-0002": ["dockerfile-no-user", "dockerfile-user-root"],
  "DS-0004": ["dockerfile-expose-ssh"],
  "DS-0010": ["dockerfile-sudo"],
  "DS-0031": ["dockerfile-secret-env"],
  // Kubernetes
  "KSV-0001": ["k8s-allow-privilege-escalation"],
  "KSV-0003": ["k8s-capabilities-not-dropped"],
  "KSV-0004": ["k8s-capabilities-not-dropped"],
  "KSV-0005": ["k8s-cap-add-critical"],
  "KSV-0006": ["k8s-hostpath-mount"],
  "KSV-0008": ["k8s-host-network"],
  "KSV-0009": ["k8s-host-network"],
  "KSV-0010": ["k8s-host-network"],
  "KSV-0011": ["k8s-missing-resource-limits"],
  "KSV-0012": ["k8s-run-as-root"],
  "KSV-0013": ["k8s-image-latest-tag"],
  "KSV-0014": ["k8s-readonly-rootfs-disabled"],
  "KSV-0017": ["k8s-privileged-container"],
  "KSV-0018": ["k8s-missing-resource-limits"],
  "KSV-0022": ["k8s-cap-add-elevated", "k8s-cap-add-critical"],
  "KSV-0026": ["k8s-unsafe-sysctl"],
  "KSV-0027": ["k8s-proc-mount-unmasked"],
  "KSV-0036": ["k8s-automount-sa-token"],
  "KSV-0041": ["k8s-rbac-secrets-access"],
  "KSV-0043": ["k8s-rbac-escalation-verbs"],
  "KSV-0044": ["k8s-rbac-wildcard"],
  "KSV-0045": ["k8s-rbac-wildcard"],
  "KSV-0046": ["k8s-rbac-wildcard"],
  "KSV-0104": ["k8s-seccomp-unconfined"],
  "KSV-0105": ["k8s-run-as-root"],
  "KSV-0111": ["k8s-rbac-cluster-admin-binding"],
  "KSV-0112": ["k8s-rbac-wildcard"],
  "KSV-0113": ["k8s-rbac-secrets-access"],
  "KSV-0119": ["k8s-cap-add-critical", "k8s-cap-add-elevated"],
  "KSV-0120": ["k8s-cap-add-critical", "k8s-cap-add-elevated"],
  "KSV-0122": ["k8s-rbac-anonymous-subject"],
  "KSV-01011": ["k8s-rbac-authenticated-subject"],
  // Terraform: AWS
  "AWS-0012": ["tf-cloudfront-allow-http"],
  "AWS-0013": ["tf-cloudfront-outdated-tls"],
  "AWS-0028": ["tf-ec2-imdsv1"],
  "AWS-0047": ["tf-lb-outdated-ssl-policy"],
  "AWS-0054": ["tf-lb-http-listener"],
  "AWS-0057": ["tf-iam-wildcard", "tf-iam-wildcard-with-deny", "tf-iam-service-wildcard"],
  "AWS-0065": ["tf-kms-rotation-disabled", "tf-kms-rotation-not-enabled"],
  "AWS-0086": ["tf-s3-public-access-block-disabled"],
  "AWS-0087": ["tf-s3-public-access-block-disabled"],
  "AWS-0091": ["tf-s3-public-access-block-disabled"],
  "AWS-0092": ["tf-public-s3-acl"],
  "AWS-0093": ["tf-s3-public-access-block-disabled"],
  "AWS-0107": ["tf-sg-open-ssh", "tf-sg-admin-port-open"],
  "AWS-0130": ["tf-ec2-imdsv1"],
  "AWS-0180": ["tf-rds-publicly-accessible"],
  // Terraform: Azure
  "AZU-0007": ["tf-azure-storage-public-access"],
  "AZU-0008": ["tf-azure-https-only-disabled"],
  "AZU-0011": ["tf-outdated-tls-version"],
  "AZU-0012": ["tf-azure-network-default-allow"],
  // Terraform: Google Cloud
  "GCP-0001": ["tf-gcp-public-bucket-acl", "tf-gcp-public-member"],
  "GCP-0015": ["tf-db-ssl-not-required"],
};

/** CWE of every Trivy finding of its own: CWE-16, Configuration. */
export const TRIVY_DEFAULT_CWE = "CWE-16";

/** Rule id prefix of Trivy findings (`trivy:KSV-0017`). */
export const TRIVY_RULE_PREFIX = "trivy:";

/** Built-in rules a Trivy rule id (`trivy:KSV-0017`) may fold into. */
export function trivyPartnerRules(ruleId: string): readonly string[] {
  const id = ruleId.startsWith(TRIVY_RULE_PREFIX) ? ruleId.slice(TRIVY_RULE_PREFIX.length) : ruleId;
  return Object.prototype.hasOwnProperty.call(TRIVY_BUILTIN_MAP, id) ? (TRIVY_BUILTIN_MAP[id] as readonly string[]) : [];
}

/**
 * True for a Trivy result without a line of its own in the reported file: a
 * check about the file as a whole (Trivy gave no line), a file inside an
 * archive, a remote module placed at its call. Such a result never folds.
 */
export function isUnplacedTrivyFinding(finding: Finding): boolean {
  return (finding.provenance as { unplaced?: unknown }).unplaced === true;
}

function rulesOf(finding: Finding): string[] {
  const rules = (finding.provenance as { rules?: unknown }).rules;
  if (Array.isArray(rules) && rules.length > 0) {
    return rules.filter((rule): rule is string => typeof rule === "string");
  }
  return [finding.provenance.rule ?? finding.ruleId];
}

const SEVERITY_RANK: Record<Severity, number> = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };

/**
 * Record Trivy result `trivy` on built-in hit `target`. Everything that
 * identifies the hit stays: rule id, fingerprint, kind, location, evidence,
 * status, confidence and the merges already made. Only the severity can rise
 * (to Trivy's), `trivy` is added to `provenance.engines` and the Trivy rule
 * id to `provenance.rules`.
 */
function attachTrivy(target: Finding, trivy: Finding): Finding {
  const engines = [
    ...new Set([target.provenance.engine, ...(target.provenance.engines ?? []), "trivy"]),
  ];
  const rules = [...new Set([...rulesOf(target), trivy.ruleId])].slice(0, 100);
  return {
    ...target,
    severity: SEVERITY_RANK[trivy.severity] > SEVERITY_RANK[target.severity] ? trivy.severity : target.severity,
    provenance: { ...target.provenance, engines, rules },
  };
}

/** Trivy ranges a built-in hit may fold into without a resource name, at most (lines). */
export const TRIVY_FOLD_MAX_RANGE = 50;

/**
 * The Terraform block (`aws_s3_bucket.logs`, `module.bucket`,
 * `data.aws_iam_policy_document.p`) that contains line `line` of `text`, by
 * its unindented opening line; undefined outside any block or for another
 * kind of file.
 */
export function terraformResourceAt(text: string, line: number): string | undefined {
  const lines = text.split(/\r?\n/);
  if (line < 1 || line > lines.length) return undefined;
  for (let index = line - 1; index >= 0; index -= 1) {
    const current = lines[index] as string;
    const match = /^(resource|data|module)\s+"([^"\s]{1,200})"(?:\s+"([^"\s]{1,200})")?\s*\{/.exec(current);
    if (match) {
      if (match[1] === "module") return `module.${match[2]}`;
      if (!match[3]) return undefined;
      return match[1] === "data" ? `data.${match[2]}.${match[3]}` : `${match[2]}.${match[3]}`;
    }
    // Another top-level block closed or opened above: the line is outside.
    if (index < line - 1 && /^\}/.test(current)) return undefined;
  }
  return undefined;
}

export interface TrivyFoldOptions {
  /** The run's `--min-confidence`: a partner below it is not counted, so nothing folds into it. */
  minConfidence: Confidence;
  /** The Terraform resource around a line of a file of the root, when it can be told. */
  resourceAt?: (file: string, line: number) => string | undefined;
}

const CONFIDENCE_RANK: Record<Confidence, number> = { low: 1, medium: 2, high: 3 };

/**
 * True when built-in hit `hit` is at the place of Trivy result `trivy`.
 * When Trivy names the resource (`CauseMetadata.Resource`) and the hit's own
 * resource can be told, both must be the same resource and the lines must
 * overlap. Otherwise the hit's line must lie inside Trivy's range, and that
 * range must cover at most `TRIVY_FOLD_MAX_RANGE` lines (a range over a whole
 * Pod would cover the containers of others).
 */
function samePlace(hit: Finding, trivy: Finding, resourceAt: TrivyFoldOptions["resourceAt"]): boolean {
  const resource = (trivy.provenance as { resource?: unknown }).resource;
  if (typeof resource === "string" && resource && resourceAt) {
    const own = resourceAt(hit.file, hit.startLine);
    if (own !== undefined) {
      return own === resource && hit.startLine <= trivy.endLine && trivy.startLine <= hit.endLine;
    }
  }
  return (
    hit.startLine >= trivy.startLine &&
    hit.startLine <= trivy.endLine &&
    trivy.endLine - trivy.startLine + 1 <= TRIVY_FOLD_MAX_RANGE
  );
}

/** Lines before Trivy's range a hit that does not count may start on and still be named as the related rule. */
const RELATED_LEAD_LINES = 3;

/**
 * True when uncounted hit `hit` sits just before Trivy's range: a built-in
 * hotspot on the `containers:` line or on a resource's opening line, a Trivy
 * range on the list item or the attribute below it. Only used to name
 * `relatedRule`, never to fold. The resource must be the same when both can
 * be told.
 */
function justBefore(hit: Finding, trivy: Finding, resourceAt: TrivyFoldOptions["resourceAt"]): boolean {
  if (hit.startLine >= trivy.startLine || trivy.startLine - hit.startLine > RELATED_LEAD_LINES) return false;
  if (trivy.endLine - trivy.startLine + 1 > TRIVY_FOLD_MAX_RANGE) return false;
  const resource = (trivy.provenance as { resource?: unknown }).resource;
  if (typeof resource === "string" && resource && resourceAt) {
    const own = resourceAt(hit.file, hit.startLine);
    if (own !== undefined && own !== resource) return false;
  }
  return true;
}

/**
 * Fold Trivy results into the built-in findings the map pairs them with,
 * after every other merge and after path context: a Trivy result folds into
 * a hit of a listed rule in the same file, at the same place (`samePlace`),
 * that is a counted finding: kind `finding`, not suppressed, and with a
 * confidence at or above `minConfidence`. A result without a line of its own
 * (`unplaced`) never folds.
 *
 * Every other result stays a finding of its own (`trivy:<ID>`) and is never
 * merged with anything. When it has a partner that does not count (a hotspot,
 * a low-confidence hit) at the same place or just above it (`justBefore`),
 * the partner's rule id is recorded in
 * `provenance.relatedRule`; it takes the partner's CWE when that partner is a
 * finding, else it keeps CWE-16. A result that is folded cannot be demoted by
 * it: only counted findings take results in.
 */
export function mergeTrivyIntoBuiltin(
  findings: readonly Finding[],
  hotspots: readonly Finding[],
  trivy: readonly Finding[],
  options: TrivyFoldOptions,
): { findings: Finding[]; remaining: Finding[]; merged: number; related: number } {
  const result = [...findings];
  const byFile = new Map<string, Array<{ hotspot: boolean; index: number }>>();
  const index = (list: readonly Finding[], hotspot: boolean): void =>
    list.forEach((finding, position) => {
      if (finding.status === "suppressed" || finding.provenance.engine === "trivy") return;
      if (finding.ruleId.startsWith(TRIVY_RULE_PREFIX)) return;
      const entry = byFile.get(finding.file);
      if (entry) entry.push({ hotspot, index: position });
      else byFile.set(finding.file, [{ hotspot, index: position }]);
    });
  index(result, false);
  index(hotspots, true);
  const counted = (finding: Finding): boolean =>
    finding.kind === "finding" && CONFIDENCE_RANK[finding.confidence] >= CONFIDENCE_RANK[options.minConfidence];
  const remaining: Finding[] = [];
  let merged = 0;
  let related = 0;
  for (const finding of trivy) {
    const partners = isUnplacedTrivyFinding(finding) ? [] : trivyPartnerRules(finding.ruleId);
    const candidates = partners.length > 0 ? (byFile.get(finding.file) ?? []) : [];
    let target: number | undefined;
    let uncountedFinding: Finding | undefined;
    let uncountedHotspot: Finding | undefined;
    for (const candidate of candidates) {
      const existing = (candidate.hotspot ? hotspots[candidate.index] : result[candidate.index]) as Finding;
      if (!partners.includes(existing.ruleId)) continue;
      if (!samePlace(existing, finding, options.resourceAt)) {
        // Not at the same place, but just above it: named as related only.
        if (!(!candidate.hotspot && counted(existing)) && justBefore(existing, finding, options.resourceAt)) {
          if (candidate.hotspot || existing.kind === "hotspot") uncountedHotspot ??= existing;
          else uncountedFinding ??= existing;
        }
        continue;
      }
      if (!candidate.hotspot && counted(existing)) {
        target = candidate.index;
        break;
      }
      if (candidate.hotspot || existing.kind === "hotspot") uncountedHotspot ??= existing;
      else uncountedFinding ??= existing;
    }
    if (target !== undefined) {
      result[target] = attachTrivy(result[target] as Finding, finding);
      merged += 1;
      continue;
    }
    const partner = uncountedFinding ?? uncountedHotspot;
    if (!partner) {
      remaining.push(finding);
      continue;
    }
    related += 1;
    const cwe = uncountedFinding?.cwe ?? finding.cwe ?? TRIVY_DEFAULT_CWE;
    remaining.push({
      ...finding,
      cwe,
      references: [...(finding.references ?? []).filter((reference) => reference !== finding.cwe), cwe],
      provenance: { ...finding.provenance, relatedRule: partner.ruleId },
    });
  }
  return { findings: result, remaining, merged, related };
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
   * lockfile Trivy named when exactly one version of the package is pinned
   * there, else absent (never from installed packages in node_modules).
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
    Resource?: unknown;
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
  /**
   * Set when the document is not a Trivy report of a known shape (not an
   * object, `Results` not an array, or no `Results` in a document that does
   * not look like a Trivy report): the run counts as failed, not as empty.
   */
  formatError?: string;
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

/** The cause lines Trivy quoted (`Code.Lines` with `IsCause`), in order. */
function causeLines(misconf: TrivyMisconfiguration): Array<{ number: number; content: string }> {
  const lines = misconf.CauseMetadata?.Code?.Lines;
  const out: Array<{ number: number; content: string }> = [];
  if (!Array.isArray(lines)) return out;
  for (const entry of lines.slice(0, 200) as TrivyCodeLine[]) {
    if (!entry || typeof entry !== "object" || entry.IsCause !== true) continue;
    const number = safeLine(entry.Number);
    if (number === undefined || typeof entry.Content !== "string") continue;
    out.push({ number, content: entry.Content.slice(0, 2000) });
  }
  return out;
}

/** The YAML key a line starts with (`image:`, `- name:`), or undefined. */
function yamlKey(line: string): string | undefined {
  const match = /^(-\s+)?([A-Za-z0-9_./-]{1,100}):(?:\s|$)/.exec(line.trim());
  return match ? `${match[1] ? "- " : ""}${match[2]}:` : undefined;
}

/** Leading spaces of a line. */
function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

/** One YAML document (`---` block) of a Helm template, by 0-based line indexes. */
export interface HelmTemplateDocument {
  start: number;
  end: number;
  /** First line with content (not `---`, not a comment, not only a template expression). */
  first: number;
  /** The literal `kind:` of the document, when it has one. */
  kind?: string;
  /** `metadata.name`, as written (it may hold a template expression). */
  name?: string;
}

/** A Helm template, indexed once per file and run (see `helmTemplatePlace`). */
export interface HelmTemplateIndex {
  lines: readonly string[];
  trimmed: string[];
  indent: number[];
  keys: Array<string | undefined>;
  /** Lines without a template expression, by trimmed text. */
  byText: Map<string, number[]>;
  /** Lines by YAML key. */
  byKey: Map<string, number[]>;
  documents: HelmTemplateDocument[];
}

/**
 * A literal YAML scalar as written after `key:`: the text inside quotes
 * (a `#` there is part of the value), else the text before a ` #` comment.
 */
function yamlScalar(raw: string): string {
  const value = raw.trim();
  const quote = value[0];
  if (quote === '"' || quote === "'") {
    const end = value.indexOf(quote, 1);
    return end > 0 ? value.slice(1, end) : value.slice(1);
  }
  return value.replace(/\s+#.*$/, "").trim();
}

export function indexHelmTemplate(lines: readonly string[]): HelmTemplateIndex {
  const trimmed: string[] = [];
  const indent: number[] = [];
  const keys: Array<string | undefined> = [];
  const byText = new Map<string, number[]>();
  const byKey = new Map<string, number[]>();
  const documents: HelmTemplateDocument[] = [];
  let document: HelmTemplateDocument | undefined;
  let firstFound = false;
  const withContent = new Set<HelmTemplateDocument>();
  let inMetadata = false;
  // Inside a template comment over several lines (`{{- /*` ... `*/}}`, the
  // licence header of Bitnami charts): directive lines, not YAML.
  let inComment = false;
  const limit = Math.min(lines.length, 500_000);
  for (let index = 0; index < limit; index += 1) {
    const line = lines[index] as string;
    const text = line.trim();
    trimmed.push(text);
    indent.push(indentOf(line));
    const opens = /^\{\{-?\s*\/\*/.test(text);
    const directive = inComment || opens;
    if (opens && !/\*\/\s*-?\}\}/.test(text)) inComment = true;
    else if (inComment && /\*\/\s*-?\}\}/.test(text)) inComment = false;
    const key = directive ? undefined : yamlKey(text);
    keys.push(key);
    if (directive) {
      if (!document) {
        document = { start: index, end: limit - 1, first: index };
        documents.push(document);
        firstFound = false;
        inMetadata = false;
      }
      continue;
    }
    if (/^---(?:\s|$)/.test(line)) {
      if (document) document.end = index - 1;
      document = undefined;
      continue;
    }
    if (!document) {
      document = { start: index, end: limit - 1, first: index };
      documents.push(document);
      firstFound = false;
      inMetadata = false;
    }
    if (text && !line.includes("{{")) {
      const list = byText.get(text) ?? [];
      list.push(index);
      byText.set(text, list);
    }
    if (key) {
      const list = byKey.get(key) ?? [];
      list.push(index);
      byKey.set(key, list);
    }
    if (!firstFound && text !== "" && !text.startsWith("#") && !/^\{\{.*\}\}$/.test(text)) {
      document.first = index;
      firstFound = true;
      withContent.add(document);
    }
    if (indentOf(line) === 0 && text) {
      inMetadata = text === "metadata:";
      const kind = /^kind:(.*)$/.exec(text);
      if (kind && document.kind === undefined) {
        const value = yamlScalar(kind[1] as string);
        if (/^[A-Za-z][A-Za-z0-9]{0,62}$/.test(value)) document.kind = value;
      }
    } else if (inMetadata && indentOf(line) === 2 && document.name === undefined) {
      const name = /^name:(.*)$/.exec(text);
      if (name) {
        const value = yamlScalar(name[1] as string);
        if (value) document.name = value;
      }
    }
  }
  // A "document" of template directives, comments and blank lines only (a
  // `{{- if }}` or a licence header before the first `---`) holds no
  // resource: it is not a document.
  const contentful = documents.filter((entry) => withContent.has(entry));
  return { lines, trimmed, indent, keys, byText, byKey, documents: contentful };
}

/** Template lines a Helm result's first cause line is compared at, at most. */
const MAX_HELM_CANDIDATES = 64;

/**
 * Up to `limit` entries of the ascending list `sorted` nearest to `near`
 * that `keep` accepts, found by binary search and walking outwards (a
 * template with 100,000 lines of the same key costs no more than one).
 */
function nearestOf(sorted: readonly number[], near: number, limit: number, keep: (line: number) => unknown): number[] {
  let low = 0;
  let high = sorted.length;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if ((sorted[middle] as number) < near) low = middle + 1;
    else high = middle;
  }
  const out: number[] = [];
  let left = low - 1;
  let right = low;
  let looked = 0;
  while (out.length < limit && (left >= 0 || right < sorted.length) && looked < limit * 64) {
    looked += 1;
    const takeRight =
      right < sorted.length && (left < 0 || (sorted[right] as number) - near <= near - (sorted[left] as number));
    const line = takeRight ? (sorted[right++] as number) : (sorted[left--] as number);
    if (keep(line)) out.push(line);
  }
  return out;
}

/** The kind and name of the rendered resource a Helm result is about, as far as Trivy says. */
export interface HelmResourceHint {
  kind?: string;
  name?: string;
  namespace?: string;
}

/** Kubernetes kinds a Trivy message may name (a `Container 'x'` is not a resource). */
const KUBERNETES_KINDS = new Set(
  [
    "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob",
    "Service", "ConfigMap", "Secret", "ServiceAccount", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding",
    "Ingress", "IngressClass", "NetworkPolicy", "PersistentVolume", "PersistentVolumeClaim", "StorageClass", "Namespace",
    "HorizontalPodAutoscaler", "PodDisruptionBudget", "LimitRange", "ResourceQuota", "PodSecurityPolicy",
    "CustomResourceDefinition", "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration", "PriorityClass",
    "Endpoints", "EndpointSlice", "Gateway", "HTTPRoute",
  ].map((kind) => kind.toLowerCase()),
);

/**
 * The resources a Trivy result may be about: `CauseMetadata.Resource` when
 * it is `Kind/name` (or `Kind/namespace/name`), then every `Kind 'name'` of
 * the message in the forms Trivy 0.76.2 writes: `Container 'c' of Pod
 * 'demo-pod'`, `of 'deployment' 'api' in 'default' namespace`, `container
 * "api" of deployment "api"`, `deployment api in default namespace`. Kinds
 * that are not Kubernetes resources (`Container`) are kept here and skipped
 * by `helmTemplatePlace` unless a document of the template has that kind.
 */
export function helmResourceHints(resource: unknown, message: unknown): HelmResourceHint[] {
  const hints: HelmResourceHint[] = [];
  let namespace: string | undefined;
  if (typeof message === "string") {
    const inNamespace = /\bin\s+['"]?([a-z0-9][a-z0-9-]{0,62})['"]?\s+namespace\b/i.exec(message.slice(0, 1000));
    if (inNamespace) namespace = (inNamespace[1] as string).toLowerCase();
  }
  const push = (kind: string, name: string, ns = namespace): void => {
    hints.push({ kind, name, ...(ns ? { namespace: ns } : {}) });
  };
  if (typeof resource === "string") {
    const match = /^([A-Za-z][A-Za-z0-9]{0,62})\/(?:([^/\s]{1,253})\/)?([^/\s]{1,253})$/.exec(resource.trim());
    if (match) push(match[1] as string, match[3] as string, match[2] ?? namespace);
  }
  if (typeof message === "string") {
    const text = message.slice(0, 1000);
    // The name is matched ahead without consuming it, so `of 'deployment'
    // 'api'` yields `of/deployment` (no kind, skipped) and `deployment/api`.
    for (const match of text.matchAll(/(?:^|[\s(])['"]?([A-Za-z][A-Za-z0-9]{1,62})['"]?(?=\s+(['"])([^'"\s]{1,253})\2)/g)) {
      push(match[1] as string, match[3] as string);
    }
    const plain = /^([A-Za-z][A-Za-z0-9]{1,62}) ([a-z0-9][a-z0-9.-]{0,252}) in /i.exec(text);
    if (plain) push(plain[1] as string, plain[2] as string);
  }
  return hints;
}

/**
 * A stable identity of the rendered resource of a Helm result
 * (`deployment/default/api`): the first hint whose kind is a Kubernetes
 * kind; undefined when Trivy names none.
 */
export function helmResourceIdentity(hints: readonly HelmResourceHint[]): string | undefined {
  const hint = hints.find((entry) => entry.kind && entry.name && KUBERNETES_KINDS.has(entry.kind.toLowerCase()));
  if (!hint) return undefined;
  return `${(hint.kind as string).toLowerCase()}/${hint.namespace ?? ""}/${hint.name}`;
}

/**
 * Where a Helm result belongs in its template. Trivy renders the chart and
 * reports lines of the rendered manifest, whose text and numbering differ
 * from the template's: values are substituted, a `# Source:` line comes
 * first, every `include ... | nindent` expands into several lines and
 * `{{ if }}` blocks disappear, so the offset grows down the file.
 *
 * 1. The documents searched: the `---` blocks whose literal `kind:` is the
 *    rendered resource's (and, when both are literal, whose name is too);
 *    every document when that cannot be told.
 * 2. Candidates: lines of those documents with the first cause line's text
 *    (without a template expression) or its YAML key.
 * 3. Each candidate is scored by how much of the cause block follows it in
 *    order, at the same relative indentation within a few lines (2 for the
 *    same text, 1 for the same key); the reported number only breaks ties.
 *
 * Precision:
 *   - `exact`: the first cause line's text, one best candidate, in the one
 *     document of the rendered resource;
 *   - `inferred`: a best candidate otherwise (by key, or in a document that
 *     could not be confirmed as the resource's);
 *   - `resource`: candidates that cannot be told apart, or none, in a known
 *     document: the document's first line;
 *   - `none`: line 1.
 * The end is the last cause line matched, else the start plus the reported
 * length; both are kept inside the document and the template.
 */
export function helmTemplatePlace(
  causes: ReadonlyArray<{ number: number; content: string }>,
  template: readonly string[] | HelmTemplateIndex,
  reported: { startLine: number; endLine: number },
  hints: readonly HelmResourceHint[] = [],
): { startLine: number; endLine: number; precision: "exact" | "inferred" | "resource" | "none" } {
  const index = Array.isArray(template) ? indexHelmTemplate(template as readonly string[]) : (template as HelmTemplateIndex);
  const total = Math.max(1, index.trimmed.length);
  const none = { startLine: 1, endLine: 1, precision: "none" as const };
  const documents = index.documents;
  if (documents.length === 0) return none;

  // 1. The documents of the rendered resource.
  // A document may hold the resource when its kind is the resource's or
  // cannot be read (templated, or set by an include), and its name is the
  // resource's or cannot be read. The place is confirmed only when exactly
  // one document may hold it and that document's literal kind is the
  // resource's, or when the file has one document: a document whose kind or
  // name is templated never confirms another resource's match.
  let selected = documents;
  let confirmed = documents.length === 1;
  const literalKinds = new Set(documents.map((document) => document.kind?.toLowerCase()).filter(Boolean));
  const literalName = (document: HelmTemplateDocument): boolean => document.name !== undefined && !document.name.includes("{{");
  for (const hint of hints) {
    if (!hint.kind) continue;
    const kind = hint.kind.toLowerCase();
    if (!KUBERNETES_KINDS.has(kind) && !literalKinds.has(kind)) continue;
    const possible = documents.filter(
      (document) =>
        (document.kind === undefined || document.kind.toLowerCase() === kind) &&
        (!hint.name || !literalName(document) || document.name === hint.name),
    );
    if (possible.length === 0) {
      // The resource Trivy names cannot be in any document of the file (a
      // helper rendering another resource): nothing is confirmed.
      confirmed = false;
      continue;
    }
    selected = possible;
    confirmed = documents.length === 1 || (possible.length === 1 && possible[0]?.kind?.toLowerCase() === kind);
    break;
  }
  const documentOf = (line: number): HelmTemplateDocument | undefined =>
    selected.find((document) => line >= document.start && line <= document.end);
  const atResource = (document: HelmTemplateDocument | undefined): { startLine: number; endLine: number; precision: "resource" } | undefined =>
    document ? { startLine: document.first + 1, endLine: document.first + 1, precision: "resource" } : undefined;

  const first = causes.find((cause) => cause.content.trim() !== "");
  if (!first) return (confirmed ? atResource(selected[0]) : undefined) ?? none;
  const firstText = first.content.trim();
  const firstKey = yamlKey(firstText);
  const firstIndent = indentOf(first.content);
  const near = first.number - 1;
  const textLines = index.byText.get(firstText) ?? [];
  const exactLines = new Set(nearestOf(textLines, near, MAX_HELM_CANDIDATES, documentOf));
  const candidates = [...new Set([...exactLines, ...(firstKey ? nearestOf(index.byKey.get(firstKey) ?? [], near, MAX_HELM_CANDIDATES, documentOf) : [])])]
    .sort((a, b) => Math.abs(a - near) - Math.abs(b - near) || a - b)
    .slice(0, MAX_HELM_CANDIDATES);
  if (candidates.length === 0) return (confirmed ? atResource(selected[0]) : undefined) ?? none;

  // 3. Score each candidate by the cause block that follows it.
  const rest = causes.slice(causes.indexOf(first) + 1, causes.indexOf(first) + 81);
  const score = (start: number): { score: number; last: number } => {
    const document = documentOf(start) as HelmTemplateDocument;
    let points = (exactLines.has(start) ? 2 : 1) + (index.indent[start] === firstIndent ? 1 : 0);
    let at = start;
    for (const cause of rest) {
      const text = cause.content.trim();
      if (!text) continue;
      const key = yamlKey(text);
      const relative = indentOf(cause.content) - firstIndent;
      const stop = Math.min(document.end, at + 15);
      for (let line = at + 1; line <= stop; line += 1) {
        if ((index.indent[line] as number) - (index.indent[start] as number) !== relative) continue;
        const same = index.trimmed[line] === text && !(index.lines[line] as string).includes("{{");
        if (same || (key !== undefined && index.keys[line] === key)) {
          points += same ? 2 : 1;
          at = line;
          break;
        }
      }
    }
    return { score: points, last: at };
  };
  let best: { line: number; score: number; last: number } | undefined;
  let tied: number[] = [];
  for (const line of candidates) {
    const scored = score(line);
    if (!best || scored.score > best.score) {
      best = { line, ...scored };
      tied = [line];
    } else if (scored.score === best.score) {
      tied.push(line);
    }
  }
  const chosen = best as { line: number; score: number; last: number };
  const document = documentOf(chosen.line) as HelmTemplateDocument;
  if (tied.length > 1) {
    // Lines that cannot be told apart: the start of their resource, when
    // they are all in one document, rather than a confident wrong line.
    const one = tied.every((line) => documentOf(line) === document);
    return atResource(one ? document : confirmed ? selected[0] : undefined) ?? none;
  }
  const startLine = chosen.line + 1;
  const endLine =
    chosen.last > chosen.line ? chosen.last + 1 : startLine + Math.max(0, reported.endLine - reported.startLine);
  return {
    startLine,
    endLine: Math.min(total, document.end + 1, Math.max(startLine, endLine)),
    precision: confirmed && exactLines.has(chosen.line) ? "exact" : "inferred",
  };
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
  const formatFailure = (formatError: string): TrivyParseResult => {
    warnings.push(`${formatError}; no results were used`);
    return { findings, licenses, warnings, configFiles, dropped, formatError };
  };
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    return formatFailure("trivy report had an unexpected shape");
  }
  if (results === undefined || results === null) {
    // A tree without config files or packages: Trivy omits `Results` (and
    // still writes `SchemaVersion` and `ArtifactName`, checked with 0.76.2).
    // Without those it is not a Trivy report of a known format.
    const head = document as { SchemaVersion?: unknown; ArtifactName?: unknown };
    if (typeof head.SchemaVersion !== "number" || typeof head.ArtifactName !== "string") {
      return formatFailure("trivy report had no Results and no SchemaVersion or ArtifactName (an unknown format)");
    }
    return { findings, licenses, warnings, configFiles, dropped };
  }
  if (!Array.isArray(results)) {
    return formatFailure("trivy report had no Results array");
  }
  if (results.length > MAX_RESULTS) {
    warnings.push(`trivy reported ${results.length} result entries; only the first ${MAX_RESULTS} were read`);
  }

  const seen = new Set<string>();
  // Lines of the files results are placed in (to clamp a range to the file
  // and to place Helm results on their template); read on demand.
  const fileLines = new Map<string, string[] | undefined>();
  const linesOf = (abs: string): string[] | undefined => {
    if (fileLines.has(abs)) return fileLines.get(abs);
    let lines: string[] | undefined;
    try {
      const stat = fs.statSync(abs);
      if (stat.isFile() && stat.size <= MAX_LINE_LOOKUP_BYTES) {
        lines = splitLines(fs.readFileSync(abs, "utf8"));
        // A final newline does not start a line of its own.
        if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
      }
    } catch {
      lines = undefined;
    }
    if (fileLines.size >= 256) fileLines.clear();
    fileLines.set(abs, lines);
    return lines;
  };
  const helmPlaced = { exact: 0, inferred: 0, resource: 0, none: 0 };
  const helmFingerprints = new Map<string, number>();
  // Helm templates, indexed once per file.
  const templateIndexes = new Map<string, HelmTemplateIndex>();
  const templateIndexOf = (abs: string, lines: readonly string[]): HelmTemplateIndex => {
    let index = templateIndexes.get(abs);
    if (!index) {
      if (templateIndexes.size >= 64) templateIndexes.clear();
      index = indexHelmTemplate(lines);
      templateIndexes.set(abs, index);
    }
    return index;
  };
  const licenseIndex = new Map<string, ExternalLicenseRecord>();
  const versionLookup = new VersionLookup(options.root);
  let findingLimitWarned = false;
  let licenseLimitWarned = false;

  // Entries whose shape is not that of a Trivy result (format drift inside
  // `Results`): counted for one warning.
  let notObjects = 0;
  let unknownShape = 0;
  const schemaVersion = (document as { SchemaVersion?: unknown }).SchemaVersion;
  if (typeof schemaVersion === "number" && schemaVersion !== 2) {
    warnings.push(`trivy report has SchemaVersion ${schemaVersion}, not 2 (the format code-audit reads); its results were read as far as their fields are known`);
  }
  for (const raw of results.slice(0, MAX_RESULTS) as TrivyResultEntry[]) {
    try {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        drop("malformed");
        notObjects += 1;
        continue;
      }
      const resultClass = typeof raw.Class === "string" ? raw.Class : "";
      const target = typeof raw.Target === "string" ? raw.Target : "";
      if (!resultClass || typeof raw.Target !== "string") unknownShape += 1;

      if (resultClass === "config") {
        configFiles += 1;
        const summary = (raw as { MisconfSummary?: unknown }).MisconfSummary;
        if (!Array.isArray(raw.Misconfigurations) && (summary === null || typeof summary !== "object")) unknownShape += 1;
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
            const finding = misconfigurationFinding(entry, target, raw.Type === "helm", options, drop);
            if (!finding) continue;
            const provenance = finding.provenance as { helmPlacement?: string; resource?: string; helmResource?: string };
            // A Helm result whose place was inferred is never a duplicate:
            // two resources can land on one guessed line.
            const inferred = provenance.helmPlacement !== undefined && provenance.helmPlacement !== "exact";
            // Results of two resources are never duplicates: the resource
            // Trivy names, and for a Helm result the one its message names.
            const resourceLabel =
              provenance.resource ?? provenance.helmResource ?? "";
            const key = `${finding.ruleId}\u0000${finding.file}\u0000${finding.startLine}\u0000${finding.endLine}\u0000${resourceLabel}`;
            if (!inferred && seen.has(key)) {
              drop("duplicate");
              continue;
            }
            seen.add(key);
            // Two Helm results Trivy gave no resource name for can still land
            // on one guessed line with one fingerprint: the later ones get an
            // occurrence number, so the scan's fingerprint dedupe keeps them.
            const occurrence = (helmFingerprints.get(finding.fingerprint) ?? 0) + 1;
            if (provenance.helmPlacement !== undefined) helmFingerprints.set(finding.fingerprint, occurrence);
            findings.push(
              provenance.helmPlacement !== undefined && occurrence > 1
                ? { ...finding, fingerprint: computeFingerprint(finding.ruleId, finding.file, `${finding.evidence}\n#${occurrence}`) }
                : finding,
            );
          } catch {
            drop("malformed");
          }
        }
        continue;
      }

      if (resultClass === "license" || resultClass === "license-file") {
        if (!Array.isArray(raw.Licenses)) unknownShape += 1;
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
  const looked = Math.min(results.length, MAX_RESULTS);
  if (looked > 0 && notObjects === looked) {
    return formatFailure("trivy report had no result objects in its Results array");
  }
  if (notObjects + unknownShape > 0) {
    warnings.push(
      `${notObjects + unknownShape} trivy result entr${notObjects + unknownShape === 1 ? "y" : "ies"} had an unknown shape (not an object, no Class or Target, or no Misconfigurations / MisconfSummary / Licenses); what they held was not used`,
    );
  }

  const outside = dropped.outside ?? 0;
  if (outside > 0) {
    warnings.push(`${outside} trivy result(s) for paths outside the audit root were dropped`);
  }
  const guessed = helmPlaced.inferred + helmPlaced.resource + helmPlaced.none;
  if (guessed > 0) {
    warnings.push(
      `trivy reported ${helmPlaced.exact + guessed} Helm result(s) on lines of the rendered manifest: ${helmPlaced.exact} placed on the identical template line, ${helmPlaced.inferred} on the template line that matches by text and structure, ${helmPlaced.resource} at the start of their resource, ${helmPlaced.none} on line 1 (all but the first: medium confidence, never folded)`,
    );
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
    helm: boolean,
    context: { root: string; version?: string },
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
    // No line of Trivy's own in this file: never folded into a built-in hit.
    let unplaced = !fromCause;
    // Evidence from the file itself (a Helm template line, the line where a
    // remote module is used) instead of Trivy's code lines.
    let fileEvidence: string | undefined;
    let helmPlacement: string | undefined;
    let helmIdentity: string | undefined;
    const lines = linesOf(location.abs);
    if (fromCause) {
      const hasStart = entry.CauseMetadata?.StartLine !== undefined && entry.CauseMetadata?.StartLine !== null;
      range = safeLineRange(entry.CauseMetadata?.StartLine, entry.CauseMetadata?.EndLine, (field, value) =>
        lineWarnings.push(`${field} ${String(value).slice(0, 40)}`),
      );
      // A check about the file as a whole (no USER instruction) has no
      // line: it is reported on line 1 and never folds into a built-in hit.
      if (!hasStart) unplaced = true;
      if (helm && hasStart) {
        // Trivy reports a Helm chart's results on lines of the manifest it
        // rendered (values substituted, `# Source:` lines added), not of the
        // template: move them to the template line they came from.
        const place = helmTemplatePlace(
          causeLines(entry),
          templateIndexOf(location.abs, lines ?? []),
          range,
          helmResourceHints(entry.CauseMetadata?.Resource, entry.Message),
        );
        helmPlaced[place.precision] += 1;
        helmPlacement = place.precision;
        helmIdentity = helmResourceIdentity(helmResourceHints(entry.CauseMetadata?.Resource, entry.Message));
        range = { startLine: place.startLine, endLine: place.endLine };
        // The template's own line, never the rendered text (values from
        // values.yaml are not on that line).
        if (place.precision !== "none") fileEvidence = cleanText(lines?.[place.startLine - 1], 400) || undefined;
        // Anything but an exact place in the resource's own document is a
        // guess: medium confidence, never folded into a built-in hit and
        // never dropped as a duplicate of another result there.
        if (place.precision !== "exact") {
          confidence = "medium";
          unplaced = true;
          note =
            place.precision === "inferred"
              ? " (Trivy reported a line of the rendered Helm manifest; placed on the template line that matches its text and structure)"
              : place.precision === "resource"
                ? " (Trivy reported a line of the rendered Helm manifest that could not be placed on one template line; reported at the start of its resource)"
                : " (Trivy reported a line of the rendered Helm manifest that was not found in the template; reported on line 1)";
        }
      }
    } else {
      const start = startLine ?? 1;
      range = { startLine: start, endLine: endLine !== undefined && endLine >= start ? endLine : start };
      // A remote module: the line of the audited file where it is used.
      // (An archive member has no line of its own in the archive.)
      if (startLine !== undefined) fileEvidence = cleanText(lines?.[range.startLine - 1], 400) || undefined;
    }
    // Never past the end of the file (SARIF regions, evidence lines).
    if (lines) {
      const last = Math.max(1, lines.length);
      const startLineClamped = Math.min(range.startLine, last);
      range = { startLine: startLineClamped, endLine: Math.max(startLineClamped, Math.min(range.endLine, last)) };
    }
    if (lineWarnings.length > 0) {
      warnings.push(
        `trivy result ${id} in ${location.rel} has an invalid ${lineWarnings.join(", ")}; line 1 or the start line was used`,
      );
    }

    const cwe = TRIVY_DEFAULT_CWE;
    // The resource Trivy names (`aws_s3_bucket.logs`), for the fold.
    const resource = fromCause ? cleanText(entry.CauseMetadata?.Resource, 200) : "";
    const title = cleanText(entry.Title, 200) || id;
    const message = redactText(cleanText(entry.Message, 500) || cleanText(entry.Description, 500) || title);
    const reference = trivyReference(entry.PrimaryURL);
    const created = createFinding({
      ruleId: `${TRIVY_RULE_PREFIX}${id}`,
      title: `Trivy: ${title}`,
      category: "config",
      severity: severityOf(entry.Severity),
      confidence,
      cwe,
      file: location.rel,
      startLine: range.startLine,
      endLine: range.endLine,
      // Trivy's code lines only when they are lines of this file: not for a
      // Helm template (rendered text), an archive member or a remote module.
      evidence:
        fileEvidence ??
        (fromCause && !helm ? evidenceOf(entry, cleanText(entry.Message, 400) || id) : cleanText(entry.Message, 400) || id),
      message: `${message}${note}`,
      remediation:
        redactText(cleanText(entry.Resolution, 500)) ||
        "Change the configuration as the Trivy check describes.",
      references: [...(reference ? [reference] : []), cwe],
      provenance: {
        engine: "trivy",
        rule: cleanText(rawId, 64) || id,
        ...(context.version ? { version: context.version } : {}),
        ...(unplaced ? { unplaced: true } : {}),
        ...(resource ? { resource } : {}),
        ...(helmPlacement ? { helmPlacement } : {}),
        ...(helmIdentity ? { helmResource: helmIdentity } : {}),
      },
    });
    // Results of two rendered resources can land on one template line with
    // the same evidence: the resource is part of the fingerprint, so the
    // scan's fingerprint dedupe never collapses them.
    return helmIdentity
      ? { ...created, fingerprint: computeFingerprint(created.ruleId, created.file, `${created.evidence}\n${helmIdentity}`) }
      : created;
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
    // Installed packages (node_modules) are not read: reading them is the
    // license model's `--license-from-installed` decision.
    if (file.split("/").includes("node_modules")) return undefined;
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

/** Outcome of one of the two Trivy runs. */
export interface TrivyRunPart {
  /** True when this run finished and its report was read. */
  ok: boolean;
  outcome: ExternalRunOutcome;
  /** The arguments of the run (private paths replaced by placeholders). */
  args: string[];
  /** Why the run gave no results, when `ok` is false. */
  error?: string;
}

export interface TrivyResult {
  findings: Finding[];
  licenses: ExternalLicenseRecord[];
  warnings: string[];
  /** The misconfiguration run: its outcome decides the engine's status. */
  outcome: ExternalRunOutcome;
  /** True when the misconfiguration run worked (its findings are complete). */
  ok: boolean;
  /** The license run; a failure loses only the license records. */
  license: TrivyRunPart;
  misconfig: TrivyRunPart;
  /** Config files Trivy reported on. */
  configFiles: number;
  /** The arguments of the misconfiguration run (the report path replaced by `<report>`). */
  args: string[];
}

const EMPTY_OUTCOME: ExternalRunOutcome = { exitCode: -1, timedOut: false, truncated: false, stdout: "", stderr: "" };

/**
 * Run `trivy fs` over the audit root twice, once for misconfigurations and
 * once for licenses, and convert the reports. A failing, slow or missing
 * tool never fails the scan: `ok` is false (or `license.ok`) and a warning
 * says why. The license run cannot cost the misconfiguration results.
 */
export async function runTrivy(options: {
  root: string;
  toolPath: string;
  version?: string;
  /** No network (`--offline`). */
  offline?: boolean;
  /** Do not read the repository's Trivy configuration; no network. */
  untrusted?: boolean;
  /** Also run Trivy's Terraform scanner (online, trusted scans only). */
  terraform?: boolean;
  /** Time limit of each run. */
  timeoutMs?: number;
  maxOutputBytes?: number;
}): Promise<TrivyResult> {
  const warnings: string[] = [];
  const untrusted = options.untrusted === true;
  const noNetwork = options.offline === true || untrusted;
  const failedPart = (error: string): TrivyRunPart => ({ ok: false, outcome: EMPTY_OUTCOME, args: [], error });
  let realRoot: string;
  try {
    realRoot = validateAuditRoot(options.root, { allowSensitive: true }).root;
  } catch (error) {
    const message = `trivy was not run: ${error instanceof Error ? error.message : String(error)}`;
    return {
      findings: [],
      licenses: [],
      warnings: [message],
      outcome: EMPTY_OUTCOME,
      ok: false,
      license: failedPart(message),
      misconfig: failedPart(message),
      configFiles: 0,
      args: [],
    };
  }
  if (options.terraform && noNetwork) {
    const message = "trivy was not run: its Terraform scanner needs network and a trusted repository (not with --offline or --untrusted)";
    return {
      findings: [],
      licenses: [],
      warnings: [message],
      outcome: EMPTY_OUTCOME,
      ok: false,
      license: failedPart(message),
      misconfig: failedPart(message),
      configFiles: 0,
      args: [],
    };
  }

  // Both runs at once, each with its own time limit, so the scan waits at
  // most one limit (plus the kill grace) and a run that times out does not
  // cost the other its results. Trivy before 0.53 keeps its scan cache in
  // one BoltDB file that a second process cannot open: there the license run
  // gets a private cache directory.
  const version = parseTrivyVersion(options.version);
  const sharedCacheLocks = version !== undefined && !atLeast(version, 0, 53);
  const [misconfig, license] = await Promise.all([
    runTrivyOnce({ ...options, scanner: "misconfig", root: realRoot, untrusted, noNetwork }),
    runTrivyOnce({ ...options, scanner: "license", root: realRoot, untrusted, noNetwork, privateCache: sharedCacheLocks }),
  ]);
  let findings: Finding[] = [];
  let licenses: ExternalLicenseRecord[] = [];
  let configFiles = 0;
  // A report of an unknown shape is a failed run, not an empty one: format
  // drift of a new Trivy release must not read as "no misconfigurations".
  const unusable = (part: TrivyRunPart, error: string): void => {
    part.ok = false;
    part.error = error;
  };
  if (misconfig.part.ok) {
    const parsed = parseTrivyReport(misconfig.document, {
      root: realRoot,
      ...(options.version ? { version: options.version } : {}),
    });
    if (parsed.formatError) {
      unusable(misconfig.part, parsed.formatError);
    } else {
      findings = parsed.findings;
      configFiles = parsed.configFiles;
      for (const warning of parsed.warnings) warnings.push(warning);
    }
  }
  if (!misconfig.part.ok) {
    warnings.push(`${misconfig.part.error ?? "trivy failed"}; its misconfiguration results were not used`);
  }
  if (license.part.ok) {
    const parsed = parseTrivyReport(license.document, { root: realRoot });
    if (parsed.formatError) {
      unusable(license.part, parsed.formatError);
    } else {
      licenses = parsed.licenses;
      for (const warning of parsed.warnings) if (!warnings.includes(warning)) warnings.push(warning);
    }
  }
  if (!license.part.ok) {
    warnings.push(`${license.part.error ?? "trivy failed"} in the license scan; no license results were used`);
  }
  return {
    findings,
    licenses,
    warnings,
    outcome: misconfig.part.outcome,
    ok: misconfig.part.ok,
    license: license.part,
    misconfig: misconfig.part,
    configFiles,
    args: misconfig.part.args,
  };
}

/** One `trivy fs` run with one scanner; returns the parsed report document. */
async function runTrivyOnce(options: {
  root: string;
  toolPath: string;
  version?: string;
  scanner: TrivyScanner;
  untrusted: boolean;
  noNetwork: boolean;
  terraform?: boolean;
  /** Use a cache directory of this run's own (Trivy before 0.53, license run). */
  privateCache?: boolean;
  timeoutMs?: number;
  maxOutputBytes?: number;
}): Promise<{ part: TrivyRunPart; document?: unknown }> {
  // A private directory (mode 0700) for the report and the empty
  // configuration files; swept by a later run if this one is killed.
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-trivy-"));
  const reportPath = path.join(workDir, "report.json");
  const emptyConfigPath = path.join(workDir, "trivy.yaml");
  const emptyIgnorePath = path.join(workDir, "trivyignore");
  const registration = registerCleanup([workDir]);
  let released = false;
  const release = (): void => {
    if (released) return;
    released = true;
    registration.release();
  };
  try {
    // Trivy's own temporary files, among them the remote Terraform modules
    // it downloads (`$TMPDIR/.aqua/cache`): private to this run and removed
    // with it, never shared with other scans or users through /tmp.
    const ownTmp = path.join(workDir, "tmp");
    fs.mkdirSync(ownTmp, { mode: 0o700 });
    if (options.untrusted) {
      fs.writeFileSync(emptyConfigPath, "{}\n", { mode: 0o600 });
      fs.writeFileSync(emptyIgnorePath, "", { mode: 0o600 });
    }
    const args = trivyArgs({
      root: options.root,
      scanner: options.scanner,
      reportPath,
      noNetwork: options.noNetwork,
      untrusted: options.untrusted,
      ...(options.terraform ? { terraform: true } : {}),
      ...(options.untrusted ? { emptyConfigPath, emptyIgnorePath } : {}),
      ...(options.privateCache ? { cacheDir: path.join(workDir, "cache") } : {}),
      ...(options.version ? { version: options.version } : {}),
    });
    const shownArgs = args.map((arg) =>
      arg === reportPath
        ? "<report>"
        : arg === emptyConfigPath
          ? "<empty-config>"
          : arg === emptyIgnorePath
            ? "<empty-ignorefile>"
            : arg === path.join(workDir, "cache")
              ? "<private-cache>"
              : arg,
    );
    const result = await runTool(options.toolPath, args, {
      // The repository's trivy.yaml and .trivyignore are read from the
      // working directory: the root normally, a private directory with
      // --untrusted (where --config and --ignorefile name empty files too).
      cwd: options.untrusted ? workDir : options.root,
      timeoutMs: options.timeoutMs ?? TRIVY_TIMEOUT_MS,
      maxOutputBytes: options.maxOutputBytes ?? 1024 * 1024,
      env: { ...trivyEnv(options.noNetwork), TMPDIR: ownTmp },
      onSpawn: registration.track,
    });
    const outcome: ExternalRunOutcome = {
      exitCode: result.exitCode,
      timedOut: result.timedOut,
      truncated: result.truncated,
      stdout: result.stdout,
      stderr: result.stderr,
      ...(result.signal ? { signal: result.signal } : {}),
    };
    const fail = (error: string): { part: TrivyRunPart } => ({ part: { ok: false, outcome, args: shownArgs, error } });
    if (result.timedOut) return fail("trivy timed out");
    if (result.exitCode !== 0) {
      const detail = redactText(cleanText(lastLines(result.stderr), 300));
      return fail(`trivy ${exitDescription(result)}${detail ? ` (${detail})` : ""}`);
    }
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(reportPath);
    } catch {
      return fail("trivy wrote no report");
    }
    if (!stat.isFile()) return fail("trivy did not write a regular report file");
    if (stat.size > MAX_REPORT_BYTES) return fail(`trivy report is larger than ${MAX_REPORT_BYTES / (1024 * 1024)} MiB`);
    try {
      const document = JSON.parse(fs.readFileSync(reportPath, "utf8")) as unknown;
      return { part: { ok: true, outcome, args: shownArgs }, document };
    } catch (error) {
      return fail(`trivy report could not be parsed: ${cleanText(error instanceof Error ? error.message : String(error), 200)}`);
    }
  } finally {
    // Removes the report and the empty configuration files.
    release();
  }
}

function lastLines(text: string): string {
  const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
  return lines.slice(-2).join(" ");
}
