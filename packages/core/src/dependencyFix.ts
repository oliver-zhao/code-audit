/**
 * `code-audit fix <run>`: change the dependency advisories of a run that a
 * patch or minor upgrade closes, check the result, and say what was done.
 * The design, the decisions and the limits are in docs/dependency-fix.md.
 *
 * This is the one command that writes to the audited project, and the one
 * that starts a package manager. What keeps that safe:
 *
 * - Without `apply` nothing is started, nothing is queried and nothing is
 *   written: the plan is computed from the run and the lockfile.
 * - With `apply` the run only says which packages to look at. What is known
 *   about the lockfile as it is (which advisories, which fixed versions)
 *   comes from an OSV.dev query made in the same invocation, and so does
 *   what is known about the changed lockfile.
 * - The package manager never runs in the repository. The files resolution
 *   needs (package.json files, the lockfile, a filtered pnpm-workspace.yaml)
 *   are copied into a new directory that no other user can write above and
 *   that lies outside the repository, read without following a symbolic
 *   link. `.npmrc`, `.pnpmfile.cjs`, `.yarnrc*`, patches and sources are not
 *   copied; a copied manifest holds a fixed list of members and nothing else.
 * - The package manager is the one found on PATH outside the audited
 *   repository, started by its real path with a fixed
 *   argument array (no package name or version is ever an argument), with
 *   install scripts off, lockfile-only, the pnpmfile ignored, a temporary
 *   HOME, no token in its environment, a time limit and an output cap.
 * - The child is confined twice. Its PATH is one directory of the tool with
 *   a link to node and nothing else: no git, no ssh. And it reaches the
 *   network only through a proxy this command runs on the loopback
 *   interface, which connects to the registries in use and refuses every
 *   other host (`fixProxy.ts`).
 * - Nothing is written back before the result was checked on the copy: a
 *   fresh OSV.dev query shows the targeted advisories gone and nothing new,
 *   changed entries come from the registry in use, and only the lockfile
 *   changed in the copy.
 * - Names, versions, paths and tool output are untrusted: bounded, validated
 *   before use, escaped on output.
 *
 * No model is called.
 */
import type { ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { isActionable, type Finding } from "./finding.js";
import { inventory, MAX_TEXT_FILE_BYTES } from "./inventory.js";
import { TOOL_NAME, TOOL_VERSION } from "./meta.js";
import { sha256Hex, type LineSnapshot } from "./lineSnapshot.js";
import {
  RunStoreError,
  effectiveFindings,
  loadRun,
  requireAuditRoot,
  ruleSetOfRun,
  writeRunFile,
  type LoadedRun,
  type ResolveRunOptions,
} from "./runstore.js";
import { canonicalPath, isPathInside, printable, readFileNoFollow, writeFileAtomicNoFollow } from "./safeFs.js";
import { allowSensitiveRoot, disallowSensitiveRoot } from "./pathJail.js";
import { fetchHttpClient, osvAnswerKey, runSca, versionComparator, type HttpClient } from "./sca.js";
import { IGNORE_FILE_NAME, loadIgnoreFile, matchIgnoreEntry } from "./ignore.js";
import { applyVex, loadVexFiles, repositoryVexFiles } from "./vex.js";
import { classifyUpgrade } from "./upgradeSize.js";
import { groupVulnerablePackages, isMaliciousPackageFinding, singleLineText } from "./report.js";
import { readLineSnapshot, runFilesProblem } from "./fixVerify.js";
import { gitWorkTreeRoot, listChangedFiles, listTrackedFiles } from "./git.js";
import { redactText } from "./redact.js";
import { findExecutable } from "./external/discover.js";
import { killProcessTree, markFixDirectory, registerCleanup, sweepStaleFixDirectories } from "./external/cleanup.js";
import { UpstreamProxyError, probeTunnel, proxyTargetKey, startRegistryProxy, upstreamProxyOf, withoutProxyKeys, type RegistryProxy } from "./fixProxy.js";
import { runTool, type RunToolResult } from "./external/run.js";
import {
  declaredNonRegistry,
  editManifestText,
  editWorkspaceOverrides,
  isExactNpmVersion,
  isFixableNpmName,
  isLiteralWorkspaceDir,
  isSafeRelativeDir,
  keepProjectEntryMembers,
  keepRootWorkspaces,
  readLock,
  specAdmitting,
  workspacePatternProblem,
  workspacePatternsOf,
  type DirectDeclaration,
  type FixManager,
  type LockEntry,
  type LockInfo,
  type ManifestEdit,
} from "./dependencyFixLock.js";

// ---------------------------------------------------------------------------
// Names and limits
// ---------------------------------------------------------------------------

export const FIX_RESULT_FILE = "fix-result.json";
export const FIX_PR_FILE = "fix-pr.md";
/** The branch the example workflow pushes to. */
export const FIX_BRANCH = "code-audit/fix-dependencies";

/**
 * Lowest package-manager versions `fix --apply` runs. For pnpm the number is
 * not about features: before 9.15.5 the resolver of hosted git dependencies
 * asked `github.com` directly, without the proxy it was given, when registry
 * metadata named such a dependency. Every version from this one on was seen
 * to make no connection but to its proxy (see docs/dependency-fix.md).
 */
export const FIX_MINIMUM_VERSIONS: Readonly<Record<FixManager, string>> = { npm: "9.0.0", pnpm: "9.15.5" };

/**
 * A higher minimum inside one major version: the pnpm 10 line got the same
 * correction in 10.2.0 (10.0.0 and 10.1.0 connect directly).
 */
export const FIX_MINIMUM_IN_MAJOR: Readonly<Record<FixManager, Readonly<Record<number, string>>>> = { npm: {}, pnpm: { 10: "10.2.0" } };

/** The hosts npm and pnpm know as git hosts (hosted-git-info), and the host GitHub serves archives from. */
export const FIX_HOSTED_GIT_HOSTS = ["github.com", "gist.github.com", "codeload.github.com", "gitlab.com", "bitbucket.org", "git.sr.ht"] as const;

/** The fixed argument arrays (after the executable). No name or version is ever added. */
export function fixManagerArguments(manager: FixManager, lockfileVersion: string): string[] {
  return manager === "npm"
    ? [
        "install",
        "--package-lock-only",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--no-update-notifier",
        // The project is the working directory: npm does not look above it for a workspace root.
        "--prefix=.",
        `--lockfile-version=${lockfileVersion === "2" ? "2" : "3"}`,
      ]
    : ["install", "--lockfile-only", "--ignore-scripts", "--ignore-pnpmfile", "--no-frozen-lockfile"];
}

/** The line every plan carries: where it comes from. */
export const FIX_PLAN_STATEMENT =
  "This plan is read from the run: nothing was started and OSV.dev was not queried. --apply asks OSV.dev about the lockfile first and takes the advisories and fixed versions from that answer.";

/** What is said, in the pull request text and on the terminal, of advisories the project itself set aside. */
export const FIX_SET_ASIDE_STATEMENT =
  "Set aside by the project: these advisories of the installed version are set aside by the project's ignore file (.code-audit-ignore) or its VEX statements. They shaped the target: they were not counted when it was chosen, and they are neither among the advisories closed nor among those left open.";

/** The sentence every result and pull request text carries. */
export const FIX_TESTS_STATEMENT =
  "Advisories were re-checked by code-audit; the tests of the project were not run by code-audit.";

const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
const MAX_NPMRC_BYTES = 256 * 1024;
const MAX_WORKSPACE_DIRS = 2000;
const DEFAULT_TIMEOUT_MS = 300_000;
const MAX_TOOL_OUTPUT_BYTES = 1024 * 1024;
/** Resolution attempts per lockfile (each is at most two package-manager runs). */
export const FIX_MAX_ATTEMPTS = 12;
/** How often the target of one package is raised because the version reached has an advisory of its own. */
export const FIX_MAX_RETARGETS = 3;
const OUTPUT_TAIL_LINES = 8;
const DEFAULT_REGISTRY_HOST = "registry.npmjs.org";

/** Why a package of the run is listed and not changed. */
export const FIX_SKIP_REASONS = {
  "malicious-package": "malicious package: remove it and check whether it was installed or executed; an upgrade is not a fix",
  "major-upgrade": "the nearest fixed version is a major upgrade, which this command lists and does not apply",
  "possibly-breaking": "the nearest fixed version is a step that may be incompatible (a 0.x minor, a 0.0.x patch, or from a pre-release)",
  "unknown-size": "the size of the upgrade could not be read from the versions",
  "no-known-fix": "no fixed version is known",
  suppressed: "set aside by an ignore entry, a VEX statement or a false-positive verdict",
  "non-registry-source": "the package comes from git, a tarball URL or a local path",
  "unsupported-ecosystem": "only npm packages are changed by this version",
  "unsupported-lockfile": "only package-lock.json (lockfileVersion 2 and 3) and pnpm-lock.yaml (version 9) are changed by this version",
  "invalid-package-name": "the package name or installed version is not a valid npm name or version",
  "not-in-lockfile": "the lockfile does not hold this package version now; scan again",
} as const;
export type FixSkipReason = keyof typeof FIX_SKIP_REASONS;

/** Why a lockfile of the project is not in the plan at all. */
export const FIX_LOCKFILE_REASONS = {
  "lockfile-too-large": `larger than the ${MAX_TEXT_FILE_BYTES} bytes the scan reads: its packages were not checked for advisories, so nothing is planned for it`,
} as const;
export type FixLockfileReason = keyof typeof FIX_LOCKFILE_REASONS;

/** Why a targeted package was not changed. */
export const FIX_FAILURE_REASONS = {
  "still-affected":
    "after resolution the package is still at an affected version: another dependency holds it there. Upgrading the direct dependency that brings it in is not done by this version",
  "still-affected-override": "the package is still at an affected version even with an override",
  "still-affected-declaration":
    "after resolution the package is still at an affected version: the project's own declaration holds it there (an `npm:` alias that names the version, or a `catalog:` entry). This command does not edit those; change the declaration",
  "not-confirmed":
    "a fresh OSV.dev query of the lockfile reports, for the installed version, no advisory that a patch or minor upgrade fixes and that the project's ignore file or VEX statements do not set aside; scan again",
  "new-advisory": "the change would bring an advisory the lockfile did not have before",
  "malicious-package": "an advisory marks the package, or a package the change would bring, as malicious",
  "larger-step": "resolution moved the package by more than a patch or minor step",
  "foreign-registry": "the change would add an entry that is not downloaded from the registry in use",
  "non-registry-host":
    "the package manager tried to reach a host that is not a registry in use (registry metadata names a dependency by a URL, or a setting names another host): the connection was refused, the attempts for this lockfile ended and nothing of it was written",
  "non-registry-reference":
    "registry metadata names a dependency that is not a registry version (a path, a link, git or a URL), and the package manager refused it or wrote it into the lockfile: the attempts for this lockfile ended and nothing of it was written",
  "registry-unreachable":
    "the registry in use, or the operator's upstream proxy, could not be reached: the attempts for this lockfile ended",
  "integrity-changed":
    "the package manager wrote another integrity hash for a package version the lockfile already had: a fix does not change what an unchanged version is",
  "git-dependency":
    "resolution needs git (registry metadata names a dependency by a git URL): the package manager is given no git and none was started",
  "untargeted-step":
    "the change would move a package that the project declares itself and that is not targeted by a major step, a step that may be incompatible, or one whose size cannot be read",
  "unexpected-change": "the package manager changed a file other than the lockfile",
  "manifest-edit": "the manifest could not be edited safely",
  "breaks-another": "with this package changed, another targeted package no longer passes its checks",
  "settings-changed":
    "the package manager wrote another settings block into the lockfile: on the copy it did not resolve with the settings of the project, which come from a file that is not copied (for pnpm 9 and 10 the .npmrc: --use-repo-npmrc takes its resolution lines)",
  "resolution-failed": "the package manager failed",
  "timed-out": "the package manager did not finish within the time limit; no further attempt was made for this lockfile",
  "run-limit": "the limit on package-manager runs was reached before this package was tried",
} as const;
export type FixFailureReason = keyof typeof FIX_FAILURE_REASONS;

/** The status a failure reason is reported with. */
export const FIX_FAILURE_STATUS: Readonly<Record<FixFailureReason, Exclude<FixPackageStatus, "changed">>> = {
  "still-affected": "still-affected",
  "still-affected-override": "still-affected",
  "still-affected-declaration": "still-affected",
  "not-confirmed": "rejected",
  "new-advisory": "rejected",
  "malicious-package": "rejected",
  "larger-step": "rejected",
  "foreign-registry": "rejected",
  "non-registry-host": "rejected",
  "non-registry-reference": "rejected",
  "registry-unreachable": "conflict",
  "integrity-changed": "rejected",
  "git-dependency": "rejected",
  "untargeted-step": "rejected",
  "unexpected-change": "rejected",
  "manifest-edit": "rejected",
  "breaks-another": "rejected",
  "settings-changed": "rejected",
  "resolution-failed": "conflict",
  "timed-out": "conflict",
  "run-limit": "not-attempted",
};

/**
 * The codes of `DependencyFixError`: a refusal or an error of the command
 * as a whole (exit code 2, nothing written to the project). The code is the
 * last word of the message, in square brackets.
 */
export const FIX_ERROR_CODES = {
  UNTRUSTED_RUN: "the run was scanned with --untrusted",
  ALREADY_APPLIED: "an earlier `fix --apply` on this run wrote to the project",
  PULL_REQUEST_EVENT: "GITHUB_EVENT_NAME is a pull_request event",
  RUN_FILES: "the files of the run fail the checks of verify-fix",
  UNSUPPORTED_PLATFORM: "Windows",
  INVALID_ARGUMENT: "--npmrc and --use-repo-npmrc together",
  NPMRC: "the --npmrc file does not exist or cannot be read",
  NPMRC_INSIDE_ROOT: "the --npmrc file is inside the audited root",
  LOCKFILE: "a lockfile of the plan can no longer be read as one this command changes",
  FILES_CHANGED: "the lockfile or a manifest is not the file the scan read",
  NON_REGISTRY:
    "the lockfile, a package.json or pnpm-workspace.yaml names a dependency that is not a registry version, range or tag (git, a URL, a path, another protocol)",
  WORKSPACE_PATTERN: "a workspace pattern is absolute or leaves the project, or a workspace directory has a wildcard character in its name",
  IGNORE_FILE: "the .code-audit-ignore file of the project could not be read",
  PATCHED_DEPENDENCIES: "pnpm patchedDependencies",
  PNPMFILE: "a pnpmfile: `.pnpmfile.cjs` in the project, or `pnpmfileChecksum` in the lockfile",
  MANIFEST_MISSING: "a package.json the lockfile names does not exist",
  MANIFEST_INVALID: "a package.json is not a JSON object, or pnpm-workspace.yaml is not valid YAML",
  MANIFEST_MISMATCH: "package.json and the lockfile disagree about the declaration of a package that would be changed",
  TOO_LARGE: "more workspace directories than this command reads",
  UNSAFE_PATH: "a file is a symbolic link, is reached through one, or is not inside the project",
  GIT: "the uncommitted changes of the work tree could not be determined, or git on PATH is a file of the repository",
  UNCOMMITTED: "a file that would be written has uncommitted changes",
  NOT_TRACKED: "a file that would be written is ignored by git",
  SCRATCH_DIR: "no directory for the copy that is outside the repository, that no other user can write above, and that has no package-manager file above it",
  PROXY: "the proxy of this command could not be started, or the operator's upstream proxy is not an http or https URL or cannot be connected through",
  REGISTRY_HOST:
    "the registry in use is on a host npm and pnpm know as a git host (github.com, gitlab.com, bitbucket.org, ...), or the repository's .npmrc names a registry on this machine, at a private or link-local address or by a single-label name",
  CHECKED_BYTES: "a lockfile to write is not, byte for byte, the one that was checked",
  NODE_MISSING: "node was not found outside the repository",
  MANAGER_MISSING: "npm or pnpm was not found on PATH, or did not answer --version",
  MANAGER_INSIDE_ROOT: "the npm or pnpm on PATH is a file of the audited repository or of a git work tree around it",
  MANAGER_COREPACK: "the npm or pnpm on PATH is a Corepack shim",
  MANAGER_TOO_OLD: "npm or pnpm is below the minimum version, or is a pre-release version",
  LOCKFILE_FORMAT: "the package manager rewrote the lockfile in another format",
  OSV_UNREACHABLE: "OSV.dev could not be reached",
  OSV_INCOMPLETE: "the answer of OSV.dev does not cover every package that has to be checked",
  FILE_CHANGED: "a file changed while the fix was being prepared",
  WRITE_FAILED: "a project file could not be written",
} as const;
export type FixErrorCode = keyof typeof FIX_ERROR_CODES;

export type FixPackageStatus = "changed" | "still-affected" | "rejected" | "conflict" | "not-attempted";

export class DependencyFixError extends Error {
  readonly code: FixErrorCode;

  constructor(message: string, code: FixErrorCode) {
    // Printed on the terminal: nothing in it is invisible.
    super(`${visible(message)} [${code}]`);
    this.name = "DependencyFixError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

export interface FixAdvisoryRef {
  id: string;
  severity: string;
}

export interface FixPlanPackage {
  package: string;
  installed: string;
  /** The version the lockfile is moved to. */
  target: string;
  kind: "patch" | "minor";
  relation: "direct" | "transitive";
  /**
   * Advisories with a fixed version at or below the target. In the plan:
   * the active ones of the run. In the result of `--apply`: every advisory
   * OSV.dev reported for the installed version in that invocation, except
   * those the project's ignore file or VEX statements set aside.
   */
  closes: FixAdvisoryRef[];
  /** Advisories whose nearest fix is above the target or unknown: they stay. */
  leavesOpen: string[];
  /** Which version was chosen and why, in fixed phrases. */
  reason: string;
}

function keyOf(pkg: { package: string; installed: string }): string {
  return `${pkg.package}\u0000${pkg.installed}`;
}

export interface FixPlanSkipped {
  package: string;
  installed: string;
  ecosystem: string;
  file: string;
  reason: FixSkipReason;
  advisories: string[];
  /** The nearest fixed version, when one is known. */
  needs?: string;
}

export interface FixPlanLockfile {
  file: string;
  manager: FixManager;
  lockfileVersion: string;
  packages: FixPlanPackage[];
}

export interface FixPlanUnreadLockfile {
  file: string;
  reason: FixLockfileReason;
  bytes: number;
}

export interface FixPlan {
  runId: string;
  lockfiles: FixPlanLockfile[];
  /** Listed and not touched; malicious packages first. */
  skipped: FixPlanSkipped[];
  /** npm and pnpm lockfiles the scan did not read, so nothing is planned for them. */
  unreadLockfiles: FixPlanUnreadLockfile[];
}

export interface FixCommandRecord {
  /** The executable name and its arguments, as started. */
  argv: string[];
  stage: "pin" | "release";
  exitCode: number;
  timedOut: boolean;
}

export interface FixPackageResult extends FixPlanPackage {
  status: FixPackageStatus;
  /** How a changed package was moved. */
  how?: "lockfile" | "manifest" | "override";
  /** The versions the lockfile holds for the package after the change (the target, or what the declared ranges resolved to above it). */
  resolved?: string[];
  /**
   * The target of the plan (computed from the run), when `target` is another
   * version: the OSV.dev query made by `--apply` gave another fixed version
   * than the run, or the planned target turned out to have an advisory of
   * its own whose fix is still a patch or minor step.
   */
  plannedTarget?: string;
  failure?: FixFailureReason;
  /** A package the failure names (the one a new advisory is in). */
  failurePackage?: string;
  /** The advisory the failure names. */
  failureAdvisory?: string;
  /**
   * Advisories among `closes` and `leavesOpen` that the run does not have
   * for this package version: OSV.dev reports them now ("reported since the
   * scan"). Absent when there is none.
   */
  reportedSinceScan?: string[];
  /**
   * Advisories OSV.dev reports for the installed version that the project's
   * own ignore file or VEX statements set aside: they were not counted when
   * the target was chosen, and are neither among `closes` nor `leavesOpen`.
   * Absent when there is none.
   */
  setAside?: string[];
  /** Last lines of the package manager's output, bounded and redacted. */
  output?: string[];
}

/** A lockfile entry of a package that was not targeted and changed with the targeted ones. */
export interface FixOtherChange {
  package: string;
  /** The version the entry moved from; absent for an entry that was added. */
  from?: string;
  to: string;
  /** The size of the move as the report classifies it, or `added`. */
  size: "patch" | "minor" | "major" | "unknown" | "added";
  /** A 0.x minor, a 0.0.x patch, or a step from a pre-release. */
  possiblyBreaking?: true;
  /** The project declares the package itself (a dependency section of the root or of a workspace). */
  declared?: true;
}

export interface FixOverrideRecord {
  package: string;
  selector: string;
  version: string;
  file: string;
}

export interface FixLockfileResult {
  file: string;
  manager: FixManager;
  /** Version of the package manager that ran. */
  managerVersion: string;
  lockfileVersion: string;
  /** Hosts a changed entry may be downloaded from. */
  registryHosts: string[];
  commands: FixCommandRecord[];
  packages: FixPackageResult[];
  /** Files of the project that were written, relative to the audit root. */
  filesChanged: string[];
  overrides: FixOverrideRecord[];
  /**
   * Other lockfile entries that changed with the targeted ones (their
   * dependencies): `moves` lists every one with the size of its step. A
   * change that moves a package the project declares itself by a major,
   * possibly breaking or unreadable step is not written (`untargeted-step`);
   * such a step of a package only other packages use is listed.
   */
  otherChanges: {
    count: number;
    names: string[];
    moves: FixOtherChange[];
    /** Entries whose version stayed and whose download URL changed (`name@version`). Absent when there is none. */
    reresolved?: string[];
  };
  /**
   * SHA-256 of the lockfile text every check ran on (hosts, references,
   * OSV.dev, size, settings): the bytes that were written are these. Absent
   * when the lockfile was not written.
   */
  lockfileSha256?: string;
  /** `host:port` pairs the package manager asked for that are no registry in use: refused. Absent when there is none. */
  refusedHosts?: string[];
}

export interface FixChecks {
  /** The targeted advisories are absent for every changed package (fresh OSV.dev query). */
  advisoriesGone: boolean;
  /** No advisory the lockfile did not have before (fresh OSV.dev query of the original lockfile), no malicious package. */
  nothingNew: boolean;
  /** Every added or changed entry is downloaded from the registry in use. */
  registry: boolean;
  /** Only the lockfile changed in the copy the package manager ran on. */
  onlyPlannedFiles: boolean;
  /** The package manager asked for no host but the registries in use, and needed no git. */
  onlyRegistryHosts: boolean;
  /** No package the project declares itself, and that was not targeted, moved by a major, possibly breaking or unreadable step. */
  untargetedSteps: boolean;
  /** Always false: code-audit does not run the tests of the project. */
  projectTestsRun: false;
}

export interface FixResultDocument {
  schemaVersion: 1;
  tool: { name: string; version: string };
  runId: string;
  startedAt: string;
  finishedAt: string;
  options: {
    allowOverrides: boolean;
    registryConfiguration: "none" | "operator-npmrc" | "repository-npmrc";
    /** Where the upstream proxy comes from that the proxy of this command connected through. */
    upstreamProxy: "none" | "environment" | "operator-npmrc";
  };
  lockfiles: FixLockfileResult[];
  skipped: FixPlanSkipped[];
  unreadLockfiles: FixPlanUnreadLockfile[];
  checks: FixChecks;
  statement: string;
  summary: { targeted: number; changed: number; notChanged: number; listed: number };
  exitCode: 0 | 1;
}

export interface DependencyFixOptions extends ResolveRunOptions {
  /** Run the package manager and write the result back. Default: plan only. */
  apply?: boolean;
  allowOverrides?: boolean;
  /** Registry configuration of the operator: a file outside the audited root. */
  npmrc?: string;
  /** Use the registry lines of the repository's own `.npmrc`. */
  useRepoNpmrc?: boolean;
  /** OSV.dev client (tests). */
  http?: HttpClient;
  /** PATH the package manager is looked up on (default: the process PATH). */
  pathEnv?: string;
  /** Environment read for the event name and the proxy variables (default: process.env). */
  env?: Record<string, string | undefined>;
  /** Time limit of one package-manager run, in milliseconds. */
  timeoutMs?: number;
  /**
   * The directory the working directory is created in, instead of the one
   * this command chooses (the environment variable `CODE_AUDIT_FIX_TMPDIR`
   * does the same). It is the caller's choice: who else can write above it
   * is not checked. It must still lie outside the repository and have no
   * package-manager file above it.
   */
  scratchBase?: string;
  /** Called with the texts to write, after the checks and before the write (tests: to change one). */
  beforeWrite?: (writes: Map<string, string>) => void;
  /** Replaces the start of the proxy (tests). */
  startProxy?: typeof startRegistryProxy;
  /** Replaces the write of a project file (tests). `mode`: the permission bits the file had. */
  writeFile?: (file: string, data: Buffer, expectedDir: string, mode?: number) => void;
}

export interface DependencyFixOutcome {
  runId: string;
  runDir: string;
  root: string;
  plan: FixPlan;
  /** Present with `apply`. */
  result?: FixResultDocument;
  /** Files written into the run directory. */
  resultFiles: string[];
  notices: string[];
  /** 0: plan printed, or everything targeted was changed; 1: something targeted was not. */
  exitCode: 0 | 1;
}

// ---------------------------------------------------------------------------
// Reading project files
// ---------------------------------------------------------------------------

/**
 * A regular file of the project by its path relative to the root: no
 * component is a symbolic link, the path stays inside. Undefined when it
 * does not exist.
 */
function readProjectFile(root: string, relative: string, maxBytes: number): Buffer | undefined {
  const parts = relative.split("/");
  const dir = parts.slice(0, -1).join("/");
  if (!isSafeRelativeDir(dir) || parts[parts.length - 1] === "" || parts[parts.length - 1] === ".." || parts[parts.length - 1] === ".") {
    refuse(`not a path inside the project: ${printable(relative, 200)}`, "UNSAFE_PATH");
  }
  let current = root;
  for (const part of parts.slice(0, -1)) {
    current = path.join(current, part);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(current);
    } catch {
      return undefined;
    }
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      refuse(`${printable(relative, 200)}: a directory of the path is a symbolic link or not a directory; not read`, "UNSAFE_PATH");
    }
  }
  try {
    return readFileNoFollow(path.join(root, ...parts), maxBytes);
  } catch (error) {
    return refuse(`${printable(relative, 200)}: ${printable(error instanceof Error ? error.message : String(error), 200)}`, "UNSAFE_PATH");
  }
}

function managerOf(file: string): FixManager | undefined {
  const base = file.split("/").pop() ?? "";
  if (base === "package-lock.json") return "npm";
  if (base === "pnpm-lock.yaml") return "pnpm";
  return undefined;
}

function dirOf(file: string): string {
  const slash = file.lastIndexOf("/");
  return slash < 0 ? "" : file.slice(0, slash);
}

function joinRel(dir: string, name: string): string {
  return dir === "" ? name : `${dir}/${name}`;
}

interface LoadedLock {
  file: string;
  dir: string;
  manager: FixManager;
  text: string;
  info: LockInfo;
}

function loadLock(root: string, file: string, cache: Map<string, LoadedLock | string>): LoadedLock | string {
  const cached = cache.get(file);
  if (cached !== undefined) return cached;
  let loaded: LoadedLock | string;
  const manager = managerOf(file);
  if (!manager) loaded = "not a lockfile this version changes";
  else {
    let buffer: Buffer | undefined;
    try {
      buffer = readProjectFile(root, file, MAX_LOCKFILE_BYTES);
    } catch (error) {
      buffer = undefined;
      loaded = error instanceof Error ? error.message : String(error);
    }
    if (buffer === undefined) loaded = "the lockfile could not be read";
    else {
      const text = buffer.toString("utf8");
      const info = readLock(manager, text);
      loaded = info.unsupported ?? { file, dir: dirOf(file), manager, text, info };
    }
  }
  cache.set(file, loaded);
  return loaded;
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

function advisoryIdOf(finding: Finding): string {
  return finding.advisoryId ?? finding.ruleId;
}

/** Every identifier a dependency finding is known by. */
function identifiersOf(finding: Finding): string[] {
  const ids = new Set<string>([advisoryIdOf(finding)]);
  for (const alias of finding.aliases ?? []) ids.add(alias);
  for (const member of finding.advisoryMembers ?? []) {
    ids.add(member.id);
    for (const alias of member.aliases) ids.add(alias);
  }
  return [...ids];
}

function groupKey(finding: Finding): string {
  return `${finding.file}\u0000${finding.ecosystem ?? ""}\u0000${finding.package ?? ""}\u0000${finding.installedVersion ?? ""}`;
}

type TargetChoice =
  | {
      target: string;
      kind: "patch" | "minor";
      closes: FixAdvisoryRef[];
      leavesOpen: string[];
      reason: string;
      /** What a higher target would close: the nearest fixed version of each advisory that has one. */
      fixes: AdvisoryFixes;
    }
  | { skip: FixSkipReason; needs?: string };

/** The advisories a target was chosen from. */
interface AdvisoryFixes {
  ids: readonly string[];
  /** Advisory to its nearest fixed version above the installed one. */
  fixed: ReadonlyMap<string, string>;
  severity: ReadonlyMap<string, string>;
}

/** `closes` and `leavesOpen` of a package at `target`. */
function closedAt(fixes: AdvisoryFixes, target: string): { closes: FixAdvisoryRef[]; leavesOpen: string[] } {
  const compare = versionComparator("npm");
  const closes = [...fixes.fixed].filter(([, version]) => compare(version, target) <= 0).map(([id]) => id);
  return {
    closes: closes.map((id) => ({ id, severity: fixes.severity.get(id) ?? "" })),
    leavesOpen: fixes.ids.filter((id) => !closes.includes(id)),
  };
}

/**
 * The version a package is moved to, from the advisories of its installed
 * version: the highest of the per-advisory nearest fixed versions that is a
 * patch or minor step. `allIds`: every advisory of the package, for what
 * stays open.
 */
function chooseTarget(installed: string, advisories: readonly Finding[], allIds: readonly string[]): TargetChoice {
  const compare = versionComparator("npm");
  // The nearest fixed version of each advisory, as the report reads it.
  const fixes = new Map<string, string>();
  const severity = new Map<string, string>();
  for (const finding of advisories) {
    const id = advisoryIdOf(finding);
    if (!severity.has(id)) severity.set(id, finding.severity);
    const fixed = finding.fixedVersion;
    if (fixed && compare(fixed, installed) > 0) {
      const previous = fixes.get(id);
      if (!previous || compare(fixed, previous) < 0) fixes.set(id, fixed);
    }
  }
  if (fixes.size === 0) return { skip: "no-known-fix" };
  const sized = [...fixes].map(([id, version]) => ({ id, version, size: classifyUpgrade(installed, version, "npm") }));
  const eligible = sized.filter(
    (item) =>
      (item.size.kind === "patch" || item.size.kind === "minor") &&
      !item.size.possiblyBreaking &&
      isExactNpmVersion(item.version) &&
      !item.version.includes("-"),
  );
  if (eligible.length === 0) {
    const nearest = sized.reduce((best, item) => (compare(item.version, best.version) < 0 ? item : best));
    const reason: FixSkipReason =
      nearest.size.kind === "unknown" || nearest.version.includes("-")
        ? "unknown-size"
        : nearest.size.kind === "major"
          ? "major-upgrade"
          : "possibly-breaking";
    return { skip: reason, needs: nearest.version };
  }
  const target = eligible.reduce((best, item) => (compare(item.version, best.version) > 0 ? item : best));
  const advisoryFixes: AdvisoryFixes = { ids: allIds, fixed: fixes, severity };
  const { closes, leavesOpen } = closedAt(advisoryFixes, target.version);
  return {
    target: target.version,
    kind: target.size.kind as "patch" | "minor",
    closes,
    leavesOpen,
    reason: `chosen ${target.version}: highest of the per-advisory nearest fixed versions that is a patch or minor step from ${installed}; at or above the nearest fixed version of ${closes.length} of ${allIds.length} advisories`,
    fixes: advisoryFixes,
  };
}

/**
 * npm and pnpm lockfiles the scan skipped because of their size (coverage.json
 * of the run), when the file is that large now: the scan has no finding for
 * them, so the plan would be silent about them.
 */
function unreadLockfiles(run: LoadedRun, root: string): FixPlanUnreadLockfile[] {
  const found: FixPlanUnreadLockfile[] = [];
  const skipped = Array.isArray(run.coverage.skipped) ? (run.coverage.skipped as unknown[]) : [];
  for (const item of skipped) {
    const record = objectOf(item);
    const file = record?.path;
    if (typeof file !== "string" || file.length > 1000 || !managerOf(file) || !isSafeRelativeDir(dirOf(file))) continue;
    try {
      const stat = fs.lstatSync(path.join(root, ...file.split("/")));
      if (stat.isFile() && stat.size > MAX_TEXT_FILE_BYTES && !found.some((entry) => entry.file === file)) {
        found.push({ file, reason: "lockfile-too-large", bytes: stat.size });
      }
    } catch {
      // not there now: nothing to say about it
    }
    if (found.length >= 50) break;
  }
  return found;
}

/**
 * The plan of a run: per lockfile the packages a patch or minor upgrade
 * fixes, and everything else that has a dependency advisory with the reason
 * it is not touched. Reads the run and the lockfiles; starts nothing and
 * queries nothing.
 */
export function planDependencyFix(run: LoadedRun, root: string): FixPlan {
  const all = effectiveFindings(run).filter((finding) => finding.category === "sca" && finding.kind === "finding");
  const active = all.filter(isActionable);
  const activeKeys = new Set(active.map(groupKey));
  const locks = new Map<string, LoadedLock | string>();
  const lockfiles = new Map<string, FixPlanLockfile>();
  const skipped: FixPlanSkipped[] = [];
  const skip = (
    pkg: { package: string; installed: string; ecosystem: string; file: string; advisories: string[] },
    reason: FixSkipReason,
    needs?: string,
  ): void => {
    skipped.push({
      package: pkg.package,
      installed: pkg.installed,
      ecosystem: pkg.ecosystem,
      file: pkg.file,
      reason,
      advisories: pkg.advisories,
      ...(needs !== undefined ? { needs } : {}),
    });
  };
  for (const group of groupVulnerablePackages(active)) {
    const pkg = { package: group.package, installed: group.installed, ecosystem: group.ecosystem, file: group.file, advisories: group.advisoryIds };
    if (group.malicious || group.advisories.some(isMaliciousPackageFinding)) {
      skip(pkg, "malicious-package");
      continue;
    }
    if (group.ecosystem.toLowerCase() !== "npm") {
      skip(pkg, "unsupported-ecosystem");
      continue;
    }
    if (group.advisories.some((finding) => finding.resolvedBy) || !managerOf(group.file)) {
      skip(pkg, "unsupported-lockfile");
      continue;
    }
    const lock = loadLock(root, group.file, locks);
    if (typeof lock === "string") {
      skip(pkg, "unsupported-lockfile");
      continue;
    }
    if (!isFixableNpmName(group.package) || !isExactNpmVersion(group.installed)) {
      skip(pkg, "invalid-package-name");
      continue;
    }
    const occurrences = lock.info.entries.filter((entry) => entry.name === group.package && entry.version === group.installed);
    if (occurrences.length === 0) {
      skip(pkg, "not-in-lockfile");
      continue;
    }
    if (occurrences.some((entry) => entry.source !== "registry")) {
      skip(pkg, "non-registry-source");
      continue;
    }
    const choice = chooseTarget(group.installed, group.advisories, group.advisoryIds);
    if ("skip" in choice) {
      skip(pkg, choice.skip, choice.needs);
      continue;
    }
    const direct = lock.info.direct.some((item) => item.name === group.package && item.resolved === group.installed);
    let entry = lockfiles.get(group.file);
    if (!entry) {
      entry = { file: group.file, manager: lock.manager, lockfileVersion: lock.info.lockfileVersion, packages: [] };
      lockfiles.set(group.file, entry);
    }
    entry.packages.push({
      package: group.package,
      installed: group.installed,
      target: choice.target,
      kind: choice.kind,
      relation: direct ? "direct" : "transitive",
      closes: choice.closes,
      leavesOpen: choice.leavesOpen,
      reason: choice.reason,
    });
  }
  // Packages whose advisories were all set aside.
  const inactive = new Map<string, FixPlanSkipped>();
  for (const finding of all) {
    if (isActionable(finding) || activeKeys.has(groupKey(finding))) continue;
    const key = groupKey(finding);
    let entry = inactive.get(key);
    if (!entry) {
      entry = {
        package: finding.package ?? finding.evidence,
        installed: finding.installedVersion ?? "",
        ecosystem: finding.ecosystem ?? "",
        file: finding.file,
        reason: "suppressed",
        advisories: [],
      };
      inactive.set(key, entry);
    }
    const id = advisoryIdOf(finding);
    if (!entry.advisories.includes(id)) entry.advisories.push(id);
  }
  skipped.push(...inactive.values());
  const malicious = skipped.filter((item) => item.reason === "malicious-package");
  return {
    runId: run.runId,
    lockfiles: [...lockfiles.values()],
    skipped: [...malicious, ...skipped.filter((item) => item.reason !== "malicious-package")],
    unreadLockfiles: unreadLockfiles(run, root),
  };
}

// ---------------------------------------------------------------------------
// Refusals that need no process
// ---------------------------------------------------------------------------

function refuse(message: string, code: FixErrorCode): never {
  throw new DependencyFixError(`fix --apply is refused: ${message}`, code);
}

/** fix-result.json of the run says that an earlier `--apply` wrote to the project. */
function alreadyApplied(runDir: string): boolean {
  try {
    const buffer = readFileNoFollow(path.join(runDir, FIX_RESULT_FILE), 64 * 1024 * 1024);
    if (buffer === undefined) return false;
    const lockfiles = objectOf(JSON.parse(buffer.toString("utf8")))?.lockfiles;
    return Array.isArray(lockfiles) && lockfiles.some((lock) => Array.isArray(objectOf(lock)?.filesChanged) && (objectOf(lock)?.filesChanged as unknown[]).length > 0);
  } catch {
    return false;
  }
}

function staticRefusals(run: LoadedRun, root: string, options: DependencyFixOptions, snapshot: LineSnapshot | undefined): void {
  const env = options.env ?? process.env;
  const args = (run.run as { args?: { untrusted?: unknown } }).args ?? {};
  if (args.untrusted === true) {
    refuse("the run was scanned with --untrusted: the manifests of an untrusted repository are not given to a package manager. The plan (without --apply) is available", "UNTRUSTED_RUN");
  }
  const event = env.GITHUB_EVENT_NAME;
  if (typeof event === "string" && /^pull_request/.test(event)) {
    refuse(`this is a ${printable(event, 40)} event: the author of a pull request controls the manifests. Run it on schedule or workflow_dispatch`, "PULL_REQUEST_EVENT");
  }
  const problem = runFilesProblem({ run, root, ruleSet: ruleSetOfRun(run), snapshot, options: { allowRulesChange: true } });
  if (problem) refuse(`${problem.detail} (${problem.reason})`, "RUN_FILES");
  if (alreadyApplied(run.runDir)) {
    refuse(
      `this run was applied before: ${FIX_RESULT_FILE} in its directory names files that were written, so the project is no longer the one the run describes. Scan again and fix that run`,
      "ALREADY_APPLIED",
    );
  }
  if (process.platform === "win32") {
    refuse("on Windows npm and pnpm are command scripts, which code-audit does not start (it never uses a shell)", "UNSUPPORTED_PLATFORM");
  }
  if (options.npmrc !== undefined && options.useRepoNpmrc) {
    refuse("--npmrc and --use-repo-npmrc cannot be combined", "INVALID_ARGUMENT");
  }
}

/** The operator's npmrc: an existing regular file outside the audited root. */
function readOperatorNpmrc(root: string, file: string): string {
  let real: string;
  try {
    real = canonicalPath(path.resolve(file));
  } catch {
    return refuse(`--npmrc ${printable(file, 200)} does not exist`, "NPMRC");
  }
  if (isPathInside(root, real)) {
    refuse("--npmrc points inside the audited root: a file of the repository is not the operator's configuration (use --use-repo-npmrc to allow the repository's own .npmrc)", "NPMRC_INSIDE_ROOT");
  }
  try {
    const buffer = readFileNoFollow(real, MAX_NPMRC_BYTES);
    if (buffer === undefined) throw new Error("missing");
    return buffer.toString("utf8");
  } catch {
    return refuse(`--npmrc ${printable(file, 200)} cannot be read as a regular file of at most ${MAX_NPMRC_BYTES} bytes`, "NPMRC");
  }
}

/**
 * Keys of a repository `.npmrc` that are taken with `--use-repo-npmrc` (where
 * packages come from and how they resolve), each with the values it may
 * have. The value patterns leave out everything the ini parser of npm and
 * pnpm gives a meaning to: quotes, `;` and `#` (comments), `\` (escapes),
 * `$` (`${VAR}` is replaced from the environment of the child), white space
 * and every control character. `strict-ssl` is not on the list: a
 * repository does not switch off the verification of certificates. Neither
 * is any proxy key: the child has one way out, the proxy of this command.
 */
const NPMRC_URL_VALUE = /^https?:\/\/[A-Za-z0-9._~%:/@+=-]{1,2000}$/;
const NPMRC_CREDENTIAL_VALUE = /^[A-Za-z0-9._~%:/@+=-]{1,4096}$/;
const NPMRC_SWITCH_VALUE = /^(?:true|false)$/;
const REPO_NPMRC_RULES: ReadonlyArray<readonly [key: RegExp, value: RegExp]> = [
  [/^(?:registry|@[A-Za-z0-9._~-]+:registry)$/, NPMRC_URL_VALUE],
  [/^\/\/[A-Za-z0-9._~%:/-]+:(?:_authToken|_auth|username|_password)$/, NPMRC_CREDENTIAL_VALUE],
  [
    /^(?:legacy-peer-deps|strict-peer-deps|auto-install-peers|prefer-workspace-packages|dedupe-peer-dependents|resolve-peers-from-workspace-root)$/,
    NPMRC_SWITCH_VALUE,
  ],
  [/^link-workspace-packages$/, /^(?:true|false|deep)$/],
  [/^resolution-mode$/, /^(?:highest|time-based|lowest-direct)$/],
];
const MAX_NPMRC_LINES = 5000;

/** A key that `--use-repo-npmrc` takes from the repository's `.npmrc`. */
export function isRepoNpmrcKey(key: string): boolean {
  return REPO_NPMRC_RULES.some(([pattern]) => pattern.test(key));
}

/**
 * What `--use-repo-npmrc` gives the package manager of a repository's
 * `.npmrc`: written anew, one `key=value` line per pair that is kept, never
 * a line of the file itself. A line ends at `\r`, `\n`, U+2028 or U+2029
 * (npm's ini parser ends one at a lone `\r` too). A pair is kept when its
 * key is on the list and its value is one that key may have; a value in one
 * pair of matching quotes is taken without them. Comments are skipped, and
 * nothing from the first `[section]` header on is read: its keys are not
 * top-level settings, and nothing after it is top-level again.
 */
export function filterRepoNpmrc(text: string): string {
  const kept: string[] = [];
  for (const raw of text.split(/\r\n|[\r\n\u2028\u2029]/).slice(0, MAX_NPMRC_LINES)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    if (/^\[.*\]$/.test(line)) break;
    const equals = line.indexOf("=");
    if (equals <= 0) continue;
    const key = line.slice(0, equals).trim();
    let value = line.slice(equals + 1).trim();
    const quote = value[0];
    if (value.length >= 2 && (quote === '"' || quote === "'") && value.endsWith(quote)) value = value.slice(1, -1);
    const rule = REPO_NPMRC_RULES.find(([pattern]) => pattern.test(key));
    if (!rule || !rule[1].test(value)) continue;
    if (rule[1] === NPMRC_URL_VALUE) {
      try {
        new URL(value);
      } catch {
        continue;
      }
    }
    kept.push(`${key}=${value}`);
  }
  return kept.length > 0 ? `${kept.join("\n")}\n` : "";
}

/** A registry of the configuration in use. */
interface RegistryOrigin {
  /** `host` or `host:port` as a URL has it, lower case. */
  host: string;
  hostname: string;
  /** The port the registry is reached at. */
  port: number;
  /** The registry is named with `http:`. */
  plain: boolean;
  /** Plain http is accepted: the operator's own file names this registry with `http:`. */
  http: boolean;
}

/** Where packages may be downloaded from, given the registry configuration in use. */
interface RegistryRules {
  /** Every host, for the result. */
  hosts: string[];
  /** The registry of packages without a scope registry. */
  defaults: RegistryOrigin[];
  /** `@scope` to the registry of that scope. */
  scoped: Map<string, RegistryOrigin[]>;
}

/**
 * `operator`: the text is the file the operator named with `--npmrc` (only
 * that file can allow a registry over plain http).
 */
function registryRules(npmrc: string | undefined, operator: boolean): RegistryRules {
  const defaults: RegistryOrigin[] = [];
  const scoped = new Map<string, RegistryOrigin[]>();
  const originOf = (text: string): RegistryOrigin | undefined => {
    try {
      const url = new URL(text);
      if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
      const plain = url.protocol === "http:";
      // One spelling of a host: lower case, without the dot that may end a name.
      const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
      return {
        host: url.port !== "" ? `${hostname}:${url.port}` : hostname,
        hostname,
        port: url.port !== "" ? Number(url.port) : plain ? 80 : 443,
        plain,
        http: operator && plain,
      };
    } catch {
      // not a URL: the package manager will say so
      return undefined;
    }
  };
  // A line ends where the ini parser of npm ends one: at a lone `\r` too.
  for (const raw of (npmrc ?? "").split(/\r\n|[\r\n]/)) {
    const match = /^\s*(?:(@[A-Za-z0-9._~-]+):)?registry\s*=\s*["']?([^"'\s]+)/.exec(raw);
    if (!match) continue;
    const origin = originOf(match[2] as string);
    if (!origin) continue;
    if (match[1] === undefined) defaults.push(origin);
    else scoped.set(match[1].toLowerCase(), [...(scoped.get(match[1].toLowerCase()) ?? []), origin]);
  }
  if (defaults.length === 0) defaults.push(originOf(`https://${DEFAULT_REGISTRY_HOST}/`) as RegistryOrigin);
  const hosts = new Set<string>([...defaults, ...[...scoped.values()].flat()].map((origin) => origin.host));
  return { hosts: [...hosts].sort(), defaults, scoped };
}

/**
 * `hostname` (of a URL, lower case, as the URL parser writes it) is not a
 * host on the public internet by its spelling: this machine (`localhost`, a
 * name below it, a loopback address), an address of a private, link-local,
 * carrier-shared or unspecified range (10/8, 172.16/12, 192.168/16,
 * 169.254/16, 100.64/10, 0/8, fc00::/7, fe80::/10, `::`, and the same
 * behind an IPv4-mapped IPv6 address), or a name of a single label, which
 * only a local resolver knows. The URL parser has already written every
 * decimal, hexadecimal and octal spelling of an IPv4 address as four
 * numbers. A public-looking name that resolves to such an address is not
 * seen here.
 */
export function isNonPublicHost(hostname: string): boolean {
  const name = hostname.trim().toLowerCase().replace(/\.$/, "");
  const v4 = (text: string): boolean => {
    const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
    if (!match) return false;
    const [a, b] = [Number(match[1]), Number(match[2])];
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  };
  if (name.startsWith("[") && name.endsWith("]")) {
    const address = name.slice(1, -1);
    if (address === "::" || address === "::1") return true;
    // An IPv4 address inside an IPv6 one: `::ffff:7f00:1`, `::ffff:127.0.0.1`, `64:ff9b::a00:1`.
    const mapped = /^(?:::ffff:|::|64:ff9b::)(?:([0-9a-f]{1,4}):([0-9a-f]{1,4})|(\d{1,3}(?:\.\d{1,3}){3}))$/.exec(address);
    if (mapped) {
      if (mapped[3] !== undefined) return v4(mapped[3]);
      const high = parseInt(mapped[1] as string, 16);
      const low = parseInt(mapped[2] as string, 16);
      return v4(`${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`);
    }
    const first = parseInt(address.split(":")[0] || "0", 16);
    // fc00::/7 (unique local), fe80::/10 (link-local), ff00::/8 (multicast).
    return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(name)) return v4(name);
  if (name === "localhost" || name.endsWith(".localhost")) return true;
  return !name.includes(".");
}

/**
 * What the proxy of this command lets through for these registries: a
 * tunnel to every registry named with `https:`, and plain http to a
 * registry the operator's own file names with `http:`, as a forwarded
 * request or through a tunnel (pnpm 11 asks for a tunnel for plain http
 * too). A registry that the repository's `.npmrc` names with `http:` is in
 * neither list: it is not reached.
 */
function proxyTargets(rules: RegistryRules): { connect: string[]; http: string[] } {
  const origins = [...rules.defaults, ...[...rules.scoped.values()].flat()];
  const plain = origins.filter((origin) => origin.plain && origin.http).map((origin) => proxyTargetKey(origin.hostname, origin.port));
  return {
    connect: [...new Set([...origins.filter((origin) => !origin.plain).map((origin) => proxyTargetKey(origin.hostname, origin.port)), ...plain])],
    http: [...new Set(plain)],
  };
}

/**
 * The entry is downloaded from the registry in use: over https from the
 * default registry or from the registry of the package's own scope. A scope
 * registry is not accepted for a package of another scope or of none. An
 * entry without a download URL (pnpm records none for the default location
 * of a registry) is downloaded from the registry of its name: it does not
 * pass when one of those is named with `http:` by anything but the
 * operator's own file. The rule is the same for npm and pnpm.
 */
function fromRegistryInUse(entry: LockEntry, rules: RegistryRules): boolean {
  const slash = entry.name.indexOf("/");
  const scope = entry.name.startsWith("@") && slash > 0 ? entry.name.slice(0, slash).toLowerCase() : undefined;
  const origins = [...rules.defaults, ...(scope !== undefined ? (rules.scoped.get(scope) ?? []) : [])];
  if (entry.resolved === undefined) return !origins.some((origin) => origin.plain && !origin.http);
  let url: URL;
  try {
    url = new URL(entry.resolved);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return false;
  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  const host = url.port !== "" ? `${hostname}:${url.port}` : hostname;
  return origins.some((origin) => origin.host === host && (url.protocol === "https:" || origin.http));
}

// ---------------------------------------------------------------------------
// The package manager
// ---------------------------------------------------------------------------

interface ManagerInfo {
  path: string;
  version: string;
  major: number;
}

function parseVersion(text: string): [number, number, number] | undefined {
  const match = /^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})/.exec(text.trim());
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : undefined;
}

/** What the child process is given besides the fixed variables. */
interface ChildSetup {
  /** The private directory that is the whole PATH of the child: a link to node, nothing else. */
  bin: string;
  home: string;
  temp: string;
  /** URL of the proxy of this command, with the token of this run. */
  proxyUrl: string;
}

/** The name npm is given for git: a path in the private directory at which nothing exists. */
export const FIX_NO_GIT = "git-is-not-available-to-the-package-manager";

/**
 * The whole environment of the package manager. Nothing of the caller's
 * environment is in it: no token, no PATH entry, no proxy variable (the
 * operator's upstream proxy is used by the proxy of this command, not by
 * the child). The proxy is named in every spelling npm and pnpm read, the
 * `npm_config_*` and `pnpm_config_*` forms included: those come before an
 * npmrc file, so a `proxy=` or `noproxy=` line of a file that is still read
 * (the system-wide npmrc) does not lead around it.
 */
function childEnvironment(setup: ChildSetup): Record<string, string> {
  const env: Record<string, string> = {
    PATH: setup.bin,
    HOME: setup.home,
    USERPROFILE: setup.home,
    TMPDIR: setup.temp,
    LANG: "C",
    // No other version of the package manager is fetched, whatever asks for it.
    COREPACK_ENABLE_NETWORK: "0",
    COREPACK_ENABLE_AUTO_PIN: "0",
    COREPACK_ENABLE_PROJECT_SPEC: "0",
    NO_UPDATE_NOTIFIER: "1",
    // npm starts this for a git dependency: a path at which nothing exists.
    npm_config_git: path.join(setup.bin, FIX_NO_GIT),
  };
  for (const name of ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "npm_config_proxy", "npm_config_https_proxy", "pnpm_config_proxy", "pnpm_config_http_proxy", "pnpm_config_https_proxy"]) {
    env[name] = setup.proxyUrl;
  }
  // No host is exempt from the proxy. An empty value is skipped by npm, so a name that does not exist.
  for (const name of ["npm_config_noproxy", "pnpm_config_noproxy"]) env[name] = "no-host.invalid";
  return env;
}

/**
 * The environment of one package manager: the common one, and the switches
 * that manager has against dependencies that are not registry versions.
 * They are given through the environment and only to the manager that knows
 * the name, so that neither warns about a setting of the other.
 *
 * - npm: `allow-git`, `allow-remote`, `allow-file` and `allow-directory`
 *   set to `none` (npm 11 has them; npm 9 and 10 ignore the variables
 *   without a word). With them npm 11 refuses a git, URL, tarball-file or
 *   directory dependency that registry metadata names before it fetches or
 *   reads anything.
 * - pnpm: `block-exotic-subdeps` (pnpm 10.34.10 and 11.21.0 have it, 11 on
 *   by default; 9.15.x and 10.2.0 ignore it; it was not seen to keep pnpm
 *   from reading a `file:` or `link:` path, the lockfile check rejects those), and `update-notifier` off: the
 *   banner is a request of its own and text in the output.
 */
function managerEnvironment(base: Readonly<Record<string, string>>, manager: FixManager): Record<string, string> {
  const env: Record<string, string> = { ...base };
  if (manager === "npm") {
    for (const name of ["allow_git", "allow_remote", "allow_file", "allow_directory"]) env[`npm_config_${name}`] = "none";
  } else {
    for (const prefix of ["npm_config_", "pnpm_config_"]) {
      env[`${prefix}block_exotic_subdeps`] = "true";
      env[`${prefix}update_notifier`] = "false";
    }
  }
  return env;
}

function realOrUndefined(file: string): string | undefined {
  try {
    // The native call gives the spelling the file system has: on a
    // case-insensitive volume the JavaScript one keeps the spelling it was given.
    return fs.realpathSync.native(file);
  } catch {
    return undefined;
  }
}

/** A directory nothing is started from: its real path, and what the file system identifies it by. */
interface Fence {
  path: string;
  dev?: bigint;
  ino?: bigint;
}

function fencesOf(dirs: readonly string[]): Fence[] {
  return dirs.map((dir) => {
    const real = realOrUndefined(dir) ?? dir;
    try {
      const stat = fs.statSync(real, { bigint: true });
      return { path: real, dev: stat.dev, ino: stat.ino };
    } catch {
      return { path: real };
    }
  });
}

const MAX_PATH_DEPTH = 256;

/**
 * `candidate` (a directory or a file) is one of the fenced directories or
 * lies below one. Decided twice: on the native real path, and by comparing
 * device and inode of the candidate and of each of its parent directories
 * with those of the fenced directories, so that another spelling of the same
 * directory (letter case on a case-insensitive volume, Unicode
 * normalisation) changes nothing. A candidate that cannot be resolved counts
 * as inside: it is not used.
 */
function insideFence(candidate: string, fences: readonly Fence[]): boolean {
  const real = realOrUndefined(candidate);
  if (real === undefined) return true;
  if (fences.some((fence) => isPathInside(fence.path, real))) return true;
  let current = real;
  for (let depth = 0; depth < MAX_PATH_DEPTH; depth += 1) {
    try {
      const stat = fs.statSync(current, { bigint: true });
      if (fences.some((fence) => fence.dev === stat.dev && fence.ino === stat.ino)) return true;
    } catch {
      return true;
    }
    const parent = path.dirname(current);
    if (parent === current) return false;
    current = parent;
  }
  return true;
}

/**
 * The directories from `root` (a canonical path) upward that hold a `.git`
 * entry, file or directory: the top level of every git work tree the root
 * can belong to, found without starting git. Nearest first.
 */
export function enclosingWorkTrees(root: string): string[] {
  const found: string[] = [];
  let current = root;
  for (let depth = 0; depth < MAX_PATH_DEPTH; depth += 1) {
    try {
      fs.lstatSync(path.join(current, ".git"));
      found.push(current);
    } catch {
      // no .git entry here
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return found;
}

/**
 * `pathEnv` without the entries a repository can put a program behind: a
 * relative entry (resolved against whatever the working directory is), an
 * entry that does not exist, and an entry that is inside one of `forbidden`
 * (the audited root, every directory above it with a `.git` entry; see
 * `insideFence`). Under `npm exec`, `npx` and `pnpm exec` the repository's
 * `node_modules/.bin` comes first on PATH.
 */
export function fixPathEnv(pathEnv: string, forbidden: readonly string[]): string {
  const fences = fencesOf(forbidden);
  const kept: string[] = [];
  for (const entry of pathEnv.split(path.delimiter)) {
    if (entry === "" || !path.isAbsolute(entry)) continue;
    if (insideFence(entry, fences)) continue;
    if (!kept.includes(entry)) kept.push(entry);
  }
  return kept.join(path.delimiter);
}

// ---------------------------------------------------------------------------
// Where the copy is made
// ---------------------------------------------------------------------------

/**
 * What a package manager looks for in the directories above its working
 * directory. `.npmrc` is not on the list: neither npm (started with
 * `--prefix=.`) nor pnpm (with a workspace file in the copy) reads one that
 * lies above the copy, and the user configuration is the `.npmrc` of the
 * temporary HOME, not the operator's. The user's own `~/.npmrc` would
 * otherwise rule out every directory below the home directory.
 */
export const FIX_ANCESTOR_FILES = ["package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-workspace.yaml", ".pnpmfile.cjs", ".pnpmfile.mjs", "node_modules"] as const;

function ancestorsOf(dir: string): string[] {
  const list: string[] = [];
  let current = dir;
  for (let depth = 0; depth < MAX_PATH_DEPTH; depth += 1) {
    list.push(current);
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return list;
}

/**
 * Why another user could put a file above `dir` (a real path): the
 * directory itself or one above it belongs to someone who is neither the
 * current user nor root, or is writable by its group or by everyone. A
 * sticky bit changes nothing here: in `/tmp` everyone can create
 * `/tmp/package.json`. Undefined when nobody else can.
 */
export function sharedAncestorProblem(dir: string, uid: number | undefined = typeof process.getuid === "function" ? process.getuid() : undefined): string | undefined {
  if (uid === undefined) return undefined;
  for (const current of ancestorsOf(dir)) {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(current);
    } catch {
      return `${printable(current, 200)} cannot be read`;
    }
    if (!stat.isDirectory()) return `${printable(current, 200)} is not a directory`;
    if (stat.uid !== uid && stat.uid !== 0) return `${printable(current, 200)} belongs to another user`;
    if ((stat.mode & 0o022) !== 0) return `${printable(current, 200)} is writable by its group or by everyone`;
  }
  return undefined;
}

/** The first file a package manager would find above its working directory, in `dir` or a directory above it. */
export function ancestorFileProblem(dir: string): string | undefined {
  for (const current of ancestorsOf(dir)) {
    for (const name of FIX_ANCESTOR_FILES) {
      try {
        fs.lstatSync(path.join(current, name));
        return `${printable(path.join(current, name), 200)} exists`;
      } catch {
        // not there
      }
    }
  }
  return undefined;
}

/** A directory the working directory may be created in. */
export interface ScratchCandidate {
  what: string;
  dir: string;
  /** Created (mode 0700) when it does not exist. */
  create?: boolean;
  /** It must be a directory of the current user with mode 0700 exactly. */
  privateOnly?: boolean;
  /** The caller named it: who can write above it is not checked. */
  explicit?: boolean;
}

/**
 * Where the working directory may be created, in the order they are tried:
 * `$XDG_RUNTIME_DIR` (a directory of the user alone; on Linux also
 * `/run/user/<uid>` when the variable is not set), a directory of this
 * tool under the user's cache directory (`~/Library/Caches/code-audit` on
 * macOS, `${XDG_CACHE_HOME:-~/.cache}/code-audit` elsewhere), and the
 * system temporary directory. An explicit directory replaces all three.
 */
export function scratchCandidates(
  explicit: string | undefined,
  source: { env?: Record<string, string | undefined>; platform?: string; home?: string; tmp?: string; uid?: number } = {},
): ScratchCandidate[] {
  if (explicit !== undefined && explicit !== "") return [{ what: "the directory named for it", dir: path.resolve(explicit), explicit: true }];
  const env = source.env ?? process.env;
  const candidates: ScratchCandidate[] = [];
  const platform = source.platform ?? process.platform;
  const runtime = env.XDG_RUNTIME_DIR;
  if (typeof runtime === "string" && path.isAbsolute(runtime)) candidates.push({ what: "$XDG_RUNTIME_DIR", dir: runtime, privateOnly: true });
  // Where systemd puts that directory, for a process that was not given the variable.
  const uid = source.uid ?? (typeof process.getuid === "function" ? process.getuid() : undefined);
  if (platform !== "darwin" && platform !== "win32" && uid !== undefined && runtime !== `/run/user/${uid}`) {
    candidates.push({ what: "the runtime directory of the user", dir: `/run/user/${uid}`, privateOnly: true });
  }
  const home = source.home ?? os.homedir();
  if (home !== "" && path.isAbsolute(home)) {
    const cache =
      platform === "darwin"
        ? path.join(home, "Library", "Caches")
        : typeof env.XDG_CACHE_HOME === "string" && path.isAbsolute(env.XDG_CACHE_HOME)
          ? env.XDG_CACHE_HOME
          : path.join(home, ".cache");
    candidates.push({ what: "the user's cache directory", dir: path.join(cache, "code-audit"), create: true });
  }
  candidates.push({ what: "the system temporary directory", dir: source.tmp ?? os.tmpdir() });
  return candidates;
}

/**
 * The first of `candidates` the working directory can be created in, as a
 * real path, or the reason each one is not used. A directory is used when
 *
 * - it lies outside every one of `forbidden` (the audited root and the git
 *   work trees around it): the package manager never runs in the repository,
 *   and a temporary directory set to a place inside it does not change that;
 * - nobody else can write the directory or one above it
 *   (`sharedAncestorProblem`; not asked of a directory the caller named);
 * - neither it nor a directory above it holds a file a package manager
 *   looks for above its working directory (`FIX_ANCESTOR_FILES`).
 */
export function chooseScratchBase(candidates: readonly ScratchCandidate[], forbidden: readonly string[]): { dir?: string; problems: string[] } {
  const fences = fencesOf(forbidden);
  const problems: string[] = [];
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  for (const candidate of candidates) {
    const no = (why: string): void => void problems.push(`${candidate.what} (${printable(candidate.dir, 200)}): ${why}`);
    try {
      if (candidate.create) {
        // Outside the repository before anything is created there.
        const existing = ancestorsOf(candidate.dir).map(realOrUndefined).find((item) => item !== undefined);
        if (existing !== undefined && !insideFence(existing, fences)) fs.mkdirSync(candidate.dir, { recursive: true, mode: 0o700 });
      }
    } catch {
      // it cannot be created: looked at below
    }
    const real = realOrUndefined(candidate.dir);
    if (real === undefined) {
      no(candidate.create ? "does not exist and cannot be created" : "does not exist");
      continue;
    }
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(real);
    } catch {
      no("cannot be read");
      continue;
    }
    if (!stat.isDirectory()) {
      no("is not a directory");
      continue;
    }
    if (insideFence(real, fences)) {
      no("lies inside the audited repository");
      continue;
    }
    if (!candidate.explicit && uid !== undefined) {
      if ((candidate.create || candidate.privateOnly) && stat.uid !== uid) {
        no("belongs to another user");
        continue;
      }
      if (candidate.create && (stat.mode & 0o777) !== 0o700) {
        try {
          fs.chmodSync(real, 0o700);
          stat = fs.lstatSync(real);
        } catch {
          // judged by the mode it has
        }
      }
      if ((candidate.create || candidate.privateOnly) && (stat.mode & 0o777) !== 0o700) {
        no("is not a directory of mode 0700");
        continue;
      }
      const shared = sharedAncestorProblem(real, uid);
      if (shared !== undefined) {
        no(`another user can write above it (${shared})`);
        continue;
      }
    }
    const file = ancestorFileProblem(real);
    if (file !== undefined) {
      no(`a package manager would read a file above its working directory (${file})`);
      continue;
    }
    // Asked by doing it: a sandbox that keeps a process from writing there
    // (an agent's shell, a read-only home in CI) is not seen in the mode bits.
    try {
      fs.rmdirSync(fs.mkdtempSync(path.join(real, "code-audit-fix-probe-")));
    } catch {
      no("a directory cannot be created in it");
      continue;
    }
    return { dir: real, problems };
  }
  return { problems };
}

/**
 * node for the package manager: the first one on `pathEnv` (already without
 * entries inside the repository), or the one that runs code-audit; its real
 * path, which must be outside `forbidden` too.
 */
function findNode(pathEnv: string, forbidden: readonly string[]): string {
  const fences = fencesOf(forbidden);
  for (const candidate of [findExecutable("node", pathEnv), process.execPath]) {
    if (candidate === undefined) continue;
    const real = realOrUndefined(candidate);
    if (real !== undefined && !insideFence(real, fences)) return real;
  }
  return refuse("node was not found on PATH outside the audited repository, and the node that runs code-audit is a file of it: the package manager is not started with a program of the repository", "NODE_MISSING");
}

/**
 * The package manager: the first one on `pathEnv` (already without entries
 * inside the repository, see `fixPathEnv`), whose real path is outside
 * `forbidden` as well. It is started by that real path. `fullPathEnv` is
 * only read to say why none was found.
 */
async function findManager(
  manager: FixManager,
  pathEnv: string,
  fullPathEnv: string,
  forbidden: readonly string[],
  scratch: string,
  env: Record<string, string>,
): Promise<ManagerInfo> {
  const found = findExecutable(manager, pathEnv);
  if (!found) {
    if (findExecutable(manager, fullPathEnv)) {
      refuse(
        `the only ${manager} on PATH is reached through a relative PATH entry or one inside the audited repository or a git work tree around it (${forbidden.slice(0, 4).map((dir) => printable(dir, 200)).join(", ")}; node_modules/.bin under npm exec, npx or pnpm exec): a program of the repository is not started. Install ${manager} outside the repository, or run code-audit directly`,
        "MANAGER_INSIDE_ROOT",
      );
    }
    refuse(`${manager} was not found on PATH`, "MANAGER_MISSING");
  }
  const real = realOrUndefined(found as string) ?? (found as string);
  if (insideFence(found as string, fencesOf(forbidden))) {
    refuse(`${manager} on PATH is a file of the audited repository (${printable(real, 200)}): a program of the repository is not started`, "MANAGER_INSIDE_ROOT");
  }
  if (/[\\/]corepack[\\/]/i.test(real)) {
    refuse(`${manager} on PATH is a Corepack shim, which downloads the version a repository names; install ${manager} itself`, "MANAGER_COREPACK");
  }
  const empty = path.join(scratch, "probe");
  fs.mkdirSync(empty, { recursive: true });
  const probe = await runTool(real, ["--version"], {
    cwd: empty,
    timeoutMs: 30_000,
    maxOutputBytes: 64 * 1024,
    env: managerEnvironment(env, manager),
  });
  const line = probe.stdout.split("\n").map((item) => item.trim()).filter(Boolean).pop() ?? "";
  const version = parseVersion(line);
  // `9.15.5-0`, `10.2.0-rc.1`, `13.0.0-alpha.0`: by its numbers such a version
  // passes, and it is not the release that was looked at.
  if (probe.exitCode === 0 && version && /^v?\d+\.\d+\.\d+-/.test(line)) {
    refuse(`${manager} ${printable(line, 40)} is a pre-release: pre-release versions of the package manager are not accepted (the minimum is ${FIX_MINIMUM_VERSIONS[manager]}, a release)`, "MANAGER_TOO_OLD");
  }
  if (probe.exitCode !== 0 || !version) {
    return refuse(
      `${manager} --version did not answer with a version. It is started by its real path (${printable(real, 200)}) with a PATH that holds node and nothing else: a launcher that looks for other programs (a version manager's shim) does not work here; put ${manager} itself on PATH`,
      "MANAGER_MISSING",
    );
  }
  const lower = (minimumText: string): boolean => {
    const minimum = parseVersion(minimumText) as [number, number, number];
    return version[0] !== minimum[0] ? version[0] < minimum[0] : version[1] !== minimum[1] ? version[1] < minimum[1] : version[2] < minimum[2];
  };
  if (lower(FIX_MINIMUM_VERSIONS[manager])) {
    refuse(`${manager} ${version.join(".")} is below the minimum ${FIX_MINIMUM_VERSIONS[manager]}`, "MANAGER_TOO_OLD");
  }
  const inMajor = FIX_MINIMUM_IN_MAJOR[manager][version[0]];
  if (inMajor !== undefined && lower(inMajor)) {
    refuse(
      `${manager} ${version.join(".")} is below ${inMajor}, the first ${manager} ${version[0]} that asks every host through its proxy: an older one connects to a git host directly when registry metadata names a git dependency`,
      "MANAGER_TOO_OLD",
    );
  }
  return { path: real, version: version.join("."), major: version[0] };
}

// ---------------------------------------------------------------------------
// One lockfile
// ---------------------------------------------------------------------------

type JsonObject = Record<string, unknown>;

function objectOf(value: unknown): JsonObject | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as JsonObject) : undefined;
}

/** Keys of the `pnpm` field of a package.json and of pnpm-workspace.yaml that are copied: data resolution reads, nothing that names a program or a file. */
const PNPM_FIELD_KEYS = new Set(["overrides", "packageExtensions", "peerDependencyRules", "allowedDeprecatedVersions", "ignoredOptionalDependencies", "supportedArchitectures"]);
const PNPM_WORKSPACE_KEYS = new Set([
  "packages",
  "catalog",
  "catalogs",
  "overrides",
  "packageExtensions",
  "peerDependencyRules",
  "allowedDeprecatedVersions",
  "ignoredOptionalDependencies",
  "supportedArchitectures",
  "autoInstallPeers",
  "excludeLinksFromLockfile",
  "peersSuffixMaxLength",
  "dedupePeerDependents",
  "dedupeDirectDeps",
  "strictPeerDependencies",
  "resolutionMode",
  "linkWorkspacePackages",
  "preferWorkspacePackages",
  "saveWorkspaceProtocol",
  "injectWorkspacePackages",
  "minimumReleaseAge",
  "minimumReleaseAgeExclude",
]);

const MANIFEST_SPEC_MEMBERS = new Set(["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions"]);

/** `{name: {<flag>: boolean}}` with package names as keys, and nothing else in it. */
function flagMap(value: unknown, flag: string): JsonObject | undefined {
  const record = objectOf(value);
  if (!record) return undefined;
  const kept: JsonObject = {};
  for (const [name, item] of Object.entries(record)) {
    const flagValue = objectOf(item)?.[flag];
    if (isFixableNpmName(name) && typeof flagValue === "boolean") kept[name] = { [flag]: flagValue };
  }
  return kept;
}

/**
 * The manifest the package manager sees: the members resolution reads, and
 * nothing else. The list is of what is copied, not of what is removed:
 *
 * - `name`, `version`, `private`;
 * - `dependencies`, `devDependencies`, `optionalDependencies`,
 *   `peerDependencies`, `overrides`, `resolutions` (every spec in them was
 *   checked before);
 * - `peerDependenciesMeta` reduced to `{name: {optional}}` and
 *   `dependenciesMeta` reduced to `{name: {injected}}` (pnpm records both in
 *   the lockfile), `bundleDependencies` / `bundledDependencies` as a list of
 *   package names or a boolean, `publishConfig` reduced to a relative
 *   `directory` (pnpm records it for a workspace package);
 * - `workspaces`, written here: `workspaceDirs` are the workspace
 *   directories of the lockfile, for the root manifest of an npm project
 *   that has `workspaces`; they are named one by one, in the form the member
 *   had (an array, or `{packages: [...]}`). Every other manifest gets no
 *   `workspaces` (pnpm does not read the member; npm reads the root's);
 * - the `pnpm` field reduced to its data keys.
 *
 * Left out with everything else: `scripts`, `packageManager`, `devEngines`
 * and `engines` (`engines.runtime` makes pnpm download a runtime from
 * another host, and `engines.pnpm` or `engines.npm` can refuse the package
 * manager that runs), `os`, `cpu` and `libc` (they describe where the
 * project itself runs; which optional packages are locked does not depend
 * on them), `bin`, `license`, `funding`. npm records some of those in the
 * project entries of package-lock.json: `keepProjectEntryMembers` puts them
 * back.
 */
function neutralManifest(manifest: JsonObject, workspaceDirs?: readonly string[]): JsonObject {
  const copy: JsonObject = {};
  for (const [key, value] of Object.entries(manifest)) {
    if (key === "name" || key === "version") {
      if (typeof value === "string") copy[key] = value;
    } else if (key === "private") {
      if (typeof value === "boolean") copy[key] = value;
    } else if (MANIFEST_SPEC_MEMBERS.has(key)) {
      if (objectOf(value)) copy[key] = value;
    } else if (key === "peerDependenciesMeta" || key === "dependenciesMeta") {
      const kept = flagMap(value, key === "peerDependenciesMeta" ? "optional" : "injected");
      if (kept && Object.keys(kept).length > 0) copy[key] = kept;
    } else if (key === "bundleDependencies" || key === "bundledDependencies") {
      if (typeof value === "boolean") copy[key] = value;
      else if (Array.isArray(value)) copy[key] = value.filter((name): name is string => typeof name === "string" && isFixableNpmName(name));
    } else if (key === "publishConfig") {
      const directory = objectOf(value)?.directory;
      if (typeof directory === "string" && directory !== "" && isSafeRelativeDir(directory.replace(/^\.\//, "").replace(/\/$/, ""))) copy[key] = { directory };
    } else if (key === "workspaces") {
      if (workspaceDirs !== undefined && value !== null && value !== undefined) copy[key] = Array.isArray(value) ? [...workspaceDirs] : { packages: [...workspaceDirs] };
    } else if (key === "pnpm") {
      const pnpm = objectOf(value);
      if (pnpm) {
        const kept: JsonObject = {};
        for (const [member, content] of Object.entries(pnpm)) if (PNPM_FIELD_KEYS.has(member)) kept[member] = content;
        copy[key] = kept;
      }
    }
  }
  return copy;
}

/**
 * pnpm-workspace.yaml as the package manager sees it: the data keys, and
 * `packages` written here as exactly the workspace directories of the
 * lockfile (no pattern of the repository), or as `.` alone when the
 * lockfile has only the root. The copy always has this file, also when the
 * project has none: pnpm looks for the nearest pnpm-workspace.yaml from its
 * working directory upward, and with one in the copy it does not look above.
 */
function neutralWorkspace(document: JsonObject, workspaceDirs: readonly string[]): JsonObject {
  const kept: JsonObject = {};
  for (const [key, value] of Object.entries(document)) if (PNPM_WORKSPACE_KEYS.has(key) && key !== "packages") kept[key] = value;
  return { packages: workspaceDirs.length > 0 ? [...workspaceDirs] : ["."], ...kept };
}

interface Workspace {
  root: string;
  lock: LoadedLock;
  manager: ManagerInfo;
  /** Original bytes of every file that was copied, by path relative to the audit root. */
  originals: Map<string, Buffer>;
  /** package.json paths relative to the audit root. */
  manifests: string[];
  /** pnpm-workspace.yaml relative to the audit root (pnpm), whether or not it exists. */
  workspaceFile?: string;
  /** The workspace directories of the lockfile, relative to its own: what the copy names as its workspaces. */
  workspaceDirs: string[];
  /** Where overrides are written. */
  overridesHome: "package-json" | "workspace-yaml";
  overridesPath: string[];
  /** Names the project already has an override for. */
  overridden: Set<string>;
  work: string;
  cwd: string;
  env: Record<string, string>;
  /** The proxy the child reaches the network through. */
  proxy: RegistryProxy;
  /** `host:port` pairs the proxy refused during the runs for this lockfile. */
  refusedHosts: string[];
  /** Registries (or the upstream proxy on the way to them) the proxy could not reach during those runs. */
  unreachableHosts: string[];
  repoNpmrc?: string;
  registry: RegistryRules;
  options: DependencyFixOptions;
  track: (child: ChildProcess) => void;
  commands: FixCommandRecord[];
  attempts: number;
  /** What the package.json files declare (spec and section are read from the file that is edited). */
  declarations: DirectDeclaration[];
  /**
   * Advisory identifiers the original lockfile has, by package name: the
   * answer of an OSV.dev query made in this invocation, never the run.
   */
  known: Map<string, Set<string>>;
}

interface AttemptFailure {
  status: FixPackageStatus;
  reason: FixFailureReason;
  package?: string;
  advisory?: string;
  /** A higher target that is still a patch or minor step and fixes the new advisories of the version reached. */
  retarget?: string;
}

interface AttemptResult {
  /**
   * A failure of the whole attempt that no single package explains.
   * `final`: trying again with fewer packages would end the same way (a
   * timeout, settings of the project that the copy does not have).
   */
  global?: { reason: FixFailureReason; package?: string; advisory?: string; output?: string[]; final?: boolean };
  /** Packages of the attempt that failed, with the reason. */
  failed: Map<FixPlanPackage, AttemptFailure>;
  /** Versions each package has in the lockfile after the attempt. */
  resolved?: Map<FixPlanPackage, string[]>;
  lockText?: string;
  /** SHA-256 of `lockText` as it stood in the copy when the checks ran on it. */
  checkedSha256?: string;
  /** Final text of every project file that differs from the original, relative to the audit root. */
  files?: Map<string, string>;
  how?: Map<FixPlanPackage, "lockfile" | "manifest" | "override">;
  overrides?: FixOverrideRecord[];
  otherChanges?: FixLockfileResult["otherChanges"];
}

/**
 * Output of a package manager that says it read, or was asked for, a file by
 * a path or a link, or that it could not parse a file. Registry metadata can
 * name a dependency as `file:<path>` or `link:<path>`; npm and pnpm then read
 * `<path>/package.json` (or `package.yaml`) on the operator's machine, and
 * their parse error quotes the first lines of what they found there.
 */
const QUOTES_A_FILE =
  /\b(?:file|link):|\bEJSONPARSE\b|\bJSON\.parse\b|\bERR_PNPM_(?:JSON_PARSE|YAML_PARSE|BAD_PACKAGE_JSON|LOCAL_SUBDEP_NOT_ALLOWED|EXOTIC_SUBDEP|LINKED_PKG_DIR_NOT_FOUND|NO_IMPORTER_MANIFEST_FOUND)\b|\bEALLOW(?:FILE|DIRECTORY|REMOTE|GIT)\b|Unexpected (?:token|end|identifier|number|string|non-whitespace)|is not valid JSON|while parsing|Failed to parse|bad indentation|YAMLException|YAMLParseError|Invalid package\.json|package\.(?:json|yaml|json5)\b.*(?:invalid|parse|malformed)/i;

/** An absolute path in a line of output (after the working directory was replaced): `/x/y`, `~/x`, `file:///x`. */
const ABSOLUTE_PATH = /(?:^|[\s"'`(\[{=,;:|])(?:~?\/(?!\/)[^\s/]|[A-Za-z]:[\\/])|file:\/\/\//;

const COPY_PLACEHOLDER = "<copy>";

/**
 * The lines of a package manager's output that are kept (fix-result.json,
 * the terminal): the last few, bounded, redacted, and never text of a file
 * outside the copy.
 *
 * - When the output says anywhere that the package manager dealt with a
 *   `file:` or `link:` reference or failed to parse a file (`QUOTES_A_FILE`),
 *   nothing of that run is kept: the error block quotes the file, in lines
 *   that carry no path.
 * - Otherwise the path of the working directory is written as `<copy>`, and
 *   every line that still holds an absolute path is dropped: a path outside
 *   the copy is where a quoted file would come from. Frames of a stack
 *   trace go with them.
 *
 * `scratch`: the working directory of the command, in every spelling it has.
 */
export function keptOutputLines(output: string, scratch: readonly string[], token?: string): string[] {
  let raw = token !== undefined && token !== "" ? output.split(token).join("***") : output;
  if (QUOTES_A_FILE.test(raw.split(/\r?\n/).filter((line) => !/^\s*at\s/.test(line)).join("\n"))) return [];
  for (const dir of [...scratch].sort((x, y) => y.length - x.length)) if (dir !== "" && dir !== "/") raw = raw.split(dir).join(COPY_PLACEHOLDER);
  return redactText(raw)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "" && !/^at\s/.test(line) && !ABSOLUTE_PATH.test(line))
    .slice(-OUTPUT_TAIL_LINES)
    .map((line) => printable(line, 300));
}

function tail(result: RunToolResult, workspace: Workspace): string[] {
  const scratch = path.dirname(workspace.work);
  return keptOutputLines(`${result.stdout}\n${result.stderr}`, [scratch, realOrUndefined(scratch) ?? scratch], workspace.proxy.token);
}

function writeCopy(workspace: Workspace, relative: string, text: string): void {
  const target = path.join(workspace.work, ...relative.split("/"));
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, text);
}

/** Every file below the copy, relative POSIX paths; a symbolic link is listed by its own path. */
function listCopy(dir: string, prefix = "", found: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const relative = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isDirectory() && !entry.isSymbolicLink()) {
      const before = found.length;
      listCopy(path.join(dir, entry.name), relative, found);
      // An empty directory the package manager made is a change too.
      if (found.length === before) found.push(`${relative}/`);
    } else found.push(relative);
    if (found.length > 5000) break;
  }
  return found;
}

function entryMap(info: LockInfo): Map<string, LockEntry> {
  return new Map(info.entries.map((entry) => [entry.key, entry]));
}

async function runManager(workspace: Workspace, stage: FixCommandRecord["stage"]): Promise<RunToolResult> {
  const args = fixManagerArguments(workspace.lock.manager, workspace.lock.info.lockfileVersion);
  // A host the proxy refuses ends the run at once: the package manager would
  // try again for a minute and more, and nothing it then writes is used.
  let child: ChildProcess | undefined;
  let stop = false;
  workspace.proxy.onRefused(() => {
    stop = true;
    if (child) killProcessTree(child);
  });
  let result: RunToolResult;
  try {
    result = await runTool(workspace.manager.path, args, {
      cwd: workspace.cwd,
      timeoutMs: workspace.options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxOutputBytes: MAX_TOOL_OUTPUT_BYTES,
      env: managerEnvironment(workspace.env, workspace.lock.manager),
      onSpawn: (started) => {
        child = started;
        workspace.track(started);
        if (stop) killProcessTree(started);
      },
    });
  } finally {
    workspace.proxy.onRefused(undefined);
  }
  for (const host of workspace.proxy.refused()) if (!workspace.refusedHosts.includes(host)) workspace.refusedHosts.push(host);
  for (const host of workspace.proxy.unreachable()) if (!workspace.unreachableHosts.includes(host)) workspace.unreachableHosts.push(host);
  workspace.commands.push({ argv: [workspace.lock.manager, ...args], stage, exitCode: result.exitCode, timedOut: result.timedOut });
  return result;
}

/**
 * The output says that the package manager wanted git: npm names the path it
 * was given for it or says that git dependencies are switched off
 * (`EALLOWGIT`), pnpm names the program.
 */
function wantedGit(result: RunToolResult): boolean {
  const text = `${result.stdout}\n${result.stderr}`;
  return text.includes(FIX_NO_GIT) || /\bspawn git ENOENT\b/.test(text) || /\bEALLOWGIT\b/.test(text);
}

/**
 * The output says that the package manager refused a dependency that is not
 * a registry version: npm 11 with `allow-remote`, `allow-file` or
 * `allow-directory` set to `none`, pnpm with `block-exotic-subdeps`.
 */
function refusedExotic(result: RunToolResult): boolean {
  return /\bEALLOW(?:REMOTE|FILE|DIRECTORY)\b|\bERR_PNPM_EXOTIC_SUBDEP\b/.test(`${result.stdout}\n${result.stderr}`);
}

function isStringList(value: unknown): boolean {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function optional(value: unknown, test: (value: unknown) => boolean): boolean {
  return value === undefined || value === null || test(value);
}

function isObjectList(value: unknown, test: (item: JsonObject) => boolean): boolean {
  return Array.isArray(value) && value.every((item) => {
    const record = objectOf(item);
    return record !== undefined && test(record);
  });
}

const isText = (value: unknown): boolean => typeof value === "string";

/**
 * `value` is the record of the advisory `id` as OSV.dev documents it: an
 * object with that identifier, and every member this tool reads of the
 * documented type. Members it does not read are not looked at.
 */
export function isAdvisoryRecord(value: unknown, id: string): boolean {
  const record = objectOf(value);
  if (!record || record.id !== id) return false;
  return (
    optional(record.summary, isText) &&
    optional(record.details, isText) &&
    optional(record.withdrawn, isText) &&
    optional(record.aliases, isStringList) &&
    optional(record.related, isStringList) &&
    optional(record.upstream, isStringList) &&
    optional(record.severity, (list) => isObjectList(list, (item) => optional(item.type, isText) && optional(item.score, isText))) &&
    optional(record.references, (list) => isObjectList(list, (item) => optional(item.url, isText) && optional(item.type, isText))) &&
    optional(record.database_specific, (item) => {
      const specific = objectOf(item);
      return specific !== undefined && optional(specific.severity, isText) && optional(specific.cwe_ids, isStringList);
    }) &&
    optional(record.affected, (list) =>
      isObjectList(
        list,
        (affected) =>
          optional(affected.package, (item) => {
            const pkg = objectOf(item);
            return pkg !== undefined && optional(pkg.name, isText) && optional(pkg.ecosystem, isText) && optional(pkg.purl, isText);
          }) &&
          optional(affected.versions, isStringList) &&
          optional(affected.ranges, (ranges) =>
            isObjectList(
              ranges,
              (range) =>
                optional(range.type, isText) &&
                optional(range.repo, isText) &&
                optional(range.events, (events) => isObjectList(events, (event) => Object.values(event).every(isText))),
            ),
          ) &&
          optional(affected.database_specific, (item) => {
            const specific = objectOf(item);
            return specific !== undefined && optional(specific.cwes, (cwes) => isObjectList(cwes, (cwe) => optional(cwe.cweId, isText)));
          }) &&
          optional(affected.ecosystem_specific, (item) => objectOf(item) !== undefined),
      ),
    )
  );
}

interface LockfileCheck {
  /** Findings of the lockfile. */
  findings: Finding[];
  /** `osvAnswerKey` of the packages OSV.dev answered completely. */
  answered: ReadonlySet<string>;
}

/**
 * The dependency part of the scan on a directory that holds a copy of the
 * lockfile, with a fresh OSV.dev query. Throws when a request failed: a
 * lockfile that was not checked is not written.
 */
async function checkLockfile(dir: string, lockFile: string, options: DependencyFixOptions): Promise<LockfileCheck> {
  // An advisory record whose members are not of the types OSV.dev documents
  // was not understood: what would be read from it (affected versions, the
  // fixed version, whether the package is malicious) is not a check.
  const http = options.http ?? fetchHttpClient;
  let malformed: string | undefined;
  const checking: HttpClient = {
    postJson: (url, body, requestOptions) => http.postJson(url, body, requestOptions),
    async getJson(url, requestOptions) {
      const detail = await http.getJson(url, requestOptions);
      let id = url.slice(url.lastIndexOf("/") + 1);
      try {
        id = decodeURIComponent(id);
      } catch {
        // compared as it is
      }
      if (!isAdvisoryRecord(detail, id)) malformed ??= id;
      return detail;
    },
  };
  let scanned: Awaited<ReturnType<typeof runSca>>;
  // `dir` is a directory this command made for a copy of the lockfile. Its
  // place may be one a scan refuses as an audit root: the cache directory of
  // the user is below ~/Library on macOS. Only this directory is exempt, and
  // only for this check.
  allowSensitiveRoot(dir);
  try {
    scanned = await runSca({
      root: dir,
      inventory: inventory(dir),
      http: checking,
    });
  } catch (error) {
    if (error instanceof DependencyFixError) throw error;
    throw new DependencyFixError(
      `the answer of OSV.dev could not be read when the lockfile was checked (${printable(error instanceof Error ? error.message : String(error), 200)}); a change that was not checked is not written. Nothing was changed`,
      "OSV_INCOMPLETE",
    );
  } finally {
    disallowSensitiveRoot(dir);
  }
  if (malformed !== undefined) {
    throw new DependencyFixError(
      `the record OSV.dev gave for the advisory ${printable(malformed, 80)} is not an advisory record (another identifier, or a member of another type than documented); a change that was not checked is not written. Nothing was changed`,
      "OSV_INCOMPLETE",
    );
  }
  if (scanned.degraded) {
    throw new DependencyFixError(
      "OSV.dev could not be reached, or its answer was incomplete, when the lockfile was checked; a change that was not checked is not written. Nothing was changed",
      "OSV_UNREACHABLE",
    );
  }
  return { findings: scanned.findings.filter((finding) => finding.file === lockFile), answered: scanned.answered ?? new Set<string>() };
}

/**
 * Every one of `packages` was sent to OSV.dev and answered completely. A
 * lockfile the dependency check does not read (too large, a form it does
 * not parse) and an answer that stops early leave packages out without any
 * request failing: then nothing was checked, and nothing is written.
 */
function requireAnswered(check: LockfileCheck, packages: ReadonlyArray<{ name: string; version: string }>, lockFile: string, what: string): void {
  const missing = packages.filter((pkg) => !check.answered.has(osvAnswerKey({ ecosystem: "npm", name: pkg.name, version: pkg.version })));
  if (missing.length === 0) return;
  const shown = missing.slice(0, 5).map((pkg) => `${printable(pkg.name, 80)}@${printable(pkg.version, 40)}`).join(", ");
  throw new DependencyFixError(
    `${printable(lockFile, 200)} (${what}): OSV.dev gave no complete answer for ${missing.length} of the ${packages.length} package versions that have to be checked (${shown}${missing.length > 5 ? ", ..." : ""}). The dependency check does not read a lockfile larger than ${MAX_TEXT_FILE_BYTES} bytes, and an answer that is cut short or continues on another page is not complete. A change that was not checked is not written. Nothing was changed`,
    "OSV_INCOMPLETE",
  );
}

function selectorOf(pkg: FixPlanPackage): string {
  return `${pkg.package}@${pkg.installed}`;
}

/**
 * One resolution of `packages` on the copy, from the original files: pin
 * every package to its target, release the pins, and check what is left.
 */
async function attempt(workspace: Workspace, packages: readonly FixPlanPackage[], permanentKeys: ReadonlySet<string>): Promise<AttemptResult> {
  const permanent = { has: (pkg: FixPlanPackage): boolean => permanentKeys.has(keyOf(pkg)) };
  workspace.attempts += 1;
  const { lock } = workspace;
  const failed: AttemptResult["failed"] = new Map();
  const how = new Map<FixPlanPackage, "lockfile" | "manifest" | "override">();
  const resolved = new Map<FixPlanPackage, string[]>();
  const text = (relative: string): string => (workspace.originals.get(relative) as Buffer).toString("utf8");
  // Final text of each manifest, and the stage copies of it.
  const finalTexts = new Map<string, string>();
  const pinned = new Map<string, JsonObject>();
  const released = new Map<string, JsonObject>();
  const overrideRecords: FixOverrideRecord[] = [];
  const rootManifest = joinRel(lock.dir, "package.json");
  for (const manifest of workspace.manifests) {
    const local = lock.dir === "" ? manifest : manifest.slice(lock.dir.length + 1);
    const edits: ManifestEdit[] = [];
    const pins: ManifestEdit[] = [];
    for (const pkg of packages) {
      for (const declaration of workspace.declarations) {
        if (declaration.manifest !== local || declaration.name !== pkg.package || declaration.resolved !== pkg.installed) continue;
        const wanted = specAdmitting(declaration.spec, pkg.target);
        if (wanted !== declaration.spec) {
          edits.push({ path: [declaration.section], key: pkg.package, value: wanted });
          how.set(pkg, "manifest");
        }
        // npm refuses an override of a direct dependency: the declaration itself is pinned.
        if (lock.manager === "npm") pins.push({ path: [declaration.section], key: pkg.package, value: pkg.target });
      }
    }
    if (manifest === rootManifest && workspace.overridesHome === "package-json") {
      for (const pkg of packages) {
        if (workspace.overridden.has(pkg.package)) continue;
        pins.push({ path: workspace.overridesPath, key: selectorOf(pkg), value: pkg.target });
        if (permanent.has(pkg)) {
          edits.push({ path: workspace.overridesPath, key: selectorOf(pkg), value: pkg.target });
          overrideRecords.push({ package: pkg.package, selector: selectorOf(pkg), version: pkg.target, file: manifest });
          how.set(pkg, "override");
        }
      }
    }
    const original = text(manifest);
    const final = edits.length > 0 ? editManifestText(original, edits) : original;
    const pinText = editManifestText(final ?? original, pins);
    let finalObject: JsonObject | undefined;
    let pinObject: JsonObject | undefined;
    try {
      finalObject = final === undefined ? undefined : objectOf(JSON.parse(final.replace(/^\ufeff/, "")));
      pinObject = pinText === undefined ? undefined : objectOf(JSON.parse(pinText.replace(/^\ufeff/, "")));
    } catch {
      finalObject = undefined;
    }
    if (!finalObject || !pinObject || final === undefined) {
      return { failed, global: { reason: "manifest-edit" } };
    }
    if (final !== original) finalTexts.set(manifest, final);
    const workspaceDirs = manifest === rootManifest && lock.manager === "npm" ? workspace.workspaceDirs : undefined;
    pinned.set(manifest, neutralManifest(pinObject, workspaceDirs));
    released.set(manifest, neutralManifest(finalObject, workspaceDirs));
  }
  // pnpm-workspace.yaml: filtered, with the pins (and the overrides that stay).
  let workspacePinned: string | undefined;
  let workspaceReleased: string | undefined;
  if (workspace.workspaceFile !== undefined) {
    const original = workspace.originals.get(workspace.workspaceFile)?.toString("utf8");
    let base: JsonObject = {};
    try {
      base = original === undefined ? {} : (objectOf(parseYaml(original, { maxAliasCount: 100 })) ?? {});
    } catch {
      return { failed, global: { reason: "manifest-edit" } };
    }
    const filtered = neutralWorkspace(base, workspace.workspaceDirs);
    const baseOverrides = objectOf(filtered.overrides) ?? {};
    const pins: JsonObject = { ...baseOverrides };
    const kept: JsonObject = { ...baseOverrides };
    if (workspace.overridesHome === "workspace-yaml") {
      for (const pkg of packages) {
        if (workspace.overridden.has(pkg.package)) continue;
        pins[selectorOf(pkg)] = pkg.target;
        if (permanent.has(pkg)) {
          kept[selectorOf(pkg)] = pkg.target;
          overrideRecords.push({ package: pkg.package, selector: selectorOf(pkg), version: pkg.target, file: workspace.workspaceFile });
          how.set(pkg, "override");
        }
      }
    }
    // The copy: always a file, so that pnpm finds its workspace root there.
    const render = (overrides: JsonObject): string => {
      const document: JsonObject = { ...filtered };
      if (Object.keys(overrides).length > 0) document.overrides = overrides;
      else delete document.overrides;
      return stringifyYaml(document);
    };
    workspacePinned = render(pins);
    workspaceReleased = render(kept);
    const added = overrideRecords.filter((record) => record.file === workspace.workspaceFile);
    if (added.length > 0) {
      // The file of the project: its text with the override lines added and
      // every other byte as it is, or no edit at all.
      const finalYaml = editWorkspaceOverrides(original, added.map((record) => ({ selector: record.selector, version: record.version })));
      if (finalYaml === undefined) return { failed, global: { reason: "manifest-edit", package: workspace.workspaceFile } };
      finalTexts.set(workspace.workspaceFile, finalYaml);
    }
  }
  const lockPath = path.join(workspace.work, ...lock.file.split("/"));
  const expectedFiles = new Set<string>([lock.file, ...workspace.manifests]);
  if (workspace.repoNpmrc !== undefined) expectedFiles.add(joinRel(lock.dir, ".npmrc"));
  const stages: Array<{ stage: FixCommandRecord["stage"]; manifests: Map<string, JsonObject>; workspaceText: string | undefined }> = [
    { stage: "pin", manifests: pinned, workspaceText: workspacePinned },
    { stage: "release", manifests: released, workspaceText: workspaceReleased },
  ];
  // The copy starts from the original lockfile for every attempt.
  fs.rmSync(workspace.work, { recursive: true, force: true });
  fs.mkdirSync(workspace.cwd, { recursive: true });
  writeCopy(workspace, lock.file, lock.text);
  if (workspace.repoNpmrc !== undefined) writeCopy(workspace, joinRel(lock.dir, ".npmrc"), workspace.repoNpmrc);
  for (const { stage, manifests, workspaceText } of stages) {
    const written = new Map<string, string>();
    for (const [manifest, object] of manifests) written.set(manifest, `${JSON.stringify(object, null, 2)}\n`);
    if (workspace.workspaceFile !== undefined) {
      const target = path.join(workspace.work, ...workspace.workspaceFile.split("/"));
      if (workspaceText === undefined) fs.rmSync(target, { force: true });
      else written.set(workspace.workspaceFile, workspaceText);
    }
    for (const [relative, content] of written) writeCopy(workspace, relative, content);
    const result = await runManager(workspace, stage);
    // A host that is no registry in use was asked for: whatever the package
    // manager did then, nothing of this lockfile is written.
    const refusedHost = workspace.refusedHosts[0];
    if (refusedHost !== undefined) return { failed, global: { reason: "non-registry-host", package: refusedHost, final: true } };
    // The registry, or the proxy on the way to it, is not there: it would not be for fewer packages.
    const unreachableHost = workspace.unreachableHosts[0];
    if (unreachableHost !== undefined) return { failed, global: { reason: "registry-unreachable", package: unreachableHost, output: tail(result, workspace), final: true } };
    // A run that hit the time limit would hit it again with fewer packages.
    if (result.timedOut) return { failed, global: { reason: "timed-out", output: tail(result, workspace), final: true } };
    if (result.exitCode !== 0 || result.truncated) {
      // Resolution that wants git wants it again with fewer packages: the manifests name what asks for it.
      // For these three the code says it all, and the output can quote what the reference led to: none is kept.
      if (wantedGit(result)) return { failed, global: { reason: "git-dependency", final: true } };
      if (refusedExotic(result)) return { failed, global: { reason: "non-registry-reference", final: true } };
      return { failed, global: { reason: "resolution-failed", output: tail(result, workspace) } };
    }
    // Only the lockfile may have changed in the copy.
    const present = listCopy(workspace.work);
    const allowed = new Set<string>([...expectedFiles, ...written.keys()]);
    const unexpected = present.filter((file) => !allowed.has(file));
    const touched = [...written].filter(([relative, content]) => {
      try {
        return fs.readFileSync(path.join(workspace.work, ...relative.split("/")), "utf8") !== content;
      } catch {
        return true;
      }
    });
    if (unexpected.length > 0 || touched.length > 0) {
      return { failed, global: { reason: "unexpected-change", package: unexpected[0] ?? touched[0]?.[0] } };
    }
  }
  let lockText: string;
  try {
    const stat = fs.lstatSync(lockPath);
    if (!stat.isFile() || stat.size > MAX_LOCKFILE_BYTES) throw new Error("not a file");
    lockText = fs.readFileSync(lockPath, "utf8");
  } catch {
    return { failed, global: { reason: "unexpected-change", package: lock.file } };
  }
  // npm computed the entries of the project and its workspaces from manifests
  // that hold only what resolution reads (no `scripts`, `license`, `bin`,
  // `engines`, ...), and `workspaces` from one that names the directories.
  if (lock.manager === "npm") lockText = keepRootWorkspaces(lock.text, keepProjectEntryMembers(lock.text, lockText));
  // The text that would be written goes into the copy, and is read back from
  // there: every check below (format, settings, references, hosts, OSV.dev,
  // size) runs on these bytes and on no others.
  let checkedSha256: string;
  try {
    fs.writeFileSync(lockPath, lockText);
    lockText = fs.readFileSync(lockPath, "utf8");
    checkedSha256 = sha256Hex(lockText);
  } catch {
    return { failed, global: { reason: "unexpected-change", package: lock.file } };
  }
  const after = readLock(lock.manager, lockText);
  // A lockfile that names something outside the registry: a directory of
  // the machine as a workspace, a path, a link, git, a URL. The original
  // had none of it (that was refused before anything ran), so registry
  // metadata asked for it.
  if (after.lockfileVersion === lock.info.lockfileVersion && (after.unsupported !== undefined || after.nonRegistry.length > 0)) {
    return { failed, global: { reason: "non-registry-reference", package: printable(after.nonRegistry[0] ?? after.unsupported ?? "", 200), final: true } };
  }
  if (after.unsupported !== undefined || after.lockfileVersion !== lock.info.lockfileVersion || after.documents !== lock.info.documents) {
    throw new DependencyFixError(
      `${lock.manager} ${workspace.manager.version} rewrote ${printable(lock.file, 200)} in another format (lockfileVersion ${printable(lock.info.lockfileVersion, 20)} before, ${printable(after.lockfileVersion, 20) || "unreadable"} after); nothing was changed. Use the ${lock.manager} version that wrote the lockfile`,
      "LOCKFILE_FORMAT",
    );
  }
  // pnpm records settings in the lockfile that it reads from files that are
  // not copied (`.npmrc`): a lockfile written with other settings is not the
  // project's, and fails `pnpm install --frozen-lockfile` there.
  if (after.settings !== lock.info.settings) {
    return { failed, global: { reason: "settings-changed", package: lock.file, final: true } };
  }
  // What changed, and where it is downloaded from.
  const beforeEntries = entryMap(lock.info);
  const changed: LockEntry[] = [];
  const reresolved: string[] = [];
  for (const entry of after.entries) {
    const previous = beforeEntries.get(entry.key);
    if (!previous || previous.version !== entry.version || previous.resolved !== entry.resolved || previous.integrity !== entry.integrity) changed.push(entry);
    // The same version with another hash is another package under the same name and number.
    if (previous && previous.version === entry.version && previous.integrity !== undefined && entry.integrity !== undefined && previous.integrity !== entry.integrity) {
      return { failed, global: { reason: "integrity-changed", package: `${entry.name}@${entry.version}`, final: true } };
    }
    if (previous && previous.version === entry.version && previous.resolved !== entry.resolved) reresolved.push(`${entry.name}@${entry.version}`);
  }
  const names = new Map(packages.map((pkg) => [pkg.package, pkg]));
  const compare = versionComparator("npm");
  const blame = (name: string, reason: FixFailureReason, finding?: Finding): boolean => {
    const owners = packages.filter((pkg) => pkg.package === name);
    for (const owner of owners) {
      // The new advisory is one of the version reached and has a fix that is
      // still a small step: the highest such fix of all its new advisories.
      const fixed = finding?.fixedVersion;
      let retarget: string | undefined;
      if (reason === "new-advisory" && fixed && isExactNpmVersion(fixed) && !fixed.includes("-") && compare(fixed, owner.target) > 0) {
        const size = classifyUpgrade(owner.installed, fixed, "npm");
        if ((size.kind === "patch" || size.kind === "minor") && !size.possiblyBreaking) retarget = fixed;
      }
      const earlier = failed.get(owner);
      if (earlier) {
        if (earlier.reason === "new-advisory" && reason === "new-advisory") {
          // One advisory without a small fix decides: a higher target would still have it.
          if (retarget === undefined || earlier.retarget === undefined) delete earlier.retarget;
          else if (compare(retarget, earlier.retarget) > 0) earlier.retarget = retarget;
        } else if (reason === "malicious-package") {
          failed.set(owner, { status: FIX_FAILURE_STATUS[reason], reason, package: name, ...(finding ? { advisory: advisoryIdOf(finding) } : {}) });
        }
        continue;
      }
      failed.set(owner, {
        status: FIX_FAILURE_STATUS[reason],
        reason,
        package: name,
        ...(finding ? { advisory: advisoryIdOf(finding) } : {}),
        ...(retarget !== undefined ? { retarget } : {}),
      });
    }
    return owners.length > 0;
  };
  const fromRegistry: LockEntry[] = [];
  for (const entry of changed) {
    // A bundled entry comes inside the tarball of its parent.
    if ((entry.source === "registry" || entry.source === "bundled") && fromRegistryInUse(entry, workspace.registry)) {
      fromRegistry.push(entry);
      continue;
    }
    if (!blame(entry.name, "foreign-registry")) return { failed, global: { reason: "foreign-registry", package: entry.name } };
  }
  // The dependency check on the copy, with a fresh OSV.dev query: every
  // entry the attempt added or moved was sent and answered.
  const check = await checkLockfile(workspace.work, lock.file, workspace.options);
  requireAnswered(check, fromRegistry, lock.file, "the changed lockfile");
  const found = check.findings;
  const known = workspace.known;
  const beforeVersions = new Map<string, Set<string>>();
  for (const entry of lock.info.entries) {
    const versions = beforeVersions.get(entry.name) ?? new Set<string>();
    versions.add(entry.version);
    beforeVersions.set(entry.name, versions);
  }
  const changedVersions = new Set(changed.map((entry) => `${entry.name}\u0000${entry.version}`));
  for (const finding of found) {
    const name = finding.package ?? "";
    const version = finding.installedVersion ?? "";
    // An advisory of an entry the attempt did not touch is not its doing.
    if (!changedVersions.has(`${name}\u0000${version}`)) continue;
    // A changed entry that is a malicious version is rejected, whatever the
    // lockfile had before under that name: "known" is said of advisories.
    const malicious = isMaliciousPackageFinding(finding);
    const had = known.get(name);
    if (!malicious && had && identifiersOf(finding).some((id) => had.has(id))) continue;
    const reason: FixFailureReason = malicious ? "malicious-package" : "new-advisory";
    if (!blame(name, reason, finding)) return { failed, global: { reason, package: name, advisory: advisoryIdOf(finding) } };
  }
  // Entries of packages that are not targeted: each with the size of its
  // step. A package nobody asked to change does not move by a step this
  // command would not make for a targeted one.
  const moves = untargetedMoves(lock.info, after, changed, new Set(names.keys()), declaredNames(workspace));
  // Rejected for a package the project declares itself: its own code uses
  // it. A package only other packages use moves because the new version of
  // one of them asks for it; that is listed with its size, not refused.
  const tooFarMove = moves.find((move) => move.declared === true && (move.size === "major" || move.size === "unknown" || move.possiblyBreaking === true));
  if (tooFarMove) return { failed, global: { reason: "untargeted-step", package: `${tooFarMove.package}@${tooFarMove.from ?? ""} -> ${tooFarMove.to}` } };
  // The targeted advisories are gone for the version each package was at.
  for (const pkg of packages) {
    if (failed.has(pkg)) continue;
    const stillThere = after.entries.some((entry) => entry.name === pkg.package && entry.version === pkg.installed);
    const others = new Set(beforeVersions.get(pkg.package) ?? []);
    others.delete(pkg.installed);
    const closes = new Set(pkg.closes.map((item) => item.id));
    const affected = found.some(
      (finding) =>
        finding.package === pkg.package &&
        !others.has(finding.installedVersion ?? "") &&
        identifiersOf(finding).some((id) => closes.has(id)),
    );
    if (stillThere || affected) {
      failed.set(pkg, {
        status: "still-affected",
        reason: permanent.has(pkg) ? "still-affected-override" : heldByDeclaration(workspace.declarations, pkg) ? "still-affected-declaration" : "still-affected",
      });
      continue;
    }
    // Where the package is now: the target, or what the declared ranges gave above it.
    const now = [...new Set(after.entries.filter((entry) => entry.name === pkg.package && !others.has(entry.version)).map((entry) => entry.version))];
    const tooFar = now.some((version) => {
      const size = classifyUpgrade(pkg.installed, version, "npm");
      return !(size.kind === "patch" || size.kind === "minor") || size.possiblyBreaking;
    });
    if (tooFar) {
      failed.set(pkg, { status: "rejected", reason: "larger-step" });
      continue;
    }
    resolved.set(pkg, now.sort(compare));
    if (!how.has(pkg)) how.set(pkg, "lockfile");
  }
  const other = [...new Set(changed.filter((entry) => !names.has(entry.name)).map((entry) => entry.name))].sort();
  const files = new Map(finalTexts);
  return {
    failed,
    resolved,
    lockText,
    files,
    how,
    overrides: overrideRecords,
    otherChanges: { count: other.length, names: other.slice(0, 50), moves, ...(reresolved.length > 0 ? { reresolved: [...new Set(reresolved)].sort() } : {}) },
    checkedSha256,
  };
}

/** The package an `npm:` alias names, or undefined for another spec. */
function aliasTarget(spec: string): string | undefined {
  const text = spec.trim();
  if (!text.startsWith("npm:")) return undefined;
  const rest = text.slice("npm:".length);
  const at = rest.lastIndexOf("@");
  return at > 0 ? rest.slice(0, at) : rest;
}

/**
 * The project's own declaration holds `pkg` at the installed version: an
 * `npm:` alias that resolves to it (the alias names the package and, in its
 * range, the version), or a `catalog:` reference that resolved to it (the
 * version is the one the catalog of pnpm-workspace.yaml has). Neither is
 * edited by this command.
 */
function heldByDeclaration(declarations: readonly DirectDeclaration[], pkg: FixPlanPackage): boolean {
  return declarations.some((item) => {
    if (aliasTarget(item.spec) === pkg.package) return item.resolved === undefined || item.resolved === pkg.installed || item.resolved === `${pkg.package}@${pkg.installed}`;
    return item.name === pkg.package && item.spec.trim().startsWith("catalog:") && item.resolved === pkg.installed;
  });
}

/**
 * The packages the project declares itself: every name in a dependency
 * section (`dependencies`, `devDependencies`, `optionalDependencies`,
 * `peerDependencies`) of the root manifest or of a workspace, and the
 * package an `npm:` alias there names.
 */
function declaredNames(workspace: Workspace): Set<string> {
  const names = new Set<string>();
  for (const manifest of workspace.manifests) {
    let object: JsonObject | undefined;
    try {
      object = objectOf(JSON.parse((workspace.originals.get(manifest) as Buffer).toString("utf8").replace(/^\ufeff/, "")));
    } catch {
      object = undefined;
    }
    for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      for (const [name, spec] of Object.entries(objectOf(object?.[section]) ?? {})) {
        names.add(name);
        const alias = typeof spec === "string" ? aliasTarget(spec) : undefined;
        if (alias !== undefined) names.add(alias);
      }
    }
  }
  return names;
}

/**
 * The entries of packages that are not targeted and that the attempt added
 * or moved, each once, with the size of its step (`classifyUpgrade`, the
 * rule of the report). "Moved": the entry stands where an entry of another
 * version stood (npm: the same place in `node_modules`), or a version of
 * the package left the lockfile and this one came. "Added": the lockfile
 * keeps every version it had of the package, or had none.
 */
function untargetedMoves(before: LockInfo, after: LockInfo, changed: readonly LockEntry[], targeted: ReadonlySet<string>, declared: ReadonlySet<string>): FixOtherChange[] {
  const compare = versionComparator("npm");
  const versionsOf = (info: LockInfo): Map<string, Set<string>> => {
    const map = new Map<string, Set<string>>();
    for (const entry of info.entries) map.set(entry.name, (map.get(entry.name) ?? new Set<string>()).add(entry.version));
    return map;
  };
  const had = versionsOf(before);
  const has = versionsOf(after);
  const beforeEntries = entryMap(before);
  const seen = new Set<string>();
  const moves: FixOtherChange[] = [];
  for (const entry of changed) {
    if (targeted.has(entry.name)) continue;
    const previous = beforeEntries.get(entry.key);
    let from: string | undefined;
    if (previous && previous.version !== entry.version) from = previous.version;
    else if (previous) continue;
    else {
      // The same version stood elsewhere before: the entry was only placed anew.
      if (had.get(entry.name)?.has(entry.version)) continue;
      const gone = [...(had.get(entry.name) ?? [])].filter((version) => !has.get(entry.name)?.has(version)).sort(compare);
      // The nearest version below it that left, else the lowest that left.
      from = [...gone].reverse().find((version) => compare(version, entry.version) < 0) ?? gone[0];
    }
    const key = `${entry.name}\u0000${from ?? ""}\u0000${entry.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const own = declared.has(entry.name) ? { declared: true as const } : {};
    if (from === undefined) {
      moves.push({ package: entry.name, to: entry.version, size: "added", ...own });
      continue;
    }
    const size = classifyUpgrade(from, entry.version, "npm");
    moves.push({ package: entry.name, from, to: entry.version, size: size.kind, ...(size.possiblyBreaking && size.kind !== "major" ? { possiblyBreaking: true as const } : {}), ...own });
  }
  return moves.sort((a, b) => a.package.localeCompare(b.package) || compare(a.to, b.to));
}

interface LockfileOutcome {
  result: FixLockfileResult;
  /** Text of every project file to write, relative to the audit root. */
  writes: Map<string, string>;
  /** The bytes each of those files had when it was read (undefined: it did not exist). */
  originals: Map<string, Buffer | undefined>;
}

/** package.json of a project directory of a lockfile, relative to the audit root. */
function manifestPath(lock: LoadedLock, dir: string): string {
  return joinRel(joinRel(lock.dir, dir).replace(/\/$/, ""), "package.json");
}

function existingOverrides(value: unknown): Set<string> {
  const names = new Set<string>();
  for (const key of Object.keys(objectOf(value) ?? {})) {
    const at = key.indexOf("@", 1);
    names.add(at > 0 ? key.slice(0, at) : key);
  }
  return names;
}

const DECLARATION_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"] as const;

/** The refused specs of a manifest, each as `<name> (<what>) in <file> (<member>)`. */
function refusedSpecs(file: string, document: JsonObject, kind: "package-json" | "workspace-yaml"): string[] {
  return declaredNonRegistry(document, kind).map((item) => `${printable(item.name, 80)} (${item.kind}) in ${printable(file, 200)} (${item.where})`);
}

/**
 * The workspace patterns of the project are not given to the package
 * manager (the copy names the directories of the lockfile instead), but one
 * that is absolute or has a `..` part says that the project loads packages
 * from outside itself: refused.
 */
function checkWorkspacePatterns(file: string, member: string, patterns: readonly unknown[] | undefined): void {
  if (patterns === undefined) {
    refuse(`${printable(file, 200)}: ${member} is not a list of patterns`, "WORKSPACE_PATTERN");
  }
  for (const pattern of patterns as readonly unknown[]) {
    const problem = workspacePatternProblem(pattern);
    if (problem !== undefined) {
      refuse(
        `${printable(file, 200)}: the pattern ${printable(typeof pattern === "string" ? pattern : JSON.stringify(pattern) ?? "", 200)} of ${member} ${problem}: the package manager would load package.json files from outside the project`,
        "WORKSPACE_PATTERN",
      );
    }
  }
}

/** What `fix --apply` read of the project of one lockfile, before any process is started. */
interface Project {
  lock: LoadedLock;
  planned: FixPlanLockfile;
  /** Original bytes of every file that is copied, by path relative to the audit root. */
  originals: Map<string, Buffer>;
  /** package.json paths relative to the audit root. */
  manifests: string[];
  rootObject: JsonObject;
  workspaceFile?: string;
  workspaceDocument: JsonObject;
  declarations: DirectDeclaration[];
}

/**
 * Read the manifests of a lockfile (and pnpm-workspace.yaml), and refuse
 * what cannot be resolved soundly on a copy: a dependency that is not a
 * registry package, patched dependencies, a pnpmfile, a package.json that
 * does not declare a targeted package the way the lockfile says.
 */
function readProject(root: string, lock: LoadedLock, planned: FixPlanLockfile): Project {
  const originals = new Map<string, Buffer>();
  originals.set(lock.file, Buffer.from(lock.text, "utf8"));
  const manifests: string[] = [];
  const objects = new Map<string, JsonObject>();
  if (lock.info.projectDirs.length > MAX_WORKSPACE_DIRS) refuse(`${printable(lock.file, 200)} has more than ${MAX_WORKSPACE_DIRS} workspace directories`, "TOO_LARGE");
  const nonRegistry: string[] = [];
  for (const dir of lock.info.projectDirs) {
    const relative = manifestPath(lock, dir);
    const buffer = readProjectFile(root, relative, MAX_MANIFEST_BYTES);
    if (buffer === undefined) refuse(`${printable(relative, 200)} is named by the lockfile and does not exist`, "MANIFEST_MISSING");
    let object: JsonObject | undefined;
    try {
      object = objectOf(JSON.parse((buffer as Buffer).toString("utf8").replace(/^\ufeff/, "")));
    } catch {
      object = undefined;
    }
    if (!object) refuse(`${printable(relative, 200)} is not a JSON object`, "MANIFEST_INVALID");
    originals.set(relative, buffer as Buffer);
    manifests.push(relative);
    objects.set(relative, object as JsonObject);
    nonRegistry.push(...refusedSpecs(relative, object as JsonObject, "package-json"));
    const workspaces = (object as JsonObject).workspaces;
    if (workspaces !== undefined && workspaces !== null) checkWorkspacePatterns(relative, "workspaces", workspacePatternsOf(workspaces));
  }
  for (const dir of lock.info.projectDirs) {
    if (dir !== "" && !isLiteralWorkspaceDir(dir)) {
      refuse(
        `${printable(lock.file, 200)} names the workspace directory ${printable(dir, 200)}, which has a character a workspace pattern reads as a wildcard (* ? [ ] { } ( ) ! \\): it cannot be named to the package manager as itself`,
        "WORKSPACE_PATTERN",
      );
    }
  }
  const rootObject = objects.get(joinRel(lock.dir, "package.json")) as JsonObject;
  let workspaceFile: string | undefined;
  let workspaceDocument: JsonObject = {};
  if (lock.manager === "pnpm") {
    workspaceFile = joinRel(lock.dir, "pnpm-workspace.yaml");
    const buffer = readProjectFile(root, workspaceFile, MAX_MANIFEST_BYTES);
    if (buffer !== undefined) {
      originals.set(workspaceFile, buffer);
      try {
        workspaceDocument = objectOf(parseYaml(buffer.toString("utf8"), { maxAliasCount: 100 })) ?? {};
      } catch {
        refuse(`${printable(workspaceFile, 200)} is not valid YAML`, "MANIFEST_INVALID");
      }
      nonRegistry.push(...refusedSpecs(workspaceFile, workspaceDocument, "workspace-yaml"));
      const patterns = workspaceDocument.packages;
      if (patterns !== undefined && patterns !== null) checkWorkspacePatterns(workspaceFile, "packages", Array.isArray(patterns) ? patterns : undefined);
    }
    const field = objectOf(rootObject.pnpm) ?? {};
    if (lock.info.patched || workspaceDocument.patchedDependencies !== undefined || field.patchedDependencies !== undefined) {
      refuse(`${printable(lock.file, 200)} uses patchedDependencies: the patch files are not copied, so the lockfile cannot be resolved soundly`, "PATCHED_DEPENDENCIES");
    }
    // A pnpmfile is not copied and not run. pnpm records its checksum in the
    // lockfile: a lockfile written without it no longer passes
    // `pnpm install --frozen-lockfile` in the project.
    const pnpmfile = [".pnpmfile.cjs", ".pnpmfile.mjs"].find((name) => {
      try {
        fs.lstatSync(path.join(root, ...joinRel(lock.dir, name).split("/")));
        return true;
      } catch {
        return false;
      }
    });
    if (lock.info.pnpmfileChecksum || pnpmfile !== undefined) {
      refuse(
        `${printable(lock.file, 200)} belongs to a project with a pnpmfile (${pnpmfile !== undefined ? printable(joinRel(lock.dir, pnpmfile), 200) : "pnpmfileChecksum in the lockfile"}): the file is not copied and not run, so the lockfile would be written without what its hooks do and without its checksum`,
        "PNPMFILE",
      );
    }
  }
  const lockNonRegistry = lock.info.nonRegistry.map((item) => printable(item, 80));
  if (lockNonRegistry.length > 0 || nonRegistry.length > 0) {
    refuse(
      `${printable(lock.file, 200)}, or a manifest the package manager reads with it, names dependencies that are not a registry version, range or tag (${[...lockNonRegistry, ...nonRegistry].slice(0, 5).join(", ")}): resolving git, URL and path dependencies starts programs, contacts other hosts or reads other files, and can run their code`,
      "NON_REGISTRY",
    );
  }
  // What the manifests declare. Spec and section of an edit come from the
  // file that is edited; the lockfile only says which version it resolved to.
  const declarations: DirectDeclaration[] = [];
  for (const dir of lock.info.projectDirs) {
    const local = dir === "" ? "package.json" : `${dir}/package.json`;
    const object = objects.get(manifestPath(lock, dir)) as JsonObject;
    for (const section of DECLARATION_SECTIONS) {
      for (const [name, spec] of Object.entries(objectOf(object[section]) ?? {})) {
        if (typeof spec !== "string") continue;
        const locked = lock.info.direct.filter((item) => item.manifest === local && item.name === name);
        const resolved = (locked.find((item) => item.section === section) ?? locked[0])?.resolved;
        declarations.push({ manifest: local, section, name, spec, ...(resolved !== undefined ? { resolved } : {}) });
      }
    }
    // A package that would be touched is declared the same way in both.
    for (const pkg of planned.packages) {
      const inManifest = DECLARATION_SECTIONS.flatMap((section) => {
        const value = (objectOf(object[section]) ?? {})[pkg.package];
        return value === undefined ? [] : [`${section}: ${typeof value === "string" ? value : "(not a string)"}`];
      }).sort();
      const inLock = lock.info.direct
        .filter((item) => item.manifest === local && item.name === pkg.package)
        .map((item) => `${item.section}: ${item.spec}`)
        .sort();
      if (inManifest.join("\n") !== inLock.join("\n")) {
        refuse(
          `${printable(manifestPath(lock, dir), 200)} and ${printable(lock.file, 200)} disagree about the declaration of ${printable(pkg.package, 80)} (package.json: ${printable(inManifest.join(", ") || "not declared", 200)}; lockfile: ${printable(inLock.join(", ") || "not declared", 200)}): the lockfile was not written from this package.json, or an override of the project replaces the declaration. Install with the package manager and scan again`,
          "MANIFEST_MISMATCH",
        );
      }
    }
  }
  return { lock, planned, originals, manifests, rootObject, ...(workspaceFile !== undefined ? { workspaceFile } : {}), workspaceDocument, declarations };
}

/** What the run knows and the project sets aside, for the packages of one lockfile. */
interface RunView {
  /** Every advisory identifier the run has for a package version, whatever its status. */
  inRun: (pkg: FixPlanPackage) => ReadonlySet<string>;
  /** The findings that the project's ignore file and VEX statements do not set aside. */
  counted: (findings: readonly Finding[]) => Finding[];
}

type ConfirmedPackage = FixPlanPackage & { plannedTarget?: string; reportedSinceScan?: string[]; setAside?: string[] };

/**
 * What an OSV.dev query made now says about the lockfile as it is: the
 * identifiers each package has, and for every planned package the target,
 * what it closes and what it leaves open, computed from every advisory that
 * answer reports for the installed version (not only those the run has),
 * except the ones the project itself sets aside. The run only named the
 * package versions.
 */
function confirmPlan(
  planned: readonly FixPlanPackage[],
  baseline: LockfileCheck,
  view: RunView,
): {
  confirmed: ConfirmedPackage[];
  unconfirmed: Array<{ pkg: FixPlanPackage; reason: FixFailureReason; advisory?: string; setAside?: string[] }>;
  known: Map<string, Set<string>>;
  fixes: Map<string, AdvisoryFixes>;
} {
  const known = new Map<string, Set<string>>();
  for (const finding of baseline.findings) {
    const ids = known.get(finding.package ?? "") ?? new Set<string>();
    for (const id of identifiersOf(finding)) ids.add(id);
    known.set(finding.package ?? "", ids);
  }
  const confirmed: ConfirmedPackage[] = [];
  const unconfirmed: Array<{ pkg: FixPlanPackage; reason: FixFailureReason; advisory?: string; setAside?: string[] }> = [];
  const fixes = new Map<string, AdvisoryFixes>();
  for (const pkg of planned) {
    const fresh = baseline.findings.filter((finding) => finding.package === pkg.package && finding.installedVersion === pkg.installed);
    const malicious = fresh.find(isMaliciousPackageFinding);
    if (malicious) {
      unconfirmed.push({ pkg, reason: "malicious-package", advisory: advisoryIdOf(malicious) });
      continue;
    }
    // Every advisory OSV.dev reports for the installed version now, without
    // those the project's own ignore file and VEX statements set aside.
    const counted = view.counted(fresh);
    // What the project set aside: named in the result, because it shaped the target.
    const countedIds = new Set(counted.map(advisoryIdOf));
    const setAside = [...new Set(fresh.map(advisoryIdOf).filter((id) => !countedIds.has(id)))];
    const choice = chooseTarget(pkg.installed, counted, [...countedIds]);
    if (counted.length === 0 || "skip" in choice) {
      unconfirmed.push({ pkg, reason: "not-confirmed", ...(setAside.length > 0 ? { setAside } : {}) });
      continue;
    }
    const had = view.inRun(pkg);
    const since = [...new Set(counted.filter((finding) => !identifiersOf(finding).some((id) => had.has(id))).map(advisoryIdOf))];
    fixes.set(keyOf(pkg), choice.fixes);
    confirmed.push({
      ...pkg,
      target: choice.target,
      kind: choice.kind,
      closes: choice.closes,
      leavesOpen: choice.leavesOpen,
      reason: choice.reason,
      ...(choice.target !== pkg.target ? { plannedTarget: pkg.target } : {}),
      ...(since.length > 0 ? { reportedSinceScan: since } : {}),
      ...(setAside.length > 0 ? { setAside } : {}),
    });
  }
  return { confirmed, unconfirmed, known, fixes };
}

/**
 * What the project itself sets aside, read as a scan of the root reads it:
 * `.code-audit-ignore` of the root and the VEX files of the repository
 * (`vex.json`, `.vex/*.json`). A file that whoever ran the scan named on its
 * command line (`--ignore-file`, `--vex`) is not known here, and a verdict
 * of the run is not taken: the run directory is not integrity-protected.
 */
function projectSuppressions(root: string, now: Date): RunView["counted"] {
  const vex = loadVexFiles(
    repositoryVexFiles(root).map((relative) => ({ abs: path.join(root, relative), display: relative, origin: "repository" as const })),
    { now, root },
  );
  let entries: NonNullable<ReturnType<typeof loadIgnoreFile>>["entries"] = [];
  try {
    entries = loadIgnoreFile(path.join(root, IGNORE_FILE_NAME))?.entries ?? [];
  } catch (error) {
    refuse(`${IGNORE_FILE_NAME} could not be read (${printable(error instanceof Error ? error.message : String(error), 200)})`, "IGNORE_FILE");
  }
  const today = now.toISOString().slice(0, 10);
  return (findings) =>
    applyVex(findings, vex.statements)
      .findings.filter(isActionable)
      .filter(
        (finding) =>
          matchIgnoreEntry(
            entries,
            {
              fingerprint: finding.fingerprint,
              ruleId: finding.ruleId,
              file: finding.file,
              ...(finding.advisoryId !== undefined ? { advisoryId: finding.advisoryId } : {}),
              ...(finding.aliases !== undefined ? { aliases: finding.aliases } : {}),
              ...(finding.package !== undefined ? { packageName: finding.package } : {}),
            },
            today,
          ) === undefined,
      );
}

async function fixLockfile(
  root: string,
  project: Project,
  manager: ManagerInfo,
  scratch: string,
  options: DependencyFixOptions,
  operatorNpmrc: string | undefined,
  track: Workspace["track"],
  child: { env: Record<string, string>; proxy: RegistryProxy; upstream: NonNullable<Parameters<typeof startRegistryProxy>[0]["upstream"]>; probed: { done: boolean } },
  view: RunView,
): Promise<LockfileOutcome> {
  const { lock, planned, originals, manifests, rootObject, workspaceFile, workspaceDocument } = project;
  let overridesHome: Workspace["overridesHome"] = "package-json";
  let overridesPath = ["overrides"];
  let overridden = existingOverrides(rootObject.overrides);
  if (lock.manager === "pnpm") {
    const field = objectOf(rootObject.pnpm) ?? {};
    overridesPath = ["pnpm", "overrides"];
    overridden = new Set([...existingOverrides(field.overrides), ...existingOverrides(workspaceDocument.overrides)]);
    // pnpm 11 reads overrides from pnpm-workspace.yaml only; 9 and 10 read package.json.
    if (manager.major >= 11 || workspaceDocument.overrides !== undefined) overridesHome = "workspace-yaml";
  }
  let repoNpmrc: string | undefined;
  if (options.useRepoNpmrc) {
    const buffer = readProjectFile(root, joinRel(lock.dir, ".npmrc"), MAX_NPMRC_BYTES);
    repoNpmrc = buffer === undefined ? undefined : filterRepoNpmrc(buffer.toString("utf8"));
    if (repoNpmrc === "") repoNpmrc = undefined;
  }
  const registry = registryRules(operatorNpmrc ?? repoNpmrc, operatorNpmrc !== undefined);
  // From here on the proxy lets through the registries of this lockfile, and nothing else.
  // A registry on a host that npm and pnpm know as a git host: a dependency
  // that metadata names as `gitlab:user/repo` would be fetched as an archive
  // from the very host the proxy lets through, and unpacked and prepared.
  const origins = [...registry.defaults, ...[...registry.scoped.values()].flat()];
  // The repository names where the proxy of this command connects to. A
  // host inside the operator's network, or on the machine itself, is not
  // for a repository to choose; the operator's own file may name one.
  if (operatorNpmrc === undefined && repoNpmrc !== undefined) {
    const internal = origins.find((origin) => isNonPublicHost(origin.hostname));
    if (internal !== undefined) {
      refuse(
        `the registry ${printable(internal.host, 200)} of the repository's .npmrc (--use-repo-npmrc) is this machine, an address of a private or link-local network, or a name of a single label: a repository does not choose a host inside the operator's network for this command to connect to. Name such a registry in a file of your own with --npmrc`,
        "REGISTRY_HOST",
      );
    }
  }
  const gitHost = origins.find((origin) => (FIX_HOSTED_GIT_HOSTS as readonly string[]).includes(origin.hostname));
  if (gitHost !== undefined) {
    refuse(
      `the registry ${printable(gitHost.host, 200)} of ${operatorNpmrc !== undefined ? "--npmrc" : "the repository's .npmrc (--use-repo-npmrc)"} is on a host npm and pnpm know as a git host (${FIX_HOSTED_GIT_HOSTS.join(", ")}): a dependency that registry metadata names as a repository there would be downloaded from the host this command lets through. A registry on such a host is not used by this version; package registries on other hosts (npm.pkg.github.com) are`,
      "REGISTRY_HOST",
    );
  }
  const targets = proxyTargets(registry);
  child.proxy.allow(targets.connect, targets.http);
  // The way to the registry, tried once before anything runs: a proxy that
  // is not there is a refusal now, not minutes of retries.
  if (!child.probed.done) {
    child.probed.done = true;
    const first = registry.defaults[0] as RegistryOrigin;
    const upstream = child.upstream({ host: first.hostname, port: first.port, secure: !first.plain });
    if (upstream !== undefined) {
      const problem = await probeTunnel(first.hostname, first.port, upstream);
      if (problem !== undefined) {
        refuse(
          `the operator's upstream proxy (${printable(upstream.host, 200)}:${upstream.port}) did not open a connection to the registry ${printable(first.host, 200)} within 15 seconds (${printable(problem, 80)}): no package manager is started`,
          "PROXY",
        );
      }
    }
  }
  const work = path.join(scratch, `work-${sha256Hex(lock.file).slice(0, 12)}`);
  const workspace: Workspace = {
    root,
    lock,
    manager,
    originals,
    manifests,
    ...(workspaceFile !== undefined ? { workspaceFile } : {}),
    workspaceDirs: lock.info.projectDirs.filter((dir) => dir !== ""),
    overridesHome,
    overridesPath,
    overridden,
    work,
    cwd: path.join(work, ...(lock.dir === "" ? [] : lock.dir.split("/"))),
    env: child.env,
    proxy: child.proxy,
    refusedHosts: [],
    unreachableHosts: [],
    ...(repoNpmrc !== undefined ? { repoNpmrc } : {}),
    registry,
    options,
    track,
    commands: [],
    attempts: 0,
    declarations: project.declarations,
    known: new Map(),
  };
  const outcomes = new Map<string, FixPackageResult>();
  const record = (pkg: FixPlanPackage & { setAside?: string[] }, failure: FixFailureReason, extra: { package?: string; advisory?: string; output?: string[] } = {}): void => {
    outcomes.set(keyOf(pkg), {
      ...pkg,
      status: FIX_FAILURE_STATUS[failure],
      failure,
      ...(extra.package !== undefined ? { failurePackage: extra.package } : {}),
      ...(extra.advisory !== undefined ? { failureAdvisory: extra.advisory } : {}),
      ...(extra.output?.length ? { output: extra.output } : {}),
    });
  };
  // The lockfile as it is, asked of OSV.dev now: what the checks compare
  // with, and where the targets come from. Nothing of it is read from the run.
  const baseDir = path.join(scratch, `base-${sha256Hex(lock.file).slice(0, 12)}`);
  fs.rmSync(baseDir, { recursive: true, force: true });
  for (const [relative, buffer] of originals) {
    const target = path.join(baseDir, ...relative.split("/"));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, buffer);
  }
  const baseline = await checkLockfile(baseDir, lock.file, options);
  fs.rmSync(baseDir, { recursive: true, force: true });
  requireAnswered(
    baseline,
    planned.packages.map((pkg) => ({ name: pkg.package, version: pkg.installed })),
    lock.file,
    "the lockfile before the change",
  );
  const fresh = confirmPlan(planned.packages, baseline, view);
  workspace.known = fresh.known;
  for (const item of fresh.unconfirmed) {
    record(item.setAside ? { ...item.pkg, setAside: item.setAside } : item.pkg, item.reason, item.reason === "malicious-package" ? { package: item.pkg.package, ...(item.advisory !== undefined ? { advisory: item.advisory } : {}) } : {});
  }
  /** With `--allow-overrides`: a transitive package no manifest declares, not overridden by the project. */
  const overridable = (pkg: FixPlanPackage): boolean =>
    options.allowOverrides === true &&
    pkg.relation === "transitive" &&
    !workspace.overridden.has(pkg.package) &&
    !lock.info.direct.some((item) => item.name === pkg.package) &&
    !workspace.declarations.some((item) => item.name === pkg.package);
  const permanent = new Set<string>();
  /** How often the target of a package was raised. */
  const retargeted = new Map<string, number>();
  /**
   * What to do with a package that failed: try once more with an override
   * or with a higher target (the same package, changed), or give up
   * (undefined, and the failure is recorded).
   */
  const second = (pkg: FixPlanPackage & { plannedTarget?: string }, failure: AttemptFailure): FixPlanPackage | undefined => {
    const key = keyOf(pkg);
    if (failure.reason === "still-affected" && overridable(pkg) && !permanent.has(key)) {
      permanent.add(key);
      return pkg;
    }
    if (failure.retarget !== undefined && (retargeted.get(key) ?? 0) < FIX_MAX_RETARGETS) {
      retargeted.set(key, (retargeted.get(key) ?? 0) + 1);
      const kind = classifyUpgrade(pkg.installed, failure.retarget, "npm").kind === "patch" ? "patch" : "minor";
      // What the higher target closes and leaves open, from the same answer.
      const advisoryFixes = fresh.fixes.get(key);
      const again: FixPlanPackage & { plannedTarget: string } = {
        ...pkg,
        target: failure.retarget,
        kind,
        plannedTarget: pkg.plannedTarget ?? pkg.target,
        ...(advisoryFixes ? closedAt(advisoryFixes, failure.retarget) : {}),
      };
      return again;
    }
    record(pkg, failure.reason, failure);
    permanent.delete(key);
    return undefined;
  };
  let accepted: { packages: FixPlanPackage[]; result: AttemptResult } | undefined;
  let candidates: FixPlanPackage[] = [...fresh.confirmed];
  let incremental = false;
  while (candidates.length > 0) {
    if (workspace.attempts >= FIX_MAX_ATTEMPTS) {
      for (const pkg of candidates) record(pkg, "run-limit");
      candidates = [];
      break;
    }
    const result = await attempt(workspace, candidates, permanent);
    if (result.global) {
      if (candidates.length === 1 || result.global.final) {
        // One package, or a failure that fewer packages would not change.
        for (const pkg of candidates) record(pkg, result.global.reason, result.global);
        candidates = [];
      } else incremental = true;
      break;
    }
    if (result.failed.size === 0) {
      accepted = { packages: candidates, result };
      break;
    }
    const next: FixPlanPackage[] = [];
    for (const pkg of candidates) {
      const failure = result.failed.get(pkg);
      const again = failure ? second(pkg, failure) : pkg;
      if (again) next.push(again);
    }
    candidates = next;
  }
  if (incremental) {
    // One package at a time on top of those that passed.
    const kept: FixPlanPackage[] = [];
    let ended: AttemptResult["global"];
    for (const first of candidates) {
      let pkg: FixPlanPackage | undefined = first;
      while (pkg) {
        if (ended) {
          // The attempts for this lockfile are over: what was not done says why.
          record(pkg, ended.reason, ended);
          break;
        }
        if (workspace.attempts >= FIX_MAX_ATTEMPTS) {
          record(pkg, "run-limit");
          break;
        }
        const result = await attempt(workspace, [...kept, pkg], permanent);
        const failure = result.failed.get(pkg);
        if (result.global) {
          record(pkg, result.global.reason, result.global);
          if (result.global.final) ended = result.global;
          pkg = undefined;
        } else if (failure) pkg = second(pkg, failure);
        else if (result.failed.size > 0) {
          record(pkg, "breaks-another");
          pkg = undefined;
        } else {
          kept.push(pkg);
          accepted = { packages: [...kept], result };
          pkg = undefined;
        }
      }
    }
  }
  // A host that is no registry in use was asked for during a run: nothing
  // of this lockfile is written, whatever passed before.
  const refusedHost = workspace.refusedHosts[0];
  if (refusedHost !== undefined) {
    accepted = undefined;
    for (const pkg of fresh.confirmed) if (!outcomes.has(keyOf(pkg))) record(pkg, "non-registry-host", { package: refusedHost });
  }
  // The same for a reference that is not a registry version: what passed
  // before it was resolved from the same metadata.
  const reference = [...outcomes.values()].find((item) => item.failure === "non-registry-reference");
  if (reference !== undefined) {
    accepted = undefined;
    for (const pkg of fresh.confirmed) if (!outcomes.has(keyOf(pkg))) record(pkg, "non-registry-reference", reference.failurePackage !== undefined ? { package: reference.failurePackage } : {});
  }
  const writes = new Map<string, string>();
  let overrides: FixOverrideRecord[] = [];
  let otherChanges: FixLockfileResult["otherChanges"] = { count: 0, names: [], moves: [] };
  let lockfileSha256: string | undefined;
  if (accepted && accepted.packages.length > 0 && accepted.result.lockText !== undefined) {
    if (accepted.result.lockText !== lock.text) lockfileSha256 = accepted.result.checkedSha256;
    for (const pkg of accepted.packages) {
      outcomes.set(keyOf(pkg), { ...pkg, status: "changed", how: accepted.result.how?.get(pkg) ?? "lockfile", resolved: accepted.result.resolved?.get(pkg) ?? [pkg.target] });
    }
    if (accepted.result.lockText !== lock.text) writes.set(lock.file, accepted.result.lockText);
    for (const [file, content] of accepted.result.files ?? []) writes.set(file, content);
    overrides = accepted.result.overrides ?? [];
    otherChanges = accepted.result.otherChanges ?? otherChanges;
  }
  return {
    writes,
    originals: new Map([...writes.keys()].map((file) => [file, originals.get(file)])),
    result: {
      file: lock.file,
      manager: lock.manager,
      managerVersion: manager.version,
      lockfileVersion: lock.info.lockfileVersion,
      registryHosts: registry.hosts,
      commands: workspace.commands,
      packages: planned.packages.map((pkg) => outcomes.get(keyOf(pkg)) ?? { ...pkg, status: "not-attempted", failure: "run-limit" }),
      filesChanged: [...writes.keys()].sort(),
      overrides,
      otherChanges,
      ...(workspace.refusedHosts.length > 0 ? { refusedHosts: [...workspace.refusedHosts] } : {}),
      ...(lockfileSha256 !== undefined ? { lockfileSha256 } : {}),
    },
  };
}

// ---------------------------------------------------------------------------
// Writing back
// ---------------------------------------------------------------------------

function defaultWrite(file: string, data: Buffer, expectedDir: string, mode?: number): void {
  writeFileAtomicNoFollow(file, data, { expectedDir, ...(mode !== undefined ? { mode, exactMode: true } : {}) });
}

/**
 * Replace the project files, each through a temporary file and a rename. A
 * file that changed since it was read stops everything before the first
 * write; a failed write puts the files already written back.
 */
function writeBack(root: string, writes: ReadonlyMap<string, string>, originals: ReadonlyMap<string, Buffer | undefined>, options: DependencyFixOptions): void {
  const write = options.writeFile ?? defaultWrite;
  const targets: Array<{ relative: string; file: string; dir: string; data: Buffer; original: Buffer | undefined; mode: number | undefined }> = [];
  for (const [relative, content] of writes) {
    const original = originals.get(relative);
    const current = readProjectFile(root, relative, MAX_LOCKFILE_BYTES);
    if ((current === undefined) !== (original === undefined) || (current !== undefined && original !== undefined && !current.equals(original))) {
      throw new DependencyFixError(`${printable(relative, 200)} changed while the fix was being prepared; nothing was written`, "FILE_CHANGED");
    }
    const file = path.join(root, ...relative.split("/"));
    let dir: string;
    try {
      dir = canonicalPath(path.dirname(file));
    } catch {
      throw new DependencyFixError(`the directory of ${printable(relative, 200)} does not exist; nothing was written`, "FILE_CHANGED");
    }
    if (!isPathInside(root, dir)) refuse(`${printable(relative, 200)} is not inside the audited root; nothing was written`, "UNSAFE_PATH");
    // The permission bits the file has: a replaced file keeps them (read,
    // write and execute; never setuid, setgid or the sticky bit).
    let mode: number | undefined;
    try {
      const stat = fs.lstatSync(file);
      if (stat.isFile()) mode = stat.mode & 0o777;
    } catch {
      mode = undefined;
    }
    targets.push({ relative, file, dir, data: Buffer.from(content, "utf8"), original, mode });
  }
  const written: typeof targets = [];
  try {
    for (const target of targets) {
      write(target.file, target.data, target.dir, target.mode);
      written.push(target);
    }
  } catch (error) {
    const restoreFailed: string[] = [];
    for (const target of written.reverse()) {
      try {
        if (target.original === undefined) fs.rmSync(target.file, { force: true });
        else defaultWrite(target.file, target.original, target.dir, target.mode);
      } catch {
        restoreFailed.push(target.relative);
      }
    }
    const reason = printable(error instanceof Error ? error.message : String(error), 200);
    throw new DependencyFixError(
      restoreFailed.length > 0
        ? `a project file could not be written (${reason}) and ${restoreFailed.map((item) => printable(item, 200)).join(", ")} could not be restored: check the working tree`
        : `a project file could not be written (${reason}); the files already written were restored`,
      "WRITE_FAILED",
    );
  }
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

function inventoryHash(buffer: Buffer): string {
  return sha256Hex(buffer.toString("utf8")).slice(0, 16);
}

/**
 * `code-audit fix`: the plan of a run, and with `apply` the change. Throws
 * `DependencyFixError` (or `RunStoreError`) for a refusal or an error: the
 * CLI's exit code 2, and nothing was written to the project.
 */
export async function fixDependencies(ref: string, options: DependencyFixOptions = {}): Promise<DependencyFixOutcome> {
  const startedAt = new Date().toISOString();
  const run = loadRun(ref, options);
  if (run.state && run.state.phase !== "complete") {
    throw new RunStoreError(`run ${run.runId} is ${run.state.phase}; fix a finished run`, "RUN_NOT_READY");
  }
  const root = requireAuditRoot(run);
  const notices = [...run.notices];
  const plan = planDependencyFix(run, root);
  const outcome: DependencyFixOutcome = { runId: run.runId, runDir: run.runDir, root, plan, resultFiles: [], notices, exitCode: 0 };
  const args = (run.run as { args?: { untrusted?: unknown; offline?: unknown; profile?: unknown } }).args ?? {};
  if (args.offline === true || args.profile === "quick") {
    notices.push("the run was scanned offline: dependencies were not checked for advisories, so there is nothing to fix; scan online");
  }
  if (!options.apply) {
    if (args.untrusted === true) notices.push("the run was scanned with --untrusted: --apply is refused for it");
    notices.splice(0, notices.length, ...notices.map(visible));
    return outcome;
  }
  const snapshot = readLineSnapshot(run.runDir, []);
  staticRefusals(run, root, options, snapshot);
  const operatorNpmrc = options.npmrc !== undefined ? readOperatorNpmrc(root, options.npmrc) : undefined;
  // What the project sets aside, and what the run has for each package
  // version (to say which advisories were reported since the scan).
  const counted = projectSuppressions(root, new Date(startedAt));
  const runIdentifiers = new Map<string, Set<string>>();
  for (const finding of effectiveFindings(run)) {
    if (finding.category !== "sca" || finding.kind !== "finding") continue;
    const key = `${finding.file}\u0000${finding.package ?? ""}\u0000${finding.installedVersion ?? ""}`;
    const ids = runIdentifiers.get(key) ?? new Set<string>();
    for (const id of identifiersOf(finding)) ids.add(id);
    runIdentifiers.set(key, ids);
  }
  const cache = new Map<string, LoadedLock | string>();
  const locks: Array<{ planned: FixPlanLockfile; lock: LoadedLock }> = [];
  for (const planned of plan.lockfiles) {
    const lock = loadLock(root, planned.file, cache);
    if (typeof lock === "string") refuse(`${printable(planned.file, 200)}: ${printable(lock, 200)}`, "LOCKFILE");
    locks.push({ planned, lock: lock as LoadedLock });
  }
  // The files are the ones the scan read, and nothing in them asks the
  // package manager for more than registry packages. No process has been
  // started yet.
  const projects: Project[] = [];
  for (const { planned, lock } of locks) {
    const files = [lock.file, ...lock.info.projectDirs.map((dir) => manifestPath(lock, dir))];
    for (const file of files) {
      const recorded = snapshot?.inventory?.[file];
      if (recorded === undefined) {
        notices.push(`${printable(file, 200)}: the run holds no hash of this file (larger than the scan records, or an older run), so only the planned package versions were compared with it`);
        continue;
      }
      const buffer = readProjectFile(root, file, MAX_LOCKFILE_BYTES);
      if (buffer === undefined || inventoryHash(buffer) !== recorded) {
        refuse(`${printable(file, 200)} is not what the scan read: the plan belongs to another state of the project. Scan again`, "FILES_CHANGED");
      }
    }
    projects.push(readProject(root, lock, planned));
  }
  const lockResults: FixLockfileResult[] = [];
  let upstreamProxy: FixResultDocument["options"]["upstreamProxy"] = "none";
  const writes = new Map<string, string>();
  const originals = new Map<string, Buffer | undefined>();
  if (projects.length > 0) {
    let forbidden: string[] = [root];
    let pathEnv = "";
    let gitOptions: { pathEnv: string; gitPath: string } | undefined;
    // Programs are looked up outside the repository: under `npm exec` its
    // node_modules/.bin is first on PATH.
    const fullPathEnv = options.pathEnv ?? (options.env ?? process.env).PATH ?? "";
    // The repository is the audited root and every directory above it that
    // has a `.git` entry: found without starting git, because the git that
    // is started must itself not be a file of the repository
    // (`<top>/node_modules/.bin/git` when the root is a subdirectory).
    const tops = enclosingWorkTrees(root);
    forbidden = [root, ...tops.filter((dir) => dir !== root)];
    pathEnv = fixPathEnv(fullPathEnv, forbidden);
    const fences = fencesOf(forbidden);
    // Uncommitted changes in a file that would be written.
    let top: string | undefined;
    const git = tops.length > 0 ? findExecutable("git", pathEnv) : undefined;
    if (git !== undefined) {
      if (insideFence(git, fences)) {
        refuse(`git on PATH is a file of the audited repository (${printable(realOrUndefined(git) ?? git, 200)}): a program of the repository is not started`, "GIT");
      }
      gitOptions = { pathEnv, gitPath: git };
      top = await gitWorkTreeRoot(root, gitOptions);
      // git names a top level: one of the directories found above, or its
      // answer is not about this project (`core.worktree` of the repository).
      if (top !== undefined && !fencesOf([top]).some((answer) => fences.some((fence) => fence.path === answer.path || (fence.dev !== undefined && fence.dev === answer.dev && fence.ino === answer.ino)))) {
        refuse(
          `git names ${printable(top, 200)} as the top level of the work tree, which is not the audited root or a directory above it with a .git entry: the configuration of the repository points elsewhere`,
          "GIT",
        );
      }
    }
    if (top !== undefined) {
      const candidates = new Set<string>();
      for (const { lock } of locks) {
        candidates.add(lock.file);
        for (const dir of lock.info.projectDirs) candidates.add(manifestPath(lock, dir));
        if (lock.manager === "pnpm") candidates.add(joinRel(lock.dir, "pnpm-workspace.yaml"));
      }
      let changed: string[];
      let tracked: Set<string>;
      try {
        changed = (await listChangedFiles(root, "HEAD", gitOptions)).files;
        tracked = await listTrackedFiles(root, gitOptions);
      } catch (error) {
        return refuse(`the uncommitted changes of the work tree could not be determined (${printable(error instanceof Error ? error.message : String(error), 200)})`, "GIT");
      }
      const dirty = changed.filter((file) => candidates.has(file));
      if (dirty.length > 0) {
        refuse(`${dirty.slice(0, 5).map((file) => printable(file, 200)).join(", ")} ${dirty.length === 1 ? "has" : "have"} uncommitted changes: commit or discard them first`, "UNCOMMITTED");
      }
      // A file git ignores is in no commit: a change to it would not be part of one either.
      const ignored = [...candidates].filter((file) => {
        if (tracked.has(file)) return false;
        try {
          fs.lstatSync(path.join(root, ...file.split("/")));
          return true;
        } catch {
          return false;
        }
      });
      if (ignored.length > 0) {
        refuse(
          `${ignored.slice(0, 5).map((file) => printable(file, 200)).join(", ")} ${ignored.length === 1 ? "is" : "are"} not tracked by git (ignored): a change there would be in no commit. Track the file or fix the project where its lockfile is committed`,
          "NOT_TRACKED",
        );
      }
    } else {
      notices.push("the audited root is not a git work tree (or git was not found): uncommitted changes were not checked");
    }
    // The operator's upstream proxy, read before anything is started: the
    // proxy of this command connects through it.
    let upstream: ReturnType<typeof upstreamProxyOf>;
    try {
      upstream = upstreamProxyOf(options.env ?? process.env, operatorNpmrc);
    } catch (error) {
      return refuse(
        `the upstream proxy of the operator's configuration cannot be used (${printable(error instanceof UpstreamProxyError ? error.message : "not readable", 200)}): the package manager reaches the registry through a proxy of this command, which connects through an http or https proxy only`,
        "PROXY",
      );
    }
    // Where the copy is made: outside the repository, where nobody else can
    // put a file above it, and with no package-manager file above it.
    const chosen = chooseScratchBase(scratchCandidates(options.scratchBase ?? process.env.CODE_AUDIT_FIX_TMPDIR), forbidden);
    if (chosen.dir === undefined) {
      refuse(
        `no directory to run the package manager in. It must lie outside the audited repository, no other user may be able to write it or a directory above it, and no directory above it may hold ${FIX_ANCESTOR_FILES.join(", ")}. Tried: ${chosen.problems.join("; ")}. Set CODE_AUDIT_FIX_TMPDIR to a directory of your own outside the repository`,
        "SCRATCH_DIR",
      );
    }
    upstreamProxy = upstream.describe;
    const scratchParent = chosen.dir as string;
    // What a run that was killed left behind (it can hold a copy of --npmrc).
    const swept = sweepStaleFixDirectories({ dir: scratchParent });
    if (swept > 0) {
      notices.push(`removed ${swept} stale temporary ${swept === 1 ? "directory" : "directories"} of earlier fix runs (code-audit-fix-*) from ${printable(scratchParent, 200)}`);
    }
    const scratch = fs.mkdtempSync(path.join(scratchParent, "code-audit-fix-"));
    const cleanup = registerCleanup([scratch]);
    let proxy: RegistryProxy | undefined;
    try {
      markFixDirectory(scratch);
      // HOME and TMPDIR of the package manager: they exist before its first start.
      const home = path.join(scratch, "home");
      const temp = path.join(scratch, "tmp");
      fs.mkdirSync(home);
      fs.mkdirSync(temp);
      // Its whole PATH: one directory with a link to node. No git, no ssh,
      // no shell: what registry metadata asks for beyond the registry
      // cannot be started.
      const bin = path.join(scratch, "bin");
      fs.mkdirSync(bin);
      fs.symlinkSync(findNode(pathEnv, forbidden), path.join(bin, "node"));
      // The operator's file, without the lines that name a proxy: the child
      // has one way out.
      if (operatorNpmrc !== undefined) fs.writeFileSync(path.join(home, ".npmrc"), withoutProxyKeys(operatorNpmrc), { mode: 0o600 });
      try {
        proxy = await (options.startProxy ?? startRegistryProxy)({ upstream: upstream.select });
      } catch (error) {
        refuse(`the proxy the package manager is confined to could not be started on 127.0.0.1 (${printable(error instanceof Error ? error.message : String(error), 200)}): without it the package manager is not started`, "PROXY");
      }
      const child = { env: childEnvironment({ bin, home, temp, proxyUrl: (proxy as RegistryProxy).url }), proxy: proxy as RegistryProxy, upstream: upstream.select, probed: { done: false } };
      // Text of each lockfile to write to the hash of what was checked.
      const checked = new Map<string, string>();
      const managers = new Map<FixManager, ManagerInfo>();
      for (const { lock } of locks) {
        // The version is asked with no host allowed.
        if (!managers.has(lock.manager)) managers.set(lock.manager, await findManager(lock.manager, pathEnv, fullPathEnv, forbidden, scratch, child.env));
      }
      for (const project of projects) {
        const fixed = await fixLockfile(root, project, managers.get(project.lock.manager) as ManagerInfo, scratch, options, operatorNpmrc, cleanup.track, child, {
          counted,
          inRun: (pkg) => runIdentifiers.get(`${project.lock.file}\u0000${keyOf(pkg)}`) ?? new Set<string>(),
        });
        lockResults.push(fixed.result);
        if (fixed.result.lockfileSha256 !== undefined) checked.set(project.lock.file, fixed.result.lockfileSha256);
        for (const [file, content] of fixed.writes) writes.set(file, content);
        // The bytes as they were read: a file that changed since is not overwritten.
        for (const [file, original] of fixed.originals) originals.set(file, original);
      }
      // No connection is open when the files are written.
      await proxy?.close();
      proxy = undefined;
      options.beforeWrite?.(writes);
      // What is written is what was checked, byte for byte.
      for (const [file, content] of writes) {
        if (!managerOf(file)) continue;
        if (checked.get(file) !== sha256Hex(content)) {
          throw new DependencyFixError(`${printable(file, 200)}: the text to write is not the text the checks ran on; nothing was written`, "CHECKED_BYTES");
        }
      }
      writeBack(root, writes, originals, options);
    } finally {
      cleanup.release();
      await proxy?.close().catch(() => undefined);
      fs.rmSync(scratch, { recursive: true, force: true });
    }
  }
  const packages = lockResults.flatMap((lock) => lock.packages);
  const changed = packages.filter((pkg) => pkg.status === "changed").length;
  const failures = packages.filter((pkg) => pkg.status !== "changed");
  const failed = (reason: FixFailureReason): boolean => failures.some((pkg) => pkg.failure === reason);
  const result: FixResultDocument = {
    schemaVersion: 1,
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    runId: run.runId,
    startedAt,
    finishedAt: new Date().toISOString(),
    options: {
      allowOverrides: options.allowOverrides === true,
      registryConfiguration: options.npmrc !== undefined ? "operator-npmrc" : options.useRepoNpmrc ? "repository-npmrc" : "none",
      upstreamProxy,
    },
    lockfiles: lockResults,
    skipped: plan.skipped,
    unreadLockfiles: plan.unreadLockfiles,
    // What was written passed every check; a check that failed for a package is in its `failure`.
    checks: {
      advisoriesGone: !failed("still-affected") && !failed("still-affected-override") && !failed("still-affected-declaration"),
      nothingNew: !failed("new-advisory") && !failed("malicious-package"),
      registry: !failed("foreign-registry"),
      onlyPlannedFiles: !failed("unexpected-change"),
      onlyRegistryHosts: !failed("non-registry-host") && !failed("git-dependency") && !failed("non-registry-reference"),
      untargetedSteps: !failed("untargeted-step"),
      projectTestsRun: false,
    },
    statement: FIX_TESTS_STATEMENT,
    summary: { targeted: packages.length, changed, notChanged: packages.length - changed, listed: plan.skipped.length },
    exitCode: packages.length === changed ? 0 : 1,
  };
  outcome.result = result;
  outcome.exitCode = result.exitCode;
  outcome.resultFiles.push(writeRunFile(run.runDir, FIX_RESULT_FILE, `${JSON.stringify(result, null, 2)}\n`));
  outcome.resultFiles.push(writeRunFile(run.runDir, FIX_PR_FILE, renderFixPullRequest(result)));
  // Printed on the terminal: nothing in them is invisible.
  notices.splice(0, notices.length, ...notices.map(visible));
  return outcome;
}

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

const HOW_TEXT: Record<NonNullable<FixPackageResult["how"]>, string> = {
  lockfile: "lockfile only, inside the declared ranges",
  manifest: "declared range raised in package.json",
  override: "override",
};

/**
 * Zero-width and bidirectional control characters (U+200B to U+200F, U+202A
 * to U+202E, U+2060 to U+2069, U+061C, U+FEFF) written as `<U+200B>`: in the
 * pull request text and on the terminal a name must not look like another
 * one or hide a part of itself. The reports of a scan are not changed by it.
 */
function visible(value: string): string {
  return value.replace(/[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, (char) => `<U+${char.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}>`);
}

/**
 * A value from the project, an advisory database or a registry, for the
 * pull request text: a code span. Inside one GitHub makes nothing of the
 * text: no `@mention`, no link from a URL or a `www.` name, no `#123` or
 * `owner/repo#3` reference, no emoji, no HTML. The delimiter is longer than
 * any run of backticks in the value, so the value cannot close the span;
 * the value is one line (`singleLineText`). `table`: the span stands in a
 * table cell, where a `|` ends the cell even inside a code span unless it
 * is written `\|`. A backslash before it would undo that escape (`\\|` is an
 * escaped backslash and a cell boundary), and a code span has no way to
 * write one: in a value with a backslash a `|` is shown as `¦` instead.
 */
function md(value: string, max = 120, table = true): string {
  let text = singleLineText(visible(value), max).trim();
  if (text === "") return "—";
  if (table) text = text.includes("\\") ? text.replace(/\|/g, "¦") : text.replace(/\|/g, "\\|");
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  const pad = text.startsWith("`") || text.endsWith("`") ? " " : "";
  return `${fence}${pad}${text}${pad}${fence}`;
}

/** As `md`, outside a table. */
function mdText(value: string, max = 120): string {
  return md(value, max, false);
}

/** A severity of the scan's own list, or nothing. */
function severityText(value: string): string {
  return /^[a-z]{1,12}$/.test(value) ? value : "unknown";
}

function row(cells: readonly string[]): string {
  return `| ${cells.join(" | ")} |`;
}

function advisoryList(items: readonly string[], max = 12, table = true): string {
  const shown = items.slice(0, max).map((id) => md(id, 60, table));
  return items.length > max ? `${shown.join(", ")} and ${items.length - max} more` : shown.join(", ") || "—";
}

/**
 * fix-pr.md: the text of a pull request. Fixed phrases, identifiers, names
 * and versions only; nothing an advisory or a registry wrote as prose. Every
 * value from the project or from advisory data is a code span (`md`), so it
 * cannot mention a user, link anywhere or reference an issue.
 */
export function renderFixPullRequest(result: FixResultDocument): string {
  let text = "";
  for (const rows of PR_ROW_LIMITS) {
    text = renderPullRequestText(result, rows);
    if (Buffer.byteLength(text, "utf8") <= FIX_PR_MAX_BYTES) return text;
  }
  // The guard: whole lines only, so no code span and no table row is cut.
  const kept: string[] = [];
  let size = Buffer.byteLength(PR_SHORTENED, "utf8");
  for (const line of text.split("\n")) {
    size += Buffer.byteLength(line, "utf8") + 1;
    if (size > FIX_PR_MAX_BYTES) break;
    kept.push(line);
  }
  return `${kept.join("\n")}${PR_SHORTENED}`;
}

/**
 * The size fix-pr.md never exceeds, in bytes of UTF-8: GitHub takes at most
 * 65536 characters as the description of a pull request.
 */
export const FIX_PR_MAX_BYTES = 60_000;
/** Rows per table and items per list: the first limit whose text fits is used. */
const PR_ROW_LIMITS = [150, 60, 25, 10, 4, 1] as const;
const PR_SHORTENED = `\n\nThis text was shortened to the size of a pull request description: the complete result is in ${FIX_RESULT_FILE}.\n`;

/** The line after a table or a list that was cut at `rows`. */
function more(lines: string[], total: number, rows: number, table: boolean): void {
  if (total <= rows) return;
  // After a table an empty line first: a line that follows a row is read as a row.
  if (table) lines.push("");
  lines.push(`${table ? "" : "- "}and ${total - rows} more, see ${FIX_RESULT_FILE}`);
}

function renderPullRequestText(result: FixResultDocument, rows: number): string {
  const lines: string[] = [];
  const packages = result.lockfiles.flatMap((lock) => lock.packages.map((pkg) => ({ lock, pkg })));
  const changed = packages.filter((item) => item.pkg.status === "changed");
  const failed = packages.filter((item) => item.pkg.status !== "changed");
  lines.push("## Dependency advisories fixed by code-audit", "");
  lines.push(
    `code-audit ${mdText(result.tool.version, 40)} changed ${changed.length} of ${packages.length} targeted package ${packages.length === 1 ? "version" : "versions"} from run ${mdText(result.runId, 80)}. ${FIX_TESTS_STATEMENT}`,
    "",
  );
  lines.push("### Changed", "");
  if (changed.length === 0) lines.push("Nothing was changed.", "");
  else {
    lines.push(row(["Package", "From", "To", "Size", "Relation", "How", "Advisories closed", "Lockfile"]), row(["---", "---", "---", "---", "---", "---", "---", "---"]));
    for (const { lock, pkg } of changed.slice(0, rows)) {
      lines.push(
        row([
          md(pkg.package),
          md(pkg.installed, 60),
          (pkg.resolved?.length ? pkg.resolved : [pkg.target]).map((version) => md(version, 60)).join(", "),
          pkg.kind,
          pkg.relation,
          HOW_TEXT[pkg.how ?? "lockfile"],
          pkg.closes.map((item) => `${md(item.id, 60)} (${severityText(item.severity)})`).slice(0, 12).join(", ") + (pkg.closes.length > 12 ? ` and ${pkg.closes.length - 12} more` : ""),
          md(lock.file, 200),
        ]),
      );
    }
    more(lines, changed.length, rows, true);
    lines.push("");
    const open = changed.filter((item) => item.pkg.leavesOpen.length > 0);
    if (open.length > 0) {
      lines.push("Advisories of these packages that stay open (their nearest fix is a larger step, or none is known):", "");
      for (const { pkg } of open.slice(0, rows)) lines.push(`- ${mdText(pkg.package)} ${mdText(pkg.target, 60)}: ${advisoryList(pkg.leavesOpen, 12, false)}`);
      more(lines, open.length, rows, false);
      lines.push("");
    }
  }
  const since = packages.filter((item) => (item.pkg.reportedSinceScan?.length ?? 0) > 0);
  if (since.length > 0) {
    lines.push(
      "Reported since the scan: OSV.dev reports these advisories for the installed version now, and the run this fix started from does not have them. They were counted like the others (closed or left open above).",
      "",
    );
    for (const { pkg } of since.slice(0, rows)) lines.push(`- ${mdText(pkg.package)} ${mdText(pkg.installed, 60)}: ${advisoryList(pkg.reportedSinceScan ?? [], 12, false)}`);
    more(lines, since.length, rows, false);
    lines.push("");
  }
  const aside = packages.filter((item) => (item.pkg.setAside?.length ?? 0) > 0);
  if (aside.length > 0) {
    lines.push(FIX_SET_ASIDE_STATEMENT, "");
    for (const { pkg } of aside.slice(0, rows)) lines.push(`- ${mdText(pkg.package)} ${mdText(pkg.installed, 60)}: ${advisoryList(pkg.setAside ?? [], 12, false)}`);
    more(lines, aside.length, rows, false);
    lines.push("");
  }
  const overrides = result.lockfiles.flatMap((lock) => lock.overrides);
  if (overrides.length > 0) {
    lines.push("### Overrides added", "");
    lines.push(
      "Allowed with `--allow-overrides`. An override forces a version outside the range the parent package declares, and it stays in place until someone removes it: remove it when the parent allows the fixed version.",
      "",
    );
    lines.push(row(["Package", "Selector", "Forced version", "File"]), row(["---", "---", "---", "---"]));
    for (const item of overrides.slice(0, rows)) lines.push(row([md(item.package), md(item.selector, 200), md(item.version, 60), md(item.file, 200)]));
    more(lines, overrides.length, rows, true);
    lines.push("");
  }
  if (failed.length > 0) {
    lines.push("### Targeted, not changed", "");
    lines.push(row(["Package", "Version", "Wanted", "Result", "Reason"]), row(["---", "---", "---", "---", "---"]));
    for (const { pkg } of failed.slice(0, rows)) {
      const reason = FIX_FAILURE_REASONS[pkg.failure ?? "resolution-failed"];
      const named = [pkg.failurePackage, pkg.failureAdvisory].filter((item): item is string => item !== undefined).map((item) => md(item, 100));
      lines.push(row([md(pkg.package), md(pkg.installed, 60), md(pkg.target, 60), pkg.status, named.length > 0 ? `${reason} (${named.join(", ")})` : reason]));
    }
    more(lines, failed.length, rows, true);
    lines.push("");
  }
  if (result.skipped.length > 0) {
    lines.push("### Listed by the scan, not touched", "");
    lines.push(row(["Package", "Version", "Reason", "Nearest fix", "Advisories"]), row(["---", "---", "---", "---", "---"]));
    for (const item of result.skipped.slice(0, rows)) {
      lines.push(row([md(item.package), md(item.installed, 60), FIX_SKIP_REASONS[item.reason], item.needs !== undefined ? md(item.needs, 60) : "—", advisoryList(item.advisories, 6)]));
    }
    more(lines, result.skipped.length, rows, true);
    lines.push("");
  }
  if (result.unreadLockfiles.length > 0) {
    lines.push("### Lockfiles the scan did not read", "");
    for (const item of result.unreadLockfiles.slice(0, Math.min(rows, 50))) lines.push(`- ${mdText(item.file, 200)}: ${FIX_LOCKFILE_REASONS[item.reason]}.`);
    more(lines, result.unreadLockfiles.length, Math.min(rows, 50), false);
    lines.push("");
  }
  lines.push("### Checks", "");
  const yes = (value: boolean): string => (value ? "yes" : "no, see the packages that were not changed");
  lines.push(
    `- Targeted advisories reported by OSV.dev for the lockfile before the change and absent after it (two queries made by this command; every changed entry was answered): ${yes(result.checks.advisoriesGone)}`,
    `- No advisory the lockfile did not have before the change, no malicious package: ${yes(result.checks.nothingNew)}`,
    `- Changed lockfile entries are downloaded from the registry in use: ${yes(result.checks.registry)}`,
    `- Only the lockfile changed where the package manager ran: ${yes(result.checks.onlyPlannedFiles)}`,
    `- The package manager asked for no host but the registry in use, and needed no git: ${yes(result.checks.onlyRegistryHosts)}`,
    `- No package the project declares itself moved by a major or possibly breaking step without being targeted (such steps of transitive packages are listed under "What ran"): ${yes(result.checks.untargetedSteps)}`,
    "- Tests of the project: not run by code-audit. A lockfile-only update does not prove that the project installs, builds or passes its tests.",
    "",
  );
  lines.push("### What ran", "");
  for (const lock of result.lockfiles.slice(0, rows)) {
    const args = (lock.commands[0]?.argv ?? [lock.manager, ...fixManagerArguments(lock.manager, lock.lockfileVersion)]).slice(0, 12);
    lines.push(
      `- ${mdText(lock.file, 200)}: ${lock.manager} ${mdText(lock.managerVersion, 40)}, \`${args.map((arg) => arg.replace(/[^A-Za-z0-9=._-]/g, "?").slice(0, 60)).join(" ")}\`, ${lock.commands.length} ${lock.commands.length === 1 ? "run" : "runs"} on a copy outside the repository. Registry: ${advisoryList(lock.registryHosts, 10, false)}.`,
    );
    const moves = lock.otherChanges.moves ?? [];
    if (moves.length > 0) {
      lines.push(`  ${moves.length} lockfile ${moves.length === 1 ? "entry" : "entries"} of packages that were not targeted changed with them (dependencies of the new versions), each with the size of its step:`);
      for (const move of moves.slice(0, rows)) {
        lines.push(`  - ${mdText(move.package)} ${move.from !== undefined ? `${mdText(move.from, 60)} to ` : ""}${mdText(move.to, 60)} (${move.size})`);
      }
      if (moves.length > rows) lines.push(`  - and ${moves.length - rows} more, see ${FIX_RESULT_FILE}`);
      const larger = moves.filter(isLargerStep);
      if (larger.length > 0) {
        lines.push(`  **Larger steps among transitive packages** (${larger.length}): a new version of a package above them asks for these. They are not declared by the project, so they were not refused; review them:`);
        for (const move of larger.slice(0, rows)) lines.push(`  - ${mdText(move.package)} ${mdText(move.from ?? "", 60)} to ${mdText(move.to, 60)} (${move.possiblyBreaking ? `${move.size}, possibly breaking` : move.size})`);
        if (larger.length > rows) lines.push(`  - and ${larger.length - rows} more, see ${FIX_RESULT_FILE}`);
      }
    } else if (lock.otherChanges.count > 0) {
      lines.push(`  ${lock.otherChanges.count} other lockfile ${lock.otherChanges.count === 1 ? "entry" : "entries"} changed with them: ${advisoryList(lock.otherChanges.names, 20, false)}.`);
    }
    const reresolved = lock.otherChanges.reresolved ?? [];
    if (reresolved.length > 0) {
      lines.push(`  ${reresolved.length} lockfile ${reresolved.length === 1 ? "entry" : "entries"} kept the version and the integrity hash and changed the download URL: ${advisoryList(reresolved, 20, false)}.`);
    }
    if ((lock.refusedHosts?.length ?? 0) > 0) {
      lines.push(`  The package manager asked for ${lock.refusedHosts?.length === 1 ? "a host that is" : "hosts that are"} no registry in use, and was refused: ${advisoryList(lock.refusedHosts ?? [], 10, false)}. Nothing of this lockfile was written.`);
    }
    if (lock.filesChanged.length > 0) {
      const files = lock.filesChanged.slice(0, 20).map((file) => mdText(file, 200)).join(", ");
      lines.push(`  Files written: ${files}${lock.filesChanged.length > 20 ? ` and ${lock.filesChanged.length - 20} more, see ${FIX_RESULT_FILE}` : ""}.`);
    }
  }
  more(lines, result.lockfiles.length, rows, false);
  if (result.lockfiles.length === 0) lines.push("- No package manager was started: the run has nothing this command changes.");
  lines.push(
    "- Install scripts were disabled and nothing was installed. The repository's `.pnpmfile.cjs`, `.yarnrc` files, patches and sources were not copied; the copied manifests held the dependency members and nothing else (no `scripts`, `packageManager`, `engines`).",
    `- The package manager had node on its PATH and nothing else (no git, no ssh), and reached the network only through a proxy of code-audit that connects to the registry hosts named above${result.options.upstreamProxy === "none" || result.options.upstreamProxy === undefined ? "" : result.options.upstreamProxy === "operator-npmrc" ? " (through the upstream proxy of the operator's `--npmrc`)" : " (through the upstream proxy of the operator's environment)"}.`,
  );
  lines.push(
    result.options.registryConfiguration === "operator-npmrc"
      ? "- Registry configuration: a file the operator named with `--npmrc`. The repository's `.npmrc` was not used."
      : result.options.registryConfiguration === "repository-npmrc"
        ? "- Registry configuration: **the repository's own `.npmrc` was allowed with `--use-repo-npmrc`** (its registry, scope and credential lines only). The registry it names served the metadata the versions were chosen from."
        : "- Registry configuration: none. The repository's `.npmrc` was not used.",
  );
  lines.push(result.options.allowOverrides ? "- Overrides were allowed (`--allow-overrides`)." : "- Overrides were not allowed.", "");
  return `${lines.join("\n")}\n`;
}

/** A step of an entry that is not targeted which this command would not make for a targeted one. */
function isLargerStep(move: FixOtherChange): boolean {
  return move.size === "major" || move.size === "unknown" || move.possiblyBreaking === true;
}

function term(value: string, max = 120): string {
  return printable(visible(value), max);
}

/** The plan for a terminal. Every value from the project is made printable. */
export function renderFixPlanText(plan: FixPlan): string[] {
  const lines: string[] = [];
  const malicious = plan.skipped.filter((item) => item.reason === "malicious-package");
  if (malicious.length > 0) {
    lines.push("Malicious packages (never upgraded: remove the package and check whether it was installed or executed):");
    for (const item of malicious) lines.push(`  ${term(item.package)}@${term(item.installed, 60)}  ${term(item.file, 200)}  ${item.advisories.slice(0, 6).map((id) => term(id, 60)).join(", ")}`);
    lines.push("");
  }
  const total = plan.lockfiles.reduce((sum, lock) => sum + lock.packages.length, 0);
  lines.push(`Plan for run ${term(plan.runId, 80)}: ${total} package ${total === 1 ? "version" : "versions"} to change in ${plan.lockfiles.length} ${plan.lockfiles.length === 1 ? "lockfile" : "lockfiles"}`);
  for (const lock of plan.lockfiles) {
    lines.push(`${term(lock.file, 200)} (${lock.manager}, lockfileVersion ${term(lock.lockfileVersion, 20)}):`);
    for (const pkg of lock.packages) {
      lines.push(
        `  ${term(pkg.package)} ${term(pkg.installed, 60)} -> ${term(pkg.target, 60)}  ${pkg.kind}, ${pkg.relation}${pkg.relation === "transitive" ? " (refreshed inside the declared ranges if they allow it)" : ""}; closes ${pkg.closes.length}${pkg.leavesOpen.length > 0 ? `, leaves ${pkg.leavesOpen.length} open` : ""}`,
      );
    }
  }
  const others = plan.skipped.filter((item) => item.reason !== "malicious-package");
  if (others.length > 0) {
    lines.push("", "Listed, not touched:");
    for (const item of others.slice(0, 200)) {
      lines.push(`  ${term(item.package)}@${term(item.installed, 60)}  ${item.reason}${item.needs !== undefined ? ` (nearest fix ${term(item.needs, 60)})` : ""}  ${term(item.file, 200)}`);
    }
    if (others.length > 200) lines.push(`  ... and ${others.length - 200} more`);
    const reasons = [...new Set(others.map((item) => item.reason))];
    lines.push("", "Reasons:");
    for (const reason of reasons) lines.push(`  ${reason}: ${FIX_SKIP_REASONS[reason]}`);
  }
  if (plan.unreadLockfiles.length > 0) {
    lines.push("", "Lockfiles the scan did not read:");
    for (const item of plan.unreadLockfiles) lines.push(`  ${term(item.file, 200)}  ${item.reason}: ${item.bytes} bytes, ${FIX_LOCKFILE_REASONS[item.reason]}`);
  }
  lines.push("", FIX_PLAN_STATEMENT);
  return lines;
}

/** The result of `--apply` for a terminal. */
export function renderFixResultText(result: FixResultDocument): string[] {
  const lines: string[] = [];
  for (const lock of result.lockfiles) {
    lines.push(`${term(lock.file, 200)} (${lock.manager} ${term(lock.managerVersion, 40)}, ${lock.commands.length} ${lock.commands.length === 1 ? "run" : "runs"}):`);
    for (const pkg of lock.packages) {
      if (pkg.status === "changed") {
        const now = (pkg.resolved?.length ? pkg.resolved : [pkg.target]).map((version) => term(version, 60)).join(", ");
        const open = pkg.leavesOpen.length > 0 ? `, leaves ${pkg.leavesOpen.length} open: ${pkg.leavesOpen.slice(0, 6).map((id) => term(id, 60)).join(", ")}${pkg.leavesOpen.length > 6 ? ", ..." : ""}` : "";
        const since = pkg.reportedSinceScan?.length ? `; ${pkg.reportedSinceScan.length} reported since the scan` : "";
        lines.push(`  changed         ${term(pkg.package)} ${term(pkg.installed, 60)} -> ${now}  (${HOW_TEXT[pkg.how ?? "lockfile"]}; closes ${pkg.closes.length}${open}${since})`);
      } else {
        const reason = FIX_FAILURE_REASONS[pkg.failure ?? "resolution-failed"];
        const named = [pkg.failurePackage, pkg.failureAdvisory].filter((item): item is string => item !== undefined).map((item) => term(item, 100));
        lines.push(`  ${pkg.status.padEnd(15)} ${term(pkg.package)} ${term(pkg.installed, 60)} -> ${term(pkg.target, 60)}  ${reason}${named.length > 0 ? ` (${named.join(", ")})` : ""}`);
        for (const line of pkg.output ?? []) lines.push(`      ${term(line, 300)}`);
      }
      if (pkg.setAside?.length) {
        lines.push(`      set aside by the project's ignore file or VEX statements, not counted for the target: ${pkg.setAside.slice(0, 12).map((id) => term(id, 60)).join(", ")}${pkg.setAside.length > 12 ? ", ..." : ""}`);
      }
    }
    const moves = lock.otherChanges.moves ?? [];
    if (moves.length > 0) {
      lines.push(`  other entries that changed (not targeted): ${moves.slice(0, 40).map((move) => `${term(move.package)} ${move.from !== undefined ? `${term(move.from, 60)} -> ` : ""}${term(move.to, 60)} (${move.size})`).join(", ")}${moves.length > 40 ? `, and ${moves.length - 40} more` : ""}`);
    }
    const larger = moves.filter(isLargerStep);
    if (larger.length > 0) {
      lines.push(`  larger steps among transitive packages (not refused, review them): ${larger.slice(0, 40).map((move) => `${term(move.package)} ${term(move.from ?? "", 60)} -> ${term(move.to, 60)} (${move.size})`).join(", ")}${larger.length > 40 ? `, and ${larger.length - 40} more` : ""}`);
    }
    if (lock.otherChanges.reresolved?.length) {
      lines.push(`  same version, another download URL: ${lock.otherChanges.reresolved.slice(0, 40).map((item) => term(item)).join(", ")}${lock.otherChanges.reresolved.length > 40 ? ", ..." : ""}`);
    }
    if (lock.refusedHosts?.length) lines.push(`  refused, no registry in use: ${lock.refusedHosts.map((host) => term(host, 300)).join(", ")}`);
    if (lock.filesChanged.length > 0) lines.push(`  written: ${lock.filesChanged.map((file) => term(file, 200)).join(", ")}`);
  }
  for (const item of result.unreadLockfiles) lines.push(`${term(item.file, 200)}  ${item.reason}: ${FIX_LOCKFILE_REASONS[item.reason]}`);
  if (result.lockfiles.some((lock) => lock.packages.some((pkg) => pkg.setAside?.length))) lines.push(FIX_SET_ASIDE_STATEMENT);
  lines.push(
    `Targeted ${result.summary.targeted}: changed ${result.summary.changed}, not changed ${result.summary.notChanged}; listed and not touched: ${result.summary.listed}`,
    FIX_TESTS_STATEMENT,
  );
  return lines;
}
