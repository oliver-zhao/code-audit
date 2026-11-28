/**
 * Secret scan of the git history (`scan --history`), with Gitleaks.
 *
 * Gitleaks' git mode runs `git log -p` in the repository it is given. The
 * audited repository is untrusted: its `.git/config` can name programs
 * (`core.fsmonitor`, `filter.<name>.*`, `diff.<name>.textconv`, a hooks
 * path, an `ext::` promisor remote, ...), it may hide refs from a fetch, and
 * replace refs can swap a commit for another. So Gitleaks never sees the
 * audited repository. Instead:
 *
 * 1. `git rev-parse` finds the top level of the repository and resolves the
 *    refs of the range to commit ids;
 * 2. `git clone --mirror --no-local` copies every ref and object into a
 *    private temporary directory through git's own transport. The new
 *    repository's configuration is written by git and holds none of the
 *    original's drivers, hooks or attributes files; `--template=` leaves out
 *    the hook templates as well. `--no-local` makes git read objects through
 *    `upload-pack` instead of copying (or hard-linking) the object directory,
 *    which a symbolic link inside `.git/objects` could otherwise point
 *    anywhere. Replace refs and grafts are removed from the copy;
 * 3. Gitleaks scans that copy, with the user and system git configuration
 *    switched off and hardening options passed through `GIT_CONFIG_COUNT`.
 *    It runs without `--redact`: its report, inside the private temporary
 *    directory, carries each secret, which is read into memory to recognise
 *    the same secret again (deduplication, the placeholder check,
 *    `stillPresent`) and the report is deleted right after it is read. The
 *    value never goes anywhere else.
 *
 * TruffleHog (when installed and selected) scans the same copy, concurrently
 * with Gitleaks: `trufflehog git file://<copy> --json --no-update
 * --no-verification`, its JSON read from the pipe (never written to disk),
 * with its own temporary clone in a private directory inside the scan's
 * temporary directory. Results of both are deduplicated by secret value.
 *
 * Every git process started here (in the audited repository, for the clone,
 * in the copy, and the ones Gitleaks and TruffleHog start) runs with no lazy fetch, no
 * replace objects and every transport protocol refused - except the file
 * transport of the clone itself. The temporary directory is removed when the
 * scan ends, also on error, timeout, SIGINT, SIGTERM, SIGHUP and exit.
 */
import { createHash, scrypt } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ADJUSTMENT_PLACEHOLDER,
  createFinding,
  lowerConfidence,
  type Finding,
} from "../finding.js";
import { GitScopeError, gitHardenedEnv, gitHardeningArgs } from "../git.js";
import { PathJailError, resolveInside } from "../pathJail.js";
import { redactText, scrubValues } from "../redact.js";
import { redactSecret } from "../secrets.js";
import { gitleaksRuleConfidence, isGitleaksPlaceholder, secretHash } from "./gitleaks.js";
import { registerCleanup, type CleanupHandle } from "./cleanup.js";
import { runTool, type RunToolResult } from "./run.js";
import {
  MAX_TRUFFLEHOG_OUTPUT_BYTES,
  TRUFFLEHOG_HISTORY_ENGINE,
  isTrufflehogPlaceholder,
  parseTrufflehogOutput,
  trufflehogRuleSlug,
  trufflehogSupportsNoIgnoreTag,
  type TrufflehogRecord,
} from "./trufflehog.js";

/** Invalid `--history` value (CLI argument or MCP parameter). */
export class HistoryOptionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HistoryOptionError";
  }
}

/** Engine name of history results (`provenance.engine`, coverage). */
export const HISTORY_ENGINE = "gitleaks-history";

/** True for the engine of a finding that only the git history scan reported. */
export function isHistoryEngine(engine: string): boolean {
  return engine === HISTORY_ENGINE || engine === TRUFFLEHOG_HISTORY_ENGINE;
}

/** Default `--max-count` of the history scan. */
export const DEFAULT_HISTORY_MAX_COMMITS = 10_000;

/** Wall-clock limit of the whole history scan (clone, Gitleaks, processing). */
export const DEFAULT_HISTORY_TIMEOUT_MS = 5 * 60 * 1000;

/** Results of one report that are processed; the rest are dropped (partial). */
export const MAX_HISTORY_RESULTS = 5000;

/** A Gitleaks report larger than this is not parsed (partial). */
const MAX_REPORT_BYTES = 64 * 1024 * 1024;

/** A working-tree file larger than this is not searched for the value. */
const MAX_WORKING_FILE_BYTES = 5 * 1024 * 1024;

/** Longest accepted `--history` range. */
const MAX_RANGE_LENGTH = 512;

/**
 * scrypt parameters of the history fingerprint (see `historyFingerprint`):
 * about 0.7 ms of CPU per secret and 512 KiB of memory, roughly 2000 times
 * the cost of one SHA-256, so 5000 results take under 5 s of CPU.
 */
export const HISTORY_FINGERPRINT_SCRYPT = { N: 1 << 9, r: 8, p: 1 } as const;

export const HISTORY_REMEDIATION =
  "Rotate this credential (revoke it and issue a new one): it is in the git history, and deleting the file or rewriting the history is not enough, because existing clones, forks, caches and CI logs keep the old commits. After rotating, remove it from the current code if it is still there.";

export const HISTORY_REMEDIATION_ZH =
  "必须轮换该凭据（吊销并重新签发）：它存在于 git 历史中，仅删除文件或改写历史并不够，因为已有的克隆、分叉、缓存和 CI 日志仍保留旧提交。轮换之后，如果当前代码中仍有它，再将其移除。";

export const HISTORY_MESSAGE_ZH =
  "Gitleaks 在 git 历史中发现了凭据；所有输出中该值都已脱敏。";

export const TRUFFLEHOG_HISTORY_MESSAGE_ZH =
  "TruffleHog 在 git 历史中发现了凭据；所有输出中该值都已脱敏。";

/** Appended to the remediation of a current finding that is also in the history. */
export const HISTORY_ROTATE_NOTE =
  "This secret is also in the git history: rotate it; deleting the file or rewriting the history is not enough.";

export const HISTORY_ROTATE_NOTE_ZH =
  "该密钥也存在于 git 历史中：必须轮换，仅删除文件或改写历史并不够。";

/** A current finding with `history` attached, and the rotate sentence once. */
export function withHistoryNote(
  finding: Finding,
  history: { commit: string; date: string; occurrences: number },
): Finding {
  const remediation = finding.remediation.includes(HISTORY_ROTATE_NOTE)
    ? finding.remediation
    : `${finding.remediation} ${HISTORY_ROTATE_NOTE}`;
  return { ...finding, remediation, history: { ...history, stillPresent: true } };
}

/** A ref name of a `--history` range: `[A-Za-z0-9._/-]`, git's rules on top. */
const REF_CHARS = /^[A-Za-z0-9._/-]+$/;

function checkRef(ref: string, whole: string): void {
  const reject = (why: string): never => {
    throw new HistoryOptionError(`--history: refusing the range ${JSON.stringify(whole)}: ${why}`);
  };
  if (ref.length === 0) reject("a ref is empty");
  if (ref.startsWith("-")) reject("a ref starts with '-'");
  if (!REF_CHARS.test(ref)) reject("a ref may only contain letters, digits and . _ / -");
  if (
    ref.startsWith(".") ||
    ref.startsWith("/") ||
    ref.endsWith("/") ||
    ref.endsWith(".") ||
    ref.endsWith(".lock") ||
    ref.includes("..") ||
    ref.includes("//") ||
    ref.includes("/.")
  ) {
    reject("not a valid git ref name");
  }
}

function rangeSeparator(range: string): string | undefined {
  return range.includes("...") ? "..." : range.includes("..") ? ".." : undefined;
}

/**
 * Validate a `--history` revision range: `<ref>`, `<ref>..<ref>` or
 * `<ref>...<ref>`, where a ref is a branch, tag or commit id made of
 * `[A-Za-z0-9._/-]` that does not start with `-`. Returns the range.
 */
export function parseHistoryRange(value: string): string {
  if (typeof value !== "string") {
    throw new HistoryOptionError("--history: the range must be a string");
  }
  if (value.length === 0) throw new HistoryOptionError("--history: the range is empty");
  if (value.length > MAX_RANGE_LENGTH) {
    throw new HistoryOptionError("--history: the range is too long");
  }
  const separator = rangeSeparator(value);
  const parts = separator ? value.split(separator) : [value];
  if (parts.length > 2) {
    throw new HistoryOptionError(
      `--history: refusing the range ${JSON.stringify(value)}: use <ref>, <ref>..<ref> or <ref>...<ref>`,
    );
  }
  for (const part of parts) checkRef(part, value);
  return value;
}

/** Refs named by a validated range. */
export function historyRangeRefs(range: string): string[] {
  const separator = rangeSeparator(range);
  return separator ? range.split(separator) : [range];
}

/**
 * The `history` scan option (`--history[=<range>]`, MCP `history`):
 * undefined or false - no history scan; true - every reachable commit; a
 * string - that range (validated). Returns `{ range: null }` for all commits.
 */
export function parseHistoryOption(value: unknown): { range: string | null } | undefined {
  if (value === undefined || value === null || value === false) return undefined;
  if (value === true) return { range: null };
  if (typeof value === "string") return { range: parseHistoryRange(value) };
  throw new HistoryOptionError("--history must be true, false or a revision range");
}

/** `CODE_AUDIT_HISTORY_MAX_COMMITS`, else the default. */
export function historyMaxCommits(env: NodeJS.ProcessEnv = process.env): {
  value: number;
  warning?: string;
} {
  const raw = env.CODE_AUDIT_HISTORY_MAX_COMMITS;
  if (raw === undefined || raw.trim() === "") return { value: DEFAULT_HISTORY_MAX_COMMITS };
  const trimmed = raw.trim();
  const parsed = /^\d{1,9}$/.test(trimmed) ? Number(trimmed) : Number.NaN;
  if (!Number.isInteger(parsed) || parsed < 1) {
    return {
      value: DEFAULT_HISTORY_MAX_COMMITS,
      warning: `CODE_AUDIT_HISTORY_MAX_COMMITS is not a positive integer; using ${DEFAULT_HISTORY_MAX_COMMITS}`,
    };
  }
  return { value: parsed };
}

// ---------------------------------------------------------------------------
// git

/** Transport protocols refused for every git process of the history scan. */
const REFUSED_PROTOCOLS = ["ext", "fd", "file", "ssh", "git", "http", "https"] as const;

/**
 * Configuration that keeps git from fetching anything: `protocol.allow=never`
 * and the same for each protocol by name, because a `protocol.<name>.allow`
 * of the audited repository's own configuration is more specific than
 * `protocol.allow` and would otherwise win.
 */
const NO_FETCH_CONFIG: ReadonlyArray<readonly [string, string]> = [
  ["protocol.allow", "never"],
  ...REFUSED_PROTOCOLS.map((name) => [`protocol.${name}.allow`, "never"] as const),
];

const NO_FETCH_ARGS: readonly string[] = NO_FETCH_CONFIG.flatMap(([key, value]) => [
  "-c",
  `${key}=${value}`,
]);

/**
 * Environment of every git process here: the git.ts hardening, no lazy
 * fetch of missing objects of a partial clone (an `ext::` promisor remote
 * would run a command), no replace objects.
 */
function historyGitEnv(pathEnv?: string): Record<string, string> {
  return {
    ...gitHardenedEnv(),
    GIT_NO_LAZY_FETCH: "1",
    GIT_NO_REPLACE_OBJECTS: "1",
    ...(pathEnv ? { PATH: pathEnv } : {}),
  };
}

/**
 * Hardening options for the git that Gitleaks runs in the copy, passed as
 * `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` (command-line
 * level: they win over the copy's own configuration).
 */
const GITLEAKS_GIT_CONFIG: ReadonlyArray<readonly [string, string]> = [
  ["core.fsmonitor", "false"],
  ["core.hooksPath", os.devNull],
  ["core.pager", "cat"],
  ["core.attributesFile", os.devNull],
  ["diff.external", ""],
  ["log.showSignature", "false"],
  // The shared git environment sets GIT_GRAFT_FILE; without this git prints
  // a deprecation hint that the error detection would read as a failure.
  ["advice.graftFileDeprecated", "false"],
  ...NO_FETCH_CONFIG,
];

/**
 * The `upload-pack` that serves the clone. git runs it for the source
 * repository, with the source's configuration and without the `-c` options
 * or `GIT_NO_LAZY_FETCH` / `GIT_NO_REPLACE_OBJECTS` of the clone (the local
 * transport clears them), so what it needs is part of the command: no lazy
 * fetch, no replace objects, no fsmonitor, no hooks, no transport, and no
 * hidden refs - `uploadpack.hideRefs` / `transfer.hideRefs` in the audited
 * repository could otherwise keep commits out of the scan. A later `!refs`
 * entry exposes every ref again. git runs this string through `sh`; it is a
 * constant.
 */
/**
 * `--no-lazy-fetch` exists since git 2.44; an older git rejects it ("unknown
 * option") and every history command fails. There, GIT_NO_LAZY_FETCH is
 * unknown too, and the protocol overrides (`NO_FETCH_CONFIG`) refuse every
 * transport a lazy fetch could use.
 */
let lazyFetchFlagSupported: boolean | undefined;
function noLazyFetchFlag(pathEnv?: string): string[] {
  if (lazyFetchFlagSupported === undefined) {
    lazyFetchFlagSupported = false;
    try {
      const out = execFileSync("git", ["--version"], {
        encoding: "utf8",
        timeout: 10_000,
        env: { ...gitHardenedEnv(), PATH: pathEnv ?? process.env.PATH ?? "" },
      });
      const match = /git version (\d+)\.(\d+)/.exec(out);
      if (match) {
        const major = Number(match[1]);
        const minor = Number(match[2]);
        lazyFetchFlagSupported = major > 2 || (major === 2 && minor >= 44);
      }
    } catch {
      lazyFetchFlagSupported = false;
    }
  }
  return lazyFetchFlagSupported ? ["--no-lazy-fetch"] : [];
}

function uploadPackCommand(pathEnv?: string): string {
  return [
  "git",
  ...noLazyFetchFlag(pathEnv),
  "--no-replace-objects",
  "-c core.fsmonitor=false",
  `-c core.hooksPath=${os.devNull}`,
  "-c uploadpack.hideRefs=!refs",
  "-c transfer.hideRefs=!refs",
  ...NO_FETCH_CONFIG.map(([key, value]) => `-c ${key}=${value}`),
  "upload-pack",
  ].join(" ");
}

const ALLOWED_GIT = new Set(["rev-parse", "clone", "rev-list", "cat-file", "for-each-ref", "update-ref"]);

interface GitRunOptions {
  pathEnv?: string;
  timeoutMs: number;
  maxOutputBytes?: number;
  cwd?: string;
  cleanup?: CleanupHandle;
}

function runHistoryGit(
  args: readonly string[],
  options: GitRunOptions,
  extraConfig: readonly string[] = [],
): Promise<RunToolResult> {
  // The subcommand follows `-C <dir>` when there is one.
  const command = args[0] === "-C" ? args[2] : args[0];
  if (!ALLOWED_GIT.has(command ?? "")) {
    throw new GitScopeError(`internal error: git ${String(command)} is not an allowed command`);
  }
  const lead = args[0] === "-C" ? args.slice(0, 2) : [];
  const rest = args[0] === "-C" ? args.slice(2) : args;
  return runTool(
    "git",
    [
      ...lead,
      ...noLazyFetchFlag(options.pathEnv),
      "--no-replace-objects",
      ...gitHardeningArgs(),
      ...NO_FETCH_ARGS,
      ...extraConfig,
      ...rest,
    ],
    {
      cwd: options.cwd,
      timeoutMs: Math.max(1, options.timeoutMs),
      maxOutputBytes: options.maxOutputBytes,
      env: historyGitEnv(options.pathEnv),
      onSpawn: options.cleanup?.track,
    },
  );
}

function gitFailure(result: RunToolResult, what: string): string {
  if (result.timedOut) return `${what} timed out`;
  const detail = result.stderr.trim().split("\n").filter(Boolean).slice(-1)[0] ?? "";
  return `${what} failed${detail ? `: ${detail.slice(0, 300)}` : ` (exit code ${result.exitCode})`}`;
}

export interface HistoryTarget {
  /** Top level of the repository (what is cloned). */
  topLevel: string;
  /** Position of the audit root in the repository (`""` or `dir/`). */
  prefix: string;
  /**
   * The range with every ref replaced by the commit id it names in the
   * audited repository; null for all refs. The copy is scanned with ids,
   * never with names.
   */
  resolvedRange: string | null;
  /** Commit ids of the range's refs. */
  commits: string[];
  /** The repository is shallow: commits before the boundary are missing. */
  shallow: boolean;
}

/** Why a shallow repository makes the history scan partial. */
export const SHALLOW_HISTORY_DETAIL =
  "the repository is a shallow clone: history before the shallow boundary was not scanned; fetch the full history (git fetch --unshallow, or fetch-depth: 0 in GitHub Actions) and scan again";

const COMMIT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/**
 * Locate the repository of `root` and resolve the refs of `range` to commit
 * ids. Runs only `git rev-parse` (no fetch, no replace objects). Throws
 * `GitScopeError` when `root` is not in a git work tree or a ref is unknown.
 */
export async function prepareHistoryTarget(
  root: string,
  range: string | null,
  options: { pathEnv?: string; timeoutMs?: number } = {},
): Promise<HistoryTarget> {
  const timeoutMs = options.timeoutMs ?? 30_000;
  const layout = await runHistoryGit(
    ["-C", root, "rev-parse", "--show-toplevel", "--show-prefix"],
    { pathEnv: options.pathEnv, timeoutMs },
  );
  if (layout.timedOut) throw new GitScopeError("--history: git rev-parse timed out");
  if (layout.exitCode !== 0) {
    if (/dubious ownership|safe\.directory/i.test(layout.stderr)) {
      throw new GitScopeError(
        `--history: git refuses ${root} (dubious ownership). code-audit runs git without the user and system configuration, so a safe.directory entry there does not apply; run the scan as the owner of the repository`,
      );
    }
    throw new GitScopeError(
      `--history requires a git work tree: ${root} is not in one (or git is unavailable)`,
    );
  }
  const [topLine, prefixLine] = layout.stdout.split("\n");
  const topLevel = (topLine ?? "").replace(/\r$/, "");
  const prefix = (prefixLine ?? "").replace(/\r$/, "");
  if (!topLevel || !path.isAbsolute(topLevel)) {
    throw new GitScopeError(`--history: git reported no top level for ${root}`);
  }
  // A shallow repository (a CI checkout with depth 1, or a `.git/shallow`
  // file written by hand) hides every commit before its boundary.
  const shallowCheck = await runHistoryGit(
    ["-C", root, "rev-parse", "--is-shallow-repository"],
    { pathEnv: options.pathEnv, timeoutMs },
  );
  if (shallowCheck.timedOut) throw new GitScopeError("--history: git rev-parse timed out");
  // Anything but a clear "false" counts as shallow (fail towards `partial`).
  const shallow = shallowCheck.exitCode !== 0 || shallowCheck.stdout.trim() !== "false";
  if (range === null) return { topLevel, prefix, resolvedRange: null, commits: [], shallow };
  const commits: string[] = [];
  for (const ref of historyRangeRefs(range)) {
    const verify = await runHistoryGit(
      ["-C", root, "rev-parse", "--verify", "--quiet", "--end-of-options", `${ref}^{commit}`],
      { pathEnv: options.pathEnv, timeoutMs },
    );
    if (verify.timedOut) throw new GitScopeError("--history: git rev-parse timed out");
    const id = verify.stdout.trim().toLowerCase();
    if (verify.exitCode !== 0 || !COMMIT_ID.test(id)) {
      throw new GitScopeError(`--history: unknown git ref: ${ref}`);
    }
    commits.push(id);
  }
  const separator = rangeSeparator(range);
  return {
    topLevel,
    prefix,
    resolvedRange: separator ? commits.join(separator) : (commits[0] as string),
    commits,
    shallow,
  };
}

// ---------------------------------------------------------------------------
// Gitleaks report

interface HistoryReportEntry {
  RuleID?: string;
  Description?: string;
  StartLine?: number;
  EndLine?: number;
  Match?: string;
  Secret?: string;
  File?: string;
  Commit?: string;
  Date?: string;
}

function reportEntries(document: unknown): HistoryReportEntry[] {
  if (Array.isArray(document)) {
    return document.filter(
      (entry): entry is HistoryReportEntry => Boolean(entry) && typeof entry === "object",
    );
  }
  return [];
}

/**
 * A repository path from the report, checked lexically (the file need not
 * exist any more): relative, no `.`/`..`/empty segment, no NUL.
 */
function safeRepoPath(file: string): string | undefined {
  if (!file || file.includes("\0") || file.startsWith("/") || /^[A-Za-z]:/.test(file)) {
    return undefined;
  }
  const segments = file.split("/");
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) {
    return undefined;
  }
  return file;
}

/** A date as an ISO-8601 string, or the empty string. */
function normalizedDate(value: unknown): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 64) return "";
  const time = Date.parse(value);
  return Number.isNaN(time) ? "" : new Date(time).toISOString();
}

/** The value Gitleaks reported, when the report carries it (not redacted). */
function secretOf(entry: HistoryReportEntry): string | undefined {
  const value = entry.Secret;
  if (typeof value !== "string" || value.length === 0 || value === "REDACTED") return undefined;
  return value;
}

/**
 * Evidence of a history result: the first line of what Gitleaks matched, with
 * every string literal masked and the secret masked wherever it (or one of
 * its lines) still appears.
 */
function historyEvidence(entry: HistoryReportEntry, file: string, secret: string | undefined): string {
  const match = typeof entry.Match === "string" ? entry.Match : "";
  if (!match) return "[redacted secret]";
  if (!secret) return redactSecret(match.split("\n")[0] ?? "");
  const firstLine = (match.split(/\r?\n/)[0] ?? "").trim();
  const clipped = firstLine.length > 400 ? `${firstLine.slice(0, 400)}...` : firstLine;
  const pieces = [secret, ...secret.split(/\r?\n/).map((line) => line.trim())].filter(
    (piece) => piece.length >= 4,
  );
  const masked = scrubValues(redactText(clipped, { file, maskAllStrings: true }), pieces);
  // Belt and braces: a secret of eight characters or more must not survive
  // in any form that still contains it whole.
  return pieces.some((piece) => piece.length >= 8 && masked.includes(piece))
    ? "[redacted secret]"
    : masked;
}

/** One history result; `identity` (the secret) is in memory only. */
interface ParsedResult {
  /** The tool that reported it. */
  engine: "gitleaks" | "trufflehog";
  rule: string;
  description: string;
  file: string;
  commit: string;
  date: string;
  startLine: number;
  endLine: number;
  evidence: string;
  identity?: string;
  placeholder: boolean;
  /** Position in the report, for a stable order. */
  index: number;
}

/** A secret of the history, with the earliest commit it was added in. */
export interface HistoryCandidate {
  /** The finding to report when the current scan did not report the secret. */
  finding: Finding;
  /**
   * `gitleaks-<rule>\0<file>\0<sha256 of the secret>`: in memory only, to
   * recognise the same secret among the current Gitleaks results. Undefined
   * when the report did not carry the value.
   */
  matchKey?: string;
  /**
   * `<file>\0<sha256 of the secret>`: in memory only, to recognise the same
   * secret among current results of any engine whose value is known.
   */
  valueKey?: string;
  history: { commit: string; date: string; occurrences: number };
  /** The file in the working tree still contains the value. */
  presentInWorkingTree: boolean;
  /** Lines (1-based) of the working-tree file where the value starts; at most 20. */
  workingLines: number[];
}

export interface HistoryScanResult {
  status: "ok" | "partial" | "failed";
  detail: string;
  range: string | null;
  /** Commits in the range (or reachable from any ref). */
  commits: number;
  /** Commits Gitleaks was asked to scan (`--max-count`). */
  maxCommits: number;
  /** Results in the Gitleaks report and the TruffleHog output (before deduplication). */
  results: number;
  candidates: HistoryCandidate[];
  warnings: string[];
  timedOut: boolean;
  /** What each tool of the history scan did (absent on early failures). */
  tools?: HistoryToolOutcome[];
}

/** One tool's part of the history scan. */
export interface HistoryToolOutcome {
  name: "gitleaks" | "trufflehog";
  status: "ok" | "partial" | "failed" | "skipped";
  detail: string;
  results: number;
}

/**
 * Fingerprint of a history finding: rule, file and the secret. The secret's
 * hash goes through scrypt (`HISTORY_FINGERPRINT_SCRYPT`) first, so that the
 * fingerprint (which is written to reports and baselines) cannot be used to
 * test guesses of a short password at the speed of SHA-256.
 */
export async function historyFingerprint(
  ruleId: string,
  file: string,
  secretSha256: string,
): Promise<string> {
  const stretched = await new Promise<string>((resolve, reject) => {
    scrypt(
      secretSha256,
      `code-audit-history-v2\0${ruleId}\0${file}`,
      32,
      { ...HISTORY_FINGERPRINT_SCRYPT },
      (error, key) => (error ? reject(error) : resolve(key.toString("hex"))),
    );
  });
  return createHash("sha256")
    .update(`${HISTORY_ENGINE}\n${ruleId}\n${file}\n${stretched}`)
    .digest("hex");
}

function shortCommit(commit: string): string {
  return commit.slice(0, 12);
}

/** Lines (1-based) where `value` starts in `content`; at most `limit`. */
function linesOf(content: string, value: string, limit = 20): number[] {
  const lines: number[] = [];
  let from = 0;
  let line = 1;
  let counted = 0;
  while (lines.length < limit) {
    const at = content.indexOf(value, from);
    if (at < 0) break;
    for (
      let index = content.indexOf("\n", counted);
      index >= 0 && index < at;
      index = content.indexOf("\n", index + 1)
    ) {
      line += 1;
      counted = index + 1;
    }
    lines.push(line);
    from = at + Math.max(1, value.length);
  }
  return lines;
}

/**
 * Turn a Gitleaks git-mode report (written without `--redact`) into
 * deduplicated candidates: one per (rule, file, secret), keeping the earliest
 * commit and counting the results folded into it. "Earliest" is the latest
 * position in `commitOrder` (commit ids newest first, as `git rev-list
 * --topo-order` prints them); commits not in it are compared by date, then by
 * position in the report. `readWorkingFile` returns the content of a file of
 * the working tree, or undefined. `deadline` (epoch ms) bounds the
 * fingerprint work; candidates not finished by then are dropped and
 * `truncated` is set. Exported for tests (recorded reports).
 */
export async function historyCandidatesFromReport(
  document: unknown,
  options: {
    prefix: string;
    version?: string;
    readWorkingFile: (file: string) => string | undefined;
    commitOrder?: readonly string[];
    maxResults?: number;
    deadline?: number;
    /**
     * Results of TruffleHog's git mode over the same copy (`parseTrufflehogOutput`
     * with source "git"); deduplicated with the Gitleaks results by value.
     */
    trufflehogRecords?: readonly TrufflehogRecord[];
    trufflehogVersion?: string;
  },
): Promise<{
  candidates: HistoryCandidate[];
  warnings: string[];
  results: number;
  truncated: boolean;
  outOfTime: boolean;
}> {
  const warnings = new Set<string>();
  const allEntries = reportEntries(document);
  const maxResults = options.maxResults ?? MAX_HISTORY_RESULTS;
  const truncated = allEntries.length > maxResults;
  const entries = truncated ? allEntries.slice(0, maxResults) : allEntries;
  if (truncated) {
    warnings.add(
      `history: ${allEntries.length} Gitleaks results, only the first ${maxResults} were processed`,
    );
  }
  const order = new Map<string, number>();
  (options.commitOrder ?? []).forEach((commit, index) => order.set(commit, index));

  const parsed: ParsedResult[] = [];
  let withoutValue = 0;
  entries.forEach((entry, index) => {
    const rule = typeof entry.RuleID === "string" && entry.RuleID ? entry.RuleID : "gitleaks-rule";
    const commit = typeof entry.Commit === "string" ? entry.Commit.toLowerCase() : "";
    if (!COMMIT_ID.test(commit)) {
      warnings.add("gitleaks history result without a valid commit id was dropped");
      return;
    }
    const repoPath = safeRepoPath(typeof entry.File === "string" ? entry.File : "");
    if (!repoPath) {
      warnings.add("gitleaks history result with an unusable file path was dropped");
      return;
    }
    // The audit root may be a directory inside the repository.
    if (options.prefix && !repoPath.startsWith(options.prefix)) return;
    const file = repoPath.slice(options.prefix.length);
    if (!file) return;
    const startLine =
      typeof entry.StartLine === "number" && entry.StartLine > 0 ? Math.trunc(entry.StartLine) : 1;
    const endLine =
      typeof entry.EndLine === "number" && entry.EndLine >= startLine
        ? Math.trunc(entry.EndLine)
        : startLine;
    const identity = secretOf(entry);
    if (identity === undefined) withoutValue += 1;
    parsed.push({
      engine: "gitleaks",
      rule,
      description:
        typeof entry.Description === "string" && entry.Description
          ? entry.Description.slice(0, 300)
          : "Gitleaks detected a credential",
      file,
      commit,
      date: normalizedDate(entry.Date),
      startLine,
      endLine,
      evidence: historyEvidence(entry, file, identity),
      ...(identity !== undefined ? { identity } : {}),
      placeholder: identity !== undefined && isGitleaksPlaceholder(rule, identity),
      index,
    });
  });
  if (withoutValue > 0) {
    warnings.add(
      `history: ${withoutValue} Gitleaks result(s) carried no value; they are not deduplicated`,
    );
  }
  const trufflehogRecords = options.trufflehogRecords ?? [];
  trufflehogRecords.forEach((record, position) => {
    const commit = (record.commit ?? "").toLowerCase();
    if (!COMMIT_ID.test(commit)) {
      warnings.add("trufflehog history result without a valid commit id was dropped");
      return;
    }
    const repoPath = safeRepoPath(record.file);
    if (!repoPath) {
      warnings.add("trufflehog history result with an unusable file path was dropped");
      return;
    }
    if (options.prefix && !repoPath.startsWith(options.prefix)) return;
    const file = repoPath.slice(options.prefix.length);
    if (!file) return;
    const startLine = record.line ?? 1;
    const span = record.secret ? (record.secret.match(/\n/g) ?? []).length : 0;
    const label = record.detector.replace(/[^A-Za-z0-9 ._-]+/g, "").trim().slice(0, 64) || "unknown detector";
    parsed.push({
      engine: "trufflehog",
      rule: trufflehogRuleSlug(record.detector),
      description: `TruffleHog detected a ${label} credential`,
      file,
      commit,
      date: normalizedDate(record.timestamp),
      startLine,
      endLine: startLine + span,
      // TruffleHog's output carries no masked context line: a fixed text.
      evidence: "[redacted secret]",
      ...(record.secret !== undefined ? { identity: record.secret } : {}),
      placeholder: record.secret !== undefined && isTrufflehogPlaceholder(record.secret),
      // After every Gitleaks result: positions only order results of one tool.
      index: entries.length + position,
    });
  });

  // Deduplicate by (rule, file, secret).
  interface Group {
    first: ParsedResult;
    occurrences: number;
    hash?: string;
    /** Earliest commit of any tool's result folded in (when not `first`'s). */
    earliest: ParsedResult;
    engines: Set<"gitleaks" | "trufflehog">;
  }
  const groups = new Map<string, Group>();
  // `<file>\0<hash>` -> the first group of that value (any rule, any tool).
  const byValue = new Map<string, Group>();
  // Between two tools: by commit order, then date (report positions of two
  // tools cannot be compared).
  const earlierCommit = (a: ParsedResult, b: ParsedResult): boolean => {
    const left = order.get(a.commit);
    const right = order.get(b.commit);
    if (left !== undefined && right !== undefined) return left > right;
    return Boolean(a.date && b.date && a.date < b.date);
  };
  const earlier = (a: ParsedResult, b: ParsedResult): boolean => {
    if (a.commit !== b.commit) {
      const left = order.get(a.commit);
      const right = order.get(b.commit);
      // Newest first: a higher position is an older commit.
      if (left !== undefined && right !== undefined) return left > right;
      if (a.date && b.date && a.date !== b.date) return a.date < b.date;
      // Gitleaks reports newest first: a later entry is older.
      return a.index > b.index;
    }
    return a.startLine < b.startLine;
  };
  const earlierAny = (a: ParsedResult, b: ParsedResult): boolean =>
    a.engine === b.engine ? earlier(a, b) : a.commit !== b.commit && earlierCommit(a, b);
  for (const result of parsed) {
    const hash = result.identity !== undefined ? secretHash(result.identity) : undefined;
    // A TruffleHog result joins any group of the same value in the same file
    // (a Gitleaks one first): the two tools name their rules differently.
    const sameValue =
      result.engine === "trufflehog" && hash ? byValue.get(`${result.file}\0${hash}`) : undefined;
    if (sameValue) {
      sameValue.occurrences += 1;
      sameValue.engines.add(result.engine);
      if (earlierAny(result, sameValue.earliest)) sameValue.earliest = result;
      continue;
    }
    const key = hash
      ? `${result.engine}\0${result.rule}\0${result.file}\0${hash}`
      : `${result.engine}\0${result.rule}\0${result.file}\0@${result.commit}:${result.startLine}`;
    const group = groups.get(key);
    if (!group) {
      const created: Group = {
        first: result,
        earliest: result,
        occurrences: 1,
        engines: new Set([result.engine]),
        ...(hash ? { hash } : {}),
      };
      groups.set(key, created);
      if (hash && !byValue.has(`${result.file}\0${hash}`)) byValue.set(`${result.file}\0${hash}`, created);
      continue;
    }
    group.occurrences += 1;
    if (earlier(result, group.first)) group.first = result;
    if (earlierAny(result, group.earliest)) group.earliest = result;
  }

  const workingCache = new Map<string, string | undefined>();
  const work: Array<() => Promise<HistoryCandidate>> = [];
  for (const group of groups.values()) {
    const first = group.first;
    const earliest = group.earliest;
    const fromTrufflehog = first.engine === "trufflehog";
    const ruleId = `${fromTrufflehog ? "trufflehog" : "gitleaks"}-${first.rule}`;
    const engine = fromTrufflehog ? TRUFFLEHOG_HISTORY_ENGINE : HISTORY_ENGINE;
    const toolName = fromTrufflehog ? "TruffleHog" : "Gitleaks";
    let workingLines: number[] = [];
    if (first.identity !== undefined) {
      if (!workingCache.has(first.file)) {
        if (workingCache.size >= 16) workingCache.clear();
        const content = options.readWorkingFile(first.file);
        workingCache.set(first.file, content?.replace(/\r\n/g, "\n"));
      }
      const content = workingCache.get(first.file);
      // Lines (1-based) where the value is in the working tree today.
      if (content !== undefined) workingLines = linesOf(content, first.identity);
    }
    const presentInWorkingTree = workingLines.length > 0;
    const occurrencesText = group.occurrences > 1 ? `, in ${group.occurrences} results` : "";
    const both = group.engines.size > 1;
    const finding = createFinding({
      ruleId,
      title: `${toolName} (git history): ${first.description}`,
      category: "secrets",
      severity: "high",
      confidence: fromTrufflehog ? "medium" : gitleaksRuleConfidence(first.rule),
      cwe: "CWE-798",
      owasp: "A07:2021",
      file: first.file,
      startLine: first.startLine,
      endLine: first.endLine,
      evidence: first.evidence,
      message: `A credential was found in the git history by ${both ? "Gitleaks and TruffleHog" : toolName} (added in commit ${shortCommit(earliest.commit)}${earliest.date ? ` on ${earliest.date.slice(0, 10)}` : ""}${occurrencesText}); the value is redacted in every output.`,
      remediation: HISTORY_REMEDIATION,
      references: ["CWE-798", "OWASP A07:2021"],
      provenance: {
        engine,
        rule: first.rule,
        ...((fromTrufflehog ? options.trufflehogVersion : options.version)
          ? { version: (fromTrufflehog ? options.trufflehogVersion : options.version) as string }
          : {}),
        ...(both ? { engines: [HISTORY_ENGINE, TRUFFLEHOG_HISTORY_ENGINE] } : {}),
      },
      history: {
        commit: earliest.commit,
        date: earliest.date,
        stillPresent: presentInWorkingTree,
        occurrences: group.occurrences,
      },
    });
    const hash = group.hash;
    const placeholder = first.placeholder;
    work.push(async () => {
      const fingerprint = hash
        ? await historyFingerprint(ruleId, first.file, hash)
        : createHash("sha256")
            .update(`${HISTORY_ENGINE}\n${ruleId}\n${first.file}\n${first.commit}\n${first.startLine}`)
            .digest("hex");
      const withFingerprint: Finding = { ...finding, fingerprint };
      return {
        finding: placeholder
          ? lowerConfidence(withFingerprint, ADJUSTMENT_PLACEHOLDER, "low")
          : withFingerprint,
        ...(hash ? { matchKey: `${ruleId}\0${first.file}\0${hash}`, valueKey: `${first.file}\0${hash}` } : {}),
        history: { commit: earliest.commit, date: earliest.date, occurrences: group.occurrences },
        presentInWorkingTree,
        workingLines,
      };
    });
  }

  // scrypt runs on the libuv thread pool: a few at a time, so other
  // asynchronous work of the process is not starved, and within the deadline.
  const candidates: HistoryCandidate[] = [];
  let outOfTime = false;
  const concurrency = 2;
  for (let start = 0; start < work.length; start += concurrency) {
    if (options.deadline !== undefined && Date.now() > options.deadline) {
      outOfTime = true;
      break;
    }
    const batch = await Promise.all(work.slice(start, start + concurrency).map((task) => task()));
    candidates.push(...batch);
  }
  if (outOfTime) {
    warnings.add(
      `history: the time limit was reached while fingerprinting; ${work.length - candidates.length} of ${work.length} secret(s) were not reported`,
    );
  }
  return {
    candidates,
    warnings: [...warnings],
    results: allEntries.length + trufflehogRecords.length,
    truncated,
    outOfTime,
  };
}

// ---------------------------------------------------------------------------
// The scan

export interface HistoryScanOptions {
  /** Canonical audit root. */
  root: string;
  target: HistoryTarget;
  /** Gitleaks; when absent only TruffleHog scans the history. */
  toolPath?: string;
  version?: string;
  /** TruffleHog, when installed and selected: scans the same copy. */
  trufflehog?: { toolPath: string; version?: string };
  range: string | null;
  untrusted: boolean;
  maxCommits?: number;
  timeoutMs?: number;
  pathEnv?: string;
}

/** A regular file inside the root (no symbolic link leaving it), else undefined. */
function controlFileInRoot(root: string, name: string): string | undefined {
  try {
    const resolved = resolveInside(root, name);
    return fs.statSync(resolved).isFile() ? resolved : undefined;
  } catch (error) {
    if (error instanceof PathJailError) return undefined;
    return undefined;
  }
}

/** A Gitleaks log line at error level (its git failed, for example). */
const GITLEAKS_ERROR_LINE = /(?:^|\s)(?:ERR|FTL)\s|level=(?:error|fatal)/m;

/** What one tool of the history scan produced (secrets in memory only). */
interface ToolPart {
  name: "gitleaks" | "trufflehog";
  status: "ok" | "partial" | "failed" | "skipped";
  detail: string;
  /** Gitleaks: the parsed report. */
  document?: unknown;
  /** TruffleHog: its results. */
  records: TrufflehogRecord[];
  results: number;
  partialReasons: string[];
  /**
   * Gaps of this tool alone that another tool of the scan covers (refs
   * TruffleHog's clone lacks, when Gitleaks scanned the copy).
   */
  coveredReasons?: string[];
  warnings: string[];
  timedOut: boolean;
}

function toolOutcome(part: ToolPart): HistoryToolOutcome {
  return {
    name: part.name,
    status: part.status,
    detail: part.detail || (part.status === "ok" ? `${part.results} result(s)` : part.status),
    results: part.results,
  };
}

/** `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` for a list. */
function gitConfigEnv(config: ReadonlyArray<readonly [string, string]>): Record<string, string> {
  const env: Record<string, string> = { GIT_CONFIG_COUNT: String(config.length) };
  config.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  return env;
}

interface CopyContext {
  tmp: string;
  mirror: string;
  maxCommits: number;
  timeoutMs: number;
  cleanup: CleanupHandle;
}

async function runGitleaksOnCopy(
  options: HistoryScanOptions,
  toolPath: string,
  context: CopyContext & {
    ignoreDir: string;
    reportPath: string;
    revs: string[];
    configEnv: Record<string, string>;
  },
): Promise<ToolPart> {
  const part: ToolPart = {
    name: "gitleaks",
    status: "ok",
    detail: "",
    records: [],
    results: 0,
    partialReasons: [],
    warnings: [],
    timedOut: false,
  };
  const { reportPath } = context;
  // Without --redact: the report stays in the private directory and is
  // deleted as soon as it has been read.
  const logOpts = ["--full-history", `--max-count=${context.maxCommits}`, ...context.revs].join(" ");
  const args = [
    "git",
    context.mirror,
    "--log-opts",
    logOpts,
    "--report-format",
    "json",
    "--report-path",
    reportPath,
    "--no-banner",
    "--no-color",
    "--exit-code",
    "0",
    // No .gitleaksignore of the working directory or the copy.
    "--gitleaks-ignore-path",
    context.ignoreDir,
  ];
  if (options.untrusted) {
    // Nothing of the audited repository may lower the result: no
    // `gitleaks:allow` comments, no configuration of its own (Gitleaks then
    // uses its default rules; the copy has no working tree to hold one).
    args.push("--ignore-gitleaks-allow");
  } else {
    // The project's own Gitleaks configuration applies to its history as
    // it does to the working tree.
    const config = controlFileInRoot(options.root, ".gitleaks.toml");
    if (config) args.push("--config", config);
    const ignore = controlFileInRoot(options.root, ".gitleaksignore");
    if (ignore) {
      const index = args.indexOf("--gitleaks-ignore-path");
      args[index + 1] = ignore;
    }
  }
  const run = await runTool(toolPath, args, {
    cwd: context.tmp,
    timeoutMs: context.timeoutMs,
    env: { ...historyGitEnv(options.pathEnv), ...context.configEnv },
    onSpawn: context.cleanup.track,
  });
  part.timedOut = run.timedOut;

  let reportRead = false;
  let reportTooLarge = false;
  try {
    if (fs.statSync(reportPath).size > MAX_REPORT_BYTES) {
      reportTooLarge = true;
      part.warnings.push(
        `gitleaks history report is larger than ${MAX_REPORT_BYTES / (1024 * 1024)} MB and was not read`,
      );
    } else {
      const text = fs.readFileSync(reportPath, "utf8");
      fs.rmSync(reportPath, { force: true });
      try {
        part.document = JSON.parse(text);
        reportRead = true;
      } catch {
        // The parser's message can quote the report, which holds secrets.
        part.warnings.push("gitleaks history report could not be parsed");
      }
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
      part.warnings.push("gitleaks history report could not be read");
    }
  } finally {
    fs.rmSync(reportPath, { force: true });
  }
  if (Array.isArray(part.document)) part.results = part.document.length;
  if (!run.timedOut && run.exitCode !== 0) {
    return { ...part, document: undefined, status: "failed", detail: `gitleaks exited with code ${run.exitCode}` };
  }
  // With `--exit-code 0` Gitleaks exits 0 also when its `git log` failed;
  // it says so on an error-level log line (never quoted: it could hold
  // anything git printed).
  if (!run.timedOut && GITLEAKS_ERROR_LINE.test(`${run.stdout}\n${run.stderr}`)) {
    return {
      ...part,
      document: undefined,
      status: "failed",
      detail: "gitleaks reported an error (its git log of the copy failed)",
    };
  }
  if (reportTooLarge) part.partialReasons.push("the Gitleaks report was too large to read");
  if (run.timedOut) {
    part.partialReasons.push(
      `timed out after ${Math.round((options.timeoutMs ?? DEFAULT_HISTORY_TIMEOUT_MS) / 1000)} s${reportRead ? "" : "; no results"}`,
    );
  }
  if (part.partialReasons.length > 0) {
    part.status = "partial";
    part.detail = part.partialReasons.join("; ");
  }
  return part;
}

/**
 * TruffleHog's range options for a resolved range (commit ids): every ref
 * for null, `--branch=<id>` for one commit, `--since-commit=<a> --branch=<b>`
 * for `a..b`. Undefined for a symmetric range (`a...b`), which TruffleHog
 * cannot express.
 */
export function trufflehogRangeArgs(resolvedRange: string | null): string[] | undefined {
  if (resolvedRange === null) return [];
  if (resolvedRange.includes("...")) return undefined;
  const at = resolvedRange.indexOf("..");
  if (at < 0) return [`--branch=${resolvedRange}`];
  const from = resolvedRange.slice(0, at);
  const to = resolvedRange.slice(at + 2);
  if (!to) return undefined;
  return [...(from ? [`--since-commit=${from}`] : []), `--branch=${to}`];
}

/** A TruffleHog log line at error level (its git failed, for example). */
const TRUFFLEHOG_ERROR_LINE = /(?:^|\t)(?:error|fatal|ERROR|FATAL)\t|"level"\s*:\s*"(?:error|fatal)"/m;

/**
 * The git configuration of TruffleHog's own git: the hardening of the
 * Gitleaks run, except that the file transport is allowed (TruffleHog clones
 * the local copy it is given before it reads it; that copy is ours).
 */
const TRUFFLEHOG_GIT_CONFIG: ReadonlyArray<readonly [string, string]> = [
  ...GITLEAKS_GIT_CONFIG.filter(([key]) => key !== "protocol.file.allow"),
  ["protocol.file.allow", "always"],
];

async function runTrufflehogOnCopy(
  options: HistoryScanOptions,
  toolPath: string,
  context: CopyContext & { otherRefKinds: string[] },
): Promise<ToolPart> {
  const part: ToolPart = {
    name: "trufflehog",
    status: "ok",
    detail: "",
    records: [],
    results: 0,
    partialReasons: [],
    warnings: [],
    timedOut: false,
  };
  const range = trufflehogRangeArgs(options.target.resolvedRange);
  if (range === undefined) {
    part.status = "skipped";
    part.detail = "TruffleHog cannot scan a symmetric range (<ref>...<ref>); only Gitleaks scanned it";
    part.warnings.push(`history: ${part.detail}`);
    return part;
  }
  let ignoreTagsOff = false;
  if (options.untrusted) {
    ignoreTagsOff = await trufflehogSupportsNoIgnoreTag(toolPath);
    if (!ignoreTagsOff) {
      part.partialReasons.push("TruffleHog honoured trufflehog:ignore comments (this version has no --no-ignore-tag)");
    }
  }
  // TruffleHog's own clone of the copy goes into a private directory inside
  // the scan's temporary directory (removed with it).
  const ownTmp = path.join(context.tmp, "trufflehog-tmp");
  fs.mkdirSync(ownTmp, { mode: 0o700 });
  const args = [
    "git",
    `file://${context.mirror}`,
    "--json",
    "--no-update",
    "--no-verification",
    ...range,
    `--max-depth=${context.maxCommits}`,
    ...(ignoreTagsOff ? ["--no-ignore-tag"] : []),
  ];
  const run = await runTool(toolPath, args, {
    cwd: context.tmp,
    timeoutMs: context.timeoutMs,
    maxOutputBytes: MAX_TRUFFLEHOG_OUTPUT_BYTES,
    env: { ...historyGitEnv(options.pathEnv), ...gitConfigEnv(TRUFFLEHOG_GIT_CONFIG), TMPDIR: ownTmp },
    onSpawn: context.cleanup.track,
  });
  part.timedOut = run.timedOut;
  if (!run.timedOut && run.exitCode !== 0) {
    return { ...part, status: "failed", detail: `trufflehog exited with code ${run.exitCode}` };
  }
  // Output stays in memory; neither stream is ever quoted.
  const parsed = parseTrufflehogOutput(run.stdout, "git");
  part.records = parsed.records;
  part.results = parsed.results;
  if (parsed.malformed > 0) {
    part.warnings.push(`history: ${parsed.malformed} TruffleHog output line(s) could not be read and were skipped`);
  }
  if (parsed.truncated) part.partialReasons.push(`only the first ${parsed.records.length} of ${parsed.results} TruffleHog results were read`);
  if (run.truncated) part.partialReasons.push("the TruffleHog output size limit was reached");
  if (context.otherRefKinds.length > 0) {
    const kinds = context.otherRefKinds.join(", ");
    (options.toolPath ? (part.coveredReasons ??= []) : part.partialReasons).push(
      `TruffleHog scanned branches and tags only; commits reachable only from ${kinds} were not scanned by it${options.toolPath ? " (Gitleaks scanned them)" : ""}`,
    );
    part.warnings.push(
      `history: the repository has refs other than branches and tags (${kinds}); TruffleHog does not scan commits reachable only from them${options.toolPath ? ", Gitleaks does" : "; install gitleaks for a complete history scan"}`,
    );
  }
  if (!run.timedOut && TRUFFLEHOG_ERROR_LINE.test(run.stderr)) {
    part.partialReasons.push("TruffleHog reported an error while scanning the copy; some commits may be missing");
  }
  if (run.timedOut) {
    part.partialReasons.push(
      `TruffleHog timed out after ${Math.round((options.timeoutMs ?? DEFAULT_HISTORY_TIMEOUT_MS) / 1000)} s`,
    );
  }
  const ownGaps = [...part.partialReasons, ...(part.coveredReasons ?? [])];
  if (ownGaps.length > 0) {
    part.status = "partial";
    part.detail = ownGaps.join("; ");
  }
  return part;
}

/**
 * Scan the git history of `options.target` with Gitleaks in an isolated
 * mirror clone. Never throws for a tool failure: the result says `failed` or
 * `partial` and why.
 */
export async function runGitleaksHistory(options: HistoryScanOptions): Promise<HistoryScanResult> {
  try {
    return await scanHistory(options);
  } catch (error) {
    return {
      status: "failed",
      detail: `history scan failed: ${error instanceof Error ? error.message : String(error)}`,
      range: options.range,
      commits: 0,
      maxCommits: options.maxCommits ?? DEFAULT_HISTORY_MAX_COMMITS,
      results: 0,
      candidates: [],
      warnings: [],
      timedOut: false,
    };
  }
}

async function scanHistory(options: HistoryScanOptions): Promise<HistoryScanResult> {
  const started = Date.now();
  const timeoutMs = options.timeoutMs ?? DEFAULT_HISTORY_TIMEOUT_MS;
  const deadline = started + timeoutMs;
  const remaining = (): number => Math.max(1, deadline - Date.now());
  const maxCommits = options.maxCommits ?? DEFAULT_HISTORY_MAX_COMMITS;
  const warnings: string[] = [];
  const base = {
    range: options.range,
    maxCommits,
    commits: 0,
    results: 0,
    candidates: [] as HistoryCandidate[],
    warnings,
    timedOut: false,
  };
  const failed = (detail: string, extra: Partial<HistoryScanResult> = {}): HistoryScanResult => ({
    ...base,
    ...extra,
    status: "failed",
    detail,
  });

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-history-"));
  const cleanup = registerCleanup([tmp]);
  try {
    fs.chmodSync(tmp, 0o700);
    const mirror = path.join(tmp, "repo.git");
    const ignoreDir = path.join(tmp, "ignore");
    fs.mkdirSync(ignoreDir, { mode: 0o700 });
    const reportPath = path.join(tmp, "report.json");
    const gitOptions = { pathEnv: options.pathEnv, cwd: tmp, cleanup };

    // 1. Isolated copy. Of the refused protocols, the file transport is
    // allowed again for this one clone: it is how `--no-local` reads a local
    // repository.
    const clone = await runHistoryGit(
      [
        "clone",
        "--mirror",
        "--no-local",
        "--no-hardlinks",
        "--quiet",
        "--template=",
        "--upload-pack",
        uploadPackCommand(options.pathEnv),
        "--",
        options.target.topLevel,
        mirror,
      ],
      { ...gitOptions, timeoutMs: remaining() },
      ["-c", "protocol.file.allow=always"],
    );
    if (clone.exitCode !== 0) {
      return {
        ...base,
        status: clone.timedOut ? "partial" : "failed",
        timedOut: clone.timedOut,
        detail: gitFailure(clone, "git clone of the repository"),
      };
    }

    // 2. No replace refs and no grafts in the copy: they could swap the
    // commit that added a secret for a clean one. (Every git here also runs
    // with GIT_NO_REPLACE_OBJECTS=1.)
    const replaceRefs = await runHistoryGit(
      ["-C", mirror, "for-each-ref", "--format=%(refname)", "refs/replace/"],
      { ...gitOptions, timeoutMs: remaining() },
    );
    if (replaceRefs.exitCode !== 0) return failed(gitFailure(replaceRefs, "git for-each-ref"));
    const replaced = replaceRefs.stdout.split("\n").filter((line) => line.startsWith("refs/replace/"));
    for (const ref of replaced) {
      const removed = await runHistoryGit(
        ["-C", mirror, "update-ref", "-d", "--end-of-options", ref],
        { ...gitOptions, timeoutMs: remaining() },
      );
      if (removed.exitCode !== 0) return failed(gitFailure(removed, "removing a replace ref"));
    }
    if (replaced.length > 0) {
      warnings.push(
        `history: the repository has ${replaced.length} replace ref(s); the history was scanned without them`,
      );
    }
    fs.rmSync(path.join(mirror, "info", "grafts"), { force: true });

    // TruffleHog scans its own clone of the copy, which carries branches and
    // tags only: commits reachable only from other refs (pull requests,
    // notes, stash, custom refs) are scanned by Gitleaks alone.
    let otherRefKinds: string[] = [];
    if (options.trufflehog) {
      const refs = await runHistoryGit(
        ["-C", mirror, "for-each-ref", "--format=%(refname)"],
        { ...gitOptions, timeoutMs: remaining(), maxOutputBytes: 16 * 1024 * 1024 },
      );
      const kinds = new Set<string>();
      for (const ref of refs.stdout.split("\n")) {
        if (!ref.startsWith("refs/") || ref.startsWith("refs/heads/") || ref.startsWith("refs/tags/")) continue;
        const parts = ref.split("/");
        kinds.add(parts.length > 2 ? `${parts[0]}/${parts[1]}/*` : ref);
        if (kinds.size >= 20) break;
      }
      if (refs.exitCode !== 0) kinds.add("(refs could not be listed)");
      otherRefKinds = [...kinds].sort();
    }

    // 3. The commits of the range must be in the copy: a pseudo-ref or a ref
    // outside refs/ resolves in the audited repository to a commit the clone
    // does not have.
    for (const commit of options.target.commits) {
      const present = await runHistoryGit(
        ["-C", mirror, "cat-file", "-e", `${commit}^{commit}`],
        { ...gitOptions, timeoutMs: remaining() },
      );
      if (present.exitCode !== 0) {
        return failed(
          `commit ${shortCommit(commit)} of the range is not reachable from any ref of the repository (a pseudo-ref such as ORIG_HEAD, or a ref outside refs/); name a branch, tag or commit on one`,
        );
      }
    }

    // 4. Commits of the range, and their order (newest first).
    const revs = options.target.resolvedRange === null ? ["--all"] : [options.target.resolvedRange];
    const count = await runHistoryGit(
      ["-C", mirror, "rev-list", "--count", "--full-history", ...revs],
      { ...gitOptions, timeoutMs: remaining() },
    );
    const commits = Number.parseInt(count.stdout.trim(), 10);
    if (count.exitCode !== 0 || !Number.isInteger(commits)) {
      return failed(gitFailure(count, "git rev-list"));
    }
    const listing = await runHistoryGit(
      [
        "-C",
        mirror,
        "rev-list",
        "--full-history",
        "--topo-order",
        `--max-count=${maxCommits}`,
        ...revs,
      ],
      { ...gitOptions, timeoutMs: remaining(), maxOutputBytes: (maxCommits + 1) * 66 },
    );
    if (listing.exitCode !== 0 && !listing.truncated) {
      return failed(gitFailure(listing, "git rev-list"), { commits });
    }
    const commitOrder = listing.stdout
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => COMMIT_ID.test(line));

    // 5. Gitleaks and TruffleHog on the copy, side by side. Each gets the
    // budget less a reserve for reading results and fingerprinting.
    const reserveMs = Math.min(10_000, Math.floor(timeoutMs / 10));
    const configEnv = gitConfigEnv(GITLEAKS_GIT_CONFIG);
    const [gitleaksPart, trufflehogPart] = await Promise.all([
      options.toolPath
        ? runGitleaksOnCopy(options, options.toolPath, {
            tmp,
            mirror,
            ignoreDir,
            reportPath,
            revs,
            maxCommits,
            configEnv,
            timeoutMs: Math.max(1, remaining() - reserveMs),
            cleanup,
          })
        : Promise.resolve(undefined),
      options.trufflehog
        ? runTrufflehogOnCopy(options, options.trufflehog.toolPath, {
            tmp,
            mirror,
            otherRefKinds,
            maxCommits,
            timeoutMs: Math.max(1, remaining() - reserveMs),
            cleanup,
          })
        : Promise.resolve(undefined),
    ]);
    const parts = [gitleaksPart, trufflehogPart].filter(
      (part): part is ToolPart => part !== undefined,
    );
    for (const part of parts) for (const warning of part.warnings) warnings.push(warning);
    const ran = parts.filter((part) => part.status !== "skipped");
    if (ran.length === 0) {
      return failed(parts.map((part) => part.detail).join("; ") || "no history scanner ran", {
        commits,
        tools: parts.map(toolOutcome),
      });
    }
    if (ran.length > 0 && ran.every((part) => part.status === "failed")) {
      return failed(ran.map((part) => part.detail).join("; "), {
        commits,
        tools: parts.map(toolOutcome),
      });
    }

    // 6. Deduplicate (in memory), within the same time budget.
    const parsed = await historyCandidatesFromReport(
      gitleaksPart && gitleaksPart.status !== "failed" ? gitleaksPart.document : [],
      {
        prefix: options.target.prefix,
        version: options.version,
        commitOrder,
        deadline,
        ...(trufflehogPart && trufflehogPart.status !== "failed"
          ? { trufflehogRecords: trufflehogPart.records }
          : {}),
        ...(options.trufflehog?.version ? { trufflehogVersion: options.trufflehog.version } : {}),
        readWorkingFile: (file) => {
          try {
            const resolved = resolveInside(options.root, file);
            const stat = fs.statSync(resolved);
            if (!stat.isFile() || stat.size > MAX_WORKING_FILE_BYTES) return undefined;
            return fs.readFileSync(resolved, "utf8");
          } catch {
            return undefined;
          }
        },
      },
    );
    for (const part of parts) {
      part.document = undefined;
      part.records = [];
    }
    for (const warning of parsed.warnings) warnings.push(warning);

    const partialReasons: string[] = [];
    // Shallow source, or a shallow copy (the boundary travels with the clone).
    if (options.target.shallow || fs.existsSync(path.join(mirror, "shallow"))) {
      partialReasons.push(SHALLOW_HISTORY_DETAIL);
    }
    if (commits > maxCommits) {
      partialReasons.push(
        `${commits} commits, only the ${maxCommits} most recent were scanned (CODE_AUDIT_HISTORY_MAX_COMMITS)`,
      );
    }
    if (parsed.truncated) {
      partialReasons.push(`only the first ${MAX_HISTORY_RESULTS} of ${parsed.results} results were processed`);
    }
    if (parsed.outOfTime) {
      partialReasons.push("the time limit was reached while fingerprinting; some secrets are not reported");
    }
    for (const part of parts) for (const reason of part.partialReasons) partialReasons.push(reason);
    // A gap of TruffleHog's that Gitleaks was to cover counts when Gitleaks failed.
    const gitleaksCovered = gitleaksPart !== undefined && gitleaksPart.status !== "failed";
    if (!gitleaksCovered) {
      for (const part of parts) for (const reason of part.coveredReasons ?? []) partialReasons.push(reason);
    }
    for (const part of parts) if (part.status === "failed") partialReasons.push(part.detail);
    const scanned = Math.min(commits, maxCommits);
    return {
      ...base,
      commits,
      results: parsed.results,
      candidates: parsed.candidates,
      timedOut: parts.some((part) => part.timedOut),
      status: partialReasons.length > 0 ? "partial" : "ok",
      detail:
        partialReasons.length > 0
          ? partialReasons.join("; ")
          : `${scanned} commit(s) scanned${parts.length > 1 ? " by Gitleaks and TruffleHog" : parts[0]?.name === "trufflehog" ? " by TruffleHog" : ""}, ${parsed.results} result(s), ${parsed.candidates.length} distinct secret(s)`,
      tools: parts.map(toolOutcome),
    };
  } finally {
    cleanup.release();
  }
}
