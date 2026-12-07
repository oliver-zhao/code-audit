/**
 * `code-audit upload`: the summary of one run for an external monitoring
 * service, and the request that carries it.
 *
 * This is the only path on which code-audit sends results of a scan to an
 * address the user names. Nothing here is called by `scan`.
 *
 * What is sent (`UploadPayload`, schemaVersion 1): the run's identity and
 * settings, counts taken from the same summary the reports print, and for
 * each active finding at or above the run's confidence threshold its
 * fingerprint, rule, category, severity, confidence, location and title,
 * plus the package fields of a dependency finding.
 *
 * What is never sent: evidence, message, remediation, references, hotspots,
 * verdict rationales, warnings, paths outside the audited tree, and a secret
 * value in any form, masked ones included. A title is sent only when it is a
 * rule's own text: the title of a secret finding comes from the detector's
 * table, and any title in which the redaction helper finds something to mask
 * is replaced by a fixed text.
 */
import { CONFIDENCE_ORDER, SEVERITY_ORDER, isActionable, type Confidence, type Finding, type Severity } from "./finding.js";
import { redactLine } from "./redact.js";
import {
  applyVerdictConfidence,
  countOptionsOf,
  countsTowardExitCode,
  headlineCategory,
  runPolicy,
  summarizeRun,
  type FindingSummary,
  type HeadlineCategory,
} from "./report.js";
import { builtinSecretTitle } from "./secrets.js";
import { TOOL_VERSION } from "./meta.js";

export const UPLOAD_SCHEMA_VERSION = 1;
/** Findings in one upload. */
export const UPLOAD_MAX_FINDINGS = 1000;
/** Largest request body, in bytes of its JSON text. */
export const UPLOAD_MAX_BYTES = 512 * 1024;
export const UPLOAD_TOKEN_ENV = "CODE_AUDIT_UPLOAD_TOKEN";

export type UploadIncomplete = "osv_offline" | "engine_failed" | "engine_timeout" | "deps_unresolved" | "shallow_history";
export type UploadEngineStatus = "ok" | "failed" | "timeout" | "disabled";

export interface UploadFinding {
  fingerprint: string;
  ruleId: string;
  category: HeadlineCategory;
  severity: Severity;
  confidence: Confidence;
  countsTowardExit: boolean;
  baselineState?: "new" | "existing";
  file: string;
  line: number;
  title: string;
  package?: string;
  ecosystem?: string;
  installedVersion?: string;
  fixedVersion?: string;
  advisoryId?: string;
  dependencyScope?: "runtime" | "dev" | "optional" | "unknown";
}

export interface UploadPayload {
  schemaVersion: 1;
  tool: { name: "code-audit"; version: string };
  run: {
    runId: string;
    finishedAt: string;
    commit?: string;
    branch?: string;
    mode: "full" | "diff";
    untrusted: boolean;
    offline: boolean;
    thresholds: { failOn: Severity; minConfidence: Confidence; newOnly: boolean };
    exitCode: 0 | 1;
    engines: Array<{ name: string; status: UploadEngineStatus }>;
    incomplete: UploadIncomplete[];
  };
  counts: {
    bySeverity: Record<Severity, number>;
    byCategory: Record<HeadlineCategory, number>;
    countingTowardExit: number;
    baseline?: { new: number; existing: number; fixed: number };
    suppressed: number;
    hotspots: number;
    lowConfidence: number;
  };
  truncated: boolean;
  findings: UploadFinding[];
}

/** What `buildUploadPayload` reads of a run (a `LoadedRun` with its verdicts applied). */
export interface UploadSource {
  runId: string;
  run: Record<string, unknown>;
  /** Findings with the run's verdicts applied (`effectiveFindings`). */
  findings: readonly Finding[];
  hotspots: readonly Finding[];
  coverage: Record<string, unknown>;
}

export interface UploadContext {
  commit?: string;
  branch?: string;
}

/** Control characters, and the characters that reorder or hide text. */
const UNSAFE_CHARACTERS = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;

/** A string without control characters, cut to `max` characters. */
export function uploadText(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  const clean = value.replace(UNSAFE_CHARACTERS, " ").replace(/ {2,}/g, " ").trim();
  return clean.length > max ? clean.slice(0, max) : clean;
}

const FIXED_TITLE = "Finding (title withheld: it is not a rule's fixed text)";

/** Engines whose title is the text of a rule or an advisory, not of a person or another tool. */
function ruleTitledEngine(engine: string): boolean {
  return !(engine === "agent" || engine.startsWith("import:"));
}

/**
 * The title that may leave the machine. For a secret finding: the
 * detector's own title for the built-in detectors, the rule title of the
 * other engines, a fixed text for anything a person or an imported file
 * wrote. For every finding: a fixed text when the title holds something the
 * redaction helper would mask.
 */
export function uploadTitle(finding: Finding): string {
  const engine = finding.provenance.engine;
  let title: string;
  if (finding.category === "secrets") {
    if (engine === "builtin-secrets") title = builtinSecretTitle(finding.ruleId) ?? "Credential detected";
    else title = ruleTitledEngine(engine) ? finding.title : "Credential detected";
  } else {
    title = finding.title;
  }
  title = uploadText(title, 300);
  if (title === "" || redactLine(title) !== title) return FIXED_TITLE;
  return title;
}

function record(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function engineStatus(status: unknown): UploadEngineStatus {
  // `partial` is an engine that ran and reported, with a note in the run.
  if (status === "ok" || status === "partial") return "ok";
  if (status === "failed" || status === "error") return "failed";
  if (status === "timeout") return "timeout";
  return "disabled";
}

const BUILTIN_ENGINE = /^(?:builtin|builtin-rules|builtin-secrets|osv|typosquat)$/;

function incompleteOf(source: UploadSource, engines: UploadPayload["run"]["engines"]): UploadIncomplete[] {
  const args = record(source.run.args);
  const sca = record(source.run.sca);
  const warnings = Array.isArray(source.run.warnings) ? source.run.warnings.filter((item): item is string => typeof item === "string") : [];
  const result: UploadIncomplete[] = [];
  if (args.offline === true || sca.degraded === true) result.push("osv_offline");
  const external = engines.filter((engine) => !BUILTIN_ENGINE.test(engine.name));
  if (external.some((engine) => engine.status === "failed")) result.push("engine_failed");
  if (external.some((engine) => engine.status === "timeout")) result.push("engine_timeout");
  const unresolved = Array.isArray(sca.unresolvedManifests) ? sca.unresolvedManifests.length : 0;
  const unchecked = Array.isArray(sca.unchecked) ? sca.unchecked.length : 0;
  if (unresolved + unchecked > 0) result.push("deps_unresolved");
  if (warnings.some((warning) => warning.includes("the repository is a shallow clone"))) result.push("shallow_history");
  return result;
}

function compareForUpload(a: UploadFinding, b: UploadFinding): number {
  return SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || (a.fingerprint < b.fingerprint ? -1 : a.fingerprint > b.fingerprint ? 1 : 0);
}

const DEPENDENCY_SCOPES = new Set(["runtime", "dev", "optional", "unknown"]);

function uploadFinding(finding: Finding, counts: boolean, baselineUsed: boolean): UploadFinding | undefined {
  if (!/^[0-9a-f]{64}$/.test(finding.fingerprint)) return undefined;
  const category = headlineCategory(finding);
  const result: UploadFinding = {
    fingerprint: finding.fingerprint,
    ruleId: uploadText(finding.ruleId, 128),
    category,
    severity: finding.severity,
    confidence: finding.confidence,
    countsTowardExit: counts,
    ...(baselineUsed ? { baselineState: finding.baselineState === "existing" ? ("existing" as const) : ("new" as const) } : {}),
    file: uploadText(finding.file, 500),
    line: Number.isInteger(finding.startLine) && finding.startLine > 0 ? finding.startLine : 1,
    title: uploadTitle(finding),
  };
  if (category === "dependencies") {
    const text = (value: unknown): string | undefined => {
      const clean = uploadText(value, 128);
      return clean === "" ? undefined : clean;
    };
    const pkg = text(finding.package);
    const ecosystem = text(finding.ecosystem);
    const installed = text(finding.installedVersion);
    const fixed = text(finding.fixedVersion);
    const advisory = text(finding.advisoryId);
    if (pkg) result.package = pkg;
    if (ecosystem) result.ecosystem = ecosystem;
    if (installed) result.installedVersion = installed;
    if (fixed) result.fixedVersion = fixed;
    if (advisory) result.advisoryId = advisory;
    result.dependencyScope = DEPENDENCY_SCOPES.has(finding.dependencyScope ?? "") ? (finding.dependencyScope as UploadFinding["dependencyScope"]) : "unknown";
  }
  return result;
}

/**
 * The payload of a run. The counts are those of `summarizeRun`, the same
 * computation as `run.summary` in findings.json and the report cover; the
 * list holds the findings behind the headline number, most severe first.
 */
export function buildUploadPayload(source: UploadSource, context: UploadContext = {}): { payload: UploadPayload; summary: FindingSummary } {
  const run = source.run;
  const args = record(run.args);
  const policy = runPolicy(run);
  const countOptions = countOptionsOf(policy);
  const summary = summarizeRun(run, source.findings, source.hotspots);
  const engines: UploadPayload["run"]["engines"] = (Array.isArray(source.coverage.engines) ? source.coverage.engines : [])
    .map((engine) => record(engine))
    .filter((engine) => typeof engine.name === "string" && engine.name !== "")
    .slice(0, 50)
    .map((engine) => ({
      name: uploadText(engine.name, 128),
      status: engine.enabled === false ? ("disabled" as const) : engineStatus(engine.status),
    }));
  // The findings of the headline: active, not a license record, at or above
  // the confidence threshold (with a confirmed or likely verdict applied).
  const listed: UploadFinding[] = [];
  for (const raw of source.findings) {
    if (raw.category === "license" || raw.kind === "hotspot" || !isActionable(raw)) continue;
    const finding = applyVerdictConfidence(raw);
    if (CONFIDENCE_ORDER[finding.confidence] < CONFIDENCE_ORDER[policy.minConfidence]) continue;
    const entry = uploadFinding(finding, countsTowardExitCode(raw, countOptions), policy.baselineUsed);
    if (entry) listed.push(entry);
  }
  listed.sort(compareForUpload);
  const baseline = record(run.baseline);
  const number = (value: unknown): number => (typeof value === "number" && Number.isFinite(value) && value >= 0 ? Math.floor(value) : 0);
  const commit = uploadText(context.commit, 128);
  const branch = uploadText(context.branch, 128);
  const payload: UploadPayload = {
    schemaVersion: UPLOAD_SCHEMA_VERSION,
    tool: { name: "code-audit", version: uploadText(record(run.tool).version, 128) || TOOL_VERSION },
    run: {
      runId: uploadText(source.runId, 128),
      finishedAt: uploadText(run.finishedAt, 128),
      ...(commit ? { commit } : {}),
      ...(branch ? { branch } : {}),
      mode: typeof record(run.scope).since === "string" && record(run.scope).since !== "" ? "diff" : "full",
      untrusted: args.untrusted === true,
      offline: args.offline === true,
      thresholds: { failOn: policy.failOn, minConfidence: policy.minConfidence, newOnly: countOptions.newOnly },
      exitCode: summary.exitCode.code,
      engines,
      incomplete: [],
    },
    counts: {
      bySeverity: { ...summary.headline.bySeverity },
      byCategory: { ...summary.headline.byCategory },
      countingTowardExit: summary.exitCode.counting,
      ...(policy.baselineUsed
        ? { baseline: { new: number(baseline.new), existing: number(baseline.existing), fixed: number(baseline.fixed) } }
        : {}),
      suppressed: summary.suppressed.total,
      hotspots: summary.hotspots,
      lowConfidence: summary.lowConfidence.total,
    },
    truncated: listed.length > UPLOAD_MAX_FINDINGS,
    findings: listed.slice(0, UPLOAD_MAX_FINDINGS),
  };
  payload.run.incomplete = incompleteOf(source, engines);
  // The body has a size limit as well: findings are dropped from the end
  // (the least severe) until it fits. The counts stay whole.
  let size = Buffer.byteLength(JSON.stringify(payload), "utf8");
  while (size > UPLOAD_MAX_BYTES && payload.findings.length > 0) {
    const over = size - UPLOAD_MAX_BYTES;
    const average = Math.max(1, Math.floor(size / (payload.findings.length + 4)));
    payload.findings.length = Math.max(0, payload.findings.length - Math.max(1, Math.ceil(over / average)));
    payload.truncated = true;
    size = Buffer.byteLength(JSON.stringify(payload), "utf8");
  }
  return { payload, summary };
}

/** Thrown for what the user has to fix before anything is sent (exit code 2). */
export class UploadUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UploadUsageError";
  }
}

/**
 * The destination: https, or http to this machine for tests. No credentials
 * in the URL (the token goes in a header and is never printed).
 */
export function parseUploadUrl(value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new UploadUsageError("--to must be an absolute https URL");
  }
  if (url.username !== "" || url.password !== "") throw new UploadUsageError("--to must not hold credentials; the token is read from CODE_AUDIT_UPLOAD_TOKEN");
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
    throw new UploadUsageError("--to must be an https URL (http is accepted for localhost and 127.0.0.1 only)");
  }
  return url;
}

/** The token from the environment; never from the command line. */
export function uploadToken(env: NodeJS.ProcessEnv): string {
  const token = (env[UPLOAD_TOKEN_ENV] ?? "").trim();
  if (token === "") throw new UploadUsageError(`${UPLOAD_TOKEN_ENV} is not set: the upload token is read from this environment variable only`);
  // A header value: printable ASCII without blanks.
  if (!/^[\x21-\x7e]{1,4096}$/.test(token)) throw new UploadUsageError(`${UPLOAD_TOKEN_ENV} holds characters that cannot be sent in a header`);
  return token;
}

/** Commit and branch: the arguments, else what the CI system says. git is not run. */
export function uploadContext(options: { commit?: string; branch?: string }, env: NodeJS.ProcessEnv): UploadContext {
  const commit = uploadText(options.commit ?? env.GITHUB_SHA ?? env.CI_COMMIT_SHA, 128);
  const branch = uploadText(options.branch ?? env.GITHUB_REF_NAME ?? env.CI_COMMIT_BRANCH, 128);
  return { ...(commit ? { commit } : {}), ...(branch ? { branch } : {}) };
}

export type UploadOutcome =
  | { kind: "stored"; status: number }
  /** 202: received and not stored (for example a branch that is not watched). */
  | { kind: "accepted"; status: 202; reason: string }
  | { kind: "unsupported-schema"; status: 400; reason: string }
  | { kind: "rejected"; status: number; reason: string }
  | { kind: "failed"; reason: string; attempts: number };

export interface SendUploadOptions {
  url: URL;
  token: string;
  /** Per attempt. Default 30 s. */
  timeoutMs?: number;
  /** Retries after a network error, a timeout or a 5xx answer. Default 2. */
  retries?: number;
  /** Delay before retry n (1-based), in ms. Default 1 s, 3 s. */
  backoffMs?: (retry: number) => number;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
}

async function responseReason(response: Response): Promise<string> {
  // The answer of a service the user chose: read little, print it clean.
  try {
    const text = (await response.text()).slice(0, 8192);
    try {
      const parsed = JSON.parse(text) as unknown;
      const reason = record(parsed).reason;
      if (typeof reason === "string") return uploadText(reason, 300);
    } catch {
      // not JSON
    }
    return "";
  } catch {
    return "";
  }
}

/**
 * POST the payload. Never throws: the outcome says what happened. A 4xx
 * answer is final; a network error, a timeout and a 5xx answer are tried
 * again. Redirects are not followed, so the token goes to the host that was
 * named and to no other.
 */
export async function sendUpload(payload: UploadPayload, options: SendUploadOptions): Promise<UploadOutcome> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const retries = Math.max(0, options.retries ?? 2);
  const backoff = options.backoffMs ?? ((retry: number) => (retry === 1 ? 1000 : 3000));
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const body = JSON.stringify(payload);
  let last = "";
  for (let attempt = 1; attempt <= retries + 1; attempt += 1) {
    if (attempt > 1) await sleep(backoff(attempt - 1));
    let response: Response;
    try {
      response = await fetchImpl(options.url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
          authorization: `Bearer ${options.token}`,
          "user-agent": `code-audit/${payload.tool.version}`,
        },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(options.timeoutMs ?? 30_000),
      });
    } catch (error) {
      const name = error instanceof Error ? error.name : "";
      // Never the message of the error as it is: it can quote the request.
      last = name === "TimeoutError" || name === "AbortError" ? "the request timed out" : "the request could not be sent (network error)";
      continue;
    }
    if (response.status >= 500) {
      last = `the service answered HTTP ${response.status}`;
      await response.body?.cancel().catch(() => undefined);
      continue;
    }
    const reason = await responseReason(response);
    if (response.status === 202) return { kind: "accepted", status: 202, reason };
    if (response.status >= 200 && response.status < 300) return { kind: "stored", status: response.status };
    if (response.status === 400 && reason === "unsupported_schema") return { kind: "unsupported-schema", status: 400, reason };
    return { kind: "rejected", status: response.status, reason };
  }
  return { kind: "failed", reason: last, attempts: retries + 1 };
}
