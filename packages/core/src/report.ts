import type { DependencySummary } from "./dependencies.js";
import {
  CONFIDENCES,
  CONFIDENCE_ORDER,
  SEVERITIES,
  SEVERITY_ORDER,
  confidenceAtLeast,
  identicalResultKey,
  isActionable,
  isFloatingResolved,
  suppressionOverridden,
  severityAtLeast,
  type Confidence,
  type Finding,
  type Severity,
} from "./finding.js";
import type { CoverageReport } from "./coverage.js";
import type { BaselineEntry } from "./baseline.js";
import { localizeRule, type LoadedRule } from "./rules.js";
import {
  uncheckedDependenciesText,
  uncheckedDependenciesWarning,
  type UncheckedDependencies,
  compareVersions,
  MALICIOUS_TITLE_PREFIX,
  normalizePackageName,
  versionComparator,
} from "./sca.js";
import { classifyUpgrade, type UpgradeSize } from "./upgradeSize.js";
import { countPathContexts } from "./pathContext.js";
import { redactText } from "./redact.js";
import {
  HISTORY_ENGINE,
  isHistoryEngine,
  HISTORY_MESSAGE_ZH,
  TRUFFLEHOG_HISTORY_MESSAGE_ZH,
  HISTORY_REMEDIATION_ZH,
  HISTORY_ROTATE_NOTE,
  HISTORY_ROTATE_NOTE_ZH,
} from "./external/gitleaksHistory.js";

export type ReportLang = "zh" | "en";

/**
 * What the report says about the entry inventory of a run (see `surface.ts`
 * and `surfaceLedger.ts`). Display only: it feeds no count and no exit code.
 */
export interface EntryCoverageReport {
  entries: number;
  complete: number;
  partial: number;
  unexamined: number;
  selfReported: number;
  followUp: number;
  addedByReviewer: number;
  /** Entries nobody recorded anything about, those without an access hint first. */
  unexaminedSample: Array<{ id: string; text: string; file: string; line: number }>;
  /** Entries with a self-reported conclusion. */
  selfReportedSample: Array<{ id: string; text: string; file: string; line: number }>;
  /** Languages with source files and no recognised entry. */
  unrecognised: string[];
  /** Languages with source files and no entry rules at all. */
  unsupportedLanguages?: string[];
  /** Why the inventory is incomplete, when a bound was reached. */
  truncated?: string;
  /** Areas of the project-level entry without a conclusion. */
  projectOpen: string[];
  /** The inventory file of the run is there and cannot be used. */
  unusable?: boolean;
}

export interface ReportContext {
  /** The entry inventory and its review, when the run has one worth a line. */
  entryCoverage?: EntryCoverageReport;
  /** `--fail-on-license` of the run. */
  failOnLicense?: boolean;
  /** run.json `dependencies` (dependencies and licenses), when the scan built it. */
  dependencies?: DependencySummary;
  runId: string;
  target: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  toolVersion: string;
  nodeVersion: string;
  profile: string;
  offline: boolean;
  lang: ReportLang;
  rules: LoadedRule[];
  findings: Finding[];
  hotspots?: Finding[];
  coverage: CoverageReport;
  warnings: string[];
  /**
   * Dependency files with entries that were not checked (`run.sca.unchecked`,
   * counts from the parsers). Undefined for a run written before 0.8.0: the
   * summary then reads the requirements warning of that version.
   */
  uncheckedDependencies?: UncheckedDependencies[];
  reviewStats?: {
    reviewed: number;
    unreviewed: number;
    total: number;
    falsePositive: number;
  };
  /** Distinct host-agent reviewer labels recorded on verdicts or findings. */
  reviewers?: string[];
  /** True when verdicts or agent-added findings exist for this run. */
  agentReviewed?: boolean;
  /** Present when a baseline was used for this run. */
  baseline?: {
    path: string;
    entries: number;
    new: number;
    existing: number;
    fixed: number;
  };
  /** Baseline entries that are no longer present in this run. */
  baselineFixed?: BaselineEntry[];
  /** Present when --since limited the report to changed files. */
  scope?: { since: string; changedFiles: number };
  /** `--min-confidence` of the run; the headline counts findings at or above it. Defaults to medium. */
  minConfidence?: Confidence;
  /** `--fail-on` of the run. Defaults to high. */
  failOn?: Severity;
  /** `--fail-on-existing`: baseline entries count toward the exit code again. */
  failOnExisting?: boolean;
  /** `run.pathContext` counts recorded by the scan, when available. */
  pathContext?: Record<string, number>;
  /** `run.repositoryControls`: run-level facts behind the cover warnings. */
  repositoryControls?: Partial<RepositoryControls>;
}

const EN = {
  title: "Source Code Security Audit Report",
  unverified: "Candidate results, not reviewed (unverified)",
  disclaimer: "Deterministic scan produced candidates; review before acting.",
  summary: "Executive Summary",
  findingsSection: "Findings: code, secrets and configuration",
  dependencies: "Dependency Vulnerabilities",
  lowConfidence: "Low-confidence candidates",
  hotspots: "Review hotspots",
  suppressed: "Suppressed findings",
  fixedSinceBaseline: "Fixed since baseline",
  coverage: "Coverage and Limitations",
  appendix: "Appendix: Rules triggered in this run",
  target: "Target",
  runId: "Run ID",
  date: "Date",
  range: "Range",
  tools: "Tool version",
  model: "Model",
  modelNone: "No LLM invoked (deterministic engines)",
  modelReviewed: "Reviewed by host agent",
  reviewer: "Reviewer",
  scanProfile: "Profile",
  offline: "Offline",
  yes: "yes",
  no: "no",
  scopeNote: "Scope",
  historyScan: "Git history",
  historyIncomplete:
    "the git history scan is {status} ({detail}); secrets in the history may be missing from this report",
  historyScanLine: "{status} ({range}): {detail}",
  historyAllRefs: "all refs",
  historyFinding:
    "**Git history**: added in commit `{commit}`{date} · {occurrences} · still in the working tree: {present}. Rotate the credential: deleting the file or rewriting the history is not enough.",
  historyOn: " on {date}",
  secretVerified:
    "**Secret verification**: verified live by TruffleHog (the provider accepted the credential). Revoke it now.",
  secretUnverified:
    "**Secret verification**: checked by TruffleHog, not confirmed live (it may still be valid elsewhere).",
  historyOccurrencesOne: "1 result",
  historyOccurrences: "{n} results",
  scopeChanged: "files changed since {ref} ({n} files)",
  scopeChangedOne: "files changed since {ref} (1 file)",
  baselineSummary: "Baseline",
  baselineCounts: "New: {new} · Existing: {existing} · Fixed: {fixed}",
  reviewed: "reviewed",
  unreviewed: "unreviewed",
  reviewNote: "Review progress",
  falsePositiveExcluded: "false positive(s) excluded",
  reviewSuppressedApart: "{n} suppressed, not in these numbers",
  // Findings a reviewer dismissed; see `dismissedWarning`.
  dismissedSection: "Dismissed by review",
  dismissedNote:
    "Every finding and hotspot that a reviewer (a host agent or a person) marked false positive in this run. They are excluded from the numbers above and from the exit code. A reviewing agent reads the audited repository and can be misled by it: check each dismissal, starting with the highest severity.",
  dismissedNone: "No finding was marked false positive.",
  dismissedReviewer: "Reviewer",
  dismissedRationale: "Rationale",
  dismissedEvidence: "evidence",
  evidenceFoundAt: "found at {place}",
  evidenceReportedLine: "only the reported line",
  evidenceMissing: "NOT FOUND in the cited files",
  evidenceInsufficient: "no code quoted",
  evidenceUnchecked: "not checked",
  dismissedKind: "Kind",
  dismissedKindFinding: "finding",
  dismissedKindHotspot: "hotspot",
  dismissedUnnamed: "unnamed reviewer",
  dismissedNoVerdict: "no verdict record",
  dismissedMore: "… and {n} more; all of them are in findings.json (status false_positive) and verdicts.json.",
  fixSection: "Fix verification",
  fixNote:
    "The newest `code-audit verify-fix` result of each finding: the engine that reported it ran again on the working tree. still_vulnerable: it still reports it (also moved or new code, the same secret value, an affected dependency); not_detected: the scanner no longer finds it - this is NOT proof of a fix: whoever changed the code must read the change and state what it changed, and nobody should call the finding fixed on the strength of this check alone; inconclusive: neither could be shown (the reason says why). A residue warning means the API the rule is about is still near the original lines. Suppression comments, ignore entries and removed files never count. Verdicts and counts are not changed by this check.",
  fixResult: "Result",
  fixReason: "Reason",
  fixChecked: "Checked",
  fixDetail: "Detail",
  fixResidue: "residue",
  fixNotKept: "{n} older check(s) not kept",
  fixStale: "stale: the file changed since this check",
  fixMore: "… and {n} more; every check is in verdicts.json (fixes).",
  // Review ledger; see `triageCoverage`.
  reviewIncomplete:
    "Review incomplete: {findings} of {findingsTotal} finding(s) and {hotspots} of {hotspotsTotal} hotspot(s) have no verdict (see “Review coverage”). Do not describe this run as free of issues.",
  entryHeading: "Entry coverage",
  entryCounts:
    "Entry points (routes, mounts, MCP tools): {entries} · fully examined {complete} · partly {partial} · not examined {unexamined}",
  entrySelfReported: "self-reported (the code was not fetched through the tool): {n}",
  entryFollowUp: "with an open follow-up: {n}",
  entryAdded: "added by a reviewer: {n}",
  entryUnexamined: "Not examined at all",
  entrySelfReportedList: "Self-reported",
  entryNone:
    "No entry point was recognised in {languages}. Not recognised is not none: the frameworks in use may not be supported.",
  entryUnusable:
    "The entry inventory of this run (surface.json) cannot be read, so which entry points were examined is not known. Nothing here says they were.",
  entryNoneListed: "No entry point is listed.",
  entryUnrecognised: "not recognised (source files, no entry) in: {languages}",
  entryUnsupported: "no entry rules for: {languages} (entries there are not listed)",
  entryTruncated: "the inventory is incomplete: {reason}",
  entryProjectOpen: "project-level checks without a conclusion: {areas}",
  entryRule:
    "An entry or check area without a recorded conclusion is unexamined, not free of problems. This section changes no count and no exit code.",
  entryMore: "… {n} more (`code-audit surface <run> --state {state}`)",
  triageHeading: "Review coverage",
  triageLine: "{kind}: {total} · with a verdict {reviewed} · not reviewed {unreviewed}",
  triageByRule: "not reviewed, by rule",
  triageFindings: "Findings",
  triageHotspots: "Hotspots",
  triageOpen: "open after review (needs_review or proof_gap): {open} · independently reviewed: {independent}",
  triageMoreRules: "+{n} more rule(s)",
  proofGapsHeading: "Open proof gaps",
  proofGapsNote: "neither proved nor refuted; open, counted like needs_review",
  proofGapNotStated: "not stated",
  noneUnreviewed:
    "Nothing to list in this section. This is not a clean result: {n} finding(s) or hotspot(s) have no verdict yet (see “Review coverage”).",
  independentlyReviewed: "independently reviewed",
  noneDependencies: "No vulnerable dependency was found.",
  moreSeeJson: "… {n} more (see findings.json)",
  disputesHeading: "Disputed verdicts",
  disputeOpen: "disputed",
  disputeResolved: "was disputed",
  disputeSaid: "said",
  disputeDecision: "decision",
  decidedByPerson: "decided by a person ({label})",
  independentBy: "by {label}",
  humanOverride:
    "{n} dispute(s) between reviewers were settled by a person's decision recorded with the CLI (--role human): {ids}. The dissent is listed under \u201cReview coverage\u201d; check each one.",
  traceLabel: "Trace",
  controlLabel: "Control",
  missingLabel: "Missing",
  severityOverrideLabel: "Reviewer severity",
  warnDismissed:
    "{n} finding(s) at severity ≥ {failOn} were marked false positive by {reviewers} and do not count toward the exit code; review the section \"Dismissed by review\".",
  warnDismissedMore: "and {n} more",
  // Counting model.
  verdictFail: "{n} findings count toward the exit code",
  verdictFailOne: "1 finding counts toward the exit code",
  verdictPass: "No finding counts toward the exit code",
  verdictThresholds: "severity ≥ {failOn}, confidence ≥ {minConfidence}",
  verdictThresholdsNewOnly:
    "severity ≥ {failOn}, confidence ≥ {minConfidence}, new since the baseline only",
  verdictLine: "**{head}** ({thresholds}); a scan with these thresholds exits {code}.",
  // After a review the numbers include the verdicts of this run, which a new
  // scan does not have: the line must not promise that scan's exit code.
  verdictLineReviewed:
    "**{head}** ({thresholds}); this is the result of this reviewed run (exit code {code}), not of a new scan. Verdicts are stored with this run only: a new scan starts without them and reports these findings again. To carry them forward, write a baseline from this run (`code-audit baseline <run>`; findings marked false positive are recorded as existing) or add entries to `.code-audit-ignore`.",
  headlineHeading: "Findings at confidence ≥ {minConfidence}",
  headlineNote:
    "Counted: active findings (not suppressed, not marked false positive) at confidence ≥ {minConfidence}. Low-confidence candidates and review hotspots are listed separately and are not part of these numbers.",
  category: "Category",
  catCode: "Code",
  catSecrets: "Secrets",
  catConfig: "Configuration / IaC",
  catDependencies: "Dependencies (advisories)",
  catDependency: "Dependency",
  total: "Total",
  depLine:
    "Dependency advisories: {advisories} · vulnerable packages (distinct package@version): {packages}",
  depScopes:
    "by scope, advisories / packages: runtime {ra} / {rp} · dev/optional {da} / {dp} · unknown scope {ua} / {up}",
  lowLine:
    "Low-confidence candidates (confidence below {minConfidence}, not counted above): {n}",
  lowBreakdown:
    "code {code} · secrets {secrets} · configuration/IaC {config} · dependency advisories {advisories}",
  lowPackages: "(vulnerable packages: {packages})",
  hotspotLine: "Review hotspots (dangerous API uses and look-alike dependency names, not counted above): {n}",
  uncheckedDependenciesLine:
    "Dependencies not checked for known vulnerabilities, in {n} file(s): no advisory listed here says anything about them",
  offlineDependenciesLine:
    "Offline run: the built-in engine checked no dependency for known vulnerabilities ({n} dependency file(s) found)",
  unruledSourceLine:
    "Source files in languages without rules (read for secrets only, their code was not analysed): {n}",
  identicalFile: "identical file",
  identicalFilesLine:
    "{n} of the results are in {files} files that have a byte-identical copy in the scan: each is counted per file and listed once, with every path",
  moreItems: "+{n} more",
  loweredLine: "Confidence lowered by the scan on {n} active findings",
  loweredLineOne: "Confidence lowered by the scan on 1 active finding",
  loweredReasons:
    "path context {path} · placeholder value {placeholder} · dev dependency {dev}",
  loweredOptional: "optional dependency {n}",
  loweredOther: "other {n}",
  devSetAside:
    "Dev/optional dependency advisories set aside: {advisories} (vulnerable packages: {packages}) — their confidence was lowered below {minConfidence}, so they are not counted above and do not affect the exit code; they are listed with full data under “{heading}”. Use `--include-dev` to count them at full weight.",
  topMore: "{n} more critical/high findings are listed in the sections below.",
  topMoreOne: "1 more critical/high finding is listed in the sections below.",
  loweredOut:
    "{n} of them dropped below the threshold: not counted above, listed under low-confidence candidates",
  loweredNoneOut: "none dropped below the threshold, so all of them are still counted above",
  excludedLine: "Excluded from all numbers above: {suppressed} suppressed (ignore file {file}, inline comments {inline}{extra}) · {fp} marked false positive",
  excludedLineImported:
    "Excluded from all numbers above: {suppressed} suppressed (ignore file {file}, inline comments {inline}, by the tool of an imported SARIF file {imported}{extra}) · {fp} marked false positive",
  excludedVexPart: ", VEX statements {n}",
  // Reductions the audited repository controls; see `reductionWarnings`.
  warningWord: "WARNING",
  warnDemoted:
    "{n} finding(s) at severity ≥ {failOn} do not count toward the exit code because the scan lowered their confidence below {minConfidence}: {reasons}. `--untrusted` turns all of these off, except what the two heuristic secret detectors (`secret-generic-assignment`, `secret-url-credentials`) lowered: for those give the flags named above.",
  warnDemotedPath: "path context (test, docs, example, vendored, generated) {n}, off with `--include-tests`",
  warnDemotedDev: "dev-only dependency {n}, off with `--include-dev`",
  warnDemotedOptional: "optional dependency {n}, off with `--include-dev`",
  warnDemotedPlaceholder:
    "secret value that looks like a placeholder, prose or made-up data, or has a mock or test name {n}, off with `--include-placeholders`",
  warnDemotedOther: "other {n}",
  warnBaseline:
    "baseline loaded from the audited repository: {n} finding(s) treated as existing ({m} at severity ≥ {failOn} would otherwise count toward the exit code). Use `--no-baseline` or `--fail-on-existing` to count them.",
  warnIgnoreFile:
    "ignore file from the audited repository suppressed {n} finding(s) ({m} at severity ≥ {failOn}). Use `--no-ignore-file` to report them.",
  warnInline:
    "inline `code-audit:ignore` comments in the audited repository suppressed {n} finding(s) ({m} at severity ≥ {failOn}). Use `--no-inline-ignore` to report them.",
  warnVex:
    "VEX documents from the audited repository suppressed {n} dependency finding(s) ({m} at severity ≥ {failOn}). Use `--no-repo-vex` (or `--untrusted`) to report them.",
  warnVexOverridden:
    "VEX documents from the audited repository suppressed {n} dependency finding(s) ({m} at severity ≥ {failOn}); a confirmed review counted {k} of them again. Use `--no-repo-vex` (or `--untrusted`) to report them all.",
  warnSuppressionOverridden:
    "a confirmed review overrode the suppression of {n} finding(s), which count again: {ids}. The suppression stays on record (section \"Suppressed findings\"); check each one.",
  warnToolOutput:
    "{n} file(s) in the audited repository look like code-audit output (outside `.audit/`): they were scanned for secrets only, not matched against rules. `--untrusted` scans them in full.",
  warnExcluded:
    "{n} source file(s) in default-excluded directories were not read ({dirs}). `--untrusted` scans them.",
  warnExcludedAtLeast:
    "at least {n} source file(s) in default-excluded directories were not read ({dirs}; counting stopped early). `--untrusted` scans them.",
  pathContextLine: "Active findings in non-production paths",
  top: "Top risks",
  topNone: "No finding at confidence ≥ {minConfidence}.",
  moreLocations: "+{n} more",
  locations: "Locations",
  location: "Location",
  advisoriesWord: "advisories",
  advisoryWord: "advisory",
  upgradeTo: "upgrade to",
  runDetails: "Run details",
  priorities: "Remediation priorities",
  priority: "Priority",
  immediate: "Immediate (Critical/High)",
  thisWeek: "This week (Medium)",
  thisMonth: "This month (Low/Info)",
  codeFindings: "Code, secrets and configuration findings",
  vulnerablePackages: "Vulnerable packages",
  none: "No reportable issues found.",
  noItems: "None.",
  file: "File",
  line: "Line",
  severity: "Severity",
  status: "Status",
  confidence: "Confidence",
  cwe: "CWE",
  evidence: "Evidence",
  message: "Description",
  remediation: "Remediation",
  references: "References",
  engine: "Engine",
  enginePromoted: "{engine} hotspot, promoted by the agent",
  enginePromotedUnknown: "hotspot promoted by the agent",
  findingEngines: "Engines",
  adjustments: "adjusted",
  groupMeta: "{n} locations",
  groupMetaOne: "1 location",
  groupNonProd: "{n} in test, docs, example, vendored or generated paths",
  moreInJson: "{n} more are listed in findings.json.",
  otherLocations: "Other locations",
  package: "Package",
  version: "Installed",
  scope: "Scope",
  relation: "Relation",
  direct: "direct",
  transitive: "transitive",
  scopeRuntime: "runtime",
  scopeDev: "dev",
  scopeOptional: "optional",
  scopeUnknown: "unknown",
  advisories: "Advisories",
  maxSeverity: "Max severity",
  recommendedUpgrade: "Recommended upgrade",
  advisoryIds: "Advisory IDs",
  lockfile: "Lockfile",
  lowConfidenceCount: "{n} low confidence",
  allLowConfidence: "all low confidence",
  depRuntimeHeading: "Runtime and unknown-scope dependencies",
  depDevHeading: "Development and optional dependencies",
  depDetailHeading: "Critical and high advisories in runtime dependencies",
  depDetailSummary: "{package} {version} — critical/high advisories: {n}",
  fixedIn: "fixed in {version}",
  noFix: "no fixed version known",
  sizePatch: "patch",
  sizeMinor: "minor",
  sizeMajor: "major",
  sizeUnknown: "size unknown",
  sizeZeroX: "0.x: may be incompatible",
  sizeFromPre: "from a pre-release: may be incompatible",
  upgradeWrap: "{version} ({notes})",
  upgradeSep: ", ",
  upgradeClause: "; ",
  upgradeSameMajor: "same major",
  upgradeOpen: "{n} with a fix above it",
  upgradeFixesAll: "at or above every known fix",
  upgradeNoSameMajor: "no fix in the same major",
  upgradeNote:
    "Recommended upgrade: each advisory contributes its nearest fixed version above the installed one, and the highest of these is recommended: it is at or above the nearest fixed version of every advisory of the package with a known fix. An advisory with several affected ranges can still affect that version, so scan again after the upgrade to confirm. When that version is in another major version, the highest such version inside the installed major version is shown first, with the number of advisories whose fix lies above it. The word after a version is the size of the upgrade from the installed version: patch, minor or major. “0.x: may be incompatible” marks a minor change of a 0.x version or a patch change of a 0.0.x version; “size unknown” means the two versions could not be compared, not that the upgrade is safe.",
  maliciousHeading: "Malicious packages",
  maliciousNote:
    "These packages are reported as malicious (an OSV.dev `MAL-` id or alias, or CWE-506), not as vulnerable: installing one is already the compromise, and upgrading is not the fix. For each of them: remove the package, check whether it was already installed or executed (lockfiles, CI runs, developer machines) and rotate every credential it could reach. They are critical whatever their scope, and are also listed in the tables below.",
  maliciousAction: "What to do",
  maliciousRemove: "Remove",
  maliciousSep: "; ",
  maliciousCleanVersion: "OSV lists {version} as the first version without the malicious code",
  maliciousCell: "Remove the package (malicious)",
  maliciousRisk: "malicious package, remove it",
  maliciousDetail: "malicious package: remove it",
  aliases: "aliases",
  scaNote:
    "One row per vulnerable package version per lockfile. Dependency vulnerabilities come from lockfiles and OSV.dev; offline mode skips queries. The full per-advisory detail is in findings.json and results.sarif.",
  reachabilityNote: "Reachability is not verified at runtime and is reported as unknown.",
  uniqueAdvisories:
    "Advisory findings: {advisories} (distinct advisory ids: {unique}) · vulnerable package versions: {packages} · table rows: {rows} · lockfiles: {lockfiles}.",
  lowConfidenceNote:
    "Active findings below the confidence threshold ({minConfidence}). They are not counted in the summary and never affect the exit code at this threshold. `a → b` marks a confidence that the scan lowered. Full detail is in findings.json.",
  lowConfidenceSca:
    "Low-confidence dependency advisories: {advisories} (vulnerable packages: {packages}). They are listed in the dependency section, marked in the Advisories column.",
  noneLowConfidence: "No low-confidence candidates.",
  hotspotsNote:
    "These are uses of dangerous APIs and dependency names that look like popular packages, not confirmed vulnerabilities; a host agent or human should review them in context. Details are in the hotspots array of findings.json.",
  noneHotspots: "No hotspots to review.",
  ruleId: "Rule ID",
  ruleTitle: "Title",
  ruleLanguage: "Language",
  count: "Count",
  suppressedNote:
    "These findings were suppressed by .code-audit-ignore, an inline code-audit:ignore comment or a VEX statement (not_affected, or fixed in the installed version). They remain in findings.json but are excluded from statistics and the exit code.",
  source: "Source",
  sourceInline: "inline comment",
  sourceVex: "VEX",
  vexNote: "VEX",
  reason: "Reason",
  noReason: "no reason given",
  expires: "Expires",
  suppressionReview: "Review",
  suppressionReviewNote:
    "A verdict on a suppressed finding is the reviewer's assessment and leaves the suppression in place; only a confirmed verdict counts the finding again (\u201coverridden by review\u201d).",
  suppressionOverriddenCell: "overridden by review: confirmed, counted again",
  suppressionOverriddenFloatingCell:
    "overridden by review: confirmed; the project does not pin this version, so it stays a low-confidence candidate",
  warnSuppressionOverriddenFloating:
    "a confirmed review overrode the suppression of {n} finding(s) on a version the project does not pin: {ids}. They stay low-confidence candidates (counted only with `--min-confidence low`); the suppression stays on record (section \"Suppressed findings\").",
  suppressionOverriddenHotspotCell: "overridden by review: confirmed, back in the hotspot list (hotspots are not counted)",
  suppressedOverriddenNote:
    "Rows marked \u201coverridden by review\u201d are the exception: a confirmed verdict counts them again (hotspots return to the hotspot list; a version the project does not pin stays a low-confidence candidate).",
  suppressionOverriddenLabel: "Suppression overridden by review",
  fixedNote: "These baseline entries are no longer present in this run.",
  moreInBaseline: "{n} more fixed entries are omitted.",
  languages: "Languages",
  files: "Files",
  loc: "LOC",
  scanned: "Scanned files",
  partialFiles:
    "partially: generated lockfiles are read for dependencies and high-confidence secrets only",
  skipped: "Skipped files",
  skippedByReason: "{n} skipped; the full list is in coverage.json.",
  example: "Example",
  engines: "Enabled engines",
  detail: "Detail",
  warnings: "Warnings",
  noneSkipped: "No skipped files.",
  noneWarnings: "No warnings.",
  moreWarnings: "{n} more warnings are in run.json.",
  pathContextCounts: "Scanned files in non-production paths",
  pathContextLowering:
    "findings in these files have their confidence lowered (shown as `a → b`)",
  pathContextNotLowering: "confidence is not lowered for them in this run",
  lockfileNote:
    "Generated lockfiles are used for SCA and high-confidence secret detection only; source rules skip them",
  confidenceNote:
    "Confidence reflects how much input control is visible on the matched line; low-confidence API-only hits need manual review.",
  hits: "Hits",
  appendixNote:
    "{loaded} rules were loaded; only the {shown} that produced a finding or hotspot are listed. The complete rule list is in results.sarif (tool.driver.rules).",
};

type Labels = typeof EN;

const ZH: Labels = {
  title: "源代码安全审计报告",
  unverified: "候选结果，未经复核（unverified）",
  disclaimer: "确定性扫描产出候选；请由宿主 Agent 或人工复核后再决策。",
  summary: "执行摘要",
  findingsSection: "发现：代码、密钥与配置",
  dependencies: "依赖漏洞",
  lowConfidence: "低置信度候选",
  hotspots: "复核热点",
  suppressed: "被抑制的发现",
  fixedSinceBaseline: "自基线以来已修复",
  coverage: "覆盖率与限制",
  appendix: "附录：本次运行触发的规则",
  target: "目标",
  runId: "运行 ID",
  date: "日期",
  range: "范围",
  tools: "工具版本",
  model: "模型",
  modelNone: "未调用 LLM（确定性引擎）",
  modelReviewed: "由宿主 Agent 复核",
  reviewer: "复核者",
  scanProfile: "扫描配置",
  offline: "离线模式",
  yes: "是",
  no: "否",
  scopeNote: "范围",
  historyScan: "Git 历史",
  historyIncomplete: "git 历史扫描结果为 {status}（{detail}）；本报告可能遗漏历史中的密钥",
  historyScanLine: "{status}（{range}）：{detail}",
  historyAllRefs: "所有引用",
  historyFinding:
    "**Git 历史**：首次加入于提交 `{commit}`{date} · {occurrences} · 当前工作区仍存在：{present}。必须轮换该凭据：仅删除文件或改写历史并不够。",
  historyOn: "（{date}）",
  secretVerified: "**密钥验证**：TruffleHog 已向服务方验证该凭据有效。请立即吊销。",
  secretUnverified: "**密钥验证**：TruffleHog 已验证，未确认有效（它可能在别处仍然有效）。",
  historyOccurrencesOne: "1 条结果",
  historyOccurrences: "{n} 条结果",
  scopeChanged: "自 {ref} 以来变更的文件（{n} 个）",
  scopeChangedOne: "自 {ref} 以来变更的文件（1 个）",
  baselineSummary: "基线对比",
  baselineCounts: "新增：{new} · 已有：{existing} · 已修复：{fixed}",
  reviewed: "已复核",
  unreviewed: "未复核",
  reviewNote: "复核进度",
  falsePositiveExcluded: "条误报已排除",
  reviewSuppressedApart: "{n} 条已抑制，不计入以上数字",
  dismissedSection: "复核中被驳回的发现",
  dismissedNote:
    "本次运行中被复核者（宿主 Agent 或人工）标记为误报的全部发现与热点。它们不计入以上数字和退出码。复核 Agent 会读取被审计仓库的内容，可能被其误导：请逐条核对，从严重性最高的开始。",
  dismissedNone: "没有发现被标记为误报。",
  dismissedReviewer: "复核者",
  dismissedRationale: "理由",
  dismissedEvidence: "证据",
  evidenceFoundAt: "位于 {place}",
  evidenceReportedLine: "仅引用了被报告的行",
  evidenceMissing: "在被引用的文件中未找到",
  evidenceInsufficient: "未引用任何代码",
  evidenceUnchecked: "未核对",
  dismissedKind: "类型",
  dismissedKindFinding: "发现",
  dismissedKindHotspot: "热点",
  dismissedUnnamed: "未署名的复核者",
  dismissedNoVerdict: "无裁决记录",
  dismissedMore: "……另有 {n} 条；全部记录在 findings.json（status 为 false_positive）和 verdicts.json 中。",
  fixSection: "修复验证",
  fixNote:
    "每条发现最新一次 `code-audit verify-fix` 的结果：报告该发现的引擎在当前工作区上重新运行。still_vulnerable：仍被报告（包括挪动或新增的代码、相同的密钥值、仍受影响的依赖）；not_detected：扫描器不再发现它——这不是修复的证明：修改代码的人必须阅读改动并说明改了什么，任何人都不应仅凭此检查称其已修复；inconclusive：两者都无法证明（原因见说明）。residue 警告表示规则所针对的 API 仍在原位置附近。抑制注释、忽略条目和删除文件都不算数。此检查不改变结论和计数。",
  fixResult: "结果",
  fixReason: "原因",
  fixChecked: "检查时间",
  fixDetail: "说明",
  fixResidue: "残留",
  fixNotKept: "另有 {n} 次较早的检查未保留",
  fixStale: "已过期：检查后文件已改变",
  fixMore: "……另有 {n} 条；每次检查都记录在 verdicts.json（fixes）中。",
  reviewIncomplete:
    "复核未完成：{findingsTotal} 条发现中有 {findings} 条、{hotspotsTotal} 个热点中有 {hotspots} 个尚无裁定（见“复核覆盖”）。不要把本次结果描述为没有问题。",
  entryHeading: "入口覆盖",
  entryCounts: "入口（路由、挂载、MCP 工具）：{entries} · 全部查完 {complete} · 部分查 {partial} · 完全未查 {unexamined}",
  entrySelfReported: "自述（相关代码未通过本工具读取）：{n}",
  entryFollowUp: "有待跟进项：{n}",
  entryAdded: "由复核者添加：{n}",
  entryUnexamined: "完全未查",
  entrySelfReportedList: "自述",
  entryNone: "在 {languages} 中未识别出任何入口。未识别不等于没有：项目使用的框架可能不受支持。",
  entryUnusable: "本次运行的入口清单（surface.json）无法读取，因此不知道哪些入口被查过。这里不表示它们已被检查。",
  entryNoneListed: "没有列出任何入口。",
  entryUnrecognised: "未识别（有源文件但没有入口）：{languages}",
  entryUnsupported: "没有入口规则的语言：{languages}（其中的入口未列出）",
  entryTruncated: "入口清单不完整：{reason}",
  entryProjectOpen: "项目级检查尚无结论：{areas}",
  entryRule: "没有登记结论的入口或检查项是未查，不是没有问题。本节不影响任何计数和退出码。",
  entryMore: "… 另有 {n} 个（`code-audit surface <run> --state {state}`）",
  triageHeading: "复核覆盖",
  triageLine: "{kind}：共 {total} · 已有裁定 {reviewed} · 未复核 {unreviewed}",
  triageByRule: "未复核（按规则）",
  triageFindings: "发现",
  triageHotspots: "热点",
  triageOpen: "复核后仍未决（needs_review 或 proof_gap）：{open} · 经独立复核：{independent}",
  triageMoreRules: "另有 {n} 条规则",
  proofGapsHeading: "未决的证明缺口",
  proofGapsNote: "既未证实也未否定；仍为未决项，与 needs_review 同样计数",
  proofGapNotStated: "未说明",
  noneUnreviewed:
    "本节没有可列出的条目。这不代表结果干净：仍有 {n} 条发现或热点尚无裁定（见“复核覆盖”）。",
  independentlyReviewed: "已独立复核",
  noneDependencies: "未发现存在漏洞的依赖。",
  moreSeeJson: "……另有 {n} 条（见 findings.json）",
  disputesHeading: "有争议的裁定",
  disputeOpen: "有争议",
  disputeResolved: "曾有争议",
  disputeSaid: "认为",
  disputeDecision: "裁定",
  decidedByPerson: "由人工裁定（{label}）",
  independentBy: "（{label}）",
  humanOverride:
    "{n} 处复核者之间的争议由人工裁定（CLI --role human）解决：{ids}。反对意见列在“复核覆盖”中，请逐条核对。",
  traceLabel: "调用链",
  controlLabel: "防护点",
  missingLabel: "缺少",
  severityOverrideLabel: "复核者建议的严重性",
  warnDismissed:
    "{n} 条严重性 ≥ {failOn} 的发现被 {reviewers} 标记为误报，不计入退出码；请核对“复核中被驳回的发现”一节。",
  warnDismissedMore: "以及另外 {n} 个",
  verdictFail: "{n} 条发现计入退出码",
  verdictFailOne: "1 条发现计入退出码",
  verdictPass: "没有发现计入退出码",
  verdictThresholds: "严重性 ≥ {failOn}，置信度 ≥ {minConfidence}",
  verdictThresholdsNewOnly:
    "严重性 ≥ {failOn}，置信度 ≥ {minConfidence}，仅统计基线之后新增的发现",
  verdictLine: "**{head}**（{thresholds}）；按此阈值扫描的退出码为 {code}。",
  verdictLineReviewed:
    "**{head}**（{thresholds}）；这是本次已复核运行的结果（退出码 {code}），不是重新扫描的结果。裁定只保存在本次运行中：重新扫描不会沿用，这些发现会再次出现。要延续裁定，请用本次运行写入基线（`code-audit baseline <run>`；标记为误报的发现会记为既有项），或在 `.code-audit-ignore` 中添加条目。",
  headlineHeading: "置信度 ≥ {minConfidence} 的发现",
  headlineNote:
    "统计口径：有效发现（未被抑制、未标记为误报）且置信度 ≥ {minConfidence}。低置信度候选与复核热点单独列出，不计入这些数字。",
  category: "类别",
  catCode: "代码",
  catSecrets: "密钥",
  catConfig: "配置 / IaC",
  catDependencies: "依赖（公告）",
  catDependency: "依赖",
  total: "合计",
  depLine: "依赖公告：{advisories} · 存在漏洞的包（不同的 包@版本）：{packages}",
  depScopes:
    "按依赖范围（公告数 / 包数）：运行时 {ra} / {rp} · 开发/可选 {da} / {dp} · 范围未知 {ua} / {up}",
  lowLine: "低置信度候选（置信度低于 {minConfidence}，不计入上表）：{n}",
  lowBreakdown: "代码 {code} · 密钥 {secrets} · 配置/IaC {config} · 依赖公告 {advisories}",
  lowPackages: "（涉及的包：{packages}）",
  hotspotLine: "复核热点（危险 API 的使用位置与仿冒嫌疑依赖名，不计入上表）：{n}",
  uncheckedDependenciesLine:
    "有 {n} 个文件中的依赖未做已知漏洞检查：本报告没有列出公告不代表它们没有漏洞",
  offlineDependenciesLine: "离线运行：内置引擎没有对任何依赖做已知漏洞检查（发现 {n} 个依赖文件）",
  unruledSourceLine: "没有规则覆盖的语言的源文件（仅做密钥检测，代码未分析）：{n}",
  identicalFile: "内容相同的文件",
  identicalFilesLine: "有 {n} 条结果位于 {files} 个在本次扫描中存在完全相同副本的文件里：按文件各计一条，列表中只列一次并给出所有路径",
  moreItems: "另有 {n} 项",
  loweredLine: "{n} 条有效发现的置信度被调低",
  loweredLineOne: "1 条有效发现的置信度被调低",
  loweredReasons: "路径上下文 {path} · 占位值 {placeholder} · 开发依赖 {dev}",
  loweredOptional: "可选依赖 {n}",
  loweredOther: "其他 {n}",
  devSetAside:
    "已搁置的开发/可选依赖公告：{advisories}（涉及的包：{packages}）— 其置信度被调低到 {minConfidence} 以下，因此不计入上表，也不影响退出码；完整数据列在“{heading}”中。使用 `--include-dev` 可按完整权重统计。",
  topMore: "另有 {n} 条 Critical/High 发现列在后面的章节中。",
  topMoreOne: "另有 1 条 Critical/High 发现列在后面的章节中。",
  loweredOut: "其中 {n} 条降到阈值以下：未计入上表，列在低置信度候选中",
  loweredNoneOut: "没有发现因此降到阈值以下，全部仍计入上表",
  excludedLine:
    "以上数字均不包含：{suppressed} 条被抑制（忽略文件 {file}，行内注释 {inline}{extra}） · {fp} 条标记为误报",
  excludedLineImported:
    "以上数字均不包含：{suppressed} 条被抑制（忽略文件 {file}，行内注释 {inline}，导入的 SARIF 文件中由原工具抑制 {imported}{extra}） · {fp} 条标记为误报",
  excludedVexPart: "，VEX 声明 {n}",
  warningWord: "警告",
  warnDemoted:
    "{n} 条严重性 ≥ {failOn} 的发现因置信度被扫描调低到 {minConfidence} 以下而不计入退出码：{reasons}。使用 `--untrusted` 可关闭以上全部调整，两个启发式密钥检测（`secret-generic-assignment`、`secret-url-credentials`）所做的调低除外：对它们请使用上面列出的开关。",
  warnDemotedPath: "路径上下文（测试、文档、示例、第三方、生成代码）{n}，用 `--include-tests` 关闭",
  warnDemotedDev: "仅开发依赖 {n}，用 `--include-dev` 关闭",
  warnDemotedOptional: "可选依赖 {n}，用 `--include-dev` 关闭",
  warnDemotedPlaceholder: "疑似占位符、说明文字或编造数据的密钥值，或名字带 mock、test 的 {n}，用 `--include-placeholders` 关闭",
  warnDemotedOther: "其他 {n}",
  warnBaseline:
    "基线文件来自被审计的仓库：{n} 条发现被视为已存在（其中 {m} 条严重性 ≥ {failOn}，否则会计入退出码）。使用 `--no-baseline` 或 `--fail-on-existing` 将其计入。",
  warnIgnoreFile:
    "来自被审计仓库的忽略文件抑制了 {n} 条发现（其中 {m} 条严重性 ≥ {failOn}）。使用 `--no-ignore-file` 可报告它们。",
  warnInline:
    "被审计仓库中的行内 `code-audit:ignore` 注释抑制了 {n} 条发现（其中 {m} 条严重性 ≥ {failOn}）。使用 `--no-inline-ignore` 可报告它们。",
  warnVex:
    "来自被审计仓库的 VEX 文档抑制了 {n} 条依赖发现（其中 {m} 条严重性 ≥ {failOn}）。使用 `--no-repo-vex`（或 `--untrusted`）可报告它们。",
  warnVexOverridden:
    "来自被审计仓库的 VEX 文档抑制了 {n} 条依赖发现（其中 {m} 条严重性 ≥ {failOn}）；其中 {k} 条已被 confirmed 复核重新计入。使用 `--no-repo-vex`（或 `--untrusted`）可报告全部。",
  warnSuppressionOverridden:
    "复核者以 confirmed 结论推翻了 {n} 条发现的抑制，它们重新计入统计：{ids}。抑制记录仍保留（见“被抑制的发现”一节），请逐条核对。",
  warnToolOutput:
    "被审计仓库中有 {n} 个文件看起来是 code-audit 的输出（位于 `.audit/` 之外）：仅做了密钥检测，未做规则匹配。使用 `--untrusted` 可完整扫描。",
  warnExcluded:
    "默认排除目录中有 {n} 个源文件未被读取（{dirs}）。使用 `--untrusted` 可扫描它们。",
  warnExcludedAtLeast:
    "默认排除目录中至少有 {n} 个源文件未被读取（{dirs}；计数提前停止）。使用 `--untrusted` 可扫描它们。",
  pathContextLine: "位于非生产路径的有效发现",
  top: "主要风险",
  topNone: "没有置信度 ≥ {minConfidence} 的发现。",
  moreLocations: "另有 {n} 处",
  locations: "位置",
  location: "位置",
  advisoriesWord: "条公告",
  advisoryWord: "条公告",
  upgradeTo: "升级到",
  runDetails: "运行信息",
  priorities: "修复优先级",
  priority: "优先级",
  immediate: "立即（Critical/High）",
  thisWeek: "本周（Medium）",
  thisMonth: "本月（Low/Info）",
  codeFindings: "代码、密钥与配置发现",
  vulnerablePackages: "存在漏洞的包",
  none: "未发现可报告的问题。",
  noItems: "无。",
  file: "文件",
  line: "行",
  severity: "严重性",
  status: "状态",
  confidence: "置信度",
  cwe: "CWE",
  evidence: "证据",
  message: "说明",
  remediation: "修复建议",
  references: "参考",
  engine: "引擎",
  enginePromoted: "{engine} 热点，由代理提升为发现",
  enginePromotedUnknown: "由代理提升为发现的热点",
  findingEngines: "引擎",
  adjustments: "调整原因",
  groupMeta: "{n} 处",
  groupMetaOne: "1 处",
  groupNonProd: "其中 {n} 处位于测试、文档、示例、第三方或生成路径",
  moreInJson: "另有 {n} 条见 findings.json。",
  otherLocations: "其他位置",
  package: "包",
  version: "当前版本",
  scope: "依赖范围",
  relation: "依赖关系",
  direct: "直接",
  transitive: "传递",
  scopeRuntime: "运行时",
  scopeDev: "开发",
  scopeOptional: "可选",
  scopeUnknown: "未知",
  advisories: "公告数",
  maxSeverity: "最高严重性",
  recommendedUpgrade: "建议升级版本",
  advisoryIds: "公告 ID",
  lockfile: "锁文件",
  lowConfidenceCount: "{n} 条低置信度",
  allLowConfidence: "全部为低置信度",
  depRuntimeHeading: "运行时与范围未知的依赖",
  depDevHeading: "开发与可选依赖",
  depDetailHeading: "运行时依赖中的 Critical/High 公告",
  depDetailSummary: "{package} {version} — Critical/High 公告：{n}",
  fixedIn: "修复版本 {version}",
  noFix: "暂无已知修复版本",
  sizePatch: "补丁",
  sizeMinor: "小版本",
  sizeMajor: "大版本",
  sizeUnknown: "升级幅度未知",
  sizeZeroX: "0.x，可能不兼容",
  sizeFromPre: "当前是预发布版本，可能不兼容",
  upgradeWrap: "{version}（{notes}）",
  upgradeSep: "，",
  upgradeClause: "；",
  upgradeSameMajor: "同一大版本",
  upgradeOpen: "有 {n} 条公告的修复版本高于它",
  upgradeFixesAll: "不低于每条公告的已知修复版本",
  upgradeNoSameMajor: "同一大版本内没有修复版本",
  upgradeNote:
    "建议升级版本：每条公告取高于当前版本的最近修复版本，再取其中最高的一个作为建议：它不低于该包每条有已知修复版本的公告的最近修复版本。一条公告如果有多个受影响区间，仍可能影响这个版本，升级后请重新扫描确认。如果这个版本跨了大版本，会先列出当前大版本内最高的此类版本，并注明有几条公告的修复版本高于它。版本号后面的词是从当前版本升级的幅度：补丁、小版本或大版本。“0.x，可能不兼容”表示 0.x 版本的小版本变化或 0.0.x 版本的补丁变化；“升级幅度未知”表示两个版本号无法比较，不代表升级是安全的。",
  maliciousHeading: "恶意包",
  maliciousNote:
    "以下包被报告为恶意包（OSV.dev 的 `MAL-` ID 或别名，或 CWE-506），而不是“存在漏洞”：装上即中招，升级不是修复办法。对其中每一个：移除该包，检查它是否已被安装或执行过（锁文件、CI 运行记录、开发者机器），并轮换它可能接触到的所有凭据。无论属于哪种依赖范围，严重性均为 critical；它们同时列在下面的表格中。",
  maliciousAction: "处理方式",
  maliciousRemove: "移除",
  maliciousSep: "；",
  maliciousCleanVersion: "OSV 把 {version} 列为第一个不含恶意代码的版本",
  maliciousCell: "移除该包（恶意包）",
  maliciousRisk: "恶意包，请移除",
  maliciousDetail: "恶意包：请移除",
  aliases: "别名",
  scaNote:
    "每个锁文件中每个存在漏洞的包版本占一行。依赖漏洞来自锁文件与 OSV.dev 查询；offline 模式不查询。每条公告的完整细节见 findings.json 与 results.sarif。",
  reachabilityNote: "可达性未通过运行时验证，统一标记为未知。",
  uniqueAdvisories:
    "公告发现：{advisories}（不同的公告 ID：{unique}） · 存在漏洞的包版本：{packages} · 表格行数：{rows} · 锁文件：{lockfiles}。",
  lowConfidenceNote:
    "置信度低于阈值（{minConfidence}）的有效发现。它们不计入摘要，在此阈值下也不影响退出码。`a → b` 表示扫描调低了置信度。完整细节见 findings.json。",
  lowConfidenceSca:
    "低置信度依赖公告：{advisories}（涉及的包：{packages}）。它们列在依赖章节中，并在“公告数”一列标注。",
  noneLowConfidence: "无低置信度候选。",
  hotspotsNote:
    "以下为危险 API 的使用位置和与热门包名相似的依赖名，未确认存在漏洞；请由宿主 Agent 或人工结合上下文复核。明细见 findings.json 的 hotspots 数组。",
  noneHotspots: "无复核热点。",
  ruleId: "规则 ID",
  ruleTitle: "标题",
  ruleLanguage: "语言",
  count: "数量",
  suppressedNote:
    "以下发现被 .code-audit-ignore、行内 code-audit:ignore 或 VEX 声明（not_affected，或声明已安装版本为 fixed）抑制，仍保留在 findings.json 中，但不计入统计与退出码。",
  source: "来源",
  sourceInline: "行内注释",
  sourceVex: "VEX",
  vexNote: "VEX",
  reason: "原因",
  noReason: "未给出原因",
  expires: "过期",
  suppressionReview: "复核",
  suppressionReviewNote:
    "对被抑制发现记录的复核结论只代表复核者的评估，抑制保持不变；只有 confirmed 结论会让该发现重新计入统计（“被复核推翻”）。",
  suppressionOverriddenCell: "被复核推翻：confirmed，重新计入统计",
  suppressionOverriddenFloatingCell: "被复核推翻：confirmed；项目未锁定该版本，仍为低置信度候选",
  warnSuppressionOverriddenFloating:
    "复核者以 confirmed 结论推翻了 {n} 条发现的抑制，但项目未锁定其版本：{ids}。它们仍是低置信度候选（仅在 `--min-confidence low` 时计入）；抑制记录仍保留（见“被抑制的发现”一节）。",
  suppressionOverriddenHotspotCell: "被复核推翻：confirmed，回到热点列表（热点不计入统计）",
  suppressedOverriddenNote: "标为“被复核推翻”的行例外：confirmed 结论让它们重新计入统计（热点则回到热点列表；项目未锁定的版本仍为低置信度候选）。",
  suppressionOverriddenLabel: "抑制已被复核推翻",
  fixedNote: "以下基线条目在本次运行中已不存在。",
  moreInBaseline: "另有 {n} 条已修复条目已省略。",
  languages: "语言",
  files: "文件数",
  loc: "LOC",
  scanned: "已扫描文件",
  partialFiles: "部分分析：生成的锁文件仅用于依赖分析和高置信度密钥检测",
  skipped: "跳过文件",
  skippedByReason: "共跳过 {n} 项；完整列表见 coverage.json。",
  example: "示例",
  engines: "已启用引擎",
  detail: "说明",
  warnings: "警告",
  noneSkipped: "无跳过文件。",
  noneWarnings: "无警告。",
  moreWarnings: "另有 {n} 条警告见 run.json。",
  pathContextCounts: "位于非生产路径的已扫描文件",
  pathContextLowering: "这些文件中的发现会被调低置信度（以 `a → b` 标示）",
  pathContextNotLowering: "本次运行未对它们调低置信度",
  lockfileNote: "生成的锁文件只用于 SCA 和高置信度密钥检测，不进入源码规则扫描",
  confidenceNote:
    "置信度反映匹配行中可见的输入控制程度；低置信度的仅 API 命中需要人工复核。",
  hits: "命中数",
  appendixNote:
    "共加载 {loaded} 条规则；此处只列出产生发现或热点的 {shown} 条。完整规则列表见 results.sarif（tool.driver.rules）。",
};

const SECRET_MESSAGE_ZH = "检测到可能的明文凭据；所有报告中的证据均已脱敏。";
const CREDENTIAL_FILE_REMEDIATION_ZH =
  "轮换该凭据，把该文件从仓库及历史中删除，并在运行时由环境变量或凭据存储提供该值。";

/**
 * Chinese text of the findings that built-in detectors create without a YAML
 * rule (the secret detectors and the missing-lockfile hotspot). YAML rules
 * carry their own translation, see `localizeRule`.
 */
export const BUILTIN_FINDING_TEXT_ZH: Readonly<
  Record<string, { title: string; message: string; remediation: string }>
> = {
  "secret-aws-access-key": {
    title: "硬编码的 AWS 访问密钥",
    message: SECRET_MESSAGE_ZH,
    remediation:
      "立即在 AWS IAM 中轮换该密钥，改用环境变量或实例角色，并从 Git 历史中清除该密钥。",
  },
  "secret-github-token": {
    title: "硬编码的 GitHub 令牌",
    message: SECRET_MESSAGE_ZH,
    remediation:
      "在 GitHub 设置中吊销该令牌，改用短期凭据或 GitHub App，并从提交历史中清除。",
  },
  "secret-slack-token": {
    title: "硬编码的 Slack 令牌",
    message: SECRET_MESSAGE_ZH,
    remediation: "在 Slack 管理后台吊销该令牌，并把凭据存放到密钥管理服务中。",
  },
  "secret-private-key": {
    title: "仓库中提交了私钥块",
    message: SECRET_MESSAGE_ZH,
    remediation: "立即吊销并重新生成密钥，把它移入密钥管理服务，并从 Git 历史中删除。",
  },
  "secret-generic-assignment": {
    title: "可能的硬编码密码或 API 密钥赋值",
    message: SECRET_MESSAGE_ZH,
    remediation:
      "把凭据移到环境变量或密钥管理服务中，轮换已暴露的值，不要提交明文凭据。",
  },
  "secret-url-credentials": {
    title: "URL 中嵌入了凭据",
    message: SECRET_MESSAGE_ZH,
    remediation:
      "从 URL 中移除凭据并轮换，改由环境变量、keyring 或包管理器的凭据存储提供（pip：用密钥注入 PIP_INDEX_URL，或使用 netrc 文件）。",
  },
  "secret-netrc-password": {
    title: ".netrc 文件中的密码",
    message: SECRET_MESSAGE_ZH,
    remediation: CREDENTIAL_FILE_REMEDIATION_ZH,
  },
  "secret-pgpass-password": {
    title: "PostgreSQL .pgpass 文件中的密码",
    message: SECRET_MESSAGE_ZH,
    remediation: CREDENTIAL_FILE_REMEDIATION_ZH,
  },
  "secret-npmrc-auth": {
    title: ".npmrc 中的仓库凭据",
    message: SECRET_MESSAGE_ZH,
    remediation:
      "吊销该令牌，把它从仓库及历史中删除，并写成 `_authToken=${NPM_TOKEN}`，让值来自环境变量。",
  },
  "secret-pypirc-password": {
    title: ".pypirc 或 pip.conf 中的包索引密码",
    message: SECRET_MESSAGE_ZH,
    remediation: CREDENTIAL_FILE_REMEDIATION_ZH,
  },
  "secret-docker-auth": {
    title: "Docker 配置文件中的镜像仓库凭据",
    message: SECRET_MESSAGE_ZH,
    remediation:
      "退出该镜像仓库的登录并吊销凭据，把该文件从仓库及历史中删除，改用凭据助手（credsStore）而不是内联的 auths。",
  },
  "secret-kubeconfig-credential": {
    title: "kubeconfig 文件中的集群凭据",
    message: SECRET_MESSAGE_ZH,
    remediation:
      "在集群中吊销该令牌或客户端证书，把该文件从仓库及历史中删除，改用 exec 凭据插件或短期令牌。",
  },
  "dep-missing-lockfile": {
    title: "清单文件旁没有锁文件",
    message: "没有锁文件的清单会解析浮动版本，构建不可复现。",
    remediation:
      "提交锁文件（package-lock.json、pnpm-lock.yaml、yarn.lock、poetry.lock 或 requirements.txt），并按锁文件安装。",
  },
  "dep-typosquat": {
    title: "依赖名与热门包名相似（疑似仿冒包）",
    message:
      "该依赖名与同一生态的某个热门包名只差一处拼写、分隔符、形近字符、语言前后缀或命名空间；仿冒包正是靠这种名字被误装。证据中给出相似的热门包名和编辑距离。",
    remediation:
      "确认该依赖确实是你要的包（发布者、源码仓库、下载量）。如果本意是证据中的热门包，改正名字后重新安装；如果不是，在忽略文件中写明原因。",
  },
};

/** Bilingual label table of the Markdown report; both languages have the same keys. */
export const REPORT_LABELS: Record<ReportLang, Labels> = { en: EN, zh: ZH };

function fmt(template: string, values: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (match, key: string) =>
    key in values ? String(values[key]) : match,
  );
}

/** Longest text of one finding in results.sarif (message, rule help). */
const SARIF_TEXT_MAX = 2_500;

function capSarifText(value: string): string {
  return value.length > SARIF_TEXT_MAX ? `${value.slice(0, SARIF_TEXT_MAX)}…` : value;
}

/** Longest repository-derived string that reaches a report in one piece. */
export const MARKDOWN_TEXT_MAX = 1000;

/**
 * One line of plain text from a string the audited repository controls (a
 * file name, an ignore reason, a package name, an advisory title, a
 * warning): line breaks become a visible `⏎`, tabs a space, every other
 * control character and every bidirectional-override character a visible
 * `�`, and the result is cut to `max` characters. A file name with newlines
 * in it can therefore never start a new line in a report, a table or the
 * terminal.
 */
export function singleLineText(value: string, max = MARKDOWN_TEXT_MAX): string {
  const flat = value
    .replace(/\r\n|[\n\r\u000b\u000c\u0085\u2028\u2029]/g, "⏎")
    .replace(/\t/g, " ")
    // C0 and C1 controls, DEL, bidi embeddings / overrides / isolates.
    .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "\ufffd");
  return flat.length > max ? `${flat.slice(0, max)}…` : flat;
}

/**
 * Escape repository-controlled strings before putting them into Markdown.
 *
 * - The text is made a single line and capped first (`singleLineText`), so
 *   it cannot end the line, table row or list item it is placed in.
 * - HTML entities stop raw HTML; escaped brackets and parentheses stop link
 *   injection such as `](javascript:...)`; escaped `|` keeps table cells.
 * - Nothing in it can start a block construct even at the start of a line or
 *   list item: `~` and the backtick (code fence) are escaped everywhere, a
 *   leading `#` (heading), a leading list marker (`- `, `+ `, `1. `) and a string made
 *   only of `-` / `=` (thematic break, setext underline) are escaped, `>` is
 *   an entity, and leading white space (indented code) is removed.
 */
export function escapeMarkdown(value: string, max = MARKDOWN_TEXT_MAX): string {
  return singleLineText(value, max)
    .replace(/^\s+/, "")
    .replace(/\\/g, "\\\\")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/`/g, "\\`")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)")
    .replace(/\|/g, "\\|")
    .replace(/\*/g, "\\*")
    .replace(/_/g, "\\_")
    .replace(/^#/, "\\#")
    .replace(/~/g, "\\~")
    // A list marker needs a space after it; a rule or setext underline is a
    // line of nothing but such characters.
    .replace(/^([-+])(?=\s|$)/, "\\$1")
    .replace(/^([-=])(?=[-=\s]*$)/, "\\$1")
    .replace(/^(\d{1,9})\.(?=\s|$)/, "$1\\.");
}

/**
 * Text placed inside a fenced block: defuse the closing fence and keep the
 * content inert even in a renderer that mishandles fences. Angle brackets stay
 * encoded, so no raw HTML can come out of evidence, and a `](` sequence is
 * broken up, so no `[text](url)` link can either. Plain brackets and
 * parentheses are left alone, which keeps code evidence readable. Line feeds
 * stay (evidence can span lines); other control characters are replaced.
 */
export function escapeCodeBlock(value: string): string {
  return value
    .replace(/\r\n?|[\u000b\u000c\u0085\u2028\u2029]/g, "\n")
    .replace(/[\u0000-\u0008\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "\ufffd")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\]\(/g, "]&#40;")
    .replace(/~~~/g, "~ ~ ~");
}

/** Text placed in a raw HTML element such as `<summary>`: one line, capped. */
function escapeHtml(value: string): string {
  return singleLineText(value, 300)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function codeBlock(value: string): string {
  return ["~~~text", escapeCodeBlock(value), "~~~"].join("\n");
}

function tableRow(values: string[]): string {
  return `| ${values.join(" | ")} |`;
}

const LICENSE_ROWS_SHOWN = 200;

const DEPENDENCY_LABELS = {
  en: {
    heading: "Dependencies and licenses",
    note: "Built by code-audit from the lockfiles it parses (no external tool). License policy findings are not part of the security counts above; they count toward the exit code only with `--fail-on-license`.",
    packages: "Packages",
    packagesText: "{components} distinct ({occurrences} lockfile entries); direct {direct}, transitive {transitive}",
    ecosystems: "Ecosystems",
    scopes: "Scopes",
    licenses: "Licenses",
    licensesText: "declared for {declared}, missing for {missing}, not an SPDX expression for {unparsed}",
    sources: "License sources",
    policy: "License policy",
    noPolicy: "none (no `.code-audit-license.yml` and no `--license-policy`)",
    sbom: "SBOM",
    topLicenses: "Most common licenses",
    license: "License",
    findings: "License policy findings",
    noFindings: "No license policy findings.",
    rule: "Rule",
    pkg: "Package",
    more: "{n} more license findings are in findings.json.",
    counting: "{n} count toward the exit code (`--fail-on-license`).",
  },
  zh: {
    heading: "依赖与许可证",
    note: "由 code-audit 根据自身解析的锁文件生成（不调用外部工具）。许可证策略发现不计入上文的安全统计；仅在使用 `--fail-on-license` 时计入退出码。",
    packages: "依赖包",
    packagesText: "{components} 个不同的包（锁文件条目 {occurrences} 个）；直接依赖 {direct}，传递依赖 {transitive}",
    ecosystems: "生态",
    scopes: "范围",
    licenses: "许可证",
    licensesText: "已声明 {declared} 个，缺失 {missing} 个，非 SPDX 表达式 {unparsed} 个",
    sources: "许可证来源",
    policy: "许可证策略",
    noPolicy: "无（没有 `.code-audit-license.yml`，也没有 `--license-policy`）",
    sbom: "SBOM",
    topLicenses: "最常见的许可证",
    license: "许可证",
    findings: "许可证策略发现",
    noFindings: "没有许可证策略发现。",
    rule: "规则",
    pkg: "包",
    more: "另有 {n} 条许可证发现，见 findings.json。",
    counting: "其中 {n} 条计入退出码（`--fail-on-license`）。",
  },
} as const;

function fillText(template: string, values: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (_match, key: string) => String(values[key] ?? ""));
}

function countsText(counts: Record<string, number>): string {
  const entries = Object.entries(counts).filter(([, value]) => value > 0);
  return entries.length === 0
    ? "—"
    : entries.map(([key, value]) => `${escapeMarkdown(key, 60)} ${value}`).join(", ");
}

/** The "Dependencies and licenses" section of the Markdown report. */
function renderDependencyLicenseSection(
  lines: string[],
  section: (text: string) => void,
  context: ReportContext,
  licenseRecords: readonly Finding[],
  summary: FindingSummary,
): void {
  const t = DEPENDENCY_LABELS[context.lang];
  const deps = context.dependencies;
  section(t.heading);
  lines.push(`> ${t.note}`, "");
  if (deps) {
    lines.push(tableRow(["", ""]), tableRow(["---", "---"]));
    lines.push(tableRow([t.packages, fillText(t.packagesText, { components: deps.components, occurrences: deps.occurrences, direct: deps.direct, transitive: deps.transitive })]));
    lines.push(tableRow([t.ecosystems, countsText(deps.byEcosystem)]));
    lines.push(tableRow([t.scopes, countsText(deps.byScope)]));
    lines.push(tableRow([t.licenses, fillText(t.licensesText, { declared: deps.licenses.declared, missing: deps.licenses.missing, unparsed: deps.licenses.unparsed })]));
    lines.push(tableRow([t.sources, countsText(deps.licenses.bySource)]));
    lines.push(
      tableRow([
        t.policy,
        deps.policy
          ? `${deps.policy.origin === "cli" ? "--license-policy" : "repository"}: ${escapeMarkdown(deps.policy.file, 200)} (sha256 ${escapeMarkdown(deps.policy.sha256.slice(0, 12), 12)})`
          : t.noPolicy,
      ]),
    );
    if (deps.sbom) {
      lines.push(
        tableRow([t.sbom, `${escapeMarkdown(deps.sbom.file, 60)} (${deps.sbom.format === "spdx" ? "SPDX 2.3" : "CycloneDX 1.6"})`]),
      );
    }
    lines.push("");
    if (deps.licenses.top.length > 0) {
      lines.push(`**${t.topLicenses}**`, "");
      lines.push(tableRow([t.license, t.packages]), tableRow(["---", "---:"]));
      for (const item of deps.licenses.top) {
        lines.push(tableRow([escapeMarkdown(item.license, 120), String(item.components)]));
      }
      lines.push("");
    }
  }
  lines.push(`**${t.findings}**`, "");
  if (licenseRecords.length === 0) {
    lines.push(t.noFindings, "");
    return;
  }
  if (summary.licenses && summary.licenses.counting > 0) {
    lines.push(fillText(t.counting, { n: summary.licenses.counting }), "");
  }
  const sorted = [...licenseRecords].sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      (a.file < b.file ? -1 : a.file > b.file ? 1 : a.startLine - b.startLine),
  );
  lines.push(
    tableRow(["ID", t.rule, "Severity", t.pkg, t.license, "Location", "Status"]),
    tableRow(["---", "---", "---", "---", "---", "---", "---"]),
  );
  for (const finding of sorted.slice(0, LICENSE_ROWS_SHOWN)) {
    const evidence = finding.evidence;
    const colon = evidence.indexOf(": ");
    lines.push(
      tableRow([
        escapeMarkdown(finding.id),
        escapeMarkdown(finding.ruleId),
        finding.severity,
        escapeMarkdown(`${finding.package ?? ""}@${finding.installedVersion ?? ""}`, 120),
        escapeMarkdown(colon >= 0 ? evidence.slice(colon + 2) : evidence, 160),
        locationText(finding),
        escapeMarkdown(finding.status),
      ]),
    );
  }
  if (sorted.length > LICENSE_ROWS_SHOWN) {
    lines.push("", fillText(t.more, { n: sorted.length - LICENSE_ROWS_SHOWN }));
  }
  lines.push("");
}

function formatDate(iso: string): string {
  return iso.replace("T", " ").replace(/\.\d+Z$/, "Z");
}

function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

function majorOf(version: string): number {
  // Skip a leading "v" and a PEP 440 epoch ("1!2.0" has major 2).
  const match = /^[vV]?(?:\d+!)?(\d+)/.exec(version.trim());
  return match?.[1] ? Number(match[1]) : Number.NaN;
}


function maxVersion(
  versions: string[],
  compare: (a: string, b: string) => number = compareVersions,
): string | undefined {
  let best: string | undefined;
  for (const version of versions) {
    if (!best || compare(version, best) > 0) best = version;
  }
  return best;
}

/**
 * The versions an upgrade can go to, from the per-advisory minimum fixed
 * versions: `overall` fixes every advisory, and when it leaves the major
 * version of the installed release, `sameBest` is the highest fix that stays
 * in it (if there is one).
 */
function chooseUpgrade(
  installed: string,
  fixes: readonly string[],
  ecosystem?: string,
): { overall: string; leavesMajor: boolean; sameBest?: string } | undefined {
  const compare = versionComparator(ecosystem);
  const valid = fixes.filter((version) => !Number.isNaN(majorOf(version)));
  if (valid.length === 0) return undefined;
  const overall = maxVersion(valid, compare) as string;
  const installedMajor = majorOf(installed);
  if (majorOf(overall) === installedMajor) return { overall, leavesMajor: false };
  const sameMajor = valid.filter((version) => majorOf(version) === installedMajor);
  const sameBest = maxVersion(sameMajor, compare);
  return { overall, leavesMajor: true, ...(sameBest ? { sameBest } : {}) };
}

/**
 * Recommend an upgrade for a package from the per-advisory minimum fixed
 * versions. The overall minimum that fixes every advisory is used only when it
 * stays in the same major version as the installed release; otherwise both the
 * best same-major fix and the version that fixes everything are shown.
 */
export function recommendUpgrade(
  installed: string,
  fixes: string[],
  ecosystem?: string,
): string {
  const choice = chooseUpgrade(installed, fixes, ecosystem);
  if (!choice) return "—";
  const { overall, sameBest } = choice;
  if (!choice.leavesMajor) return overall;
  if (!sameBest) return `${overall} (fixes all; no same-major fix)`;
  const compare = versionComparator(ecosystem);
  const open = fixes.filter(
    (version) => !Number.isNaN(majorOf(version)) && compare(version, sameBest) > 0,
  ).length;
  const sameLabel =
    open > 0 ? `${sameBest} (same major, ${open} open)` : `${sameBest} (same major)`;
  return `${sameLabel} / ${overall} (fixes all)`;
}

/**
 * What a recommendation does not know: a finding carries one fixed version
 * per advisory (the nearest above the installed version), not the affected
 * ranges, so a version above it can lie in a later range of the same advisory.
 */
const RESCAN_REASON =
  "an advisory with several affected ranges can still affect it, a scan after the upgrade confirms";

/** One version an upgrade can go to, with the size of the step and why it was chosen. */
export interface UpgradeOption extends UpgradeSize {
  version: string;
  /** Which version was chosen and why, in fixed phrases. */
  reason: string;
}

/**
 * The structured form of `recommendUpgrade`: what the "Recommended upgrade"
 * cell of the report says, and `dependencyUpgrades` in findings.json.
 */
export interface UpgradePlan {
  /**
   * The version at or above the nearest fixed version of every advisory
   * with a known fix. Not checked against the affected ranges.
   */
  recommended?: UpgradeOption;
  /**
   * Offered when `recommended` leaves the installed major version: the
   * highest fix inside it, and the advisories whose nearest fix is above it.
   */
  sameMajor?: UpgradeOption & { leavesOpen: string[] };
  /** `recommended` leaves the installed major version and no fix stays in it. */
  noSameMajorFix?: true;
  /** Advisories without a usable fixed version above the installed one. */
  noKnownFix: string[];
}

/**
 * Plan the upgrade of one package version. `fixes` maps an advisory id to
 * its minimum fixed version above `installed`; `advisoryIds` lists every
 * advisory of the package.
 */
export function planUpgrade(
  installed: string,
  fixes: ReadonlyMap<string, string>,
  advisoryIds: readonly string[],
  ecosystem?: string,
): UpgradePlan {
  const usable = [...fixes].filter(([, version]) => !Number.isNaN(majorOf(version)));
  const fixable = new Set(usable.map(([id]) => id));
  const plan: UpgradePlan = { noKnownFix: advisoryIds.filter((id) => !fixable.has(id)) };
  const choice = chooseUpgrade(
    installed,
    usable.map(([, version]) => version),
    ecosystem,
  );
  if (!choice) return plan;
  const total = usable.length;
  plan.recommended = {
    version: choice.overall,
    ...classifyUpgrade(installed, choice.overall, ecosystem),
    reason:
      total === 1
        ? `chosen ${choice.overall}: nearest fixed version of the only advisory with a known fix; ${RESCAN_REASON}`
        : `chosen ${choice.overall}: highest of the per-advisory nearest fixed versions, at or above the nearest fixed version of all ${total} advisories with a known fix; ${RESCAN_REASON}`,
  };
  if (!choice.leavesMajor) return plan;
  const sameBest = choice.sameBest;
  if (!sameBest) {
    plan.noSameMajorFix = true;
    return plan;
  }
  const compare = versionComparator(ecosystem);
  const leavesOpen = usable.filter(([, version]) => compare(version, sameBest) > 0).map(([id]) => id);
  plan.sameMajor = {
    version: sameBest,
    ...classifyUpgrade(installed, sameBest, ecosystem),
    reason: `chosen ${sameBest}: highest of the per-advisory nearest fixed versions inside the installed major version, at or above the nearest fixed version of ${total - leavesOpen.length} of ${total} advisories with a known fix; ${RESCAN_REASON}`,
    leavesOpen,
  };
  return plan;
}

// ---------------------------------------------------------------------------
// Counting model
//
// One definition of every number shown to a user. It is used by the Markdown
// cover, the CLI summary, the `--ci` / GitHub step summary, the MCP status and
// report summaries and `run.summary` in findings.json.
// ---------------------------------------------------------------------------

export const HEADLINE_CATEGORIES = [
  "code",
  "secrets",
  "config",
  "dependencies",
] as const;
export type HeadlineCategory = (typeof HEADLINE_CATEGORIES)[number];

export function headlineCategory(finding: Finding): HeadlineCategory {
  if (finding.category === "sca") return "dependencies";
  if (finding.category === "secrets") return "secrets";
  if (finding.category === "config") return "config";
  return "code";
}

export interface CountOptions {
  /** `--min-confidence`; the headline counts findings at or above it. Default medium. */
  minConfidence?: Confidence;
  /** `--fail-on`. Default high. */
  failOn?: Severity;
  /**
   * True when a baseline is active without `--fail-on-existing`: findings
   * marked `baselineState: "existing"` do not count toward the exit code.
   */
  newOnly?: boolean;
  /**
   * `--fail-on-license`: license policy findings (category `license`) count
   * toward the exit code with the same severity and confidence thresholds.
   * Without it they never do.
   */
  failOnLicense?: boolean;
  /** `run.repositoryControls`: run-level facts for `summary.reductions`. */
  controls?: Partial<RepositoryControls>;
}

/**
 * Facts about a run that say how much the audited repository itself shaped
 * the result; written by the scan as `run.repositoryControls`.
 */
export interface RepositoryControls {
  /** `--untrusted` was set. */
  untrusted: boolean;
  /** The baseline file that was applied lies inside the audited repository. */
  baselineFromRepository: boolean;
  /** The ignore file that was applied lies inside the audited repository. */
  ignoreFileFromRepository: boolean;
  /** Files recognised as the tool's own output: secret detectors only. */
  toolOutputFiles: number;
  /** Source files in default-excluded directories, which were not read. */
  excludedSourceFiles: { total: number; truncated: boolean; byDirectory: Record<string, number> };
  /** A VEX file of the audited repository was read (optional: older runs). */
  vexFromRepository?: boolean;
}

/** `run.repositoryControls` of a run record, with defaults for older runs. */
export function repositoryControlsOf(run: Record<string, unknown>): RepositoryControls {
  const raw = recordOf(run.repositoryControls);
  const excluded = recordOf(raw.excludedSourceFiles);
  const byDirectory: Record<string, number> = {};
  for (const [name, count] of Object.entries(recordOf(excluded.byDirectory))) {
    if (typeof count === "number" && Number.isFinite(count)) byDirectory[name] = count;
  }
  const count = (value: unknown): number =>
    typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.trunc(value) : 0;
  return {
    untrusted: raw.untrusted === true,
    baselineFromRepository: raw.baselineFromRepository === true,
    ignoreFileFromRepository: raw.ignoreFileFromRepository === true,
    toolOutputFiles: count(raw.toolOutputFiles),
    ...(raw.vexFromRepository === true ? { vexFromRepository: true } : {}),
    excludedSourceFiles: {
      total: count(excluded.total),
      truncated: excluded.truncated === true,
      byDirectory,
    },
  };
}

/**
 * The effect of a reviewer's verdict on confidence. The scan lowers
 * confidence from what the audited repository says about itself (a path, a
 * placeholder-looking value, a dev-only dependency); a reviewer who looked at
 * the finding outranks that:
 *
 * - `confirmed`: confidence becomes high;
 * - `likely`: confidence becomes what the engine reported before any
 *   lowering, and at least medium.
 *
 * One exception: a version an engine resolved that the project does not pin
 * and that floats (`isFloatingResolved`, a PyPI sub-dependency of an unlocked
 * requirements.txt) keeps the scan's confidence under any verdict. The
 * repository does not say which version is installed, so a reviewer cannot
 * confirm it; the verdict is recorded and shown, the record stays a
 * low-confidence candidate.
 *
 * The confidence the scan left is kept in `confidenceBeforeVerdict`, so the
 * function is idempotent and a later verdict of another status brings the
 * scan's value back. Every place that counts or renders findings applies it
 * (the counting model does so itself), so a confirmed finding counts toward
 * the exit code and is shown with its status wherever it is listed.
 */
export function applyVerdictConfidence<T extends Finding>(finding: T): T {
  const record = finding as T & { confidenceBeforeVerdict?: unknown };
  const stored = (CONFIDENCES as readonly unknown[]).includes(record.confidenceBeforeVerdict)
    ? (record.confidenceBeforeVerdict as Confidence)
    : undefined;
  const scanned = stored ?? finding.confidence;
  let target: Confidence = scanned;
  if (isFloatingResolved(finding)) target = scanned;
  else if (finding.status === "confirmed") target = "high";
  else if (finding.status === "likely") {
    const original = confidenceOriginalOf(finding) ?? scanned;
    target = CONFIDENCE_ORDER[original] >= CONFIDENCE_ORDER.medium ? original : "medium";
    if (CONFIDENCE_ORDER[target] < CONFIDENCE_ORDER[scanned]) target = scanned;
  }
  if (target === scanned) {
    if (stored === undefined) return finding;
    const { confidenceBeforeVerdict: _dropped, ...rest } = record;
    return { ...(rest as unknown as T), confidence: scanned };
  }
  if (finding.confidence === target && stored !== undefined) return finding;
  return { ...finding, confidence: target, confidenceBeforeVerdict: scanned };
}

/** Path context recorded on a finding (`test`, `docs`, ...), if any. */
export function pathContextOf(finding: Finding): string | undefined {
  const value = (finding as Record<string, unknown>).pathContext;
  return typeof value === "string" && value ? value : undefined;
}

function adjustmentsOf(finding: Finding): string[] {
  const value = (finding as Record<string, unknown>).adjustments;
  return Array.isArray(value)
    ? value.filter((entry): entry is string => typeof entry === "string")
    : [];
}

function confidenceOriginalOf(finding: Finding): Confidence | undefined {
  const value = (finding as Record<string, unknown>).confidenceOriginal;
  return (CONFIDENCES as readonly unknown[]).includes(value)
    ? (value as Confidence)
    : undefined;
}

/** True when the scan lowered the confidence of this finding. */
export function confidenceWasLowered(finding: Finding): boolean {
  const original = confidenceOriginalOf(finding);
  if (original) {
    return CONFIDENCE_ORDER[original] > CONFIDENCE_ORDER[finding.confidence];
  }
  return adjustmentsOf(finding).length > 0;
}

type DependencyScopeGroup = "runtime" | "devOptional" | "unknown";

function scopeGroup(finding: Finding): DependencyScopeGroup {
  const scope = finding.dependencyScope;
  if (scope === "runtime") return "runtime";
  if (scope === "dev" || scope === "optional") return "devOptional";
  return "unknown";
}

/** A package that is runtime anywhere is runtime; unknown outranks dev/optional. */
const SCOPE_GROUP_RANK: Record<DependencyScopeGroup, number> = {
  runtime: 0,
  unknown: 1,
  devOptional: 2,
};

/**
 * Identity of a vulnerable package: ecosystem + name + installed version.
 * PyPI names are case-insensitive and treat `-`, `_` and `.` alike (PEP 503),
 * so `PyYAML` and `pyyaml` in two requirements files are one package.
 */
function packageKey(finding: Finding): string {
  const ecosystem = finding.ecosystem ?? "";
  const raw = finding.package ?? finding.evidence;
  // PyPI and NuGet names compare case-insensitively (see normalizePackageName).
  const name = normalizePackageName(raw, ecosystem);
  return `${ecosystem}\u0000${name}\u0000${finding.installedVersion ?? ""}`;
}

export interface DependencyCount {
  advisories: number;
  /** Distinct package@version. */
  vulnerablePackages: number;
}

function countDependencies(findings: Finding[]): DependencyCount & {
  byScope: Record<DependencyScopeGroup, DependencyCount>;
} {
  const byScope: Record<DependencyScopeGroup, DependencyCount> = {
    runtime: { advisories: 0, vulnerablePackages: 0 },
    devOptional: { advisories: 0, vulnerablePackages: 0 },
    unknown: { advisories: 0, vulnerablePackages: 0 },
  };
  const packages = new Map<string, DependencyScopeGroup>();
  for (const finding of findings) {
    const group = scopeGroup(finding);
    byScope[group].advisories += 1;
    const key = packageKey(finding);
    const previous = packages.get(key);
    if (!previous || SCOPE_GROUP_RANK[group] < SCOPE_GROUP_RANK[previous]) {
      packages.set(key, group);
    }
  }
  for (const group of packages.values()) byScope[group].vulnerablePackages += 1;
  return {
    advisories: findings.length,
    vulnerablePackages: packages.size,
    byScope,
  };
}

function zeroSeverities(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function zeroCategories(): Record<HeadlineCategory, number> {
  return { code: 0, secrets: 0, config: 0, dependencies: 0 };
}

/** License policy findings of a run: kept out of every security count. */
export interface LicenseSummary {
  /** Active license findings (not suppressed, not false positive). */
  active: number;
  byRule: { denied: number; review: number; unknown: number };
  bySeverity: Record<Severity, number>;
  /** Those that count toward the exit code (only with `--fail-on-license`). */
  counting: number;
  failOnLicense: boolean;
}

/** Every engine of a finding: its own and those of the results merged into it. */
export function findingEngines(finding: Finding): string[] {
  return [...new Set([finding.provenance.engine, ...(finding.provenance.engines ?? [])])];
}

/** Tools of imported SARIF files behind a finding (`import:codeql` -> `codeql`). */
export function importedFrom(finding: Finding): string[] {
  return findingEngines(finding)
    .filter((engine) => engine.startsWith("import:"))
    .map((engine) => engine.slice("import:".length));
}

/** What imported SARIF files contributed to a run's findings. */
export interface ImportSummary {
  /** Results taken from the SARIF files (before the dedupe). */
  results: number;
  /** Findings with at least one imported result. */
  findings: number;
  /** Of those, code-audit findings an imported result was merged into. */
  merged: number;
  /** Of those, findings made of imported results only. */
  standalone: number;
}

export interface FindingSummary {
  thresholds: { minConfidence: Confidence; failOn: Severity; newOnly: boolean; failOnLicense?: boolean };
  /**
   * License policy findings (`license-denied`, `license-review`,
   * `license-unknown`); present only when the run has any or counts them.
   * They are not part of the headline or any other count of this summary
   * except `exitCode`, and only with `--fail-on-license`.
   */
  licenses?: LicenseSummary;
  /** Present when the run imported SARIF files. */
  imports?: ImportSummary;
  /** Active findings (not suppressed, not false positive) at confidence >= minConfidence. */
  headline: {
    total: number;
    bySeverity: Record<Severity, number>;
    byCategory: Record<HeadlineCategory, number>;
    matrix: Record<HeadlineCategory, Record<Severity, number>>;
  };
  /** Dependency part of the headline: advisories and distinct package@version. */
  dependencies: DependencyCount & {
    byScope: Record<DependencyScopeGroup, DependencyCount>;
  };
  /**
   * Advisories in dev-only or optional dependencies that the scan lowered
   * from at-or-above the threshold to below it (`dev-dependency`,
   * `optional-dependency`). They are part of `lowConfidence`, not of the
   * headline; `--include-dev` counts them at full weight.
   */
  dependenciesSetAside: DependencyCount;
  /** Every active finding, whatever its confidence. */
  active: {
    total: number;
    bySeverity: Record<Severity, number>;
    byConfidence: Record<Confidence, number>;
  };
  /** Active findings below minConfidence; never part of the headline. */
  lowConfidence: {
    total: number;
    byCategory: Record<HeadlineCategory, number>;
    dependencies: DependencyCount;
  };
  /** Active review hotspots; never part of the headline. */
  hotspots: number;
  /**
   * `imported`: suppressed by the tool that wrote an imported SARIF file;
   * present only when there are any.
   */
  suppressed: {
    total: number;
    ignoreFile: number;
    inline: number;
    imported?: number;
    vex?: number;
    /**
     * Records the scan suppressed that a confirmed verdict counts again
     * (`suppressionOverridden`); not part of `total`. Present only when there
     * are any.
     */
    overridden?: number;
  };
  falsePositives: number;
  /** Active findings whose confidence the scan lowered, by reason. */
  confidenceLowered: {
    total: number;
    /** Lowered from at-or-above the threshold to below it. */
    outOfHeadline: number;
    pathContext: number;
    placeholder: number;
    devDependency: number;
    optionalDependency: number;
    other: number;
  };
  /** Active findings per path context (test, docs, example, vendored, generated). */
  pathContext: Record<string, number>;
  /**
   * Everything the audited repository itself took out of the exit-code set
   * or kept away from the scan. Each non-zero entry is printed as a WARNING
   * on the report cover and in the terminal, `--ci` and step summaries
   * (`reductionWarnings`), with the flag that turns it off.
   */
  reductions: {
    /**
     * Active findings at severity >= failOn that would count toward the exit
     * code with the confidence the engine reported, and do not because the
     * scan lowered it. A finding with two reasons is counted under both.
     */
    demoted: {
      total: number;
      pathContext: number;
      placeholder: number;
      devDependency: number;
      optionalDependency: number;
      other: number;
    };
    /** Findings a baseline marks as existing, when they do not count. */
    baseline: { fromRepository: boolean; existing: number; atFailOn: number };
    ignoreFile: { fromRepository: boolean; suppressed: number; atFailOn: number };
    inline: { suppressed: number; atFailOn: number };
    /**
     * Dependency findings suppressed by VEX statements; `fromRepository`
     * counts those whose statement came from a VEX file of the audited
     * repository (only these are a cover WARNING).
     */
    vex?: {
      suppressed: number;
      fromRepository: number;
      atFailOn: number;
      /**
       * Repository-VEX suppressions a confirmed verdict overrode: counted
       * again, still part of the cover WARNING (present when any).
       */
      overriddenFromRepository?: number;
    };
    /**
     * Records the scan suppressed (any mechanism) that a confirmed verdict
     * counts again: ids for the cover WARNING. Present when there are any.
     */
    /**
     * `notCounted`: those of `ids` that stay low-confidence candidates under
     * the confirmed verdict (a version the project does not pin).
     */
    suppressionOverridden?: { total: number; ids: string[]; notCounted?: string[] };
    /**
     * Findings a reviewer marked false positive in this run. Not something
     * the repository controls directly, but a reviewing agent reads the
     * repository and can be talked into dismissing findings, so the
     * dismissals at severity >= failOn are a cover WARNING too.
     */
    dismissed: {
      /** Findings (not hotspots) with a false_positive verdict. */
      total: number;
      atFailOn: number;
      /** Reviewer labels of the dismissals at severity >= failOn, sanitised. */
      reviewers: string[];
      /** Dismissals at severity >= failOn without a reviewer label. */
      unnamed: number;
    };
    toolOutputFiles: number;
    excludedSourceFiles: { total: number; truncated: boolean; byDirectory: Record<string, number> };
    untrusted: boolean;
  };
  exitCode: { counting: number; code: 0 | 1 };
}

/** A reviewer label as shown in a warning: one line, plain characters, short. */
export function reviewerLabel(value: string): string {
  return redactText(value)
    .replace(/[^A-Za-z0-9._@:/ +()-]/g, "?")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 48);
}

/** Who dismissed a finding, from its current verdict; undefined when unnamed. */
export function dismissedBy(finding: Finding): string | undefined {
  const review = finding.review;
  const label = reviewerLabel(review?.reviewer || review?.actor || "");
  return label === "" ? undefined : label;
}

export interface TriageRuleCount {
  ruleId: string;
  total: number;
  reviewed: number;
  unreviewed: number;
}

export interface TriageKindCount {
  total: number;
  reviewed: number;
  unreviewed: number;
  /** Rules with records of this kind, most unreviewed first. */
  byRule: TriageRuleCount[];
}

export interface ProofGapItem {
  id: string;
  kind: string;
  severity: Severity;
  ruleId: string;
  file: string;
  line: number;
  /** A dependency version this engine resolved from the manifest: `line` is not its own. */
  resolvedBy?: string;
  /** What the reviewer could not establish; absent when not stated. */
  missing?: string;
}

/**
 * The review ledger of a run: for findings and hotspots, how many records
 * have a verdict and how many nobody has looked at, by rule. Suppressed
 * records are left out (they are listed on their own). A record counts as
 * reviewed when it carries a `review` (the run store adds it from
 * verdicts.json); in a report written by the scan nothing is reviewed yet.
 */
export interface TriageCoverage {
  findings: TriageKindCount;
  hotspots: TriageKindCount;
  /** Reviewed records whose status is still needs_review or proof_gap. */
  open: number;
  /** Records whose current decision an independent reviewer has checked. */
  independentlyReviewed: number;
  /** Suppressed records, not part of the ledger. */
  suppressed: number;
  /** Records an independent reviewer disputed at some point. */
  disputed: number;
  /** Records whose dispute is still open (status needs_review). */
  disputesOpen: number;
  proofGaps: ProofGapItem[];
}

function triageKind(records: readonly Finding[]): TriageKindCount {
  const byRule = new Map<string, TriageRuleCount>();
  let reviewed = 0;
  for (const finding of records) {
    const group = byRule.get(finding.ruleId) ?? { ruleId: finding.ruleId, total: 0, reviewed: 0, unreviewed: 0 };
    group.total += 1;
    if (finding.review) {
      group.reviewed += 1;
      reviewed += 1;
    } else {
      group.unreviewed += 1;
    }
    byRule.set(finding.ruleId, group);
  }
  return {
    total: records.length,
    reviewed,
    unreviewed: records.length - reviewed,
    byRule: [...byRule.values()].sort(
      (a, b) => b.unreviewed - a.unreviewed || b.total - a.total || a.ruleId.localeCompare(b.ruleId),
    ),
  };
}

export function triageCoverage(
  findings: readonly Finding[],
  hotspots: readonly Finding[] = [],
): TriageCoverage {
  const counted = (finding: Finding): boolean => finding.status !== "suppressed";
  const all = [...findings, ...hotspots];
  const ledger = all.filter(counted);
  return {
    findings: triageKind(findings.filter(counted)),
    hotspots: triageKind(hotspots.filter(counted)),
    open: ledger.filter(
      (finding) => finding.review && (finding.status === "needs_review" || finding.status === "proof_gap"),
    ).length,
    independentlyReviewed: ledger.filter((finding) => finding.review?.independentlyReviewed === true).length,
    suppressed: all.length - ledger.length,
    disputed: ledger.filter((finding) => finding.review?.disputed === true).length,
    disputesOpen: ledger.filter((finding) => finding.review?.disputeOpen === true).length,
    proofGaps: ledger
      .filter((finding) => finding.status === "proof_gap")
      .sort(
        (a, b) =>
          SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
          a.file.localeCompare(b.file) ||
          a.startLine - b.startLine,
      )
      .map((finding) => ({
        id: finding.id,
        kind: finding.kind,
        severity: finding.severity,
        ruleId: finding.ruleId,
        file: finding.file,
        line: finding.startLine,
        ...(finding.resolvedBy ? { resolvedBy: finding.resolvedBy } : {}),
        ...(finding.review?.missing ? { missing: finding.review.missing } : {}),
      })),
  };
}

function dismissedSummary(
  all: readonly Finding[],
  atFailOn: (finding: Finding) => boolean,
): FindingSummary["reductions"]["dismissed"] {
  const dismissed = all.filter((finding) => finding.status === "false_positive");
  const serious = dismissed.filter(atFailOn);
  const reviewers = new Set<string>();
  let unnamed = 0;
  for (const finding of serious) {
    const label = dismissedBy(finding);
    if (label) reviewers.add(label);
    else unnamed += 1;
  }
  return {
    total: dismissed.length,
    atFailOn: serious.length,
    reviewers: [...reviewers].sort(),
    unnamed,
  };
}

/** The exit-code rule: active, severity >= failOn, confidence >= minConfidence, new when a baseline is active. */
export function countsTowardExitCode(
  finding: Finding,
  options: CountOptions = {},
): boolean {
  if (!isActionable(finding)) return false;
  if (finding.kind === "hotspot") return false;
  if (finding.category === "license" && options.failOnLicense !== true) return false;
  if (!severityAtLeast(finding.severity, options.failOn ?? "high")) return false;
  const confidence = applyVerdictConfidence(finding).confidence;
  if (!confidenceAtLeast(confidence, options.minConfidence ?? "medium")) {
    return false;
  }
  if (options.newOnly && finding.baselineState === "existing") return false;
  return true;
}

export function summarizeFindings(
  rawFindings: readonly Finding[],
  rawHotspots: readonly Finding[] = [],
  options: CountOptions = {},
): FindingSummary {
  // A reviewer's confirmed / likely verdict outranks the scan's lowering.
  // License policy findings are counted on their own (`licenses`).
  const findings = rawFindings
    .filter((finding) => finding.category !== "license")
    .map(applyVerdictConfidence);
  const licenseFindings = rawFindings
    .filter((finding) => finding.category === "license")
    .map(applyVerdictConfidence);
  const hotspots = rawHotspots
    .filter((finding) => finding.category !== "license")
    .map(applyVerdictConfidence);
  const minConfidence = options.minConfidence ?? "medium";
  const failOn = options.failOn ?? "high";
  const newOnly = Boolean(options.newOnly);
  const failOnLicense = options.failOnLicense === true;
  const active = findings.filter(isActionable);
  const headline = active.filter((finding) =>
    confidenceAtLeast(finding.confidence, minConfidence),
  );
  const low = active.filter(
    (finding) => !confidenceAtLeast(finding.confidence, minConfidence),
  );

  const bySeverity = zeroSeverities();
  const byCategory = zeroCategories();
  const matrix = {
    code: zeroSeverities(),
    secrets: zeroSeverities(),
    config: zeroSeverities(),
    dependencies: zeroSeverities(),
  };
  for (const finding of headline) {
    const category = headlineCategory(finding);
    bySeverity[finding.severity] += 1;
    byCategory[category] += 1;
    matrix[category][finding.severity] += 1;
  }

  const lowByCategory = zeroCategories();
  for (const finding of low) lowByCategory[headlineCategory(finding)] += 1;
  const lowDependencies = countDependencies(
    low.filter((finding) => finding.category === "sca"),
  );

  const lowered = {
    total: 0,
    outOfHeadline: 0,
    pathContext: 0,
    placeholder: 0,
    devDependency: 0,
    optionalDependency: 0,
    other: 0,
  };
  const pathContext: Record<string, number> = {};
  const demoted = {
    total: 0,
    pathContext: 0,
    placeholder: 0,
    devDependency: 0,
    optionalDependency: 0,
    other: 0,
  };
  const setAside: Finding[] = [];
  const activeBySeverity = zeroSeverities();
  const activeByConfidence: Record<Confidence, number> = { high: 0, medium: 0, low: 0 };
  for (const finding of active) {
    activeBySeverity[finding.severity] += 1;
    activeByConfidence[finding.confidence] += 1;
    const context = pathContextOf(finding);
    if (context) pathContext[context] = (pathContext[context] ?? 0) + 1;
    if (!confidenceWasLowered(finding)) continue;
    lowered.total += 1;
    const original = confidenceOriginalOf(finding);
    const reasons = adjustmentsOf(finding);
    if (
      !confidenceAtLeast(finding.confidence, minConfidence) &&
      (!original || confidenceAtLeast(original, minConfidence))
    ) {
      lowered.outOfHeadline += 1;
      // Would it count toward the exit code with the reported confidence?
      if (
        finding.kind !== "hotspot" &&
        severityAtLeast(finding.severity, failOn) &&
        !(newOnly && finding.baselineState === "existing")
      ) {
        demoted.total += 1;
        let known = false;
        const bump = (key: "pathContext" | "placeholder" | "devDependency" | "optionalDependency", prefix: string): void => {
          if (reasons.some((reason) => reason.startsWith(prefix))) {
            demoted[key] += 1;
            known = true;
          }
        };
        bump("pathContext", "path-context");
        bump("placeholder", "placeholder");
        // The other judgements a secret detector makes from the value or the
        // name, undone by the same flag.
        if (!reasons.some((reason) => reason.startsWith("placeholder"))) {
          bump("placeholder", "unlikely-value");
          if (!reasons.includes("unlikely-value")) bump("placeholder", "test-name");
        }
        bump("devDependency", "dev-dependency");
        bump("optionalDependency", "optional-dependency");
        if (!known) demoted.other += 1;
      }
      if (
        finding.category === "sca" &&
        reasons.some(
          (reason) => reason === "dev-dependency" || reason === "optional-dependency",
        )
      ) {
        setAside.push(finding);
      }
    }
    let known = false;
    if (reasons.some((reason) => reason.startsWith("path-context"))) {
      lowered.pathContext += 1;
      known = true;
    }
    // With the other judgements of the value and the name, as in `demoted`.
    if (reasons.some((reason) => reason.startsWith("placeholder") || reason === "unlikely-value" || reason === "test-name")) {
      lowered.placeholder += 1;
      known = true;
    }
    if (reasons.some((reason) => reason.startsWith("dev-dependency"))) {
      lowered.devDependency += 1;
      known = true;
    }
    if (reasons.some((reason) => reason.startsWith("optional-dependency"))) {
      lowered.optionalDependency += 1;
      known = true;
    }
    if (!known) lowered.other += 1;
  }

  const setAsideCount = countDependencies(setAside);
  const all = [...findings, ...hotspots];
  const suppressedAll = all.filter((finding) => finding.status === "suppressed");
  const inline = suppressedAll.filter(
    (finding) => finding.suppression?.source === "inline",
  ).length;
  const licenseCounting = licenseFindings.filter((finding) =>
    countsTowardExitCode(finding, { minConfidence, failOn, newOnly, failOnLicense }),
  ).length;
  const counting =
    findings.filter((finding) =>
      countsTowardExitCode(finding, { minConfidence, failOn, newOnly }),
    ).length + licenseCounting;
  let licenses: LicenseSummary | undefined;
  if (licenseFindings.length > 0 || failOnLicense) {
    const activeLicenses = licenseFindings.filter(isActionable);
    const bySeverity = zeroSeverities();
    const byRule = { denied: 0, review: 0, unknown: 0 };
    for (const finding of activeLicenses) {
      bySeverity[finding.severity] += 1;
      if (finding.ruleId === "license-denied") byRule.denied += 1;
      else if (finding.ruleId === "license-review") byRule.review += 1;
      else byRule.unknown += 1;
    }
    licenses = {
      active: activeLicenses.length,
      byRule,
      bySeverity,
      counting: licenseCounting,
      failOnLicense,
    };
  }
  const controls = options.controls ?? {};
  const atFailOn = (finding: Finding): boolean =>
    finding.kind !== "hotspot" && severityAtLeast(finding.severity, failOn);
  const existing = newOnly
    ? active.filter((finding) => finding.baselineState === "existing")
    : [];
  const byIgnoreFile = suppressedAll.filter(
    (finding) =>
      finding.suppression?.source !== "inline" &&
      finding.suppression?.source !== "sarif" &&
      finding.suppression?.source !== "vex",
  );
  const bySarif = suppressedAll.filter((finding) => finding.suppression?.source === "sarif").length;
  const byVex = suppressedAll.filter((finding) => finding.suppression?.source === "vex");
  const byRepositoryVex = byVex.filter((finding) => finding.vex?.origin !== "operator");
  const byInline = suppressedAll.filter((finding) => finding.suppression?.source === "inline");
  // Hotspots never count, so a hotspot whose suppression a review overrode
  // is back in the hotspot list, not "counted again".
  const overridden = findings.filter(suppressionOverridden);
  const vexOverridden = overridden.filter(
    (finding) => finding.suppression?.source === "vex" && finding.vex?.origin !== "operator",
  );
  const vexOverriddenFromRepository = vexOverridden.length;

  return {
    thresholds: { minConfidence, failOn, newOnly, ...(failOnLicense ? { failOnLicense: true } : {}) },
    ...(licenses ? { licenses } : {}),
    headline: { total: headline.length, bySeverity, byCategory, matrix },
    dependencies: countDependencies(
      headline.filter((finding) => finding.category === "sca"),
    ),
    dependenciesSetAside: {
      advisories: setAsideCount.advisories,
      vulnerablePackages: setAsideCount.vulnerablePackages,
    },
    active: {
      total: active.length,
      bySeverity: activeBySeverity,
      byConfidence: activeByConfidence,
    },
    lowConfidence: {
      total: low.length,
      byCategory: lowByCategory,
      dependencies: {
        advisories: lowDependencies.advisories,
        vulnerablePackages: lowDependencies.vulnerablePackages,
      },
    },
    hotspots: hotspots.filter(isActionable).length,
    suppressed: {
      total: suppressedAll.length,
      ignoreFile: suppressedAll.length - inline - bySarif - byVex.length,
      inline,
      ...(bySarif > 0 ? { imported: bySarif } : {}),
      ...(byVex.length > 0 ? { vex: byVex.length } : {}),
      ...(overridden.length > 0 ? { overridden: overridden.length } : {}),
    },
    falsePositives: all.filter((finding) => finding.status === "false_positive")
      .length,
    confidenceLowered: lowered,
    pathContext,
    reductions: {
      demoted,
      baseline: {
        fromRepository: controls.baselineFromRepository === true,
        existing: existing.length,
        atFailOn: existing.filter(
          (finding) => atFailOn(finding) && confidenceAtLeast(finding.confidence, minConfidence),
        ).length,
      },
      ignoreFile: {
        fromRepository: controls.ignoreFileFromRepository === true,
        suppressed: byIgnoreFile.length,
        atFailOn: byIgnoreFile.filter(atFailOn).length,
      },
      inline: { suppressed: byInline.length, atFailOn: byInline.filter(atFailOn).length },
      ...(byVex.length > 0 || vexOverriddenFromRepository > 0
        ? {
            vex: {
              suppressed: byVex.length,
              fromRepository: byRepositoryVex.length,
              // Of every record the repository's VEX tried to suppress,
              // including those a confirmed review counted again.
              atFailOn: byRepositoryVex.filter(atFailOn).length + vexOverridden.filter(atFailOn).length,
              ...(vexOverriddenFromRepository > 0 ? { overriddenFromRepository: vexOverriddenFromRepository } : {}),
            },
          }
        : {}),
      ...(overridden.length > 0
        ? {
            suppressionOverridden: {
              total: overridden.length,
              ids: overridden.map((finding) => finding.id),
              ...(overridden.some(isFloatingResolved)
                ? { notCounted: overridden.filter(isFloatingResolved).map((finding) => finding.id) }
                : {}),
            },
          }
        : {}),
      dismissed: dismissedSummary(all, atFailOn),
      toolOutputFiles: controls.toolOutputFiles ?? 0,
      excludedSourceFiles: controls.excludedSourceFiles ?? {
        total: 0,
        truncated: false,
        byDirectory: {},
      },
      untrusted: controls.untrusted === true,
    },
    exitCode: { counting, code: counting > 0 ? 1 : 0 },
  };
}

// ---------------------------------------------------------------------------
// Run policy
//
// The thresholds and switches a scan ran with are recorded once, in the args
// of run.json, and read back through `runPolicy` by every renderer and every
// later command (`report`, `status`, the MCP tools). Nothing else decides
// which thresholds a number is computed with.
// ---------------------------------------------------------------------------

export interface RunPolicy {
  /** `--fail-on`. */
  failOn: Severity;
  /** `--min-confidence`. */
  minConfidence: Confidence;
  /** `--fail-on-existing`. */
  failOnExisting: boolean;
  /** A baseline file was applied to the run. */
  baselineUsed: boolean;
  /** `--include-tests`. */
  includeTests: boolean;
  /** `--include-dev`. */
  includeDev: boolean;
  /** `--no-inline-ignore`. */
  noInlineIgnore: boolean;
  /** Engines selected for the run. */
  engines: string[];
  /** `--fail-on-license`; present (true) only when the run was scanned with it. */
  failOnLicense?: true;
}

function recordOf(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

/**
 * The policy of a run, from run.json (`args`) or from the `run` object of
 * findings.json (the same fields at the top level). Missing or invalid values
 * fall back to the scan defaults, so runs written by older versions still
 * render.
 */
export function runPolicy(run: Record<string, unknown>): RunPolicy {
  const args = recordOf(run.args);
  const pick = (key: string): unknown => (key in args ? args[key] : run[key]);
  const failOn = pick("failOn");
  const minConfidence = pick("minConfidence");
  const baselineUsed = pick("baselineUsed");
  const noInlineIgnore = pick("noInlineIgnore");
  const engines = pick("engines");
  return {
    failOn: (SEVERITIES as readonly unknown[]).includes(failOn) ? (failOn as Severity) : "high",
    minConfidence: (CONFIDENCES as readonly unknown[]).includes(minConfidence)
      ? (minConfidence as Confidence)
      : "medium",
    failOnExisting: pick("failOnExisting") === true,
    baselineUsed: typeof baselineUsed === "boolean" ? baselineUsed : Boolean(run.baseline),
    includeTests: pick("includeTests") === true,
    includeDev: pick("includeDev") === true,
    noInlineIgnore:
      typeof noInlineIgnore === "boolean" ? noInlineIgnore : pick("inlineIgnore") === false,
    engines: Array.isArray(engines)
      ? engines.filter((engine): engine is string => typeof engine === "string")
      : [],
    ...(pick("failOnLicense") === true ? { failOnLicense: true as const } : {}),
  };
}

/** Options of the counting model for a run policy. */
export function countOptionsOf(policy: RunPolicy): Required<Omit<CountOptions, "controls">> {
  return {
    failOn: policy.failOn,
    minConfidence: policy.minConfidence,
    newOnly: policy.baselineUsed && !policy.failOnExisting,
    failOnLicense: policy.failOnLicense === true,
  };
}

/** The summary of a run: its findings counted with its own recorded policy. */
export function summarizeRun(
  run: Record<string, unknown>,
  findings: readonly Finding[],
  hotspots: readonly Finding[] = [],
): FindingSummary {
  const summary = summarizeFindings(findings, hotspots, {
    ...countOptionsOf(runPolicy(run)),
    controls: repositoryControlsOf(run),
  });
  const imports = importSummaryOf(run, findings);
  return imports ? { ...summary, imports } : summary;
}

/** Import counts of a run, when it imported SARIF files. */
function importSummaryOf(run: Record<string, unknown>, findings: readonly Finding[]): ImportSummary | undefined {
  const args = (run.args ?? {}) as { imports?: unknown };
  const sources = Array.isArray(args.imports) ? (args.imports as Array<{ imported?: unknown }>) : [];
  let merged = 0;
  let standalone = 0;
  for (const finding of findings) {
    const engines = findingEngines(finding);
    if (!engines.some((engine) => engine.startsWith("import:"))) continue;
    if (engines.every((engine) => engine.startsWith("import:"))) standalone += 1;
    else merged += 1;
  }
  if (sources.length === 0 && merged + standalone === 0) return undefined;
  const results = sources.reduce((sum, source) => sum + (typeof source?.imported === "number" ? source.imported : 0), 0);
  return { results, findings: merged + standalone, merged, standalone };
}

/**
 * The count fields of run.json, findings.json (`run`), `status` and
 * `report --format summary`. The older names are kept for readers of those
 * files; every value comes from the one summary:
 *
 * - `findings` / `findingCounts`: the headline (active findings at confidence
 *   >= `--min-confidence`), total and by severity;
 * - `confidenceCounts`: all active findings by confidence;
 * - `lowConfidenceCandidates`, `hotspotCount` (active hotspots),
 *   `suppressedCount`, `falsePositiveCount`.
 */
export function summaryCountFields(summary: FindingSummary): {
  findings: number;
  findingCounts: Record<Severity, number>;
  confidenceCounts: Record<Confidence, number>;
  lowConfidenceCandidates: number;
  hotspotCount: number;
  suppressedCount: number;
  falsePositiveCount: number;
  summary: FindingSummary;
} {
  return {
    findings: summary.headline.total,
    findingCounts: summary.headline.bySeverity,
    confidenceCounts: summary.active.byConfidence,
    lowConfidenceCandidates: summary.lowConfidence.total,
    hotspotCount: summary.hotspots,
    suppressedCount: summary.suppressed.total,
    falsePositiveCount: summary.falsePositives,
    summary,
  };
}

/** Active findings per confidence adjustment reason. */
export function countAdjustments(findings: readonly Finding[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const finding of findings) {
    if (!isActionable(finding)) continue;
    for (const reason of adjustmentsOf(finding)) {
      counts[reason] = (counts[reason] ?? 0) + 1;
    }
  }
  return counts;
}

/**
 * The `run` object of findings.json for a run.json record: identity, the
 * policy at the top level, baseline and scope. Counts are added by
 * `renderFindingsJson` from the findings themselves.
 */
/** `run.sca.unchecked`, checked field by field; nothing when the run has none. */
function uncheckedOf(run: Record<string, unknown>): { uncheckedDependencies?: UncheckedDependencies[] } {
  const sca = run.sca;
  const list = typeof sca === "object" && sca !== null ? (sca as { unchecked?: unknown }).unchecked : undefined;
  if (!Array.isArray(list)) return {};
  const entries: UncheckedDependencies[] = [];
  for (const item of list.slice(0, 1000)) {
    if (typeof item !== "object" || item === null) continue;
    const { file, count, kind } = item as Record<string, unknown>;
    if (typeof file !== "string" || file.length === 0 || file.length > 1000) continue;
    if (typeof count !== "number" || !Number.isInteger(count) || count < 1 || count > 10_000_000) continue;
    if (kind !== "no-exact-version" && kind !== "maven-unresolved") continue;
    entries.push({ file, count, kind });
  }
  return { uncheckedDependencies: entries };
}

export function findingsJsonRun(run: Record<string, unknown>): Record<string, unknown> {
  const args = recordOf(run.args);
  const { failOnLicense, ...policy } = runPolicy(run);
  return {
    runId: run.runId,
    tool: run.tool,
    startedAt: run.startedAt,
    finishedAt: run.finishedAt,
    durationMs: run.durationMs,
    rulesCount: run.rulesCount,
    profile: typeof args.profile === "string" ? args.profile : "standard",
    offline: args.offline === true,
    ...policy,
    ...(failOnLicense ? { failOnLicense: true } : {}),
    ...(run.repositoryControls ? { repositoryControls: repositoryControlsOf(run) } : {}),
    ...(run.baseline ? { baseline: run.baseline } : {}),
    ...(run.scope ? { scope: run.scope } : {}),
    warnings: Array.isArray(run.warnings) ? run.warnings : [],
    ...uncheckedOf(run),
  };
}

/** What a renderer needs besides run.json. */
export interface ReportInputs {
  findings: Finding[];
  hotspots: Finding[];
  coverage: CoverageReport;
  rules: LoadedRule[];
  reviewStats?: ReportContext["reviewStats"];
  reviewers?: string[];
  agentReviewed?: boolean;
  entryCoverage?: EntryCoverageReport;
}

/**
 * The report context of a run, from its run.json record. The scan and a later
 * `code-audit report <run>` both build the context here, so the cover and
 * SARIF of a run are computed with the thresholds the run was scanned with.
 */
export function buildReportContext(
  run: Record<string, unknown>,
  inputs: ReportInputs,
): ReportContext {
  const args = recordOf(run.args);
  const tool = recordOf(run.tool);
  const policy = runPolicy(run);
  const baseline = recordOf(run.baseline);
  const scope = recordOf(run.scope);
  const number = (value: unknown): number => (typeof value === "number" ? value : 0);
  const fixed = Array.isArray(run.baselineFixed)
    ? (run.baselineFixed as BaselineEntry[])
    : undefined;
  return {
    runId: typeof run.runId === "string" ? run.runId : "",
    target:
      typeof args.root === "string"
        ? args.root
        : typeof args.resolvedRoot === "string"
          ? args.resolvedRoot
          : inputs.coverage.root,
    startedAt: typeof run.startedAt === "string" ? run.startedAt : "",
    finishedAt: typeof run.finishedAt === "string" ? run.finishedAt : "",
    durationMs: number(run.durationMs),
    toolVersion: typeof tool.version === "string" ? tool.version : "",
    nodeVersion: typeof tool.node === "string" ? tool.node : process.version,
    profile: typeof args.profile === "string" ? args.profile : "standard",
    offline: args.offline === true,
    lang: args.lang === "zh" ? "zh" : "en",
    rules: inputs.rules,
    // Confirmed / likely verdicts restore confidence for every renderer.
    findings: inputs.findings.map(applyVerdictConfidence),
    hotspots: inputs.hotspots.map(applyVerdictConfidence),
    coverage: inputs.coverage,
    warnings: Array.isArray(run.warnings)
      ? run.warnings.filter((warning): warning is string => typeof warning === "string")
      : [],
    ...uncheckedOf(run),
    minConfidence: policy.minConfidence,
    failOn: policy.failOn,
    failOnExisting: policy.failOnExisting,
    ...(policy.failOnLicense ? { failOnLicense: true } : {}),
    ...(isDependencySummary(run.dependencies) ? { dependencies: run.dependencies } : {}),
    ...(policy.baselineUsed
      ? {
          baseline: {
            path: typeof baseline.path === "string" ? baseline.path : "",
            entries: number(baseline.entries),
            new: number(baseline.new),
            existing: number(baseline.existing),
            fixed: number(baseline.fixed),
          },
          ...(fixed ? { baselineFixed: fixed } : {}),
        }
      : {}),
    ...(typeof scope.since === "string"
      ? { scope: { since: scope.since, changedFiles: number(scope.changedFiles) } }
      : {}),
    ...(run.pathContext ? { pathContext: run.pathContext as Record<string, number> } : {}),
    repositoryControls: repositoryControlsOf(run),
    ...(inputs.reviewStats ? { reviewStats: inputs.reviewStats } : {}),
    ...(inputs.reviewers ? { reviewers: inputs.reviewers } : {}),
    ...(inputs.agentReviewed !== undefined ? { agentReviewed: inputs.agentReviewed } : {}),
    ...(inputs.entryCoverage ? { entryCoverage: inputs.entryCoverage } : {}),
  };
}

/** The summary a renderer shows for a report context. */
export function summarizeContext(context: ReportContext): FindingSummary {
  return summarizeFindings(context.findings, context.hotspots ?? [], {
    minConfidence: context.minConfidence ?? "medium",
    failOn: context.failOn ?? "high",
    newOnly: Boolean(context.baseline) && !context.failOnExisting,
    ...(context.failOnLicense ? { failOnLicense: true } : {}),
    ...(context.repositoryControls ? { controls: context.repositoryControls } : {}),
  });
}

/** A run.json `dependencies` block of the expected shape (older runs have none). */
function isDependencySummary(value: unknown): value is DependencySummary {
  const record = recordOf(value);
  const licenses = recordOf(record.licenses);
  return (
    typeof record.components === "number" &&
    typeof record.occurrences === "number" &&
    typeof record.direct === "number" &&
    typeof record.transitive === "number" &&
    typeof licenses.declared === "number" &&
    typeof licenses.missing === "number" &&
    Array.isArray(licenses.top)
  );
}

// ---------------------------------------------------------------------------
// Top risks
// ---------------------------------------------------------------------------

export interface TopRiskLimits {
  /** Entries shown. */
  total: number;
  /** Dependency entries (one per package@version) among them. */
  dependencies: number;
  /** Entries of one rule among them. */
  perRule: number;
}

export const TOP_RISK_LIMITS: TopRiskLimits = { total: 10, dependencies: 3, perRule: 2 };

/**
 * Pick the top risks from entries that are already in risk order (severity
 * first). The order is kept; an entry is passed over when the list already
 * holds `dependencies` dependency entries or `perRule` entries of its rule,
 * so one long advisory list or one noisy rule cannot fill the list. When that
 * leaves the list short, the entries passed over fill the remaining places,
 * again in risk order.
 */
export function selectTopRisks<T>(
  ordered: readonly T[],
  describe: (entry: T) => { dependency: boolean; ruleId: string },
  limits: TopRiskLimits = TOP_RISK_LIMITS,
): { shown: T[]; capped: number } {
  const picked = new Set<number>();
  let dependencies = 0;
  const perRule = new Map<string, number>();
  for (let index = 0; index < ordered.length && picked.size < limits.total; index += 1) {
    const { dependency, ruleId } = describe(ordered[index] as T);
    if (dependency) {
      if (dependencies >= limits.dependencies) continue;
      dependencies += 1;
    } else {
      const count = perRule.get(ruleId) ?? 0;
      if (count >= limits.perRule) continue;
      perRule.set(ruleId, count + 1);
    }
    picked.add(index);
  }
  let capped = 0;
  const lastPicked = Math.max(-1, ...picked);
  for (let index = 0; index < lastPicked; index += 1) {
    if (!picked.has(index)) capped += 1;
  }
  for (let index = 0; index < ordered.length && picked.size < limits.total; index += 1) {
    picked.add(index);
  }
  return {
    shown: ordered.filter((_, index) => picked.has(index)),
    capped,
  };
}

// ---------------------------------------------------------------------------
// Vulnerable packages: one entry per package@version per lockfile.
// ---------------------------------------------------------------------------

export interface VulnerablePackage {
  package: string;
  ecosystem: string;
  installed: string;
  file: string;
  line: number;
  scope: "runtime" | "optional" | "dev" | "unknown";
  relation: "direct" | "transitive" | "unknown";
  /** Advisories of this package, highest severity first. */
  advisories: Finding[];
  maxSeverity: Severity;
  maxConfidence: Confidence;
  /** Advisory ids, highest severity first, without duplicates. */
  advisoryIds: string[];
  /** "—" when no fixed version is known, and always for a malicious package. */
  recommendedUpgrade: string;
  /** The same recommendation with the size of each step; absent for a malicious package. */
  upgrade?: UpgradePlan;
  /**
   * An advisory says the package itself is malicious (`advisoryKind`): no
   * upgrade is recommended, whatever fixed versions its advisories carry.
   */
  malicious: boolean;
  /** Ids of the advisories that say so, in the order of `advisoryIds`. */
  maliciousIds: string[];
  /** Highest fixed version of those advisories: per OSV, the first release without the malicious code. */
  maliciousCleanVersion?: string;
}

/** True for a dependency finding about a malicious package. */
export function isMaliciousPackageFinding(finding: Finding): boolean {
  return finding.category === "sca" && finding.advisoryKind === "malicious-package";
}

const SCOPE_RANK: Record<VulnerablePackage["scope"], number> = {
  runtime: 0,
  unknown: 1,
  optional: 2,
  dev: 3,
};

function relationOf(finding: Finding): VulnerablePackage["relation"] {
  const text = finding.dependencyPath ?? "";
  if (/\btransitive\b/i.test(text)) return "transitive";
  if (/\bdirect\b/i.test(text)) return "direct";
  return "unknown";
}

/** The row a dependency finding belongs to: file, package and version. */
function packageGroupKey(finding: Finding): string {
  return `${finding.file}\u0000${packageKey(finding)}`;
}

export function groupVulnerablePackages(
  findings: readonly Finding[],
): VulnerablePackage[] {
  const groups = new Map<string, VulnerablePackage>();
  for (const finding of findings) {
    if (finding.category !== "sca") continue;
    const key = packageGroupKey(finding);
    let group = groups.get(key);
    if (!group) {
      group = {
        package: finding.package ?? finding.evidence,
        ecosystem: finding.ecosystem ?? "",
        installed: finding.installedVersion ?? "—",
        file: finding.file,
        line: finding.startLine,
        scope: finding.dependencyScope ?? "unknown",
        relation: relationOf(finding),
        advisories: [],
        maxSeverity: finding.severity,
        maxConfidence: finding.confidence,
        advisoryIds: [],
        recommendedUpgrade: "—",
        malicious: false,
        maliciousIds: [],
      };
      groups.set(key, group);
    }
    group.advisories.push(finding);
    const scope = finding.dependencyScope ?? "unknown";
    if (SCOPE_RANK[scope] < SCOPE_RANK[group.scope]) group.scope = scope;
    const relation = relationOf(finding);
    if (relation === "direct" || group.relation === "unknown") {
      group.relation = relation === "unknown" ? group.relation : relation;
    }
    if (SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[group.maxSeverity]) {
      group.maxSeverity = finding.severity;
    }
    if (
      CONFIDENCE_ORDER[finding.confidence] > CONFIDENCE_ORDER[group.maxConfidence]
    ) {
      group.maxConfidence = finding.confidence;
    }
  }
  for (const group of groups.values()) {
    group.advisories.sort(
      (a, b) =>
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        (a.advisoryId ?? a.ruleId).localeCompare(b.advisoryId ?? b.ruleId),
    );
    const compare = versionComparator(group.ecosystem);
    const fixes = new Map<string, string>();
    const ids = new Set<string>();
    for (const finding of group.advisories) {
      const advisoryId = finding.advisoryId ?? finding.ruleId;
      ids.add(advisoryId);
      const fixed = finding.fixedVersion;
      if (fixed && group.installed !== "—" && compare(fixed, group.installed) > 0) {
        const previous = fixes.get(advisoryId);
        if (!previous || compare(fixed, previous) < 0) fixes.set(advisoryId, fixed);
      }
    }
    group.advisoryIds = [...ids];
    const malicious = group.advisories.filter(isMaliciousPackageFinding);
    if (malicious.length > 0) {
      // Nothing to upgrade to: the package is removed. The fixed versions of
      // its other advisories do not matter then.
      group.malicious = true;
      group.maliciousIds = [...new Set(malicious.map((finding) => finding.advisoryId ?? finding.ruleId))];
      const clean = maxVersion(
        malicious
          .map((finding) => finding.fixedVersion)
          .filter((fixed): fixed is string => Boolean(fixed) && group.installed !== "—" && compare(fixed as string, group.installed) > 0),
        compare,
      );
      if (clean) group.maliciousCleanVersion = clean;
      continue;
    }
    group.recommendedUpgrade = recommendUpgrade(
      group.installed,
      [...fixes.values()],
      group.ecosystem,
    );
    group.upgrade = planUpgrade(group.installed, fixes, group.advisoryIds, group.ecosystem);
  }
  return [...groups.values()].sort(
    (a, b) =>
      SCOPE_RANK[a.scope] - SCOPE_RANK[b.scope] ||
      SEVERITY_ORDER[b.maxSeverity] - SEVERITY_ORDER[a.maxSeverity] ||
      b.advisories.length - a.advisories.length ||
      a.package.localeCompare(b.package) ||
      a.file.localeCompare(b.file),
  );
}

// ---------------------------------------------------------------------------
// Shared renderings of the summary.
// ---------------------------------------------------------------------------

/**
 * One sentence per way the audited repository reduced what counts toward the
 * exit code or what was scanned, each with its counts and the flag that turns
 * it off. Empty when nothing was reduced. The text holds numbers, thresholds
 * and names from fixed lists only (no file names), so it is safe in a
 * terminal; the labels use backticks for flags, which Markdown renders as
 * code.
 */
/**
 * The warning for findings at severity >= `--fail-on` that a reviewer marked
 * false positive; undefined when there is none. Shown on the report cover and
 * in the terminal, `--ci`, step and MCP summaries, so a review that dismissed
 * serious findings never yields a clean-looking result without saying so.
 */
export function dismissedWarning(summary: FindingSummary, lang: ReportLang = "en"): string | undefined {
  const dismissed = summary.reductions.dismissed;
  if (dismissed.atFailOn === 0) return undefined;
  const l = REPORT_LABELS[lang];
  const shown = dismissed.reviewers.slice(0, 5);
  const names = [...shown];
  if (dismissed.reviewers.length > shown.length) {
    names.push(fmt(l.warnDismissedMore, { n: dismissed.reviewers.length - shown.length }));
  }
  if (dismissed.unnamed > 0 || names.length === 0) names.push(l.dismissedUnnamed);
  return fmt(l.warnDismissed, {
    n: dismissed.atFailOn,
    failOn: summary.thresholds.failOn,
    reviewers: names.join(", "),
  });
}

export function reductionWarnings(summary: FindingSummary, lang: ReportLang = "en"): string[] {
  const l = REPORT_LABELS[lang];
  const { failOn, minConfidence, newOnly } = summary.thresholds;
  const reductions = summary.reductions;
  const lines: string[] = [];
  const demoted = reductions.demoted;
  if (demoted.total > 0) {
    const reasons: string[] = [];
    if (demoted.pathContext > 0) reasons.push(fmt(l.warnDemotedPath, { n: demoted.pathContext }));
    if (demoted.devDependency > 0) reasons.push(fmt(l.warnDemotedDev, { n: demoted.devDependency }));
    if (demoted.optionalDependency > 0) {
      reasons.push(fmt(l.warnDemotedOptional, { n: demoted.optionalDependency }));
    }
    if (demoted.placeholder > 0) reasons.push(fmt(l.warnDemotedPlaceholder, { n: demoted.placeholder }));
    if (demoted.other > 0) reasons.push(fmt(l.warnDemotedOther, { n: demoted.other }));
    lines.push(
      fmt(l.warnDemoted, { n: demoted.total, failOn, minConfidence, reasons: reasons.join("; ") }),
    );
  }
  if (reductions.baseline.fromRepository && newOnly && reductions.baseline.existing > 0) {
    lines.push(
      fmt(l.warnBaseline, {
        n: reductions.baseline.existing,
        m: reductions.baseline.atFailOn,
        failOn,
      }),
    );
  }
  if (reductions.ignoreFile.fromRepository && reductions.ignoreFile.suppressed > 0) {
    lines.push(
      fmt(l.warnIgnoreFile, {
        n: reductions.ignoreFile.suppressed,
        m: reductions.ignoreFile.atFailOn,
        failOn,
      }),
    );
  }
  if (reductions.inline.suppressed > 0) {
    lines.push(
      fmt(l.warnInline, { n: reductions.inline.suppressed, m: reductions.inline.atFailOn, failOn }),
    );
  }
  // A repository-VEX suppression a reviewer overrode is still named here:
  // the repository did try to silence it.
  const repositoryVex = (reductions.vex?.fromRepository ?? 0) + (reductions.vex?.overriddenFromRepository ?? 0);
  if (reductions.vex && repositoryVex > 0) {
    const overriddenVex = reductions.vex.overriddenFromRepository ?? 0;
    lines.push(
      fmt(overriddenVex > 0 ? l.warnVexOverridden : l.warnVex, { n: repositoryVex, m: reductions.vex.atFailOn, k: overriddenVex, failOn }),
    );
  }
  if (reductions.suppressionOverridden && reductions.suppressionOverridden.total > 0) {
    const notCounted = new Set(reductions.suppressionOverridden.notCounted ?? []);
    for (const [label, ids] of [
      [l.warnSuppressionOverridden, reductions.suppressionOverridden.ids.filter((id) => !notCounted.has(id))],
      [l.warnSuppressionOverriddenFloating, reductions.suppressionOverridden.ids.filter((id) => notCounted.has(id))],
    ] as const) {
      if (ids.length === 0) continue;
      const shown = ids.slice(0, 10).map((id) => escapeMarkdown(id, 40));
      const more = ids.length - shown.length;
      lines.push(
        fmt(label, {
          n: ids.length,
          ids: shown.join(", ") + (more > 0 ? ` ${fmt(l.warnDismissedMore, { n: more })}` : ""),
        }),
      );
    }
  }
  if (reductions.toolOutputFiles > 0) {
    lines.push(fmt(l.warnToolOutput, { n: reductions.toolOutputFiles }));
  }
  const dismissed = dismissedWarning(summary, lang);
  if (dismissed) lines.push(dismissed);
  const excluded = reductions.excludedSourceFiles;
  if (excluded.total > 0) {
    const dirs = Object.entries(excluded.byDirectory)
      .filter(([, count]) => count > 0)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 8)
      .map(([name, count]) => `${name.replace(/[^A-Za-z0-9._-]/g, "?").slice(0, 40)}/ ${count}`)
      .join(", ");
    lines.push(
      fmt(excluded.truncated ? l.warnExcludedAtLeast : l.warnExcluded, { n: excluded.total, dirs }),
    );
  }
  return lines;
}

function verdictSentence(summary: FindingSummary, l: Labels, reviewed = false): string {
  const { failOn, minConfidence, newOnly } = summary.thresholds;
  const thresholds = fmt(
    newOnly ? l.verdictThresholdsNewOnly : l.verdictThresholds,
    { failOn, minConfidence },
  );
  const head =
    summary.exitCode.counting === 0
      ? l.verdictPass
      : summary.exitCode.counting === 1
        ? l.verdictFailOne
        : fmt(l.verdictFail, { n: summary.exitCode.counting });
  return fmt(reviewed ? l.verdictLineReviewed : l.verdictLine, {
    head,
    thresholds,
    code: summary.exitCode.code,
  });
}

/**
 * The headline block: verdict line, severity x category table and the
 * separate numbers. The Markdown cover and the CI step summary both use it.
 */
export function renderHeadlineMarkdown(
  summary: FindingSummary,
  lang: ReportLang = "en",
  /** `reviewed`: the run has verdicts or agent-added findings. */
  options: { reviewed?: boolean } = {},
): string[] {
  const l = REPORT_LABELS[lang];
  const { minConfidence } = summary.thresholds;
  const lines: string[] = [];
  lines.push(verdictSentence(summary, l, options.reviewed === true), "");
  const reduced = reductionWarnings(summary, lang);
  if (reduced.length > 0) {
    for (const warning of reduced) lines.push(`> **${l.warningWord}:** ${warning}`, ">");
    lines.pop();
    lines.push("");
  }
  lines.push(`**${fmt(l.headlineHeading, { minConfidence })}**`, "");
  lines.push(
    tableRow([l.category, ...SEVERITIES.map(capitalize), l.total]),
    tableRow(["---", ...SEVERITIES.map(() => "---:"), "---:"]),
  );
  const names: Record<HeadlineCategory, string> = {
    code: l.catCode,
    secrets: l.catSecrets,
    config: l.catConfig,
    dependencies: l.catDependencies,
  };
  for (const category of HEADLINE_CATEGORIES) {
    lines.push(
      tableRow([
        names[category],
        ...SEVERITIES.map((severity) =>
          String(summary.headline.matrix[category][severity]),
        ),
        String(summary.headline.byCategory[category]),
      ]),
    );
  }
  lines.push(
    tableRow([
      `**${l.total}**`,
      ...SEVERITIES.map((severity) => `**${summary.headline.bySeverity[severity]}**`),
      `**${summary.headline.total}**`,
    ]),
    "",
  );
  const dependencies = summary.dependencies;
  if (dependencies.advisories > 0) {
    lines.push(
      `- ${fmt(l.depLine, {
        advisories: dependencies.advisories,
        packages: dependencies.vulnerablePackages,
      })} — ${fmt(l.depScopes, {
        ra: dependencies.byScope.runtime.advisories,
        rp: dependencies.byScope.runtime.vulnerablePackages,
        da: dependencies.byScope.devOptional.advisories,
        dp: dependencies.byScope.devOptional.vulnerablePackages,
        ua: dependencies.byScope.unknown.advisories,
        up: dependencies.byScope.unknown.vulnerablePackages,
      })}`,
    );
  }
  const low = summary.lowConfidence;
  lines.push(
    `- ${fmt(l.lowLine, { minConfidence, n: low.total })}` +
      (low.total > 0
        ? ` — ${fmt(l.lowBreakdown, {
            code: low.byCategory.code,
            secrets: low.byCategory.secrets,
            config: low.byCategory.config,
            advisories: low.dependencies.advisories,
          })}${
            low.dependencies.advisories > 0
              ? ` ${fmt(l.lowPackages, { packages: low.dependencies.vulnerablePackages })}`
              : ""
          }`
        : ""),
    `- ${fmt(l.hotspotLine, { n: summary.hotspots })}`,
  );
  const lowered = summary.confidenceLowered;
  if (lowered.total > 0) {
    lines.push(
      `- ${lowered.total === 1 ? l.loweredLineOne : fmt(l.loweredLine, { n: lowered.total })}: ${fmt(l.loweredReasons, {
        path: lowered.pathContext,
        placeholder: lowered.placeholder,
        dev: lowered.devDependency,
      })}${
        lowered.optionalDependency > 0
          ? ` · ${fmt(l.loweredOptional, { n: lowered.optionalDependency })}`
          : ""
      }${lowered.other > 0 ? ` · ${fmt(l.loweredOther, { n: lowered.other })}` : ""}; ${
        lowered.outOfHeadline > 0
          ? fmt(l.loweredOut, { n: lowered.outOfHeadline })
          : l.loweredNoneOut
      }`,
    );
  }
  if (summary.dependenciesSetAside.advisories > 0) {
    lines.push(
      `- ${fmt(l.devSetAside, {
        advisories: summary.dependenciesSetAside.advisories,
        packages: summary.dependenciesSetAside.vulnerablePackages,
        minConfidence,
        heading: l.depDevHeading,
      })}`,
    );
  }
  const contexts = Object.entries(summary.pathContext).sort();
  if (contexts.length > 0) {
    lines.push(
      `- ${l.pathContextLine}: ${contexts
        .map(([context, count]) => `${escapeMarkdown(context)} ${count}`)
        .join(" · ")}`,
    );
  }
  if (summary.suppressed.total > 0 || summary.falsePositives > 0) {
    lines.push(
      `- ${fmt(summary.suppressed.imported ? l.excludedLineImported : l.excludedLine, {
        suppressed: summary.suppressed.total,
        file: summary.suppressed.ignoreFile,
        inline: summary.suppressed.inline,
        imported: summary.suppressed.imported ?? 0,
        extra: summary.suppressed.vex ? fmt(l.excludedVexPart, { n: summary.suppressed.vex }) : "",
        fp: summary.falsePositives,
      })}`,
    );
  }
  lines.push("", `> ${fmt(l.headlineNote, { minConfidence })}`, "");
  return lines;
}

/** `Baseline: ...` and `Scope: ...` lines of a run, for the terminal and the CI summary. */
export function renderRunScopeText(run: {
  baseline?: { new: number; existing: number; fixed: number };
  scope?: { since: string; changedFiles: number; diffLines?: boolean; diffLinesFiltered?: number };
}): string[] {
  const lines: string[] = [];
  if (run.baseline) {
    lines.push(
      `Baseline: New: ${run.baseline.new} · Existing: ${run.baseline.existing} · Fixed: ${run.baseline.fixed}`,
    );
  }
  if (run.scope) {
    lines.push(
      `Scope: files changed since ${run.scope.since} (${run.scope.changedFiles} ${run.scope.changedFiles === 1 ? "file" : "files"})`,
    );
    if (run.scope.diffLines) {
      const filtered = run.scope.diffLinesFiltered ?? 0;
      lines.push(
        `Scope: changed lines only (--diff-lines); ${filtered} ${filtered === 1 ? "result" : "results"} on unchanged lines of changed files left out`,
      );
    }
  }
  return lines;
}

/** Plain-text summary lines for the terminal (English, no Markdown). */
export function renderSummaryText(summary: FindingSummary): string[] {
  const { minConfidence, failOn, newOnly } = summary.thresholds;
  const severity = summary.headline.bySeverity;
  const category = summary.headline.byCategory;
  const lines: string[] = [
    `Findings: ${summary.headline.total} (critical ${severity.critical}, high ${severity.high}, medium ${severity.medium}, low ${severity.low}, info ${severity.info}) at confidence >= ${minConfidence}`,
    `  by category: code ${category.code}, secrets ${category.secrets}, config/IaC ${category.config}, dependencies ${category.dependencies}`,
  ];
  const dependencies = summary.dependencies;
  if (dependencies.advisories > 0) {
    lines.push(
      `  dependencies: advisories ${dependencies.advisories}, vulnerable packages ${dependencies.vulnerablePackages}; advisories/packages by scope: runtime ${dependencies.byScope.runtime.advisories}/${dependencies.byScope.runtime.vulnerablePackages}, dev/optional ${dependencies.byScope.devOptional.advisories}/${dependencies.byScope.devOptional.vulnerablePackages}, unknown ${dependencies.byScope.unknown.advisories}/${dependencies.byScope.unknown.vulnerablePackages}`,
    );
  }
  const low = summary.lowConfidence;
  lines.push(
    `Low-confidence candidates: ${low.total} (not counted above` +
      (low.total > 0
        ? `; code ${low.byCategory.code}, secrets ${low.byCategory.secrets}, config/IaC ${low.byCategory.config}, dependency advisories ${low.dependencies.advisories})`
        : ")"),
    `Hotspots: ${summary.hotspots} (not counted above)`,
  );
  if (summary.imports) {
    lines.push(
      `Imported SARIF: ${summary.imports.results} result(s) in ${summary.imports.findings} finding(s): ${summary.imports.merged} merged into code-audit findings, ${summary.imports.standalone} standalone`,
    );
  }
  const lowered = summary.confidenceLowered;
  if (lowered.total > 0) {
    lines.push(
      `Confidence lowered: ${lowered.total} (path context ${lowered.pathContext}, placeholder value ${lowered.placeholder}, dev dependency ${lowered.devDependency}${lowered.optionalDependency > 0 ? `, optional dependency ${lowered.optionalDependency}` : ""}${lowered.other > 0 ? `, other ${lowered.other}` : ""}); ${lowered.outOfHeadline > 0 ? `${lowered.outOfHeadline} dropped below the threshold (not counted above)` : "none dropped below the threshold"}`,
    );
  }
  if (summary.dependenciesSetAside.advisories > 0) {
    lines.push(
      `Dev/optional dependencies set aside: ${summary.dependenciesSetAside.advisories} advisories in ${summary.dependenciesSetAside.vulnerablePackages} ${summary.dependenciesSetAside.vulnerablePackages === 1 ? "package" : "packages"} (confidence lowered below ${minConfidence}: not counted above, no effect on the exit code; --include-dev counts them at full weight)`,
    );
  }
  if (summary.suppressed.total > 0) {
    lines.push(
      `Suppressed: ${summary.suppressed.total} (ignore file ${summary.suppressed.ignoreFile}, inline comments ${summary.suppressed.inline}${
        summary.suppressed.imported ? `, imported SARIF ${summary.suppressed.imported}` : ""
      }${summary.suppressed.vex ? `, VEX statements ${summary.suppressed.vex}` : ""}); listed in the report`,
    );
  }
  if (summary.falsePositives > 0) {
    lines.push(
      `False positives excluded: ${summary.falsePositives} (each one is listed with reviewer and rationale under "Dismissed by review" in the report)`,
    );
  }
  for (const warning of reductionWarnings(summary, "en")) {
    lines.push(`WARNING: ${warning.replace(/`/g, "")}`);
  }
  const licenses = summary.licenses;
  if (licenses) {
    lines.push(
      `License policy: ${licenses.active} finding(s) (denied ${licenses.byRule.denied}, review ${licenses.byRule.review}, unknown ${licenses.byRule.unknown}); ` +
        (licenses.failOnLicense
          ? `${licenses.counting} count toward the exit code (--fail-on-license)`
          : "not counted above, no effect on the exit code (--fail-on-license counts them)"),
    );
  }
  lines.push(
    `Exit code: ${summary.exitCode.code} - ${summary.exitCode.counting === 1 ? "1 finding counts" : `${summary.exitCode.counting} findings count`} toward the exit code (severity >= ${failOn}, confidence >= ${minConfidence}${newOnly ? ", new since the baseline only" : ""}${summary.thresholds.failOnLicense ? ", license findings included" : ""})`,
  );
  return lines;
}

function capitalize(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

// ---------------------------------------------------------------------------
// Markdown report
// ---------------------------------------------------------------------------

/** Detail blocks (with evidence) shown per rule before the location table starts. */
const DETAIL_BLOCKS_PER_RULE = 3;
/** Rows of the location table per rule; the rest is in findings.json. */
const TABLE_ROWS_PER_RULE = 40;
/** Locations shown inline per rule for low-confidence candidates and hotspots. */
const INLINE_LOCATIONS = 5;
const ADVISORY_IDS_SHOWN = 3;
const ADVISORY_DETAILS_PER_PACKAGE = 10;
const SKIPPED_EXAMPLES = 3;
const WARNINGS_SHOWN = 40;
const FIXED_SHOWN = 100;
/** Rows of the "Dismissed by review" table; the rest is counted. */
const DISMISSED_SHOWN = 500;
/** Rules named per kind in the review coverage lines. */
const TRIAGE_RULE_ROWS = 8;
/** Entries of "Open proof gaps"; the rest is counted. */
const PROOF_GAPS_SHOWN = 3;
/** Entries of "Disputed verdicts"; the rest is counted. */
const DISPUTES_SHOWN = 3;
/** Characters of a `missing` text shown there. */
const PROOF_GAP_TEXT_MAX = 200;
/** Characters of a verdict rationale shown in that table. */
const DISMISSED_RATIONALE_MAX = 300;

/** Longest file path shown in one piece. */
const PATH_TEXT_MAX = 300;

const KNOWN_PATH_CONTEXTS = ["test", "docs", "example", "vendored", "generated"];

function contextTag(finding: Finding): string {
  const context = pathContextOf(finding);
  if (!context) return "";
  const safe = KNOWN_PATH_CONTEXTS.includes(context)
    ? context
    : context.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 20) || "other";
  return ` \`${safe}\``;
}

function locationText(finding: Finding): string {
  // A version an engine resolved from a manifest has no line of its own.
  if (finding.resolvedBy) return `${escapeMarkdown(finding.file, PATH_TEXT_MAX)} (${resolvedText(finding)})${contextTag(finding)}`;
  const copies = IDENTICAL_COPIES.get(finding) ?? [];
  const also =
    copies.length === 0
      ? ""
      : ` (${identicalLabel}: ${copies
          .slice(0, 3)
          .map((copy) => `${escapeMarkdown(copy.file, PATH_TEXT_MAX)}${copy.id ? ` ${escapeMarkdown(copy.id)}` : ""}`)
          .join(", ")}${copies.length > 3 ? `, +${copies.length - 3}` : ""})`;
  return `${escapeMarkdown(finding.file, PATH_TEXT_MAX)}:${finding.startLine}${contextTag(finding)}${also}`;
}

/**
 * "resolved by osv-scanner" (Maven: what the build would install) or
 * "resolved by osv-scanner, not pinned in this project" (a floating version,
 * low confidence). report.md, both languages share it.
 */
function resolvedText(finding: Finding): string {
  const by = `resolved by ${escapeMarkdown(finding.resolvedBy ?? "", 40)}`;
  return /not pinned/.test(finding.dependencyPath ?? "") ? `${by}, not pinned in this project` : by;
}

/** Statuses a reviewer (or `add-finding`) set; `candidate` is the scan's own. */
function verdictStatus(finding: Finding): string | undefined {
  return finding.status === "candidate" || finding.status === "suppressed"
    ? undefined
    : finding.status.replace(/[^a-z_]/g, "");
}

function confidenceText(finding: Finding): string {
  const original = confidenceOriginalOf(finding);
  return original && original !== finding.confidence
    ? `${original} → ${finding.confidence}`
    : finding.confidence;
}

/** Runtime / first-party source ranks before tests, docs, examples and dev dependencies. */
function productionRank(finding: Finding): number {
  if (pathContextOf(finding)) return 2;
  if (finding.category !== "sca") return 0;
  const group = scopeGroup(finding);
  return group === "runtime" ? 0 : group === "unknown" ? 1 : 2;
}

const CATEGORY_RANK: Record<HeadlineCategory, number> = {
  secrets: 0,
  code: 1,
  config: 2,
  dependencies: 3,
};

/**
 * Extensions of programming languages no built-in rule reads. A file with
 * one of them is in the scan (secret detection reads every text file), but
 * its code is not analysed, which a reader of the summary cannot guess from
 * a table that only lists the languages that were.
 */
const UNRULED_SOURCE_EXTENSIONS = new Set([
  "mq4", "mq5", "mqh", "php", "phtml", "rb", "erb", "kt", "kts", "swift", "scala", "dart", "lua",
  "pl", "pm", "r", "m", "mm", "ex", "exs", "erl", "hs", "clj", "cljs", "groovy", "gradle", "vb",
  "vbs", "fs", "fsx", "sql", "bat", "cmd", "sol", "pas", "asm", "zig", "nim", "cr",
  "jl", "cob", "cbl", "f90", "abap", "apex", "trigger", "asp", "aspx", "ashx", "asmx", "ascx", "jsp",
  "cfm", "php5", "cljc", "coffee",
]);

/** Files per extension among scanned source files of languages without rules, most first. */
export function unruledSourceFiles(coverage: CoverageReport): Array<[string, number]> {
  const counts = new Map<string, number>();
  for (const file of coverage.scannedFiles ?? []) {
    if (file.language !== "unknown" || !(file.loc > 0)) continue;
    const base = file.path.slice(file.path.lastIndexOf("/") + 1);
    const dot = base.lastIndexOf(".");
    if (dot <= 0) continue;
    const extension = base.slice(dot + 1).toLowerCase();
    if (!UNRULED_SOURCE_EXTENSIONS.has(extension)) continue;
    counts.set(extension, (counts.get(extension) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

function unruledSourceLine(context: ReportContext, l: Labels): string | undefined {
  const types = unruledSourceFiles(context.coverage);
  if (types.length === 0) return undefined;
  const total = types.reduce((sum, [, count]) => sum + count, 0);
  const shown = types.slice(0, 8).map(([extension, count]) => `\\*.${escapeMarkdown(extension)} ${count}`);
  if (types.length > 8) shown.push(fmt(l.moreItems, { n: types.length - 8 }));
  return `- ${fmt(l.unruledSourceLine, { n: total })} — ${shown.join(" · ")}`;
}

/**
 * Summary lines for what the scan could not look at: dependency entries
 * without an exact version, and source files in languages without rules.
 * Both are in "Coverage and Limitations" too; they are repeated here because
 * a reader who stops after the summary would take silence for a clean result.
 */
function coverageGapLines(context: ReportContext, l: Labels): string[] {
  const lines: string[] = [];
  if (context.offline && (context.coverage.manifests?.length ?? 0) > 0) {
    lines.push(`- **${fmt(l.offlineDependenciesLine, { n: context.coverage.manifests.length })}**`);
  }
  // From the parsers' counts. A run written before these were recorded has
  // the requirements warning only (without the advice, which stays in the
  // Warnings list).
  const unchecked =
    context.uncheckedDependencies !== undefined
      ? context.uncheckedDependencies.map((entry) => uncheckedDependenciesText(entry))
      : context.warnings
          .map((warning) => uncheckedDependenciesWarning(warning))
          .filter((warning): warning is string => warning !== undefined);
  if (unchecked.length > 0 && !context.offline) {
    const shown = unchecked.slice(0, 3).map((warning) => escapeMarkdown(singleLineText(warning, 300)));
    if (unchecked.length > 3) shown.push(fmt(l.moreItems, { n: unchecked.length - 3 }));
    lines.push(`- **${fmt(l.uncheckedDependenciesLine, { n: unchecked.length })}** — ${shown.join("; ")}`);
  }
  const unruled = unruledSourceLine(context, l);
  if (unruled) lines.push(unruled);
  // Results that files with identical content repeat.
  const repeated = [...context.findings, ...(context.hotspots ?? [])].filter(
    (finding) => finding.status !== "suppressed" && (finding.identicalFiles?.length ?? 0) > 0,
  );
  if (repeated.length > 0) {
    const files = new Set(repeated.map((finding) => finding.file));
    lines.push(`- ${fmt(l.identicalFilesLine, { n: repeated.length, files: files.size })}`);
  }
  if (lines.length > 0) lines.push("");
  return lines;
}

/** Severity, then confidence, then production over non-production, then category. */
function compareRisk(a: Finding, b: Finding): number {
  return (
    SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
    CONFIDENCE_ORDER[b.confidence] - CONFIDENCE_ORDER[a.confidence] ||
    productionRank(a) - productionRank(b) ||
    CATEGORY_RANK[headlineCategory(a)] - CATEGORY_RANK[headlineCategory(b)] ||
    a.file.localeCompare(b.file) ||
    a.startLine - b.startLine ||
    a.ruleId.localeCompare(b.ruleId)
  );
}

interface RuleGroup {
  ruleId: string;
  /**
   * Members in risk order; the first one represents the group. A result
   * that files with identical content repeat is in here once
   * (`collapseIdentical`).
   */
  findings: Finding[];
  /** Number of records, the repeats in identical files included. */
  total: number;
  /** Every record of the group, the repeats included: for what is counted. */
  all: Finding[];
}

/**
 * The repeats that a listed record stands for: the same result in files
 * with identical content (`identicalFiles`). Filled by `collapseIdentical`,
 * read by `locationText`. Records are never changed for this.
 */
let IDENTICAL_COPIES = new WeakMap<Finding, Finding[]>();
/** "identical file" in the language of the report being rendered. */
let identicalLabel = "identical file";

/**
 * One entry per result for a list of one rule: a record is dropped when a
 * record before it is the same result in a file with identical content and
 * both are in the same state (confidence, status, verdict, baseline state,
 * path context), so nothing that differs between the copies is hidden.
 */
function collapseIdentical(findings: Finding[]): Finding[] {
  if (!findings.some((finding) => (finding.identicalFiles?.length ?? 0) > 0)) return findings;
  const kept: Finding[] = [];
  const first = new Map<string, Finding>();
  for (const finding of findings) {
    const others = finding.identicalFiles ?? [];
    if (others.length === 0) {
      kept.push(finding);
      continue;
    }
    const files = [finding.file, ...others].sort().join("\n");
    const key = JSON.stringify([
      files,
      identicalResultKey(finding),
      finding.severity,
      finding.confidence,
      finding.status,
      finding.review?.status ?? "",
      finding.baselineState ?? "",
      finding.pathContext ?? "",
    ]);
    const primary = first.get(key);
    if (primary) {
      IDENTICAL_COPIES.set(primary, [...(IDENTICAL_COPIES.get(primary) ?? []), finding]);
      continue;
    }
    first.set(key, finding);
    IDENTICAL_COPIES.delete(finding);
    kept.push(finding);
  }
  return kept;
}

/**
 * Rules whose records each name one package (`dep-typosquat`, the license
 * records): the title of one says nothing about the others.
 */
const PER_PACKAGE_RULES = new Set(["dep-typosquat", "license-denied", "license-review", "license-unknown"]);

/**
 * The group of a finding in report section 2 and the top risks: its rule,
 * except for findings that carry their own title (added or promoted by an
 * agent, or a per-package rule), which group by rule and title, so no title
 * stands for another finding.
 */
function headlineGroupKey(finding: Finding): string {
  return finding.provenance.engine === "agent" || PER_PACKAGE_RULES.has(finding.ruleId)
    ? `${finding.ruleId}\u0000${finding.title}`
    : finding.ruleId;
}

/**
 * The engine of a finding for its detail line. A promoted hotspot is the
 * agent's record, but the scan engine found it: "typosquat hotspot, promoted
 * by the agent" rather than a bare "agent".
 */
function engineText(finding: Finding, l: Labels): string {
  const engine = escapeMarkdown(finding.provenance.engine);
  if (finding.provenance.engine !== "agent" || finding.source !== "hotspot promotion") return engine;
  const from = (finding.provenance as { promotedFrom?: unknown }).promotedFrom;
  return typeof from === "string" && from
    ? fmt(l.enginePromoted, { engine: escapeMarkdown(from.replace(/^builtin-/, ""), 40) })
    : l.enginePromotedUnknown;
}

function groupByRule(findings: Finding[], keyOf: (finding: Finding) => string = (finding) => finding.ruleId): RuleGroup[] {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const key = keyOf(finding);
    const list = groups.get(key);
    if (list) list.push(finding);
    else groups.set(key, [finding]);
  }
  const result: RuleGroup[] = [];
  for (const list of groups.values()) {
    // Risk order, then path: the copy that is listed is the same every time.
    const ordered = [...list].sort((a, b) => compareRisk(a, b) || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.startLine - b.startLine));
    result.push({ ruleId: (list[0] as Finding).ruleId, findings: collapseIdentical(ordered), total: list.length, all: ordered });
  }
  return result.sort(
    (a, b) =>
      compareRisk(a.findings[0] as Finding, b.findings[0] as Finding) ||
      b.findings.length - a.findings.length,
  );
}

function oneLine(value: string, max: number): string {
  return truncate(value.replace(/\s+/g, " ").trim(), max);
}

/**
 * Free text that a reviewer wrote, for report.md: redacted, one line,
 * Markdown-escaped, and with @mentions and bare URLs broken by a zero-width
 * space so a report posted to GitHub neither pings anyone nor links anywhere.
 */
export function neutralizeLinks(value: string): string {
  return value
    .replace(/@(?=[A-Za-z0-9_-])/g, "@​")
    .replace(/\b(https?|ftp|file|mailto)(:)/gi, "$1​$2")
    .replace(/\bwww\./gi, "www​.");
}

function reviewText(value: string, max = PROOF_GAP_TEXT_MAX): string {
  return neutralizeLinks(escapeMarkdown(redactText(singleLineText(value, max)), max + 200));
}

/** Trace steps named per finding in report.md; the rest are counted. */
const TRACE_STEPS_SHOWN = 3;

/** The "Review" cell of a suppressed record in report.md: the verdict, by whom, why. */
function suppressedReviewCell(finding: Finding, l: Labels): string {
  const review = finding.review;
  if (!review) return "—";
  const who = review.reviewer ?? review.actor;
  const head = suppressionOverridden(finding)
    ? finding.kind === "hotspot"
      ? l.suppressionOverriddenHotspotCell
      : isFloatingResolved(finding)
        ? l.suppressionOverriddenFloatingCell
        : l.suppressionOverriddenCell
    : escapeMarkdown(review.status, 20);
  return `${head}${who ? ` (${neutralizeLinks(escapeMarkdown(redactText(who), 80))})` : ""}: ${reviewText(review.rationale, 200)}`;
}

/**
 * The structured evidence of a finding's verdict as one Markdown fragment,
 * appended to the finding's detail line (so reviewed reports stay as long
 * as unreviewed ones). Long lists end in "… N more (see findings.json)".
 */
function reviewSummary(finding: Finding, l: Labels): string {
  const review = finding.review;
  if (!review) return "";
  const parts: string[] = [];
  if (suppressionOverridden(finding)) {
    parts.push(
      `${l.suppressionOverriddenLabel}: ${escapeMarkdown(finding.suppression?.source ?? "", 20)}` +
        (finding.suppression?.source === "vex" && finding.vex?.file ? ` (${escapeMarkdown(finding.vex.file, 120)})` : ""),
    );
  }
  if (review.trace && review.trace.length > 0) {
    const steps = review.trace.slice(0, TRACE_STEPS_SHOWN).map(
      (step) =>
        `${escapeMarkdown(step.file, 120)}:${step.line} (${escapeMarkdown(step.role, 20)}` +
        (step.note ? `: ${reviewText(step.note, 80)}` : "") +
        ")",
    );
    const more = review.trace.length - steps.length;
    parts.push(
      `${l.traceLabel}: ${steps.join(" → ")}` + (more > 0 ? ` ${fmt(l.moreSeeJson, { n: more })}` : ""),
    );
  }
  if (review.control) {
    parts.push(
      `${l.controlLabel}: ${escapeMarkdown(review.control.file, 120)}:${review.control.line} — ${reviewText(review.control.note, 160)}`,
    );
  }
  if (review.missing) parts.push(`${l.missingLabel}: ${reviewText(review.missing, 160)}`);
  if (review.severityOverride) {
    parts.push(
      `${l.severityOverrideLabel}: ${escapeMarkdown(review.severityOverride.severity, 20)} — ${reviewText(review.severityOverride.reason, 160)}`,
    );
  }
  if (review.dissent) parts.push(disputeText(review, l));
  return parts.length > 0 ? ` · ${parts.join(" · ")}` : "";
}

/**
 * Whether the evidence of a dismissal was found, in square brackets. Says
 * "not checked" for quotes recorded before 0.9.2; nothing when there is
 * nothing to look up.
 */
function evidenceCheckText(review: Finding["review"], l: Labels): string {
  const check = review?.evidenceCheck;
  const state = (text: string): string => ` [${l.dismissedEvidence}: ${text}]`;
  if (!check) return (review?.evidenceLines ?? []).length > 0 ? state(l.evidenceUnchecked) : "";
  if (check.result === "not_found") return state(l.evidenceMissing);
  if (check.result === "insufficient") return state(l.evidenceInsufficient);
  if (check.result !== "verified") return state(l.evidenceUnchecked);
  const first = check.quotes?.[0];
  const parts = [
    ...(first ? [fmt(l.evidenceFoundAt, { place: `${singleLineText(first.file, PATH_TEXT_MAX)}:${first.line}` })] : []),
    ...(check.reportedLineOnly ? [l.evidenceReportedLine] : []),
  ];
  return parts.length > 0 ? state(parts.join(", ")) : "";
}

/** "independently reviewed (subagent)" for a verdict that is. */
function independentText(review: Finding["review"], l: Labels): string {
  const person = personText(review, l);
  if (!review?.independentlyReviewed) return person ? ` (${person})` : "";
  const how = review.independentReview?.independence;
  const by = review.independentReview?.reviewer;
  // An agreement that is not the same status (likely for a confirmed
  // decision) is shown, so the decision does not read as confirmed twice.
  const said = review.independentReview?.status;
  const differs = said !== undefined && said !== review.status;
  const detail = [how ? escapeMarkdown(how, 20) : "", differs ? `${l.disputeSaid} ${escapeMarkdown(said, 20)}` : ""].filter(Boolean);
  return (
    ` (${l.independentlyReviewed}` +
    (by ? ` ${fmt(l.independentBy, { label: labelText(by) })}` : "") +
    `${detail.length > 0 ? `: ${detail.join(", ")}` : ""}${person ? `; ${person}` : ""})`
  );
}

/** Writing systems told apart in reviewer labels; Japanese scripts count as one. */
const LABEL_SCRIPTS: Array<[string, RegExp]> = [
  ["Latin", /\p{Script=Latin}/u],
  ["Cyrillic", /\p{Script=Cyrillic}/u],
  ["Greek", /\p{Script=Greek}/u],
  ["CJK", /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u],
  ["Hangul", /\p{Script=Hangul}/u],
  ["Arabic", /\p{Script=Arabic}/u],
  ["Hebrew", /\p{Script=Hebrew}/u],
  ["Devanagari", /\p{Script=Devanagari}/u],
  ["Thai", /\p{Script=Thai}/u],
];

/** Cyrillic and Greek letters that look like Latin ones. */
const LATIN_LOOKALIKES = /^[аеорсухѕіјԁԛԝАВЕКМНОРСТУХЅІЈαοριυνκΑΒΕΖΗΙΚΜΝΟΡΤΥΧ]$/u;

/**
 * Whether a label could pass for another one: letters of more than one
 * script (a Cyrillic `а` inside a Latin name), or Cyrillic or Greek letters
 * that all look like Latin ones (`р` for `p`). A name in one script - Chinese,
 * Russian, Greek, ... - is not.
 */
export function isConfusableLabel(label: string): boolean {
  const scripts = new Set<string>();
  const letters: string[] = [];
  for (const char of label) {
    if (!/\p{L}/u.test(char)) continue;
    letters.push(char);
    const script = LABEL_SCRIPTS.find(([, pattern]) => pattern.test(char))?.[0] ?? "Other";
    scripts.add(script);
  }
  if (scripts.size > 1) return true;
  if (scripts.has("Cyrillic") || scripts.has("Greek")) return letters.every((char) => LATIN_LOOKALIKES.test(char));
  return false;
}

/**
 * A reviewer label for report.md. An ASCII label, or one in a single script
 * made of letters, digits, spaces and `._@:/+()-` (a Chinese name), is shown
 * as written; a confusable one (`isConfusableLabel`) or one with other
 * characters shows them as `?` and is marked `[non-ASCII label]`, so a
 * look-alike of another reviewer's label is visible to the reader.
 */
function labelText(label: string): string {
  // eslint-disable-next-line no-control-regex
  if (!/[^\x00-\x7f]/.test(label)) return reviewText(reviewerLabel(label), 60);
  const plain = /^[\p{L}\p{N} ._@:/+()-]+$/u.test(label.trim());
  if (plain && !isConfusableLabel(label)) {
    return reviewText(redactText(label).replace(/\s+/g, " ").trim().slice(0, 48), 60);
  }
  return `${reviewText(reviewerLabel(label), 60)} [non-ASCII label]`;
}

/** "decided by a person (<label>)" for a human decision. */
function personText(review: Finding["review"], l: Labels): string {
  const person = review?.decidedByPerson;
  return person ? fmt(l.decidedByPerson, { label: labelText(person.reviewer) }) : "";
}

/** The dissent of a disputed verdict: who said what, and whether it is still open. */
function disputeText(review: NonNullable<Finding["review"]>, l: Labels): string {
  const dissent = review.dissent;
  if (!dissent) return "";
  return (
    `${review.disputeOpen ? l.disputeOpen : l.disputeResolved}: ${labelText(dissent.reviewer)} ` +
    `${l.disputeSaid} ${escapeMarkdown(dissent.status, 20)}` +
    (dissent.independence ? ` (${escapeMarkdown(dissent.independence, 20)})` : "") +
    ` — ${reviewText(dissent.rationale, 160)}` +
    (review.decidedByPerson ? ` — ${personText(review, l)}` : "")
  );
}

export function renderMarkdown(input: ReportContext): string {
  // Confirmed / likely verdicts restore confidence (idempotent). License
  // policy findings are listed in their own section, never with the security
  // findings; the summary counts them on their own.
  const allFindings = input.findings.map(applyVerdictConfidence);
  const licenseRecords = allFindings.filter((finding) => finding.category === "license");
  const context: ReportContext = {
    ...input,
    findings: allFindings.filter((finding) => finding.category !== "license"),
    ...(input.hotspots ? { hotspots: input.hotspots.map(applyVerdictConfidence) } : {}),
  };
  const l = REPORT_LABELS[context.lang];
  identicalLabel = l.identicalFile;
  // Nothing of an earlier render is carried over.
  IDENTICAL_COPIES = new WeakMap();
  const minConfidence = context.minConfidence ?? "medium";
  const ruleById = new Map(context.rules.map((rule) => [rule.id, rule]));
  const ruleText = (
    finding: Finding,
  ): { title: string; message: string; remediation: string } => {
    const text = baseRuleText(finding);
    // A current finding that is also in the git history: rotate.
    if (!finding.history || isHistoryEngine(finding.provenance.engine)) return text;
    const plain = text.remediation.replace(` ${HISTORY_ROTATE_NOTE}`, "").replace(HISTORY_ROTATE_NOTE, "");
    const note = context.lang === "zh" ? HISTORY_ROTATE_NOTE_ZH : HISTORY_ROTATE_NOTE;
    return { ...text, remediation: `${plain}${plain ? " " : ""}${note}` };
  };
  const baseRuleText = (
    finding: Finding,
  ): { title: string; message: string; remediation: string } => {
    const rule = ruleById.get(finding.ruleId);
    if (rule) return localizeRule(rule, context.lang);
    // A secret that only the history scan reported.
    if (context.lang === "zh" && isHistoryEngine(finding.provenance.engine)) {
      return {
        title:
          finding.provenance.engine === HISTORY_ENGINE
            ? "Gitleaks（git 历史）：历史提交中的凭据"
            : "TruffleHog（git 历史）：历史提交中的凭据",
        message: finding.provenance.engine === HISTORY_ENGINE ? HISTORY_MESSAGE_ZH : TRUFFLEHOG_HISTORY_MESSAGE_ZH,
        remediation: HISTORY_REMEDIATION_ZH,
      };
    }
    const builtin = context.lang === "zh" ? BUILTIN_FINDING_TEXT_ZH[finding.ruleId] : undefined;
    // Only the detector's own findings: an agent-added finding that reuses
    // the rule id keeps the text its author wrote.
    if (builtin && finding.provenance.engine !== "agent") return builtin;
    return {
      title: finding.title,
      message: finding.message ?? "",
      remediation: finding.remediation,
    };
  };
  /**
   * The heading of a section-2 group (and a top-risk entry): the rule's
   * title, and for a group keyed by its own title (`headlineGroupKey`) that
   * title too when it differs, so an agent's title is never lost and two
   * groups of one rule never share a heading.
   */
  const groupTitle = (first: Finding): string => {
    const title = ruleText(first).title;
    return headlineGroupKey(first) !== first.ruleId && first.title && first.title !== title
      ? `${title}: ${first.title}`
      : title;
  };
  const allHotspots = context.hotspots ?? [];
  const summary = summarizeContext({ ...context, findings: allFindings });
  const active = context.findings.filter(isActionable);
  const headline = active.filter((finding) =>
    confidenceAtLeast(finding.confidence, minConfidence),
  );
  const lowConfidence = active.filter(
    (finding) => !confidenceAtLeast(finding.confidence, minConfidence),
  );
  const headlineCode = headline.filter((finding) => finding.category !== "sca");
  const lowCode = lowConfidence.filter((finding) => finding.category !== "sca");
  const activeSca = active.filter((finding) => finding.category === "sca");
  const packages = groupVulnerablePackages(activeSca);
  // Headline packages as counted on the cover: distinct package@version,
  // merged across the lockfiles that pin them.
  const distinctPackages: Array<VulnerablePackage & { files: number }> = [];
  {
    const byKey = new Map<string, Finding[]>();
    for (const finding of headline) {
      if (finding.category !== "sca") continue;
      const list = byKey.get(packageKey(finding)) ?? [];
      list.push(finding);
      byKey.set(packageKey(finding), list);
    }
    for (const list of byKey.values()) {
      const perFile = groupVulnerablePackages(list);
      const first = perFile[0] as VulnerablePackage;
      const merged = groupVulnerablePackages(
        list.map((finding) => ({ ...finding, file: first.file })),
      )[0] as VulnerablePackage;
      distinctPackages.push({ ...merged, line: first.line, files: perFile.length });
    }
  }
  const scopeLabel: Record<VulnerablePackage["scope"], string> = {
    runtime: l.scopeRuntime,
    dev: l.scopeDev,
    optional: l.scopeOptional,
    unknown: l.scopeUnknown,
  };
  const relationLabel: Record<VulnerablePackage["relation"], string> = {
    direct: l.direct,
    transitive: l.transitive,
    unknown: "—",
  };
  const categoryLabel: Record<HeadlineCategory, string> = {
    code: l.catCode,
    secrets: l.catSecrets,
    config: l.catConfig,
    dependencies: l.catDependency,
  };
  // The size of an upgrade step, as the word shown after a version.
  const sizeNote = (size: UpgradeSize): string =>
    size.kind === "unknown"
      ? l.sizeUnknown
      : size.kind === "major"
        ? l.sizeMajor
        : (size.kind === "minor" ? l.sizeMinor : l.sizePatch) +
          (size.fromPrerelease
            ? `${l.upgradeSep}${l.sizeFromPre}`
            : size.possiblyBreaking
              ? `${l.upgradeSep}${l.sizeZeroX}`
              : "");
  // A version (repository or advisory text: escaped) with notes written here.
  const versionWithNotes = (version: string, notes: string): string =>
    fmt(l.upgradeWrap, { version: escapeMarkdown(version, 80), notes });
  /** The "Recommended upgrade" of a package: each version with the size of the step. */
  const upgradeText = (pkg: VulnerablePackage): string => {
    const plan = pkg.upgrade;
    const recommended = plan?.recommended;
    if (!plan || !recommended) return "—";
    if (plan.sameMajor) {
      const open = plan.sameMajor.leavesOpen.length;
      const same = [
        sizeNote(plan.sameMajor),
        l.upgradeSameMajor,
        ...(open > 0 ? [fmt(l.upgradeOpen, { n: open })] : []),
      ].join(l.upgradeSep);
      return (
        `${versionWithNotes(plan.sameMajor.version, same)} / ` +
        versionWithNotes(recommended.version, `${sizeNote(recommended)}${l.upgradeSep}${l.upgradeFixesAll}`)
      );
    }
    if (plan.noSameMajorFix) {
      return versionWithNotes(
        recommended.version,
        `${sizeNote(recommended)}${l.upgradeSep}${l.upgradeFixesAll}${l.upgradeClause}${l.upgradeNoSameMajor}`,
      );
    }
    return versionWithNotes(recommended.version, sizeNote(recommended));
  };

  const lines: string[] = [];
  const heading = (level: number, text: string): void => {
    lines.push(`${"#".repeat(level)} ${text}`, "");
  };
  let sectionNumber = 0;
  const section = (text: string): void => {
    sectionNumber += 1;
    heading(2, `${sectionNumber}. ${text}`);
  };

  // ---- Title and review state ------------------------------------------
  heading(1, l.title);
  const reviewStats = context.reviewStats;
  // One ledger for every review number of this report: security and license
  // records and hotspots that are not suppressed. A suppressed record is not
  // part of it, with or without a verdict; it is named on its own.
  const triage = triageCoverage([...context.findings, ...licenseRecords], allHotspots);
  const reviewNoteText = reviewStats
    ? `${l.reviewNote}: ${triage.findings.reviewed + triage.hotspots.reviewed} ${l.reviewed} / ` +
      `${triage.findings.unreviewed + triage.hotspots.unreviewed} ${l.unreviewed}` +
      (triage.suppressed > 0 ? ` · ${fmt(l.reviewSuppressedApart, { n: triage.suppressed })}` : "")
    : "";
  // Only a run someone has started to review loses the "not reviewed" line;
  // a verdict on a suppressed record alone is not a review of the ledger.
  const reviewStarted = triage.findings.reviewed + triage.hotspots.reviewed > 0;
  if (!reviewStats || !reviewStarted) {
    lines.push(`> **${l.unverified}**`, ">");
  }
  lines.push(`> ${l.disclaimer}`, "");
  if (reviewStats && reviewStarted) {
    lines.push(
      `> ${reviewNoteText}` +
        (reviewStats.falsePositive > 0
          ? ` (${reviewStats.falsePositive} ${l.falsePositiveExcluded})`
          : ""),
      "",
    );
  }
  // While anything has no verdict the report must not read as a clean bill.
  const unreviewedRecords = triage.findings.unreviewed + triage.hotspots.unreviewed;
  // Only a run someone has started to review gets the banner; a plain scan
  // already says "Candidate results, not reviewed" and keeps its wording.
  const coverLines: string[] = [];
  if (reviewStarted && unreviewedRecords > 0) {
    coverLines.push(
      `> **${fmt(l.reviewIncomplete, {
        findings: triage.findings.unreviewed,
        findingsTotal: triage.findings.total,
        hotspots: triage.hotspots.unreviewed,
        hotspotsTotal: triage.hotspots.total,
      })}**`,
    );
  }
  // A person's decision overrode a dispute between reviewers: say so on the
  // cover, next to any dismissal warning, with the findings it concerns.
  const overridden = [...context.findings, ...allHotspots].filter(
    (finding) => finding.review?.decidedByPerson && finding.review.disputed,
  );
  if (overridden.length > 0) {
    const ids = overridden.slice(0, 5).map((finding) => escapeMarkdown(finding.id));
    coverLines.push(
      `> **${fmt(l.humanOverride, {
        n: overridden.length,
        ids: ids.join(", ") + (overridden.length > ids.length ? `, ${fmt(l.moreSeeJson, { n: overridden.length - ids.length })}` : ""),
      })}**`,
    );
  }
  if (coverLines.length > 0) lines.push(coverLines.join("  \n"), "");
  const noneText =
    reviewStarted && unreviewedRecords > 0 ? fmt(l.noneUnreviewed, { n: unreviewedRecords }) : l.none;
  const noneDependencies = reviewStarted && unreviewedRecords > 0 ? l.noneDependencies : l.none;

  // ---- 1. Executive summary --------------------------------------------
  section(l.summary);
  lines.push(
    ...renderHeadlineMarkdown(summary, context.lang, { reviewed: context.agentReviewed === true }),
    ...coverageGapLines(context, REPORT_LABELS[context.lang]),
  );
  const incompleteHistory = context.coverage.history;
  if (incompleteHistory && (incompleteHistory.status === "failed" || incompleteHistory.status === "partial")) {
    lines.push(
      `> **${l.warningWord}:** ${fmt(l.historyIncomplete, {
        status: escapeMarkdown(incompleteHistory.status),
        detail: escapeMarkdown(singleLineText(incompleteHistory.detail, 300)),
      })}`,
      "",
    );
  }

  // Top risks: one entry per rule or per vulnerable package.
  interface RiskItem {
    representative: Finding;
    count: number;
    text: string;
    dependency: boolean;
    /** Critical and high findings this entry stands for. */
    criticalHigh: number;
  }
  const isCriticalHigh = (finding: Finding): boolean =>
    finding.severity === "critical" || finding.severity === "high";
  const risks: RiskItem[] = [];
  for (const group of groupByRule(headlineCode, headlineGroupKey)) {
    const first = group.findings[0] as Finding;
    const more = group.findings.length - 1;
    risks.push({
      representative: first,
      count: group.total,
      dependency: false,
      criticalHigh: group.all.filter(isCriticalHigh).length,
      text:
        `${categoryLabel[headlineCategory(first)]} — ${escapeMarkdown(groupTitle(first))} — ${locationText(first)}` +
        (more > 0 ? ` (${fmt(l.moreLocations, { n: more })})` : ""),
    });
  }
  for (const pkg of distinctPackages) {
    const first = [...pkg.advisories].sort(compareRisk)[0] as Finding;
    const advisoryCount = pkg.advisoryIds.length;
    risks.push({
      representative: first,
      count: advisoryCount,
      dependency: true,
      criticalHigh: pkg.advisories.filter(isCriticalHigh).length,
      text:
        `${categoryLabel.dependencies} — ${escapeMarkdown(pkg.package)} ${escapeMarkdown(pkg.installed)} (${scopeLabel[pkg.scope]}` +
        (pkg.relation === "unknown" ? "" : `, ${relationLabel[pkg.relation]}`) +
        `): ${advisoryCount} ${advisoryCount === 1 ? l.advisoryWord : l.advisoriesWord}` +
        (pkg.malicious
          ? `, ${l.maliciousRisk}`
          : upgradeText(pkg) === "—"
            ? ""
            : `, ${l.upgradeTo} ${upgradeText(pkg)}`) +
        ` — ${escapeMarkdown(pkg.file)}` +
        (pkg.files > 1 ? ` (${fmt(l.moreLocations, { n: pkg.files - 1 })})` : ""),
    });
  }
  risks.sort(
    (a, b) =>
      compareRisk(a.representative, b.representative) || b.count - a.count,
  );
  heading(3, l.top);
  if (risks.length === 0) {
    lines.push(fmt(l.topNone, { minConfidence }), "");
  } else {
    // Severity first; at most three packages and two entries of one rule, so
    // a long advisory list cannot push code and secret findings out.
    const top = selectTopRisks(risks, (risk) => ({
      dependency: risk.dependency,
      ruleId: risk.representative.ruleId,
    })).shown;
    for (const [index, risk] of top.entries()) {
      const finding = risk.representative;
      const reviewed = verdictStatus(finding);
      lines.push(
        `${index + 1}. **${finding.severity.toUpperCase()}** · ${confidenceText(finding)}${
          reviewed ? ` · ${l.status}: ${reviewed}` : ""
        } · ${risk.text}`,
      );
    }
    lines.push("");
    const more =
      headline.filter(isCriticalHigh).length -
      top.reduce((sum, risk) => sum + risk.criticalHigh, 0);
    if (more > 0) {
      lines.push(more === 1 ? l.topMoreOne : fmt(l.topMore, { n: more }), "");
    }
  }

  // Remediation priorities: what to fix first, as counts.
  if (headline.length > 0) {
    heading(3, l.priorities);
    lines.push(
      tableRow([l.priority, l.codeFindings, l.vulnerablePackages]),
      tableRow(["---", "---:", "---:"]),
    );
    const buckets: Array<[string, Severity[]]> = [
      [l.immediate, ["critical", "high"]],
      [l.thisWeek, ["medium"]],
      [l.thisMonth, ["low", "info"]],
    ];
    for (const [title, severities] of buckets) {
      lines.push(
        tableRow([
          title,
          String(
            headlineCode.filter((finding) => severities.includes(finding.severity))
              .length,
          ),
          String(
            distinctPackages.filter((pkg) => severities.includes(pkg.maxSeverity))
              .length,
          ),
        ]),
      );
    }
    lines.push("");
  }
  lines.push(`> ${l.confidenceNote}`, "");

  const modelLine =
    context.reviewers && context.reviewers.length > 0
      ? `${l.model}: ${l.modelReviewed} (${l.reviewer}: ${context.reviewers
          .map((reviewer) => neutralizeLinks(escapeMarkdown(reviewer)))
          .join(", ")})`
      : context.agentReviewed
        ? `${l.model}: ${l.modelReviewed}`
        : `${l.model}: ${l.modelNone}`;
  heading(3, l.runDetails);
  lines.push(
    `- ${l.target}: \`${escapeMarkdown(context.target)}\``,
    `- ${l.runId}: \`${escapeMarkdown(context.runId)}\` · ${l.date}: ${formatDate(context.startedAt)}`,
    `- ${l.range}: ${escapeMarkdown(context.coverage.root)}`,
    `- ${l.tools}: code-audit ${escapeMarkdown(context.toolVersion)}, Node.js ${escapeMarkdown(context.nodeVersion)} · ${l.scanProfile}: ${escapeMarkdown(context.profile)} · ${l.offline}: ${context.offline ? l.yes : l.no}`,
    `- ${modelLine}`,
  );
  if (context.scope) {
    lines.push(
      `- ${l.scopeNote}: ${fmt(
        context.scope.changedFiles === 1 ? l.scopeChangedOne : l.scopeChanged,
        { ref: escapeMarkdown(context.scope.since), n: context.scope.changedFiles },
      )}`,
    );
  }
  const historyCoverage = context.coverage.history;
  if (historyCoverage) {
    lines.push(
      `- ${l.historyScan}: ${fmt(l.historyScanLine, {
        status: escapeMarkdown(historyCoverage.status),
        range: historyCoverage.range
          ? `\`${escapeMarkdown(historyCoverage.range)}\``
          : l.historyAllRefs,
        detail: escapeMarkdown(singleLineText(historyCoverage.detail, 300)),
      })}`,
    );
  }
  if (context.baseline) {
    lines.push(
      `- ${l.baselineSummary}: ${fmt(l.baselineCounts, {
        new: context.baseline.new,
        existing: context.baseline.existing,
        fixed: context.baseline.fixed,
      })}`,
    );
  }
  if (reviewStats) {
    lines.push(`- ${reviewNoteText}`);
  }
  lines.push("");

  // Review ledger: what has a verdict and what nobody looked at, by rule,
  // then the open proof gaps and the disputed verdicts - one line each, so a
  // reviewed report stays as long as an unreviewed one (findings.json and
  // the summary's `triage` have everything).
  const disputed = [...context.findings, ...allHotspots]
    .filter((finding) => finding.review?.dissent)
    .sort(
      (a, b) =>
        Number(b.review?.disputeOpen === true) - Number(a.review?.disputeOpen === true) ||
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        a.file.localeCompare(b.file) ||
        a.startLine - b.startLine,
    );
  if (triage.findings.total + triage.hotspots.total > 0) {
    const openText =
      triage.open + triage.independentlyReviewed > 0
        ? ` — ${fmt(l.triageOpen, { open: triage.open, independent: triage.independentlyReviewed })}`
        : "";
    // No blank line after this heading: the list follows directly.
    lines.push(`### ${l.triageHeading}${openText}`);
    const kindParts: string[] = [];
    for (const [kind, counts] of [
      [l.triageFindings, triage.findings],
      [l.triageHotspots, triage.hotspots],
    ] as const) {
      const pending = counts.byRule.filter((row) => row.unreviewed > 0);
      const shown = pending
        .slice(0, TRIAGE_RULE_ROWS)
        .map((row) => `\`${escapeMarkdown(row.ruleId, 120)}\` ${row.unreviewed}`);
      kindParts.push(
        fmt(l.triageLine, {
          kind,
          total: counts.total,
          reviewed: counts.reviewed,
          unreviewed: counts.unreviewed,
        }) +
          (shown.length > 0
            ? ` — ${l.triageByRule}: ${shown.join(", ")}` +
              (pending.length > shown.length
                ? `, ${fmt(l.triageMoreRules, { n: pending.length - shown.length })}`
                : "")
            : ""),
      );
    }
    // Both kinds on one line: at most four lines whatever the review holds.
    lines.push(`- ${kindParts.join("; ")}`);
    const openParts: string[] = [];
    if (triage.proofGaps.length > 0) {
      const shown = triage.proofGaps.slice(0, PROOF_GAPS_SHOWN).map(
        (gap) =>
          `**${escapeMarkdown(gap.id)}** ${gap.severity} ${escapeMarkdown(gap.file, 120)}${gap.resolvedBy ? ` (resolved by ${escapeMarkdown(gap.resolvedBy, 40)})` : `:${gap.line}`} — ${l.missingLabel}: ` +
          (gap.missing ? reviewText(gap.missing, PROOF_GAP_TEXT_MAX) : l.proofGapNotStated),
      );
      const more = triage.proofGaps.length - shown.length;
      openParts.push(
        `**${l.proofGapsHeading} (${triage.proofGaps.length})** (${l.proofGapsNote}): ${shown.join("; ")}` +
          (more > 0 ? `; ${fmt(l.moreSeeJson, { n: more })}` : ""),
      );
    }
    if (disputed.length > 0) {
      const shown = disputed.slice(0, DISPUTES_SHOWN).map((finding) => {
        const review = finding.review as NonNullable<Finding["review"]>;
        return (
          `**${escapeMarkdown(finding.id)}** ${finding.severity} ${locationText(finding)} ` +
          `${l.status}: ${escapeMarkdown(finding.status)} (${l.disputeDecision}: ${escapeMarkdown(review.primaryStatus ?? review.status, 20)}), ` +
          disputeText(review, l)
        );
      });
      const more = disputed.length - shown.length;
      openParts.push(
        `**${l.disputesHeading} (${disputed.length})**: ${shown.join("; ")}` +
          (more > 0 ? `; ${fmt(l.moreSeeJson, { n: more })}` : ""),
      );
    }
    // Open proof gaps and disputed verdicts share one line.
    if (openParts.length > 0) lines.push(`- ${openParts.join(" · ")}`);
    lines.push("");
  }

  // Entry coverage: which entry points have recorded conclusions. A few
  // lines whatever the size of the project; the full list is `surface`.
  const entryCoverage = context.entryCoverage;
  if (entryCoverage) {
    lines.push(`### ${l.entryHeading}`);
    const entryText = (item: EntryCoverageReport["unexaminedSample"][number]): string =>
      `**${escapeMarkdown(item.id, 12)}** ${escapeMarkdown(item.text, 100)} — ${escapeMarkdown(item.file, 120)}:${item.line}`;
    if (entryCoverage.unusable) {
      lines.push(`- ${l.entryUnusable}`);
    } else if (entryCoverage.entries === 0 && entryCoverage.unrecognised.length === 0) {
      lines.push(`- ${l.entryNoneListed}`);
    } else if (entryCoverage.entries === 0) {
      lines.push(`- ${fmt(l.entryNone, { languages: entryCoverage.unrecognised.map((name) => escapeMarkdown(name, 40)).join(", ") })}`);
    } else {
      const counts = [fmt(l.entryCounts, {
          entries: entryCoverage.entries,
          complete: entryCoverage.complete,
          partial: entryCoverage.partial,
          unexamined: entryCoverage.unexamined,
        })];
      if (entryCoverage.selfReported > 0) counts.push(fmt(l.entrySelfReported, { n: entryCoverage.selfReported }));
      if (entryCoverage.followUp > 0) counts.push(fmt(l.entryFollowUp, { n: entryCoverage.followUp }));
      if (entryCoverage.addedByReviewer > 0) counts.push(fmt(l.entryAdded, { n: entryCoverage.addedByReviewer }));
      lines.push(`- ${counts.join(" · ")}`);
      const lists: string[] = [];
      for (const [label, sample, total, state] of [
        [l.entryUnexamined, entryCoverage.unexaminedSample, entryCoverage.unexamined, "unexamined"],
        [l.entrySelfReportedList, entryCoverage.selfReportedSample, entryCoverage.selfReported, "self_reported"],
      ] as const) {
        if (sample.length === 0) continue;
        const more = total - sample.length;
        lists.push(`**${label} (${total})**: ${sample.map(entryText).join("; ")}${more > 0 ? `; ${fmt(l.entryMore, { n: more, state })}` : ""}`);
      }
      for (const list of lists) lines.push(`- ${list}`);
    }
    const limits: string[] = [];
    if (entryCoverage.entries > 0 && entryCoverage.unrecognised.length > 0) {
      limits.push(fmt(l.entryUnrecognised, { languages: entryCoverage.unrecognised.map((name) => escapeMarkdown(name, 40)).join(", ") }));
    }
    if ((entryCoverage.unsupportedLanguages ?? []).length > 0) {
      const names = entryCoverage.unsupportedLanguages ?? [];
      limits.push(fmt(l.entryUnsupported, { languages: names.slice(0, 12).map((name) => escapeMarkdown(name, 40)).join(", ") }));
    }
    if (entryCoverage.truncated) limits.push(fmt(l.entryTruncated, { reason: escapeMarkdown(entryCoverage.truncated, 200) }));
    if (entryCoverage.projectOpen.length > 0) limits.push(fmt(l.entryProjectOpen, { areas: entryCoverage.projectOpen.join(", ") }));
    if (!entryCoverage.unusable) lines.push(`- ${[...limits, l.entryRule].join(" · ")}`);
    lines.push("");
  }

  // ---- 2. Code, secrets and configuration findings -----------------------
  section(l.findingsSection);
  if (headlineCode.length === 0) {
    lines.push(noneText, "");
  }
  for (const group of groupByRule(headlineCode, headlineGroupKey)) {
    const first = group.findings[0] as Finding;
    const text = ruleText(first);
    const hasRule = ruleById.has(group.ruleId);
    heading(3, `${escapeMarkdown(groupTitle(first))} — \`${escapeMarkdown(group.ruleId)}\``);
    const nonProduction = group.all.filter((finding) =>
      pathContextOf(finding),
    ).length;
    const severities = [...new Set(group.findings.map((finding) => finding.severity))];
    lines.push(
      [
        `**${severities.map((severity) => severity.toUpperCase()).join(" / ")}**`,
        categoryLabel[headlineCategory(first)],
        ...(first.cwe ? [escapeMarkdown(first.cwe)] : []),
        ...(first.owasp ? [escapeMarkdown(first.owasp)] : []),
        (group.total === 1
          ? l.groupMetaOne
          : fmt(l.groupMeta, { n: group.total })) +
          (nonProduction > 0
            ? ` (${fmt(l.groupNonProd, { n: nonProduction })})`
            : ""),
      ].join(" · "),
      "",
    );
    if (text.message) {
      lines.push(`**${l.message}**: ${escapeMarkdown(text.message)}`, "");
    }
    lines.push(`**${l.remediation}**: ${escapeMarkdown(text.remediation)}`, "");
    // CWE and OWASP are already on the line above; list only what adds to it.
    const references = (first.references ?? []).filter(
      (reference) =>
        reference !== first.cwe &&
        reference !== first.owasp &&
        reference !== `OWASP ${first.owasp ?? ""}`,
    );
    if (references.length > 0) {
      lines.push(
        `**${l.references}**: ${references
          .slice(0, 5)
          .map((reference) => escapeMarkdown(reference))
          .join(", ")}`,
        "",
      );
    }
    for (const finding of group.findings.slice(0, DETAIL_BLOCKS_PER_RULE)) {
      const adjustments = adjustmentsOf(finding);
      lines.push(
        [
          `**${escapeMarkdown(finding.id)}** · ${locationText(finding)}`,
          ...(severities.length > 1 ? [`${l.severity}: ${finding.severity}`] : []),
          `${l.confidence}: ${confidenceText(finding)}`,
          ...(adjustments.length > 0
            ? [`${l.adjustments}: ${adjustments.map((entry) => escapeMarkdown(entry)).join(", ")}`]
            : []),
          `${l.status}: ${escapeMarkdown(finding.status)}` + independentText(finding.review, l),
          findingEngines(finding).length > 1
            ? `${l.findingEngines}: ${findingEngines(finding).map((engine) => escapeMarkdown(engine)).join(" + ")}`
            : `${l.engine}: ${engineText(finding, l)}`,
        ].join(" · ") + reviewSummary(finding, l),
        "",
      );
      // A finding without a bundled rule (agent-added, external engine) can
      // carry its own description.
      const ownMessage = hasRule ? "" : ruleText(finding).message;
      if (finding !== first && ownMessage && ownMessage !== text.message) {
        lines.push(`${l.message}: ${escapeMarkdown(oneLine(ownMessage, 500))}`, "");
      }
      const history = finding.history;
      if (history) {
        lines.push(
          fmt(l.historyFinding, {
            commit: escapeMarkdown(singleLineText(history.commit, 64).slice(0, 12)),
            date: history.date
              ? fmt(l.historyOn, { date: escapeMarkdown(singleLineText(history.date, 40).slice(0, 10)) })
              : "",
            occurrences:
              history.occurrences === 1
                ? l.historyOccurrencesOne
                : fmt(l.historyOccurrences, { n: history.occurrences }),
            present: history.stillPresent ? l.yes : l.no,
          }),
          "",
        );
      }
      if (finding.secretVerification) {
        lines.push(finding.secretVerification === "verified" ? l.secretVerified : l.secretUnverified, "");
      }
      lines.push(codeBlock(truncate(finding.evidence, 800)), "");
    }
    const rest = group.findings.slice(DETAIL_BLOCKS_PER_RULE);
    if (rest.length > 0) {
      lines.push(`**${l.otherLocations}**`, "");
      lines.push(
        tableRow(["ID", l.location, l.severity, l.confidence, l.status, l.evidence]),
        tableRow(["---", "---", "---", "---", "---", "---"]),
      );
      for (const finding of rest.slice(0, TABLE_ROWS_PER_RULE)) {
        lines.push(
          tableRow([
            escapeMarkdown(finding.id),
            locationText(finding),
            finding.severity,
            confidenceText(finding),
            escapeMarkdown(finding.status),
            escapeMarkdown(oneLine(finding.evidence, 70)),
          ]),
        );
      }
      lines.push("");
      if (rest.length > TABLE_ROWS_PER_RULE) {
        lines.push(
          `> ${fmt(l.moreInJson, { n: rest.length - TABLE_ROWS_PER_RULE })}`,
          "",
        );
      }
    }
  }

  // ---- 3. Dependencies ---------------------------------------------------
  section(l.dependencies);
  lines.push(`> ${l.scaNote}`, "");
  if (packages.length === 0) {
    lines.push(noneDependencies, "");
  } else {
    const packageTable = (rows: VulnerablePackage[]): void => {
      lines.push(
        tableRow([
          l.package,
          l.version,
          l.scope,
          l.relation,
          l.advisories,
          l.maxSeverity,
          l.recommendedUpgrade,
          l.advisoryIds,
          l.lockfile,
        ]),
        tableRow(["---", "---", "---", "---", "---:", "---", "---", "---", "---"]),
      );
      for (const pkg of rows) {
        const low = pkg.advisories.filter(
          (finding) => !confidenceAtLeast(finding.confidence, minConfidence),
        ).length;
        const lowNote =
          low === 0
            ? ""
            : low === pkg.advisories.length
              ? ` (${l.allLowConfidence})`
              : ` (${fmt(l.lowConfidenceCount, { n: low })})`;
        const ids = pkg.advisoryIds
          .slice(0, ADVISORY_IDS_SHOWN)
          .map((id) => escapeMarkdown(id))
          .join(", ");
        const moreIds = pkg.advisoryIds.length - ADVISORY_IDS_SHOWN;
        // Verdict statuses of the advisories in this row, with counts.
        const statusCounts = new Map<string, number>();
        for (const advisory of pkg.advisories) {
          const reviewed = verdictStatus(advisory);
          if (reviewed) statusCounts.set(reviewed, (statusCounts.get(reviewed) ?? 0) + 1);
        }
        const statusNote =
          statusCounts.size === 0
            ? ""
            : ` (${l.status}: ${[...statusCounts.entries()]
                .map(([name, count]) => `${name} ${count}`)
                .join(", ")})`;
        // VEX statements that did not suppress (affected, under_investigation,
        // fixed in another version): noted per row.
        const vexCounts = new Map<string, number>();
        for (const advisory of pkg.advisories) {
          if (advisory.vex && !advisory.vex.suppressed) {
            const key = advisory.vex.uncoveredIds?.length ? `${advisory.vex.status} (partial)` : advisory.vex.status;
            vexCounts.set(key, (vexCounts.get(key) ?? 0) + 1);
          }
        }
        const vexNote =
          vexCounts.size === 0
            ? ""
            : ` (${l.vexNote}: ${[...vexCounts.entries()]
                .sort((a, b) => a[0].localeCompare(b[0]))
                .map(([name, count]) => `${name} ${count}`)
                .join(", ")})`;
        lines.push(
          tableRow([
            escapeMarkdown(pkg.package),
            escapeMarkdown(pkg.installed),
            scopeLabel[pkg.scope],
            relationLabel[pkg.relation],
            `${pkg.advisories.length}${lowNote}${statusNote}${vexNote}`,
            pkg.maxSeverity,
            pkg.malicious ? l.maliciousCell : upgradeText(pkg),
            ids + (moreIds > 0 ? ` ${fmt(l.moreLocations, { n: moreIds })}` : ""),
            (pkg.advisories[0] as Finding).resolvedBy
              ? locationText(pkg.advisories[0] as Finding)
              : `${escapeMarkdown(pkg.file, PATH_TEXT_MAX)}:${pkg.line}${contextTag(pkg.advisories[0] as Finding)}`,
          ]),
        );
      }
      lines.push("");
    };
    // Malicious packages first and apart: they are not "a version with a
    // known vulnerability", and their scope does not make them less urgent.
    const maliciousPackages = packages.filter((pkg) => pkg.malicious);
    if (maliciousPackages.length > 0) {
      heading(3, l.maliciousHeading);
      lines.push(`> ${l.maliciousNote}`, "");
      lines.push(
        tableRow([l.package, l.version, l.scope, l.advisoryIds, l.lockfile, l.maliciousAction]),
        tableRow(["---", "---", "---", "---", "---", "---"]),
      );
      for (const pkg of maliciousPackages) {
        const first = pkg.advisories.find(isMaliciousPackageFinding) as Finding;
        const moreIds = pkg.maliciousIds.length - ADVISORY_IDS_SHOWN;
        lines.push(
          tableRow([
            escapeMarkdown(pkg.package),
            escapeMarkdown(pkg.installed),
            scopeLabel[pkg.scope],
            pkg.maliciousIds
              .slice(0, ADVISORY_IDS_SHOWN)
              .map((id) => escapeMarkdown(id))
              .join(", ") + (moreIds > 0 ? ` ${fmt(l.moreLocations, { n: moreIds })}` : ""),
            first.resolvedBy
              ? locationText(first)
              : `${escapeMarkdown(pkg.file, PATH_TEXT_MAX)}:${pkg.line}${contextTag(first)}`,
            // The advice is in the note above; a row adds only what differs.
            l.maliciousRemove +
              (pkg.maliciousCleanVersion
                ? `${l.maliciousSep}${fmt(l.maliciousCleanVersion, { version: escapeMarkdown(pkg.maliciousCleanVersion, 80) })}`
                : ""),
          ]),
        );
      }
      lines.push("");
    }
    const isDev = (pkg: VulnerablePackage): boolean =>
      pkg.scope === "dev" || pkg.scope === "optional";
    const main = packages.filter((pkg) => !isDev(pkg));
    const dev = packages.filter(isDev);
    heading(3, l.depRuntimeHeading);
    if (main.length === 0) lines.push(l.noItems, "");
    else packageTable(main);
    if (dev.length > 0) {
      heading(3, l.depDevHeading);
      packageTable(dev);
    }

    const detailed = main
      .filter((pkg) => pkg.scope === "runtime")
      .map((pkg) => ({
        pkg,
        advisories: pkg.advisories.filter(
          (finding) =>
            (finding.severity === "critical" || finding.severity === "high") &&
            confidenceAtLeast(finding.confidence, minConfidence),
        ),
      }))
      .filter((entry) => entry.advisories.length > 0);
    if (detailed.length > 0) {
      heading(3, l.depDetailHeading);
      for (const { pkg, advisories } of detailed) {
        lines.push(
          "<details>",
          `<summary>${fmt(l.depDetailSummary, {
            package: escapeHtml(pkg.package),
            version: escapeHtml(pkg.installed),
            n: advisories.length,
          })} — ${escapeHtml(pkg.file)}</summary>`,
          "",
        );
        for (const finding of advisories.slice(0, ADVISORY_DETAILS_PER_PACKAGE)) {
          const prefix = `${pkg.package}@${pkg.installed}: `;
          const ownTitle = finding.title.startsWith(MALICIOUS_TITLE_PREFIX)
            ? finding.title.slice(MALICIOUS_TITLE_PREFIX.length)
            : finding.title;
          const title = ownTitle.startsWith(prefix) ? ownTitle.slice(prefix.length) : ownTitle;
          const aliases = (finding.aliases ?? []).slice(0, 4);
          lines.push(
            `- **${finding.severity.toUpperCase()}** ${escapeMarkdown(finding.advisoryId ?? finding.ruleId)}` +
              (aliases.length > 0
                ? ` (${l.aliases}: ${aliases.map((alias) => escapeMarkdown(alias)).join(", ")})`
                : "") +
              ` — ${escapeMarkdown(oneLine(title, 160))} — ` +
              // Every advisory of a malicious package: it is removed, so no
              // fixed version is offered as a way out.
              (pkg.malicious
                ? l.maliciousDetail
                : finding.fixedVersion
                  ? fmt(l.fixedIn, {
                      version: versionWithNotes(
                        finding.fixedVersion,
                        sizeNote(classifyUpgrade(pkg.installed, finding.fixedVersion, pkg.ecosystem)),
                      ),
                    })
                  : l.noFix) +
              ` · ${escapeMarkdown(finding.id)}` +
              (verdictStatus(finding) ? ` · ${l.status}: ${verdictStatus(finding)}` : ""),
          );
        }
        if (advisories.length > ADVISORY_DETAILS_PER_PACKAGE) {
          lines.push(
            `- ${fmt(l.moreInJson, { n: advisories.length - ADVISORY_DETAILS_PER_PACKAGE })}`,
          );
        }
        lines.push("", "</details>", "");
      }
    }
    const unique = new Set(
      activeSca.map((finding) => finding.advisoryId ?? finding.ruleId),
    );
    lines.push(
      `> ${fmt(l.uniqueAdvisories, {
        advisories: activeSca.length,
        unique: unique.size,
        packages: new Set(activeSca.map(packageKey)).size,
        rows: packages.length,
        lockfiles: new Set(packages.map((pkg) => pkg.file)).size,
      })} ${l.reachabilityNote}` +
        // How the versions in the "Recommended upgrade" column are chosen:
        // in the note that closes the section, so it costs no line.
        (packages.some((pkg) => pkg.upgrade?.recommended) ? ` ${l.upgradeNote}` : ""),
      "",
    );
  }

  // Compact per-rule table shared by low-confidence candidates and hotspots.
  const ruleTable = (items: Finding[]): void => {
    lines.push(
      tableRow([l.severity, l.ruleId, l.ruleTitle, l.count, l.locations]),
      tableRow(["---", "---", "---", "---:", "---"]),
    );
    for (const group of groupByRule(items)) {
      const first = group.findings[0] as Finding;
      const shown = group.findings.slice(0, INLINE_LOCATIONS).map((finding) => {
        const original = confidenceOriginalOf(finding);
        const reviewed = verdictStatus(finding);
        const notes = [
          ...(original && original !== finding.confidence ? [confidenceText(finding)] : []),
          ...(reviewed ? [`${l.status}: ${reviewed}`] : []),
        ];
        // One rule, many packages: name each one (the title names one only).
        const what = finding.ruleId === "dep-typosquat" ? ` ${escapeMarkdown(finding.evidence, 200)}` : "";
        return locationText(finding) + what + (notes.length > 0 ? ` (${notes.join(", ")})` : "");
      });
      const more = group.findings.length - shown.length;
      lines.push(
        tableRow([
          first.severity,
          escapeMarkdown(group.ruleId),
          escapeMarkdown(ruleText(first).title),
          String(group.total),
          shown.join("; ") +
            (more > 0 ? `; ${fmt(l.moreLocations, { n: more })}` : ""),
        ]),
      );
    }
    lines.push("");
  };

  // ---- Dependencies and licenses (SBOM / license policy runs) ------------
  if (context.dependencies || licenseRecords.length > 0) {
    renderDependencyLicenseSection(lines, section, context, licenseRecords, summary);
  }

  // ---- 4. Low-confidence candidates -------------------------------------
  section(l.lowConfidence);
  lines.push(`> ${fmt(l.lowConfidenceNote, { minConfidence })}`, "");
  if (lowConfidence.length === 0) {
    lines.push(l.noneLowConfidence, "");
  } else {
    if (lowCode.length > 0) ruleTable(lowCode);
    if (summary.lowConfidence.dependencies.advisories > 0) {
      lines.push(
        fmt(l.lowConfidenceSca, {
          advisories: summary.lowConfidence.dependencies.advisories,
          packages: summary.lowConfidence.dependencies.vulnerablePackages,
        }),
        "",
      );
    }
  }

  // ---- 5. Hotspots -------------------------------------------------------
  const hotspots = allHotspots.filter(isActionable);
  section(l.hotspots);
  lines.push(`> ${l.hotspotsNote}`, "");
  if (hotspots.length === 0) {
    lines.push(l.noneHotspots, "");
  } else {
    ruleTable(hotspots);
  }

  // ---- 6. Suppressed -----------------------------------------------------
  section(l.suppressed);
  lines.push(`> ${l.suppressedNote}`, "");
  // Records a confirmed verdict counted again are listed too: the
  // suppression is still on record, and a reader sees that it was overridden.
  const allSuppressed = [...context.findings, ...allHotspots].filter(
    (finding) => finding.status === "suppressed" || suppressionOverridden(finding),
  );
  if (allSuppressed.length === 0) {
    lines.push(l.noItems, "");
  } else {
    const reviewed = allSuppressed.some((finding) => finding.review !== undefined);
    if (allSuppressed.some(suppressionOverridden)) lines.push(`> ${l.suppressedOverriddenNote}`, "");
    if (reviewed) lines.push(`> ${l.suppressionReviewNote}`, "");
    lines.push(
      tableRow(["ID", l.ruleId, l.file, l.line, l.source, l.reason, l.expires, ...(reviewed ? [l.suppressionReview] : [])]),
      tableRow(["---", "---", "---", "---", "---", "---", "---", ...(reviewed ? ["---"] : [])]),
    );
    for (const finding of allSuppressed) {
      lines.push(
        tableRow([
          escapeMarkdown(finding.id),
          escapeMarkdown(finding.ruleId),
          `${escapeMarkdown(finding.file, PATH_TEXT_MAX)}${contextTag(finding)}`,
          finding.resolvedBy ? "—" : String(finding.startLine),
          // "inline" is a comment in the audited repository itself.
          finding.suppression?.source === "inline"
            ? l.sourceInline
            : finding.suppression?.source === "vex"
              ? `${l.sourceVex}${finding.vex?.origin === "repository" ? ` (${escapeMarkdown(finding.vex.file, PATH_TEXT_MAX)})` : ""}`
              : escapeMarkdown(finding.suppression?.source ?? "—"),
          escapeMarkdown(finding.suppression?.reason || l.noReason, 300),
          escapeMarkdown(finding.suppression?.expires ?? "—"),
          ...(reviewed ? [suppressedReviewCell(finding, l)] : []),
        ]),
      );
    }
    lines.push("");
  }

  // ---- Dismissed by review ---------------------------------------------
  // Every record with a false_positive verdict, itemised: who dismissed it
  // and why. A reviewing agent can be prompt-injected by the repository it
  // reads; without this list a mass dismissal would leave only a count.
  const allDismissed = [...context.findings, ...allHotspots]
    .filter((finding) => finding.status === "false_positive")
    .sort(
      (a, b) =>
        (a.kind === "hotspot" ? 1 : 0) - (b.kind === "hotspot" ? 1 : 0) ||
        SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
        a.file.localeCompare(b.file) ||
        a.startLine - b.startLine,
    );
  if (allDismissed.length > 0 || context.agentReviewed) {
    section(l.dismissedSection);
    lines.push(`> ${l.dismissedNote}`, "");
    if (allDismissed.length === 0) {
      lines.push(l.dismissedNone, "");
    } else {
      lines.push(
        tableRow([
          "ID",
          l.dismissedKind,
          l.severity,
          l.ruleId,
          l.file,
          l.line,
          l.dismissedReviewer,
          l.dismissedRationale,
        ]),
        tableRow(["---", "---", "---", "---", "---", "---", "---", "---"]),
      );
      for (const finding of allDismissed.slice(0, DISMISSED_SHOWN)) {
        const review = finding.review;
        const evidence = (review?.evidenceLines ?? [])
          .map((line) => singleLineText(line, 120))
          .filter((line) => line.length > 0)
          .slice(0, 2);
        const control = review?.control
          ? ` (${l.controlLabel.toLowerCase()}: ${singleLineText(review.control.file, PATH_TEXT_MAX)}:${review.control.line} ${singleLineText(review.control.note, 200)})`
          : "";
        const rationale = review
          ? `${redactText(singleLineText(review.rationale, DISMISSED_RATIONALE_MAX))}${
              evidence.length > 0 ? ` (${l.dismissedEvidence}: ${evidence.join(" / ")})` : ""
            }${redactText(control)}${evidenceCheckText(review, l)}`
          : l.dismissedNoVerdict;
        lines.push(
          tableRow([
            escapeMarkdown(finding.id),
            finding.kind === "hotspot" ? l.dismissedKindHotspot : l.dismissedKindFinding,
            finding.severity,
            escapeMarkdown(finding.ruleId),
            `${escapeMarkdown(finding.file, PATH_TEXT_MAX)}${contextTag(finding)}`,
            finding.resolvedBy ? "—" : String(finding.startLine),
            neutralizeLinks(escapeMarkdown(dismissedBy(finding) ?? l.dismissedUnnamed, 60)) +
              independentText(review, l),
            neutralizeLinks(escapeMarkdown(rationale, DISMISSED_RATIONALE_MAX + 300)) +
              (review?.dissent ? ` · ${disputeText(review, l)}` : ""),
          ]),
        );
      }
      if (allDismissed.length > DISMISSED_SHOWN) {
        lines.push("", fmt(l.dismissedMore, { n: allDismissed.length - DISMISSED_SHOWN }));
      }
      lines.push("");
    }
  }

  // ---- Fix verification ------------------------------------------------
  const verified = [...context.findings, ...allHotspots]
    .filter((finding) => finding.fixVerification)
    .sort((a, b) => a.file.localeCompare(b.file) || a.startLine - b.startLine);
  if (verified.length > 0) {
    section(l.fixSection);
    lines.push(`> ${l.fixNote}`, "");
    lines.push(
      tableRow(["ID", l.ruleId, l.file, l.line, l.fixResult, l.fixReason, l.fixChecked, l.fixDetail]),
      tableRow(["---", "---", "---", "---", "---", "---", "---", "---"]),
    );
    for (const finding of verified.slice(0, FIX_ROWS_SHOWN)) {
      const check = finding.fixVerification as NonNullable<Finding["fixVerification"]>;
      lines.push(
        tableRow([
          escapeMarkdown(finding.id),
          escapeMarkdown(finding.ruleId),
          escapeMarkdown(finding.file, PATH_TEXT_MAX),
          finding.resolvedBy ? "—" : String(finding.startLine),
          `**${escapeMarkdown(check.result)}**${check.residue?.length ? ` (${l.fixResidue})` : ""}${check.stale ? ` (${l.fixStale})` : ""}`,
          escapeMarkdown(check.reason ?? "") + (check.notKept ? ` · ${fmt(l.fixNotKept, { n: check.notKept })}` : ""),
          escapeMarkdown(check.checkedAt.slice(0, 19).replace("T", " ")),
          neutralizeLinks(escapeMarkdown(redactText(singleLineText(check.detail, FIX_DETAIL_MAX)), FIX_DETAIL_MAX + 100)),
        ]),
      );
    }
    if (verified.length > FIX_ROWS_SHOWN) lines.push("", fmt(l.fixMore, { n: verified.length - FIX_ROWS_SHOWN }));
    lines.push("");
  }

  // ---- 7. Fixed since baseline ------------------------------------------
  if (context.baselineFixed && context.baselineFixed.length > 0) {
    section(l.fixedSinceBaseline);
    lines.push(`> ${l.fixedNote}`, "");
    lines.push(
      tableRow([l.ruleId, l.file, l.severity, l.ruleTitle]),
      tableRow(["---", "---", "---", "---"]),
    );
    for (const entry of context.baselineFixed.slice(0, FIXED_SHOWN)) {
      lines.push(
        tableRow([
          escapeMarkdown(entry.ruleId),
          escapeMarkdown(entry.file),
          escapeMarkdown(entry.severity),
          escapeMarkdown(entry.title),
        ]),
      );
    }
    lines.push("");
    if (context.baselineFixed.length > FIXED_SHOWN) {
      lines.push(
        `> ${fmt(l.moreInBaseline, { n: context.baselineFixed.length - FIXED_SHOWN })}`,
        "",
      );
    }
  }

  // ---- 8. Coverage -------------------------------------------------------
  section(l.coverage);
  lines.push(
    tableRow([l.languages, l.files, l.loc]),
    tableRow(["---", "---:", "---:"]),
  );
  for (const [language, stats] of Object.entries(context.coverage.languages).sort()) {
    lines.push(
      tableRow([escapeMarkdown(language), String(stats.files), String(stats.loc)]),
    );
  }
  lines.push("");
  lines.push(
    `- ${l.scanned}: ${context.coverage.stats.scannedFiles}` +
      ((context.coverage.stats.partialFiles ?? 0) > 0
        ? ` (${context.coverage.stats.partialFiles} ${l.partialFiles})`
        : ""),
    `- ${l.skipped}: ${context.coverage.stats.skippedFiles}`,
    `- ${l.loc}: ${context.coverage.stats.loc}`,
    `- ${l.lockfileNote}`,
  );
  const unruled = unruledSourceLine(context, l);
  if (unruled) lines.push(unruled);
  // Files per path context, from coverage.json; `run.pathContext` when only
  // that is available.
  const coverageContext = context.coverage.pathContext;
  const recordedContexts = Object.entries(
    coverageContext?.files ?? context.pathContext ?? {},
  ).filter(
    ([name, count]) => name !== "lowered" && typeof count === "number" && count > 0,
  );
  if (recordedContexts.length > 0) {
    lines.push(
      `- ${l.pathContextCounts}: ${recordedContexts
        .map(([name, count]) => `${escapeMarkdown(name)} ${count}`)
        .join(" · ")}` +
        (coverageContext
          ? ` — ${coverageContext.lowering ? l.pathContextLowering : l.pathContextNotLowering}`
          : ""),
    );
  }
  lines.push("");
  heading(3, l.engines);
  lines.push(
    tableRow([l.engine, l.status, l.detail]),
    tableRow(["---", "---", "---"]),
  );
  for (const engine of context.coverage.engines) {
    lines.push(
      tableRow([
        escapeMarkdown(engine.name),
        escapeMarkdown(engine.status),
        escapeMarkdown(engine.detail ?? ""),
      ]),
    );
  }
  lines.push("");
  heading(3, l.skipped);
  if (context.coverage.skipped.length === 0) {
    lines.push(l.noneSkipped, "");
  } else {
    const byReason = new Map<string, string[]>();
    for (const skipped of context.coverage.skipped) {
      const list = byReason.get(skipped.reason) ?? [];
      list.push(skipped.path);
      byReason.set(skipped.reason, list);
    }
    lines.push(
      tableRow([l.reason, l.count, l.example]),
      tableRow(["---", "---:", "---"]),
    );
    for (const [reason, paths] of [...byReason.entries()].sort(
      (a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]),
    )) {
      const more = paths.length - SKIPPED_EXAMPLES;
      lines.push(
        tableRow([
          escapeMarkdown(reason),
          String(paths.length),
          paths
            .slice(0, SKIPPED_EXAMPLES)
            .map((entry) => escapeMarkdown(entry, PATH_TEXT_MAX))
            .join(", ") + (more > 0 ? `, ${fmt(l.moreLocations, { n: more })}` : ""),
        ]),
      );
    }
    lines.push(
      "",
      `> ${fmt(l.skippedByReason, { n: context.coverage.skipped.length })}`,
      "",
    );
  }
  heading(3, l.warnings);
  if (context.warnings.length === 0) {
    lines.push(l.noneWarnings, "");
  } else {
    for (const warning of context.warnings.slice(0, WARNINGS_SHOWN)) {
      lines.push(`- ${escapeMarkdown(warning)}`);
    }
    if (context.warnings.length > WARNINGS_SHOWN) {
      lines.push(
        `- ${fmt(l.moreWarnings, { n: context.warnings.length - WARNINGS_SHOWN })}`,
      );
    }
    lines.push("");
  }

  // ---- 9. Appendix: rules that fired ------------------------------------
  section(l.appendix);
  const hits = new Map<string, number>();
  for (const finding of [...context.findings, ...allHotspots]) {
    hits.set(finding.ruleId, (hits.get(finding.ruleId) ?? 0) + 1);
  }
  const fired = context.rules.filter((rule) => hits.has(rule.id));
  lines.push(
    `> ${fmt(l.appendixNote, { loaded: context.rules.length, shown: fired.length })}`,
    "",
  );
  if (fired.length > 0) {
    lines.push(
      tableRow([
        l.ruleId,
        l.ruleTitle,
        l.severity,
        l.confidence,
        l.cwe,
        l.ruleLanguage,
        l.hits,
      ]),
      tableRow(["---", "---", "---", "---", "---", "---", "---:"]),
    );
    for (const rule of fired) {
      const text = localizeRule(rule, context.lang);
      lines.push(
        tableRow([
          escapeMarkdown(rule.id),
          escapeMarkdown(text.title),
          escapeMarkdown(rule.severity),
          escapeMarkdown(rule.confidence),
          escapeMarkdown(rule.cwe),
          escapeMarkdown(rule.languages.join(", ")),
          String(hits.get(rule.id) ?? 0),
        ]),
      );
    }
    lines.push("");
  }

  return `${lines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`;
}

/** Longest fix verification detail shown in a report. */
const FIX_DETAIL_MAX = 300;
/** Rows of the "Fix verification" table; the rest is counted. */
const FIX_ROWS_SHOWN = 200;

/** The description of a finding's fix template; SARIF stays in English. */
function fixDescription(finding: Finding): string {
  return finding.fix ? redactText(finding.fix.description) : "";
}

/**
 * SARIF level of a license policy finding: `warning` for a denied license,
 * `note` otherwise; `error` for a denied license only with
 * `--fail-on-license` (then it can fail the run).
 */
function licenseSarifLevel(ruleId: string, failOnLicense: boolean): "error" | "warning" | "note" {
  if (ruleId !== "license-denied") return "note";
  return failOnLicense ? "error" : "warning";
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

export function renderSarif(input: ReportContext): string {
  const context: ReportContext = {
    ...input,
    findings: input.findings.map(applyVerdictConfidence),
    ...(input.hotspots ? { hotspots: input.hotspots.map(applyVerdictConfidence) } : {}),
  };
  interface SarifRule {
    id: string;
    name: string;
    shortDescription: { text: string };
    fullDescription: { text: string };
    help: { text: string };
    defaultConfiguration: { level: string };
    properties: Record<string, unknown>;
  }

  const rules: SarifRule[] = [];
  const ruleIndex = new Map<string, number>();

  const failOnLicense = context.failOnLicense === true;
  const addRule = (
    id: string,
    title: string,
    severity: Severity,
    confidence: string,
    kind: "finding" | "hotspot",
    cwe: string | undefined,
    owasp: string | undefined,
    help: string,
    license = false,
  ): void => {
    if (ruleIndex.has(id)) return;
    ruleIndex.set(id, rules.length);
    rules.push({
      id,
      name: id,
      shortDescription: { text: title },
      fullDescription: { text: help },
      help: { text: help },
      defaultConfiguration: {
        level: license ? licenseSarifLevel(id, failOnLicense) : kind === "hotspot" ? "note" : sarifLevel(severity),
      },
      properties: {
        // License policy findings are not security results.
        tags: license ? ["license"] : ["security", ...(cwe ? [cwe] : []), ...(owasp ? [owasp] : [])],
        severity,
        confidence,
        kind,
      },
    });
  };

  for (const rule of context.rules) {
    addRule(
      rule.id,
      rule.title,
      rule.severity,
      rule.confidence,
      rule.kind,
      rule.cwe,
      rule.owasp,
      `${rule.message}\n\n${rule.remediation}`,
    );
  }
  const allFindings = [...context.findings, ...(context.hotspots ?? [])];
  // Same thresholds and the same rule as the cover and the exit code.
  const summary = summarizeContext(context);
  for (const finding of allFindings) {
    addRule(
      finding.ruleId,
      finding.title,
      finding.severity,
      finding.confidence,
      finding.kind,
      finding.cwe,
      finding.owasp,
      capSarifText(`${finding.message ?? finding.title}\n\n${finding.remediation}`),
      finding.category === "license",
    );
  }

  const results = allFindings.map((finding) => {
    const pathContext = pathContextOf(finding);
    const confidenceOriginal = confidenceOriginalOf(finding);
    const adjustments = adjustmentsOf(finding);
    return {
    ruleId: finding.ruleId,
    ruleIndex: ruleIndex.get(finding.ruleId) ?? 0,
    level:
      finding.category === "license"
        ? licenseSarifLevel(finding.ruleId, failOnLicense)
        : finding.kind === "hotspot"
          ? "note"
          : sarifLevel(finding.severity),
    rank: Math.min(
      100,
      SEVERITY_ORDER[finding.severity] * 15 +
        CONFIDENCE_ORDER[finding.confidence] * 5,
    ),
    message: {
      text: capSarifText(`${finding.title}${finding.message ? `\n\n${finding.message}` : ""}`),
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: encodeURI(finding.file).replace(/#/g, "%23"),
            uriBaseId: "%SRCROOT%",
          },
          // A resolved, unpinned version has no line: the result names the file only.
          ...(finding.resolvedBy
            ? {}
            : {
                region: {
                  startLine: finding.startLine,
                  endLine: finding.endLine,
                  snippet: { text: finding.evidence },
                },
              }),
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: finding.fingerprint,
      codeAuditFingerprint: finding.fingerprint,
    },
    properties: {
      severity: finding.severity,
      status: finding.status,
      confidence: finding.confidence,
      kind: finding.kind,
      category: finding.category,
      fingerprint: finding.fingerprint,
      // Every engine that reported it (imported SARIF tools as import:<tool>).
      engines: findingEngines(finding),
      ...(finding.baselineState
        ? {
            baselineState:
              finding.baselineState === "new" ? "new" : "unchanged",
          }
        : {}),
      ...(finding.cwe ? { cwe: finding.cwe } : {}),
      ...(finding.owasp ? { owasp: finding.owasp } : {}),
      ...(pathContext ? { pathContext } : {}),
      ...(finding.dependencyScope
        ? { dependencyScope: finding.dependencyScope }
        : {}),
      ...(confidenceOriginal ? { confidenceOriginal } : {}),
      ...(adjustments.length > 0 ? { adjustments } : {}),
      ...(finding.history
        ? {
            history: {
              commit: finding.history.commit,
              date: finding.history.date,
              stillPresent: finding.history.stillPresent,
              occurrences: finding.history.occurrences,
            },
          }
        : {}),
      ...(finding.secretVerification ? { secretVerification: finding.secretVerification } : {}),
      countsTowardExitCode: countsTowardExitCode(finding, summary.thresholds),
      // A fix template without a suggested replacement: its description only
      // (with a replacement it is the description of `fixes`).
      ...(finding.fix && !finding.fix.replacements?.length
        ? { fix: { description: fixDescription(finding) } }
        : {}),
      ...(finding.fixVerification
        ? {
            fixVerification: {
              result: finding.fixVerification.result,
              ...(finding.fixVerification.reason ? { reason: finding.fixVerification.reason } : {}),
              checkedAt: finding.fixVerification.checkedAt,
              engine: finding.fixVerification.engine,
              detail: redactText(singleLineText(finding.fixVerification.detail, FIX_DETAIL_MAX)),
              ...(finding.fixVerification.newFingerprint ? { newFingerprint: finding.fixVerification.newFingerprint } : {}),
              ...(finding.fixVerification.residue?.length ? { residue: finding.fixVerification.residue } : {}),
              ...(finding.fixVerification.fileSha256 ? { fileSha256: finding.fixVerification.fileSha256 } : {}),
              checks: finding.fixVerification.checks,
              ...(finding.fixVerification.notKept ? { notKept: finding.fixVerification.notKept } : {}),
              ...(finding.fixVerification.stale ? { stale: true } : {}),
            },
          }
        : {}),
      // The review state of the result. A proof_gap or needs_review verdict
      // is open, never a suppression.
      ...(finding.review
        ? {
            review: {
              status: finding.review.status,
              independentlyReviewed: finding.review.independentlyReviewed === true,
              ...(finding.review.independentReview?.independence
                ? { independence: finding.review.independentReview.independence }
                : {}),
              ...(finding.review.independentReview ? { independentStatus: finding.review.independentReview.status } : {}),
              ...(finding.review.disputed
                ? {
                    disputed: true,
                    disputeOpen: finding.review.disputeOpen === true,
                    ...(finding.review.dissent
                      ? { dissent: { status: finding.review.dissent.status, reviewer: reviewerLabel(finding.review.dissent.reviewer) } }
                      : {}),
                  }
                : {}),
              ...(finding.review.missing
                ? { missing: redactText(singleLineText(finding.review.missing, PROOF_GAP_TEXT_MAX)) }
                : {}),
            },
          }
        : {}),
    },
    // SARIF 3.55: a proposed fix, as text replacements in the artifact of the
    // result. Only the suggestion of the rule's fix template; never applied.
    ...(finding.fix?.replacements?.length
      ? {
          fixes: [
            {
              description: { text: fixDescription(finding) },
              artifactChanges: [
                {
                  artifactLocation: {
                    uri: encodeURI(finding.file).replace(/#/g, "%23"),
                    uriBaseId: "%SRCROOT%",
                  },
                  replacements: finding.fix.replacements.map((item) => ({
                    deletedRegion: { startLine: item.line, startColumn: item.startColumn, endColumn: item.endColumn },
                    insertedContent: { text: redactText(item.inserted) },
                  })),
                },
              ],
            },
          ],
        }
      : {}),
    // SARIF 3.27.23: an empty array states "not suppressed"; a suppressed
    // result names where the suppression lives and the reason given for it.
    // A false_positive verdict is a suppression made outside the source: by
    // a reviewer (a host agent or a person) of this run.
    suppressions:
      finding.status === "suppressed"
        ? [
            {
              kind:
                finding.suppression?.source === "inline" ? "inSource" : "external",
              status: "accepted",
              justification: finding.suppression?.reason || "no reason given",
            },
          ]
        : suppressionOverridden(finding)
          ? [
              {
                kind: finding.suppression?.source === "inline" ? "inSource" : "external",
                // The suppression stays on record; a confirmed review rejected it.
                status: "rejected",
                justification: `${finding.suppression?.reason || "no reason given"} (rejected by a confirmed review)`,
              },
            ]
        : finding.status === "false_positive"
          ? [
              {
                kind: "external",
                status: "accepted",
                justification: `Marked false positive by ${dismissedBy(finding) ?? "an unnamed reviewer"}: ${
                  finding.review
                    ? redactText(singleLineText(finding.review.rationale, DISMISSED_RATIONALE_MAX))
                    : "no verdict record"
                }`,
              },
            ]
          : [],
    };
  });

  const document = {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "code-audit",
            version: context.toolVersion,
            informationUri: "https://github.com/code-audit/code-audit",
            rules,
          },
        },
        // Columns of `fixes` are UTF-16 code units (JavaScript string indexes).
        columnKind: "utf16CodeUnits",
        originalUriBaseIds: {
          "%SRCROOT%": { uri: `file://${context.coverage.root}/` },
        },
        invocations: [
          {
            executionSuccessful: true,
            startTimeUtc: context.startedAt,
            endTimeUtc: context.finishedAt,
          },
        ],
        results,
        // The thresholds of the run and what they make of the results.
        properties: {
          failOn: summary.thresholds.failOn,
          minConfidence: summary.thresholds.minConfidence,
          newOnly: summary.thresholds.newOnly,
          headline: {
            total: summary.headline.total,
            bySeverity: summary.headline.bySeverity,
          },
          lowConfidenceCandidates: summary.lowConfidence.total,
          hotspots: summary.hotspots,
          exitCode: summary.exitCode,
          review: (() => {
            const triage = triageCoverage(context.findings, context.hotspots ?? []);
            return {
              findingsUnreviewed: triage.findings.unreviewed,
              hotspotsUnreviewed: triage.hotspots.unreviewed,
              open: triage.open,
              proofGaps: triage.proofGaps.length,
              independentlyReviewed: triage.independentlyReviewed,
              disputed: triage.disputed,
              disputesOpen: triage.disputesOpen,
            };
          })(),
        },
      },
    ],
  };

  return `${JSON.stringify(document, null, 2)}\n`;
}

/**
 * `upgrade` of a dependency finding in findings.json: its fixed version and
 * the size of the step from the installed one. Computed here on every
 * rendering and never read back (a stored value is replaced), so the stored
 * findings, SARIF and the upload payload do not carry it. A malicious
 * package has none, and neither has any other advisory of the same package
 * version in the same file: the package is removed, not upgraded.
 */
function withUpgradeSize(finding: Finding, maliciousGroups: ReadonlySet<string>): Finding {
  const { upgrade: _stored, ...rest } = finding as Finding & { upgrade?: unknown };
  const record = "upgrade" in finding ? (rest as Finding) : finding;
  if (
    finding.category !== "sca" ||
    isMaliciousPackageFinding(finding) ||
    maliciousGroups.has(packageGroupKey(finding)) ||
    !finding.fixedVersion ||
    !finding.installedVersion
  ) {
    return record;
  }
  const upgrade: DependencyUpgradeStep = {
    to: finding.fixedVersion,
    ...classifyUpgrade(finding.installedVersion, finding.fixedVersion, finding.ecosystem),
  };
  return { ...record, upgrade } as Finding;
}

/** `upgrade` of a dependency finding in findings.json. */
export interface DependencyUpgradeStep extends UpgradeSize {
  /** The finding's `fixedVersion`. */
  to: string;
}

/** One entry of `dependencyUpgrades` in findings.json. */
export interface DependencyUpgrade {
  package: string;
  ecosystem: string;
  installed: string;
  file: string;
  /** Dependency scope of the package in this file. */
  scope: VulnerablePackage["scope"];
  /** Advisory ids of the package version in this file, highest severity first. */
  advisories: string[];
  /** The package is malicious: it is removed, not upgraded. */
  malicious?: true;
  recommended?: UpgradeOption;
  sameMajor?: UpgradeOption & { leavesOpen: string[] };
  /** `recommended` leaves the installed major version and no fix stays in it. */
  noSameMajorFix?: true;
  /** Advisories without a usable fixed version above the installed one. */
  noKnownFix: string[];
}

/**
 * `dependencyUpgrades` of findings.json: the "Recommended upgrade" column of
 * the report as data, one entry per vulnerable package version per file, in
 * the order of the report (active findings only).
 */
export function dependencyUpgrades(findings: readonly Finding[]): DependencyUpgrade[] {
  return groupVulnerablePackages(findings.filter(isActionable)).map((pkg) => ({
    package: pkg.package,
    ecosystem: pkg.ecosystem,
    installed: pkg.installed,
    file: pkg.file,
    scope: pkg.scope,
    advisories: pkg.advisoryIds,
    ...(pkg.malicious ? { malicious: true as const } : {}),
    ...(pkg.upgrade?.recommended ? { recommended: pkg.upgrade.recommended } : {}),
    ...(pkg.upgrade?.sameMajor ? { sameMajor: pkg.upgrade.sameMajor } : {}),
    ...(pkg.upgrade?.noSameMajorFix ? { noSameMajorFix: true as const } : {}),
    noKnownFix: pkg.malicious ? [] : (pkg.upgrade?.noKnownFix ?? []),
  }));
}

/**
 * findings.json. Every count in `run` (`summary` and the older count fields)
 * is computed here from the findings themselves with the policy recorded in
 * `run`: the thresholds at the top level, as written by `findingsJsonRun`.
 */
export function renderFindingsJson(
  run: Record<string, unknown>,
  storedFindings: Finding[],
  storedHotspots: Finding[] = [],
): string {
  const findings = storedFindings.map(applyVerdictConfidence);
  const hotspots = storedHotspots.map(applyVerdictConfidence);
  const { findings: _total, ...counts } = summaryCountFields(
    summarizeRun(run, findings, hotspots),
  );
  const maliciousGroups = new Set(
    findings.filter((finding) => isActionable(finding) && isMaliciousPackageFinding(finding)).map(packageGroupKey),
  );
  const sized = findings.map((finding) => withUpgradeSize(finding, maliciousGroups));
  return `${JSON.stringify(
    {
      schemaVersion: 1,
      run: {
        ...run,
        ...counts,
        pathContext: countPathContexts(findings),
        adjustments: countAdjustments(findings),
      },
      findings: sized,
      hotspots,
      dependencyUpgrades: dependencyUpgrades(findings),
    },
    null,
    2,
  )}\n`;
}
