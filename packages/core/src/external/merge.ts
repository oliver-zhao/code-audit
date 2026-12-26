import { isHeuristicSecretFinding } from "../pathContext.js";
import {
  ADJUSTMENT_COMMENT_CONTEXT,
  ADJUSTMENT_PLACEHOLDER,
  ADJUSTMENT_TEST_NAME,
  ADJUSTMENT_UNLIKELY_VALUE,
  CONFIDENCE_ORDER,
  SEVERITY_ORDER,
  lowerConfidence,
  restoreConfidence,
  type Finding,
} from "../finding.js";
import { MALICIOUS_PACKAGE_KIND, maliciousRemediation, scaRemediation } from "../sca.js";
import { scaDedupeKey } from "./osvScanner.js";

function enginesOf(finding: Finding): string[] {
  const provenance = finding.provenance;
  if (Array.isArray(provenance.engines) && provenance.engines.length > 0) {
    return [...new Set([provenance.engine, ...provenance.engines])];
  }
  return [provenance.engine];
}

function mergeEngines(a: Finding, b: Finding): string[] {
  return [...new Set([...enginesOf(a), ...enginesOf(b)])];
}

function higherSeverity(a: Finding, b: Finding): Finding {
  return SEVERITY_ORDER[b.severity] > SEVERITY_ORDER[a.severity] ? b : a;
}

function higherConfidence(a: Finding, b: Finding): Finding {
  return CONFIDENCE_ORDER[b.confidence] > CONFIDENCE_ORDER[a.confidence] ? b : a;
}

function sameCwe(a: Finding, b: Finding): boolean {
  if (!a.cwe || !b.cwe) return false;
  return a.cwe.toUpperCase() === b.cwe.toUpperCase();
}

function rangesOverlap(a: Finding, b: Finding): boolean {
  return a.startLine <= b.endLine && b.startLine <= a.endLine;
}

/** Rule ids behind a finding: `provenance.rules` after a merge, else its own. */
function rulesOf(finding: Finding): string[] {
  const rules = (finding.provenance as { rules?: unknown }).rules;
  if (Array.isArray(rules) && rules.length > 0) {
    return rules.filter((rule): rule is string => typeof rule === "string");
  }
  return [finding.provenance.rule ?? finding.ruleId];
}

function isPlaceholderAdjusted(finding: Finding): boolean {
  return finding.adjustments?.includes(ADJUSTMENT_PLACEHOLDER) ?? false;
}

function mergePair(first: Finding, second: Finding): Finding {
  // A placeholder verdict survives a merge only when both engines reached it:
  // two findings on one line can be about two different values. The merge
  // works on the confidences the engines reported and the adjustment is
  // applied again to the result.
  // An imported SARIF result carries no placeholder judgement of its own: it
  // does not undo the one a code-audit engine made.
  // An imported result goes along with the placeholder judgement of a
  // code-audit engine only when it claims no more than that engine did. One
  // with a higher severity (CodeQL: a hard-coded credential, critical) is
  // about something the placeholder on the same line does not explain.
  const goesAlong = (imported: Finding, other: Finding): boolean =>
    importedOnly(imported) && SEVERITY_ORDER[imported.severity] <= SEVERITY_ORDER[other.severity];
  const bothPlaceholder =
    (isPlaceholderAdjusted(first) || goesAlong(first, second)) &&
    (isPlaceholderAdjusted(second) || goesAlong(second, first)) &&
    (isPlaceholderAdjusted(first) || isPlaceholderAdjusted(second));
  // `unlikely-value` (prose, made-up data) is a judgement of the value like
  // the placeholder one: it survives when both engines made one of the two.
  // All of this only between two heuristic secret results. A finding that a
  // format rule or a code rule also reported (a provider token, a hard-coded
  // JWT key) is never lowered because a `name = "value"` hit on the same
  // line had a mock name, a comment around it or a made-up value.
  const heuristicPair = isHeuristicSecretFinding(first) && isHeuristicSecretFinding(second);
  const valueJudged = (finding: Finding): boolean =>
    isPlaceholderAdjusted(finding) || (finding.adjustments?.includes(ADJUSTMENT_UNLIKELY_VALUE) ?? false);
  const bothUnlikely =
    heuristicPair &&
    !bothPlaceholder &&
    (valueJudged(first) || importedOnly(first)) &&
    (valueJudged(second) || importedOnly(second)) &&
    (valueJudged(first) || valueJudged(second));
  // The name and the comment are facts about the place, not about one
  // engine's value: either engine's record is kept.
  const either = (reason: string): boolean =>
    (first.adjustments?.includes(reason) ?? false) || (second.adjustments?.includes(reason) ?? false);
  const testName = heuristicPair && either(ADJUSTMENT_TEST_NAME);
  const inComment = heuristicPair && either(ADJUSTMENT_COMMENT_CONTEXT);
  const a = restoreConfidence(first);
  const b = restoreConfidence(second);
  let merged = mergePairUnadjusted(a, b);
  if (bothPlaceholder) merged = lowerConfidence(merged, ADJUSTMENT_PLACEHOLDER, "low");
  if (bothUnlikely) merged = lowerConfidence(merged, ADJUSTMENT_UNLIKELY_VALUE, "low");
  if (testName) merged = lowerConfidence(merged, ADJUSTMENT_TEST_NAME, "low");
  if (inComment) merged = lowerConfidence(merged, ADJUSTMENT_COMMENT_CONTEXT, "step");
  return merged;
}

/** The stronger of two secret verification states (verified > unverified > none). */
function strongestVerification(
  a: Finding["secretVerification"],
  b: Finding["secretVerification"],
): Finding["secretVerification"] {
  if (a === "verified" || b === "verified") return "verified";
  if (a === "unverified" || b === "unverified") return "unverified";
  return undefined;
}

/**
 * Merge two findings about the same thing (the same secret value, found by
 * two engines), as `crossEngineDedupe` merges a pair: highest severity and
 * confidence, every engine and rule listed, the strongest verification state.
 */
export function mergeFindingPair(first: Finding, second: Finding): Finding {
  return mergePair(first, second);
}

/** Rule ids listed in `provenance.rules` of a merged finding at most. */
const MAX_MERGED_RULES = 100;

/** A finding read from an imported SARIF file (and not merged with any other engine). */
function importedOnly(finding: Finding): boolean {
  return enginesOf(finding).every((engine) => engine.startsWith("import:"));
}

function mergePairUnadjusted(a: Finding, b: Finding): Finding {
  const bySeverity = higherSeverity(a, b);
  // A finding of a code-audit engine keeps its identity (rule, fingerprint,
  // evidence, status) when an imported result is merged into it, so that
  // importing a SARIF file never changes a finding that baselines, ignore
  // entries and verdicts already refer to. Severity and confidence are still
  // the higher of the two.
  const importedA = importedOnly(a);
  const importedB = importedOnly(b);
  const primary =
    importedA !== importedB
      ? importedA
        ? b
        : a
      : higherConfidence(bySeverity, bySeverity === a ? b : a);
  const engines = mergeEngines(a, b);
  // At most MAX_MERGED_RULES rule ids are listed: thousands of results of
  // one imported file can merge into one finding, and the list must not grow
  // (and be copied) with each of them.
  const rules = [...new Set([...rulesOf(a), ...rulesOf(b)])].slice(0, MAX_MERGED_RULES);
  // Git history of the secret (`scan --history`), whichever engine's
  // result carried it.
  const history = a.history ?? b.history;
  const tags = [...new Set([...(a.tags ?? []), ...(b.tags ?? [])])].sort();
  // Live verification of a secret (`--verify-secrets`): the strongest state
  // either engine reached. A verified credential is high confidence.
  const secretVerification = strongestVerification(a.secretVerification, b.secretVerification);
  return {
    ...primary,
    ...(history ? { history } : {}),
    ...(tags.length > 0 ? { tags } : {}),
    ...(secretVerification ? { secretVerification } : {}),
    severity: bySeverity.severity,
    confidence: secretVerification === "verified" ? "high" : higherConfidence(a, b).confidence,
    provenance: {
      ...primary.provenance,
      engines,
      // Only recorded when several rules were folded into this finding.
      ...(rules.length > 1 ? { rules } : {}),
    },
  };
}

/**
 * External SAST engines whose own results are collapsed when two of their
 * rules flag the same code for the same weakness (for example a pattern rule
 * and a taint rule both reporting `eval` on one line). Built-in rule hits are
 * deduplicated by the rule engine itself, and secret findings are never
 * collapsed this way: two different secrets on one line are two findings.
 */
const SAME_ENGINE_COLLAPSE = new Set(["opengrep", "semgrep"]);

function collapsibleWithinEngine(a: Finding, b: Finding, engines: string[]): boolean {
  return (
    a.category === "sast" &&
    b.category === "sast" &&
    a.ruleId !== b.ruleId &&
    engines.every((engine) => SAME_ENGINE_COLLAPSE.has(engine))
  );
}

/** True when `existing` (kept earlier) absorbs `finding` (see `crossEngineDedupe`). */
function mergeable(existing: Finding, finding: Finding): boolean {
  if (existing.file !== finding.file) return false;
  if (!sameCwe(existing, finding)) return false;
  if (!rangesOverlap(existing, finding)) return false;
  const existingEngines = enginesOf(existing);
  const findingEngines = enginesOf(finding);
  return !(
    existingEngines.every((engine) => findingEngines.includes(engine)) &&
    !collapsibleWithinEngine(existing, finding, findingEngines)
  );
}

/**
 * The definition of `crossEngineDedupe`, comparing every pair: kept for the
 * tests that check the indexed version gives the same result. Quadratic; do
 * not use on scan results.
 */
export function crossEngineDedupeReference(findings: Finding[]): Finding[] {
  const kept: Finding[] = [];
  for (const finding of findings) {
    let merged = false;
    for (let index = 0; index < kept.length; index += 1) {
      const existing = kept[index];
      if (!existing || !mergeable(existing, finding)) continue;
      kept[index] = mergePair(existing, finding);
      merged = true;
      break;
    }
    if (!merged) kept.push(finding);
  }
  return kept;
}

/** Lines per bucket of the line index. */
const LINE_BUCKET = 64;
/** A range over more buckets than this is kept in the group's list of wide entries. */
const MAX_BUCKETS_PER_RANGE = 32;

/**
 * The line buckets of a finding's range. A range whose ends are not safe
 * integers (Infinity, NaN, 2^60) is wide: the bucket loop must never run on
 * numbers where `+ 1` changes nothing.
 */
function bucketsOf(finding: Finding): { first: number; last: number; wide: boolean } {
  const start = Math.max(0, Math.floor(finding.startLine));
  const end = Math.max(start, Math.floor(finding.endLine));
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)) return { first: 0, last: 0, wide: true };
  const first = Math.floor(start / LINE_BUCKET);
  const last = Math.floor(end / LINE_BUCKET);
  return { first, last, wide: last - first + 1 > MAX_BUCKETS_PER_RANGE };
}

/**
 * Cross-engine dedupe for SAST and secrets findings.
 *
 * Two findings are merged when they are in the same file, their line ranges
 * overlap, they share a CWE, and they come from different engines. Two
 * results of the same external SAST engine that meet the same conditions but
 * come from different rules are merged too. The merged finding keeps the
 * highest severity and confidence, lists every engine in `provenance.engines`
 * and, when more than one rule contributed, every rule id in
 * `provenance.rules`.
 *
 * Findings are processed in order and each one merges into the first kept
 * finding it matches (`crossEngineDedupeReference` is that definition). To
 * stay linear on large results, kept findings are indexed by file and CWE,
 * then by line bucket, so a finding is only compared with kept findings
 * whose ranges can overlap it; the candidates are tried in kept order, so
 * the result is identical. A merge can change a kept finding's range (the
 * merged finding takes the primary's location), so the new range is
 * registered too; stale registrations are harmless because every candidate
 * is checked against its current range.
 */
export function crossEngineDedupe(findings: Finding[]): Finding[] {
  const kept: Finding[] = [];
  const index = new MergeIndex(kept);
  for (const finding of findings) {
    // Without a CWE a finding never merges and nothing merges into it.
    if (!finding.cwe) {
      kept.push(finding);
      continue;
    }
    const target = index.firstMergeable(finding);
    if (target >= 0) {
      kept[target] = mergePair(kept[target] as Finding, finding);
      index.register(target);
    } else {
      kept.push(finding);
      index.register(kept.length - 1);
    }
  }
  return kept;
}

/** Candidates gathered from one bucket or wide list at most (a bound on pathological input). */
const MAX_CANDIDATES_PER_LIST = 2_048;

/** An index list; `sorted` while every index was appended in increasing order. */
interface IndexList {
  items: number[];
  sorted: boolean;
}

interface EngineSubgroup {
  /** The engines of the findings registered here. */
  engines: string[];
  /** Bucket number -> indexes whose range touched the bucket. */
  buckets: Map<number, IndexList>;
  /** Indexes whose range spans too many buckets to register. */
  wide: IndexList;
}

function pushOnce(list: IndexList, index: number): void {
  const last = list.items[list.items.length - 1];
  if (last === index) return;
  if (last !== undefined && index < last) list.sorted = false;
  list.items.push(index);
}

/**
 * The index of `crossEngineDedupe` and `mergeImportedInto`: findings by file
 * and CWE, then by the set of engines that reported them, then by line
 * bucket (wide ranges in a list of their own).
 *
 * The engine level keeps the work linear on input that a SARIF file can
 * shape: a finding never merges into one whose engines are all among its
 * own (unless both come from engines that collapse their own rules), so a
 * whole subgroup of such findings - for example 40,000 results of one tool
 * on the same wide range - is skipped without looking at its members. The
 * answer is the lowest index that merges, as the reference definition
 * requires; a list kept in increasing order is scanned only up to its first
 * match, and no list gives more than `MAX_CANDIDATES_PER_LIST` candidates (a
 * bound reached only by pathological input). A merge can change a finding's
 * engines and range: it is registered again; stale registrations are
 * harmless because every candidate is checked against its current state.
 */
class MergeIndex {
  private readonly groups = new Map<string, Map<string, EngineSubgroup>>();

  constructor(private readonly items: Finding[]) {}

  private groupOf(finding: Finding): Map<string, EngineSubgroup> | undefined {
    if (!finding.cwe) return undefined;
    const key = `${finding.file}\u0000${finding.cwe.toUpperCase()}`;
    let group = this.groups.get(key);
    if (!group) {
      group = new Map();
      this.groups.set(key, group);
    }
    return group;
  }

  register(position: number): void {
    const finding = this.items[position] as Finding;
    const group = this.groupOf(finding);
    if (!group) return;
    const engines = enginesOf(finding).sort();
    const engineKey = engines.join("\u0000");
    let subgroup = group.get(engineKey);
    if (!subgroup) {
      subgroup = { engines, buckets: new Map(), wide: { items: [], sorted: true } };
      group.set(engineKey, subgroup);
    }
    const { first, last, wide } = bucketsOf(finding);
    if (wide) {
      pushOnce(subgroup.wide, position);
      return;
    }
    for (let bucket = first; bucket <= last; bucket += 1) {
      const list = subgroup.buckets.get(bucket);
      if (list) pushOnce(list, position);
      else subgroup.buckets.set(bucket, { items: [position], sorted: true });
    }
  }

  /** The lowest registered index `finding` merges into, or -1. */
  firstMergeable(finding: Finding, accept: (existing: Finding) => boolean = () => true): number {
    const group = this.groupOf(finding);
    if (!group) return -1;
    const findingEngines = enginesOf(finding);
    const collapsible = findingEngines.every((engine) => SAME_ENGINE_COLLAPSE.has(engine));
    let best = -1;
    const scan = (list: IndexList | undefined): void => {
      if (!list) return;
      const limit = Math.min(list.items.length, MAX_CANDIDATES_PER_LIST);
      for (let item = 0; item < limit; item += 1) {
        const position = list.items[item] as number;
        if (best >= 0 && position >= best) {
          if (list.sorted) return;
          continue;
        }
        const existing = this.items[position] as Finding;
        if (accept(existing) && mergeable(existing, finding)) {
          best = position;
          if (list.sorted) return;
        }
      }
    };
    const { first, last, wide } = bucketsOf(finding);
    for (const subgroup of group.values()) {
      if (!collapsible && subgroup.engines.every((engine) => findingEngines.includes(engine))) continue;
      scan(subgroup.wide);
      if (wide) {
        for (const list of subgroup.buckets.values()) scan(list);
      } else {
        for (let bucket = first; bucket <= last; bucket += 1) scan(subgroup.buckets.get(bucket));
      }
    }
    return best;
  }
}

/**
 * Fold imported findings into the findings of a stored run (`code-audit
 * import --into`), with the rule `scan --import` applies. Each imported
 * finding that `crossEngineDedupe` would merge into an existing finding
 * (same file, overlapping lines, same CWE, another engine) is merged into
 * it; the existing finding keeps its identity (see `mergePairUnadjusted`),
 * including its status. An existing finding suppressed by the ignore file,
 * or dismissed by a reviewer, absorbs an imported result only when that
 * result starts inside the finding's own lines (it then stays suppressed or
 * dismissed); otherwise the result is a separate, active finding. Hotspots
 * and findings suppressed inline or by an imported SARIF file take nothing
 * in. Used by `import --into` and, after the ignore file is applied, by the
 * scan. Existing findings are never merged with each other here.
 */
export function mergeImportedInto(
  existing: readonly Finding[],
  imported: readonly Finding[],
): {
  findings: Finding[];
  added: Finding[];
  merged: Map<string, Finding>;
  /** For each imported finding: the fingerprint of the existing finding it was merged into. */
  mergedInto: Array<string | undefined>;
} {
  const findings = [...existing];
  const index = new MergeIndex(findings);
  const takesIn = (finding: Finding): boolean =>
    finding.kind !== "hotspot" &&
    (finding.status !== "suppressed" || finding.suppression?.source === "ignore-file");
  findings.forEach((finding, position) => {
    if (takesIn(finding)) index.register(position);
  });
  // A finding taken out of the counts (suppressed by the ignore file, or
  // dismissed by a reviewer) absorbs an imported result only when the result
  // starts inside its own lines: an ignore entry for one flaw must not
  // swallow another tool's result for a different flaw that merely overlaps.
  const absorbs = (existing: Finding, finding: Finding): boolean =>
    takesIn(existing) &&
    (existing.status !== "suppressed" && existing.status !== "false_positive"
      ? true
      : finding.startLine >= existing.startLine && finding.startLine <= existing.endLine);
  const added: Finding[] = [];
  const merged = new Map<string, Finding>();
  const mergedInto: Array<string | undefined> = [];
  for (const finding of imported) {
    const target =
      !finding.cwe || finding.status === "suppressed"
        ? -1
        : index.firstMergeable(finding, (existing) => absorbs(existing, finding));
    if (target < 0) {
      added.push(finding);
      mergedInto.push(undefined);
      continue;
    }
    const result = mergePair(findings[target] as Finding, finding);
    findings[target] = result;
    index.register(target);
    merged.set(result.fingerprint, result);
    mergedInto.push(result.fingerprint);
  }
  return { findings, added, merged, mergedInto };
}

function scaIdentity(finding: Finding): { scope: string; ids: string[] } {
  // The file is part of the identity: the same vulnerable release pinned in
  // two lockfiles is two findings, one per file that has to be changed.
  const scope = `${finding.file}\u0000${scaDedupeKey({
    ecosystem: finding.ecosystem,
    package: finding.package,
    installedVersion: finding.installedVersion,
    advisoryId: "",
  })}`;
  const ids = [finding.advisoryId, ...(finding.aliases ?? [])]
    .filter((id): id is string => typeof id === "string" && id.length > 0)
    .map((id) => id.toUpperCase());
  // A finding without any advisory id is only ever equal to itself.
  return { scope, ids: ids.length > 0 ? ids : [`RULE:${finding.ruleId}`] };
}

function preferredAdvisoryRank(id: string | undefined): number {
  if (!id) return 0;
  if (/^GHSA-/i.test(id)) return 3;
  if (/^CVE-/i.test(id)) return 2;
  return 1;
}

/**
 * Merge SCA findings from the built-in OSV query and an external scanner.
 *
 * Two findings are the same vulnerability when they are for the same
 * (file, ecosystem, normalized name, version) and their advisory id / alias sets
 * intersect, so a group reported as GHSA-y by one engine merges with the
 * PYSEC-x (alias GHSA-y) reported by the other. The merged finding keeps the
 * highest severity and confidence, the union of aliases, the preferred
 * advisory id (GHSA, then CVE) and lists every engine.
 */
export function mergeScaFindings(
  primary: Finding[],
  secondary: Finding[],
): Finding[] {
  const result: Array<Finding | undefined> = [];
  const index = new Map<string, number>();

  const add = (finding: Finding): void => {
    const { scope, ids } = scaIdentity(finding);
    const keys = ids.map((id) => `${scope}${id}`);
    const hits = [
      ...new Set(
        keys
          .map((key) => index.get(key))
          .filter((slot): slot is number => slot !== undefined),
      ),
    ].sort((a, b) => a - b);
    const target = hits[0];
    if (target === undefined) {
      for (const key of keys) index.set(key, result.length);
      result.push(finding);
      return;
    }
    // The new finding can bridge several earlier ones; fold them all in.
    let merged = result[target] as Finding;
    for (const slot of hits.slice(1)) {
      const other = result[slot];
      if (!other) continue;
      merged = mergeScaPair(merged, other);
      result[slot] = undefined;
    }
    merged = mergeScaPair(merged, finding);
    result[target] = merged;
    for (const id of scaIdentity(merged).ids) index.set(`${scope}${id}`, target);
  };

  for (const finding of primary) add(finding);
  for (const finding of secondary) add(finding);
  return result.filter((finding): finding is Finding => finding !== undefined);
}

function mergeScaPair(existing: Finding, finding: Finding): Finding {
  const bySeverity = higherSeverity(existing, finding);
  let base = higherConfidence(bySeverity, bySeverity === existing ? finding : existing);
  let other = base === existing ? finding : existing;
  // Prefer the finding named after the GHSA (then CVE) id, so rule id,
  // fingerprint and advisory id stay consistent with each other.
  if (preferredAdvisoryRank(other.advisoryId) > preferredAdvisoryRank(base.advisoryId)) {
    [base, other] = [other, base];
  }
  // Keep the location from the finding that knows where the package is declared.
  if (base.startLine <= 1 && other.startLine > 1) {
    base = { ...base, startLine: other.startLine, endLine: other.endLine };
  }
  const advisoryId = base.advisoryId ?? other.advisoryId;
  const aliases = [
    ...new Set(
      [
        existing.advisoryId,
        finding.advisoryId,
        ...(existing.aliases ?? []),
        ...(finding.aliases ?? []),
      ].filter((id): id is string => typeof id === "string" && id.length > 0),
    ),
  ].filter((id) => id !== advisoryId);
  // The fixed version and the remediation text must name the same release:
  // both come from `base`, or, when only the other finding knows a fix, the
  // text is rebuilt for that version.
  const fixedVersion = base.fixedVersion ?? other.fixedVersion;
  const cvss =
    existing.cvss !== undefined && finding.cvss !== undefined
      ? Math.max(existing.cvss, finding.cvss)
      : existing.cvss ?? finding.cvss;
  const merged: Finding = {
    ...base,
    severity: bySeverity.severity,
    confidence: higherConfidence(existing, finding).confidence,
    aliases,
    provenance: {
      ...base.provenance,
      engines: mergeEngines(existing, finding),
    },
  };
  if (advisoryId !== undefined) merged.advisoryId = advisoryId;
  // The advisory records of both (each with its own OSV aliases), so a VEX
  // statement has to cover every one of them.
  const members = new Map<string, { id: string; aliases: string[] }>();
  let truncated = existing.advisoryMembersTruncated === true || finding.advisoryMembersTruncated === true;
  for (const source of [existing, finding]) {
    const list = source.advisoryMembers ?? (source.advisoryId ? [{ id: source.advisoryId, aliases: source.aliases ?? [] }] : []);
    for (const member of list) {
      const known = members.get(member.id);
      if (known) {
        const union = [...new Set([...known.aliases, ...member.aliases])];
        if (union.length > 64) truncated = true;
        known.aliases = union.slice(0, 64);
      } else if (members.size < 64) {
        if (member.aliases.length > 64) truncated = true;
        members.set(member.id, { id: member.id, aliases: member.aliases.slice(0, 64) });
      } else {
        truncated = true;
      }
    }
  }
  if (members.size > 0) merged.advisoryMembers = [...members.values()];
  if (truncated) merged.advisoryMembersTruncated = true;
  else delete merged.advisoryMembersTruncated;
  if (fixedVersion !== undefined) {
    merged.fixedVersion = fixedVersion;
    if (base.fixedVersion === undefined) {
      merged.remediation = scaRemediation(base.package ?? other.package ?? "", fixedVersion);
    }
  }
  if (cvss !== undefined) merged.cvss = cvss;
  // One side knows the package is malicious (the engines can see different
  // records of one advisory): the merged finding says so, whichever side
  // gave it its rule id.
  const malicious = base.advisoryKind === MALICIOUS_PACKAGE_KIND ? base : other.advisoryKind === MALICIOUS_PACKAGE_KIND ? other : undefined;
  if (malicious) {
    merged.advisoryKind = MALICIOUS_PACKAGE_KIND;
    merged.severity = "critical";
    merged.title = malicious.title;
    if (malicious !== base && (base.cwe === undefined || base.cwe === "CWE-1104") && malicious.cwe) merged.cwe = malicious.cwe;
    merged.remediation = maliciousRemediation(
      base.package ?? other.package ?? "",
      base.installedVersion ?? other.installedVersion,
      fixedVersion,
    );
  }
  return merged;
}
