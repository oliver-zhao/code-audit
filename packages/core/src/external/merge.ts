import {
  ADJUSTMENT_PLACEHOLDER,
  CONFIDENCE_ORDER,
  SEVERITY_ORDER,
  lowerConfidence,
  restoreConfidence,
  type Finding,
} from "../finding.js";
import { scaRemediation } from "../sca.js";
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
  const bothPlaceholder = isPlaceholderAdjusted(first) && isPlaceholderAdjusted(second);
  const a = restoreConfidence(first);
  const b = restoreConfidence(second);
  const merged = mergePairUnadjusted(a, b);
  return bothPlaceholder ? lowerConfidence(merged, ADJUSTMENT_PLACEHOLDER, "low") : merged;
}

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
  const rules = [...new Set([...rulesOf(a), ...rulesOf(b)])];
  // Git history of the secret (`scan --history`), whichever engine's
  // result carried it.
  const history = a.history ?? b.history;
  const tags = [...new Set([...(a.tags ?? []), ...(b.tags ?? [])])].sort();
  return {
    ...primary,
    ...(history ? { history } : {}),
    ...(tags.length > 0 ? { tags } : {}),
    severity: bySeverity.severity,
    confidence: higherConfidence(a, b).confidence,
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

interface DedupeGroup {
  /** Bucket number -> indexes into `kept` whose range touched the bucket. */
  buckets: Map<number, number[]>;
  /** Indexes into `kept` whose range spans too many buckets to register. */
  wide: number[];
}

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
  const groups = new Map<string, DedupeGroup>();
  const register = (group: DedupeGroup, index: number): void => {
    const { first, last, wide } = bucketsOf(kept[index] as Finding);
    if (wide) {
      group.wide.push(index);
      return;
    }
    for (let bucket = first; bucket <= last; bucket += 1) {
      const list = group.buckets.get(bucket);
      if (list) {
        if (list[list.length - 1] !== index) list.push(index);
      } else group.buckets.set(bucket, [index]);
    }
  };
  for (const finding of findings) {
    // Without a CWE a finding never merges and nothing merges into it.
    if (!finding.cwe) {
      kept.push(finding);
      continue;
    }
    const key = `${finding.file}\u0000${finding.cwe.toUpperCase()}`;
    let group = groups.get(key);
    if (!group) {
      group = { buckets: new Map(), wide: [] };
      groups.set(key, group);
    }
    const candidates = new Set<number>(group.wide);
    const { first, last, wide } = bucketsOf(finding);
    if (wide) {
      for (const list of group.buckets.values()) for (const index of list) candidates.add(index);
    } else {
      for (let bucket = first; bucket <= last; bucket += 1) {
        for (const index of group.buckets.get(bucket) ?? []) candidates.add(index);
      }
    }
    let target = -1;
    for (const index of [...candidates].sort((a, b) => a - b)) {
      if (mergeable(kept[index] as Finding, finding)) {
        target = index;
        break;
      }
    }
    if (target >= 0) {
      kept[target] = mergePair(kept[target] as Finding, finding);
      register(group, target);
    } else {
      kept.push(finding);
      register(group, kept.length - 1);
    }
  }
  return kept;
}

/**
 * Fold imported findings into the findings of a stored run (`code-audit
 * import --into`). Each imported finding that `crossEngineDedupe` would merge
 * into an existing active finding (same file, overlapping lines, same CWE,
 * another engine) is merged into it; the existing finding keeps its identity
 * (see `mergePairUnadjusted`). The others are returned in `added`. Existing
 * findings are never merged with each other here, and a suppressed or
 * dismissed existing finding takes nothing in.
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
  const groups = new Map<string, number[]>();
  findings.forEach((finding, index) => {
    if (!finding.cwe || finding.kind === "hotspot") return;
    if (finding.status === "suppressed" || finding.status === "false_positive") return;
    const key = `${finding.file}\u0000${finding.cwe.toUpperCase()}`;
    const list = groups.get(key);
    if (list) list.push(index);
    else groups.set(key, [index]);
  });
  const added: Finding[] = [];
  const merged = new Map<string, Finding>();
  const mergedInto: Array<string | undefined> = [];
  for (const finding of imported) {
    const key = finding.cwe ? `${finding.file}\u0000${finding.cwe.toUpperCase()}` : undefined;
    const candidates = key === undefined || finding.status === "suppressed" ? undefined : groups.get(key);
    const target = candidates?.find((index) => mergeable(findings[index] as Finding, finding));
    if (target === undefined) {
      added.push(finding);
      mergedInto.push(undefined);
      continue;
    }
    const result = mergePair(findings[target] as Finding, finding);
    findings[target] = result;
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
  if (fixedVersion !== undefined) {
    merged.fixedVersion = fixedVersion;
    if (base.fixedVersion === undefined) {
      merged.remediation = scaRemediation(base.package ?? other.package ?? "", fixedVersion);
    }
  }
  if (cvss !== undefined) merged.cvss = cvss;
  return merged;
}
