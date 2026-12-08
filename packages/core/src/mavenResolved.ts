/**
 * A resolved dependency list of a Maven project, committed next to its
 * pom.xml. Maven has no lockfile of its own, and resolving a pom.xml takes
 * Maven itself, which is never run here; a list that Maven wrote is read
 * instead, the way a lockfile is:
 *
 * - `dependency-tree.json`: the output of
 *   `mvn dependency:tree -DoutputType=json -DoutputFile=dependency-tree.json`
 *   (maven-dependency-plugin 3.7.0 or later). Every resolved artifact is in
 *   it once, with its scope.
 * - `lockfile.json`: the lockfile of the maven-lockfile plugin
 *   (io.github.chains-project:maven-lockfile, `lockFileVersion` 1). It holds
 *   the whole graph; the entries with `"included": false` lost the version
 *   mediation and are not part of the build.
 *
 * Both are JSON trees of `groupId` / `artifactId` / `version` / `scope`.
 * The reader is strict: a file that is not exactly such a tree is not used
 * at all, and the pom.xml is then read on its own, as without a list.
 * Nothing is executed and nothing is fetched.
 */
import { LineIndex, mergeScope } from "./jsLockfiles.js";
import type { DependencyScope, ScaPackage } from "./sca.js";

/** File names that are looked for next to a pom.xml, in this order. */
export const MAVEN_RESOLVED_LIST_NAMES = ["dependency-tree.json", "lockfile.json"] as const;

export type MavenResolvedFormat = "dependency-tree" | "maven-lockfile";

export const MAVEN_RESOLVED_LIMITS = {
  /** Entries of the tree that are visited. */
  maxNodes: 200_000,
  /** Nesting of `children`. */
  maxDepth: 400,
};

export function isMavenResolvedListName(base: string): boolean {
  return (MAVEN_RESOLVED_LIST_NAMES as readonly string[]).includes(base);
}

/**
 * True when a file of one of the two names looks like what the name says
 * (the inventory then treats it as a lockfile). `lockfile.json` is a name
 * other tools could use, so it must carry maven-lockfile's `lockFileVersion`.
 */
export function looksLikeMavenResolvedList(base: string, text: string): boolean {
  if (!/^\s*\{/.test(text.slice(0, 200))) return false;
  if (!text.includes('"groupId"') || !text.includes('"artifactId"')) return false;
  if (base === "dependency-tree.json") return true;
  if (base === "lockfile.json") return text.includes('"lockFileVersion"');
  return false;
}

export interface MavenResolvedList {
  format: MavenResolvedFormat;
  /** The project the list was written for. */
  project: { groupId?: string; artifactId?: string; version?: string };
  /** One entry per `groupId:artifactId` and version, direct ones marked. */
  packages: ScaPackage[];
}

const SANE_COORDINATE = /^[^\s"'<>&]{1,200}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

/**
 * Maven scope to the scopes of the report: `test` and `provided` are not in
 * what is deployed and count as development dependencies; an `<optional>`
 * dependency keeps the scope the pom.xml parser gives it.
 */
function scopeOf(scope: string | undefined, optional: boolean): DependencyScope {
  if (scope === "test" || scope === "provided") return "dev";
  return optional ? "optional" : "runtime";
}

/**
 * Parse a resolved dependency list. Returns `{ problem }` when the file is
 * not a list this reader fully understands; it is then not used.
 */
export function parseMavenResolvedList(content: string, file: string): MavenResolvedList | { problem: string } {
  const base = file.split(/[\\/]/).pop() ?? file;
  let data: unknown;
  try {
    data = JSON.parse(content.charCodeAt(0) === 0xfeff ? content.slice(1) : content);
  } catch {
    return { problem: "is not valid JSON" };
  }
  if (!isRecord(data)) return { problem: "is not a JSON object" };
  const format: MavenResolvedFormat = base === "lockfile.json" || "lockFileVersion" in data ? "maven-lockfile" : "dependency-tree";
  let top: unknown;
  if (format === "maven-lockfile") {
    if (data.lockFileVersion !== 1) {
      return { problem: `has lockFileVersion ${JSON.stringify(data.lockFileVersion) ?? "none"}; only version 1 of the maven-lockfile format is read` };
    }
    top = data.dependencies;
    if (!Array.isArray(top)) return { problem: "has no dependencies list" };
  } else {
    // A project without dependencies has no `children`.
    top = data.children ?? [];
    if (!Array.isArray(top)) return { problem: "has no children list" };
  }
  const project = {
    ...(text(data.groupId) ? { groupId: text(data.groupId) } : {}),
    ...(text(data.artifactId) ? { artifactId: text(data.artifactId) } : {}),
    ...(text(data.version) ? { version: text(data.version) } : {}),
  };
  if (!project.artifactId) return { problem: "does not name the project it was written for (artifactId)" };
  for (const value of Object.values(project)) {
    if (!SANE_COORDINATE.test(value as string)) return { problem: "names its project with a groupId, artifactId or version that is not a coordinate" };
  }

  // First line of each artifactId, for the line of a finding.
  const lines = new LineIndex(content);
  // Both writers put `groupId` right before `artifactId` in an entry; the
  // artifactId alone is the fallback.
  const lineOfArtifact = new Map<string, number>();
  const lineOfCoordinate = new Map<string, number>();
  const pattern = /(?:"groupId"\s*:\s*"((?:[^"\\]|\\.)*)"\s*,\s*)?"artifactId"\s*:\s*"((?:[^"\\]|\\.)*)"/g;
  for (let match = pattern.exec(content); match !== null; match = pattern.exec(content)) {
    const raw = match[2] as string;
    const line = lines.lineOf(match.index + match[0].lastIndexOf('"artifactId"'));
    if (!lineOfArtifact.has(raw)) lineOfArtifact.set(raw, line);
    if (match[1] !== undefined && !lineOfCoordinate.has(`${match[1]}\n${raw}`)) lineOfCoordinate.set(`${match[1]}\n${raw}`, line);
  }
  const quoted = (value: string): string => JSON.stringify(value).slice(1, -1);

  const byKey = new Map<string, ScaPackage>();
  const stack: Array<{ nodes: unknown[]; depth: number }> = [{ nodes: top as unknown[], depth: 1 }];
  let visited = 0;
  while (stack.length > 0) {
    const { nodes, depth } = stack.pop() as { nodes: unknown[]; depth: number };
    if (depth > MAVEN_RESOLVED_LIMITS.maxDepth) return { problem: `is nested deeper than ${MAVEN_RESOLVED_LIMITS.maxDepth} levels` };
    for (const node of nodes) {
      visited += 1;
      if (visited > MAVEN_RESOLVED_LIMITS.maxNodes) return { problem: `has more than ${MAVEN_RESOLVED_LIMITS.maxNodes} entries` };
      if (!isRecord(node)) return { problem: "has an entry that is not an object" };
      const groupId = text(node.groupId);
      const artifactId = text(node.artifactId);
      const version = text(node.version);
      if (!groupId || !artifactId || !version || !SANE_COORDINATE.test(groupId) || !SANE_COORDINATE.test(artifactId) || !SANE_COORDINATE.test(version)) {
        return { problem: "has an entry without a usable groupId, artifactId and version" };
      }
      if (node.children !== undefined) {
        if (!Array.isArray(node.children)) return { problem: "has an entry whose children are not a list" };
        if (node.children.length > 0) stack.push({ nodes: node.children, depth: depth + 1 });
      }
      if (format === "maven-lockfile") {
        // Lost the version mediation: not in the build.
        if (node.included === false) continue;
        if (node.included !== undefined && node.included !== true) return { problem: "has an entry whose `included` is not true or false" };
      }
      const scopeText = node.scope === undefined || node.scope === "" ? undefined : text(node.scope);
      if (node.scope !== undefined && node.scope !== "" && scopeText === undefined) return { problem: "has an entry whose scope is not a text" };
      const scope = scopeOf(scopeText, node.optional === true || node.optional === "true");
      const key = `${groupId}:${artifactId}@${version}`;
      const direct = depth === 1;
      const known = byKey.get(key);
      if (known) {
        // The same artifact twice (a classifier, a second path): the scope
        // that reaches furthest counts.
        const merged = mergeScope(known.scope, scope) ?? scope;
        known.scope = merged;
        if (merged === "dev") known.dev = true;
        else delete known.dev;
        if (direct) known.direct = true;
        continue;
      }
      byKey.set(key, {
        name: `${groupId}:${artifactId}`,
        version,
        ecosystem: "Maven",
        file,
        line: lineOfCoordinate.get(`${quoted(groupId)}\n${quoted(artifactId)}`) ?? lineOfArtifact.get(quoted(artifactId)) ?? 1,
        manager: "maven",
        direct,
        scope,
        ...(scope === "dev" ? { dev: true } : {}),
      });
    }
  }
  const packages = [...byKey.values()].sort((a, b) => a.line - b.line || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return { format, project, packages };
}

/** What the pom.xml says, for the comparison with a list. */
export interface PomForComparison {
  /** `groupId` / `artifactId` of the project, where the pom states them plainly. */
  groupId?: string;
  artifactId?: string;
  /** Direct dependencies with the version the pom gives them. */
  packages: ReadonlyArray<{ name: string; version: string }>;
  /** `groupId:artifactId` of direct dependencies whose version is not known. */
  unresolved: readonly string[];
}

/**
 * Maven lists a relocated artifact under its new coordinates
 * (mysql:mysql-connector-java is com.mysql:mysql-connector-j in the tree),
 * and the pom's own name is then never in a list.
 */
export const MAVEN_RELOCATED_HINT = "an artifact that Maven relocated is listed under its new coordinates: declare those in the pom";

/** A version the pom leaves to Maven: a range, or LATEST / RELEASE. */
function isOpenVersion(version: string): boolean {
  return /^[[(]/.test(version) || version.includes(",") || version === "LATEST" || version === "RELEASE";
}

/**
 * Where a list disagrees with the pom.xml next to it: it was written for
 * another project, a direct dependency of the pom is not in it, or it holds
 * another version of one. Empty when the list matches. (A list is only ever
 * compared in this direction: what the pom inherits from a parent POM is in
 * the list and not in the pom.)
 */
export function mavenListMismatches(list: MavenResolvedList, pom: PomForComparison): string[] {
  const out: string[] = [];
  const plain = (value: string | undefined): value is string => value !== undefined && !value.includes("${");
  if (plain(pom.artifactId) && list.project.artifactId !== pom.artifactId) {
    out.push(`it was written for ${list.project.groupId ? `${list.project.groupId}:` : ""}${list.project.artifactId}`);
    return out;
  }
  if (plain(pom.groupId) && list.project.groupId !== undefined && list.project.groupId !== pom.groupId) {
    out.push(`it was written for ${list.project.groupId}:${list.project.artifactId}`);
    return out;
  }
  const listed = new Map<string, Set<string>>();
  for (const pkg of list.packages) {
    const versions = listed.get(pkg.name) ?? new Set<string>();
    versions.add(pkg.version);
    listed.set(pkg.name, versions);
  }
  const wanted = new Map<string, string[]>();
  for (const pkg of pom.packages) wanted.set(pkg.name, [...(wanted.get(pkg.name) ?? []), pkg.version]);
  for (const [name, versions] of wanted) {
    const have = listed.get(name);
    if (!have) {
      out.push(`${name} is not in it`);
      continue;
    }
    // Declared twice with two versions: Maven takes one of them.
    if (versions.some((version) => have.has(version) || isOpenVersion(version))) continue;
    out.push(`${name} is ${versions[0] as string} in the pom and ${[...have].sort().join(" / ")} in the list`);
  }
  for (const name of new Set(pom.unresolved)) {
    if (!wanted.has(name) && !listed.has(name)) out.push(`${name} is not in it`);
  }
  return out;
}
