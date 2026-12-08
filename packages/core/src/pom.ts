/**
 * Maven pom.xml: the direct dependencies of one pom, read with a single
 * linear forward scan (no regular expression runs across an unterminated
 * tag or comment) and bounded `${property}` resolution.
 *
 * Read: `project/{groupId,artifactId,version}`, `project/properties/*`,
 * `project/parent/{groupId,artifactId,version,relativePath}`,
 * `project/dependencyManagement/dependencies/dependency/{groupId,artifactId,version,scope,type}`,
 * `project/dependencies/dependency/{groupId,artifactId,version,scope,optional}`.
 * Everything else (build plugins, profiles) is not read, and transitive
 * dependencies are not resolved: Maven results are partial. No XML entity is
 * expanded. This file reads nothing but the text it is given; where a
 * version comes from a parent POM or an imported BOM, the caller supplies
 * those documents (`PomSources`, see pomResolve.ts).
 */
import { LineIndex } from "./jsLockfiles.js";
import { mavenUncheckedText, type DependencyScope, type ParsedDependencies, type ScaPackage } from "./sca.js";

/** Bounds of one pom. */
export const POM_LIMITS = {
  /** Longest resolved value. */
  maxValueLength: 1024,
  /** Characters produced by all property expansions of one pom. */
  maxExpansionWork: 64 * 1024,
  /** Nesting of `${...}` references. */
  maxDepth: 10,
  maxProperties: 2000,
  maxDependencies: 5000,
  /** Longest text of one element that is kept. */
  maxFieldText: 4096,
  /** Deepest element nesting that is tracked. */
  maxStack: 1000,
} as const;

interface RawDependency {
  fields: Map<string, string>;
  offset: number;
}

interface PomScan {
  properties: Map<string, string>;
  projectVersion?: string;
  projectGroupId?: string;
  projectArtifactId?: string;
  /** `project/parent/*`, as written. */
  parent: Map<string, string>;
  /** `project/dependencyManagement/dependencies/dependency`, as written. */
  managed: RawDependency[];
  dependencies: RawDependency[];
  droppedProperties: number;
  droppedDependencies: number;
}

/** One forward pass over the document: every step moves past what it read. */
function scanPom(content: string): PomScan {
  const result: PomScan = {
    properties: new Map(),
    parent: new Map(),
    managed: [],
    dependencies: [],
    droppedProperties: 0,
    droppedDependencies: 0,
  };
  const stack: string[] = [];
  let overflow = 0; // elements opened beyond maxStack
  let textStart = -1;
  let current: RawDependency | undefined;
  let currentManaged: RawDependency | undefined;
  const pathIs = (...names: string[]): boolean => {
    if (overflow > 0 || stack.length !== names.length) return false;
    for (let i = 0; i < names.length; i += 1) if (stack[i] !== names[i]) return false;
    return true;
  };
  const leafText = (end: number): string =>
    textStart >= 0 ? content.slice(textStart, Math.min(end, textStart + POM_LIMITS.maxFieldText)).trim() : "";
  let index = 0;
  while (index < content.length) {
    const open = content.indexOf("<", index);
    if (open < 0) break;
    if (content.startsWith("<!--", open)) {
      const close = content.indexOf("-->", open + 4);
      if (close < 0) break; // an unterminated comment runs to the end
      index = close + 3;
      continue;
    }
    if (content.startsWith("<![CDATA[", open)) {
      const close = content.indexOf("]]>", open + 9);
      if (close < 0) break;
      index = close + 3;
      continue;
    }
    if (content.startsWith("<?", open) || content.startsWith("<!", open)) {
      const close = content.indexOf(">", open + 2);
      if (close < 0) break;
      index = close + 1;
      continue;
    }
    const close = content.indexOf(">", open + 1);
    if (close < 0) break; // an unterminated tag ends the document
    const inner = content.slice(open + 1, close);
    index = close + 1;
    if (inner.startsWith("/")) {
      const name = inner.slice(1).trim();
      if (overflow > 0) {
        overflow -= 1;
        continue;
      }
      // Close the matching element (and anything left open inside it); only
      // the innermost 64 open elements are searched, so the work per tag is
      // bounded.
      let at = -1;
      for (let i = stack.length - 1; i >= 0 && i >= stack.length - 64; i -= 1) {
        if (stack[i] === name) {
          at = i;
          break;
        }
      }
      if (at < 0) continue;
      if (stack.length - 1 === at) {
        // Leaf values and the end of a dependency.
        if (pathIs("project", "properties", name)) {
          if (result.properties.size >= POM_LIMITS.maxProperties) result.droppedProperties += 1;
          else if (!result.properties.has(name)) result.properties.set(name, leafText(open));
        } else if (pathIs("project", "version")) {
          result.projectVersion = leafText(open);
        } else if (pathIs("project", "groupId")) {
          result.projectGroupId = leafText(open);
        } else if (pathIs("project", "artifactId")) {
          result.projectArtifactId = leafText(open);
        } else if (pathIs("project", "parent", name)) {
          if (!result.parent.has(name)) result.parent.set(name, leafText(open));
        } else if (
          currentManaged &&
          stack.length === 5 &&
          pathIs("project", "dependencyManagement", "dependencies", "dependency", name)
        ) {
          if (!currentManaged.fields.has(name)) currentManaged.fields.set(name, leafText(open));
        } else if (currentManaged && pathIs("project", "dependencyManagement", "dependencies", "dependency")) {
          if (result.managed.length >= POM_LIMITS.maxDependencies) result.droppedDependencies += 1;
          else result.managed.push(currentManaged);
          currentManaged = undefined;
        } else if (current && stack.length === 4 && pathIs("project", "dependencies", "dependency", name)) {
          if (!current.fields.has(name)) current.fields.set(name, leafText(open));
        } else if (current && pathIs("project", "dependencies", "dependency")) {
          if (result.dependencies.length >= POM_LIMITS.maxDependencies) result.droppedDependencies += 1;
          else result.dependencies.push(current);
          current = undefined;
        }
      }
      stack.length = at;
      textStart = -1;
      continue;
    }
    const selfClosing = inner.endsWith("/");
    const nameEnd = inner.search(/[\s/]/);
    const name = (nameEnd < 0 ? inner : inner.slice(0, nameEnd)).trim();
    if (!name || selfClosing) {
      // `<relativePath/>` in the parent means "not in this tree".
      if (selfClosing && name === "relativePath" && pathIs("project", "parent") && !result.parent.has(name)) {
        result.parent.set(name, "");
      }
      textStart = -1;
      continue;
    }
    if (stack.length >= POM_LIMITS.maxStack) {
      overflow += 1;
      continue;
    }
    stack.push(name);
    textStart = index;
    if (pathIs("project", "dependencies", "dependency")) current = { fields: new Map(), offset: open };
    else if (pathIs("project", "dependencyManagement", "dependencies", "dependency")) {
      currentManaged = { fields: new Map(), offset: open };
    }
  }
  return result;
}

/** Bounded `${...}` resolution over the properties of one pom. */
class PropertyResolver {
  private work = 0;
  private readonly memo = new Map<string, string | null>();
  /** Why a value stayed unresolved, when a limit was hit. */
  limitHit: string | undefined;

  constructor(private readonly properties: ReadonlyMap<string, string>) {}

  resolve(text: string): string | undefined {
    const value = this.expand(text, 0);
    return value === null || value.includes("${") || value === "" ? undefined : value;
  }

  private lookup(name: string, depth: number): string | null {
    const known = this.memo.get(name);
    if (known !== undefined) return known;
    const raw = this.properties.get(name);
    if (raw === undefined) return null;
    this.memo.set(name, null); // a cycle resolves to nothing
    const value = this.expand(raw, depth + 1);
    this.memo.set(name, value);
    return value;
  }

  private expand(text: string, depth: number): string | null {
    if (depth > POM_LIMITS.maxDepth) {
      this.limitHit ??= `property references nested deeper than ${POM_LIMITS.maxDepth}`;
      return null;
    }
    let out = "";
    let index = 0;
    while (index < text.length) {
      const start = text.indexOf("${", index);
      if (start < 0) {
        out += text.slice(index);
        break;
      }
      const end = text.indexOf("}", start + 2);
      if (end < 0) {
        out += text.slice(index);
        break;
      }
      out += text.slice(index, start);
      const replacement = end - start - 2 <= 200 ? this.lookup(text.slice(start + 2, end), depth) : null;
      if (replacement === null) return null;
      out += replacement;
      if (out.length > POM_LIMITS.maxValueLength) {
        this.limitHit ??= `a value longer than ${POM_LIMITS.maxValueLength} characters`;
        return null;
      }
      index = end + 1;
    }
    if (out.length > POM_LIMITS.maxValueLength) {
      this.limitHit ??= `a value longer than ${POM_LIMITS.maxValueLength} characters`;
      return null;
    }
    this.work += out.length;
    if (this.work > POM_LIMITS.maxExpansionWork) {
      this.limitHit ??= `more than ${POM_LIMITS.maxExpansionWork} characters of property expansion`;
      return null;
    }
    return out;
  }
}

const SANE_COORDINATE = /^[^\s"'<>&]{1,200}$/;

/** A coordinate as a pom writes it; a field may hold `${...}`. */
export interface PomCoordinate {
  groupId: string;
  artifactId: string;
  version: string;
}

/** What one pom says, before anything is resolved. */
export interface PomModel {
  groupId?: string;
  artifactId?: string;
  version?: string;
  parent?: PomCoordinate & { relativePath?: string };
  properties: Map<string, string>;
  /** `dependencyManagement` entries; `import` marks a BOM (`scope` import, `type` pom). */
  managed: Array<PomCoordinate & { import: boolean }>;
}

function modelOf(scan: PomScan): PomModel {
  const parentGroup = scan.parent.get("groupId");
  const parentArtifact = scan.parent.get("artifactId");
  const parentVersion = scan.parent.get("version");
  const managed: PomModel["managed"] = [];
  for (const entry of scan.managed) {
    const groupId = entry.fields.get("groupId");
    const artifactId = entry.fields.get("artifactId");
    const version = entry.fields.get("version");
    if (!groupId || !artifactId || !version) continue;
    const isImport = entry.fields.get("scope") === "import" && (entry.fields.get("type") ?? "jar") === "pom";
    // An entry for another artifact of the same coordinates (a test-jar, a
    // classifier) does not say which version the plain jar has.
    if (!isImport && ((entry.fields.get("type") ?? "jar") !== "jar" || entry.fields.has("classifier"))) continue;
    managed.push({
      groupId,
      artifactId,
      version,
      import: isImport,
    });
  }
  return {
    ...(scan.projectGroupId ? { groupId: scan.projectGroupId } : {}),
    ...(scan.projectArtifactId ? { artifactId: scan.projectArtifactId } : {}),
    ...(scan.projectVersion ? { version: scan.projectVersion } : {}),
    ...(parentGroup && parentArtifact && parentVersion
      ? {
          parent: {
            groupId: parentGroup,
            artifactId: parentArtifact,
            version: parentVersion,
            ...(scan.parent.has("relativePath") ? { relativePath: scan.parent.get("relativePath") as string } : {}),
          },
        }
      : {}),
    properties: scan.properties,
    managed,
  };
}

/** The model of a pom: what it declares, nothing resolved. Never throws. */
export function parsePomModel(content: string): PomModel {
  return modelOf(scanPom(content));
}

/** Resolve `${...}` in a text against a property map, with the pom limits. */
export function resolvePomText(text: string, properties: ReadonlyMap<string, string>): string | undefined {
  return new PropertyResolver(properties).resolve(text);
}

/**
 * Versions that a pom takes from outside itself: how the parent POMs and
 * imported BOMs of `model` answer for a `groupId:artifactId`. Built by
 * pomResolve.ts; absent when only the pom itself is read.
 */
export interface PomSources {
  /** Properties inherited from the parent chain (the pom's own win over them). */
  properties: ReadonlyMap<string, string>;
  /** Managed version of a dependency, already resolved, and where it is from. */
  managedVersion(groupId: string, artifactId: string, properties: ReadonlyMap<string, string>): { version: string; from: string } | undefined;
  /** What could not be read, for the warning. */
  notes: string[];
}

export interface ParsePomOptions {
  /** Builds the sources of a model; see pomResolve.ts. */
  sources?: (model: PomModel) => PomSources;
}

export interface ParsedPom extends ParsedDependencies {
  /** `groupId:artifactId` of the dependencies that still have no version. */
  unresolved: string[];
  /** How many versions came from a parent POM or a BOM. */
  managedCount: number;
  /**
   * Those of `warnings` that are about what the pom alone cannot say (direct
   * dependencies only, versions from a parent, versions not found). A
   * resolved dependency list that matches the pom makes them moot.
   */
  resolutionWarnings: string[];
}

/** How the warning of a pom.xml that is read on its own starts (after the path). */
export const MAVEN_DIRECT_ONLY = "Maven has no lockfile";
/** How to get a resolved dependency list, for the warnings. */
export const MAVEN_LIST_HINT =
  "dependency-tree.json (mvn dependency:tree -DoutputType=json -DoutputFile=dependency-tree.json) or the lockfile.json of maven-lockfile next to it: docs/maven.md";

export function parsePomXml(content: string, file: string, options: ParsePomOptions = {}): ParsedPom {
  // In the texts below the path is followed by ": <count> ...", which the
  // report summary reads; a path cannot bring a ": " of its own.
  const shownFile = file;
  file = file.split(": ").join(":");
  const directOnly = `${file}: ${MAVEN_DIRECT_ONLY}: only the direct dependencies of this pom.xml are checked (unresolved transitive dependencies). For the transitive ones, commit ${MAVEN_LIST_HINT}`;
  const warnings: string[] = [directOnly];
  // The warnings that a resolved dependency list next to the pom answers.
  const resolutionWarnings: string[] = [directOnly];
  const scan = scanPom(content);
  const model = modelOf(scan);
  const sources = options.sources?.(model);
  // Inherited properties first, the pom's own over them.
  const properties = new Map<string, string>(sources?.properties ?? []);
  for (const [name, value] of scan.properties) properties.set(name, value);
  const projectVersion = scan.projectVersion ?? model.parent?.version;
  if (projectVersion) {
    properties.set("project.version", projectVersion);
    properties.set("version", projectVersion);
  }
  const projectGroupId = scan.projectGroupId ?? model.parent?.groupId;
  if (projectGroupId) properties.set("project.groupId", projectGroupId);
  if (model.parent) {
    properties.set("project.parent.version", model.parent.version);
    properties.set("project.parent.groupId", model.parent.groupId);
  }
  const resolver = new PropertyResolver(properties);
  // The pom's own dependencyManagement (not the imports: those are BOMs).
  const ownManaged = new Map<string, string>();
  for (const entry of model.managed) {
    if (entry.import) continue;
    const groupId = resolver.resolve(entry.groupId);
    const artifactId = resolver.resolve(entry.artifactId);
    const version = resolver.resolve(entry.version);
    if (groupId && artifactId && version && !ownManaged.has(`${groupId}:${artifactId}`)) {
      ownManaged.set(`${groupId}:${artifactId}`, version);
    }
  }
  const lines = new LineIndex(content);
  const packages: ScaPackage[] = [];
  const unresolved: string[] = [];
  const seen = new Set<string>();
  const managedFrom = new Map<string, number>();
  let managedCount = 0;
  for (const dependency of scan.dependencies) {
    const groupId = resolver.resolve(dependency.fields.get("groupId") ?? "");
    const artifactId = resolver.resolve(dependency.fields.get("artifactId") ?? "");
    if (!groupId || !artifactId || !SANE_COORDINATE.test(groupId) || !SANE_COORDINATE.test(artifactId)) continue;
    const rawVersion = dependency.fields.get("version");
    let version = rawVersion ? resolver.resolve(rawVersion) : undefined;
    if (!rawVersion) {
      // No version on the dependency: dependencyManagement decides, the
      // pom's own first, then the parent chain and the imported BOMs.
      const own = ownManaged.get(`${groupId}:${artifactId}`);
      if (own !== undefined) {
        version = own;
      } else {
        const managed = sources?.managedVersion(groupId, artifactId, properties);
        if (managed) {
          version = managed.version;
          managedCount += 1;
          managedFrom.set(managed.from, (managedFrom.get(managed.from) ?? 0) + 1);
        }
      }
    }
    if (!version || !SANE_COORDINATE.test(version)) {
      unresolved.push(`${groupId}:${artifactId}`);
      continue;
    }
    const key = `${groupId}:${artifactId}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const scopeText = dependency.fields.get("scope");
    const optional = dependency.fields.get("optional") === "true";
    const scope: DependencyScope = scopeText === "test" ? "dev" : optional ? "optional" : "runtime";
    packages.push({
      name: `${groupId}:${artifactId}`,
      version,
      ecosystem: "Maven",
      file: shownFile,
      line: lines.lineOf(dependency.offset),
      manager: "maven",
      direct: true,
      scope,
      ...(scope === "dev" ? { dev: true } : {}),
    });
  }
  if (managedCount > 0) {
    const from = [...managedFrom].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    const note = `${file}: ${managedCount} Maven ${managedCount === 1 ? "dependency takes its version" : "dependencies take their versions"} from a parent POM or BOM: ${from
      .slice(0, 5)
      .map(([name, count]) => `${name} (${count})`)
      .join(", ")}${from.length > 5 ? ", ..." : ""}`;
    warnings.push(note);
    resolutionWarnings.push(note);
  }
  if (unresolved.length > 0) {
    const why = sources && sources.notes.length > 0 ? `; ${sources.notes.slice(0, 4).join("; ")}` : "";
    const note = `${file}: ${mavenUncheckedText(unresolved.length)}: ${unresolved.slice(0, 10).join(", ")}${unresolved.length > 10 ? ", ..." : ""}${why}`;
    warnings.push(note);
    resolutionWarnings.push(note);
  }
  if (resolver.limitHit) {
    warnings.push(`${file}: property resolution stopped at a limit (${resolver.limitHit}); the values involved were left unresolved`);
  }
  if (scan.droppedProperties > 0) {
    warnings.push(`${file}: more than ${POM_LIMITS.maxProperties} properties; ${scan.droppedProperties} were not read`);
  }
  if (scan.droppedDependencies > 0) {
    warnings.push(`${file}: more than ${POM_LIMITS.maxDependencies} dependencies; ${scan.droppedDependencies} were not read`);
  }
  return {
    packages,
    warnings,
    unresolved,
    managedCount,
    resolutionWarnings,
    ...(unresolved.length > 0 ? { unchecked: { count: unresolved.length, kind: "maven-unresolved" as const } } : {}),
  };
}
