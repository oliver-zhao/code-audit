/**
 * Maven pom.xml: the direct dependencies of one pom, read with a single
 * linear forward scan (no regular expression runs across an unterminated
 * tag or comment) and bounded `${property}` resolution.
 *
 * Read: `project/properties/*`, `project/version`,
 * `project/dependencies/dependency/{groupId,artifactId,version,scope,optional}`.
 * Everything else (parent, dependencyManagement, build plugins, profiles) is
 * not read: Maven results are partial. No XML entity is expanded and nothing
 * outside the file is read.
 */
import { LineIndex } from "./jsLockfiles.js";
import type { DependencyScope, ParsedDependencies, ScaPackage } from "./sca.js";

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
  dependencies: RawDependency[];
  droppedProperties: number;
  droppedDependencies: number;
}

/** One forward pass over the document: every step moves past what it read. */
function scanPom(content: string): PomScan {
  const result: PomScan = { properties: new Map(), dependencies: [], droppedProperties: 0, droppedDependencies: 0 };
  const stack: string[] = [];
  let overflow = 0; // elements opened beyond maxStack
  let textStart = -1;
  let current: RawDependency | undefined;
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

export function parsePomXml(content: string, file: string): ParsedDependencies {
  const warnings: string[] = [
    `${file}: Maven results are partial: direct dependencies of this pom.xml only (no parent POM, BOM import or transitive resolution; unresolved transitive dependencies)`,
  ];
  const scan = scanPom(content);
  const properties = new Map(scan.properties);
  if (scan.projectVersion) {
    properties.set("project.version", scan.projectVersion);
    properties.set("version", scan.projectVersion);
  }
  const resolver = new PropertyResolver(properties);
  const lines = new LineIndex(content);
  const packages: ScaPackage[] = [];
  const unresolved: string[] = [];
  const seen = new Set<string>();
  for (const dependency of scan.dependencies) {
    const groupId = resolver.resolve(dependency.fields.get("groupId") ?? "");
    const artifactId = resolver.resolve(dependency.fields.get("artifactId") ?? "");
    if (!groupId || !artifactId || !SANE_COORDINATE.test(groupId) || !SANE_COORDINATE.test(artifactId)) continue;
    const rawVersion = dependency.fields.get("version");
    const version = rawVersion ? resolver.resolve(rawVersion) : undefined;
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
      file,
      line: lines.lineOf(dependency.offset),
      manager: "maven",
      direct: true,
      scope,
      ...(scope === "dev" ? { dev: true } : {}),
    });
  }
  if (unresolved.length > 0) {
    warnings.push(
      `${file}: ${unresolved.length} Maven dependencies without a resolvable version (parent POM, BOM or dependencyManagement) are not listed: ${unresolved.slice(0, 10).join(", ")}${unresolved.length > 10 ? ", ..." : ""}`,
    );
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
  return { packages, warnings };
}
