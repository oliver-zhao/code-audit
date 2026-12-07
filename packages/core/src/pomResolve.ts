/**
 * Maven: versions that a pom takes from its parent POMs and imported BOMs.
 *
 * A Spring Boot project writes no version on most of its dependencies: they
 * come from `spring-boot-starter-parent`, whose parent `spring-boot-
 * dependencies` manages them. This module answers "which version does
 * `groupId:artifactId` get" for a pom, from documents the caller has:
 *
 * - a parent that lies in the audited tree (`relativePath`, by default
 *   `../pom.xml`), read through the path jail of the audit root;
 * - POMs of Maven Central that the caller fetched into a `MavenPomStore`.
 *
 * Nothing is fetched here and Maven is never run. What is needed and not in
 * the store is recorded in `needed`; the caller (`fetchMavenPoms` in sca.ts)
 * fetches it, when the scan may use the network, and asks again.
 *
 * What is modelled, and what is not:
 * - inheritance: properties and `dependencyManagement` of the parent chain,
 *   the child's own over the parent's; a property the child sets changes the
 *   managed versions of its parents that use it (as in Maven);
 * - BOM imports (`scope` import, `type` pom): resolved inside the BOM with
 *   the BOM's own properties; a pom's own and inherited entries win over
 *   imported ones, an earlier import over a later one, and the imports a
 *   pom declares itself over those of its parents (Maven inherits the raw
 *   models and resolves imports afterwards);
 * - an imported BOM answers with its whole chain (its parents manage
 *   versions too). When a BOM does not manage an artifact and its parent
 *   has not been fetched yet, the parent is asked for and the answer is
 *   "not known yet": a later import is never taken while an earlier one is
 *   incomplete, so the result does not depend on which POMs happen to be
 *   in the store;
 * - only entries for the plain jar manage a version (not a `test-jar`, not
 *   an entry with a classifier);
 * - not modelled: profiles, `dependencyManagement` exclusions, version
 *   ranges, plugin-injected properties, repositories other than Central.
 *
 * Every document, local or fetched, is untrusted text: it goes through the
 * bounded parser of pom.ts, chains are cut at `MAX_POM_DEPTH`, and a cycle
 * ends the chain.
 */
import path from "node:path";
import { parsePomModel, resolvePomText, type PomModel, type PomSources } from "./pom.js";

/** POMs of Maven Central by `groupId:artifactId:version`; `null`: asked for, not available. */
export type MavenPomStore = Map<string, PomModel | null>;

/** Longest parent or import chain that is followed. */
export const MAX_POM_DEPTH = 12;
/** BOM imports of one model that are looked at. */
const MAX_IMPORTS = 200;

const GROUP_ID = /^[A-Za-z0-9_-]{1,80}(?:\.[A-Za-z0-9_-]{1,80}){0,20}$/;
const ARTIFACT_ID = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}$/;
const VERSION = /^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,99}$/;

export interface MavenCoordinate {
  groupId: string;
  artifactId: string;
  version: string;
}

/**
 * True when the three parts are plain Maven coordinates: no path separator,
 * no `..`, no white space, nothing that a URL or a file name would read as
 * more than one segment. Coordinates come from the audited repository.
 */
export function isPlainCoordinate(coordinate: MavenCoordinate): boolean {
  return (
    GROUP_ID.test(coordinate.groupId) &&
    ARTIFACT_ID.test(coordinate.artifactId) &&
    VERSION.test(coordinate.version) &&
    !coordinate.artifactId.includes("..") &&
    !coordinate.version.includes("..")
  );
}

export function coordinateKey(coordinate: MavenCoordinate): string {
  return `${coordinate.groupId}:${coordinate.artifactId}:${coordinate.version}`;
}

/** Where Maven Central serves the POM of a coordinate; undefined when it is not a plain one. */
export function mavenCentralPomUrl(coordinate: MavenCoordinate): string | undefined {
  if (!isPlainCoordinate(coordinate)) return undefined;
  const segments = [...coordinate.groupId.split("."), coordinate.artifactId, coordinate.version].map((part) =>
    encodeURIComponent(part),
  );
  const file = encodeURIComponent(`${coordinate.artifactId}-${coordinate.version}.pom`);
  return `https://repo1.maven.org/maven2/${segments.join("/")}/${file}`;
}

export interface PomResolveContext {
  /** Root-relative POSIX path of the pom that is being resolved. */
  file: string;
  /** Read a root-relative file inside the audit root; undefined when it cannot be read. */
  readLocal?: (relPath: string) => string | undefined;
  store: ReadonlyMap<string, PomModel | null>;
  /** Receives the keys of Central POMs that were wanted and are not in the store. */
  needed?: Set<string>;
}

interface Effective {
  label: string;
  /** Inherited properties with the model's own over them. */
  properties: Map<string, string>;
  /** `groupId:artifactId` to the version text as written, by inheritance. */
  managed: Map<string, { version: string; from: string }>;
  /** BOM imports of the chain, the parent's before the model's own. */
  imports: Array<MavenCoordinate & { from: string }>;
  /** Project coordinates for `${project.*}`. */
  project: { version?: string; groupId?: string; parentVersion?: string };
  /** A parent that is not in the store; asked for only when a property is missing. */
  pendingParent?: string;
}

const EMPTY: Effective = { label: "", properties: new Map(), managed: new Map(), imports: [], project: {} };

class Resolver {
  readonly notes: string[] = [];
  private readonly noted = new Set<string>();
  private readonly remoteCache = new Map<string, Effective>();

  constructor(private readonly context: PomResolveContext) {}

  note(text: string): void {
    if (this.noted.has(text) || this.notes.length >= 20) return;
    this.noted.add(text);
    this.notes.push(text);
  }

  private want(key: string, what: string): PomModel | undefined {
    const known = this.context.store.get(key);
    if (known === undefined) {
      this.context.needed?.add(key);
      this.note(`${what} ${key} was not read`);
      return undefined;
    }
    if (known === null) {
      this.note(`${what} ${key} could not be fetched from Maven Central`);
      return undefined;
    }
    return known;
  }

  /** The parent of a pom in the audited tree, when `relativePath` leads to it. */
  private localParent(model: PomModel, file: string, parent: MavenCoordinate): { model: PomModel; file: string } | undefined {
    const read = this.context.readLocal;
    if (!read) return undefined;
    const relative = model.parent?.relativePath ?? "../pom.xml";
    // An empty <relativePath/> means "look in the repositories only".
    if (relative.trim() === "") return undefined;
    let candidate = path.posix.normalize(path.posix.join(path.posix.dirname(file), relative.trim().split("\\").join("/")));
    if (!candidate.toLowerCase().endsWith(".xml")) candidate = path.posix.join(candidate, "pom.xml");
    if (candidate.startsWith("../") || candidate === ".." || path.posix.isAbsolute(candidate)) return undefined;
    const text = read(candidate);
    if (text === undefined) return undefined;
    const found = parsePomModel(text);
    // Maven uses the file only when it is the parent that was asked for:
    // the same groupId, artifactId and version.
    const groupId = found.groupId ?? found.parent?.groupId;
    if (found.artifactId !== parent.artifactId || groupId !== parent.groupId) return undefined;
    const rawVersion = found.version ?? found.parent?.version;
    const version = rawVersion === undefined ? undefined : (resolvePomText(rawVersion, found.properties) ?? rawVersion);
    if (version !== undefined && version !== parent.version) return undefined;
    return { model: found, file: candidate };
  }

  /** `file` is the root-relative path of a local pom, undefined for a fetched one. */
  effective(model: PomModel, file: string | undefined, label: string, depth: number, trail: readonly string[], soft: boolean): Effective {
    let base = EMPTY;
    let pendingParent: string | undefined;
    if (model.parent) {
      // Parent coordinates may use the pom's own properties (`${revision}`).
      const own = model.properties;
      const parent: MavenCoordinate = {
        groupId: resolvePomText(model.parent.groupId, own) ?? model.parent.groupId,
        artifactId: resolvePomText(model.parent.artifactId, own) ?? model.parent.artifactId,
        version: resolvePomText(model.parent.version, own) ?? model.parent.version,
      };
      const key = coordinateKey(parent);
      if (depth >= MAX_POM_DEPTH) {
        this.note(`the parent chain is longer than ${MAX_POM_DEPTH} POMs; it was cut at ${key}`);
      } else if (trail.includes(key)) {
        this.note(`the parent chain has a cycle at ${key}`);
      } else {
        const local = file !== undefined ? this.localParent(model, file, parent) : undefined;
        if (local && !trail.includes(`file:${local.file}`)) {
          base = this.effective(local.model, local.file, local.file, depth + 1, [...trail, key, `file:${local.file}`], false);
        } else if (!isPlainCoordinate(parent)) {
          this.note(`parent POM ${key.slice(0, 200)} has coordinates that are not looked up`);
        } else if (soft && this.context.store.get(key) === undefined) {
          pendingParent = key;
        } else {
          const remote = this.want(key, "parent POM");
          if (remote) base = this.remote(key, remote, depth + 1, [...trail, key], soft);
        }
      }
    }
    const properties = new Map(base.properties);
    for (const [name, value] of model.properties) properties.set(name, value);
    const project: Effective["project"] = {
      version: model.version ?? model.parent?.version ?? base.project.version,
      groupId: model.groupId ?? model.parent?.groupId ?? base.project.groupId,
      ...(model.parent ? { parentVersion: model.parent.version } : {}),
    };
    const managed = new Map(base.managed);
    const ownSeen = new Set<string>();
    // The pom's own imports before the inherited ones.
    const imports: Effective["imports"] = [];
    for (const entry of model.managed) {
      if (entry.import) {
        if (imports.length < MAX_IMPORTS) imports.push({ groupId: entry.groupId, artifactId: entry.artifactId, version: entry.version, from: label });
        continue;
      }
      const groupId = resolvePomText(entry.groupId, properties) ?? entry.groupId;
      const artifactId = resolvePomText(entry.artifactId, properties) ?? entry.artifactId;
      const ga = `${groupId}:${artifactId}`;
      // Over the parent's entry; of two entries in one pom the first counts.
      if (!ownSeen.has(ga)) managed.set(ga, { version: entry.version, from: label });
      ownSeen.add(ga);
    }
    for (const inherited of base.imports) if (imports.length < MAX_IMPORTS) imports.push(inherited);
    return {
      label,
      properties,
      managed,
      imports,
      project,
      ...((pendingParent ?? base.pendingParent) !== undefined ? { pendingParent: pendingParent ?? base.pendingParent } : {}),
    };
  }

  private remote(key: string, model: PomModel, depth: number, trail: readonly string[], soft: boolean): Effective {
    const cached = this.remoteCache.get(key);
    if (cached) return cached;
    const effective = this.effective(model, undefined, key, depth, trail, soft);
    // A chain with a parent that is still to be fetched is not kept: the
    // next round sees more.
    if (effective.pendingParent === undefined) this.remoteCache.set(key, effective);
    return effective;
  }

  /** Properties of an effective model with its `${project.*}` values. */
  propertiesOf(effective: Effective, own?: ReadonlyMap<string, string>): Map<string, string> {
    const properties = new Map(effective.properties);
    if (own) for (const [name, value] of own) properties.set(name, value);
    const { version, groupId, parentVersion } = effective.project;
    if (version !== undefined && !properties.has("project.version")) {
      properties.set("project.version", version);
      properties.set("version", version);
    }
    if (groupId !== undefined && !properties.has("project.groupId")) properties.set("project.groupId", groupId);
    if (parentVersion !== undefined && !properties.has("project.parent.version")) {
      properties.set("project.parent.version", parentVersion);
    }
    return properties;
  }

  /** Answers of complete BOM chains: `<bom key>|<ga>` to the hit, or null for "not managed". */
  private readonly bomAnswers = new Map<string, { version: string; from: string } | null>();
  /** Set by a lookup that met a chain with a POM still to be fetched. */
  private incomplete = false;

  /**
   * The managed version of `ga`, or undefined: not managed, or not known
   * yet because a POM of the chain has not been fetched (then `needed` has
   * it and the next round answers).
   */
  lookup(
    effective: Effective,
    ga: string,
    properties: ReadonlyMap<string, string>,
    depth: number,
    trail: readonly string[],
  ): { version: string; from: string } | undefined {
    const entry = effective.managed.get(ga);
    if (entry) {
      const version = resolvePomText(entry.version, properties);
      if (version !== undefined) return { version, from: entry.from };
      // A property of this version is defined further up: now the parent
      // that was left out is worth fetching.
      if (effective.pendingParent !== undefined) {
        this.context.needed?.add(effective.pendingParent);
        this.note(`parent POM ${effective.pendingParent} was not read`);
      }
      return undefined;
    }
    if (depth >= MAX_POM_DEPTH) {
      // Cut off, not answered: nothing may be remembered as "not managed".
      if (effective.imports.length > 0) this.incomplete = true;
      return undefined;
    }
    // `blocked`: an import before this one is not complete (it, or a parent
    // of it, is still to be fetched). Nothing after it is taken, but what
    // the later imports lack is asked for in the same round.
    let blocked = false;
    for (const raw of effective.imports) {
      const bom: MavenCoordinate = {
        groupId: resolvePomText(raw.groupId, properties) ?? raw.groupId,
        artifactId: resolvePomText(raw.artifactId, properties) ?? raw.artifactId,
        version: resolvePomText(raw.version, properties) ?? raw.version,
      };
      const key = coordinateKey(bom);
      if (trail.includes(key)) continue;
      if (!isPlainCoordinate(bom)) {
        this.note(`BOM ${key.slice(0, 200)} has coordinates that are not looked up`);
        continue;
      }
      const known = this.bomAnswers.get(`${key}|${ga}`);
      if (known !== undefined) {
        if (known && !blocked) return known;
        if (known) break; // the answer, once what is before it is complete
        continue;
      }
      if (this.context.store.get(key) === undefined) {
        // Not fetched yet: it may manage the artifact.
        this.want(key, "BOM");
        blocked = true;
        continue;
      }
      const model = this.want(key, "BOM");
      if (!model) continue; // not on Maven Central: it cannot answer
      const bomEffective = this.remote(key, model, depth + 1, [...trail, key], true);
      const before = this.incomplete;
      this.incomplete = false;
      const hit = this.lookup(bomEffective, ga, this.propertiesOf(bomEffective), depth + 1, [...trail, key]);
      const inner = this.incomplete;
      this.incomplete = before;
      if (hit) {
        const answer = { version: hit.version, from: key };
        if (bomEffective.pendingParent === undefined && !inner) this.bomAnswers.set(`${key}|${ga}`, answer);
        if (!blocked) return answer;
        break;
      }
      if (bomEffective.pendingParent !== undefined) {
        // Its parent may manage the artifact: ask for it and wait.
        this.context.needed?.add(bomEffective.pendingParent);
        this.note(`parent POM ${bomEffective.pendingParent} was not read`);
        blocked = true;
        continue;
      }
      if (inner) {
        blocked = true;
        continue;
      }
      this.bomAnswers.set(`${key}|${ga}`, null);
    }
    if (blocked) this.incomplete = true;
    return undefined;
  }
}

/**
 * The sources of a pom's inherited and imported versions; pass the result to
 * `parsePomXml` (`options.sources`).
 */
export function pomSources(model: PomModel, context: PomResolveContext): PomSources {
  const resolver = new Resolver(context);
  const effective = resolver.effective(model, context.file, context.file, 0, [`file:${context.file}`], false);
  return {
    // The parser puts the pom's own properties over these.
    properties: effective.properties,
    managedVersion(groupId, artifactId, properties) {
      return resolver.lookup(effective, `${groupId}:${artifactId}`, resolver.propertiesOf(effective, properties), 0, []);
    },
    notes: resolver.notes,
  };
}
