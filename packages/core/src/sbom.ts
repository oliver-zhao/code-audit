/**
 * Software bill of materials from the dependencies code-audit parsed itself
 * (every lockfile format of sca.ts, Cargo and NuGet included): CycloneDX 1.6
 * JSON and SPDX 2.3 JSON. No external tool is run and nothing is fetched, so
 * the same lockfiles give the same document (apart from the timestamp).
 */
import crypto from "node:crypto";
import {
  KNOWN_SPDX_EXCEPTIONS,
  isKnownSpdxId,
  type LicenseIndex,
  type LicenseSource,
  type NormalizedLicense,
} from "./licenses.js";
import { TOOL_NAME, TOOL_VERSION } from "./meta.js";
import { mergeScope } from "./jsLockfiles.js";
import { redactText } from "./redact.js";
import { stripInvisible } from "./licenses.js";
import type { DependencyScope, OsvEcosystem, ScaPackage } from "./sca.js";

export type SbomFormat = "cyclonedx" | "spdx";
export const SBOM_FORMATS: readonly SbomFormat[] = ["cyclonedx", "spdx"];
/** File name of each format in a run directory. */
export const SBOM_RUN_FILE: Record<SbomFormat, string> = {
  cyclonedx: "sbom.cdx.json",
  spdx: "sbom.spdx.json",
};

// ---------------------------------------------------------------------------
// Package URLs
// ---------------------------------------------------------------------------

const PURL_TYPE: Record<OsvEcosystem, string> = {
  npm: "npm",
  PyPI: "pypi",
  Go: "golang",
  Maven: "maven",
  NuGet: "nuget",
  "crates.io": "cargo",
};

/**
 * Percent-encode one purl component: everything except the unreserved
 * characters `A-Z a-z 0-9 . - _ ~` is encoded (UTF-8), so `@`, `/`, `+`,
 * `?`, `#` and `%` inside a name or version cannot be read as separators.
 */
export function purlEncode(value: string): string {
  let out = "";
  for (const byte of Buffer.from(value, "utf8")) {
    const char = String.fromCharCode(byte);
    out += /[A-Za-z0-9._~-]/.test(char) ? char : `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

/**
 * The package URL of a dependency, per the purl specification of its type:
 *
 * - npm: `pkg:npm/%40scope/name@1.0.0` (the scope is the namespace, its `@`
 *   always encoded);
 * - PyPI: `pkg:pypi/name@1.0`, the name lower-cased with runs of `-`, `_`
 *   and `.` replaced by one `-`;
 * - Go: `pkg:golang/github.com/org/name@v1.2.3`, the module path minus its
 *   last segment as the namespace, lower-cased as the type definition says;
 * - Maven: `pkg:maven/group.id/artifact@1.0`;
 * - NuGet: `pkg:nuget/Name@1.0` (case preserved);
 * - crates.io: `pkg:cargo/name@1.0`.
 *
 * Undefined when the name cannot form a valid purl (empty segments).
 */
export function packageUrl(pkg: { ecosystem: string; name: string; version?: string }): string | undefined {
  const type = PURL_TYPE[pkg.ecosystem as OsvEcosystem];
  if (!type || !pkg.name) return undefined;
  let namespace: string[] = [];
  let name = pkg.name;
  switch (pkg.ecosystem) {
    case "npm": {
      if (name.startsWith("@")) {
        const slash = name.indexOf("/");
        if (slash <= 1 || slash === name.length - 1) return undefined;
        namespace = [name.slice(0, slash)];
        name = name.slice(slash + 1);
      }
      break;
    }
    case "PyPI":
      name = name.toLowerCase().replace(/[-_.]+/g, "-");
      break;
    case "Go": {
      const segments = name.toLowerCase().split("/");
      if (segments.some((segment) => segment === "")) return undefined;
      name = segments.pop() as string;
      namespace = segments;
      break;
    }
    case "Maven": {
      const colon = name.indexOf(":");
      if (colon <= 0 || colon === name.length - 1) return undefined;
      namespace = [name.slice(0, colon)];
      name = name.slice(colon + 1);
      break;
    }
    default:
      break;
  }
  if (!name || namespace.some((segment) => !segment)) return undefined;
  const path = [...namespace, name].map(purlEncode).join("/");
  return `pkg:${type}/${path}${pkg.version ? `@${purlEncode(pkg.version)}` : ""}`;
}

/**
 * purl qualifier of a git or tarball source: `vcs_url=` or `download_url=`,
 * without credentials in the URL, percent-encoded.
 */
export function sourceQualifier(url: string): string {
  const clean = redactText(stripInvisible(url)).replace(/^([a-z][a-z0-9+.-]*:\/\/)[^@/]*@/i, "$1").slice(0, 500);
  const key = /^(?:git\+|git:|github:|gitlab:|bitbucket:|ssh:)/.test(clean) ? "vcs_url" : "download_url";
  return `${key}=${purlEncode(clean)}`;
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

export interface SbomOccurrence {
  file: string;
  line: number;
  manager: string;
}

export interface SbomLicense {
  license: NormalizedLicense;
  source: LicenseSource;
}

export interface SbomComponent {
  /** purl, also the `bom-ref` (unique per document). */
  ref: string;
  purl?: string;
  ecosystem: string;
  name: string;
  version: string;
  /** The strongest scope of its occurrences: runtime > unknown > optional > dev. */
  scope: DependencyScope;
  /** Direct in at least one lockfile. */
  direct: boolean;
  occurrences: SbomOccurrence[];
  licenses: SbomLicense[];
}

export interface SbomModel {
  rootName: string;
  components: SbomComponent[];
  /** Dependency files missing from or only partly in the SBOM, with the reason. */
  incomplete?: Array<{ file: string; reason: string }>;
  /** Lockfiles left out because they are in test, example or docs paths. */
  excluded?: Array<{ file: string; context: string }>;
}


/**
 * One component per package URL (per ecosystem, name and version), with every
 * lockfile occurrence and every license statement; sorted, so the output does
 * not depend on the order the files were read.
 */
export function buildSbomModel(
  rootName: string,
  packages: readonly ScaPackage[],
  licenses?: LicenseIndex,
): SbomModel {
  const byRef = new Map<string, SbomComponent>();
  for (const raw of packages) {
    const pkg: ScaPackage = {
      ...raw,
      name: stripInvisible(raw.name),
      version: stripInvisible(raw.version),
      file: stripInvisible(raw.file),
    };
    const source = pkg.sourceUrl ? sourceQualifier(pkg.sourceUrl) : undefined;
    const registryPurl = packageUrl(pkg);
    const purl = registryPurl && source ? `${registryPurl}?${source}` : registryPurl;
    const ref = purl ?? `code-audit:${pkg.ecosystem}/${pkg.name}@${pkg.version}`;
    const scope: DependencyScope = pkg.scope ?? (pkg.dev ? "dev" : "unknown");
    let component = byRef.get(ref);
    if (!component) {
      component = {
        ref,
        ...(purl ? { purl } : {}),
        ecosystem: pkg.ecosystem,
        name: pkg.name,
        version: pkg.version,
        scope,
        direct: pkg.direct,
        occurrences: [],
        licenses: [],
      };
      byRef.set(ref, component);
    } else {
      // dev only when every occurrence is dev, optional only when every one
      // is optional (`mergeScope`).
      component.scope = mergeScope(component.scope, scope) ?? scope;
      component.direct ||= pkg.direct;
    }
    if (!component.occurrences.some((item) => item.file === pkg.file && item.line === pkg.line)) {
      component.occurrences.push({ file: pkg.file, line: Math.max(1, pkg.line), manager: pkg.manager });
    }
    for (const item of licenses?.get(pkg) ?? []) {
      const key = item.license.parsed ? item.license.expression : item.license.raw;
      if (component.licenses.some((known) => known.source === item.source && (known.license.parsed ? known.license.expression : known.license.raw) === key)) {
        continue;
      }
      component.licenses.push({ license: item.license, source: item.source });
    }
  }
  const components = [...byRef.values()].sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
  for (const component of components) {
    component.occurrences.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  }
  return { rootName, components };
}

/** A UUID (version 5 layout) derived from `seed`: same input, same serial number. */
export function deterministicUuid(seed: string): string {
  const hash = crypto.createHash("sha256").update(seed).digest();
  hash[6] = ((hash[6] as number) & 0x0f) | 0x50;
  hash[8] = ((hash[8] as number) & 0x3f) | 0x80;
  const hex = hash.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function modelSeed(model: SbomModel): string {
  return JSON.stringify([
    model.rootName,
    model.components.map((component) => [
      component.ref,
      component.scope,
      component.direct,
      component.occurrences.map((item) => `${item.file}:${item.line}`),
      component.licenses.map((item) => `${item.source}:${item.license.expression}`),
    ]),
  ]);
}

export interface SbomRenderOptions {
  /** Creation time; defaults to now. */
  timestamp?: Date;
}

function isoSeconds(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

// ---------------------------------------------------------------------------
// CycloneDX 1.6
// ---------------------------------------------------------------------------

const CDX_SCOPE: Record<DependencyScope, "required" | "optional" | "excluded" | undefined> = {
  runtime: "required",
  optional: "optional",
  dev: "excluded",
  unknown: undefined,
};

/** A parsed expression with every identifier outside the built-in SPDX list as `LicenseRef-`. */
function spdxSafeExpression(license: NormalizedLicense): string {
  const exceptions = new Set(KNOWN_SPDX_EXCEPTIONS);
  let afterWith = false;
  return license.expression.replace(/[A-Za-z0-9][A-Za-z0-9.:+-]*/g, (token) => {
    if (token === "AND" || token === "OR") return token;
    if (token === "WITH") {
      afterWith = true;
      return token;
    }
    const exception = afterWith;
    afterWith = false;
    if (/^LicenseRef-[A-Za-z0-9.-]+$/.test(token)) return token;
    if (exception) return exceptions.has(token) ? token : `LicenseRef-${spdxIdPart(token)}`;
    const bare = token.endsWith("+") ? token.slice(0, -1) : token;
    return isKnownSpdxId(bare) ? token : `LicenseRef-${spdxIdPart(token)}`;
  });
}

function cdxLicenses(licenses: readonly SbomLicense[]): unknown[] | undefined {
  if (licenses.length === 0) return undefined;
  const simpleKnown = (license: NormalizedLicense): boolean =>
    license.parsed && license.ids.length === 1 && license.expression === license.ids[0] && isKnownSpdxId(license.expression);
  // One license choice per document form: a single SPDX expression (any
  // identifier outside the SPDX list written as LicenseRef-), or a list of
  // licenses (known SPDX ids by id, everything else by name).
  if (licenses.length === 1) {
    const { license } = licenses[0] as SbomLicense;
    if (license.parsed && !simpleKnown(license)) {
      return [{ expression: spdxSafeExpression(license), acknowledgement: "declared" }];
    }
  }
  const seen = new Set<string>();
  const list: unknown[] = [];
  for (const { license } of licenses) {
    const entry = simpleKnown(license)
      ? { id: license.expression }
      : { name: license.parsed ? license.expression : license.raw || "unknown" };
    const key = JSON.stringify(entry);
    if (seen.has(key)) continue;
    seen.add(key);
    list.push({ license: { ...entry, acknowledgement: "declared" } });
  }
  return list;
}

function property(name: string, value: string): { name: string; value: string } {
  return { name, value };
}

/** CycloneDX 1.6 JSON document (an object; `JSON.stringify` it). */
export function renderCycloneDx(model: SbomModel, options: SbomRenderOptions = {}): Record<string, unknown> {
  const rootRef = "code-audit:root";
  const components = model.components.map((component) => {
    const scope = CDX_SCOPE[component.scope];
    const licenses = cdxLicenses(component.licenses);
    const properties = [
      property("code-audit:ecosystem", component.ecosystem),
      property("code-audit:dependency", component.direct ? "direct" : "transitive"),
      property("code-audit:scope", component.scope),
      ...component.occurrences.map((item) => property("code-audit:lockfile", `${item.file}:${item.line}`)),
      ...[...new Set(component.occurrences.map((item) => item.manager))].map((manager) =>
        property("code-audit:package-manager", manager),
      ),
      ...[...new Set(component.licenses.map((item) => item.source))].map((source) =>
        property("code-audit:license-source", source),
      ),
      ...component.licenses
        .filter((item) => !item.license.parsed)
        .map((item) => property("code-audit:license-unparsed", item.license.raw)),
    ];
    return {
      type: "library",
      "bom-ref": component.ref,
      name: component.name,
      version: component.version,
      ...(scope ? { scope } : {}),
      ...(licenses ? { licenses } : {}),
      ...(component.purl ? { purl: component.purl } : {}),
      properties,
      evidence: {
        occurrences: component.occurrences.map((item) => ({ location: item.file, line: item.line })),
      },
    };
  });
  const direct = model.components.filter((component) => component.direct).map((component) => component.ref);
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${deterministicUuid(modelSeed(model))}`,
    version: 1,
    metadata: {
      timestamp: isoSeconds(options.timestamp ?? new Date()),
      tools: {
        components: [
          {
            type: "application",
            name: TOOL_NAME,
            version: TOOL_VERSION,
            externalReferences: [{ type: "website", url: "https://github.com/oliver-zhao/code-audit" }],
          },
        ],
      },
      component: { type: "application", "bom-ref": rootRef, name: model.rootName || "project" },
      properties: [
        property("code-audit:dependency-relations", "direct dependencies are listed under the root; transitive edges are not recorded"),
        property(
          "code-audit:serial-number",
          "derived from the content: the same dependencies give the same serial number; a new timestamp alone does not make a new BOM",
        ),
        property("code-audit:complete", (model.incomplete?.length ?? 0) === 0 ? "true" : "false"),
        ...(model.incomplete ?? []).slice(0, 200).map((item) =>
          property("code-audit:incomplete", `${stripInvisible(item.file)}: ${item.reason}`),
        ),
        ...(model.excluded ?? []).slice(0, 200).map((item) =>
          property("code-audit:excluded-lockfile", `${stripInvisible(item.file)}: ${item.context} path`),
        ),
      ],
    },
    components,
    dependencies: [{ ref: rootRef, dependsOn: direct }],
  };
}

// ---------------------------------------------------------------------------
// SPDX 2.3
// ---------------------------------------------------------------------------

function spdxIdPart(value: string): string {
  const cleaned = value.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "");
  return cleaned.slice(0, 80) || "x";
}

interface ExtractedLicense {
  licenseId: string;
  extractedText: string;
  name: string;
}

/**
 * An SPDX license expression for `licenseDeclared`: identifiers outside the
 * built-in SPDX list and unparsed text become `LicenseRef-` references that
 * are defined in `hasExtractedLicensingInfos`.
 */
function spdxExpression(license: NormalizedLicense, extracted: Map<string, ExtractedLicense>): string {
  const ref = (text: string): string => {
    let id = `LicenseRef-${spdxIdPart(text)}`;
    const existing = extracted.get(id);
    if (existing && existing.extractedText !== text) {
      // Two texts that clean up to the same id: tell them apart by a hash.
      id = `${id}-${crypto.createHash("sha256").update(text).digest("hex").slice(0, 8)}`;
    }
    if (!extracted.has(id)) extracted.set(id, { licenseId: id, extractedText: text, name: text });
    return id;
  };
  if (!license.parsed) return ref(license.raw || "unknown");
  const exceptions = new Set(KNOWN_SPDX_EXCEPTIONS);
  // An exception outside the built-in list cannot be referenced: the whole
  // expression becomes one extracted license.
  for (const match of license.expression.matchAll(/ WITH (\S+)/g)) {
    if (!exceptions.has(match[1] as string)) return ref(license.expression);
  }
  return license.expression.replace(/[A-Za-z0-9][A-Za-z0-9.:+-]*/g, (token) => {
    if (token === "AND" || token === "OR" || token === "WITH") return token;
    if (/^LicenseRef-[A-Za-z0-9.-]+$/.test(token)) {
      const existing = extracted.get(token);
      if (!existing) extracted.set(token, { licenseId: token, extractedText: token, name: token });
      return token;
    }
    if (exceptions.has(token)) return token;
    const bare = token.endsWith("+") ? token.slice(0, -1) : token;
    if (isKnownSpdxId(bare)) return token;
    return ref(token);
  });
}

/** SPDX 2.3 JSON document (an object; `JSON.stringify` it). */
export function renderSpdx(model: SbomModel, options: SbomRenderOptions = {}): Record<string, unknown> {
  const uuid = deterministicUuid(`spdx\u0000${modelSeed(model)}`);
  const rootName = model.rootName || "project";
  const rootId = "SPDXRef-RootPackage";
  const extracted = new Map<string, ExtractedLicense>();
  const relationships: Array<Record<string, string>> = [
    { spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: rootId },
  ];
  const packages: Array<Record<string, unknown>> = [
    {
      SPDXID: rootId,
      name: rootName,
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: "NOASSERTION",
      licenseDeclared: "NOASSERTION",
      copyrightText: "NOASSERTION",
      primaryPackagePurpose: "APPLICATION",
    },
  ];
  model.components.forEach((component, index) => {
    const id = `SPDXRef-Package-${index + 1}-${spdxIdPart(`${component.name}-${component.version}`)}`;
    const declared =
      component.licenses.length === 0
        ? "NOASSERTION"
        : component.licenses.length === 1
          ? spdxExpression((component.licenses[0] as SbomLicense).license, extracted)
          : [...new Set(component.licenses.map((item) => spdxExpression(item.license, extracted)))]
              .map((expression) => (/\s/.test(expression) ? `(${expression})` : expression))
              .join(" AND ");
    const relation = component.direct ? "direct" : "transitive";
    const sources = component.occurrences.map((item) => `${item.file}:${item.line}`).join(", ");
    packages.push({
      SPDXID: id,
      name: component.name,
      versionInfo: component.version,
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: "NOASSERTION",
      licenseDeclared: declared,
      copyrightText: "NOASSERTION",
      primaryPackagePurpose: "LIBRARY",
      ...(component.purl
        ? {
            externalRefs: [
              { referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: component.purl },
            ],
          }
        : {}),
      comment:
        `${component.ecosystem} ${relation} dependency, scope ${component.scope}; declared in ${sources}` +
        (component.licenses.length > 0
          ? `; license source: ${[...new Set(component.licenses.map((item) => item.source))].join(", ")}`
          : ""),
    });
    const comment = `${relation} dependency`;
    if (component.scope === "dev") {
      relationships.push({ spdxElementId: id, relationshipType: "DEV_DEPENDENCY_OF", relatedSpdxElement: rootId, comment });
    } else if (component.scope === "optional") {
      relationships.push({ spdxElementId: id, relationshipType: "OPTIONAL_DEPENDENCY_OF", relatedSpdxElement: rootId, comment });
    } else {
      relationships.push({ spdxElementId: rootId, relationshipType: "DEPENDS_ON", relatedSpdxElement: id, comment });
    }
  });
  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: `${rootName} dependencies`,
    documentNamespace: `https://spdx.org/spdxdocs/${spdxIdPart(rootName)}-${uuid}`,
    creationInfo: {
      created: isoSeconds(options.timestamp ?? new Date()),
      creators: [`Tool: ${TOOL_NAME}-${TOOL_VERSION}`],
      comment:
        (model.incomplete?.length ?? 0) === 0
          ? "Built by code-audit from the parsed lockfiles. Transitive edges are not recorded."
          : `Built by code-audit from the parsed lockfiles. INCOMPLETE: ${model.incomplete?.length} dependency file(s) missing or partly read: ${(model.incomplete ?? [])
              .slice(0, 20)
              .map((item) => `${stripInvisible(item.file)} (${item.reason})`)
              .join("; ")}${(model.incomplete?.length ?? 0) > 20 ? "; ..." : ""}`,
    },
    documentDescribes: [rootId],
    packages,
    relationships,
    ...(extracted.size > 0
      ? { hasExtractedLicensingInfos: [...extracted.values()].sort((a, b) => (a.licenseId < b.licenseId ? -1 : 1)) }
      : {}),
  };
}

/** Render the document of `format` as JSON text (two-space indented). */
export function renderSbom(format: SbomFormat, model: SbomModel, options: SbomRenderOptions = {}): string {
  const document = format === "spdx" ? renderSpdx(model, options) : renderCycloneDx(model, options);
  return `${JSON.stringify(document, null, 2)}\n`;
}
