import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it } from "vitest";
import {
  LicenseIndex,
  LicensePolicyError,
  MAX_LICENSE_FINDINGS,
  SBOM_RUN_FILE,
  buildSbomModel,
  classifierLicense,
  deterministicUuid,
  evaluatePackageLicenses,
  generateSbom,
  installedLicenseInputs,
  licenseFindings,
  normalizeLicense,
  packageJsonLicense,
  packageUrl,
  parseLicensePolicy,
  parsePackageLock,
  purlEncode,
  pythonMetadataLicense,
  renderCycloneDx,
  renderRunReport,
  renderSpdx,
  runPolicy,
  runSbomInfo,
  scanProject,
  summarizeFindings,
  type LicenseInput,
  type ScaPackage,
} from "../src/index.js";
import { CLI, cleanup, makeTempDir, writeFile } from "./helpers.js";

const temp = makeTempDir("sbom-license");
const outsideTemp = fs.mkdtempSync(path.join(os.tmpdir(), "code-audit-f10-"));
afterAll(() => {
  cleanup(temp);
  cleanup(outsideTemp);
});

let caseNumber = 0;
function project(files: Record<string, string>): string {
  caseNumber += 1;
  const root = path.join(temp, `p${caseNumber}`);
  for (const [name, content] of Object.entries(files)) writeFile(root, name, content);
  return root;
}

function pkg(partial: Partial<ScaPackage> & { name: string }): ScaPackage {
  return {
    version: "1.0.0",
    ecosystem: "npm",
    file: "package-lock.json",
    line: 1,
    manager: "npm",
    direct: true,
    ...partial,
  };
}

const PACKAGE_LOCK = JSON.stringify(
  {
    name: "demo",
    lockfileVersion: 3,
    packages: {
      "": { name: "demo", version: "1.0.0" },
      "node_modules/left-pad": { version: "1.3.0", license: "WTFPL" },
      "node_modules/@scope/thing": { version: "2.0.0", license: "(MIT OR Apache-2.0)" },
      "node_modules/gpl-tool": { version: "1.0.0", license: "GPL-3.0", dev: true },
      "node_modules/opt": { version: "0.2.0", license: "ISC", optional: true },
      "node_modules/nolicense": { version: "0.1.0" },
      "node_modules/@scope/thing/node_modules/deep": { version: "3.1.0+build.7", license: "MIT" },
    },
  },
  null,
  2,
);

// ---------------------------------------------------------------------------
// Structural checks written from the published JSON schemas
// (CycloneDX bom-1.6.schema.json, SPDX spdx-schema.json for 2.3). Only the
// parts code-audit emits are covered, but every object is checked against the
// schema's full property list (`additionalProperties: false` there).
// ---------------------------------------------------------------------------

type Json = Record<string, unknown>;

function keysWithin(value: Json, allowed: readonly string[], where: string, errors: string[]): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) errors.push(`${where}: property ${key} is not allowed`);
  }
}

function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const CDX_BOM_KEYS = [
  "$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components",
  "services", "externalReferences", "dependencies", "compositions", "properties",
  "vulnerabilities", "annotations", "formulation", "declarations", "definitions", "signature",
];
const CDX_METADATA_KEYS = [
  "timestamp", "lifecycles", "tools", "manufacturer", "manufacture", "authors", "component",
  "supplier", "licenses", "properties",
];
const CDX_COMPONENT_KEYS = [
  "type", "mime-type", "bom-ref", "supplier", "manufacturer", "authors", "author", "publisher",
  "group", "name", "version", "description", "scope", "hashes", "licenses", "copyright", "cpe",
  "purl", "omniborId", "swhid", "swid", "modified", "pedigree", "externalReferences",
  "properties", "components", "evidence", "releaseNotes", "modelCard", "data",
  "cryptoProperties", "tags", "signature",
];
const CDX_COMPONENT_TYPES = [
  "application", "framework", "library", "container", "platform", "operating-system", "device",
  "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset",
];
const CDX_LICENSE_KEYS = ["bom-ref", "id", "name", "acknowledgement", "text", "url", "licensing", "properties"];
const CDX_EXPRESSION_KEYS = ["expression", "acknowledgement", "bom-ref"];
const CDX_EVIDENCE_KEYS = ["identity", "occurrences", "callstack", "licenses", "copyright"];
const CDX_OCCURRENCE_KEYS = ["bom-ref", "location", "line", "offset", "symbol", "additionalContext"];
const CDX_EXTREF_TYPES = ["vcs", "issue-tracker", "website", "advisories", "bom", "mailing-list", "social", "chat", "documentation", "support", "distribution", "license", "build-meta", "build-system", "other"];

function checkProperties(value: unknown, where: string, errors: string[]): void {
  if (!Array.isArray(value)) {
    errors.push(`${where}: properties must be an array`);
    return;
  }
  value.forEach((item, index) => {
    if (!isObject(item)) return void errors.push(`${where}[${index}]: not an object`);
    keysWithin(item, ["name", "value"], `${where}[${index}]`, errors);
    if (typeof item.name !== "string") errors.push(`${where}[${index}]: name is required`);
    if (item.value !== undefined && typeof item.value !== "string") errors.push(`${where}[${index}]: value must be a string`);
  });
}

function checkLicenseChoice(value: unknown, where: string, errors: string[]): void {
  if (!Array.isArray(value)) return void errors.push(`${where}: licenses must be an array`);
  const expressions = value.filter((item) => isObject(item) && "expression" in item);
  if (expressions.length > 0) {
    // The second form: exactly one expression.
    if (value.length !== 1) errors.push(`${where}: an expression must be the only license choice`);
    const item = value[0] as Json;
    keysWithin(item, CDX_EXPRESSION_KEYS, `${where}[0]`, errors);
    if (typeof item.expression !== "string") errors.push(`${where}[0]: expression must be a string`);
    if (item.acknowledgement !== undefined && !["declared", "concluded"].includes(item.acknowledgement as string)) {
      errors.push(`${where}[0]: bad acknowledgement`);
    }
    return;
  }
  value.forEach((item, index) => {
    if (!isObject(item) || !isObject(item.license)) return void errors.push(`${where}[${index}]: expected { license }`);
    keysWithin(item, ["license"], `${where}[${index}]`, errors);
    const license = item.license;
    keysWithin(license, CDX_LICENSE_KEYS, `${where}[${index}].license`, errors);
    const hasId = typeof license.id === "string";
    const hasName = typeof license.name === "string";
    if (hasId === hasName) errors.push(`${where}[${index}].license: exactly one of id and name`);
    if (license.acknowledgement !== undefined && !["declared", "concluded"].includes(license.acknowledgement as string)) {
      errors.push(`${where}[${index}].license: bad acknowledgement`);
    }
  });
}

function checkCdxComponent(component: unknown, where: string, errors: string[]): void {
  if (!isObject(component)) return void errors.push(`${where}: not an object`);
  keysWithin(component, CDX_COMPONENT_KEYS, where, errors);
  if (!CDX_COMPONENT_TYPES.includes(component.type as string)) errors.push(`${where}: bad type`);
  if (typeof component.name !== "string") errors.push(`${where}: name is required`);
  if (component.scope !== undefined && !["required", "optional", "excluded"].includes(component.scope as string)) {
    errors.push(`${where}: bad scope ${String(component.scope)}`);
  }
  if (component.purl !== undefined && !/^pkg:[a-z.+-][a-z0-9.+-]*\/\S+$/.test(component.purl as string)) {
    errors.push(`${where}: bad purl`);
  }
  if (component.licenses !== undefined) checkLicenseChoice(component.licenses, `${where}.licenses`, errors);
  if (component.properties !== undefined) checkProperties(component.properties, `${where}.properties`, errors);
  if (component.externalReferences !== undefined) {
    for (const [index, ref] of (component.externalReferences as Json[]).entries()) {
      keysWithin(ref, ["url", "comment", "type", "hashes", "properties"], `${where}.externalReferences[${index}]`, errors);
      if (typeof ref.url !== "string" || !CDX_EXTREF_TYPES.includes(ref.type as string)) {
        errors.push(`${where}.externalReferences[${index}]: url and type required`);
      }
    }
  }
  if (component.evidence !== undefined) {
    const evidence = component.evidence as Json;
    keysWithin(evidence, CDX_EVIDENCE_KEYS, `${where}.evidence`, errors);
    for (const [index, occurrence] of ((evidence.occurrences as Json[]) ?? []).entries()) {
      keysWithin(occurrence, CDX_OCCURRENCE_KEYS, `${where}.evidence.occurrences[${index}]`, errors);
      if (typeof occurrence.location !== "string") errors.push(`${where}.evidence.occurrences[${index}]: location required`);
      if (occurrence.line !== undefined && (!Number.isInteger(occurrence.line) || (occurrence.line as number) < 0)) {
        errors.push(`${where}.evidence.occurrences[${index}]: line must be an integer >= 0`);
      }
    }
  }
}

function checkCycloneDx(doc: Json): string[] {
  const errors: string[] = [];
  keysWithin(doc, CDX_BOM_KEYS, "bom", errors);
  if (doc.bomFormat !== "CycloneDX") errors.push("bomFormat must be CycloneDX");
  if (doc.specVersion !== "1.6") errors.push("specVersion must be 1.6");
  if (!/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(doc.serialNumber as string)) {
    errors.push("serialNumber pattern");
  }
  if (!Number.isInteger(doc.version) || (doc.version as number) < 1) errors.push("version must be an integer >= 1");
  const metadata = doc.metadata as Json;
  keysWithin(metadata, CDX_METADATA_KEYS, "metadata", errors);
  if (Number.isNaN(Date.parse(metadata.timestamp as string))) errors.push("metadata.timestamp must be date-time");
  const tools = metadata.tools as Json;
  keysWithin(tools, ["components", "services"], "metadata.tools", errors);
  for (const [index, tool] of ((tools.components as unknown[]) ?? []).entries()) {
    checkCdxComponent(tool, `metadata.tools.components[${index}]`, errors);
  }
  checkCdxComponent(metadata.component, "metadata.component", errors);
  if (metadata.properties !== undefined) checkProperties(metadata.properties, "metadata.properties", errors);
  const refs = new Set<string>();
  if (isObject(metadata.component) && typeof metadata.component["bom-ref"] === "string") refs.add(metadata.component["bom-ref"]);
  for (const [index, component] of ((doc.components as unknown[]) ?? []).entries()) {
    checkCdxComponent(component, `components[${index}]`, errors);
    const ref = (component as Json)["bom-ref"] as string;
    if (refs.has(ref)) errors.push(`components[${index}]: duplicate bom-ref ${ref}`);
    refs.add(ref);
  }
  for (const [index, dependency] of ((doc.dependencies as Json[]) ?? []).entries()) {
    keysWithin(dependency, ["ref", "dependsOn", "provides"], `dependencies[${index}]`, errors);
    if (!refs.has(dependency.ref as string)) errors.push(`dependencies[${index}]: unknown ref`);
    const dependsOn = (dependency.dependsOn as string[]) ?? [];
    if (new Set(dependsOn).size !== dependsOn.length) errors.push(`dependencies[${index}]: dependsOn not unique`);
    for (const ref of dependsOn) if (!refs.has(ref)) errors.push(`dependencies[${index}]: unknown dependsOn ${ref}`);
  }
  return errors;
}

const SPDX_DOC_KEYS = [
  "SPDXID", "annotations", "comment", "creationInfo", "dataLicense", "externalDocumentRefs",
  "hasExtractedLicensingInfos", "name", "relationships", "revieweds", "snippets", "spdxVersion",
  "documentNamespace", "documentDescribes", "packages", "files",
];
const SPDX_PACKAGE_KEYS = [
  "SPDXID", "annotations", "attributionTexts", "builtDate", "checksums", "comment",
  "copyrightText", "description", "downloadLocation", "externalRefs", "filesAnalyzed",
  "hasFiles", "homepage", "licenseComments", "licenseConcluded", "licenseDeclared",
  "licenseInfoFromFiles", "name", "originator", "packageFileName", "packageVerificationCode",
  "primaryPackagePurpose", "releaseDate", "sourceInfo", "summary", "supplier", "validUntilDate",
  "versionInfo",
];
const SPDX_RELATIONSHIP_TYPES = [
  "DESCRIBES", "DESCRIBED_BY", "CONTAINS", "CONTAINED_BY", "DEPENDS_ON", "DEPENDENCY_OF",
  "DEV_DEPENDENCY_OF", "OPTIONAL_DEPENDENCY_OF", "BUILD_DEPENDENCY_OF", "RUNTIME_DEPENDENCY_OF",
  "TEST_DEPENDENCY_OF", "PROVIDED_DEPENDENCY_OF", "DEPENDENCY_MANIFEST_OF", "OTHER",
];
const SPDX_PURPOSES = [
  "APPLICATION", "FRAMEWORK", "LIBRARY", "CONTAINER", "OPERATING-SYSTEM", "DEVICE", "FIRMWARE",
  "SOURCE", "ARCHIVE", "FILE", "INSTALL", "OTHER",
];
const SPDX_ID = /^SPDXRef-[A-Za-z0-9.-]+$/;

/** Every license id of an SPDX expression must be known or defined. */
function checkSpdxExpression(expression: string, defined: Set<string>, where: string, errors: string[]): void {
  if (expression === "NOASSERTION" || expression === "NONE") return;
  const tokens = expression.replace(/[()]/g, " ").split(/\s+/).filter(Boolean);
  let afterWith = false;
  for (const token of tokens) {
    if (token === "AND" || token === "OR") continue;
    if (token === "WITH") {
      afterWith = true;
      continue;
    }
    if (afterWith) {
      afterWith = false;
      continue;
    }
    if (token.startsWith("LicenseRef-")) {
      if (!/^LicenseRef-[A-Za-z0-9.-]+$/.test(token)) errors.push(`${where}: bad LicenseRef ${token}`);
      if (!defined.has(token)) errors.push(`${where}: ${token} is not defined in hasExtractedLicensingInfos`);
    } else if (!/^[A-Za-z0-9][A-Za-z0-9.-]*\+?$/.test(token)) {
      errors.push(`${where}: bad license id ${token}`);
    }
  }
}

function checkSpdx(doc: Json): string[] {
  const errors: string[] = [];
  keysWithin(doc, SPDX_DOC_KEYS, "document", errors);
  for (const key of ["SPDXID", "creationInfo", "dataLicense", "name", "spdxVersion", "documentNamespace"]) {
    if (doc[key] === undefined) errors.push(`document: ${key} is required`);
  }
  if (doc.spdxVersion !== "SPDX-2.3") errors.push("spdxVersion");
  if (doc.dataLicense !== "CC0-1.0") errors.push("dataLicense");
  if (doc.SPDXID !== "SPDXRef-DOCUMENT") errors.push("SPDXID");
  if (typeof doc.documentNamespace !== "string" || doc.documentNamespace.includes("#") || !/^[a-z]+:\/\//.test(doc.documentNamespace)) {
    errors.push("documentNamespace must be a URI without #");
  }
  const creation = doc.creationInfo as Json;
  keysWithin(creation, ["comment", "created", "creators", "licenseListVersion"], "creationInfo", errors);
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(creation.created as string)) errors.push("creationInfo.created format");
  if (!Array.isArray(creation.creators) || !(creation.creators as string[]).every((c) => /^(Tool|Organization|Person): /.test(c))) {
    errors.push("creationInfo.creators");
  }
  const defined = new Set<string>();
  for (const [index, info] of ((doc.hasExtractedLicensingInfos as Json[]) ?? []).entries()) {
    keysWithin(info, ["comment", "crossRefs", "extractedText", "licenseId", "name", "seeAlsos"], `hasExtractedLicensingInfos[${index}]`, errors);
    if (typeof info.licenseId !== "string" || typeof info.extractedText !== "string") {
      errors.push(`hasExtractedLicensingInfos[${index}]: licenseId and extractedText required`);
    }
    if (defined.has(info.licenseId as string)) errors.push(`hasExtractedLicensingInfos[${index}]: duplicate`);
    defined.add(info.licenseId as string);
  }
  const ids = new Set<string>(["SPDXRef-DOCUMENT"]);
  for (const [index, item] of ((doc.packages as Json[]) ?? []).entries()) {
    const where = `packages[${index}]`;
    keysWithin(item, SPDX_PACKAGE_KEYS, where, errors);
    for (const key of ["SPDXID", "name", "downloadLocation"]) if (item[key] === undefined) errors.push(`${where}: ${key} is required`);
    if (!SPDX_ID.test(item.SPDXID as string)) errors.push(`${where}: SPDXID pattern`);
    if (ids.has(item.SPDXID as string)) errors.push(`${where}: duplicate SPDXID`);
    ids.add(item.SPDXID as string);
    if (item.primaryPackagePurpose !== undefined && !SPDX_PURPOSES.includes(item.primaryPackagePurpose as string)) {
      errors.push(`${where}: primaryPackagePurpose`);
    }
    if (typeof item.licenseDeclared === "string") checkSpdxExpression(item.licenseDeclared, defined, `${where}.licenseDeclared`, errors);
    for (const [refIndex, ref] of ((item.externalRefs as Json[]) ?? []).entries()) {
      keysWithin(ref, ["comment", "referenceCategory", "referenceLocator", "referenceType"], `${where}.externalRefs[${refIndex}]`, errors);
      if (!["OTHER", "PERSISTENT-ID", "PERSISTENT_ID", "SECURITY", "PACKAGE-MANAGER", "PACKAGE_MANAGER"].includes(ref.referenceCategory as string)) {
        errors.push(`${where}.externalRefs[${refIndex}]: referenceCategory`);
      }
      if (ref.referenceType === "purl" && !/^pkg:[a-z.+-][a-z0-9.+-]*\/\S+$/.test(ref.referenceLocator as string)) {
        errors.push(`${where}.externalRefs[${refIndex}]: purl locator`);
      }
    }
  }
  for (const [index, relation] of ((doc.relationships as Json[]) ?? []).entries()) {
    keysWithin(relation, ["comment", "relatedSpdxElement", "relationshipType", "spdxElementId"], `relationships[${index}]`, errors);
    if (!SPDX_RELATIONSHIP_TYPES.includes(relation.relationshipType as string)) errors.push(`relationships[${index}]: type`);
    if (!ids.has(relation.spdxElementId as string) || !ids.has(relation.relatedSpdxElement as string)) {
      errors.push(`relationships[${index}]: unknown element`);
    }
  }
  for (const id of (doc.documentDescribes as string[]) ?? []) if (!ids.has(id)) errors.push(`documentDescribes: ${id}`);
  return errors;
}

// ---------------------------------------------------------------------------

describe("license normalisation", () => {
  it("maps aliases, deprecated ids and letter case to SPDX", () => {
    expect(normalizeLicense("Apache 2.0").expression).toBe("Apache-2.0");
    expect(normalizeLicense("Apache License, Version 2.0").expression).toBe("Apache-2.0");
    expect(normalizeLicense("mit").expression).toBe("MIT");
    expect(normalizeLicense("GPL-2.0+").expression).toBe("GPL-2.0-or-later");
    expect(normalizeLicense("GPL-3.0").expression).toBe("GPL-3.0-only");
    expect(normalizeLicense("LGPL-2.1").expression).toBe("LGPL-2.1-only");
    expect(normalizeLicense("BSD 3-Clause").expression).toBe("BSD-3-Clause");
  });

  it("parses compound expressions with precedence and keeps parentheses where needed", () => {
    const a = normalizeLicense("(MIT OR Apache-2.0)");
    expect(a).toMatchObject({ parsed: true, expression: "MIT OR Apache-2.0", ids: ["MIT", "Apache-2.0"] });
    expect(normalizeLicense("mit and (apache-2.0 or bsd-2-clause)").expression).toBe("MIT AND (Apache-2.0 OR BSD-2-Clause)");
    expect(normalizeLicense("MIT OR Apache-2.0 AND Zlib").expression).toBe("MIT OR Apache-2.0 AND Zlib");
    expect(normalizeLicense("GPL-2.0-only WITH Classpath-exception-2.0").expression).toBe(
      "GPL-2.0-only WITH Classpath-exception-2.0",
    );
    expect(normalizeLicense("LicenseRef-Company-1").expression).toBe("LicenseRef-Company-1");
  });

  it("keeps free text as unparsed, and records unknown ids", () => {
    expect(normalizeLicense("BSD")).toMatchObject({ parsed: true, unknownIds: ["BSD"] });
    for (const text of ["SEE LICENSE IN LICENSE.txt", "Apache Software License", "MIT OR", "(MIT", "MIT WITH"]) {
      const result = normalizeLicense(text);
      expect(result.parsed, text).toBe(false);
      expect(result.expression).toBe(text);
    }
    expect(normalizeLicense("Foo-1.0 OR MIT")).toMatchObject({ parsed: true, unknownIds: ["Foo-1.0"] });
  });

  it("keeps license text on one line, truncated and redacted", () => {
    const long = normalizeLicense(`MIT ${"x".repeat(1000)}`);
    expect(long.parsed).toBe(false);
    expect(long.raw.length).toBeLessThanOrEqual(257);
    expect(normalizeLicense("MIT\nOR\u2028Apache-2.0").expression).toBe("MIT OR Apache-2.0");
    const secret = `token ghp_${"A1b2C3d4E5".repeat(4)}`;
    expect(normalizeLicense(secret).raw).not.toContain("A1b2C3d4E5A1b2C3d4E5");
  });

  it("reads trove classifiers and package metadata", () => {
    expect(classifierLicense("License :: OSI Approved :: MIT License")).toBe("MIT License");
    expect(classifierLicense("License :: OSI Approved")).toBeUndefined();
    expect(packageJsonLicense({ license: { type: "ISC" } })).toBe("ISC");
    expect(packageJsonLicense({ licenses: [{ type: "MIT" }, { type: "Apache-2.0" }] })).toBe("MIT OR Apache-2.0");
    expect(
      pythonMetadataLicense("Name: x\nLicense-Expression: MIT\nClassifier: License :: OSI Approved :: BSD License\n\nBody: License: GPL"),
    ).toBe("MIT");
    expect(pythonMetadataLicense("Name: x\nClassifier: License :: OSI Approved :: MIT License\n")).toBe("MIT License");
    expect(pythonMetadataLicense("Name: x\nLicense: UNKNOWN\n")).toBeUndefined();
  });
});

describe("license policy", () => {
  it("has the documented defaults", () => {
    const policy = parseLicensePolicy("deny: [GPL-3.0-only]\n");
    expect(policy).toMatchObject({ unknown: "review", unlisted: "allow", scopes: { dev: "review", runtime: "deny" } });
    expect(parseLicensePolicy("allow: [MIT]\n").unlisted).toBe("review");
    expect(parseLicensePolicy("").deny).toEqual([]);
  });

  it("rejects invalid documents", () => {
    expect(() => parseLicensePolicy("allow: [MIT")).toThrow(LicensePolicyError);
    expect(() => parseLicensePolicy("alow: [MIT]\n")).toThrow(/alow|Unrecognized/);
    expect(() => parseLicensePolicy("unknown: maybe\n")).toThrow(LicensePolicyError);
    expect(() => parseLicensePolicy("scopes: { test: deny }\n")).toThrow(LicensePolicyError);
    // YAML aliases are not expanded (no billion laughs).
    expect(() => parseLicensePolicy("a: &a [x]\nallow: *a\n")).toThrow(LicensePolicyError);
  });

  const lic = (text: string, source = "lockfile") => ({ license: normalizeLicense(text), source });

  it("decides leaves, OR, AND, wildcards and exceptions", () => {
    const policy = parseLicensePolicy(
      "allow: [MIT, Apache-2.0, BSD-*]\ndeny: [GPL-*, AGPL-3.0-only]\nreview: [LGPL-2.1-only]\nunlisted: review\n",
    );
    const decide = (text: string) => evaluatePackageLicenses(policy, [lic(text)], "runtime").decision;
    expect(decide("MIT")).toBe("allow");
    expect(decide("BSD-3-Clause")).toBe("allow");
    expect(decide("GPL-3.0")).toBe("deny");
    expect(decide("AGPL-3.0-only")).toBe("deny");
    expect(decide("LGPL-2.1-only")).toBe("review");
    expect(decide("Zlib")).toBe("review");
    expect(decide("GPL-3.0-only OR MIT")).toBe("allow");
    expect(decide("GPL-3.0-only AND MIT")).toBe("deny");
    expect(decide("(LGPL-2.1-only OR GPL-2.0-only) AND Apache-2.0")).toBe("review");
    expect(decide("GPL-2.0-only WITH Classpath-exception-2.0")).toBe("deny");
    const withException = parseLicensePolicy("deny: [GPL-*]\nallow: [GPL-2.0-only WITH Classpath-exception-2.0]\n");
    expect(evaluatePackageLicenses(withException, [lic("GPL-2.0-only WITH Classpath-exception-2.0")], "runtime").decision).toBe("allow");
    expect(
      evaluatePackageLicenses(withException, [lic("GPL-3.0-only OR GPL-2.0-only WITH Classpath-exception-2.0")], "runtime").decision,
    ).toBe("allow");
    // an exact entry overrides a wildcard
    const exact = parseLicensePolicy("deny: [GPL-*]\nallow: [GPL-3.0-only]\n");
    expect(evaluatePackageLicenses(exact, [lic("GPL-3.0")], "runtime").decision).toBe("allow");
    expect(evaluatePackageLicenses(exact, [lic("GPL-2.0")], "runtime").decision).toBe("deny");
    // deny wins over allow for the same identifier
    const both = parseLicensePolicy("allow: [MIT]\ndeny: [MIT]\n");
    expect(evaluatePackageLicenses(both, [lic("MIT")], "runtime").decision).toBe("deny");
  });

  it("handles unknown and unparsed licenses and raw-text entries", () => {
    const policy = parseLicensePolicy("allow: [MIT]\ndeny: [UNLICENSED]\nunknown: deny\n");
    expect(evaluatePackageLicenses(policy, [lic("BSD")], "runtime")).toMatchObject({ decision: "deny", reason: "unrecognized" });
    expect(evaluatePackageLicenses(policy, [lic("BSD OR MIT")], "runtime")).toMatchObject({ decision: "allow" });
    const named = parseLicensePolicy("allow: [Beerware]\nunknown: deny\n");
    expect(evaluatePackageLicenses(named, [lic("Beerware")], "runtime").decision).toBe("allow");
    expect(evaluatePackageLicenses(policy, [], "runtime")).toMatchObject({ decision: "deny", reason: "unknown" });
    expect(evaluatePackageLicenses(policy, [lic("SEE LICENSE IN x")], "runtime")).toMatchObject({ decision: "deny", reason: "unparsed" });
    expect(evaluatePackageLicenses(policy, [lic("UNLICENSED")], "runtime")).toMatchObject({ decision: "deny", reason: "listed" });
  });

  it("caps decisions by scope: dev dependencies are only reviewed by default", () => {
    const policy = parseLicensePolicy("deny: [GPL-*]\n");
    expect(evaluatePackageLicenses(policy, [lic("GPL-3.0")], "dev")).toMatchObject({
      decision: "review",
      policyDecision: "deny",
      capped: true,
    });
    expect(evaluatePackageLicenses(policy, [lic("GPL-3.0")], undefined).decision).toBe("deny");
    const devAllowed = parseLicensePolicy("deny: [GPL-*]\nscopes: { dev: allow }\n");
    expect(evaluatePackageLicenses(devAllowed, [lic("GPL-3.0")], "dev").decision).toBe("allow");
  });

  it("takes the strictest of several sources", () => {
    const policy = parseLicensePolicy("allow: [MIT]\ndeny: [GPL-*]\n");
    const result = evaluatePackageLicenses(policy, [lic("MIT"), lic("GPL-3.0-only", "installed")], "runtime");
    expect(result).toMatchObject({ decision: "deny", source: "installed" });
  });

  it("produces license findings with rules, severities and sources", () => {
    const packages = [
      pkg({ name: "a", license: "GPL-3.0" }),
      pkg({ name: "b", license: "LGPL-2.1-only", line: 5 }),
      pkg({ name: "c" }),
      pkg({ name: "d", license: "MIT" }),
      pkg({ name: "e", license: "GPL-3.0", scope: "dev", dev: true }),
    ];
    const index = new LicenseIndex(packages.filter((p) => p.license).map((p) => ({ ecosystem: "npm", name: p.name, version: p.version, license: p.license as string, source: "lockfile" })));
    const result = licenseFindings(packages, index, parseLicensePolicy("allow: [MIT]\ndeny: [GPL-*]\nreview: [LGPL-*]\n"));
    const byPackage = Object.fromEntries(result.findings.map((f) => [f.package, f]));
    expect(byPackage.a).toMatchObject({ ruleId: "license-denied", severity: "high", category: "license", evidence: "a@1.0.0: GPL-3.0-only" });
    expect(byPackage.b).toMatchObject({ ruleId: "license-review", severity: "medium", startLine: 5 });
    expect(byPackage.c).toMatchObject({ ruleId: "license-unknown", severity: "medium", evidence: "c@1.0.0: no license information" });
    expect(byPackage.d).toBeUndefined();
    expect(byPackage.e).toMatchObject({ ruleId: "license-review", severity: "medium", dependencyScope: "dev" });
    expect(byPackage.e?.message).toContain("at most review");
    expect(byPackage.a?.message).toContain("License source: lockfile");
    expect(result.counts).toMatchObject({ denied: 1, review: 2, unknown: 1, allowed: 1 });
  });

  it("caps the number of license findings", () => {
    const packages = Array.from({ length: MAX_LICENSE_FINDINGS + 3 }, (_, i) => pkg({ name: `p${i}` }));
    const result = licenseFindings(packages, new LicenseIndex(), parseLicensePolicy("unknown: review\n"));
    expect(result.findings).toHaveLength(MAX_LICENSE_FINDINGS);
    expect(result.counts.notReported).toBe(3);
    expect(result.warnings[0]).toContain("not reported");
  });

  it("accepts license statements of other engines (the Trivy interface)", () => {
    const inputs: LicenseInput[] = [
      { ecosystem: "PyPI", name: "Django_Rest", version: "1.0", license: "BSD-3-Clause", source: "trivy" },
      { ecosystem: "npm", name: "any", license: "MIT", source: "trivy" },
    ];
    const index = new LicenseIndex(inputs);
    expect(index.get({ ecosystem: "PyPI", name: "django-rest", version: "1.0" })[0]?.source).toBe("trivy");
    expect(index.get({ ecosystem: "npm", name: "any", version: "9.9.9" })[0]?.license.expression).toBe("MIT");
  });
});

describe("license counting", () => {
  it("keeps license findings out of the headline and counts them only with failOnLicense", () => {
    const packages = [pkg({ name: "a", license: "GPL-3.0" })];
    const index = new LicenseIndex([{ ecosystem: "npm", name: "a", version: "1.0.0", license: "GPL-3.0", source: "lockfile" }]);
    const { findings } = licenseFindings(packages, index, parseLicensePolicy("deny: [GPL-*]\n"));
    const plain = summarizeFindings(findings, []);
    expect(plain.headline.total).toBe(0);
    expect(plain.active.total).toBe(0);
    expect(plain.exitCode.code).toBe(0);
    expect(plain.licenses).toMatchObject({ active: 1, counting: 0, byRule: { denied: 1 } });
    const counted = summarizeFindings(findings, [], { failOnLicense: true });
    expect(counted.headline.total).toBe(0);
    expect(counted.exitCode).toEqual({ counting: 1, code: 1 });
    // the severity threshold applies
    expect(summarizeFindings(findings, [], { failOnLicense: true, failOn: "critical" }).exitCode.code).toBe(0);
    // no license findings: no licenses block (older summaries unchanged)
    expect("licenses" in summarizeFindings([], [])).toBe(false);
    expect(runPolicy({ args: { failOnLicense: true } }).failOnLicense).toBe(true);
    expect("failOnLicense" in runPolicy({ args: {} })).toBe(false);
  });
});

describe("package URLs", () => {
  it("follows the purl type definitions", () => {
    expect(packageUrl({ ecosystem: "npm", name: "@angular/animation", version: "12.3.1" })).toBe("pkg:npm/%40angular/animation@12.3.1");
    expect(packageUrl({ ecosystem: "npm", name: "foobar", version: "12.3.1" })).toBe("pkg:npm/foobar@12.3.1");
    expect(packageUrl({ ecosystem: "PyPI", name: "Django_Allauth.x", version: "12.23" })).toBe("pkg:pypi/django-allauth-x@12.23");
    expect(packageUrl({ ecosystem: "Go", name: "github.com/Gorilla/context", version: "v1.1.1" })).toBe(
      "pkg:golang/github.com/gorilla/context@v1.1.1",
    );
    expect(packageUrl({ ecosystem: "Maven", name: "org.apache.xmlgraphics:batik-anim", version: "1.9.1" })).toBe(
      "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1",
    );
    expect(packageUrl({ ecosystem: "NuGet", name: "EnterpriseLibrary.Common", version: "6.0.1304" })).toBe(
      "pkg:nuget/EnterpriseLibrary.Common@6.0.1304",
    );
    expect(packageUrl({ ecosystem: "crates.io", name: "rand", version: "0.7.2" })).toBe("pkg:cargo/rand@0.7.2");
  });

  it("percent-encodes separators and refuses malformed names", () => {
    expect(packageUrl({ ecosystem: "npm", name: "x", version: "1.0.0+build/7?#@" })).toBe("pkg:npm/x@1.0.0%2Bbuild%2F7%3F%23%40");
    expect(purlEncode("a b/é")).toBe("a%20b%2F%C3%A9");
    expect(packageUrl({ ecosystem: "npm", name: "@scope/" })).toBeUndefined();
    expect(packageUrl({ ecosystem: "Maven", name: "nogroup", version: "1" })).toBeUndefined();
    expect(packageUrl({ ecosystem: "Go", name: "a//b", version: "v1" })).toBeUndefined();
    expect(packageUrl({ ecosystem: "Unknown", name: "x" })).toBeUndefined();
  });
});

describe("SBOM documents", () => {
  const packages: ScaPackage[] = [
    pkg({ name: "@scope/thing", version: "2.0.0", line: 7, scope: "runtime", license: "MIT OR Apache-2.0" }),
    pkg({ name: "dev-tool", version: "1.0.0", line: 9, scope: "dev", dev: true, license: "GPL-3.0" }),
    pkg({ name: "opt", version: "0.2.0", line: 11, scope: "optional", direct: false, license: "Custom License Text" }),
    pkg({ name: "rare", version: "1.0.0", line: 12, license: "Foo-1.0 OR MIT" }),
    pkg({ name: "odd", version: "1.0.0", line: 13, license: "GPL-2.0-only WITH Weird-exception" }),
    pkg({ name: "nolic", version: "1.0.0", line: 14 }),
    pkg({ name: "requests", version: "2.31.0", ecosystem: "PyPI", manager: "poetry", file: "py/poetry.lock", line: 3, scope: "runtime" }),
    pkg({ name: "requests", version: "2.31.0", ecosystem: "PyPI", manager: "pip", file: "py/requirements.txt", line: 1, scope: "dev" }),
    pkg({ name: "github.com/pkg/errors", version: "v0.9.1", ecosystem: "Go", manager: "go", file: "go.mod", line: 4 }),
    pkg({ name: "serde", version: "1.0.0", ecosystem: "crates.io", manager: "cargo", file: "Cargo.lock", line: 2, direct: false }),
    pkg({ name: "Newtonsoft.Json", version: "13.0.1", ecosystem: "NuGet", manager: "nuget", file: "app/app.csproj", line: 5 }),
    pkg({ name: "org.slf4j:slf4j-api", version: "2.0.9", ecosystem: "Maven", manager: "maven", file: "pom.xml", line: 20 }),
  ];
  const index = new LicenseIndex([
    ...packages.filter((p) => p.license).map((p) => ({ ecosystem: p.ecosystem, name: p.name, version: p.version, license: p.license as string, source: "lockfile" })),
    { ecosystem: "npm", name: "@scope/thing", version: "2.0.0", license: "MIT", source: "installed" },
  ]);
  const model = buildSbomModel("demo", packages, index);
  const timestamp = new Date("2026-11-29T10:00:00.123Z");

  it("merges occurrences per package URL with the strongest scope", () => {
    const requests = model.components.find((c) => c.name === "requests");
    expect(requests).toMatchObject({ purl: "pkg:pypi/requests@2.31.0", scope: "runtime" });
    expect(requests?.occurrences.map((o) => `${o.file}:${o.line}`)).toEqual(["py/poetry.lock:3", "py/requirements.txt:1"]);
    expect(model.components.map((c) => c.ref)).toEqual([...model.components.map((c) => c.ref)].sort());
  });

  it("writes a CycloneDX 1.6 document that matches the schema", () => {
    const doc = renderCycloneDx(model, { timestamp }) as Json;
    expect(checkCycloneDx(doc)).toEqual([]);
    const components = doc.components as Json[];
    const byName = (name: string) => components.find((c) => c.name === name) as Json;
    expect(byName("@scope/thing")).toMatchObject({
      purl: "pkg:npm/%40scope/thing@2.0.0",
      scope: "required",
      licenses: [
        { license: { name: "MIT OR Apache-2.0", acknowledgement: "declared" } },
        { license: { id: "MIT", acknowledgement: "declared" } },
      ],
    });
    expect(byName("dev-tool")).toMatchObject({ scope: "excluded", licenses: [{ license: { id: "GPL-3.0-only" } }] });
    expect(byName("opt").scope).toBe("optional");
    expect(byName("opt").licenses).toEqual([{ license: { name: "Custom License Text", acknowledgement: "declared" } }]);
    expect(byName("rare").licenses).toEqual([{ expression: "LicenseRef-Foo-1.0 OR MIT", acknowledgement: "declared" }]);
    expect(byName("nolic").licenses).toBeUndefined();
    expect(byName("serde").scope).toBeUndefined();
    const props = byName("opt").properties as Json[];
    expect(props).toContainEqual({ name: "code-audit:lockfile", value: "package-lock.json:11" });
    expect(props).toContainEqual({ name: "code-audit:dependency", value: "transitive" });
    expect(props).toContainEqual({ name: "code-audit:scope", value: "optional" });
    expect(props).toContainEqual({ name: "code-audit:license-source", value: "lockfile" });
    expect(byName("opt").evidence).toEqual({ occurrences: [{ location: "package-lock.json", line: 11 }] });
    expect((doc.metadata as Json).tools).toMatchObject({ components: [{ type: "application", name: "code-audit" }] });
    expect((doc.metadata as Json).timestamp).toBe("2026-11-29T10:00:00Z");
    const root = (doc.dependencies as Json[])[0] as Json;
    expect(root.ref).toBe("code-audit:root");
    expect(root.dependsOn).not.toContain("pkg:cargo/serde@1.0.0");
    expect(root.dependsOn).toContain("pkg:golang/github.com/pkg/errors@v0.9.1");
  });

  it("is deterministic apart from the timestamp", () => {
    const again = buildSbomModel("demo", [...packages].reverse(), index);
    const a = renderCycloneDx(model, { timestamp }) as Json;
    const b = renderCycloneDx(again, { timestamp: new Date("2027-01-01T00:00:00Z") }) as Json;
    expect(a.serialNumber).toBe(b.serialNumber);
    expect(a.components).toEqual(b.components);
    expect(deterministicUuid("x")).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    const other = renderCycloneDx(buildSbomModel("demo", packages.slice(1), index), { timestamp }) as Json;
    expect(other.serialNumber).not.toBe(a.serialNumber);
  });

  it("writes an SPDX 2.3 document that matches the schema", () => {
    const doc = renderSpdx(model, { timestamp }) as Json;
    expect(checkSpdx(doc)).toEqual([]);
    const packagesOut = doc.packages as Json[];
    const byName = (name: string) => packagesOut.find((p) => p.name === name) as Json;
    expect(byName("@scope/thing").licenseDeclared).toBe("(MIT OR Apache-2.0) AND MIT");
    expect(byName("dev-tool").licenseDeclared).toBe("GPL-3.0-only");
    expect(byName("rare").licenseDeclared).toMatch(/^LicenseRef-Foo-1\.0 OR MIT$/);
    expect(byName("opt").licenseDeclared).toBe("LicenseRef-Custom-License-Text");
    expect(byName("odd").licenseDeclared).toMatch(/^LicenseRef-GPL-2\.0-only-WITH-Weird-exception$/);
    expect(byName("nolic").licenseDeclared).toBe("NOASSERTION");
    expect(byName("serde").externalRefs).toEqual([
      { referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: "pkg:cargo/serde@1.0.0" },
    ]);
    const relations = doc.relationships as Json[];
    const devId = byName("dev-tool").SPDXID;
    expect(relations).toContainEqual(
      expect.objectContaining({ spdxElementId: devId, relationshipType: "DEV_DEPENDENCY_OF", relatedSpdxElement: "SPDXRef-RootPackage" }),
    );
    expect(relations).toContainEqual(
      expect.objectContaining({ spdxElementId: byName("opt").SPDXID, relationshipType: "OPTIONAL_DEPENDENCY_OF" }),
    );
    expect((doc.creationInfo as Json).created).toBe("2026-11-29T10:00:00Z");
    expect(checkSpdx({ ...doc, documentNamespace: "x#y" })).not.toEqual([]);
  });

  it("gives colliding LicenseRef names distinct ids", () => {
    const local = buildSbomModel(
      "x",
      [pkg({ name: "a", license: "Foo Bar" }), pkg({ name: "b", license: "Foo/Bar" })],
      new LicenseIndex([
        { ecosystem: "npm", name: "a", version: "1.0.0", license: "Foo Bar", source: "lockfile" },
        { ecosystem: "npm", name: "b", version: "1.0.0", license: "Foo/Bar", source: "lockfile" },
      ]),
    );
    const doc = renderSpdx(local) as Json;
    expect(checkSpdx(doc)).toEqual([]);
    expect((doc.hasExtractedLicensingInfos as Json[]).length).toBe(2);
  });
});

describe("package-lock.json scope and license", () => {
  it("reads dev, optional and license fields", () => {
    const parsed = parsePackageLock(PACKAGE_LOCK, "package-lock.json");
    const by = Object.fromEntries(parsed.packages.map((p) => [p.name, p]));
    expect(by["left-pad"]).toMatchObject({ scope: "runtime", license: "WTFPL" });
    expect(by["gpl-tool"]).toMatchObject({ scope: "dev", dev: true, license: "GPL-3.0" });
    expect(by.opt).toMatchObject({ scope: "optional" });
    expect(by.nolicense?.license).toBeUndefined();
    expect(by.deep).toMatchObject({ direct: false, version: "3.1.0+build.7" });
  });
});

describe("licenses of installed dependencies", () => {
  it("reads node_modules and .venv metadata inside the root only", () => {
    const outside = path.join(outsideTemp, "evil");
    writeFile(outside, "package.json", JSON.stringify({ name: "linked", version: "1.0.0", license: "MIT" }));
    const root = project({
      "package-lock.json": JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "node_modules/a": { version: "1.0.0" },
          "node_modules/b": { version: "2.0.0" },
          "node_modules/linked": { version: "1.0.0" },
        },
      }),
      "node_modules/a/package.json": JSON.stringify({ name: "a", version: "1.0.0", license: "BSD-2-Clause" }),
      "node_modules/b/package.json": JSON.stringify({ name: "b", version: "9.9.9", license: "MIT" }),
      ".venv/lib/python3.12/site-packages/Some_Pkg-1.2.dist-info/METADATA":
        "Metadata-Version: 2.4\nName: Some_Pkg\nLicense-Expression: Apache-2.0\n\nLicense: GPL\n",
      "requirements.txt": "some-pkg==1.2\n",
    });
    fs.symlinkSync(outside, path.join(root, "node_modules/linked"));
    const parsed = parsePackageLock(fs.readFileSync(path.join(root, "package-lock.json"), "utf8"), "package-lock.json");
    const python: ScaPackage = pkg({ name: "some-pkg", version: "1.2", ecosystem: "PyPI", manager: "pip", file: "requirements.txt" });
    const result = installedLicenseInputs(root, [...parsed.packages, python]);
    const byName = Object.fromEntries(result.inputs.map((i) => [i.name, i]));
    expect(byName.a).toMatchObject({ license: "BSD-2-Clause", source: "installed", file: "node_modules/a/package.json" });
    expect(byName.b).toBeUndefined(); // version differs from the lockfile
    expect(byName.linked).toBeUndefined(); // symbolic link out of the root
    expect(byName.Some_Pkg).toMatchObject({ license: "Apache-2.0", version: "1.2" });
    expect(installedLicenseInputs(root, parsed.packages, { maxFiles: 1 }).warnings[0]).toContain("stopped after 1");
  });
});

describe("scan integration", () => {
  it("applies the repository policy, keeps the counts apart and writes the SBOM", async () => {
    const root = project({
      "package.json": JSON.stringify({ name: "demo", version: "1.0.0" }),
      "package-lock.json": PACKAGE_LOCK,
      ".code-audit-license.yml": "allow: [MIT, Apache-2.0, ISC]\ndeny: [GPL-*, WTFPL]\n",
    });
    const result = await scanProject({ root, offline: true, engines: ["builtin"], sbom: "cyclonedx", formats: ["md", "json", "sarif"] });
    const license = result.findings.filter((f) => f.category === "license");
    expect(license.map((f) => `${f.ruleId}:${f.package}`).sort()).toEqual([
      "license-denied:left-pad",
      "license-review:gpl-tool",
      "license-unknown:nolicense",
    ]);
    expect(result.summary.headline.total).toBe(0);
    expect(result.summary.exitCode.code).toBe(0);
    expect(result.summary.licenses).toMatchObject({ active: 3, counting: 0 });
    const sbomPath = path.join(result.runDir, SBOM_RUN_FILE.cyclonedx);
    const sbom = JSON.parse(fs.readFileSync(sbomPath, "utf8")) as Json;
    expect(checkCycloneDx(sbom)).toEqual([]);
    expect((sbom.components as Json[]).length).toBe(6);
    const run = result.run as { dependencies?: Json; args: Json; toolConfig: Json };
    expect(run.dependencies).toMatchObject({ components: 6, sbom: { format: "cyclonedx", file: "sbom.cdx.json" }, policy: { origin: "repository" } });
    expect(run.args.licensePolicy).toMatchObject({ origin: "repository", file: ".code-audit-license.yml" });
    expect(Object.keys(run.toolConfig).some((key) => key.endsWith(".code-audit-license.yml"))).toBe(true);
    const report = fs.readFileSync(path.join(result.runDir, "report.md"), "utf8");
    expect(report).toContain("Dependencies and licenses");
    expect(report).toContain("| AUD-");
    expect(report).toContain("license-denied");
    const sarif = JSON.parse(fs.readFileSync(path.join(result.runDir, "results.sarif"), "utf8")) as { runs: Array<{ results: Json[] }> };
    expect(sarif.runs[0]?.results.some((r) => r.ruleId === "license-denied")).toBe(true);
    // A later report keeps the section and the run's numbers.
    const again = renderRunReport(result.runDir, "md", { root });
    expect(again.text).toContain("Dependencies and licenses");
    const info = runSbomInfo(result.runDir, { root });
    expect(info.files).toEqual([{ format: "cyclonedx", path: sbomPath, bytes: fs.statSync(sbomPath).size }]);
    expect(info.dependencies).toMatchObject({ components: 6 });
  }, 60_000);

  it("counts license findings toward the exit code with failOnLicense", async () => {
    const root = project({
      "package-lock.json": PACKAGE_LOCK,
      ".code-audit-license.yml": "deny: [WTFPL]\n",
    });
    const result = await scanProject({ root, offline: true, engines: ["builtin"], failOnLicense: true, formats: ["json"] });
    expect(result.summary.exitCode).toEqual({ counting: 1, code: 1 });
    expect((result.run as { args: Json }).args.failOnLicense).toBe(true);
    const status = renderRunReport(result.runDir, "summary", { root });
    expect(JSON.parse(status.text)).toMatchObject({ summary: { exitCode: { code: 1 }, licenses: { counting: 1 } } });
  }, 60_000);

  it("does not read the repository's policy with --untrusted", async () => {
    const root = project({
      "package-lock.json": PACKAGE_LOCK,
      ".code-audit-license.yml": "allow: [WTFPL]\n",
    });
    const result = await scanProject({ root, offline: true, engines: ["builtin"], untrusted: true, formats: ["json"] });
    expect(result.findings.filter((f) => f.category === "license")).toEqual([]);
    expect(result.warnings.some((w) => w.includes(".code-audit-license.yml was not read"))).toBe(true);
  }, 60_000);

  it("with --untrusted applies only a --license-policy outside the repository", async () => {
    // A project outside any git work tree (this checkout may be a linked
    // worktree, whose .git file makes the boundary unknowable).
    const root = path.join(outsideTemp, "untrusted-project");
    writeFile(root, "package-lock.json", PACKAGE_LOCK);
    const inside = writeFile(root, "policy.yml", "allow: [WTFPL]\n");
    await expect(
      scanProject({ root, offline: true, engines: ["builtin"], untrusted: true, licensePolicy: inside, formats: ["json"] }),
    ).rejects.toThrow(/not applied with --untrusted/);
    const outside = writeFile(outsideTemp, "policy.yml", "deny: [WTFPL]\nunknown: allow\n");
    const result = await scanProject({ root, offline: true, engines: ["builtin"], untrusted: true, licensePolicy: outside, formats: ["json"] });
    expect(result.findings.filter((f) => f.category === "license").map((f) => f.package)).toEqual(["left-pad"]);
    expect(result.warnings.some((w) => w.includes("applied the license policy given with --license-policy"))).toBe(true);
    await expect(
      scanProject({ root, offline: true, engines: ["builtin"], licensePolicy: path.join(outsideTemp, "missing.yml"), formats: ["json"] }),
    ).rejects.toThrow(/not found/);
    const broken = writeFile(outsideTemp, "broken.yml", "deny: [WTFPL\n");
    await expect(
      scanProject({ root, offline: true, engines: ["builtin"], licensePolicy: broken, formats: ["json"] }),
    ).rejects.toThrow(LicensePolicyError);
  }, 60_000);

  it("builds the SBOM without the builtin engine and takes other engines' licenses", async () => {
    const root = project({ "package-lock.json": PACKAGE_LOCK });
    const result = await scanProject({
      root,
      offline: true,
      engines: ["gitleaks"],
      pathEnv: "",
      sbom: "spdx",
      licenseInputs: [{ ecosystem: "npm", name: "nolicense", version: "0.1.0", license: "MIT", source: "trivy" }],
      formats: ["json"],
    });
    const doc = JSON.parse(fs.readFileSync(path.join(result.runDir, "sbom.spdx.json"), "utf8")) as Json;
    expect(checkSpdx(doc)).toEqual([]);
    const nolicense = (doc.packages as Json[]).find((p) => p.name === "nolicense") as Json;
    expect(nolicense.licenseDeclared).toBe("MIT");
    expect(nolicense.comment).toContain("license source: trivy");
  }, 60_000);

  it("writes nothing new for a scan without SBOM or policy", async () => {
    const root = project({ "package-lock.json": PACKAGE_LOCK });
    const result = await scanProject({ root, offline: true, engines: ["builtin"], formats: ["md", "json"] });
    expect((result.run as Json).dependencies).toBeUndefined();
    expect(fs.existsSync(path.join(result.runDir, "sbom.cdx.json"))).toBe(false);
    expect(fs.readFileSync(path.join(result.runDir, "report.md"), "utf8")).not.toContain("Dependencies and licenses");
    expect("licenses" in result.summary).toBe(false);
  }, 60_000);
});

describe("code-audit sbom and scan --sbom (CLI)", () => {
  const cli = (args: string[], cwd?: string) =>
    spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 60_000, ...(cwd ? { cwd } : {}) });

  it("prints a CycloneDX document or writes SPDX to a file", () => {
    const root = project({ "package-lock.json": PACKAGE_LOCK });
    const printed = cli(["sbom", root]);
    expect(printed.status).toBe(0);
    expect(checkCycloneDx(JSON.parse(printed.stdout) as Json)).toEqual([]);
    expect(fs.existsSync(path.join(root, ".audit"))).toBe(false);
    const out = path.join(outsideTemp, "out.spdx.json");
    const written = cli(["sbom", root, "--format", "spdx", "--output", out]);
    expect(written.status).toBe(0);
    expect(written.stderr).toContain("6 packages");
    expect(checkSpdx(JSON.parse(fs.readFileSync(out, "utf8")) as Json)).toEqual([]);
    expect(cli(["sbom", root, "--format", "xml"]).status).toBe(2);
    expect(cli(["sbom"]).status).toBe(2);
  }, 60_000);

  it("scan --sbom cyclonedx=<file> copies the run's SBOM; bad values exit 2", () => {
    const root = project({ "package-lock.json": PACKAGE_LOCK });
    const out = path.join(outsideTemp, "scan.cdx.json");
    const result = cli(["scan", root, "--offline", "--no-external", "--format", "json", "--sbom", `cyclonedx=${out}`]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("SBOM:");
    expect(checkCycloneDx(JSON.parse(fs.readFileSync(out, "utf8")) as Json)).toEqual([]);
    expect(cli(["scan", root, "--offline", "--sbom", "xml"]).status).toBe(2);
    const policy = writeFile(outsideTemp, "cli-policy.yml", "deny: [WTFPL]\nunknown: allow\n");
    const failing = cli(["scan", root, "--offline", "--no-external", "--format", "json", "--license-policy", policy, "--fail-on-license"]);
    expect(failing.status).toBe(1);
    expect(failing.stdout).toContain("License policy: 1 finding(s)");
    const passing = cli(["scan", root, "--offline", "--no-external", "--format", "json", "--license-policy", policy]);
    expect(passing.status).toBe(0);
  }, 120_000);
});

describe("generateSbom", () => {
  it("reads installed licenses only when asked", () => {
    const root = project({
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0" } } }),
      "node_modules/a/package.json": JSON.stringify({ name: "a", version: "1.0.0", license: "MIT" }),
    });
    expect(generateSbom({ root, format: "cyclonedx" }).summary.licenses.declared).toBe(0);
    const withInstalled = generateSbom({ root, format: "cyclonedx", licenseFromInstalled: true });
    expect(withInstalled.summary.licenses).toMatchObject({ declared: 1, bySource: { installed: 1 } });
  });
});
