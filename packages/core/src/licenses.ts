/**
 * Dependency licenses: SPDX normalisation, the license policy
 * (`.code-audit-license.yml` / `--license-policy`) and the `license-*`
 * findings.
 *
 * License strings come from three kinds of source, each recorded on every
 * license (`LicenseInput.source`):
 *
 * - `lockfile`: what a lockfile states itself (package-lock.json `license`);
 * - `installed`: package metadata in installed dependency directories, read
 *   only with `--license-from-installed` (see `licenseInstalled.ts`);
 * - any other engine that reports licenses (Trivy, F9) hands its results in
 *   as `LicenseInput` records with its own `source` name.
 *
 * Nothing here runs a tool or uses the network.
 */
import crypto from "node:crypto";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { createFinding, type Finding, type Severity } from "./finding.js";
import { redactText } from "./redact.js";
import {
  describeDependencyPath,
  normalizePackageName,
  type DependencyScope,
  type ScaPackage,
} from "./sca.js";

// ---------------------------------------------------------------------------
// Input model
// ---------------------------------------------------------------------------

/** Where a license string was read. Other engines use their own name (`trivy`). */
export type LicenseSource = "lockfile" | "installed" | "trivy" | (string & {});

/**
 * One license statement for one package, from any source. This is the
 * interface other license engines (Trivy) plug into: a typed list of
 * package, version, license string and source.
 */
export interface LicenseInput {
  /** OSV ecosystem name of the package (`npm`, `PyPI`, `Go`, `Maven`, `NuGet`, `crates.io`). */
  ecosystem: string;
  name: string;
  /** Exact version; absent when the statement covers every version of the package. */
  version?: string;
  /** The license as written by the source (an SPDX expression or free text). */
  license: string;
  source: LicenseSource;
  /** File the statement was read from (root-relative, POSIX), when there is one. */
  file?: string;
}

/** Longest license string that is parsed; longer ones are kept as unparsed text. */
export const MAX_LICENSE_TEXT = 256;

export interface NormalizedLicense {
  /** The input, on one line, redacted and truncated to `MAX_LICENSE_TEXT`. */
  raw: string;
  /** Canonical SPDX expression; equal to `raw` when not parsed. */
  expression: string;
  /** False when the text is not an SPDX expression the parser understands (`unparsed`). */
  parsed: boolean;
  /** License identifiers of a parsed expression, canonical spelling, in order. */
  ids: string[];
  /** Identifiers that are well formed but not in the built-in SPDX list. */
  unknownIds: string[];
}

// ---------------------------------------------------------------------------
// SPDX identifiers
// ---------------------------------------------------------------------------

/**
 * SPDX license identifiers (license list 3.x) recognised by name. The list is
 * not the full SPDX list: an identifier outside it is still accepted in an
 * expression (`unknownIds`), but written as a named license / LicenseRef in
 * the SBOM so the documents stay valid against their schemas.
 */
export const KNOWN_SPDX_IDS: readonly string[] = [
  "0BSD", "AAL", "AFL-1.1", "AFL-1.2", "AFL-2.0", "AFL-2.1", "AFL-3.0",
  "AGPL-1.0-only", "AGPL-1.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later",
  "Apache-1.0", "Apache-1.1", "Apache-2.0", "APSL-2.0", "Artistic-1.0",
  "Artistic-1.0-Perl", "Artistic-2.0", "BlueOak-1.0.0", "BSD-1-Clause",
  "BSD-2-Clause", "BSD-2-Clause-Patent", "BSD-3-Clause", "BSD-3-Clause-Clear",
  "BSD-3-Clause-LBNL", "BSD-4-Clause", "BSD-Source-Code", "BSL-1.0",
  "BUSL-1.1", "bzip2-1.0.6", "CAL-1.0", "CC-BY-1.0", "CC-BY-2.0", "CC-BY-2.5",
  "CC-BY-3.0", "CC-BY-4.0", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "CC-BY-ND-4.0",
  "CC-BY-SA-3.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0", "CDDL-1.1",
  "CECILL-2.1", "CPAL-1.0", "CPL-1.0", "ECL-2.0", "EFL-2.0", "Elastic-2.0",
  "EPL-1.0", "EPL-2.0", "EUPL-1.1", "EUPL-1.2", "FTL", "GFDL-1.3-only",
  "GFDL-1.3-or-later", "GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0-only",
  "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "HPND", "ICU",
  "IJG", "ImageMagick", "Info-ZIP", "IPL-1.0", "ISC", "JSON", "LGPL-2.0-only",
  "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
  "LGPL-3.0-or-later", "Libpng", "libpng-2.0", "LPL-1.02", "LPPL-1.3c",
  "MirOS", "MIT", "MIT-0", "MIT-CMU", "MPL-1.0", "MPL-1.1", "MPL-2.0",
  "MPL-2.0-no-copyleft-exception", "MS-PL", "MS-RL", "MulanPSL-2.0",
  "NCSA", "Nokia", "NTP", "ODbL-1.0", "OFL-1.1", "OLDAP-2.8", "OpenSSL",
  "OSL-3.0", "PHP-3.01", "PostgreSQL", "PSF-2.0", "Python-2.0",
  "Python-2.0.1", "QPL-1.0", "Ruby", "SISSL", "Sleepycat", "SSPL-1.0",
  "Unicode-3.0", "Unicode-DFS-2015", "Unicode-DFS-2016", "Unlicense",
  "UPL-1.0", "Vim", "W3C", "WTFPL", "X11", "Xnet", "Zlib", "ZPL-2.0", "ZPL-2.1",
];

/** SPDX license exception identifiers recognised by name. */
export const KNOWN_SPDX_EXCEPTIONS: readonly string[] = [
  "Autoconf-exception-2.0", "Autoconf-exception-3.0", "Bison-exception-2.2",
  "Classpath-exception-2.0", "GCC-exception-2.0", "GCC-exception-3.1",
  "LLVM-exception", "OpenJDK-assembly-exception-1.0", "openvpn-openssl-exception",
  "Qt-GPL-exception-1.0", "Qt-LGPL-exception-1.1", "Swift-exception",
  "u-boot-exception-2.0", "WxWindows-exception-3.1",
];

const KNOWN_ID_BY_LOWER = new Map(KNOWN_SPDX_IDS.map((id) => [id.toLowerCase(), id] as const));
const KNOWN_EXCEPTION_BY_LOWER = new Map(
  KNOWN_SPDX_EXCEPTIONS.map((id) => [id.toLowerCase(), id] as const),
);

/** True when `id` is in the built-in SPDX list (canonical spelling). */
export function isKnownSpdxId(id: string): boolean {
  return KNOWN_ID_BY_LOWER.get(id.toLowerCase()) === id;
}

/** Deprecated SPDX identifiers and their current form (`+` gives `-or-later`). */
const DEPRECATED_IDS: Record<string, string> = {
  "gpl-1.0": "GPL-1.0",
  "gpl-2.0": "GPL-2.0",
  "gpl-3.0": "GPL-3.0",
  "lgpl-2.0": "LGPL-2.0",
  "lgpl-2.1": "LGPL-2.1",
  "lgpl-3.0": "LGPL-3.0",
  "agpl-1.0": "AGPL-1.0",
  "agpl-3.0": "AGPL-3.0",
  "gfdl-1.3": "GFDL-1.3",
};

/**
 * Free-text spellings seen in package metadata, mapped to an SPDX
 * expression. Keys are lower case with whitespace collapsed. Ambiguous names
 * ("BSD", "GPL", "Apache Software License") are deliberately absent: they
 * stay unparsed rather than be guessed.
 */
const LICENSE_ALIASES: Record<string, string> = {
  "apache 2": "Apache-2.0",
  "apache 2.0": "Apache-2.0",
  "apache-2": "Apache-2.0",
  "apache2": "Apache-2.0",
  "apache v2": "Apache-2.0",
  "apache license 2.0": "Apache-2.0",
  "apache license v2.0": "Apache-2.0",
  "apache license, version 2.0": "Apache-2.0",
  "apache license version 2.0": "Apache-2.0",
  "apache software license 2.0": "Apache-2.0",
  "asl 2.0": "Apache-2.0",
  "mit license": "MIT",
  "the mit license": "MIT",
  "mit licence": "MIT",
  "expat": "MIT",
  "isc license": "ISC",
  "isc license (iscl)": "ISC",
  "bsd-2": "BSD-2-Clause",
  "bsd 2-clause": "BSD-2-Clause",
  "bsd 2 clause": "BSD-2-Clause",
  "bsd-2-clause license": "BSD-2-Clause",
  "simplified bsd": "BSD-2-Clause",
  "freebsd": "BSD-2-Clause",
  "bsd-3": "BSD-3-Clause",
  "bsd 3-clause": "BSD-3-Clause",
  "bsd 3 clause": "BSD-3-Clause",
  "bsd-3-clause license": "BSD-3-Clause",
  "new bsd": "BSD-3-Clause",
  "new bsd license": "BSD-3-Clause",
  "modified bsd": "BSD-3-Clause",
  "revised bsd": "BSD-3-Clause",
  "gplv2": "GPL-2.0-only",
  "gpl v2": "GPL-2.0-only",
  "gpl 2": "GPL-2.0-only",
  "gplv2+": "GPL-2.0-or-later",
  "gplv3": "GPL-3.0-only",
  "gpl v3": "GPL-3.0-only",
  "gpl 3": "GPL-3.0-only",
  "gplv3+": "GPL-3.0-or-later",
  "gnu general public license v2 (gplv2)": "GPL-2.0-only",
  "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later",
  "gnu general public license v3 (gplv3)": "GPL-3.0-only",
  "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
  "lgplv2.1": "LGPL-2.1-only",
  "lgplv2.1+": "LGPL-2.1-or-later",
  "lgplv3": "LGPL-3.0-only",
  "lgplv3+": "LGPL-3.0-or-later",
  "gnu lesser general public license v2 (lgplv2)": "LGPL-2.0-only",
  "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.0-or-later",
  "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0-only",
  "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
  "agplv3": "AGPL-3.0-only",
  "agplv3+": "AGPL-3.0-or-later",
  "gnu affero general public license v3": "AGPL-3.0-only",
  "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
  "mpl 2.0": "MPL-2.0",
  "mpl-2": "MPL-2.0",
  "mpl2": "MPL-2.0",
  "mozilla public license 2.0": "MPL-2.0",
  "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
  "epl 1.0": "EPL-1.0",
  "epl 2.0": "EPL-2.0",
  "eclipse public license 2.0": "EPL-2.0",
  "eclipse public license - v 2.0": "EPL-2.0",
  "eclipse public license 1.0": "EPL-1.0",
  "eclipse public license - v 1.0": "EPL-1.0",
  "cc0": "CC0-1.0",
  "cc0 1.0": "CC0-1.0",
  "cc0 1.0 universal": "CC0-1.0",
  "the unlicense": "Unlicense",
  "the unlicense (unlicense)": "Unlicense",
  "zlib license": "Zlib",
  "zlib/libpng license": "Zlib",
  "boost software license 1.0": "BSL-1.0",
  "boost software license 1.0 (bsl-1.0)": "BSL-1.0",
  "psf": "PSF-2.0",
  "psf license": "PSF-2.0",
  "psf-2": "PSF-2.0",
  "python software foundation license": "PSF-2.0",
  "universal permissive license (upl)": "UPL-1.0",
  "wtfpl license": "WTFPL",
  "blue oak model license 1.0.0": "BlueOak-1.0.0",
};

/** Map a trove classifier (`License :: OSI Approved :: MIT License`) to its last part. */
export function classifierLicense(classifier: string): string | undefined {
  const parts = classifier.split("::").map((part) => part.trim());
  if (parts[0] !== "License" || parts.length < 2) return undefined;
  const last = parts[parts.length - 1] as string;
  if (last === "OSI Approved") return undefined;
  return last;
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

type LicenseNode =
  | { type: "id"; id: string; exception?: string }
  | { type: "and" | "or"; left: LicenseNode; right: LicenseNode };

class LicenseParseError extends Error {}

const TOKEN = /\s*(\(|\)|[A-Za-z0-9][A-Za-z0-9.+:-]*)/y;
const ID_SHAPE = /^(?:DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$|^[A-Za-z0-9][A-Za-z0-9.-]*\+?$/;

function tokenize(text: string): string[] {
  const tokens: string[] = [];
  TOKEN.lastIndex = 0;
  let index = 0;
  while (index < text.length) {
    if (/\s/.test(text.charAt(index))) {
      index += 1;
      continue;
    }
    TOKEN.lastIndex = index;
    const match = TOKEN.exec(text);
    if (!match || match.index !== index) throw new LicenseParseError("unexpected character");
    tokens.push(match[1] as string);
    index = TOKEN.lastIndex;
  }
  return tokens;
}

function canonicalId(token: string, unknownIds: string[]): string {
  if (!ID_SHAPE.test(token)) throw new LicenseParseError(`not a license identifier: ${token}`);
  if (/^(?:DocumentRef-[^:]+:)?LicenseRef-/i.test(token)) return token;
  const plus = token.endsWith("+");
  const bare = plus ? token.slice(0, -1) : token;
  const lower = bare.toLowerCase();
  const deprecated = DEPRECATED_IDS[lower];
  if (deprecated) return `${deprecated}-${plus ? "or-later" : "only"}`;
  const known = KNOWN_ID_BY_LOWER.get(lower);
  if (known) return plus ? `${known}+` : known;
  unknownIds.push(token);
  return token;
}

function parseExpressionTokens(tokens: string[], unknownIds: string[]): LicenseNode {
  let position = 0;
  const peek = (): string | undefined => tokens[position];
  const isOp = (token: string | undefined, op: string): boolean =>
    token !== undefined && token.toUpperCase() === op;
  const parseOr = (depth: number): LicenseNode => {
    let left = parseAnd(depth);
    while (isOp(peek(), "OR")) {
      position += 1;
      left = { type: "or", left, right: parseAnd(depth) };
    }
    return left;
  };
  const parseAnd = (depth: number): LicenseNode => {
    let left = parseWith(depth);
    while (isOp(peek(), "AND")) {
      position += 1;
      left = { type: "and", left, right: parseWith(depth) };
    }
    return left;
  };
  const parseWith = (depth: number): LicenseNode => {
    const primary = parsePrimary(depth);
    if (!isOp(peek(), "WITH")) return primary;
    position += 1;
    if (primary.type !== "id" || primary.exception) {
      throw new LicenseParseError("WITH must follow a license identifier");
    }
    const exception = peek();
    if (exception === undefined || exception === "(" || exception === ")" || !ID_SHAPE.test(exception)) {
      throw new LicenseParseError("WITH needs an exception identifier");
    }
    position += 1;
    return {
      ...primary,
      exception: KNOWN_EXCEPTION_BY_LOWER.get(exception.toLowerCase()) ?? exception,
    };
  };
  const parsePrimary = (depth: number): LicenseNode => {
    if (depth > 32) throw new LicenseParseError("too deeply nested");
    const token = peek();
    if (token === undefined) throw new LicenseParseError("unexpected end");
    if (token === "(") {
      position += 1;
      const inner = parseOr(depth + 1);
      if (peek() !== ")") throw new LicenseParseError("missing )");
      position += 1;
      return inner;
    }
    if (token === ")" || isOp(token, "AND") || isOp(token, "OR") || isOp(token, "WITH")) {
      throw new LicenseParseError(`unexpected ${token}`);
    }
    position += 1;
    return { type: "id", id: canonicalId(token, unknownIds) };
  };
  const tree = parseOr(0);
  if (position !== tokens.length) throw new LicenseParseError("trailing tokens");
  return tree;
}

function printNode(node: LicenseNode, parent?: "and" | "or"): string {
  if (node.type === "id") return node.exception ? `${node.id} WITH ${node.exception}` : node.id;
  const text = `${printNode(node.left, node.type)} ${node.type.toUpperCase()} ${printNode(node.right, node.type)}`;
  // AND binds tighter than OR: an OR inside an AND needs parentheses.
  return parent === "and" && node.type === "or" ? `(${text})` : text;
}

function leavesOf(node: LicenseNode, out: Array<{ id: string; exception?: string }> = []): Array<{ id: string; exception?: string }> {
  if (node.type === "id") out.push({ id: node.id, ...(node.exception ? { exception: node.exception } : {}) });
  else {
    leavesOf(node.left, out);
    leavesOf(node.right, out);
  }
  return out;
}

const parsedCache = new Map<string, { node: LicenseNode | undefined; normalized: NormalizedLicense }>();

/**
 * Control, bidirectional-override and zero-width characters: never written
 * to any output (they can make text read differently from what it is).
 */
export const INVISIBLE_CHARACTERS =
  // eslint-disable-next-line no-control-regex
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]+/g;

/** `value` without invisible and bidi characters (each run becomes one space). */
export function stripInvisible(value: string): string {
  return value.replace(INVISIBLE_CHARACTERS, " ");
}

function cleanLicenseText(value: string): string {
  // eslint-disable-next-line no-control-regex
  const single = redactText(value).replace(INVISIBLE_CHARACTERS, " ").replace(/\s+/g, " ").trim();
  return single.length > MAX_LICENSE_TEXT ? `${single.slice(0, MAX_LICENSE_TEXT)}…` : single;
}

function analyze(value: string): { node: LicenseNode | undefined; normalized: NormalizedLicense } {
  const cached = parsedCache.get(value);
  if (cached) return cached;
  const raw = cleanLicenseText(value);
  let node: LicenseNode | undefined;
  const unknownIds: string[] = [];
  const truncated = raw.endsWith("…") && raw.length > MAX_LICENSE_TEXT;
  if (raw && !truncated) {
    const alias = LICENSE_ALIASES[raw.toLowerCase()];
    try {
      node = parseExpressionTokens(tokenize(alias ?? raw), unknownIds);
    } catch {
      node = undefined;
    }
  }
  const normalized: NormalizedLicense = node
    ? {
        raw,
        expression: printNode(node),
        parsed: true,
        ids: [...new Set(leavesOf(node).map((leaf) => leaf.id))],
        unknownIds: [...new Set(unknownIds)],
      }
    : { raw, expression: raw, parsed: false, ids: [], unknownIds: [] };
  const result = { node, normalized };
  if (value.length <= 1024) {
    if (parsedCache.size > 10_000) parsedCache.clear();
    parsedCache.set(value, result);
  }
  return result;
}

/**
 * Normalise a license string to an SPDX expression: free-text aliases
 * (`Apache 2.0` -> `Apache-2.0`), deprecated identifiers (`GPL-2.0+` ->
 * `GPL-2.0-or-later`), canonical letter case and operators. Text that is not
 * an expression is kept as it is (one line, redacted, truncated) and marked
 * `parsed: false`.
 */
export function normalizeLicense(value: string): NormalizedLicense {
  return analyze(value).normalized;
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

export type LicenseDecision = "allow" | "review" | "deny";
const DECISION_RANK: Record<LicenseDecision, number> = { allow: 0, review: 1, deny: 2 };
const SCOPES: readonly DependencyScope[] = ["runtime", "optional", "dev", "unknown"];

export const LICENSE_POLICY_FILE = ".code-audit-license.yml";
/** Largest policy file read. */
export const MAX_LICENSE_POLICY_BYTES = 256 * 1024;

export interface LicensePolicyOrigin {
  /** `cli`: named with `--license-policy`; `repository`: the audited repository's own file. */
  origin: "cli" | "repository";
  /** Path as given (CLI) or relative to the root (repository). */
  file: string;
  sha256: string;
}

export interface LicensePolicy {
  allow: string[];
  deny: string[];
  review: string[];
  /** Packages without a license, or whose license text is not an SPDX expression. */
  unknown: LicenseDecision;
  /** Licenses in none of the lists. */
  unlisted: LicenseDecision;
  /** The strongest decision per dependency scope (dev dependencies: review). */
  scopes: Record<DependencyScope, LicenseDecision>;
  source?: LicensePolicyOrigin;
}

const DecisionSchema = z.enum(["allow", "review", "deny"]);
const EntryList = z.array(z.string().min(1).max(200)).max(2000);
const PolicyFileSchema = z
  .object({
    allow: EntryList.optional(),
    deny: EntryList.optional(),
    review: EntryList.optional(),
    unknown: DecisionSchema.optional(),
    unlisted: DecisionSchema.optional(),
    scopes: z
      .object({
        runtime: DecisionSchema.optional(),
        optional: DecisionSchema.optional(),
        dev: DecisionSchema.optional(),
        unknown: DecisionSchema.optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export class LicensePolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LicensePolicyError";
  }
}

/**
 * Parse a license policy document (YAML or JSON).
 *
 * ```yaml
 * allow: [MIT, Apache-2.0, BSD-*]
 * deny: [GPL-*, AGPL-*]
 * review: [LGPL-2.1-only]
 * unknown: review        # no license / not an SPDX expression (default review)
 * unlisted: review       # in no list (default: review when allow is set, else allow)
 * scopes:                # strongest decision per scope
 *   dev: review          # default review: a denied dev dependency is only reviewed
 * ```
 */
export function parseLicensePolicy(text: string, label = "license policy"): LicensePolicy {
  let document: unknown;
  try {
    document = parseYaml(text, { maxAliasCount: 0 });
  } catch (error) {
    throw new LicensePolicyError(
      `${label}: not valid YAML (${error instanceof Error ? error.message.split("\n")[0] : String(error)})`,
    );
  }
  if (document === null || document === undefined) document = {};
  const parsed = PolicyFileSchema.safeParse(document);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new LicensePolicyError(
      `${label}: ${issue ? `${issue.path.join(".") || "(top level)"}: ${issue.message}` : "invalid"}`,
    );
  }
  const value = parsed.data;
  const allow = value.allow ?? [];
  return {
    allow,
    deny: value.deny ?? [],
    review: value.review ?? [],
    unknown: value.unknown ?? "review",
    unlisted: value.unlisted ?? (allow.length > 0 ? "review" : "allow"),
    scopes: {
      runtime: value.scopes?.runtime ?? "deny",
      optional: value.scopes?.optional ?? "deny",
      dev: value.scopes?.dev ?? "review",
      unknown: value.scopes?.unknown ?? "deny",
    },
  };
}

/** SHA-256 of a policy file's bytes (recorded in run.json). */
export function policyDigest(bytes: Buffer | string): string {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

interface CompiledEntry {
  /** Lower-case prefix of a `PREFIX*` entry. */
  prefix?: string;
  /** Lower-case canonical leaf (`id` or `id WITH exception`). */
  leaf?: string;
  /** Lower-case text compared with an unparsed license or a whole expression. */
  text: string;
}

function compileEntry(entry: string): CompiledEntry {
  const trimmed = entry.trim();
  if (trimmed.endsWith("*") && !trimmed.slice(0, -1).includes("*")) {
    return { prefix: trimmed.slice(0, -1).toLowerCase(), text: trimmed.toLowerCase() };
  }
  const { node, normalized } = analyze(trimmed);
  const leaf =
    node && node.type === "id"
      ? (node.exception ? `${node.id} WITH ${node.exception}` : node.id).toLowerCase()
      : undefined;
  return {
    ...(leaf ? { leaf } : {}),
    text: (normalized.parsed ? normalized.expression : normalized.raw).toLowerCase(),
  };
}

interface CompiledPolicy {
  policy: LicensePolicy;
  lists: Array<{ decision: LicenseDecision; entries: CompiledEntry[] }>;
}

function compilePolicy(policy: LicensePolicy): CompiledPolicy {
  // Checked strongest first: an identifier in deny and allow is denied.
  return {
    policy,
    lists: [
      { decision: "deny", entries: policy.deny.map(compileEntry) },
      { decision: "review", entries: policy.review.map(compileEntry) },
      { decision: "allow", entries: policy.allow.map(compileEntry) },
    ],
  };
}

function matchText(compiled: CompiledPolicy, text: string): { decision: LicenseDecision; entry: string } | undefined {
  const lower = text.toLowerCase();
  for (const list of compiled.lists) {
    const index = list.entries.findIndex((entry) => entry.text === lower);
    if (index >= 0) return { decision: list.decision, entry: compiled.policy[list.decision][index] as string };
  }
  return undefined;
}

type LeafMatch = { decision: LicenseDecision; entry?: string; unrecognized?: boolean };

/** `GPL-3.0-or-later` -> base `gpl-3.0`, form `orlater`; `Apache-2.0+` likewise. */
function idForm(id: string): { base: string; form: "plain" | "only" | "orlater" } {
  const lower = id.toLowerCase();
  if (lower.endsWith("+")) return { base: lower.slice(0, -1).replace(/-only$/, ""), form: "orlater" };
  if (lower.endsWith("-or-later")) return { base: lower.slice(0, -"-or-later".length), form: "orlater" };
  if (lower.endsWith("-only")) return { base: lower.slice(0, -"-only".length), form: "only" };
  return { base: lower, form: "plain" };
}

/**
 * The policy entry for one license identifier:
 *
 * 1. an exact entry;
 * 2. an entry for another form of the same license: a deny or review entry
 *    for `X`, `X-only`, `X-or-later` or `X+` covers every form of X; an
 *    allow entry for `X` / `X-only` also allows `X+` / `X-or-later` (the
 *    licensee may choose version X), an allow entry for `X-or-later` only
 *    the or-later forms;
 * 3. a `PREFIX*` entry.
 */
function matchId(compiled: CompiledPolicy, id: string): LeafMatch | undefined {
  const candidate = id.toLowerCase();
  const pick = (list: CompiledPolicy["lists"][number], index: number): LeafMatch => ({
    decision: list.decision,
    entry: compiled.policy[list.decision][index] as string,
  });
  for (const list of compiled.lists) {
    const index = list.entries.findIndex((entry) => entry.prefix === undefined && entry.leaf === candidate);
    if (index >= 0) return pick(list, index);
  }
  const form = idForm(id);
  for (const list of compiled.lists) {
    const index = list.entries.findIndex((entry) => {
      if (entry.prefix !== undefined || entry.leaf === undefined || entry.leaf.includes(" with ")) return false;
      const entryForm = idForm(entry.leaf);
      if (entryForm.base !== form.base) return false;
      if (list.decision !== "allow") return true;
      return entryForm.form === "orlater" ? form.form === "orlater" : true;
    });
    if (index >= 0) return pick(list, index);
  }
  for (const list of compiled.lists) {
    const index = list.entries.findIndex((entry) => entry.prefix !== undefined && candidate.startsWith(entry.prefix));
    if (index >= 0) return pick(list, index);
  }
  return undefined;
}

function worse(a: LeafMatch, b: LeafMatch): LeafMatch {
  return DECISION_RANK[b.decision] > DECISION_RANK[a.decision] ? b : a;
}

function matchLeaf(compiled: CompiledPolicy, leaf: { id: string; exception?: string }): LeafMatch {
  // `id WITH exception` named as a whole decides first.
  if (leaf.exception) {
    const whole = `${leaf.id} WITH ${leaf.exception}`.toLowerCase();
    for (const list of compiled.lists) {
      const index = list.entries.findIndex((entry) => entry.prefix === undefined && entry.leaf === whole);
      if (index >= 0) return { decision: list.decision, entry: compiled.policy[list.decision][index] as string };
    }
  }
  // An identifier outside the built-in SPDX list that no entry names
  // ("BSD", "Proprietary", any LicenseRef-, a rare SPDX id) is an unknown
  // license.
  const known = KNOWN_ID_BY_LOWER.has(leaf.id.replace(/\+$/, "").toLowerCase());
  const idMatch: LeafMatch =
    matchId(compiled, leaf.id) ??
    (known ? { decision: compiled.policy.unlisted } : { decision: compiled.policy.unknown, unrecognized: true });
  if (!leaf.exception) return idMatch;
  // An exception named on its own: allowed -> the license decides; denied
  // or to review -> at least that. An exception outside the built-in list
  // that no entry names is decided by `unknown` as well.
  const exception = leaf.exception.toLowerCase();
  for (const list of compiled.lists) {
    const index = list.entries.findIndex((entry) => entry.prefix === undefined && entry.leaf === exception);
    if (index < 0) continue;
    if (list.decision === "allow") return idMatch;
    return worse(idMatch, { decision: list.decision, entry: compiled.policy[list.decision][index] as string });
  }
  if (!KNOWN_EXCEPTION_BY_LOWER.has(exception)) {
    return worse(idMatch, { decision: compiled.policy.unknown, unrecognized: true });
  }
  return idMatch;
}

function evaluateNode(
  compiled: CompiledPolicy,
  node: LicenseNode,
): { decision: LicenseDecision; entries: string[]; unrecognized?: boolean } {
  if (node.type === "id") {
    const match = matchLeaf(compiled, node);
    return {
      decision: match.decision,
      entries: match.entry ? [match.entry] : [],
      ...(match.unrecognized ? { unrecognized: true } : {}),
    };
  }
  const left = evaluateNode(compiled, node.left);
  const right = evaluateNode(compiled, node.right);
  // OR: the licensee may choose the better one; AND: both apply.
  const pickLeft =
    node.type === "or"
      ? DECISION_RANK[left.decision] <= DECISION_RANK[right.decision]
      : DECISION_RANK[left.decision] >= DECISION_RANK[right.decision];
  return pickLeft ? left : right;
}

/**
 * Why a package got its decision: a policy entry matched (`listed`), the
 * license is in no list (`unlisted`), there is no license (`unknown`), the
 * text is not an SPDX expression (`unparsed`), or an identifier is not a
 * known SPDX license and no entry names it (`unrecognized`).
 */
export type LicenseReason = "listed" | "unlisted" | "unknown" | "unparsed" | "unrecognized";

export interface LicenseEvaluation {
  decision: LicenseDecision;
  /** Decision before the scope cap. */
  policyDecision: LicenseDecision;
  reason: LicenseReason;
  license?: NormalizedLicense;
  source?: LicenseSource;
  /** Policy entries that decided it. */
  matched: string[];
  /** The scope cap lowered the decision. */
  capped: boolean;
}

/** One license statement of a package with its source. */
export interface PackageLicense {
  license: NormalizedLicense;
  source: LicenseSource;
  file?: string;
}

function evaluateOne(
  compiled: CompiledPolicy,
  item: PackageLicense | undefined,
): Omit<LicenseEvaluation, "capped" | "decision"> {
  if (!item) {
    return { policyDecision: compiled.policy.unknown, reason: "unknown", matched: [] };
  }
  const { node } = analyze(item.license.raw);
  // A whole-text entry (an unparsed name such as `UNLICENSED`, or an exact
  // expression) decides first.
  const whole = matchText(compiled, item.license.parsed ? item.license.expression : item.license.raw);
  if (whole) {
    return {
      policyDecision: whole.decision,
      reason: "listed",
      license: item.license,
      source: item.source,
      matched: [whole.entry],
    };
  }
  if (!node || !item.license.parsed) {
    return {
      policyDecision: compiled.policy.unknown,
      reason: "unparsed",
      license: item.license,
      source: item.source,
      matched: [],
    };
  }
  const result = evaluateNode(compiled, node);
  return {
    policyDecision: result.decision,
    reason: result.unrecognized ? "unrecognized" : result.entries.length > 0 ? "listed" : "unlisted",
    license: item.license,
    source: item.source,
    matched: result.entries,
  };
}

/**
 * Decide the licenses of one package. With several statements (from several
 * sources) the strictest decision is taken. The scope cap then applies: a
 * dev dependency is at most `review` by default.
 */
export function evaluatePackageLicenses(
  policy: LicensePolicy,
  licenses: readonly PackageLicense[],
  scope: DependencyScope | undefined,
  compiled: CompiledPolicy = compilePolicy(policy),
): LicenseEvaluation {
  const distinct = new Map<string, PackageLicense>();
  for (const item of licenses) {
    const key = item.license.parsed ? item.license.expression : item.license.raw;
    if (!distinct.has(key)) distinct.set(key, item);
  }
  const items = distinct.size > 0 ? [...distinct.values()] : [undefined];
  let worst: Omit<LicenseEvaluation, "capped" | "decision"> | undefined;
  for (const item of items) {
    const result = evaluateOne(compiled, item);
    if (!worst || DECISION_RANK[result.policyDecision] > DECISION_RANK[worst.policyDecision]) worst = result;
  }
  const chosen = worst as Omit<LicenseEvaluation, "capped" | "decision">;
  const cap = policy.scopes[scope ?? "unknown"];
  const decision =
    DECISION_RANK[chosen.policyDecision] > DECISION_RANK[cap] ? cap : chosen.policyDecision;
  return { ...chosen, decision, capped: decision !== chosen.policyDecision };
}

// ---------------------------------------------------------------------------
// License index: statements by package
// ---------------------------------------------------------------------------

function indexKey(ecosystem: string, name: string, version: string | undefined): string {
  return `${ecosystem}\u0000${normalizePackageName(name, ecosystem)}\u0000${version ?? "*"}`;
}

/** License statements looked up by package; built once per scan. */
export class LicenseIndex {
  private readonly byKey = new Map<string, PackageLicense[]>();
  private size = 0;

  constructor(inputs: Iterable<LicenseInput> = []) {
    for (const input of inputs) this.add(input);
  }

  add(input: LicenseInput): void {
    if (typeof input.license !== "string" || !input.license.trim()) return;
    if (typeof input.name !== "string" || !input.name) return;
    const key = indexKey(input.ecosystem, input.name, input.version);
    const list = this.byKey.get(key) ?? [];
    const license = normalizeLicense(input.license);
    const id = license.parsed ? license.expression : license.raw;
    if (list.some((item) => item.source === input.source && (item.license.parsed ? item.license.expression : item.license.raw) === id)) {
      return;
    }
    // A handful of statements per package is plenty; a hostile source cannot grow this.
    if (list.length >= 8) return;
    list.push({ license, source: input.source, ...(input.file ? { file: input.file } : {}) });
    this.byKey.set(key, list);
    this.size += 1;
  }

  /** Every statement about this package and version (exact and version-less). */
  get(pkg: { ecosystem: string; name: string; version: string }): PackageLicense[] {
    return [
      ...(this.byKey.get(indexKey(pkg.ecosystem, pkg.name, pkg.version)) ?? []),
      ...(this.byKey.get(indexKey(pkg.ecosystem, pkg.name, undefined)) ?? []),
    ];
  }

  get statements(): number {
    return this.size;
  }
}

/** License statements that the lockfiles themselves carry (package-lock.json `license`). */
export function lockfileLicenseInputs(packages: readonly ScaPackage[]): LicenseInput[] {
  const inputs: LicenseInput[] = [];
  for (const pkg of packages) {
    if (typeof pkg.license !== "string" || !pkg.license) continue;
    inputs.push({
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      version: pkg.version,
      license: pkg.license,
      source: "lockfile",
      file: pkg.file,
    });
  }
  return inputs;
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

export const LICENSE_ENGINE = "license";
export const LICENSE_RULE_DENIED = "license-denied";
export const LICENSE_RULE_REVIEW = "license-review";
export const LICENSE_RULE_UNKNOWN = "license-unknown";
export const LICENSE_RULES = [LICENSE_RULE_DENIED, LICENSE_RULE_REVIEW, LICENSE_RULE_UNKNOWN] as const;
/** Most license findings one scan reports; the rest are counted in a warning. */
export const MAX_LICENSE_FINDINGS = 5000;

/** True for a finding of the license policy (category `license`). */
export function isLicenseFinding(finding: { category: string }): boolean {
  return finding.category === "license";
}

const SEVERITY_OF: Record<Exclude<LicenseDecision, "allow">, Severity> = {
  deny: "high",
  review: "medium",
};

function licenseLabel(evaluation: LicenseEvaluation): string {
  if (!evaluation.license) return "no license information";
  const text = evaluation.license.parsed ? evaluation.license.expression : evaluation.license.raw;
  return `${text}${evaluation.license.parsed ? "" : " (unparsed)"}`;
}

export interface LicenseFindingsResult {
  findings: Finding[];
  warnings: string[];
  counts: { denied: number; review: number; unknown: number; allowed: number; notReported: number };
}

/**
 * Apply the policy to every dependency occurrence (one per lockfile, as for
 * advisories) and build the `license-*` findings.
 */
export function licenseFindings(
  packages: readonly ScaPackage[],
  index: LicenseIndex,
  policy: LicensePolicy,
): LicenseFindingsResult {
  const compiled = compilePolicy(policy);
  const findings: Finding[] = [];
  const counts = { denied: 0, review: 0, unknown: 0, allowed: 0, notReported: 0 };
  for (const raw of packages) {
    const evaluation = evaluatePackageLicenses(policy, index.get(raw), raw.scope, compiled);
    // Names and versions come from the audited repository: no invisible or
    // bidi characters in any output.
    const pkg = { ...raw, name: stripInvisible(raw.name), version: stripInvisible(raw.version) };
    if (evaluation.decision === "allow") {
      counts.allowed += 1;
      continue;
    }
    const unknown =
      evaluation.reason === "unknown" || evaluation.reason === "unparsed" || evaluation.reason === "unrecognized";
    const ruleId = unknown
      ? LICENSE_RULE_UNKNOWN
      : evaluation.decision === "deny"
        ? LICENSE_RULE_DENIED
        : LICENSE_RULE_REVIEW;
    if (ruleId === LICENSE_RULE_UNKNOWN) counts.unknown += 1;
    else if (ruleId === LICENSE_RULE_DENIED) counts.denied += 1;
    else counts.review += 1;
    if (findings.length >= MAX_LICENSE_FINDINGS) {
      counts.notReported += 1;
      continue;
    }
    const label = licenseLabel(evaluation);
    const scopeText = pkg.scope && pkg.scope !== "unknown" ? `${pkg.scope} dependency` : "dependency";
    const why =
      evaluation.reason === "unknown"
        ? "no license information was found"
        : evaluation.reason === "unparsed"
          ? "the license is not an SPDX expression"
          : evaluation.reason === "unrecognized"
            ? "the license is not a known SPDX identifier and the policy does not name it"
          : evaluation.reason === "unlisted"
            ? "the license is in none of the policy lists"
            : `the policy ${evaluation.policyDecision === "deny" ? "denies" : evaluation.policyDecision === "review" ? "asks to review" : "allows"} ${evaluation.matched.join(", ")}`;
    const capped = evaluation.capped
      ? ` (${evaluation.policyDecision} by policy; at most ${evaluation.decision} for a ${pkg.scope ?? "unknown"}-scope dependency)`
      : "";
    const title =
      ruleId === LICENSE_RULE_DENIED
        ? `Dependency license denied by policy: ${pkg.name}`
        : ruleId === LICENSE_RULE_REVIEW
          ? `Dependency license needs review: ${pkg.name}`
          : `Dependency license unknown: ${pkg.name}`;
    findings.push(
      createFinding({
        ruleId,
        title,
        category: "license",
        severity: SEVERITY_OF[evaluation.decision],
        confidence: "high",
        file: pkg.file,
        startLine: Math.max(1, pkg.line),
        evidence: `${pkg.name}@${pkg.version}: ${label}`,
        message: `${pkg.name}@${pkg.version} (${pkg.ecosystem} ${scopeText}): ${why}${capped}.${evaluation.source ? ` License source: ${evaluation.source}.` : ""}`,
        remediation: unknown
          ? "Find the package's license (its repository or registry page), then record it in the policy or choose another package; --license-from-installed reads the metadata of installed dependencies."
          : ruleId === LICENSE_RULE_DENIED
            ? "Replace the dependency with one under an allowed license, or obtain approval and record an exception in the license policy."
            : "Have the license reviewed against how the dependency is used and distributed; record the outcome in the license policy.",
        package: pkg.name,
        ecosystem: pkg.ecosystem,
        installedVersion: pkg.version,
        dependencyPath: describeDependencyPath(pkg),
        ...(pkg.scope ? { dependencyScope: pkg.scope } : {}),
        provenance: { engine: LICENSE_ENGINE, rule: ruleId },
      }),
    );
  }
  const warnings: string[] = [];
  if (counts.notReported > 0) {
    warnings.push(
      `license policy: ${counts.notReported} further license finding(s) beyond ${MAX_LICENSE_FINDINGS} were not reported`,
    );
  }
  return { findings, warnings, counts };
}

/** Scopes in report order. */
export const LICENSE_SCOPES = SCOPES;
