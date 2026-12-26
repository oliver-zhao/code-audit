/**
 * How big an upgrade is: patch, minor or major, from the installed version of
 * a dependency to a suggested one.
 *
 * The answer is "unknown" whenever the two versions cannot be read with the
 * rules of the ecosystem, or when their numbers do not say (the same numbers
 * with another pre-release tag or qualifier, a target that is not higher).
 * Nothing is guessed: a wrong "patch" would be taken as "safe to apply".
 *
 * Versions come from files of the audited repository and from advisory data,
 * so they are untrusted text: anything longer than `MAX_UPGRADE_VERSION_LENGTH` is
 * unknown, and the parsers split on single characters and test each piece
 * with a pattern that cannot backtrack.
 */

export type UpgradeKind = "patch" | "minor" | "major" | "unknown";

export interface UpgradeSize {
  kind: UpgradeKind;
  /**
   * True for a major upgrade, and for what the caret convention treats like
   * one: a minor change of an installed 0.x version, and a patch change of
   * an installed 0.0.x version. Also true when the installed version is a
   * pre-release (a pre-release promises nothing about the releases after
   * it). False for "unknown": it is not a statement that the upgrade is
   * compatible.
   */
  possiblyBreaking: boolean;
  /** Present when the installed version is a pre-release and the numbers change. */
  fromPrerelease?: true;
}

/** Longer strings are not classified. */
export const MAX_UPGRADE_VERSION_LENGTH = 100;

const UNKNOWN: UpgradeSize = { kind: "unknown", possiblyBreaking: false };

interface Parsed {
  /** Numeric release parts, most significant first. */
  numbers: number[];
  /**
   * What must be equal on both sides for the numbers to be comparable (a
   * PEP 440 epoch, a Maven qualifier); "" when there is nothing of the kind.
   */
  line: string;
  /** The version is a pre-release (SemVer `-tag`, PEP 440 a/b/rc/dev, `-SNAPSHOT`). */
  pre: boolean;
}

/** Digits only, short enough to be an exact number. */
const NUMBER = /^[0-9]{1,15}$/;
const IDENTIFIERS = /^[0-9A-Za-z.-]+$/;
/** A SemVer numeric identifier: no leading zeros. */
const SEMVER_NUMBER = /^(?:0|[1-9][0-9]{0,14})$/;
const SEMVER_IDENTIFIER = /^[0-9A-Za-z-]+$/;
const DIGITS = /^[0-9]+$/;

/** Dot-separated SemVer identifiers: none empty, numeric ones without leading zeros. */
function semverIdentifiers(text: string, numericRule: boolean): boolean {
  for (const identifier of text.split(".")) {
    if (!SEMVER_IDENTIFIER.test(identifier)) return false;
    if (numericRule && DIGITS.test(identifier) && !SEMVER_NUMBER.test(identifier)) return false;
  }
  return true;
}

function numbersOf(parts: string[]): number[] | undefined {
  const numbers: number[] = [];
  for (const part of parts) {
    if (!NUMBER.test(part)) return undefined;
    numbers.push(Number(part));
  }
  return numbers;
}

/** `text` cut at the first `separator`: [before, after], after undefined when absent. */
function cut(text: string, separator: string): [string, string | undefined] {
  const index = text.indexOf(separator);
  return index < 0 ? [text, undefined] : [text.slice(0, index), text.slice(index + 1)];
}

/**
 * Semantic Versioning 2.0: MAJOR.MINOR.PATCH, an optional pre-release and
 * optional build metadata, with an optional leading "v". Anything that is
 * not valid SemVer (a number with a leading zero, an empty identifier) is
 * not read. The pre-release tag is checked and then left out: the size is
 * read from the numbers.
 */
function parseSemver(version: string): Parsed | undefined {
  const [withoutBuild, build] = cut(version.replace(/^[vV]/, ""), "+");
  if (build !== undefined && !semverIdentifiers(build, false)) return undefined;
  const [core, pre] = cut(withoutBuild, "-");
  if (pre !== undefined && !semverIdentifiers(pre, true)) return undefined;
  const parts = core.split(".");
  if (parts.length !== 3 || !parts.every((part) => SEMVER_NUMBER.test(part))) return undefined;
  return { numbers: parts.map(Number), line: "", pre: pre !== undefined };
}

/**
 * The end of a Go pseudo-version: a 14-digit time and a commit prefix (12
 * hex digits as Go writes it; any run of 7 or more is taken as one).
 */
const GO_PSEUDO = /[0-9]{14}-[0-9a-f]{7,}$/i;

/**
 * Go module versions: SemVer with a "v" (OSV writes fixed versions without
 * it), `+incompatible` stripped. A pseudo-version names a commit, not a
 * release, so its numbers say nothing about the size of a change.
 */
function parseGo(version: string): Parsed | undefined {
  const plain = version.endsWith("+incompatible")
    ? version.slice(0, -"+incompatible".length)
    : version;
  const [withoutBuild] = cut(plain, "+");
  const [, pre] = cut(withoutBuild, "-");
  if (pre !== undefined && GO_PSEUDO.test(pre)) return undefined;
  return parseSemver(plain);
}

/** What may follow the release numbers of a PEP 440 version: pre, post, dev. */
const PEP440_SUFFIX =
  /^([-_.]?(?:alpha|beta|preview|pre|rc|a|b|c)[-_.]?[0-9]*)?(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?([-_.]?dev[-_.]?[0-9]*)?$/;
const PEP440_LOCAL = /^[0-9a-z._-]+$/;

/**
 * PEP 440: `[N!]N(.N)*[{a|b|rc}N][.postN][.devN][+local]`. One or two
 * release segments are padded with zeros (`1.2` is `1.2.0`). Versions of
 * different epochs are not comparable by their numbers.
 */
function parsePep440(version: string): Parsed | undefined {
  const lower = version.toLowerCase().replace(/^v/, "");
  const [withoutLocal, local] = cut(lower, "+");
  if (local !== undefined && !PEP440_LOCAL.test(local)) return undefined;
  let rest = withoutLocal;
  let epoch = "0";
  const bang = rest.indexOf("!");
  if (bang >= 0) {
    epoch = rest.slice(0, bang);
    if (!NUMBER.test(epoch)) return undefined;
    epoch = String(Number(epoch));
    rest = rest.slice(bang + 1);
  }
  // The release: digits and single dots, up to the first other character.
  let end = 0;
  while (end < rest.length) {
    const char = rest[end] as string;
    const digit = char >= "0" && char <= "9";
    const next = rest[end + 1];
    const dotBeforeDigit = char === "." && next !== undefined && next >= "0" && next <= "9";
    if (!digit && !dotBeforeDigit) break;
    end += 1;
  }
  const numbers = numbersOf(rest.slice(0, end).split("."));
  const suffix = PEP440_SUFFIX.exec(rest.slice(end));
  if (!numbers || !suffix) return undefined;
  // Pre-releases and dev releases; a post-release is a release.
  return { numbers, line: `epoch ${epoch}`, pre: Boolean(suffix[1] || suffix[2]) };
}

/** Maven qualifiers that mean "the release itself". */
const MAVEN_RELEASE_QUALIFIERS = new Set(["", "final", "release", "ga"]);
const MAVEN_QUALIFIER = /^[0-9A-Za-z._-]+$/;
/** Maven qualifiers of versions before the release. */
const MAVEN_PRE_QUALIFIER = /^(?:snapshot|alpha|beta|milestone|rc|cr|a|b|m)[-.]?[0-9]*(?:-snapshot)?$/;

/**
 * Maven: one to four leading numbers, then an optional qualifier after "-"
 * or ".". `Final`, `RELEASE`, `GA` and no qualifier are the same line; any
 * other qualifier (`jre`, `android`, `SNAPSHOT`, `rc1`) must be the same on
 * both sides for the numbers to be compared.
 */
function parseMaven(version: string): Parsed | undefined {
  const numbers: number[] = [];
  let rest = version;
  for (;;) {
    let end = 0;
    while (end < rest.length && (rest[end] as string) >= "0" && (rest[end] as string) <= "9") end += 1;
    const digits = rest.slice(0, end);
    if (!NUMBER.test(digits)) break;
    const after = rest[end];
    if (after !== undefined && after !== "." && after !== "-") break;
    numbers.push(Number(digits));
    rest = rest.slice(end);
    if (numbers.length === 4 || !rest.startsWith(".")) break;
    // A dot is followed by the next number or by a qualifier (`1.2.3.Final`).
    const next = rest[1];
    if (next === undefined || next < "0" || next > "9") break;
    rest = rest.slice(1);
  }
  if (numbers.length === 0) return undefined;
  let qualifier = "";
  if (rest !== "") {
    if (!rest.startsWith("-") && !rest.startsWith(".")) return undefined;
    qualifier = rest.slice(1).toLowerCase();
    if (!MAVEN_QUALIFIER.test(qualifier)) return undefined;
  }
  return {
    numbers,
    line: MAVEN_RELEASE_QUALIFIERS.has(qualifier) ? "" : `qualifier ${qualifier}`,
    pre: MAVEN_PRE_QUALIFIER.test(qualifier),
  };
}

/**
 * NuGet: one to four numbers, an optional pre-release and build metadata. A
 * change only in the fourth number (the revision) is a patch.
 */
function parseNuGet(version: string): Parsed | undefined {
  const [withoutBuild, build] = cut(version, "+");
  if (build !== undefined && !IDENTIFIERS.test(build)) return undefined;
  const [core, pre] = cut(withoutBuild, "-");
  if (pre !== undefined && !IDENTIFIERS.test(pre)) return undefined;
  const parts = core.split(".");
  if (parts.length > 4) return undefined;
  const numbers = numbersOf(parts);
  return numbers ? { numbers, line: "", pre: pre !== undefined } : undefined;
}

/** RubyGems: dotted numbers only; a letter segment is a pre-release, not classified. */
function parseRubyGems(version: string): Parsed | undefined {
  const parts = version.split(".");
  if (parts.length > 8) return undefined;
  const numbers = numbersOf(parts);
  return numbers ? { numbers, line: "", pre: false } : undefined;
}

const PARSERS: Record<string, (version: string) => Parsed | undefined> = {
  npm: parseSemver,
  "crates.io": parseSemver,
  packagist: parseSemver,
  pub: parseSemver,
  hex: parseSemver,
  go: parseGo,
  pypi: parsePep440,
  maven: parseMaven,
  nuget: parseNuGet,
  rubygems: parseRubyGems,
};

function parse(
  version: unknown,
  parser: (version: string) => Parsed | undefined,
): Parsed | undefined {
  if (typeof version !== "string" || version.length > MAX_UPGRADE_VERSION_LENGTH) return undefined;
  const trimmed = version.trim();
  if (trimmed === "") return undefined;
  return parser(trimmed);
}

/**
 * Classify the upgrade of a dependency from `installed` to `target` in the
 * version scheme of `ecosystem` (an OSV ecosystem name, any letter case).
 *
 * - The first number that differs decides: the first is major, the second
 *   minor, any later one patch. Missing numbers count as zero.
 * - A pre-release tag on either side of a change in the numbers does not
 *   change the kind; an installed pre-release makes it possibly breaking.
 * - Unknown: an ecosystem without a parser (OS packages and so on), a version
 *   that does not parse, a Go pseudo-version, different PEP 440 epochs,
 *   different Maven qualifiers, equal numbers, a target below the installed
 *   version.
 */
export function classifyUpgrade(
  installed: string,
  target: string,
  ecosystem: string | undefined,
): UpgradeSize {
  const parser =
    typeof ecosystem === "string" && Object.hasOwn(PARSERS, ecosystem.toLowerCase())
      ? PARSERS[ecosystem.toLowerCase()]
      : undefined;
  if (!parser) return UNKNOWN;
  const from = parse(installed, parser);
  const to = parse(target, parser);
  if (!from || !to || from.line !== to.line) return UNKNOWN;
  const length = Math.max(from.numbers.length, to.numbers.length, 3);
  for (let index = 0; index < length; index += 1) {
    const a = from.numbers[index] ?? 0;
    const b = to.numbers[index] ?? 0;
    if (a === b) continue;
    if (b < a) return UNKNOWN;
    const pre = from.pre ? { fromPrerelease: true as const } : {};
    if (index === 0) return { kind: "major", possiblyBreaking: true, ...pre };
    const major = from.numbers[0] ?? 0;
    const minor = from.numbers[1] ?? 0;
    if (index === 1) return { kind: "minor", possiblyBreaking: from.pre || major === 0, ...pre };
    return { kind: "patch", possiblyBreaking: from.pre || (major === 0 && minor === 0), ...pre };
  }
  return UNKNOWN;
}
