/**
 * Evidence check of a verdict: does the code a reviewer quotes exist, and
 * does a location it names hold code?
 *
 * Pure text work: the run store decides which files a verdict cites, reads
 * them and refuses or records the result. What this proves is narrow: the
 * quoted text is in a cited file, outside a comment. It does not prove that
 * the code makes anything safe.
 */
import { commentRanges } from "./commentRanges.js";
import { neutralizeMarkers } from "./markers.js";
import { splitLines } from "./redact.js";

/** Characters of code (no white space, no comment) a quote needs to count as evidence. */
export const EVIDENCE_MIN_CODE = 8;
/** Letters, digits or `_` among them: a row of dashes or brackets shows nothing. */
const EVIDENCE_MIN_WORD = 3;
/** Location references of one rationale that are looked up. */
export const MAX_RATIONALE_REFERENCES = 50;
/** `:<number>` of one rationale that are examined, references or not. */
const REFERENCE_MATCHES_MAX = 300;
/** Characters before a `:<line>` searched for a path. */
const REFERENCE_PATH_MAX = 1000;

const SPACE = /\s/;
const INVISIBLE = /[\s\p{Cf}\p{Cc}\u115f\u1160\u2800\u3164\uffa0]/u;
const WORD = /[\p{L}\p{N}_]/u;

/** A text with every run of white space collapsed to one space, and where each character came from. */
interface FlatText {
  text: string;
  /** Zero-based line of every character of `text`. */
  lines: Int32Array;
  /** 1 for a character inside a comment. */
  comment: Uint8Array;
}

/** 1 for every column of a line that is inside a comment. */
function commentColumns(length: number, ranges: ReadonlyArray<[number, number]> | undefined): Uint8Array | undefined {
  if (!ranges) return undefined;
  const columns = new Uint8Array(length);
  for (const [start, end] of ranges) columns.fill(1, start, end);
  return columns;
}

function flatten(lines: readonly string[], language: string): FlatText {
  const ranges = commentRanges(lines, language, true);
  let size = lines.length;
  for (const line of lines) size += line.length;
  const lineOf = new Int32Array(size);
  const comment = new Uint8Array(size);
  const parts: string[] = [];
  let length = 0;
  let pendingSpace = false;
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] as string;
    const inLine = commentColumns(line.length, ranges.get(index));
    let out = "";
    for (let column = 0; column < line.length; column += 1) {
      const char = line[column] as string;
      if (SPACE.test(char)) {
        pendingSpace = true;
        continue;
      }
      if (pendingSpace && length > 0) {
        out += " ";
        lineOf[length] = index;
        length += 1;
      }
      pendingSpace = false;
      out += char;
      lineOf[length] = index;
      if (inLine?.[column] === 1) comment[length] = 1;
      length += 1;
    }
    pendingSpace = true;
    parts.push(out);
  }
  return { text: parts.join(""), lines: lineOf, comment };
}

/** Whether a line holds something other than white space, and whether that is code. */
export type LineKind = "missing" | "blank" | "comment" | "code";

/** First and last line (1-based) whose comments count as evidence. */
export type CommentSpan = readonly [number, number];

/** One file a verdict cites. */
export class EvidenceFile {
  readonly lineCount: number;
  private readonly raw: string[];
  private ranges: ReturnType<typeof commentRanges> | undefined;
  private rawFlat: FlatText | undefined;
  private shownFlats: FlatText[] | undefined;

  /**
   * `shown` returns the lines as the tools print them (secrets masked), in
   * every form they do: a reviewer can only quote what it was shown.
   */
  constructor(
    readonly path: string,
    readonly text: string,
    readonly language: string,
    private readonly shown?: (lines: string[]) => string[][],
  ) {
    this.raw = splitLines(text);
    this.lineCount = text === "" ? 0 : this.raw[this.raw.length - 1] === "" ? this.raw.length - 1 : this.raw.length;
  }

  lineKind(line: number): LineKind {
    if (line < 1 || line > this.lineCount) return "missing";
    this.ranges ??= commentRanges(this.raw, this.language, true);
    const text = this.raw[line - 1] as string;
    const inLine = commentColumns(text.length, this.ranges.get(line - 1));
    let seen = false;
    for (let column = 0; column < text.length; column += 1) {
      if (INVISIBLE.test(text[column] as string)) continue;
      seen = true;
      if (inLine?.[column] !== 1) return "code";
    }
    return seen ? "comment" : "blank";
  }

  /** The lines of `first`..`last` hold code somewhere. */
  hasCode(first: number, last: number): boolean {
    for (let line = first; line <= last; line += 1) if (this.lineKind(line) === "code") return true;
    return false;
  }

  /**
   * The lines whose comments say something about a finding on `first`..`last`:
   * when the finding is in a comment, that comment; for a secret next to a
   * comment, the line itself. Undefined for any other finding.
   */
  commentSpan(first: number, last: number, secret: boolean): CommentSpan | undefined {
    const kind = this.lineKind(first);
    if (kind === "code") return secret && this.ranges?.has(first - 1) === true ? [first, last] : undefined;
    if (kind !== "comment") return undefined;
    let start = first;
    let end = last;
    while (this.lineKind(start - 1) === "comment") start -= 1;
    while (this.lineKind(end + 1) === "comment") end += 1;
    return [start, end];
  }

  /**
   * Where `quote` (white space collapsed) is: the first place where it
   * counts as evidence, otherwise the first place it is at all. With
   * `masked` the text is the one the tools print.
   */
  find(quote: QuoteVariant, masked: boolean, comments?: CommentSpan): QuoteMatch | undefined {
    if (quote.file !== undefined && this.path !== quote.file && !this.path.endsWith(`/${quote.file}`)) return undefined;
    if (!masked) {
      this.rawFlat ??= flatten(this.raw, this.language);
      return findIn(this.rawFlat, quote, comments);
    }
    this.shownFlats ??= (this.shown?.(this.raw) ?? [])
      .filter((lines) => lines.some((line, index) => line !== this.raw[index]))
      .map((lines) => flatten(lines, this.language));
    let first: QuoteMatch | undefined;
    for (const flat of this.shownFlats) {
      const match = findIn(flat, quote, comments);
      if (match?.counts) return match;
      first ??= match;
    }
    return first;
  }
}

export interface QuoteMatch {
  startLine: number;
  endLine: number;
  /** Enough code, not only a comment or a bracket. */
  counts: boolean;
}

function findIn(flat: FlatText, variant: QuoteVariant, comments: CommentSpan | undefined): QuoteMatch | undefined {
  const quote = variant.text;
  let first: QuoteMatch | undefined;
  for (let at = flat.text.indexOf(quote); at >= 0; at = flat.text.indexOf(quote, at + quote.length)) {
    const startLine = (flat.lines[at] as number) + 1;
    const endLine = (flat.lines[at + quote.length - 1] as number) + 1;
    // Line numbers given with the quote are part of what it claims.
    if (variant.startLine !== undefined && (variant.startLine !== startLine || variant.endLine !== endLine)) continue;
    let code = 0;
    let words = 0;
    for (let index = at; index < at + quote.length; index += 1) {
      const char = flat.text[index] as string;
      if (char === " ") continue;
      if (flat.comment[index] === 1) {
        const line = (flat.lines[index] as number) + 1;
        if (!comments || line < comments[0] || line > comments[1]) continue;
      }
      if (INVISIBLE.test(char)) continue;
      code += 1;
      if (WORD.test(char)) words += 1;
    }
    const match = { startLine, endLine, counts: code >= EVIDENCE_MIN_CODE && words >= EVIDENCE_MIN_WORD };
    if (match.counts) return match;
    first ??= match;
  }
  return first;
}

/** `root/` of every audit root, with forward slashes. */
const rootPrefixes = (roots: readonly string[]): string[] =>
  roots.map((root) => `${root.split("\\").join("/").replace(/\/+$/, "")}/`).filter((root) => root.length > 1);

const collapse = (text: string): string => text.replace(/\s+/g, " ").trim();

/** `12: code`, `12 | code`, `src/a.js:12: code`: how tools print a line. */
const LINE_PREFIX = /^\s*(?:([^:\n]{1,1000}):)?(\d{1,7})(?::\d{1,5})?\s*[:|\u2502\u2192\t]\s?/;

/** One spelling of a quote, with the place its line prefixes claim. */
export interface QuoteVariant {
  text: string;
  file?: string;
  startLine?: number;
  endLine?: number;
}

/** The quote without the prefix of each line; undefined when the prefixes do not fit together. */
function withoutPrefixes(quote: string, roots: readonly string[]): QuoteVariant | undefined {
  const lines = splitLines(quote).filter((line) => line.trim() !== "");
  // Numbered empty lines at the ends have no text to place a number at. They
  // are dropped, but only when their path (if any) is the one of the other
  // lines: anything else there is a claim that nobody checked.
  const dropped = new Set<string | undefined>();
  const numberedBlank = (line: string | undefined): boolean => {
    if (line === undefined) return false;
    if (/^\s*\d{1,7}\s*[:|\u2502\u2192]?\s*$/.test(line)) return true;
    const match = LINE_PREFIX.exec(line);
    if (!match || line.slice(match[0].length).trim() !== "") return false;
    dropped.add(match[1]);
    return true;
  };
  while (numberedBlank(lines[0])) lines.shift();
  while (numberedBlank(lines.at(-1))) lines.pop();
  const parsed = lines.map((line) => LINE_PREFIX.exec(line));
  const first = parsed[0];
  if (!first) return undefined;
  for (const name of dropped) if (name !== undefined && name !== first[1]) return undefined;
  const rest: string[] = [];
  let previous = 0;
  for (const [index, match] of parsed.entries()) {
    if (!match || match[1] !== first[1] || Number(match[2]) <= previous) return undefined;
    previous = Number(match[2]);
    const code = (lines[index] as string).slice(match[0].length);
    rest.push(code);
  }
  const printed = first[1]?.trim().split("\\").join("/");
  const below = rootPrefixes(roots).find((prefix) => printed?.startsWith(prefix));
  const file = printed === undefined ? undefined : below ? printed.slice(below.length) : printed.replace(/^\.\//, "");
  if (file === "") return undefined;
  return { text: collapse(rest.join("\n")), ...(file !== undefined ? { file } : {}), startLine: Number(first[2]), endLine: previous };
}

/**
 * The spellings of a quote to look for, the literal one first: without the
 * prefixes a tool printed before each line (which must then name the place
 * the code is at), and without an ellipsis at an end. Nothing else is
 * dropped: what is stored and shown as evidence is what was found.
 */
export function quoteVariants(quote: string, roots: readonly string[] = []): QuoteVariant[] {
  const variants: QuoteVariant[] = [{ text: collapse(quote) }];
  const bare = withoutPrefixes(quote, roots);
  if (bare) variants.push(bare);
  for (const variant of [...variants]) {
    const text = variant.text.replace(/^(?:\.{3}|\u2026)\s*/, "").replace(/\s*(?:\.{3}|\u2026)$/, "");
    if (text !== variant.text) variants.push({ ...variant, text });
  }
  // As the MCP server prints it (`>>>` is written `(gt x3)`).
  for (const variant of [...variants]) {
    const text = neutralizeMarkers(variant.text);
    if (text !== variant.text) variants.push({ ...variant, text });
  }
  return variants.filter((variant) => variant.text !== "");
}

export interface RationaleReference {
  /** As written, for a message. */
  text: string;
  /** Path relative to the root; undefined when no scanned file has that name. */
  file?: string;
  startLine: number;
  endLine: number;
}

/**
 * The `path:line`, `path:line-line`, `path#L12` and `line 12` references of
 * a rationale. A path is matched against the files of the run: the whole
 * relative path, or the end of exactly one (the finding's own file first).
 * `line 12` means the finding's file. A `name.ext:12` that is no scanned
 * file is returned without `file`. An absolute path below one of `roots`
 * is taken relative to it.
 */
export function rationaleReferences(
  rationale: string,
  scanned: ReadonlySet<string>,
  findingFile: string,
  roots: readonly string[] = [],
): RationaleReference[] {
  const references: RationaleReference[] = [];
  let byName: Map<string, string[]> | undefined;
  const named = (name: string): string[] => {
    if (!byName) {
      byName = new Map();
      for (const file of scanned) {
        const base = file.slice(file.lastIndexOf("/") + 1);
        const list = byName.get(base);
        if (list) list.push(file);
        else byName.set(base, [file]);
      }
    }
    return byName.get(name) ?? [];
  };
  const resolve = (before: string): string | undefined => {
    const starts: string[] = [];
    for (let index = 0; index < before.length; index += 1) {
      // A path starts after a character no path holds, or after a leading `./`.
      const dotSlash = before.startsWith("./", index - 2) && !/[A-Za-z0-9_.@~+/-]/.test(before[index - 3] ?? " ");
      if (index > 0 && !dotSlash && /[A-Za-z0-9_.@~+/-]/.test(before[index - 1] as string)) continue;
      starts.push(before.slice(index));
    }
    for (const candidate of starts) if (candidate === findingFile || scanned.has(candidate)) return candidate;
    for (const candidate of starts) {
      if (candidate.startsWith("/")) continue;
      const matches = named(candidate.slice(candidate.lastIndexOf("/") + 1)).filter(
        (file) => file === candidate || file.endsWith(`/${candidate}`),
      );
      if (findingFile.endsWith(`/${candidate}`)) return findingFile;
      if (matches.length === 1) return matches[0];
    }
    return undefined;
  };
  const pattern = /(?::|#L)(\d{1,9})(?:\s?[-\u2013]\s?L?(\d{1,9}))?|\blines?\s+(\d{1,9})(?:\s?[-\u2013]\s?(\d{1,9}))?/gi;
  const prefixes = rootPrefixes(roots);
  let examined = 0;
  for (const match of rationale.matchAll(pattern)) {
    examined += 1;
    if (references.length >= MAX_RATIONALE_REFERENCES || examined > REFERENCE_MATCHES_MAX) break;
    const startLine = Number(match[1] ?? match[3]);
    const endLine = Math.max(startLine, Number(match[2] ?? match[4] ?? startLine));
    if (match[3] !== undefined) {
      references.push({ text: match[0], file: findingFile, startLine, endLine });
      continue;
    }
    const raw = rationale.slice(Math.max(0, match.index - REFERENCE_PATH_MAX), match.index);
    const line = raw.slice(Math.max(raw.lastIndexOf("\n"), raw.lastIndexOf("\r")) + 1);
    let before = line.split("\\").join("/").replace(/[`'"*]+$/, "");
    for (const prefix of prefixes) {
      const at = before.lastIndexOf(prefix);
      if (at >= 0) before = before.slice(at + prefix.length);
    }
    const file = resolve(before);
    const shown = /[^\s`'"()[\]{}<>,;]*$/.exec(before)?.[0] ?? "";
    if (file === undefined && !/[^/]\.[A-Za-z0-9_]{1,12}$/.test(shown)) continue;
    references.push({ text: `${file ?? shown}${match[0]}`, ...(file !== undefined ? { file } : {}), startLine, endLine });
  }
  return references;
}
