/*
 * Entry inventory ("surface")
 * ---------------------------
 * A deterministic list of the places where a project takes requests: HTTP
 * routes, mounts of other routers, MCP tools. It is extracted at scan time
 * from the source files of the inventory with the rules in
 * `rules/surface/*.yml` and written to `surface.json` in the run directory.
 * A reviewer works through it with `audit_surface` / `audit_cover`, so that
 * code nobody examined is listed as unexamined instead of looking clean.
 *
 * The extraction is its own small engine, not the finding rules: an entry is
 * not a finding, has no severity and no fingerprint, and nothing here feeds
 * the counts, the exit code, findings.json, SARIF or the upload.
 *
 * How a file is matched:
 *
 * - the file is lexed with the lexers of the rule engine (`pythonLogicalLines`,
 *   `clikeLogicalLines`): comments are blanked, columns stay, and a second
 *   text (the skeleton) has string contents blanked too;
 * - the units are joined back into one text per file, so a pattern can span
 *   lines (a decorator and its `def`, a call with one argument per line);
 * - a match must start in code (not inside a string literal);
 * - prefixes are resolved inside one file only: a class-level mapping, a
 *   router variable created with a prefix, a `Route("/x", func...)` block.
 *   A prefix given where the router is mounted in another file is not known;
 *   the mount itself is listed as its own entry.
 *
 * Bounds: files over the inventory's text limit are not read; every file is
 * matched under a hard wall-clock limit; the whole extraction has a time
 * budget; entries are capped per file and in total. When a bound is reached
 * the document says so (`truncated`), it never silently shortens.
 *
 * Every string taken from a file (path, handler, hint) is repository text:
 * secrets are masked, invisible and control characters are made visible, and
 * the length is capped. Consumers must still present it as untrusted data.
 */
import fs from "node:fs";
import path from "node:path";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import type { InventoryFile } from "./inventory.js";
import { MAX_TEXT_FILE_BYTES } from "./inventory.js";
import { InterruptedError, runInterruptible } from "./interrupt.js";
import { clikeLogicalLines, isClikeLanguage } from "./lexers/clike.js";
import { TOOL_NAME, TOOL_VERSION } from "./meta.js";
import { redactText, splitLines } from "./redact.js";
import { emptyLexDiagnostics, isEntryRuleFile, pythonLogicalLines, type LogicalLine } from "./rules.js";

export const SURFACE_FILE = "surface.json";
export const SURFACE_SCHEMA_VERSION = 1;
/** Directory of the entry rules inside a rules directory. */
export const SURFACE_RULES_DIR = "surface";

/** Entries kept in total and per file; more are counted in `truncated`. */
export const MAX_SURFACE_ENTRIES = 5000;
export const MAX_SURFACE_ENTRIES_PER_FILE = 1000;
/** Wall-clock budget of the whole extraction and of one file. */
export const SURFACE_BUDGET_MS = 15_000;
export const SURFACE_FILE_BUDGET_MS = 1500;
/** Longest path, handler and hint text that is stored. */
export const MAX_SURFACE_TEXT = 200;
const MAX_HINTS_PER_ENTRY = 4;
const MAX_HINT_TEXT = 80;
/** A surface regex source longer than this compiles slowly on Node 22 (see rules.test.ts). */
export const MAX_SURFACE_PATTERN_LENGTH = 27_500;

export const SURFACE_LANGUAGES = ["javascript", "typescript", "python", "java", "go", "csharp", "rust"] as const;
export type SurfaceLanguage = (typeof SURFACE_LANGUAGES)[number];

export const SURFACE_KINDS = ["route", "mount", "mcp-tool", "mcp-resource", "mcp-prompt"] as const;
export type SurfaceKind = (typeof SURFACE_KINDS)[number];

/**
 * Kinds of an entry rule: the entry kinds, plus `prefix-scope`,
 * `prefix-receiver`, `hint`, and `exclude-scope` (the brace block after the
 * match holds no entries: a declarative HTTP client, not a controller).
 */
export const SURFACE_RULE_KINDS = [...SURFACE_KINDS, "prefix-scope", "prefix-receiver", "hint", "exclude-scope"] as const;

const FieldSourceSchema = z
  .object({
    /** A named group of the rule pattern, or a window: after, call, rest. */
    from: z.string().min(1),
    /** Group 1 is the value. */
    pattern: z.string().min(1),
    /** Collect every match (joined with ","), not only the first. */
    all: z.boolean().optional(),
    /** For a window: only up to the end of its first line. */
    sameLine: z.boolean().optional(),
  })
  .strict();

const ID = z.string().regex(/^[a-z0-9][a-z0-9-]{0,79}$/, "id must be at most 80 lowercase letters, digits, or dashes");
const FRAMEWORK = z.string().regex(/^[a-z0-9][a-z0-9./-]{0,39}$/, "framework must be a short lowercase name");

const SurfaceRuleSchema = z
  .object({
    id: ID,
    /**
     * entry kinds produce entries; `prefix-scope` gives the entries inside the
     * brace block after the match a path prefix; `prefix-receiver` gives the
     * entries registered on a variable a prefix; `hint` adds an access hint.
     */
    kind: z.enum(SURFACE_RULE_KINDS),
    framework: FRAMEWORK.optional(),
    /** First entry whose filePattern matches the file names the framework. */
    frameworks: z.array(z.object({ filePattern: z.string().min(1), framework: FRAMEWORK }).strict()).optional(),
    languages: z.array(z.enum(SURFACE_LANGUAGES)).min(1),
    /** Named groups: path, method (or verb), handler, recv, name, parent. */
    pattern: z.string().min(1),
    flags: z.string().regex(/^[is]*$/).optional(),
    filePattern: z.string().min(1).optional(),
    fileAbsentPattern: z.string().min(1).optional(),
    /** Must (not) match right after the match, white space skipped. */
    after: z.string().min(1).optional(),
    notAfter: z.string().min(1).optional(),
    /** Method when the pattern and the fields give none. */
    method: z.string().regex(/^[A-Z]{2,10}$/).optional(),
    methodMap: z.record(z.string(), z.string()).optional(),
    /** Path of every entry of this rule (a route registered by an import). */
    pathConst: z.string().min(1).max(MAX_SURFACE_TEXT).optional(),
    /** The path, quotes removed, must match; else the match is no entry. */
    pathPattern: z.string().min(1).optional(),
    /** The path is `METHOD /path` (Go 1.22 mux patterns): split it. */
    methodInPath: z.boolean().optional(),
    /** Use the handler name as path when there is none (decorators without a name). */
    pathFromHandler: z.boolean().optional(),
    /** Fields that must have a value, else the match is no entry. */
    requires: z.array(z.enum(["path", "handler", "method"])).optional(),
    /**
     * The receiver (`recv` group) must be acceptable: its last name matches
     * `recvNames`, or one of the `recvDeclared` patterns names it somewhere
     * in the file (group `name`: one variable; group `names`: a parameter
     * list, every identifier of which counts).
     */
    recvNames: z.string().min(1).optional(),
    recvDeclared: z.array(z.string().min(1)).min(1).max(8).optional(),
    /** A named group that must not match these patterns. */
    reject: z.record(z.string(), z.string().min(1)).optional(),
    fields: z
      .object({
        path: z.array(FieldSourceSchema).optional(),
        method: z.array(FieldSourceSchema).optional(),
        handler: z.array(FieldSourceSchema).optional(),
      })
      .strict()
      .optional(),
    /**
     * Method calls chained after the match (`.route("/x").get(a).post(b)`):
     * each call whose name matches `verbs` is one entry. `startDepth` 1 when
     * the match ends inside a call that has to close first.
     */
    chain: z
      .object({
        verbs: z.string().min(1),
        startDepth: z.number().int().min(0).max(1).optional(),
        /** The match itself is no entry, only its chained calls are. */
        only: z.boolean().optional(),
      })
      .strict()
      .optional(),
    /** Emit only when no other rule has an entry at the same position. */
    fallback: z.boolean().optional(),
    /** Hint rules: which entries the hint applies to. */
    scope: z.enum(["entry", "file", "following", "block"]).optional(),
    /** Shown next to an entry of this rule. */
    note: z.string().min(1).max(160).optional(),
  })
  .strict();

type SurfaceRuleDefinition = z.infer<typeof SurfaceRuleSchema>;

interface CompiledField {
  from: string;
  regex: RegExp;
  all: boolean;
  sameLine: boolean;
}

export interface SurfaceRule extends Omit<SurfaceRuleDefinition, "frameworks" | "fields" | "reject" | "recvDeclared"> {
  recvDeclaredRegexes: RegExp[];
  sourceFile: string;
  regex: RegExp;
  fileRegex?: RegExp;
  fileAbsentRegex?: RegExp;
  afterRegex?: RegExp;
  notAfterRegex?: RegExp;
  pathRegex?: RegExp;
  frameworkTests: Array<{ regex: RegExp; framework: string }>;
  fieldSources: { path: CompiledField[]; method: CompiledField[]; handler: CompiledField[] };
  rejects: Array<{ group: string; regex: RegExp }>;
  chainVerbs?: RegExp;
  recvNamesRegex?: RegExp;
}

export interface SurfaceRuleSet {
  rules: SurfaceRule[];
  /** Absolute directory the rules were read from; undefined when there is none. */
  dir?: string;
  files: string[];
}

export class SurfaceRuleError extends Error {
  readonly code = "SURFACE_RULES_INVALID";

  constructor(file: string, message: string) {
    super(`entry rule loading failed (${file}): ${message}`);
    this.name = "SurfaceRuleError";
  }
}

function compileRegex(source: string, flags: string, file: string, what: string): RegExp {
  if (source.length > MAX_SURFACE_PATTERN_LENGTH) {
    throw new SurfaceRuleError(file, `${what} is longer than ${MAX_SURFACE_PATTERN_LENGTH} characters`);
  }
  try {
    return new RegExp(source, flags);
  } catch (error) {
    throw new SurfaceRuleError(file, `${what} is not a valid regular expression: ${error instanceof Error ? error.message : String(error)}`);
  }
}

const DEFINITION_REFERENCE = /\{\{([A-Z][A-Z0-9_]*)\}\}/g;

function expandDefinitions(value: unknown, definitions: Map<string, string>, file: string): unknown {
  if (typeof value === "string") {
    return value.replace(DEFINITION_REFERENCE, (_all, name: string) => {
      const text = definitions.get(name);
      if (text === undefined) throw new SurfaceRuleError(file, `unknown definition {{${name}}}`);
      return text;
    });
  }
  if (Array.isArray(value)) return value.map((item) => expandDefinitions(item, definitions, file));
  if (typeof value === "object" && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) out[key] = expandDefinitions(item, definitions, file);
    return out;
  }
  return value;
}

function compileSurfaceRule(definition: SurfaceRuleDefinition, file: string): SurfaceRule {
  const flags = definition.flags ?? "";
  const what = (name: string): string => `${name} of rule ${definition.id}`;
  const { frameworks, fields, reject, recvDeclared, ...rest } = definition;
  const field = (list: z.infer<typeof FieldSourceSchema>[] | undefined, name: string): CompiledField[] =>
    (list ?? []).map((item) => ({
      from: item.from,
      regex: compileRegex(item.pattern, item.all ? `g${flags}` : flags, file, what(`fields.${name}`)),
      all: item.all === true,
      sameLine: item.sameLine === true,
    }));
  const isEntry = (SURFACE_KINDS as readonly string[]).includes(definition.kind);
  if (isEntry && definition.framework === undefined) {
    throw new SurfaceRuleError(file, `rule ${definition.id} needs a framework`);
  }
  if (definition.kind === "hint" && definition.scope === undefined) {
    throw new SurfaceRuleError(file, `hint rule ${definition.id} needs a scope`);
  }
  return {
    ...rest,
    sourceFile: file,
    regex: compileRegex(definition.pattern, `gm${flags}`, file, what("pattern")),
    ...(definition.filePattern ? { fileRegex: compileRegex(definition.filePattern, flags, file, what("filePattern")) } : {}),
    ...(definition.fileAbsentPattern
      ? { fileAbsentRegex: compileRegex(definition.fileAbsentPattern, flags, file, what("fileAbsentPattern")) }
      : {}),
    ...(definition.after ? { afterRegex: compileRegex(`^\\s*(?:${definition.after})`, flags, file, what("after")) } : {}),
    ...(definition.notAfter
      ? { notAfterRegex: compileRegex(`^\\s*(?:${definition.notAfter})`, flags, file, what("notAfter")) }
      : {}),
    ...(definition.pathPattern ? { pathRegex: compileRegex(definition.pathPattern, "", file, what("pathPattern")) } : {}),
    frameworkTests: (frameworks ?? []).map((item) => ({
      regex: compileRegex(item.filePattern, "", file, what("frameworks.filePattern")),
      framework: item.framework,
    })),
    fieldSources: {
      path: field(fields?.path, "path"),
      method: field(fields?.method, "method"),
      handler: field(fields?.handler, "handler"),
    },
    rejects: Object.entries(reject ?? {}).map(([group, source]) => ({
      group,
      regex: compileRegex(source, "", file, what(`reject.${group}`)),
    })),
    ...(definition.recvNames ? { recvNamesRegex: compileRegex(`^(?:${definition.recvNames})$`, "", file, what("recvNames")) } : {}),
    recvDeclaredRegexes: (recvDeclared ?? []).map((source) => compileRegex(source, `gm${flags}`, file, what("recvDeclared"))),
    ...(definition.chain ? { chainVerbs: compileRegex(`^(?:${definition.chain.verbs})$`, "", file, what("chain.verbs")) } : {}),
  };
}

/**
 * Load the entry rules of a rules directory (`<rulesDir>/surface/*.yml`).
 * A rules directory without that sub-directory has no entry rules: the
 * inventory then recognises nothing and says so.
 */
export function loadSurfaceRules(rulesDir: string): SurfaceRuleSet {
  const dir = path.join(path.resolve(rulesDir), SURFACE_RULES_DIR);
  // Entry rule files of the directory and its sub-directories. A finding
  // rule kept in a directory of this name is not an entry rule (the
  // finding-rule loader takes it, by the same test).
  const names: string[] = [];
  const walk = (current: string, prefix: string, depth: number): void => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const relative = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
      if (entry.isDirectory() && depth < 4) walk(path.join(current, entry.name), relative, depth + 1);
      else if (entry.isFile() && /\.ya?ml$/.test(entry.name) && isEntryRuleFile(path.join(current, entry.name))) names.push(relative);
    }
  };
  try {
    walk(dir, "", 0);
  } catch {
    return { rules: [], files: [] };
  }
  names.sort();
  const rules: SurfaceRule[] = [];
  const seen = new Map<string, string>();
  for (const name of names) {
    const file = path.join(dir, name);
    const relative = `${SURFACE_RULES_DIR}/${name}`;
    let document: unknown;
    try {
      document = parseYaml(fs.readFileSync(file, "utf8"));
    } catch (error) {
      throw new SurfaceRuleError(relative, `YAML parse failed: ${error instanceof Error ? error.message : String(error)}`);
    }
    const record = (typeof document === "object" && document !== null ? document : {}) as {
      definitions?: unknown;
      rules?: unknown;
    };
    if (!Array.isArray(record.rules)) throw new SurfaceRuleError(relative, "missing top-level rules array");
    const definitions = new Map<string, string>();
    if (record.definitions !== undefined) {
      if (typeof record.definitions !== "object" || record.definitions === null || Array.isArray(record.definitions)) {
        throw new SurfaceRuleError(relative, "definitions must be a mapping");
      }
      for (const [key, value] of Object.entries(record.definitions)) {
        if (!/^[A-Z][A-Z0-9_]*$/.test(key) || typeof value !== "string" || value === "") {
          throw new SurfaceRuleError(relative, `invalid definition ${key}`);
        }
        // A definition may use the ones above it.
        definitions.set(key, expandDefinitions(value, definitions, relative) as string);
      }
    }
    for (const [index, raw] of record.rules.entries()) {
      const parsed = SurfaceRuleSchema.safeParse(expandDefinitions(raw, definitions, relative));
      if (!parsed.success) {
        const details = parsed.error.issues
          .map((issue) => `${issue.path.join(".") || "<root>"}: ${issue.message}`)
          .join("; ");
        throw new SurfaceRuleError(relative, `invalid rule at index ${index + 1}: ${details}`);
      }
      const previous = seen.get(parsed.data.id);
      if (previous) throw new SurfaceRuleError(relative, `duplicate rule id: ${parsed.data.id} (already defined in ${previous})`);
      seen.set(parsed.data.id, relative);
      rules.push(compileSurfaceRule(parsed.data, relative));
    }
  }
  return { rules, dir, files: names.map((name) => path.join(dir, name)) };
}

export interface SurfaceEntry {
  /** `E<n>`: position in the sorted list of this run. */
  id: string;
  kind: SurfaceKind;
  framework: string;
  /** Upper case; `ANY` when the declaration names none; several joined with ",". */
  method: string;
  /** The path (or tool name) as written in the declaration. */
  path: string;
  /** Prefix found in the same file (class mapping, router variable, route block). */
  prefix?: string;
  file: string;
  line: number;
  handler?: string;
  /** Text near the entry that looks like an access check. A hint, not a finding of protection. */
  authHints?: string[];
  rule: string;
  note?: string;
}

export interface SurfaceDocument {
  schemaVersion: typeof SURFACE_SCHEMA_VERSION;
  tool: { name: string; version: string };
  runId: string;
  entries: SurfaceEntry[];
  /**
   * Per language with entry rules that has source files in the inventory:
   * how many files were read and how many entries they gave. A language with
   * files and no entries is "not recognised", never "no entries".
   */
  languages: Record<string, { files: number; entries: number }>;
  /** Source languages of the inventory that have no entry rules at all. */
  unsupportedLanguages: string[];
  /** Set when a bound was reached; the list is then incomplete. */
  truncated?: { reason: string; droppedEntries: number; unreadFiles: number; skippedLongLines?: number };
  warnings: string[];
}

interface FileText {
  /** Comments blanked, strings as written. */
  code: string;
  /** Comments and string contents blanked; same length as `code`. */
  skeleton: string;
  /** Offset in `code` at which each physical line starts. */
  lineStarts: number[];
  /** Lines too long to be matched as one piece: left out. */
  longLines: number;
}

/** Join the units of the rule lexers back into one text per file. */
function fileText(lines: string[], language: string): FileText {
  const diagnostics = emptyLexDiagnostics();
  const overLong: number[] = [];
  const units: LogicalLine[] =
    language === "python"
      ? pythonLogicalLines(lines, overLong, diagnostics)
      : isClikeLanguage(language)
        ? clikeLogicalLines(lines, language, overLong, diagnostics, {})
        : [];
  const codeLines: string[] = new Array<string>(lines.length).fill("");
  const skeletonLines: string[] = new Array<string>(lines.length).fill("");
  for (const unit of units) {
    // Fail-open copies of text other units already cover.
    if (unit.extra || unit.column !== undefined) continue;
    const skeleton = unit.skeleton ?? unit.text;
    for (let index = 0; index < unit.offsets.length; index += 1) {
      const line = unit.start + index;
      if (line >= lines.length || codeLines[line] !== "") continue;
      const from = unit.offsets[index] as number;
      const to = index + 1 < unit.offsets.length ? (unit.offsets[index + 1] as number) - 1 : unit.text.length;
      codeLines[line] = unit.text.slice(from, to);
      skeletonLines[line] = skeleton.slice(from, to);
    }
  }
  const lineStarts: number[] = [];
  let offset = 0;
  for (const line of codeLines) {
    lineStarts.push(offset);
    offset += line.length + 1;
  }
  return { code: codeLines.join("\n"), skeleton: skeletonLines.join("\n"), lineStarts, longLines: new Set(overLong).size };
}

function lineOf(text: FileText, offset: number): number {
  let low = 0;
  let high = text.lineStarts.length - 1;
  while (low < high) {
    const middle = (low + high + 1) >> 1;
    if ((text.lineStarts[middle] as number) <= offset) low = middle;
    else high = middle - 1;
  }
  return low;
}

const OPENERS = "([{";
const CLOSERS = ")]}";
const MAX_CALL_WINDOW = 4000;
const MAX_AFTER_WINDOW = 600;
const MAX_BLOCK_SEARCH = 600;
const MAX_BLOCK_LENGTH = 400_000;

/** Offset of the bracket that closes the one open at `from` (depth 1 there); -1 when not within `limit`. */
function closerFrom(skeleton: string, from: number, limit: number, depth = 1): number {
  const end = Math.min(skeleton.length, from + limit);
  let open = depth;
  for (let index = from; index < end; index += 1) {
    const ch = skeleton[index] as string;
    if (OPENERS.includes(ch)) open += 1;
    else if (CLOSERS.includes(ch)) {
      open -= 1;
      if (open === 0) return index;
    }
  }
  return -1;
}

/** Make invisible and control characters visible, cap the length. */
export function surfaceText(value: string, max = MAX_SURFACE_TEXT): string {
  const visible = value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/gu, (ch) => `\\u{${(ch.codePointAt(0) ?? 0).toString(16)}}`);
  const chars = [...visible];
  return chars.length > max ? `${chars.slice(0, max - 1).join("")}…` : visible;
}

/** A string literal as matched (quotes, Python or Go prefixes) to its content. */
function unquote(literal: string): string {
  const match = /^[A-Za-z]{0,2}(["'`])([\s\S]*)\1$/.exec(literal.trim());
  return match ? (match[2] as string) : literal.trim();
}

export function joinSurfacePath(prefix: string, rest: string): string {
  if (prefix === "") return rest;
  if (rest === "") return prefix;
  if (prefix.endsWith("/") && rest.startsWith("/")) return prefix + rest.slice(1);
  if (!prefix.endsWith("/") && !rest.startsWith("/")) return `${prefix}/${rest}`;
  return prefix + rest;
}

/** The path an entry answers on, as far as one file shows it. */
export function surfaceEntryPath(entry: Pick<SurfaceEntry, "path" | "prefix">): string {
  return joinSurfacePath(entry.prefix ?? "", entry.path);
}

interface RawEntry {
  rule: SurfaceRule;
  offset: number;
  /** End of the declaration line region used for entry hints. */
  end: number;
  /** The declaration is a decorator or attribute: the handler follows it. */
  decorator: boolean;
  kind: SurfaceKind;
  framework: string;
  method: string;
  path: string;
  handler?: string;
  recv?: string;
}

interface Scope {
  from: number;
  to: number;
  text: string;
  /** Entries inside are not entries. */
  exclude?: boolean;
}

interface ReceiverPrefix {
  offset: number;
  name: string;
  parent?: string;
  path: string;
}

interface Hint {
  offset: number;
  scope: "entry" | "file" | "following" | "block";
  text: string;
  blockTo?: number;
}

function lastSegment(name: string): string {
  const index = name.lastIndexOf(".");
  return index < 0 ? name : name.slice(index + 1);
}

interface MatchResult {
  entries: RawEntry[];
  scopes: Scope[];
  receivers: ReceiverPrefix[];
  hints: Hint[];
  dropped: number;
}

function emptyMatchResult(): MatchResult {
  return { entries: [], scopes: [], receivers: [], hints: [], dropped: 0 };
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Match the rules against one file, appending to `out`: when the caller
 * interrupts a match that takes too long, what was found so far is kept.
 * Rules must be ordered with the entry and prefix rules before the hints.
 */
function matchFile(text: FileText, rules: SurfaceRule[], out: MatchResult): void {
  const { code, skeleton } = text;
  const { entries, scopes, receivers, hints } = out;
  // The receiver variables a rule accepts in this file: collected once per
  // rule with one pass of each `recvDeclared` pattern, then looked up.
  const declared = new Map<string, Set<string>>();
  const declaredNames = (rule: SurfaceRule): Set<string> => {
    let names = declared.get(rule.id);
    if (names) return names;
    names = new Set<string>();
    for (const regex of rule.recvDeclaredRegexes) {
      regex.lastIndex = 0;
      for (let match = regex.exec(code); match && names.size < 5000; match = regex.exec(code)) {
        if (match[0] === "") regex.lastIndex += 1;
        if (match.groups?.name !== undefined) names.add(match.groups.name);
        // A parameter list: every identifier in it.
        for (const item of (match.groups?.names ?? "").match(/[A-Za-z_$][\w$]*/g) ?? []) names.add(item);
      }
    }
    declared.set(rule.id, names);
    return names;
  };
  const receiverAccepted = (rule: SurfaceRule, recv: string | undefined): boolean => {
    if (!rule.recvNamesRegex && rule.recvDeclaredRegexes.length === 0) return true;
    if (recv === undefined) return false;
    const name = lastSegment(recv);
    return rule.recvNamesRegex?.test(name) === true || declaredNames(rule).has(name);
  };
  const frameworkOf = (rule: SurfaceRule): string => {
    for (const test of rule.frameworkTests) if (test.regex.test(code)) return test.framework;
    return rule.framework ?? "unknown";
  };
  for (const rule of rules) {
    if (rule.fileRegex && !rule.fileRegex.test(code)) continue;
    if (rule.fileAbsentRegex && rule.fileAbsentRegex.test(code)) continue;
    let framework: string | undefined;
    rule.regex.lastIndex = 0;
    for (let match = rule.regex.exec(code); match; match = rule.regex.exec(code)) {
      if (match[0] === "") {
        rule.regex.lastIndex += 1;
        continue;
      }
      // The match must start in code, not inside a string literal.
      const first = match.index + (match[0].length - match[0].trimStart().length);
      if (skeleton[first] !== code[first]) continue;
      const end = match.index + match[0].length;
      const afterText = code.slice(end, end + MAX_AFTER_WINDOW);
      if (rule.afterRegex && !rule.afterRegex.test(afterText)) continue;
      if (rule.notAfterRegex && rule.notAfterRegex.test(afterText)) continue;
      const groups = match.groups ?? {};
      if (rule.rejects.some((item) => groups[item.group] !== undefined && item.regex.test(groups[item.group] as string))) continue;
      if (!receiverAccepted(rule, groups.recv)) continue;

      // Windows are computed when a field asks for one.
      let callEnd: number | undefined;
      const callClose = (): number => {
        if (callEnd === undefined) callEnd = closerFrom(skeleton, end, MAX_CALL_WINDOW);
        return callEnd;
      };
      const windowText = (from: string, sameLine: boolean): string | undefined => {
        let value: string | undefined;
        if (from === "after") value = afterText;
        else if (from === "call") {
          const close = callClose();
          value = close < 0 ? undefined : code.slice(end, close);
        } else if (from === "rest") {
          const close = callClose();
          value = close < 0 ? undefined : code.slice(close + 1, close + 1 + MAX_AFTER_WINDOW);
        } else value = groups[from];
        if (value !== undefined && sameLine) {
          const newline = value.indexOf("\n");
          if (newline >= 0) value = value.slice(0, newline);
        }
        return value;
      };
      const fieldValue = (sources: CompiledField[]): string | undefined => {
        for (const source of sources) {
          const value = windowText(source.from, source.sameLine);
          if (value === undefined) continue;
          if (source.all) {
            const found: string[] = [];
            source.regex.lastIndex = 0;
            for (let item = source.regex.exec(value); item && found.length < 12; item = source.regex.exec(value)) {
              if (item[0] === "") source.regex.lastIndex += 1;
              if (item[1] !== undefined && !found.includes(item[1])) found.push(item[1]);
            }
            if (found.length > 0) return found.join(",");
          } else {
            const item = source.regex.exec(value);
            if (item && item[1] !== undefined) return item[1];
          }
        }
        return undefined;
      };

      const rawPath = rule.pathConst ?? groups.path ?? fieldValue(rule.fieldSources.path);

      if (rule.kind === "hint") {
        const hintText = groups.hint ?? match[0];
        const hint: Hint = {
          offset: match.index + Math.max(0, match[0].indexOf(hintText)),
          scope: rule.scope ?? "entry",
          text: hintText.trim().replace(/\s+/g, " "),
        };
        if (hint.scope === "block") {
          const open = skeleton.indexOf("{", end);
          if (open < 0 || open - end > MAX_BLOCK_SEARCH) continue;
          const close = closerFrom(skeleton, open + 1, MAX_BLOCK_LENGTH);
          hint.blockTo = close < 0 ? code.length : close;
        }
        if (hints.length < 2000) hints.push(hint);
        continue;
      }
      if (rule.kind === "exclude-scope") {
        const open = skeleton.indexOf("{", end);
        if (open < 0 || open - end > MAX_BLOCK_SEARCH) continue;
        const close = closerFrom(skeleton, open + 1, MAX_BLOCK_LENGTH);
        if (scopes.length < 2000) scopes.push({ from: open, to: close < 0 ? code.length : close, text: "", exclude: true });
        continue;
      }
      if (rule.kind === "prefix-scope") {
        if (rawPath === undefined) continue;
        const open = skeleton.indexOf("{", end);
        if (open < 0 || open - end > MAX_BLOCK_SEARCH) continue;
        const close = closerFrom(skeleton, open + 1, MAX_BLOCK_LENGTH);
        if (scopes.length < 2000) scopes.push({ from: open, to: close < 0 ? code.length : close, text: unquote(rawPath) });
        continue;
      }
      if (rule.kind === "prefix-receiver") {
        if (rawPath === undefined || groups.name === undefined) continue;
        if (receivers.length < 2000) {
          receivers.push({
            offset: match.index,
            name: groups.name,
            ...(groups.parent !== undefined ? { parent: groups.parent } : {}),
            path: unquote(rawPath),
          });
        }
        continue;
      }

      let handler = groups.handler ?? fieldValue(rule.fieldSources.handler);
      let entryPath = rawPath === undefined ? undefined : unquote(rawPath);
      let method = fieldValue(rule.fieldSources.method) ?? groups.method ?? groups.verb;
      if (rule.methodInPath && entryPath !== undefined) {
        const split = /^([A-Z]{3,7})\s+(\S.*)$/.exec(entryPath);
        if (split) {
          method = split[1];
          entryPath = split[2] as string;
        }
      }
      if (entryPath === undefined && rule.pathFromHandler) entryPath = handler;
      if (rule.requires?.includes("path") && entryPath === undefined) continue;
      if (rule.requires?.includes("handler") && handler === undefined) continue;
      if (rule.requires?.includes("method") && method === undefined) continue;
      entryPath ??= "";
      if (rule.pathRegex && !rule.pathRegex.test(entryPath)) continue;
      const normalMethod = (value: string | undefined): string => {
        const upper = (value ?? "").toUpperCase();
        const mapped = upper
          .split(",")
          .map((item) => rule.methodMap?.[item] ?? item)
          .filter((item) => /^[A-Z]{2,10}$/.test(item));
        return mapped.length > 0 ? [...new Set(mapped)].join(",") : (rule.method ?? "ANY");
      };
      framework ??= frameworkOf(rule);
      // Entry hints look at the declaration up to the end of its last line:
      // for a decorator or attribute the line that closes it, for a call the
      // line of the path (not the body of an inline handler).
      const decorator = /^(?:@|\[|#\[)/.test(code.slice(first, first + 2));
      const hintFrom = decorator && callClose() >= 0 && rule.fieldSources.handler.some((item) => item.from === "rest") ? callClose() : end;
      const lineEnd = code.indexOf("\n", hintFrom);
      const base: Omit<RawEntry, "offset" | "method" | "handler"> = {
        rule,
        end: lineEnd < 0 ? code.length : lineEnd,
        decorator,
        kind: rule.kind as SurfaceKind,
        framework,
        path: entryPath,
        ...(groups.recv !== undefined ? { recv: groups.recv } : {}),
      };
      const push = (entry: RawEntry): void => {
        if (entries.length >= MAX_SURFACE_ENTRIES_PER_FILE) out.dropped += 1;
        else entries.push(entry);
      };
      if (!rule.chain?.only) {
        push({ ...base, offset: first, method: normalMethod(method), ...(handler !== undefined ? { handler } : {}) });
      }
      if (rule.chain && rule.chainVerbs) {
        // Walk the calls chained after the match: `.get(a).post(b)`.
        let position = end;
        if ((rule.chain.startDepth ?? 0) === 1) {
          const close = closerFrom(skeleton, end, MAX_CALL_WINDOW);
          if (close < 0) continue;
          position = close + 1;
        }
        for (let step = 0; step < 16; step += 1) {
          const call = /^\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/.exec(skeleton.slice(position, position + 200));
          if (!call) break;
          const open = position + call[0].length;
          const close = closerFrom(skeleton, open, MAX_CALL_WINDOW);
          if (close < 0) break;
          const name = call[1] as string;
          if (rule.chainVerbs.test(name)) {
            const argument = /^\s*([A-Za-z_$][\w$:.]*)\s*(?:[,)]|$)/.exec(code.slice(open, close + 1));
            handler = argument ? argument[1] : undefined;
            const nameOffset = position + call[0].indexOf(name);
            const chainLineEnd = code.indexOf("\n", open);
            push({
              ...base,
              offset: nameOffset,
              end: chainLineEnd < 0 ? code.length : chainLineEnd,
              method: normalMethod(name),
              ...(handler !== undefined ? { handler } : {}),
            });
          }
          position = close + 1;
        }
      }
    }
  }
}

/** Lines right above `line` that are decorators or attributes (`@x`, `[x]`, `#[x]`). */
function decoratorBlock(text: FileText, line: number, direction: -1 | 1): [number, number] | undefined {
  let current = line + direction;
  let count = 0;
  while (current >= 0 && current < text.lineStarts.length && count < 8) {
    const from = text.lineStarts[current] as number;
    const to = current + 1 < text.lineStarts.length ? (text.lineStarts[current + 1] as number) - 1 : text.code.length;
    const trimmed = text.code.slice(from, to).trim();
    if (!/^(?:@|\[|#\[)/.test(trimmed)) break;
    count += 1;
    current += direction;
  }
  if (count === 0) return undefined;
  const firstLine = direction < 0 ? current + 1 : line + 1;
  const lastLine = direction < 0 ? line - 1 : current - 1;
  const from = text.lineStarts[firstLine] as number;
  const to = lastLine + 1 < text.lineStarts.length ? (text.lineStarts[lastLine + 1] as number) - 1 : text.code.length;
  return [from, to];
}

function resolvePrefix(entry: RawEntry, scopes: Scope[], receivers: ReceiverPrefix[]): string {
  let prefix = "";
  // Enclosing blocks, outermost first.
  for (const scope of scopes.filter((item) => !item.exclude && item.from < entry.offset && entry.offset <= item.to).sort((a, b) => a.from - b.from)) {
    prefix = joinSurfacePath(prefix, scope.text);
  }
  // The variable the entry is registered on, and the variables it was made from.
  const chain: string[] = [];
  let name = entry.recv;
  let before = entry.offset;
  for (let depth = 0; depth < 5 && name !== undefined; depth += 1) {
    const wanted = lastSegment(name);
    let found: ReceiverPrefix | undefined;
    for (const receiver of receivers) {
      if (receiver.name === wanted && receiver.offset < before && (!found || receiver.offset > found.offset)) found = receiver;
    }
    if (!found) break;
    chain.unshift(found.path);
    name = found.parent;
    before = found.offset;
  }
  for (const part of chain) prefix = joinSurfacePath(prefix, part);
  return prefix;
}

function stored(value: string, max = MAX_SURFACE_TEXT): string {
  return surfaceText(redactText(value), max);
}

export interface ExtractSurfaceOptions {
  runId: string;
  /** Total wall-clock budget in milliseconds (tests). */
  budgetMs?: number;
  fileBudgetMs?: number;
  maxEntries?: number;
}

/**
 * Extract the entries of the inventory files. Never throws for a file: a
 * file that cannot be read or matched in time is counted and named in
 * `warnings` (at most a few), and the rest is still listed.
 */
export function extractSurface(files: readonly InventoryFile[], ruleSet: SurfaceRuleSet, options: ExtractSurfaceOptions): SurfaceDocument {
  const started = performance.now();
  const deadline = started + (options.budgetMs ?? SURFACE_BUDGET_MS);
  const fileBudget = options.fileBudgetMs ?? SURFACE_FILE_BUDGET_MS;
  const maxEntries = Math.min(options.maxEntries ?? MAX_SURFACE_ENTRIES, MAX_SURFACE_ENTRIES);
  const byLanguage = new Map<string, SurfaceRule[]>();
  // Entry and prefix rules first, hints last (see matchFile).
  for (const rule of [...ruleSet.rules].sort((a, b) => Number(a.kind === "hint") - Number(b.kind === "hint"))) {
    for (const language of rule.languages) {
      const list = byLanguage.get(language);
      if (list) list.push(rule);
      else byLanguage.set(language, [rule]);
    }
  }
  const languages: Record<string, { files: number; entries: number }> = {};
  const unsupported = new Set<string>();
  const warnings: string[] = [];
  const entries: Array<Omit<SurfaceEntry, "id"> & { column: number }> = [];
  let dropped = 0;
  let unreadFiles = 0;
  let longLines = 0;
  const reasons: string[] = [];
  const because = (text: string): void => {
    if (!reasons.includes(text)) reasons.push(text);
  };
  const warn = (text: string): void => {
    if (warnings.length < 10) warnings.push(text);
  };
  const sorted = [...files].sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  for (const file of sorted) {
    if (!file.scannable || file.toolOutput || file.kind !== "source") continue;
    const rules = byLanguage.get(file.language);
    if (!rules) {
      if (/^[a-z0-9][a-z0-9+#./-]{0,39}$/.test(file.language) && file.language !== "unknown") unsupported.add(file.language);
      continue;
    }
    const tally = (languages[file.language] ??= { files: 0, entries: 0 });
    // A file name the reader of surface.json would refuse (invisible or
    // control characters, a drive-like first segment): its entries are not
    // listed, and the document says that files were left out.
    if (!isPlainRelativePath(file.relPath)) {
      unreadFiles += 1;
      because("files with unusual names are not listed");
      continue;
    }
    if (performance.now() > deadline) {
      unreadFiles += 1;
      because(`the time budget of ${Math.round((options.budgetMs ?? SURFACE_BUDGET_MS) / 1000)} s was used up`);
      continue;
    }
    if (file.size > MAX_TEXT_FILE_BYTES) {
      unreadFiles += 1;
      continue;
    }
    let content: string;
    try {
      content = fs.readFileSync(file.absPath, "utf8");
    } catch {
      unreadFiles += 1;
      warn(`entry inventory: cannot read ${stored(file.relPath)}`);
      continue;
    }
    tally.files += 1;
    let text: FileText;
    const matched = emptyMatchResult();
    try {
      text = fileText(splitLines(content), file.language);
      const lexed = text;
      runInterruptible(() => matchFile(lexed, rules, matched), Math.max(1, Math.min(fileBudget, deadline - performance.now())));
    } catch (error) {
      if (!(error instanceof InterruptedError)) {
        unreadFiles += 1;
        warn(`entry inventory: ${stored(file.relPath)} could not be matched`);
        continue;
      }
      // What was found before the interruption is kept (the rule that was
      // running and those after it gave nothing for this file).
      unreadFiles += 1;
      because("matching a file took too long");
      warn(`entry inventory: ${stored(file.relPath)} was not matched completely within ${fileBudget} ms; entries and hints of it may be missing`);
      text = fileText(splitLines(content), file.language);
    }
    if (text.longLines > 0) {
      longLines += text.longLines;
      because("lines longer than 2000 characters are not matched");
      warn(`entry inventory: ${text.longLines} over-long line(s) of ${stored(file.relPath)} were not matched`);
    }
    dropped += matched.dropped;
    if (matched.dropped > 0) because(`a file has more than ${MAX_SURFACE_ENTRIES_PER_FILE} entries`);
    // One declaration, one entry: a fallback rule yields to a specific one,
    // and two rules that read the same call give the first.
    const taken = new Map<string, RawEntry>();
    const ordered = [...matched.entries].sort((a, b) => Number(a.rule.fallback === true) - Number(b.rule.fallback === true));
    for (const entry of ordered) {
      const key = String(entry.offset);
      if (!taken.has(key)) taken.set(key, entry);
    }
    const excluded = matched.scopes.filter((scope) => scope.exclude);
    for (const entry of [...taken.values()].sort((a, b) => a.offset - b.offset)) {
      if (excluded.some((scope) => scope.from < entry.offset && entry.offset <= scope.to)) continue;
      const line = lineOf(text, entry.offset);
      const prefix = resolvePrefix(entry, matched.scopes, matched.receivers);
      const hintTexts: string[] = [];
      const addHint = (value: string, label?: string): void => {
        const shown = `${stored(value, MAX_HINT_TEXT)}${label ? ` (${label})` : ""}`;
        if (hintTexts.length < MAX_HINTS_PER_ENTRY && !hintTexts.includes(shown)) hintTexts.push(shown);
      };
      const above = decoratorBlock(text, line, -1);
      const below = decoratorBlock(text, lineOf(text, entry.end), 1);
      const lineStart = text.lineStarts[line] as number;
      for (const hint of matched.hints) {
        if (hint.scope === "entry") {
          const inDeclaration = hint.offset >= lineStart && hint.offset <= entry.end;
          const inAbove = above !== undefined && hint.offset >= above[0] && hint.offset <= above[1];
          const inBelow = below !== undefined && hint.offset >= below[0] && hint.offset <= below[1];
          // The line after the decorators is the handler's signature.
          const signatureLine = lineOf(text, below !== undefined ? below[1] : entry.end) + 1;
          const inSignature = entry.decorator && lineOf(text, hint.offset) === signatureLine;
          if (inDeclaration || inAbove || inBelow || inSignature) addHint(hint.text);
        } else if (hint.scope === "file") addHint(hint.text, "file");
        else if (hint.scope === "following") {
          if (hint.offset < entry.offset) addHint(hint.text, "earlier in file");
        } else if (hint.blockTo !== undefined && hint.offset < entry.offset && entry.offset <= hint.blockTo) {
          // A hint on the entry's own lines is an entry hint already.
          const own = (above !== undefined && hint.offset >= above[0] && hint.offset <= above[1]) || hint.offset >= lineStart;
          if (!own) addHint(hint.text, "enclosing block");
        }
      }
      if (entries.length >= maxEntries) {
        dropped += 1;
        because(`more than ${maxEntries} entries`);
        continue;
      }
      tally.entries += 1;
      entries.push({
        kind: entry.kind,
        framework: entry.framework,
        method: entry.method,
        path: stored(entry.path),
        ...(prefix !== "" ? { prefix: stored(prefix) } : {}),
        file: file.relPath,
        line: line + 1,
        column: entry.offset - lineStart,
        ...(entry.handler !== undefined ? { handler: stored(entry.handler, 120) } : {}),
        ...(hintTexts.length > 0 ? { authHints: hintTexts } : {}),
        rule: entry.rule.id,
        ...(entry.rule.note ? { note: entry.rule.note } : {}),
      });
    }
  }
  if (unreadFiles > 0 && reasons.length === 0) because("some files could not be read");
  const reason = reasons.length > 0 ? reasons.join(" and ") : undefined;
  const document: SurfaceDocument = {
    schemaVersion: SURFACE_SCHEMA_VERSION,
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    runId: options.runId,
    entries: entries.map(({ column: _column, ...entry }, index) => ({ id: `E${index + 1}`, ...entry })),
    languages: Object.fromEntries(Object.entries(languages).sort(([a], [b]) => (a < b ? -1 : 1))),
    unsupportedLanguages: [...unsupported].sort(),
    ...(reason !== undefined
      ? { truncated: { reason, droppedEntries: dropped, unreadFiles, ...(longLines > 0 ? { skippedLongLines: longLines } : {}) } }
      : {}),
    warnings,
  };
  // Never write a document the reader of surface.json refuses.
  if (!SurfaceDocumentSchema.safeParse(document).success) {
    return {
      schemaVersion: SURFACE_SCHEMA_VERSION,
      tool: { name: TOOL_NAME, version: TOOL_VERSION },
      runId: options.runId,
      entries: [],
      languages: {},
      unsupportedLanguages: [],
      truncated: { reason: "the entry inventory could not be built", droppedEntries: entries.length, unreadFiles },
      warnings: [],
    };
  }
  return document;
}

const SHORT = z.string().max(MAX_SURFACE_TEXT + 8);

/**
 * A path as the inventory writes it: relative, no `..` segment, no control
 * character. surface.json is a file of the run directory, so what it names
 * is checked again when it is read.
 */
export function isPlainRelativePath(value: string): boolean {
  if (value === "" || value.length > 4096) return false;
  if (value.startsWith("/") || value.startsWith("\\") || /^[A-Za-z]:/.test(value)) return false;
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) return false;
  return !value.split(/[\\/]/).includes("..");
}

const RELATIVE_PATH = z.string().refine(isPlainRelativePath, "must be a relative path inside the audit root");
const NAME = z.string().regex(/^[a-z0-9][a-z0-9+#./-]{0,39}$/);
/** The reasons `extractSurface` writes: lowercase words and numbers. */
const REASON_PART =
  /^(?:files with unusual names are not listed|the time budget of [0-9]{1,6} s was used up|matching a file took too long|lines longer than 2000 characters are not matched|a file has more than [0-9]{1,9} entries|more than [0-9]{1,9} entries|some files could not be read|the entry inventory could not be built)$/;
const REASON = z
  .string()
  .max(400)
  .refine((value) => value.split(" and ").every((part) => REASON_PART.test(part)), "must be a reason the scan writes");

export const SurfaceEntrySchema = z.object({
  id: z.string().regex(/^E[1-9][0-9]{0,5}$/),
  kind: z.enum(SURFACE_KINDS),
  framework: NAME,
  method: z.string().regex(/^[A-Z]{2,10}(?:,[A-Z]{2,10}){0,11}$/),
  path: SHORT,
  prefix: SHORT.optional(),
  file: RELATIVE_PATH,
  line: z.number().int().min(1),
  handler: z.string().max(128).optional(),
  authHints: z.array(z.string().max(MAX_HINT_TEXT + 32)).max(MAX_HINTS_PER_ENTRY).optional(),
  rule: z.string().regex(/^[a-z0-9][a-z0-9-]{0,79}$/),
  note: z.string().max(200).optional(),
});

export const SurfaceDocumentSchema = z.object({
  schemaVersion: z.literal(SURFACE_SCHEMA_VERSION),
  tool: z.object({ name: z.string(), version: z.string() }),
  runId: z.string(),
  entries: z.array(SurfaceEntrySchema).max(MAX_SURFACE_ENTRIES),
  languages: z.record(NAME, z.object({ files: z.number().int().min(0), entries: z.number().int().min(0) })),
  unsupportedLanguages: z.array(NAME).max(100),
  truncated: z
    .object({
      reason: REASON,
      droppedEntries: z.number().int().min(0),
      unreadFiles: z.number().int().min(0),
      skippedLongLines: z.number().int().min(0).optional(),
    })
    .optional(),
  warnings: z.array(z.string().max(1000)).max(20),
});
