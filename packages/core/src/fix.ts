/**
 * Fix templates of rules (`fix` in a rule file, see docs/rules.md).
 *
 * A rule may say how a match is fixed: a description for the agent that
 * writes the patch and, optionally, a regular-expression replacement that is
 * applied to the physical line the hit is reported on. The result is a
 * suggestion carried by the finding (and by SARIF `fixes`); code-audit never
 * writes it to a file.
 */
import type { FindingFix, FixReplacement } from "./finding.js";
import { redactText } from "./redact.js";
import type { LoadedRule } from "./rules.js";
import { MAX_PATTERN_LINE_LENGTH } from "./rules.js";

/** Most replacements suggested on one line. */
export const MAX_FIX_REPLACEMENTS = 20;
/** Longest replaced or inserted text of one replacement. */
export const MAX_FIX_TEXT = 500;

/**
 * The replacement text of one match, with the substitutions of
 * `String.prototype.replace`: `$$`, `$&`, `` $` ``, `$'`, `$1`..`$99` and
 * `$<name>`.
 */
export function expandReplacement(template: string, match: RegExpExecArray, input: string): string {
  let out = "";
  for (let index = 0; index < template.length; index += 1) {
    const char = template[index] as string;
    if (char !== "$" || index + 1 >= template.length) {
      out += char;
      continue;
    }
    const next = template[index + 1] as string;
    if (next === "$") {
      out += "$";
      index += 1;
    } else if (next === "&") {
      out += match[0];
      index += 1;
    } else if (next === "`") {
      out += input.slice(0, match.index);
      index += 1;
    } else if (next === "'") {
      out += input.slice(match.index + match[0].length);
      index += 1;
    } else if (next === "<" && match.groups) {
      const close = template.indexOf(">", index + 2);
      if (close < 0) {
        out += char;
        continue;
      }
      out += match.groups[template.slice(index + 2, close)] ?? "";
      index = close;
    } else if (/[0-9]/.test(next)) {
      const two = template.slice(index + 1, index + 3);
      const groups = match.length - 1;
      if (/^[0-9]{2}$/.test(two) && Number(two) >= 1 && Number(two) <= groups) {
        out += match[Number(two)] ?? "";
        index += 2;
      } else if (Number(next) >= 1 && Number(next) <= groups) {
        out += match[Number(next)] ?? "";
        index += 1;
      } else {
        out += char;
      }
    } else {
      out += char;
    }
  }
  return out;
}

/**
 * The replacements `fix.replace` suggests on one line: every non-empty match
 * of the pattern, left to right. Empty when the pattern does not match the
 * line (the dangerous part of a multi-line statement may sit on another
 * line), when the line is longer than the matcher reads, or when the line or
 * a replacement holds anything the redaction would mask (a suggestion never
 * quotes a credential).
 */
export function lineReplacements(rule: LoadedRule, line: string, lineNumber: number): FixReplacement[] {
  const template = rule.fix?.replace?.with;
  const source = rule.compiled.fixReplace;
  if (template === undefined || !source || line.length > MAX_PATTERN_LINE_LENGTH) return [];
  if (redactText(line) !== line) return [];
  const regex = new RegExp(source.source, source.flags);
  const result: FixReplacement[] = [];
  let match: RegExpExecArray | null;
  while ((match = regex.exec(line)) !== null) {
    if (match[0].length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    const inserted = expandReplacement(template, match, line);
    if (match[0].length > MAX_FIX_TEXT || inserted.length > MAX_FIX_TEXT) return [];
    if (redactText(inserted) !== inserted) return [];
    if (inserted !== match[0]) {
      result.push({
        line: lineNumber,
        startColumn: match.index + 1,
        endColumn: match.index + match[0].length + 1,
        deleted: match[0],
        inserted,
      });
    }
    if (result.length >= MAX_FIX_REPLACEMENTS) break;
  }
  return result;
}

/** Apply replacements of one line (as `lineReplacements` returns them). */
export function applyLineReplacements(line: string, replacements: readonly FixReplacement[]): string {
  let out = "";
  let at = 0;
  for (const item of [...replacements].sort((a, b) => a.startColumn - b.startColumn)) {
    const start = item.startColumn - 1;
    if (start < at) continue;
    out += line.slice(at, start) + item.inserted;
    at = item.endColumn - 1;
  }
  return out + line.slice(at);
}

/** The `fix` of a finding from its rule and the text of the hit line. */
export function suggestFix(rule: LoadedRule, line: string | undefined, lineNumber: number): FindingFix | undefined {
  if (!rule.fix) return undefined;
  const replacements = line === undefined ? [] : lineReplacements(rule, line, lineNumber);
  return {
    description: rule.fix.description,
    ...(rule.fix.description_zh ? { description_zh: rule.fix.description_zh } : {}),
    ...(replacements.length > 0 ? { replacements } : {}),
  };
}
