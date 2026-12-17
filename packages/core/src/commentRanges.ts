/*
 * Comment ranges
 * --------------
 * Which columns of which lines of a source file are inside a comment. Used
 * by the generic secret heuristics only, to lower a match in a comment by
 * one step (`comment-context`): an example in a Javadoc block is not code.
 *
 * This is a small scanner of its own, not the rule lexers: it has to answer
 * for every line of every file the secret scan reads, and a wrong answer
 * costs one confidence step of a heuristic finding, nothing else. It knows
 * string literals (so `"http://x"` starts no comment), `//` and `/* *\/` in
 * the C-like languages and `#` in Python. One pass, linear in the file size.
 */

export type CommentRanges = Map<number, Array<[number, number]>>;

/** A longer line is not looked at (the secret heuristics skip it too). */
export const MAX_COMMENT_LINE_LENGTH = 20_000;

const CLIKE = new Set(["csharp", "java", "javascript", "typescript", "go", "c", "cpp", "rust"]);

/** True when the language has comment syntax this module knows. */
export function hasCommentSyntax(language: string): boolean {
  return CLIKE.has(language) || language === "python";
}

/**
 * Comment ranges of a file: zero-based line number to `[start, end)` column
 * pairs. An empty map for a language this module does not know.
 *
 * `exact` is for the evidence check of verdicts, where a wrong answer refuses
 * real code or accepts a comment: a block comment also goes on to the next
 * line when it opens after code and closes before another one opens, a block
 * that never closes is no comment, and `"""` opens a string in Java and C#.
 * The secret heuristics keep the cheaper rule, so scan results do not change.
 */
export function commentRanges(lines: readonly string[], language: string, exact = false): CommentRanges {
  const ranges: CommentRanges = new Map();
  const python = language === "python";
  if (!python && !CLIKE.has(language)) return ranges;
  const add = (line: number, start: number, end: number): void => {
    if (end <= start) return;
    const list = ranges.get(line);
    if (list) list.push([start, end]);
    else ranges.set(line, [[start, end]]);
  };
  // What is open at the start of a line: a block comment, or a string that
  // may span lines (its closing token).
  let block = false;
  let longString: string | undefined;
  const multilineBacktick = language === "javascript" || language === "typescript" || language === "go";
  const textBlocks = exact && (language === "java" || language === "csharp");
  // `exact`: whether the block opened on a line is closed on a later one.
  let noCloseAfter = Number.POSITIVE_INFINITY;
  const closesLater = (from: number, stopAtOpen: boolean): boolean => {
    if (from >= noCloseAfter) return false;
    for (let next = from + 1; next < lines.length; next += 1) {
      const text = lines[next] as string;
      const close = text.indexOf("*/");
      if (stopAtOpen) {
        const open = text.indexOf("/*");
        if (open >= 0 && (close < 0 || open < close)) return false;
      }
      if (close >= 0) return true;
    }
    if (!stopAtOpen) noCloseAfter = from;
    return false;
  };
  const js = language === "javascript" || language === "typescript";
  for (let lineNumber = 0; lineNumber < lines.length; lineNumber += 1) {
    const full = lines[lineNumber] as string;
    const line = exact ? full.trimEnd() : full;
    // Minified code or data: nothing on such a line is called a comment, and
    // whatever was open is closed (the secret detectors skip these lines).
    if (line.length > MAX_COMMENT_LINE_LENGTH) {
      block = false;
      longString = undefined;
      continue;
    }
    let index = 0;
    if (block) {
      const close = line.indexOf("*/");
      if (close < 0) {
        add(lineNumber, 0, line.length);
        continue;
      }
      add(lineNumber, 0, close + 2);
      index = close + 2;
      block = false;
    } else if (longString !== undefined) {
      const close = line.indexOf(longString);
      if (close < 0) continue;
      index = close + longString.length;
      longString = undefined;
    }
    while (index < line.length) {
      const char = line[index] as string;
      if (python) {
        if (char === "#") {
          add(lineNumber, index, line.length);
          break;
        }
        if (char === '"' || char === "'") {
          const triple = char.repeat(3);
          if (line.startsWith(triple, index)) {
            const close = line.indexOf(triple, index + 3);
            if (close < 0) {
              longString = triple;
              break;
            }
            index = close + 3;
            continue;
          }
          index = closeOfString(line, index, char);
          continue;
        }
        index += 1;
        continue;
      }
      // A backslash outside a string escapes the next character (a regular
      // expression literal, a line continuation): neither opens anything.
      if (char === "\\") {
        index += 2;
        continue;
      }
      // `[/` is inside a regular-expression character class (`/[/*]/`): no
      // comment starts there. (`\/` was skipped above: `/https?:\/\//`,
      // `/\/*$/`.)
      const inRegex = index > 0 && line[index - 1] === "[";
      if (char === "/" && line[index + 1] === "/" && !inRegex) {
        add(lineNumber, index, line.length);
        break;
      }
      if (char === "/" && line[index + 1] === "*" && !inRegex) {
        const close = line.indexOf("*/", index + 2);
        if (close < 0 && exact) {
          const first = line.slice(0, index).trim() === "";
          block = closesLater(lineNumber, !first);
          // Not closed: not a comment (a glob in a string or a regular expression).
          if (block || !first) add(lineNumber, index, line.length);
          break;
        }
        if (close < 0) {
          add(lineNumber, index, line.length);
          // Carried to the next lines only when the comment opens the
          // line. `/*` after code that does not close on its line is as
          // often a division after a regular expression, a glob in JSX
          // text or a piece of a raw string as it is a comment, and a
          // wrong guess would call the rest of the file a comment.
          block = line.slice(0, index).trim() === "";
          break;
        }
        add(lineNumber, index, close + 2);
        index = close + 2;
        continue;
      }
      // A regular expression may hold a quote: `/"/g` opens no string.
      if (exact && js && char === "/") {
        const close = closeOfRegex(line, index);
        if (close > 0) {
          index = close;
          continue;
        }
      }
      if (exact && language === "rust") {
        // A character, not a string: '"' and '\"'.
        const quoted = /^'(?:\\.|[^\\'])'/.exec(line.slice(index, index + 4));
        if (quoted) {
          index += quoted[0].length;
          continue;
        }
        if (char === '"') {
          const hashes = /\br(#{0,20})$/.exec(line.slice(Math.max(0, index - 22), index));
          const token = hashes ? `"${hashes[1]}` : '"';
          const close = hashes ? line.indexOf(token, index + 1) + token.length : closeOfString(line, index, char);
          if (hashes ? close < token.length : close > line.length) {
            longString = token;
            break;
          }
          index = close;
          continue;
        }
      }
      if (textBlocks && line.startsWith('"""', index)) {
        const close = line.indexOf('"""', index + 3);
        if (close < 0) {
          longString = '"""';
          break;
        }
        index = close + 3;
        continue;
      }
      if (char === '"') {
        // C# verbatim string: no backslash escapes, `""` is a quote.
        if (language === "csharp" && index > 0 && (line[index - 1] === "@" || (line[index - 1] === "$" && line[index - 2] === "@"))) {
          let close = index + 1;
          while (close < line.length) {
            if (line[close] === '"') {
              if (line[close + 1] === '"') close += 2;
              else break;
            } else close += 1;
          }
          if (exact && close >= line.length) {
            longString = '"';
            break;
          }
          index = close + 1;
          continue;
        }
        index = closeOfString(line, index, char);
        continue;
      }
      if (char === "`" && multilineBacktick) {
        const close = closeOfString(line, index, char);
        if (close > line.length) {
          longString = "`";
          break;
        }
        index = close;
        continue;
      }
      if (char === "'") {
        // A character literal or a JavaScript string; a Rust lifetime or an
        // apostrophe with no close nearby is skipped as one character.
        // The search for the close is bounded, so a line of lone quotes
        // costs a constant per quote.
        const close = closeOfString(line, index, char, js ? 4000 : 12);
        index = close <= line.length ? close : index + 1;
        continue;
      }
      index += 1;
    }
  }
  return ranges;
}

/**
 * Index after the regular expression literal that starts at `open`, or 0
 * when the `/` is more likely a division (it follows a value) or the literal
 * does not end on the line.
 */
function closeOfRegex(line: string, open: number): number {
  const before = line.slice(Math.max(0, open - 20), open).trimEnd();
  if (before !== "" && !/(?:[(,=:[!&|?{};+>]|\b(?:return|typeof|case))$/.test(before)) return 0;
  let inClass = false;
  for (let index = open + 1; index < line.length; index += 1) {
    const char = line[index];
    if (char === "\\") index += 1;
    else if (char === "[") inClass = true;
    else if (char === "]") inClass = false;
    else if (char === "/" && !inClass) return index + 1;
  }
  return 0;
}

/**
 * Index after the quote that closes the string opened at `open`; one past
 * `line.length + 1` when the line ends first.
 */
function closeOfString(line: string, open: number, quote: string, maxLength = Number.POSITIVE_INFINITY): number {
  let index = open + 1;
  const stop = Math.min(line.length, open + 1 + maxLength);
  while (index < stop) {
    const char = line[index];
    if (char === "\\") {
      index += 2;
      continue;
    }
    if (char === quote) return index + 1;
    index += 1;
  }
  return line.length + 2;
}

/** True when the column of the line is inside a comment. */
export function inComment(ranges: CommentRanges, line: number, column: number): boolean {
  return ranges.get(line)?.some(([start, end]) => column >= start && column < end) === true;
}
