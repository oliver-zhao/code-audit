/**
 * The wrapper's delimiters are runs of three angle brackets. Repository text
 * must never contain such a run, whatever it is spelt with: a run of three or
 * more `<` (or `>`) is replaced, also when the brackets are look-alikes
 * (fullwidth, guillemets, mathematical and CJK angle brackets, anything NFKC
 * maps to `<` / `>`) and when invisible characters (zero-width, soft hyphen,
 * bidi controls, combining marks, variation selectors) sit between them.
 * Only wrapContent's own delimiters contain such a run.
 */
const LEFT_ANGLES = new Set(["<", "\u2039", "\u00ab", "\u2329", "\u3008", "\u27e8", "\u276e", "\u276c", "\u02c2", "\u1438", "\ufe64", "\uff1c", "\u29fc", "\u27ea", "\u300a", "\u226a", "\u22d8", "\u2a7d", "\u2264", "\u2a79"]);
const RIGHT_ANGLES = new Set([">", "\u203a", "\u00bb", "\u232a", "\u3009", "\u27e9", "\u276f", "\u276d", "\u02c3", "\u1433", "\ufe65", "\uff1e", "\u29fd", "\u27eb", "\u300b", "\u226b", "\u22d9", "\u2a7e", "\u2265", "\u2a7a"]);
const INVISIBLE = /^[\p{M}\p{Cf}\u00ad\u034f\u115f\u1160\u180e\u3164\ufe00-\ufe0f\uffa0]$/u;

function angleOf(char: string): "<" | ">" | undefined {
  if (LEFT_ANGLES.has(char)) return "<";
  if (RIGHT_ANGLES.has(char)) return ">";
  const folded = char.normalize("NFKC");
  if (folded === "<" || LEFT_ANGLES.has(folded)) return "<";
  if (folded === ">" || RIGHT_ANGLES.has(folded)) return ">";
  return undefined;
}

const ANGLE_RUN_REPLACEMENT: Record<"<" | ">", string> = { "<": "(lt x3)", ">": "(gt x3)" };

export function neutralizeMarkers(text: string): string {
  if (!/[^\x20-\x3b=?-\x7e\n\t]/.test(text) && !/<<<|>>>/.test(text)) return text;
  const chars = [...text];
  let out = "";
  let index = 0;
  while (index < chars.length) {
    const char = chars[index] as string;
    const angle = angleOf(char);
    if (angle === undefined) {
      out += char;
      index += 1;
      continue;
    }
    // The run: brackets of this direction with invisible characters between them.
    let end = index;
    let count = 0;
    let last = index;
    while (end < chars.length) {
      const next = chars[end] as string;
      if (angleOf(next) === angle) {
        count += 1;
        last = end;
      } else if (!INVISIBLE.test(next)) {
        break;
      }
      end += 1;
    }
    if (count >= 3) {
      out += ANGLE_RUN_REPLACEMENT[angle];
      index = last + 1;
    } else {
      out += chars.slice(index, last + 1).join("");
      index = last + 1;
    }
  }
  return out;
}
