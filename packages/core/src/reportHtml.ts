import { renderMarkdown, type ReportContext } from "./report.js";

/**
 * report.html: the Markdown report as one self-contained page.
 *
 * The page is built from the text `renderMarkdown` produces, so it has the
 * same sections, numbers and wording as report.md and cannot disagree with
 * it. The converter below reads only the Markdown constructs that renderer
 * writes (headings, paragraphs, block quotes, pipe tables, flat lists, `~~~`
 * code blocks, `**strong**`, code spans, backslash escapes and the
 * `<details>` / `<summary>` lines); it is not a general Markdown parser.
 *
 * Security: the report carries text from the audited repository. Every
 * character that reaches the page goes through `safeChar` or is a known
 * character reference, so no tag, attribute or URL can come from the
 * Markdown text: the only elements are the ones written here, and the only
 * links are the ones to the page's own sections. The page has no script and
 * no external resource, and its Content-Security-Policy refuses both in case
 * a browser is given a modified copy.
 */

const ENTITY = /^&(?:amp|lt|gt|quot|#\d{1,7});/;

function safeChar(char: string): string {
  switch (char) {
    case "&":
      return "&amp;";
    case "<":
      return "&lt;";
    case ">":
      return "&gt;";
    case '"':
      return "&quot;";
    case "'":
      return "&#39;";
    default:
      return char;
  }
}

/**
 * Text that is already entity-encoded by the Markdown renderer (code blocks,
 * `<summary>` text): the known references pass, everything else is encoded.
 */
function safeEncoded(text: string): string {
  let out = "";
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index] as string;
    if (char === "&") {
      const entity = ENTITY.exec(text.slice(index, index + 12));
      if (entity) {
        out += entity[0];
        index += entity[0].length - 1;
        continue;
      }
    }
    out += safeChar(char);
  }
  return out;
}

const ESCAPABLE = /[!-/:-@[-`{-~]/;

/** Inline Markdown of one line: escapes, code spans, `**strong**`. */
function inline(text: string): string {
  let out = "";
  let strong = false;
  let code = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index] as string;
    const next = text[index + 1];
    if (char === "\\" && next !== undefined && ESCAPABLE.test(next)) {
      out += safeChar(next);
      index += 1;
    } else if (char === "`") {
      out += code ? "</code>" : "<code>";
      code = !code;
    } else if (!code && char === "*" && next === "*") {
      out += strong ? "</strong>" : "<strong>";
      strong = !strong;
      index += 1;
    } else if (char === "&") {
      const entity = ENTITY.exec(text.slice(index, index + 12));
      if (entity) {
        out += entity[0];
        index += entity[0].length - 1;
      } else {
        out += "&amp;";
      }
    } else {
      out += safeChar(char);
    }
  }
  if (code) out += "</code>";
  if (strong) out += "</strong>";
  return out;
}

/** Cells of a pipe table row; `\|` does not end a cell. */
function tableCells(line: string): string[] {
  const cells: string[] = [];
  let current = "";
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index] as string;
    if (char === "\\" && index + 1 < line.length) {
      current += char + (line[index + 1] as string);
      index += 1;
    } else if (char === "|") {
      cells.push(current);
      current = "";
    } else {
      current += char;
    }
  }
  cells.push(current);
  // The row starts and ends with a pipe.
  return cells.slice(1, cells.length - 1).map((cell) => cell.trim());
}

const TABLE_SEPARATOR = /^\|(?: *:?-+:? *\|)+$/;
const SEVERITY_WORDS: Readonly<Record<string, string>> = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
  INFO: "info",
};

/** `<strong>CRITICAL</strong>` and the like get a severity colour. */
function markSeverity(html: string): string {
  return html.replace(/<strong>([A-Z]{3,8})<\/strong>/g, (match, word: string) => {
    const level = SEVERITY_WORDS[word];
    return level ? `<strong class="sev sev-${level}">${word}</strong>` : match;
  });
}

export interface HtmlHeading {
  level: number;
  id: string;
  /** Inline HTML of the heading text. */
  html: string;
}

export interface HtmlBody {
  body: string;
  headings: HtmlHeading[];
  /** Plain text of the first level-1 heading. */
  title: string;
}

function plainText(markdown: string): string {
  let out = "";
  for (let index = 0; index < markdown.length; index += 1) {
    const char = markdown[index] as string;
    const next = markdown[index + 1];
    if (char === "\\" && next !== undefined && ESCAPABLE.test(next)) {
      out += next;
      index += 1;
    } else if (char === "`" || (char === "*" && next === "*")) {
      if (char === "*") index += 1;
    } else {
      out += char;
    }
  }
  return out
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&");
}

/** The body of the page from the Markdown text of `renderMarkdown`. */
export function markdownToHtmlBody(markdown: string): HtmlBody {
  const lines = markdown.replace(/\r\n?/g, "\n").split("\n");
  const out: string[] = [];
  const headings: HtmlHeading[] = [];
  let title = "";
  let paragraph: string[] = [];
  let openSection = false;
  let openDetails = 0;

  const flush = (): void => {
    if (paragraph.length === 0) return;
    out.push(`<p>${markSeverity(inline(paragraph.join(" ")))}</p>`);
    paragraph = [];
  };

  let index = 0;
  while (index < lines.length) {
    const line = lines[index] as string;

    // Fenced code: everything up to the closing fence, verbatim.
    if (line.startsWith("~~~")) {
      flush();
      const code: string[] = [];
      index += 1;
      while (index < lines.length && lines[index] !== "~~~") {
        code.push(lines[index] as string);
        index += 1;
      }
      index += 1;
      out.push(`<pre><code>${safeEncoded(code.join("\n"))}</code></pre>`);
      continue;
    }

    if (line.trim() === "") {
      flush();
      index += 1;
      continue;
    }

    const heading = /^(#{1,6}) (.*)$/.exec(line);
    if (heading) {
      flush();
      const level = (heading[1] as string).length;
      const text = heading[2] as string;
      const id = `s${headings.length + 1}`;
      const html = inline(text);
      headings.push({ level, id, html });
      if (level === 1 && !title) title = plainText(text);
      if (level <= 2) {
        while (openDetails > 0) {
          out.push("</details>");
          openDetails -= 1;
        }
        if (openSection) out.push("</section>");
        out.push("<section>");
        openSection = true;
      }
      out.push(`<h${level} id="${id}">${html}</h${level}>`);
      index += 1;
      continue;
    }

    if (line.startsWith(">")) {
      flush();
      const parts: string[][] = [[]];
      while (index < lines.length && (lines[index] as string).startsWith(">")) {
        const text = (lines[index] as string).replace(/^> ?/, "");
        if (text.trim() === "") parts.push([]);
        else (parts[parts.length - 1] as string[]).push(text);
        index += 1;
      }
      const inner = parts
        .filter((part) => part.length > 0)
        .map((part) => `<p>${markSeverity(inline(part.join(" ")))}</p>`)
        .join("");
      const warning = /^<p><strong>/.test(inner);
      out.push(`<blockquote${warning ? ' class="note-strong"' : ""}>${inner}</blockquote>`);
      continue;
    }

    if (line.startsWith("|") && TABLE_SEPARATOR.test(lines[index + 1] ?? "")) {
      flush();
      const header = tableCells(line);
      const aligns = tableCells(lines[index + 1] as string).map((cell) =>
        cell.endsWith(":") ? (cell.startsWith(":") ? "center" : "right") : "",
      );
      const cellAttr = (column: number): string =>
        aligns[column] ? ` class="${aligns[column]}"` : "";
      const rows: string[] = [];
      index += 2;
      while (index < lines.length && (lines[index] as string).startsWith("|")) {
        const cells = tableCells(lines[index] as string);
        rows.push(
          `<tr>${cells.map((cell, column) => `<td${cellAttr(column)}>${markSeverity(inline(cell))}</td>`).join("")}</tr>`,
        );
        index += 1;
      }
      const head = header.some((cell) => cell !== "")
        ? `<thead><tr>${header.map((cell, column) => `<th${cellAttr(column)}>${inline(cell)}</th>`).join("")}</tr></thead>`
        : "";
      out.push(`<div class="table"><table>${head}<tbody>${rows.join("")}</tbody></table></div>`);
      continue;
    }

    const bullet = /^- (.*)$/.exec(line);
    const numbered = /^(\d{1,9})\. (.*)$/.exec(line);
    if (bullet || numbered) {
      flush();
      const ordered = !bullet;
      const pattern = ordered ? /^\d{1,9}\. (.*)$/ : /^- (.*)$/;
      const start = numbered ? Number(numbered[1]) : 1;
      const items: string[] = [];
      while (index < lines.length) {
        const item = pattern.exec(lines[index] as string);
        if (!item) break;
        items.push(`<li>${markSeverity(inline(item[1] as string))}</li>`);
        index += 1;
      }
      const tag = ordered ? "ol" : "ul";
      const startAttr = ordered && start !== 1 ? ` start="${start}"` : "";
      out.push(`<${tag}${startAttr}>${items.join("")}</${tag}>`);
      continue;
    }

    if (line === "<details>") {
      flush();
      out.push("<details>");
      openDetails += 1;
      index += 1;
      continue;
    }
    if (line === "</details>") {
      flush();
      if (openDetails > 0) {
        out.push("</details>");
        openDetails -= 1;
      }
      index += 1;
      continue;
    }
    const summary = /^<summary>(.*)<\/summary>$/.exec(line);
    if (summary && openDetails > 0) {
      flush();
      out.push(`<summary>${safeEncoded(summary[1] as string)}</summary>`);
      index += 1;
      continue;
    }

    if (/^-{3,}$/.test(line)) {
      flush();
      out.push("<hr>");
      index += 1;
      continue;
    }

    paragraph.push(line.trim());
    index += 1;
  }
  flush();
  while (openDetails > 0) {
    out.push("</details>");
    openDetails -= 1;
  }
  if (openSection) out.push("</section>");
  return { body: out.join("\n"), headings, title };
}

const STYLE = `
:root{color-scheme:light dark;--bg:#fff;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--soft:#f6f8fa;--accent:#0969da;
--critical:#a40e26;--high:#bc4c00;--medium:#7d4e00;--low:#0a5c36;--info:#59636e}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;--soft:#151b23;--accent:#4493f8;
--critical:#ff7b72;--high:#ffa657;--medium:#e3b341;--low:#56d364;--info:#9198a1}}
*{box-sizing:border-box}
html{font-size:15px}
body{margin:0;background:var(--bg);color:var(--fg);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",Helvetica,Arial,sans-serif;line-height:1.55}
.layout{display:flex;align-items:flex-start;max-width:1280px;margin:0 auto}
nav{position:sticky;top:0;flex:0 0 250px;max-height:100vh;overflow:auto;padding:24px 16px;border-right:1px solid var(--line);font-size:.9rem}
nav ol{list-style:none;margin:0;padding:0}
nav li{margin:0 0 6px}
nav a{color:var(--fg);text-decoration:none}
nav a:hover{color:var(--accent);text-decoration:underline}
main{flex:1 1 auto;min-width:0;padding:24px 32px 64px}
h1{font-size:1.8rem;margin:0 0 16px;padding-bottom:10px;border-bottom:1px solid var(--line)}
h2{font-size:1.4rem;margin:40px 0 14px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:1.1rem;margin:28px 0 10px}
h4,h5,h6{font-size:1rem;margin:20px 0 8px}
p{margin:0 0 12px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88em;background:var(--soft);border-radius:4px;padding:.1em .35em;overflow-wrap:anywhere}
pre{background:var(--soft);border:1px solid var(--line);border-radius:6px;padding:12px;overflow:auto;margin:0 0 16px}
pre code{background:none;padding:0;font-size:.85rem;overflow-wrap:normal}
blockquote{margin:0 0 16px;padding:8px 14px;border-left:4px solid var(--line);background:var(--soft);color:var(--muted);border-radius:0 6px 6px 0}
blockquote p:last-child{margin-bottom:0}
blockquote.note-strong{border-left-color:var(--high);color:var(--fg)}
.table{overflow-x:auto;margin:0 0 16px}
table{border-collapse:collapse;font-size:.92rem}
th,td{border:1px solid var(--line);padding:6px 10px;text-align:left;vertical-align:top;overflow-wrap:break-word}
th{background:var(--soft);white-space:nowrap}
.right{text-align:right;white-space:nowrap}
.center{text-align:center}
ul,ol{margin:0 0 14px;padding-left:1.6em}
li{margin:2px 0}
hr{border:0;border-top:1px solid var(--line);margin:24px 0}
details{margin:0 0 14px;border:1px solid var(--line);border-radius:6px;padding:8px 12px}
summary{cursor:pointer;font-weight:600}
.sev{font-size:.78em;letter-spacing:.03em;padding:.15em .5em;border-radius:4px;border:1px solid currentColor;white-space:nowrap}
.sev-critical{color:var(--critical)}
.sev-high{color:var(--high)}
.sev-medium{color:var(--medium)}
.sev-low{color:var(--low)}
.sev-info{color:var(--info)}
@media (max-width:900px){.layout{display:block}nav{position:static;max-height:none;border-right:0;border-bottom:1px solid var(--line)}main{padding:16px}}
@media print{nav{display:none}main{padding:0}pre{white-space:pre-wrap}h2,h3{break-after:avoid}pre,table,blockquote{break-inside:avoid}}
`.trim();

/** A complete page around a converted body. */
export function htmlPage(converted: HtmlBody, lang: string): string {
  const title = converted.title || "code-audit";
  const contents = converted.headings
    .filter((heading) => heading.level === 2)
    .map((heading) => `<li><a href="#${heading.id}">${heading.html}</a></li>`)
    .join("");
  const langAttr = lang === "zh" ? "zh-CN" : "en";
  return [
    "<!DOCTYPE html>",
    `<html lang="${langAttr}">`,
    "<head>",
    '<meta charset="utf-8">',
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`,
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="referrer" content="no-referrer">',
    '<meta name="generator" content="code-audit">',
    `<title>${[...title].map(safeChar).join("")}</title>`,
    `<style>${STYLE}</style>`,
    "</head>",
    "<body>",
    '<div class="layout">',
    contents ? `<nav><ol>${contents}</ol></nav>` : "",
    "<main>",
    converted.body,
    "</main>",
    "</div>",
    "</body>",
    "</html>",
    "",
  ]
    .filter((line, position, all) => line !== "" || position === all.length - 1)
    .join("\n");
}

/**
 * report.html of a run: the Markdown report as one self-contained page.
 * `markdown` is the text of `renderMarkdown(context)` when the caller has it.
 */
export function renderHtml(context: ReportContext, markdown: string = renderMarkdown(context)): string {
  return htmlPage(markdownToHtmlBody(markdown), context.lang);
}
