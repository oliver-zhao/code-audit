# Built-in rules

The built-in engine is a pattern matcher: each rule is a set of regular
expressions with metadata, written in YAML under `rules/`. It needs nothing
but Node.js and runs in milliseconds per file. It is not a data-flow engine;
what a rule may claim is limited by what one statement shows (see
[Findings and hotspots](#findings-and-hotspots)).

`code-audit doctor` prints the number of rules your build loads, split into
finding rules and hotspot rules.

## Layout

| Directory | Content |
|---|---|
| `rules/sast/` | Code rules: Python, JavaScript/TypeScript, Java, Go, C/C++, C# (with Razor views and .NET configuration), Rust, PowerShell. |
| `rules/iac/` | Dockerfile, Compose, Kubernetes, Terraform, GitHub Actions. |
| `rules/agent/` | Agent configuration, instruction files and agent supply chain; skills, commands, subagents, their scripts and bundled binaries, and MCP server source (`agent-skills.yml`). |
| `rules/deps/` | Dependency hygiene (installs over plain HTTP, `--trusted-host`, downloads in post-install scripts) in Markdown, JSON, YAML, shell scripts, requirements files, `pip.conf`, `uv.toml` and `.npmrc`. |
| `rules/opengrep/` | Rules in Opengrep/Semgrep syntax, including the Python taint rules. They are **not** loaded by the built-in engine; they are passed to `opengrep` (or `semgrep`) when that tool is installed, and use that tool's schema. |

Every `.yml` / `.yaml` file below the rules directory (except `opengrep/`) is
loaded. `--rules <dir>` or `CODE_AUDIT_RULES_DIR` replaces the whole built-in
rule set with another directory in the same format.

Secret detection (`packages/core/src/secrets.ts`) and dependency advisories
(`sca.ts`) are separate engines and have no rule files.

## How matching works

1. The inventory assigns each file a language from its name
   (`packages/core/src/language.ts`). A rule applies to a file when the
   file's language is in the rule's `languages` and the path passes
   `pathInclude` / `pathExclude`. Files with no language (`unknown`) are
   never matched by rules; secret detection reads every text file whatever
   its language.

   | Language | Files |
   |---|---|
   | `python` | `*.py`, `*.pyw` |
   | `javascript` / `typescript` | `*.js`, `*.jsx`, `*.mjs`, `*.cjs` / `*.ts`, `*.tsx`, `*.mts`, `*.cts` |
   | `java`, `go`, `rust`, `csharp` | `*.java`, `*.go`, `*.rs`, `*.cs` |
   | `c` / `cpp` | `*.c` / `*.h`, `*.cc`, `*.cpp`, `*.cxx`, `*.hpp`, `*.hh`, `*.hxx` |
   | `razor` | `*.cshtml`, `*.razor` |
   | `template` | HTML and server-side templates: `*.html`, `*.htm`, `*.jinja`, `*.jinja2`, `*.j2`, `*.njk`, `*.twig`, `*.vue`, `*.svelte`, `*.ejs`, `*.hbs`, `*.handlebars`, `*.mustache` |
   | `shell` | `*.sh`, `*.bash`, `*.zsh`, `*.ksh` (not `Makefile`, not extension-less scripts) |
   | `powershell` | `*.ps1`, `*.psm1`; a `#!` `pwsh` script without an extension only inside a [skill or plugin tree](#skill-and-plugin-trees). Matched one physical line at a time. |
   | `dockerfile` | `Dockerfile`, `Dockerfile.*`, `*.dockerfile` |
   | `yaml` | `*.yml`, `*.yaml`, and Terraform `*.tf`, `*.tfvars` |
   | `json` | `*.json`, `*.jsonc` |
   | `toml` | `*.toml` (`Cargo.toml`, `pyproject.toml`, `uv.toml`, `.codex/config.toml`) |
   | `ini` | `*.ini`, `*.cfg`, `.npmrc`, `.yarnrc`, `.pypirc`, `pip.conf` |
   | `properties` | `*.properties` |
   | `requirements` | pip `requirements*.txt` / `constraints*.txt` (also `*.in`) and `requirements/*.txt` |
   | `xml` | `*.xml` (Maven, MyBatis mappers, Spring contexts) and .NET `*.config` |
   | `markdown` | `*.md`, `*.mdx`, Cursor `*.mdc`, and the agent instruction files `.cursorrules`, `.windsurfrules`, `.clinerules`, `.rules` |

   Source languages and `template` files are reported in category `sast`,
   the rest in category `config`.
2. The file is split into **units**:
   - **Python**: a unit is one *logical line*: a statement that spans
     several lines (open brackets, backslash continuation) is one unit;
     comments, docstrings and statements that are only a string are removed;
     the header of a `def` / `class` statement and `import` statements are
     not matched unless the rule sets `matchDeclarations`.
   - **C-family languages** (C#, Java, JavaScript/TypeScript, Go, C/C++,
     Rust): one lexer (`packages/core/src/lexers/clike.ts`) with each
     language's string and comment syntax (JavaScript template and regex
     literals, Go raw strings, C++ raw strings, Rust raw strings, nested
     comments and lifetimes, Java text blocks, C# verbatim, interpolated and
     raw strings). Comments are blanked (columns stay those of the physical
     line), string text is kept, and a unit is one statement: it stays open
     while a `(` or `[` is open (in all but C#, also an object or struct
     literal passed as an argument, `f({ ... })`), and across a line break
     next to a binary operator, `=`, `=>`, `.` or `?:` (a method chain
     `\n  .arg(x)` joins). C/C++ preprocessor directives (with their `\`
     continuation lines) are units of their own; C# directives are not code.
     Rust `#[cfg(test)] mod ... { }` modules are test code: findings there
     are lowered like findings in a test path (a line that also holds code
     after the module's closing brace is not). A Java line whose comment or
     string holds a `\uXXXX` escape that javac could turn into live code is
     also matched as written. In JavaScript, `//` and `/*` in JSX text
     (`<a>see http://x</a>`) are text.
   - **Dockerfile**: an instruction continued with `\` (or the character of
     an `# escape=` parser directive at the start of the file) is one unit,
     and comment lines are blank.
   - **Shell** scripts and the fenced shell blocks of **Markdown** files
     (info string `sh`, `bash`, `shell`, `console`, ... or none): a command
     continued with a trailing backslash is also matched as one unit, with
     the backslash and the line break read as blanks, in addition to its
     physical lines (`aws s3 \` followed by `cp ~/.ssh s3://b` is one
     command). Indented code blocks (four spaces or a tab) are joined the
     same way.
   - **XML**: `<!-- -->` comments are blanked and a start tag that spans
     several lines is one unit. **Razor**: `@* *@` comments are blanked;
     every line is its own unit.
   - **Every other language** (including `template`, `shell`, `toml`, `ini`,
     `properties`, `requirements`, `markdown`, `yaml` and `json`): a unit is
     one physical line, matched as written (HTML comments in templates are
     not blanked).

   The physical lines of a unit are joined with a line break, so a pattern
   anchored at a line start needs the `m` flag (and `[ \t]*` rather than
   `\s*` after `^`). `codeOnly` takes effect only where the lexer knows
   string literals (Python and the C-family languages); elsewhere it changes
   nothing.
3. In each unit, `pattern` (or the first entry of `patterns`) locates
   matches; **every** match is reported, at the line where it starts. With
   `patterns`, all other entries must match the same unit too (for long
   statements: the same call expression). `notPattern` discards a match when
   it matches the expression around it (Python, C#), or the physical lines
   of the match and the expression around it (the other C-family languages,
   whose rules were written for one line at a time; on a single-line
   statement that is the whole line).
4. `filePattern` / `fileAbsentPattern` gate the rule for a file: at least
   one line must match `filePattern`, and no line may match
   `fileAbsentPattern`.
5. Rules with `withinKeys` (`languages: [yaml]` or `[json]`) are matched
   against the *values* of the named mapping keys of the parsed document, so
   anchors, aliases, quoted keys and block scalars cannot hide a value. A
   file that does not parse is matched line by line, with a warning.
6. Rules with `withinFrontmatter` (`languages: [markdown]`) are matched
   against the values of the named keys of the YAML front matter: the
   block between a first line that is exactly `---` and the next line that
   is exactly `---` (skills, commands and subagents keep `name`,
   `description` and `allowed-tools` there). The block is parsed like a
   `withinKeys` file (block scalars, quoting and escapes cannot hide a value)
   and a hit is reported at the line of the value. A file without front
   matter is not matched. Hosts read front matter more leniently than YAML
   (an unquoted `: ` in a description, `globs: **` in a Cursor rule), so a
   block that does not parse is read line by line instead: a `key: value`
   line (also indented, with a quoted key or a fullwidth colon) and the lines
   below it that are indented deeper, or a one-line flow mapping
   (`{description: ...}`). Front matter that is
   not closed within 2,000 lines is not matched. Both cases are counted in
   one warning per scan that names the first files. These rules are not
   prefiltered.
7. Rules with `withinMcpDescriptions` (`javascript`, `typescript`, `python`)
   are matched against the tool and parameter descriptions of MCP servers
   (`packages/core/src/mcpDescriptions.ts`), not against lines: every string
   argument of a `.tool(`, `registerTool(` or `.describe(` call (Python: also
   `add_tool(` and the arguments of an `@x.tool(...)` decorator), every
   `description` value (`description: "..."`, `description="..."`,
   `"description": "..."`), and the docstring of a function decorated with
   `@<name>.tool` or `@tool`. Comments and other strings are never read.
   Escape sequences are decoded (`\u200b`, `\u{202e}`, `\x20`), because the
   model receives the decoded text, and string literals joined with `+` (or
   written next to each other in Python) are one description. A file is
   read only when it imports the SDK (`@modelcontextprotocol/sdk`,
   `from mcp...`, `FastMCP`) or uses one of the registration forms
   (case-sensitive), so a tool module without the import is covered. Rules
   with `withinMcpStrings` see every other string literal of such a file
   (the agent rules report those without `malicious-intent`: the instruction
   variant at medium severity and low confidence, the invisible-character
   variant only when the character sits next to other text and not inside a
   `[...]` character class with a range). Arguments of `RegExp(`,
   `re.compile(`, `re.sub(`, `.replace(`, `.test(` and similar calls are
   patterns, not text, and are not read as strings. A description is
   examined up to 1 MiB. A constant imported from a module that is itself
   not an MCP file is not followed.
8. Hits of rules that share a `group` and overlap in one expression collapse
   into one result: the one with the highest confidence, then severity, then
   `groupPriority` (default 0). New rules that share a group with a released
   rule have a negative priority, so a line the released rule already
   reported keeps its rule id and fingerprint. This is how a specific rule
   and its API-only fallback avoid double reporting.
9. A comment `code-audit:ignore <rule-id>[, <rule-id>...] -- <reason>`
   suppresses the hit of a named rule (`*` matches any rule) when it is
   - on the matched line, on the first line of the statement, or on any
     other physical line of the expression the match belongs to (a
     multi-line call may carry it on its first, last or any other line; a
     trailing ignore on one element of a multi-line array or argument list,
     other than the statement's first line, applies to that element only),
     or
   - on a line of its own (nothing but the comment) right before the
     matched line, the expression or the unit. A trailing comment after code
     belongs to its own line, not to the statement below it.

   In the C-family languages only real comments count: the same text inside
   a string literal suppresses nothing.

   Suppression is applied after a group is resolved: when the hit that
   would be the group's result for an expression is suppressed, that
   expression produces no result, and the next-best rule of the group does
   not surface in its place. An ignore that names only a lower-ranked rule
   of the group does not suppress a higher-ranked hit (if the call later
   gains a request value, the specific finding is reported). Suppressed hits
   are listed in the report; `--no-inline-ignore` (and `--untrusted`)
   disables the comments.

**Literal prefilter.** When the rules are loaded, the engine derives from
each rule's patterns a set of literal strings of which every match must
contain one (`\bstrcpy\s*\(` needs `strcpy`; `(?:Process\.Start|ShellExecute)`
needs one of the two; lower-cased for a case-insensitive rule). One pass over
each file finds which of these literals it contains, and a rule none of whose
literals occurs in the file is not run on it. The derivation is conservative:
a pattern construct it does not fully understand, the `u` flag, non-ASCII
text in a case-insensitive pattern, literals shorter than three characters
or too many alternatives give the rule no prefilter, and it runs on every
unit as before. Rules with `withinKeys` are never prefiltered. A test checks,
for every built-in rule, every fixture line and adversarial variants of
them, that a line the prefilter rules out is never matched by the rule, and
that scans of the fixtures are identical with and without the prefilter. Rule
authors need do nothing; the prefilter only removes work.

Limits that keep matching bounded: a line longer than 2,000 characters is
matched in windows, a statement longer than 200 lines is split, each
file has a time budget of 5 seconds, and at most 100 matches per line and
rule are reported. Whenever one of these limits is hit the run gets a warning
naming the file and line. The Python lexer fails open: when it cannot tell
whether text is code or a string, the region is matched again as plain lines;
so does the C-family lexer (a string not closed on its line, a file that ends
inside a comment or an open bracket, a declaration inside an open `(`), with a
warning naming the language, file and lines (the first five regions of a
file one by one, the rest counted in one warning; a rule scan lists at most
1,000 warnings and counts the others).

## Skill and plugin trees

A directory that holds `SKILL.md` (in any case, also as a symbolic link),
`plugin.json` or `.claude-plugin/plugin.json` is the root of a skill or
plugin tree, and so is the audit root when it holds one. A `SKILL.md` that
is a symbolic link starts a tree too. Any instruction file (`SKILL.md`,
`CLAUDE.md`, `AGENTS.md`, subagents, commands, `.cursorrules` and the other
instruction paths, also those of a tree) that is a symbolic link to a text
file inside the audit root is read through the link, under the link's path
(with a warning); one that points outside the root is not read, and the run
gets a warning. The inventory records for every file inside a tree the nearest tree root
(`skillTreeRoot`). Inside a tree:

- a rule with `inSkillTree` also applies to a file whose path relative to the
  tree root matches it (`true` for every file), whatever `pathInclude` says;
  the agent rules use this for `SKILL.md`, `agents/*.md`, `commands/*.md` and
  `skills/**/*.md` (instruction files), for scripts and for package
  configuration, so a repository that is itself a skill or plugin is
  covered;
- an extensionless file is classified by its `#!` line (`sh`, `bash`, `zsh`,
  `python`, `node`, `pwsh`, ...) and a `.fish` script is read as shell
  (`.ps1` / `.psm1` are `powershell` everywhere);
- `bin/` is read like source (it holds the commands' scripts), not skipped as
  build output.

## Binary files in skills and plugins

The inventory does not read binary files (a binary extension, a NUL byte in
the first 8 KiB, more than 1 MiB). For files inside a skill or plugin
directory it keeps a list instead: path, size and the first 8 bytes of the
file (16 for a `.pyc` in `__pycache__/`), nothing more. A directory counts as a skill or plugin directory when
its path contains `skills/`, `plugins/<name>/`, `.claude/`, `.codex/`,
`.agents/`, `.opencode/` or `.claude-plugin/`, or when it or a parent holds a
`SKILL.md` file or a `.claude-plugin/` directory. Inside such a directory the
list also holds

- the files of default-excluded directories (`__pycache__/`, `build/`,
  `dist/`, `node_modules/`, `.venv/`, `.git/`, ...) that have a binary
  extension, sit in `__pycache__/` or have an executable header; only
  `node_modules/`, `.venv/`, `venv/`, `.git/`, `.audit/` and `.code-audit/`
  directly in the audit root are left out, and
- text files whose header is an ELF, Mach-O, WebAssembly or zip header.

At most 10,000 files are listed, and at most 20,000 entries of excluded
directories are looked at per tree. A tree that reaches a limit is listed in
`binaryListIncomplete` of `coverage.json` (the tree root, `""` for the audit
root) and the run gets a warning: a verdict on that package must not say it
was fully scanned. For a `.pyc` in `__pycache__/` the list also says whether
it stands for its source (`sourcePresent`): the source module (`<name>.py`
next to the directory) exists, the header (16 bytes are read for this) is
timestamp-based (flags word 0, PEP 552), and the recorded source size equals
the size of the `.py` file. A hash-based `.pyc`, which CPython may load
without checking the source, or a size mismatch does not count. The header is
classified (`elf`, `mach-o`, `mach-o-universal`, `java-class`, `pe`, `wasm`,
`python-bytecode`, `zip`, common archive, image and font formats, `text`
for printable UTF-8 such as a text file over the size limit, `empty`, or
`unknown`). The two-letter headers `MZ` and `BM` count only when the bytes
are not printable text.

Rules with `languages: [binary]` match this list, not text: `pathInclude` and
`pathExclude` as usual, `pattern` and `notPattern` against the path, and
`fileMagic` against the header, `fileType` against the classified type, and
`sourcePresent` against the `.pyc` source check. A hit is reported at line 1 with the evidence
`binary file (<type>, <size> bytes)`; hits of one `group` on one file
collapse into one. Text-only fields (`patterns`, `filePattern`, `withinKeys`,
`rawLines`, ...) are rejected for binary rules.

## Rule file schema

A rule file is a YAML mapping with a `rules` list (or the list itself at top
level) and an optional `definitions` map:

```yaml
version: 1            # informational
definitions:          # optional: named regex fragments, referenced as {{NAME}}
  REQ: '\brequest\.(?:args|form|json)\b'
rules:
  - id: py-example-eval-request
    title: Python eval of request data
    severity: critical
    confidence: high
    kind: finding
    cwe: CWE-95
    owasp: A03:2021
    languages: [python]
    pattern: '\beval\(\s*{{REQ}}'
    codeOnly: true
    group: py-eval
    message: Request data is evaluated as Python code.
    remediation: Parse the value instead of evaluating it (ast.literal_eval for literals).
```

`definitions`: names must look like `REQUEST_VALUE` (`[A-Z][A-Z0-9_]*`). A
definition may use definitions that appear before it. `{{NAME}}` is expanded
in every regular-expression field; an unknown name is a load error.

Rule fields (this list is checked against the loader's schema, `RULE_FIELDS`
in `packages/core/src/rules.ts`, by a test):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Unique id: lowercase letters, digits and dashes, starting with a letter or digit. Used in reports, ignore entries and fingerprints; do not rename a released rule. |
| `title` | string | yes | Short title shown in reports. |
| `title_zh` | string | no | Chinese title (`--lang zh`). |
| `severity` | `critical` \| `high` \| `medium` \| `low` \| `info` | yes | Impact if the candidate is real. |
| `confidence` | `high` \| `medium` \| `low` | yes | How much the matched statement itself proves. See the policy below. |
| `kind` | `finding` \| `hotspot` | no (default `finding`) | A hotspot is a reading-list entry and is never counted. |
| `cwe` | string `CWE-<number>` | yes | Weakness id. |
| `owasp` | string | no | OWASP Top 10 reference, for example `A03:2021`. |
| `languages` | list, at least one of `csharp`, `java`, `javascript`, `typescript`, `python`, `go`, `c`, `cpp`, `rust`, `razor`, `template`, `shell`, `powershell`, `dockerfile`, `yaml`, `json`, `toml`, `ini`, `properties`, `requirements`, `xml`, `markdown`, or exactly `[binary]` | yes | File languages the rule applies to (see the table above). Terraform files are `yaml`. `binary` makes a [binary rule](#binary-files-in-skills-and-plugins). |
| `pattern` | regex | one of `pattern` / `patterns` (binary rules: optional) | The locator. In a binary rule it is matched against the file's path. |
| `patterns` | list of regex | one of `pattern` / `patterns` | The first entry is the locator; all others must also match (AND). Mutually exclusive with `pattern`. |
| `notPattern` | regex | no | Discards a match when it matches the expression around it. |
| `pathInclude` | regex | no | The rule applies only to paths (relative, `/`-separated) that match. Case-sensitive. |
| `pathExclude` | regex | no | The rule does not apply to paths that match. Case-sensitive. |
| `filePattern` | regex | no | The rule applies only to files in which at least one line matches (flags `im`). |
| `fileAbsentPattern` | regex | no | The rule does not apply to files in which any line matches (flags `im`). |
| `flags` | string of `i`, `m`, `s`, `u`, `y` | no (default `i`) | Flags for `pattern`, `patterns` and `notPattern`. Give `flags: ""` for a case-sensitive rule. |
| `group` | string (same form as `id`) | no | Overlapping hits of rules in one group produce one result. |
| `matchDeclarations` | boolean | no | Python: also match `def` / `class` headers and `import` statements. |
| `redactEvidence` | boolean | no | The match is a credential: mask it in every output. With a capture group named `secret` only that group is masked. Required for every rule that matches a credential literal. With `withinKeys` the matched text is looked up on the lines of the value; when it is not written there as matched (escapes, folding), the whole line is masked. |
| `codeOnly` | boolean | no | Python and the C-family languages (C#, Java, JavaScript/TypeScript, Go, C/C++, Rust): ignore a match that starts inside a string literal or a JavaScript regex literal (for API-call rules). No effect in other languages. |
| `withinKeys` | list of YAML keys | no | YAML or JSON only (`languages: [yaml]` or `[json]`, not mixed): match inside the values of these mapping keys. |
| `withinFrontmatter` | list of YAML keys | no | Markdown only (`languages: [markdown]`): match inside the values of these keys of the file's YAML front matter. Mutually exclusive with `withinKeys`. |
| `rawLines` | boolean | no | Python and the C-family languages: match the physical lines as written, comments, docstrings and string text included, instead of the lexed statements. No effect in other languages. |
| `minBlankLinesBefore` | integer | no | Keep a match only when at least this many lines that show nothing come right before its line, and the matched line itself shows something. A line shows nothing when it holds only blanks of any script (including U+00A0, U+2800, U+3000, U+3164, zero-width characters), `&nbsp;`-style entities, `<br>` or empty paragraph tags, HTML comments, or up to three faint marks such as `.`, `..` or `\| \|` (brackets and dashes are visible). |
| `fileMagic` | list of upper-case hex strings (1 to 8 bytes) | no | Binary rules only (`languages: [binary]`): the file must start with one of these byte sequences, for example `7F454C46`. |
| `fileType` | list of header types | no | Binary rules only: the classified header type must be one of these (`elf`, `mach-o`, `pe`, `wasm`, `python-bytecode`, `zip`, `gzip`, ...; see [Binary files](#binary-files-in-skills-and-plugins)). |
| `sourcePresent` | boolean | no | Binary rules only: `true` matches only a `.pyc` in `__pycache__/` whose source module exists; `false` matches every file except such a `.pyc`. |
| `inSkillTree` | `true` or regex | no | Also apply the rule to files inside a skill or plugin tree whose path relative to the tree root matches (see [Skill and plugin trees](#skill-and-plugin-trees)), in addition to `pathInclude`. Not for binary rules. |
| `groupPriority` | integer (-100 to 100) | no | Breaks a tie of confidence and severity within a `group`: the higher value wins (default 0). |
| `withinMcpDescriptions` | boolean | no | JavaScript, TypeScript, Python only: match only inside MCP tool and parameter descriptions (see How matching works). |
| `withinMcpStrings` | boolean | no | Like `withinMcpDescriptions`, for every other string literal of the same (non-test) files: constants, `dedent(...)` arguments, joined arrays, `__doc__` assignments, the literals inside template holes. Comments are never read. Mutually exclusive with `withinMcpDescriptions`. |
| `message` | string | yes | What was found and why it matters. |
| `message_zh` | string | no | Chinese message. |
| `remediation` | string | yes | How to fix it. |
| `remediation_zh` | string | no | Chinese remediation. |
| `references` | list of strings | no | Links or identifiers. |
| `tags` | list of strings (same form as `id`) | no | Classification labels, copied to the `tags` of every finding of the rule; when several rules of a `group` match one expression, the reported finding carries the union of their tags. Defined tags: `malicious-intent` — a match is evidence of hostile intent rather than a careless mistake (data exfiltration, persistence, decode-and-execute, tool poisoning). The skill-package verdict treats such a match as "do not install". Unknown tags are allowed and ignored. |
| `fix` | mapping | no | How to fix a match: `description` (required, for the agent that writes the patch), `description_zh`, and optionally `replace: { pattern, with }`, a regular-expression replacement suggested for the physical line the hit is reported on. See [Fix templates](#fix-templates). Not with `redactEvidence` (a credential line is never quoted) and, for `replace`, not in a binary rule. |
| `residue` | list of strings (2-100 characters, at most 40) | no | Literal tokens of the API or setting the rule is about (`yaml`, `load`, `verify`), matched as words, case-insensitively. When `verify-fix` no longer detects a finding of the rule, a residue token near the original lines (or an alias or dynamic lookup of one in the file) is reported as a residue warning. Without it the rule's prefilter literals are used. |
| `residueSafe` | list of regex (flag `i`, at most 20) | no | The safe forms of the API the rule is about (`yaml\.safe_load\(`, `verify\s*=\s*True`): a residue token inside a match of one of them does not count as residue, so the rule's own recommended fix passes `verify-fix`. Aliasing and indirection still count. A plain module import (`import yaml`) never counts, for every rule. Rules whose fix removes the API (no safe form to name) leave it out. |
| `confidenceByMatch` | list of `{pattern, confidence, message?, message_zh?}` (at most 10) | no | Per-hit confidence: the first entry whose `pattern` (the rule's `flags`) matches the hit's evidence line sets the confidence (and the message) of that finding; otherwise the rule's `confidence` applies. Group resolution still uses the rule's confidence. Example: `py-yaml-load` is high, but a bare `yaml.load(x)` without a `Loader` is low (PyYAML 6 rejects the call). |

A file that does not parse, a rule that fails the schema, an invalid regular
expression, an unknown `{{NAME}}` or a duplicate `id` stops the scan with exit
code 2 and a message naming the file and the rule index. Fields that are not
in the table are ignored.

## Fix templates

A rule may say how a match is fixed:

```yaml
    fix:
      description: Use yaml.safe_load (or yaml.safe_load_all) and drop any Loader argument.
      description_zh: 改用 yaml.safe_load（或 yaml.safe_load_all），并去掉 Loader 参数。
      replace:
        pattern: '\byaml\.(?:load|unsafe_load|full_load)(?<all>_all)?\s*\((?<args>(?:[^()\n]|\([^()\n]{0,200}\)){0,300}?)(?:,\s*Loader\s*=\s*(?:yaml\.)?\w+\s*)?\)'
        with: 'yaml.safe_load$<all>($<args>)'
```

- `description` is copied to every finding of the rule (`fix.description` in
  findings.json, `properties.fix` in SARIF when there is no replacement).
- `replace` is applied, as a suggestion, to the **physical line the hit is
  reported on** and nowhere else: every non-empty match of `pattern` (the
  rule's `flags` plus `g`; `{{NAME}}` definitions are expanded) is replaced
  by `with`, in the syntax of JavaScript's `String.prototype.replace` (`$1`,
  `$<name>`, `$&`, `$$`). The finding gets `fix.replacements` (line, 1-based
  start and end column in UTF-16 code units, the replaced and the inserted
  text), and SARIF gets a `fixes` entry with one `artifactChanges` item whose
  `replacements` hold `deletedRegion` and `insertedContent`.
- code-audit never writes the suggestion to a file. When the dangerous part
  of a multi-line statement is on another line than the one reported, when
  the line is longer than 2,000 characters, or when the line or the inserted
  text holds anything the redaction would mask, the finding has the
  description only. At most 20 replacements per line, each at most 500
  characters.
- A replacement is mechanical: it can change behaviour (`shell=False` needs
  the command as a list, `yaml.safe_load` refuses Python tags). The
  description says what else the patch needs. Every bundled replacement
  produces code that is safe as written (templates that would break the code
  or leave it unsafe, such as `mkstemp` for `mktemp` or CBC for ECB, give a
  description only). The agent writes the patch and checks it with
  [`code-audit verify-fix`](reports.md#fix-verification), whose
  `not_detected` result is not proof of a fix.
- Every bundled rule with `fix.replace` is tested: on each of its seeds the
  replacement applies to, the replaced line is no longer matched by the rule
  (`packages/core/test/fix-templates.test.ts`), and at least one seed must be
  such a line. The replacement pattern goes through the same regular
  expression cost check as the other patterns.

## Findings and hotspots

The rule decides what kind of result a match is, and the policy is the same
for every rule file:

- **`kind: finding`, confidence `high`:** the matched statement itself shows
  attacker-controlled data (for example a request value) reaching the sink,
  or an option that is dangerous whatever the data (`verify=False`, a
  hard-coded private key).
- **`kind: finding`, confidence `medium`:** the statement shows a value built
  at run time reaching the sink, or a well-known dangerous form whatever the
  origin of the data (a non-literal command with `shell=True`), but not where
  the value comes from.
- **`kind: hotspot` (confidence `low`):** a dangerous API is used and the
  statement says nothing about the argument (`os.system(cmd)`). The reviewer
  has to read the context. Hotspots are listed in their own report section,
  are never part of the totals or the exit code, and can be promoted to a
  finding by a reviewer (`add-finding --promote`, MCP `audit_add_finding`
  with `hotspot_id`).

Pair a specific rule with its API-only hotspot through a shared `group`, so
that one call yields one result. Broad hotspots should exclude test paths.

Two hotspots come from the scanner rather than from a rule file:
`dep-missing-lockfile` (a manifest without a lockfile) and `dep-typosquat` (a
dependency name that looks like a popular package; see
[typosquat.md](typosquat.md)).

After matching, the scan may lower a confidence because of where the file is
(test, docs, example, vendored or generated path); see
[reports.md](reports.md#path-context-dev-dependencies-and-placeholder-secrets).
Rules do not need to handle that themselves.

## Adding a rule

1. **Write the rule** in the file for its language or area. Rules must be
   original work: do not copy or translate rules from Semgrep registry rule
   packs or other scanners (see [CONTRIBUTING.md](../CONTRIBUTING.md)).
2. **Add a seed.** Put a minimal vulnerable sample in `fixtures/vulnerable/`
   (in the file for that language, or a new file) and add an entry to
   `fixtures/vulnerable/EXPECTED.json`:

   ```json
   { "file": "python/rules_exec.py", "line": 18, "ruleId": "py-os-system-api", "language": "python", "kind": "hotspot" }
   ```

   `file` is relative to `fixtures/vulnerable`, `line` is the line where the
   match starts, `kind` is `finding` or `hotspot`. The tests require at least
   one seed for every bundled rule and check that every seed is reported at
   that line with that kind.
3. **Add the clean counterpart.** Put the safe way to write the same code in
   `fixtures/clean/` (same relative file where possible). The clean tree must
   stay free of findings; only low-confidence hotspots are tolerated there.
   A rule that cannot be written without matching its clean counterpart
   should be a hotspot.
4. **Keep it cheap.** No nested or adjacent unbounded quantifiers; give gaps
   an upper bound (`[^)]{0,200}`); let exactly one quantifier consume
   whitespace. `rules.test.ts` runs every pattern of every rule file against
   pathological input and fails on slow ones.
5. **Credentials:** a rule that matches a credential literal must set
   `redactEvidence: true` (tested), and fixture values must be fake.
6. **Run** `pnpm test`. For an Opengrep-syntax rule under `rules/opengrep/`,
   add the expected hit to the `opengrep` list in `EXPECTED.json` and run the
   real-tool tests (see CONTRIBUTING.md).

To try a rule on real code before committing:

```sh
code-audit scan /path/to/project --offline --no-external --out /tmp/rule-try
code-audit findings /tmp/rule-try/<run-id> --kind all
```
