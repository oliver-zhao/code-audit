# Entry inventory and coverage ledger

A scan reports what its rules matched. It says nothing about the routes and
tools no rule fired on, and a report with few findings reads the same whether
somebody examined every handler or nobody opened a file. Two things close
that gap:

- the **entry inventory**: a list of the places where the project takes
  requests (HTTP routes, router mounts, MCP tools), extracted by the scan
  without a model and written to `surface.json` in the run directory;
- the **coverage ledger**: what a reviewer concluded about each entry, per
  check area. An entry or area without a recorded conclusion is
  **unexamined**. Nothing turns "nobody looked" into "no problem".

Neither feeds a count, the exit code, `findings.json`, SARIF or the
[upload](upload.md). They are a working record for the reviewer and for the
reader of the report.

## What the inventory lists

| Language | Frameworks | Recognised declarations |
|---|---|---|
| JavaScript, TypeScript | Express, Koa Router, Fastify (also restify, hono) | `app.get('/x', h)` and the other verbs, `router.route('/x').get(a).post(b)`, `fastify.route({ method, url })`, `app.use('/x', router)` as a mount |
| JavaScript, TypeScript | MCP servers | `server.tool("name", ...)`, `registerTool`, `addTool({ name })`, tools listed by hand next to `ListToolsRequestSchema`; `resource` and `prompt` registrations |
| Python | Flask, FastAPI (also Starlette, Sanic, aiohttp decorators) | `@app.route`, `@bp.get` ..., `methods=[...]`, `add_url_rule`, `add_api_route`; `Blueprint(url_prefix=)` and `APIRouter(prefix=)` of the same file; `register_blueprint` / `include_router` / `mount` as mounts |
| Python | Django | `path()`, `re_path()`, `url()` in a file with `urlpatterns`; `include()` as a mount |
| Python | MCP servers | `@mcp.tool()`, `@mcp.tool`, `@mcp.resource(...)`, `@mcp.prompt()` |
| Java | Spring MVC, servlets | `@GetMapping` ..., `@RequestMapping` on a method (with `RequestMethod`), the class-level `@RequestMapping` as prefix; `@WebServlet` |
| Go | net/http, gorilla/mux, gin, echo, chi, fiber | `HandleFunc` / `Handle` (also `"GET /x"` patterns), `r.GET(...)`, `r.Get(...)`, `r.Method("GET", ...)`, `Group("/x")` variables and `Route("/x", func...)` blocks as prefixes, `Mount`; a blank import of `net/http/pprof` |
| C# | ASP.NET Core | `[HttpGet("x")]` ... with the class-level `[Route]` as prefix; minimal APIs `app.MapGet(...)`, `MapGroup("/x")` variables; `MapControllers()`, `MapHub<T>()` and the like as mounts |
| Rust | axum, actix-web (also rocket attributes) | `.route("/x", get(h).post(h2))`, `.route("/x", web::get().to(h))`, `#[get("/x")]`, `web::resource("/x")`; `.nest`, `web::scope` as mounts |

Each entry has an id (`E1`, `E2`, ... in file and line order), kind
(`route`, `mount`, `mcp-tool`, `mcp-resource`, `mcp-prompt`), framework,
method (`ANY` when the declaration names none), path, file, line, the handler
name when the declaration shows one (for a call it is the first function
argument, which can be a middleware), and **access hints**.

In JavaScript and TypeScript `x.get('/path', ...)` is a route only when `x`
is a router: its name says so (`app`, `router`, `routes`, `server`,
`fastify`, `...Router`, `...App`), or the file shows it being assigned from
a framework factory (`express()`, `Router()`, `new Router()`, `Fastify()`,
`require('express')()`) or being a parameter of some function in the file.
Calls on an HTTP client, a cache or a map in the same file are not listed.
The price: a router that reaches the file another way (`const { api } =
require('./api')`, `const api = createApi()`, hono `api.basePath('/v2')`)
under a name that does not say so is missed, and a client that is a function
parameter or is called `server` is listed.

An access hint is text near the entry that looks like an access check: a
decorator or attribute (`@login_required`, `[Authorize]`, `@PreAuthorize`), a
middleware argument (`requireUser`), a dependency in the handler's signature
(`Depends(get_current_user)`), a `router.use(auth)` earlier in the file. It
is a place to look. It is never taken as "protected": the reviewer still has
to read what the check does. Hints are found by name, so a check with an
unusual name gives none, and a hint marked "(earlier in file)" or "(file)"
is not tied to the router the entry is registered on: `without_hint` does
not count those two kinds, so such entries stay on the list of entries to
look at first.

## Limits

- **Not recognised is not none.** A framework that is not in the table gives
  no entries. For every language with entry rules the document records how
  many source files were read and how many entries they gave; a language
  with files and no entries is shown as "not recognised", and languages
  without entry rules are named, in the tools and in the report. A language
  the scanner does not know at all (PHP, Ruby, Kotlin and others) is not
  named anywhere: its files are not inventoried. Entries the scan missed can be added by the
  reviewer (`audit_surface` `add`, `code-audit surface --add-file ...`) and
  are marked as added by a reviewer.
- **Prefixes are resolved inside one file only.** A class-level mapping, a
  router variable created with a prefix and a route block give their entries
  a `prefix`. A prefix given where a router is mounted in another file
  (`app.use('/orders', orders)`) is not applied: the mount is listed as its
  own entry and the routes keep the path their file shows.
- **Declarations, not behaviour.** A route built at run time, a path held in
  a variable, a handler registered through reflection or a convention
  (ASP.NET actions without an `Http*` attribute, Spring functional routes,
  JAX-RS, NestJS decorators, file-based routing) is not listed. A path of
  several literals (`@GetMapping({"/a", "/b"})`) is listed with the first; a
  Spring path given as a constant is listed with the constant's name. An
  `[HttpGet]` combined with an action-level `[Route]` is listed without that
  route. An f-string path is listed as written.
- **Known gaps in the supported frameworks** (found in review, not yet
  covered): Express paths given as an array or a regular expression;
  `fastify.register(plugin, { prefix })`; koa named routes
  (`router.get('name', '/path', h)`); routes registered on a call result
  instead of a variable (`r.With(mw).Get(...)`, `r.Group("/x").GET(...)`,
  `app.MapGroup("/x").MapGet(...)`); gin and echo `Static`, `StaticFile`,
  `NoRoute`; gorilla `Methods(...).Path(...)` builders and
  `PathPrefix(...).Subrouter()`; an actix `web::resource(...)` whose
  `.route(...)` is on a following line (listed with method `ANY`); Flask
  `add_url_rule` with a class-based view (listed as `GET`); FastAPI
  dependencies given on the `APIRouter`. Access hints that are not found:
  `Depends(...)` on its own line of a multi-line signature, Django
  `path("x/", login_required(view))`, `.RequireAuthorization()` after a
  multi-line lambda or on `MapGroup`, gin and echo
  `Group("/admin", gin.BasicAuth(...))`.
- A file whose name has control or invisible characters, or starts like a
  drive (`C:`), is not listed; `truncated` counts it.
- **A language with one recognised entry is not reported as "not
  recognised"**, even when most of its entry points use a framework the
  rules do not know. The inventory is a floor, not a census.
- **One declaration, one entry.** `methods=["GET", "POST"]` on one decorator
  is one entry with method `GET,POST`; two chained handlers are two entries.
- Lines over 2,000 characters are not matched (minified bundles); files over
  1 MB are not read; at most 1,000 entries per file and 5,000 per run are
  kept; the extraction has a time budget of 15 seconds and 1.5 seconds per
  file. When a bound is reached `surface.json` has `truncated` with the
  reason and the numbers, and the tools and the report say so.
- Comments, string literals and docstrings are not matched.
- Path, handler and hint are text of the repository. Secrets are masked,
  control and invisible characters are written as `\u{...}`, and each is cut
  at 200 characters. The MCP tools wrap them as untrusted content.

## Measured accuracy

On the seven benchmark projects with entry points (`benchmarks/`), compared
with entry lists written by hand before the extractor was first run on them
(`packages/core/test/surface-labels/`; a row matches on file, line, kind,
method and path):

| Project | Framework | Routes and tools labelled | Found | Correct | Recall | Precision |
|---|---|---|---|---|---|---|
| `node-express-shop` | Express | 38 | 38 | 38 | 100% | 100% |
| `python-flask-notes` | Flask | 31 | 31 | 31 | 100% | 100% |
| `java-spring-library` | Spring | 14 | 14 | 14 | 100% | 100% |
| `go-nethttp-files` | net/http | 14 | 14 | 14 | 100% | 100% |
| `csharp-aspnet-tickets` | ASP.NET Core | 19 | 19 | 19 | 100% | 100% |
| `rust-axum-links` | axum | 10 | 10 | 10 | 100% | 100% |
| `mcp-server-tools` | MCP SDK, Express | 17 | 17 | 17 | 100% | 100% |

Seven mounts are labelled and all are found. `surface-benchmark.test.ts`
fails when recall drops below 95% or precision below 98% for a project.

What this does not show: the benchmark projects are small and written in a
regular style, and they cover seven of the supported frameworks. Koa,
Fastify, FastAPI, Django, gin, chi, echo, actix and the others are covered
only by samples written for the tests (`surface.test.ts`), which shows that
the rules do what was intended, not how complete they are on real projects.
No large open-source project has been graded.

## The ledger

Six check areas per entry:

| Area | Covers |
|---|---|
| `access` | login, permission, ownership of the resource, checks that can be skipped |
| `injection` | SQL, command, template, code execution, deserialization, XXE |
| `output` | cross-site scripting, open redirect, response headers |
| `files` | path traversal, upload, temporary files |
| `outbound` | server-side request forgery, certificate checks |
| `data` | sensitive data exposure, error details, mass assignment, logging |

and one entry `project` for what belongs to no single entry, with the areas
`secrets` (hard-coded credentials), `crypto` (algorithms, key sizes,
randomness, TLS settings) and `config` (CORS, cookies, debug modes, security
headers, deployment files).

A conclusion is one of:

| Conclusion | Needs |
|---|---|
| `reported` | The id of a finding or hotspot of the run. |
| `no_issue` | File and line of the code that handles or protects the entry: a scanned file, a line that holds code (not empty, not only a comment), and a note of at least 10 characters. |
| `not_applicable` | A note of at least 10 characters saying why. |
| `follow_up` | A note of at least 20 characters naming the missing fact. An area with a follow-up is not complete. |

The last record of an entry and area is the current one; ten are kept.

### Read receipts

The tool records which lines of which files it handed out through
`audit_read` / `audit_search` (and `code-audit read` / `search`) in this
run: the lines of a read that fit the response, the line of each match that
was returned. A `no_issue` whose cited line or whose entry line is not among
them, and a `reported` or `not_applicable` for an entry whose own line is
not among them, is stored and shown as **self-reported**: an entry cannot be
made to look examined without the tool having handed out at least its
declaration. (The entry `project` has no line of its own; its
`not_applicable` rows carry no such mark.) Self-reported entries are still
counted under "fully examined" when every area has a conclusion; the number
of self-reported entries is printed next to it. It is not refused: a reviewer may have read the file with the
host's own tools. A receipt shows
that the code was fetched. It does not show that it was understood, and it
is kept per run, not per reviewer.

### What the ledger is not

`surface-ledger.json` and `read-receipts.json` are files in the run
directory, which anyone who can write the project can write. A hand-edited
ledger with valid records is indistinguishable from a real one. The files
are a working record, not proof, which is why nothing in them reaches a
count, the exit code or the upload. What the tool does check: a file that is
not valid, is not a regular file (a symbolic link, a FIFO, a directory), is
larger than 48 MB or carries the run id of another run is not used (every
entry is then unexamined, with a notice, and `audit_cover` refuses with
`COVER_LEDGER_INVALID` instead of writing over it); records for entries or
areas the run does not have are ignored; cited locations go through the same
path jail as verdict evidence. `surface.json` is checked the same way when
it is read: a file name that is absolute or has a `..` segment, a framework
or language name that is not a plain name, or a reason that is not one the
scan writes makes the whole file unusable. The tools then list no entry, and
the report says that entry coverage is not known.

A cited location that exists but has nothing to do with the entry is
accepted, as with verdict evidence: the check stops invention, not
irrelevance.

## Entry rules

The rules are YAML files in `rules/surface/`, loaded by
`packages/core/src/surface.ts`. They are not finding rules: the finding-rule
loader leaves out the entry rule files of the directory `surface` at the top
of a rules directory, so the rule hash recorded in `run.json` does not
change. A file there (sub-directories included) is an entry rule file when
most of its rules have a `kind` only entry rules have; a finding rule kept
in a directory of that name is loaded as before, and a file that does not
parse fails the scan as before. An entry rule file that is not valid does
not fail the scan: the inventory is then empty and says it could not be
built. A
`--rules <dir>` with entry rules in its own `surface/` uses those; without
them the bundled entry rules are used.

A file is lexed with the lexers of the rule engine (comments blanked, a
second text with string contents blanked) and matched as one text, so a
pattern can span lines. A match must start in code.

| Field | Meaning |
|---|---|
| `id` | Lowercase letters, digits, dashes; unique. |
| `kind` | `route`, `mount`, `mcp-tool`, `mcp-resource`, `mcp-prompt`; or `prefix-scope` (the brace block after the match gets the path as prefix), `prefix-receiver` (entries registered on the variable `name` get it), `hint` (an access hint), `exclude-scope` (the brace block after the match holds no entries). |
| `framework`, `frameworks` | The framework name; `frameworks` is a list of `{ filePattern, framework }`, the first that matches the file wins. |
| `languages` | `javascript`, `typescript`, `python`, `java`, `go`, `csharp`, `rust`. |
| `pattern`, `flags` | The regular expression (flags `g` and `m` are always set; `i`, `s` may be added). Named groups: `path`, `method` or `verb`, `handler`, `recv`, `name`, `parent`. |
| `filePattern`, `fileAbsentPattern` | The file must (not) match. |
| `after`, `notAfter` | Must (not) match right after the match. |
| `method`, `methodMap` | The method when none is found; a map of names to methods. |
| `recvNames`, `recvDeclared` | The receiver (`recv` group) must be a router: its last name matches `recvNames`, or one of the `recvDeclared` patterns names it somewhere in the file (group `name`: one variable; group `names`: a parameter list, every identifier of which counts). |
| `pathConst`, `pathPattern`, `methodInPath`, `pathFromHandler`, `requires`, `reject` | A fixed path; a pattern the path must match; split `GET /x`; use the handler name as path; fields that must be present; groups that must not match. |
| `fields` | For `path`, `method`, `handler`: a list of `{ from, pattern, all, sameLine }`. `from` is a named group or a window: `after` (text after the match), `call` (up to the bracket that closes the enclosing call), `rest` (after that bracket). Group 1 is the value; `all` collects every match. |
| `chain` | `{ verbs, startDepth, only }`: method calls chained after the match are entries of their own. |
| `fallback` | Emit only when no other rule has an entry at the same position. |
| `scope` | For `hint`: `entry` (the declaration and the decorators around it), `following` (entries later in the file), `block` (entries in the brace block after the match), `file`. |
| `note` | Shown with the entry. |

A regular expression source may not exceed 27,500 characters (a longer one
compiles slowly on Node 22). Matching one file is interrupted after 1.5
seconds whatever the pattern does; the entries found before that are kept,
and the file is named in `warnings`.
