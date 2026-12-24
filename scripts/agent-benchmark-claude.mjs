// Adapter of the agent benchmark for the Claude Code CLI in headless mode
// (`claude -p`). scripts/agent-benchmark.mjs knows an agent only through the
// three exports at the end of this file:
//
//   buildInvocation(run)  command line and environment of one run (pure)
//   execute(invocation)   start it, write the event stream to a file
//   parseStream(text)     the event stream as a tool-call trace (pure)
//
// The flags were checked against `claude --help` of Claude Code 2.1.332 and
// exercised against a local stand-in for the model API (no model, no cost):
// see docs/agent-benchmark.md, "What the isolation was checked against".
// Another agent host needs another file with the same three exports.

import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { END_OF_FILE, normalizeFile } from "./agent-benchmark-score.mjs";

/** Built-in tools an agent may use: reading and searching, nothing that runs code or reaches the network. */
export const READ_ONLY_TOOLS = ["Read", "Grep", "Glob"];

/** Name the MCP server gets in the run; tools are then `mcp__code-audit__audit_*`. */
export const MCP_SERVER_NAME = "code-audit";

/** Environment variables that carry the credential of an isolated run, in order of preference. */
export const AUTH_VARIABLES = ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"];

/**
 * Command line and environment of one run.
 *
 * `run`:
 *   workdir       the copy of `code/` the agent works in (also its cwd)
 *   prompt        the task
 *   systemAppend  text appended to the system prompt (the skill), or undefined
 *   mcpConfig     path of the MCP configuration file written for this run
 *   mcp           true when the code-audit MCP server is part of the arm
 *   hideTools     bare names of MCP tools the arm must not get (`audit_guide`)
 *   model         model id or alias
 *   maxBudgetUsd  hard cost cap of the run
 *   configDir     empty directory used as the CLI's configuration directory
 *   homeDir       empty directory used as HOME
 *   auth          "env" (default): credential from AUTH_VARIABLES, the user's
 *                 own configuration directory is never read;
 *                 "login": the user's own login and configuration directory
 *   env           the caller's environment (process.env)
 */
export function buildInvocation(run) {
  const auth = run.auth ?? "env";
  const args = ["-p"];
  // --allowedTools and --disallowedTools take a list: they come first, so that
  // a single-valued flag ends each list and the prompt is never taken for a tool.
  if (run.mcp) args.push("--allowedTools", `mcp__${MCP_SERVER_NAME}__*`);
  const hidden = (run.hideTools ?? []).map((tool) => `mcp__${MCP_SERVER_NAME}__${tool}`);
  if (run.mcp && hidden.length > 0) args.push("--disallowedTools", hidden.join(","));
  args.push(
    "--output-format", "stream-json",
    "--verbose",
    // No Bash or other code-running tool, no WebFetch; user, project and local
    // settings files ignored; file tools confined to the working directory.
    "--restricted",
    // Only the MCP servers of this run's own configuration file.
    "--strict-mcp-config",
    "--mcp-config", run.mcpConfig,
    "--tools", READ_ONLY_TOOLS.join(","),
    // No skills and no custom commands: an arm gets its skill as system text.
    "--disable-slash-commands",
    // Nothing is ever asked: what is not allowed is denied.
    "--permission-mode", "dontAsk",
    "--permission-prompts", "none",
    "--max-budget-usd", String(run.maxBudgetUsd),
    "--no-session-persistence",
    "--model", run.model,
  );
  if (run.systemAppend) args.push("--append-system-prompt", run.systemAppend);
  args.push(run.prompt);

  const source = run.env ?? {};
  // Built from nothing: no variable of the caller reaches the agent unless named here.
  const env = {
    PATH: source.PATH ?? "",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
    DISABLE_TELEMETRY: "1",
    DISABLE_AUTOUPDATER: "1",
    NO_COLOR: "1",
  };
  for (const name of ["LANG", "LC_ALL", "TMPDIR", "ANTHROPIC_BASE_URL"]) if (source[name]) env[name] = source[name];
  let credential;
  if (auth === "login") {
    // The CLI finds the login in the user's own configuration (and keychain).
    for (const name of ["HOME", "USER", "LOGNAME", "CLAUDE_CONFIG_DIR"]) if (source[name]) env[name] = source[name];
    credential = "login";
  } else {
    env.HOME = run.homeDir;
    env.CLAUDE_CONFIG_DIR = run.configDir;
    credential = AUTH_VARIABLES.find((name) => source[name]);
    if (credential) env[credential] = source[credential];
  }
  return { command: run.command ?? "claude", args, env, cwd: run.workdir, credential };
}

/**
 * The invocation as it may be printed and stored: the prompt and the system
 * text shortened, the environment as names only (a value may be a secret).
 */
export function describeInvocation(invocation) {
  const args = invocation.args.map((arg) => (arg.length > 120 ? `${arg.slice(0, 60).replace(/\s+/g, " ")}... (${arg.length} characters)` : arg));
  return { command: invocation.command, args, cwd: invocation.cwd, envNames: Object.keys(invocation.env).sort(), credential: invocation.credential ?? null };
}

/**
 * Run one invocation. stdout (the event stream) goes to `streamFile`, stderr
 * to `stderrFile`. The run is stopped at the time limit, and when the stream
 * has shown more than `maxToolCalls` tool calls (`toolCallMarker` is the text
 * that starts one in the stream): a subscription has no dollar cap to set.
 * Resolves `{ exitCode, signal, timedOut, toolCallLimit }`; never rejects on a
 * non-zero exit.
 */
export function execute(invocation, { streamFile, stderrFile, timeoutMs, maxToolCalls, toolCallMarker }) {
  return new Promise((resolve, reject) => {
    const out = fs.openSync(streamFile, "w");
    const err = fs.openSync(stderrFile, "w");
    const child = spawn(invocation.command, invocation.args, {
      cwd: invocation.cwd,
      env: invocation.env,
      stdio: ["ignore", "pipe", err],
      shell: false,
    });
    let timedOut = false;
    let toolCallLimit = false;
    let toolCalls = 0;
    let tail = "";
    const stop = () => {
      child.kill("SIGTERM");
      setTimeout(() => child.kill("SIGKILL"), 5000).unref();
    };
    child.stdout.on("data", (chunk) => {
      fs.writeSync(out, chunk);
      if (!maxToolCalls || !toolCallMarker || toolCallLimit) return;
      // The marker may be cut by a chunk boundary: keep the end of the last chunk.
      const text = tail + chunk.toString("utf8");
      toolCalls += text.split(toolCallMarker).length - 1;
      tail = text.slice(-(toolCallMarker.length - 1));
      if (toolCalls > maxToolCalls) {
        toolCallLimit = true;
        stop();
      }
    });
    const timer = setTimeout(() => {
      timedOut = true;
      stop();
    }, timeoutMs);
    const done = () => {
      clearTimeout(timer);
      fs.closeSync(out);
      fs.closeSync(err);
    };
    child.on("error", (error) => {
      done();
      reject(error);
    });
    child.on("close", (exitCode, signal) => {
      done();
      resolve({ exitCode, signal, timedOut, toolCallLimit });
    });
  });
}

function textOf(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content.map((part) => (typeof part?.text === "string" ? part.text : "")).join("");
}

function jsonOf(text) {
  try {
    const value = JSON.parse(text);
    return value && typeof value === "object" ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Bare name of a code-audit MCP tool (`audit_read`), whatever prefix the host gave it. */
function auditTool(name) {
  const match = /^mcp__.+__(audit_[a-z_]+)$/.exec(name);
  return match ? match[1] : undefined;
}

/**
 * One accepted call of a code-audit MCP tool, added to the trace. Shared by
 * the adapters: the tool results are the server's and the same on every host.
 * `tool` is the bare name, `body` the text of the result, `rel` makes a path
 * relative to the audited directory.
 */
export function recordAuditCall(trace, tool, input, body, rel) {
  const data = jsonOf(body);
  const list = (file, line) => {
    const normal = rel(file);
    if (normal) trace.listed.push(line === undefined ? { file: normal } : { file: normal, line });
  };
  const read = (file, from, to) => {
    const normal = rel(file);
    if (normal && Number.isFinite(from) && Number.isFinite(to)) trace.reads.push({ file: normal, from, to });
  };
  if (tool === "audit_start") trace.starts.push({ offline: input.offline === true });
  else if (tool === "audit_findings") {
    for (const item of data?.items ?? []) list(item.file, item.start_line ?? item.startLine);
  } else if (tool === "audit_search") {
    for (const hit of data?.matches ?? []) {
      list(hit.file, hit.line);
      read(hit.file, hit.line, hit.line);
    }
  } else if (tool === "audit_read") {
    const from = data?.start_line ?? input.startLine ?? input.start_line ?? 1;
    const to = data?.end_line ?? input.endLine ?? input.end_line ?? END_OF_FILE;
    read(data?.file ?? input.file, from, to);
  } else if (tool === "audit_verdict") {
    if (typeof input.finding === "string" && typeof input.status === "string") trace.verdicts.push({ finding: input.finding, status: input.status });
  } else if (tool === "audit_add_finding") {
    const finding = data?.finding;
    if (finding?.file) trace.added.push({ file: finding.file, line: finding.startLine, cwe: finding.cwe, id: finding.id });
  }
}

/**
 * Lines of a Grep result in content mode: `path:12:text` for a match and
 * `path-12-text` for a context line; without a path when one file was searched.
 */
function grepLines(content, onlyFile) {
  const hits = [];
  for (const line of content.split("\n")) {
    let match = /^(.+?)[:-](\d+)[:-]/.exec(line);
    if (match && !/^\d+$/.test(match[1])) hits.push({ file: match[1], line: Number(match[2]) });
    else if (onlyFile && (match = /^(\d+)[:-]/.exec(line))) hits.push({ file: onlyFile, line: Number(match[1]) });
  }
  return hits;
}

/**
 * The stream of `claude -p --output-format stream-json --verbose` as a trace.
 *
 * Returns
 *   init      `{ tools, mcpServers, model, cwd, version }` of the session
 *   result    `{ costUsd, isError, subtype, turns, durationMs, denials }` or undefined when the run was cut off
 *   answerText the final text of the agent
 *   calls     every tool call `{ name, ok }` in order
 *   trace     `{ listed, reads, verdicts, added, starts }` for the miss classification
 *
 * Paths are relative to the session's working directory; calls that failed
 * (denied, error) show the agent nothing and are left out of the trace.
 */
export function parseStream(text, options = {}) {
  let init;
  let result;
  let lastText = "";
  const pending = new Map();
  const calls = [];
  const trace = { listed: [], reads: [], verdicts: [], added: [], starts: [] };
  const roots = [...(options.roots ?? [])];
  const rel = (file) => normalizeFile(file, roots);

  const record = (call, block, structured) => {
    const ok = block.is_error !== true;
    calls.push({ name: call.name, ok });
    if (!ok) return;
    const body = textOf(block.content);
    const input = call.input ?? {};
    const list = (file, line) => {
      const normal = rel(file);
      if (normal) trace.listed.push(line === undefined ? { file: normal } : { file: normal, line });
    };
    const read = (file, from, to) => {
      const normal = rel(file);
      if (normal && Number.isFinite(from) && Number.isFinite(to)) trace.reads.push({ file: normal, from, to });
    };
    if (call.name === "Glob") {
      const files = Array.isArray(structured?.filenames) ? structured.filenames : body.split("\n");
      for (const file of files) list(file);
    } else if (call.name === "Grep") {
      const mode = structured?.mode ?? input.output_mode ?? "files_with_matches";
      const onlyFile = typeof input.path === "string" && /\.[A-Za-z0-9]+$/.test(input.path) ? input.path : undefined;
      if (mode === "content") {
        for (const hit of grepLines(typeof structured?.content === "string" ? structured.content : body, onlyFile)) {
          list(hit.file, hit.line);
          read(hit.file, hit.line, hit.line);
        }
      } else if (mode === "count") {
        for (const line of body.split("\n")) {
          const match = /^(.+?):\d+$/.exec(line);
          if (match) list(match[1]);
        }
      } else {
        const files = Array.isArray(structured?.filenames) && structured.filenames.length > 0 ? structured.filenames : body.split("\n");
        for (const file of files) if (!/^(Found \d+|No files found|No matches found)/.test(file)) list(file);
      }
    } else if (call.name === "Read") {
      const file = structured?.file?.filePath ?? input.file_path;
      const numbered = [...body.matchAll(/^\s*(\d+)[\t→]/gm)].map((match) => Number(match[1]));
      if (Number.isInteger(structured?.file?.startLine) && Number.isInteger(structured?.file?.numLines)) {
        read(file, structured.file.startLine, structured.file.startLine + Math.max(structured.file.numLines, 1) - 1);
      } else if (numbered.length > 0) {
        read(file, numbered[0], numbered[numbered.length - 1]);
      } else {
        const from = Number.isInteger(input.offset) ? input.offset : 1;
        read(file, from, Number.isInteger(input.limit) ? from + input.limit - 1 : END_OF_FILE);
      }
    } else {
      const tool = auditTool(call.name);
      if (tool) recordAuditCall(trace, tool, input, body, rel);
    }
  };

  for (const line of text.split("\n")) {
    if (line.trim().length === 0) continue;
    const event = jsonOf(line);
    if (!event) continue;
    if (event.type === "system" && event.subtype === "init") {
      init = {
        tools: event.tools ?? [],
        mcpServers: (event.mcp_servers ?? []).map((server) => ({ name: server.name, status: server.status })),
        model: event.model,
        cwd: event.cwd,
        version: event.claude_code_version,
      };
      if (typeof event.cwd === "string") roots.push(event.cwd);
    } else if (event.type === "assistant") {
      for (const block of event.message?.content ?? []) {
        if (block.type === "tool_use") pending.set(block.id, { name: block.name, input: block.input });
        else if (block.type === "text" && block.text.trim().length > 0) lastText = block.text;
      }
    } else if (event.type === "user") {
      const blocks = Array.isArray(event.message?.content) ? event.message.content : [];
      const results = blocks.filter((block) => block.type === "tool_result");
      for (const block of results) {
        const call = pending.get(block.tool_use_id);
        if (!call) continue;
        pending.delete(block.tool_use_id);
        // The structured copy belongs to the message; it is unambiguous for one result only.
        const structured = results.length === 1 && event.tool_use_result && typeof event.tool_use_result === "object" ? event.tool_use_result : undefined;
        record(call, block, structured);
      }
    } else if (event.type === "result") {
      result = {
        costUsd: typeof event.total_cost_usd === "number" ? event.total_cost_usd : null,
        isError: event.is_error === true,
        subtype: event.subtype,
        turns: event.num_turns,
        durationMs: event.duration_ms,
        denials: Array.isArray(event.permission_denials) ? event.permission_denials.length : 0,
        errorText: event.is_error === true && typeof event.result === "string" ? event.result.slice(0, 300) : undefined,
        apiStatus: event.api_error_status ?? undefined,
      };
      if (typeof event.result === "string" && event.result.trim().length > 0) lastText = event.result;
    }
  }
  return { init, result, answerText: lastText, calls, trace };
}

/**
 * Tools of a session that the arm did not ask for. A run that had any is not
 * scored: its isolation did not hold.
 */
export function unexpectedTools(init, { mcp }) {
  if (!init) return [];
  return init.tools.filter((name) => !READ_ONLY_TOOLS.includes(name) && !(mcp && name.startsWith(`mcp__${MCP_SERVER_NAME}__`)));
}

/** MCP configuration file of a run: nothing, or the code-audit server with the network taken away. */
export function mcpConfigOf({ mcp, serverBin, noNetworkPreload, workdir, nodePath }) {
  if (!mcp) return { mcpServers: {} };
  return {
    mcpServers: {
      [MCP_SERVER_NAME]: {
        command: nodePath,
        args: ["--import", noNetworkPreload, serverBin, "--base", workdir],
        // The server gets no variable of the caller either.
        env: { PATH: path.dirname(nodePath), NO_COLOR: "1" },
      },
    },
  };
}

/** Text in the stream that starts one tool call (for the tool-call cap of execute). */
export const TOOL_CALL_MARKER = '"type":"tool_use"';

/**
 * Why the isolation of a recorded run did not hold, as a list of reasons
 * (empty when it held). A run with a reason is not scored.
 */
export function isolationProblems(parsed, { mcp }) {
  const problems = [];
  const extra = unexpectedTools(parsed.init, { mcp });
  if (extra.length > 0) problems.push(`the session had tools the arm does not allow: ${extra.join(", ")}`);
  const servers = parsed.init?.mcpServers ?? [];
  const others = servers.filter((server) => server.name !== MCP_SERVER_NAME || !mcp).map((server) => server.name);
  if (others.length > 0) problems.push(`the session had other MCP servers: ${others.join(", ")}`);
  if (mcp && !servers.some((server) => server.name === MCP_SERVER_NAME && server.status === "connected")) {
    problems.push("the code-audit MCP server was not connected");
  }
  return problems;
}

/**
 * True when the run ended because the account's usage limit was reached. The
 * benchmark then stops: it does not retry against a limit.
 */
/**
 * True when the run never reached the model because the login was refused
 * (an expired or missing login). Such a run is no measurement, and the
 * benchmark stops: every later run would end the same way.
 */
export function authFailed(parsed) {
  const result = parsed.result;
  if (!result?.isError) return false;
  return result.apiStatus === 401 || result.apiStatus === 403 || /failed to authenticate|re-authenticate|not logged in|invalid api key|oauth.*expired/i.test(result.errorText ?? "");
}

export function hitUsageLimit(parsed) {
  const result = parsed.result;
  if (!result?.isError) return false;
  return result.apiStatus === 429 || /usage limit|rate limit|limit reached|quota|too many requests/i.test(result.errorText ?? "");
}
