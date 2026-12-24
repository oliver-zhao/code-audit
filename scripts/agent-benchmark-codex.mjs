// Adapter of the agent benchmark for the Codex CLI (`codex exec --json`).
// Same exports as scripts/agent-benchmark-claude.mjs.
//
// Codex has no read and search tools of its own: the agent reads files with
// shell commands. "No command execution" therefore cannot hold on this host.
// Instead the shell runs in Codex's sandbox with a permission profile that
// allows reading the working directory (and the minimal system paths a shell
// needs) and nothing else: no write, no network, no read of the home
// directory or of the repository with the answers.
//
// The flags were checked against `codex exec --help` of codex-cli
// 0.180.0-alpha.5, the sandbox with `codex sandbox`, and the whole path
// against a local stand-in for the model API (no model, no cost): see
// docs/agent-benchmark.md.

import { END_OF_FILE, normalizeFile } from "./agent-benchmark-score.mjs";
import { MCP_SERVER_NAME, describeInvocation, execute, recordAuditCall } from "./agent-benchmark-claude.mjs";

export { describeInvocation, execute };

/** Where the desktop app keeps the CLI; `CODEX_BIN` overrides it. */
/**
 * The tools of "code mode": with some models Codex offers one tool that runs
 * a script (no file or network access of its own), and the script calls the
 * real tools. The stream shows the wrapper as a `tool_call` item and every
 * command or MCP call made inside it as an item of its own.
 */
const SCRIPT_WRAPPERS = new Set(["exec", "wait"]);

export const DEFAULT_COMMAND = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex";

/** Text in the stream that starts one tool call (for the tool-call cap of execute). */
// A command or MCP call as it starts. The script wrapper of the newer models
// (`tool_call` items) carries no status, so a wrapped call counts once.
export const TOOL_CALL_MARKER = '"status":"in_progress"';

/** Features that would give the agent a tool or text from outside the run. */
const DISABLED_FEATURES = ["apps", "plugins", "browser_use", "computer_use", "image_generation", "hooks", "goals"];

const toml = (value) => JSON.stringify(value);

/**
 * Command line and environment of one run. `run` is what the Claude adapter
 * takes, with these differences:
 *   - there is no configuration directory to replace: Codex keeps its login in
 *     `CODEX_HOME` (`~/.codex`). `--ignore-user-config` leaves config.toml (and
 *     so the user's MCP servers) out; the login is the only thing used.
 *   - the skill text cannot be appended to the system prompt; it is put in
 *     front of the task.
 *   - there is no cost cap (`maxBudgetUsd` is ignored).
 */
export function buildInvocation(run) {
  const source = run.env ?? {};
  const args = [
    "exec",
    "--ephemeral",
    "--skip-git-repo-check",
    "--ignore-user-config",
    "--ignore-rules",
    "--json",
    "--color", "never",
    "-C", run.workdir,
    "-m", run.model,
    "--web-search", "disabled",
    "--no-subagents",
    "--no-read-memories",
    // Nothing is asked; what the sandbox refuses stays refused.
    "-c", 'approval_policy="never"',
    // Without it the default effort ends the run after the scan, before any review.
    "--effort", run.effort ?? "high",
    // The shell may read the working directory and the minimal system paths: nothing else, no write, no network.
    "-c", 'default_permissions="bench"',
    "-c", `permissions.bench.filesystem={":minimal"="read",${toml(run.workdir)}="read"}`,
    // No AGENTS.md of the user or of the audited project as instructions.
    "-c", "project_doc_max_bytes=0",
  ];
  for (const feature of DISABLED_FEATURES) args.push("--disable", feature);
  if (run.mcp) {
    const server = run.mcpServer;
    args.push(
      "-c", `mcp_servers.${MCP_SERVER_NAME}.command=${toml(server.command)}`,
      "-c", `mcp_servers.${MCP_SERVER_NAME}.args=${toml(server.args)}`,
      "-c", `mcp_servers.${MCP_SERVER_NAME}.env=${`{${Object.entries(server.env ?? {}).map(([key, value]) => `${key}=${toml(value)}`).join(",")}}`}`,
      "-c", `mcp_servers.${MCP_SERVER_NAME}.default_tools_approval_mode="approve"`,
    );
    const hidden = run.hideTools ?? [];
    if (hidden.length > 0) args.push("-c", `mcp_servers.${MCP_SERVER_NAME}.disabled_tools=${toml(hidden)}`);
  }
  // For checks against a local stand-in for the model API: extra `-c` values, one per line.
  for (const extra of String(source.AGENT_BENCHMARK_CODEX_CONFIG ?? "").split("\n")) if (extra.trim()) args.push("-c", extra.trim());
  args.push(run.systemAppend ? `${run.systemAppend}\n\n---\n\n${run.prompt}` : run.prompt);

  // Built from nothing, like the Claude adapter. HOME is an empty directory;
  // CODEX_HOME points at the user's Codex directory because the login is there.
  const env = { PATH: source.PATH ?? "", HOME: run.homeDir, NO_COLOR: "1" };
  for (const name of ["LANG", "LC_ALL", "TMPDIR"]) if (source[name]) env[name] = source[name];
  env.CODEX_HOME = run.codexHome ?? source.CODEX_HOME ?? (source.HOME ? `${source.HOME}/.codex` : "");
  return { command: run.command ?? source.CODEX_BIN ?? DEFAULT_COMMAND, args, env, cwd: run.workdir, credential: "login" };
}

/** MCP configuration of a run: Codex takes it on the command line, so this is the server entry itself. */
export function mcpConfigOf({ mcp, serverBin, noNetworkPreload, workdir, nodePath }) {
  if (!mcp) return undefined;
  return { command: nodePath, args: ["--import", noNetworkPreload, serverBin, "--base", workdir], env: { NO_COLOR: "1" } };
}

/** Words of a shell command line, quotes removed. Good enough for the commands an agent reads files with. */
export function shellWords(text) {
  const words = [];
  let word = "";
  let open = false;
  let quote = "";
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = "";
      else if (ch === "\\" && quote === '"' && i + 1 < text.length) word += text[++i];
      else word += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      open = true;
    } else if (ch === "\\" && i + 1 < text.length) {
      word += text[++i];
      open = true;
    } else if (/\s/.test(ch)) {
      if (open || word) words.push(word);
      word = "";
      open = false;
    } else {
      word += ch;
      open = true;
    }
  }
  if (open || word) words.push(word);
  return words;
}

/** The script of `/bin/zsh -lc '<script>'`; any other command line is returned as it is. */
export function innerScript(command) {
  const words = shellWords(command);
  if (words.length === 3 && /(^|\/)(zsh|bash|sh)$/.test(words[0]) && /^-l?c$/.test(words[1])) return words[2];
  return command;
}

/** Statements of a script, each as its pipeline stages (lists of words). Quotes are respected. */
function statements(script) {
  const out = [];
  let stage = "";
  let stages = [];
  let quote = "";
  const endStage = () => {
    const words = shellWords(stage);
    if (words.length > 0) stages.push(words);
    stage = "";
  };
  const endStatement = () => {
    endStage();
    if (stages.length > 0) out.push(stages);
    stages = [];
  };
  for (let i = 0; i < script.length; i += 1) {
    const ch = script[i];
    if (quote) {
      stage += ch;
      if (ch === "\\" && quote === '"' && i + 1 < script.length) stage += script[++i];
      else if (ch === quote) quote = "";
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      stage += ch;
    } else if (ch === ";" || ch === "\n") endStatement();
    else if (ch === "&" && script[i + 1] === "&") {
      endStatement();
      i += 1;
    } else if (ch === "|" && script[i + 1] === "|") {
      endStatement();
      i += 1;
    } else if (ch === "|") endStage();
    else stage += ch;
  }
  endStatement();
  return out;
}

const READERS = new Set(["cat", "nl", "bat", "less", "more"]);
const fileArgs = (words) => words.slice(1).filter((word) => !word.startsWith("-") && !/^\d+$/.test(word));

/**
 * Lines of files that a script printed, read from the command alone:
 * `cat f`, `nl -ba f`, `sed -n '10,40p' f`, `head -n 50 f`, and the same with
 * `| sed -n ...` or `| head` behind a reader. Returns `[{ file, from, to }]`;
 * a command it does not know gives nothing.
 */
export function readsOfScript(script) {
  const reads = [];
  for (const stages of statements(script)) {
    const first = stages[0];
    const name = first[0].split("/").pop();
    let files = [];
    let ranges;
    const sedRanges = (words) => {
      if (!words.includes("-n")) return undefined;
      const program = words.slice(1).find((word) => /^\d+(,\d+)?p(;\d+(,\d+)?p)*$/.test(word));
      if (!program) return undefined;
      return program.split(";").map((part) => {
        const [, from, to] = /^(\d+)(?:,(\d+))?p$/.exec(part);
        return [Number(from), Number(to ?? from)];
      });
    };
    const headRange = (words) => {
      const index = words.indexOf("-n");
      const count = index >= 0 ? Number(words[index + 1]) : Number((words.find((word) => /^-\d+$/.test(word)) ?? "-10").slice(1));
      return Number.isInteger(count) && count > 0 ? [[1, count]] : undefined;
    };
    if (name === "sed") {
      ranges = sedRanges(first);
      if (!ranges) continue;
      files = fileArgs(first).filter((word) => !/^\d+(,\d+)?p(;\d+(,\d+)?p)*$/.test(word));
    } else if (name === "head") {
      ranges = headRange(first);
      files = fileArgs(first);
    } else if (READERS.has(name)) {
      files = fileArgs(first);
      ranges = [[1, END_OF_FILE]];
      // A later stage may cut the output down.
      for (const stage of stages.slice(1)) {
        const tool = stage[0].split("/").pop();
        if (tool === "sed") ranges = sedRanges(stage) ?? ranges;
        else if (tool === "head") ranges = headRange(stage) ?? ranges;
        else if (tool !== "nl" && tool !== "cat") {
          // grep, awk, tail, wc ...: what was shown is not known.
          ranges = undefined;
          break;
        }
      }
    } else continue;
    if (!ranges) continue;
    for (const file of files) for (const [from, to] of ranges) reads.push({ file, from, to });
  }
  return reads;
}

/** Commands that only look around; their output lines are file names. */
const LISTERS = new Set(["ls", "find", "fd", "tree", "rg", "grep", "git"]);

/**
 * The stream of `codex exec --json` as a trace; the shape of the Claude
 * adapter's parseStream. Codex prints no list of the session's tools, so
 * `init.tools` is empty and `used` lists what the run actually did instead.
 *
 * Reads are worked out from the shell commands (readsOfScript) and from
 * search output (`path:12:text`). This is a heuristic: a file printed by a
 * command it does not know (awk, python, a here-document) is not seen as
 * read, which can turn a "read, no conclusion" miss into "listed, never
 * read". `unparsed` counts the commands that gave nothing to the trace.
 */
export function parseStream(text, options = {}) {
  let started = false;
  let result;
  let lastText = "";
  let unparsed = 0;
  let wrappers = 0;
  const calls = [];
  const used = new Set();
  const commands = [];
  const errors = [];
  const trace = { listed: [], reads: [], verdicts: [], added: [], starts: [] };
  const roots = [...(options.roots ?? [])];
  const rel = (file) => normalizeFile(file, roots);

  const shell = (item) => {
    const script = innerScript(String(item.command ?? ""));
    const ok = item.exit_code === 0;
    commands.push(script);
    calls.push({ name: "shell", ok });
    const before = trace.listed.length + trace.reads.length;
    const output = String(item.aggregated_output ?? "");
    // Search hits: `path:12:text` and context lines `path-12-text`.
    for (const line of output.split("\n")) {
      const hit = /^(.+?)[:-](\d+)[:-]/.exec(line);
      if (!hit || /^\d+$/.test(hit[1])) continue;
      const file = rel(hit[1]);
      if (!file || !/[./]/.test(file) || /\s/.test(file)) continue;
      trace.listed.push({ file, line: Number(hit[2]) });
      trace.reads.push({ file, from: Number(hit[2]), to: Number(hit[2]) });
    }
    const first = statements(script)[0]?.[0]?.[0]?.split("/").pop();
    if (first && LISTERS.has(first)) {
      for (const line of output.split("\n")) {
        const file = /^[\w.@/+-]+\.[A-Za-z0-9]+$/.test(line.trim()) ? rel(line.trim()) : undefined;
        if (file) trace.listed.push({ file });
      }
    }
    if (ok) {
      for (const read of readsOfScript(script)) {
        const file = rel(read.file);
        if (file) trace.reads.push({ file, from: read.from, to: read.to });
      }
    }
    if (trace.listed.length + trace.reads.length === before) unparsed += 1;
  };

  for (const line of text.split("\n")) {
    if (line.trim().length === 0) continue;
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      continue;
    }
    if (!event || typeof event !== "object") continue;
    if (event.type === "thread.started") started = true;
    else if (event.type === "item.completed" && event.item) {
      const item = event.item;
      if (item.type === "agent_message") {
        if (typeof item.text === "string" && item.text.trim().length > 0) lastText = item.text;
      } else if (item.type === "command_execution") {
        used.add("shell");
        shell(item);
      } else if (item.type === "mcp_tool_call") {
        used.add(`mcp:${item.server}`);
        const ok = item.status === "completed" && !item.error && item.result?.is_error !== true;
        calls.push({ name: `mcp__${item.server}__${item.tool}`, ok });
        const body = (item.result?.content ?? []).map((part) => (typeof part?.text === "string" ? part.text : "")).join("");
        // The server reports a refused call as a result with an error object.
        const refused = /^\s*\{\s*"error"\s*:/.test(body);
        if (ok && !refused && item.server === MCP_SERVER_NAME) recordAuditCall(trace, item.tool, item.arguments ?? {}, body, rel);
      } else if (item.type === "error") {
        errors.push(String(item.message ?? "").slice(0, 300));
      } else if (item.type === "tool_call" && SCRIPT_WRAPPERS.has(item.tool)) {
        // The script the model writes to call its tools: the commands and MCP
        // calls made inside it are items of their own, judged above.
        wrappers += 1;
      } else if (item.type === "tool_call") {
        used.add(`tool:${String(item.tool)}`);
      } else if (item.type !== "reasoning" && item.type !== "todo_list") {
        used.add(item.type);
      }
    } else if (event.type === "turn.completed") {
      result = { costUsd: null, isError: false, subtype: "success", turns: null, durationMs: null, denials: 0, usage: event.usage };
    } else if (event.type === "turn.failed" || event.type === "error") {
      const message = String(event.error?.message ?? event.message ?? "").slice(0, 300);
      errors.push(message);
      if (event.type === "turn.failed") result = { costUsd: null, isError: true, subtype: "turn_failed", turns: null, durationMs: null, denials: 0, errorText: message };
    }
  }
  const init = started ? { tools: [], mcpServers: [], model: undefined, cwd: undefined, version: undefined } : undefined;
  return { init, result, answerText: lastText, calls, trace, used: [...used].sort(), commands, errors, unparsed, wrappers };
}

/**
 * Why the isolation of a recorded run did not hold (empty when it held).
 * Codex does not print the tools it offered, so this judges what the run did:
 * anything but shell commands and calls of the code-audit server, or a
 * command that names the answers or a path the arm has no business in.
 */
export function isolationProblems(parsed, { mcp, forbiddenPaths = [] }) {
  const problems = [];
  const allowed = new Set(["shell", ...(mcp ? [`mcp:${MCP_SERVER_NAME}`] : [])]);
  const extra = (parsed.used ?? []).filter((name) => !allowed.has(name));
  if (extra.length > 0) problems.push(`the run used what the arm does not allow: ${extra.join(", ")}`);
  for (const command of parsed.commands ?? []) {
    const named = ["expected.json", ...forbiddenPaths].find((needle) => needle && command.includes(needle));
    if (named) {
      problems.push(`a command named ${named === "expected.json" ? "the answer file" : "a path outside the run"}: ${command.slice(0, 120)}`);
      break;
    }
  }
  return problems;
}

/** True when the run ended because the account's usage limit was reached. */
/** True when the login was refused: the run is no measurement, and the benchmark stops. */
export function authFailed(parsed) {
  const text = [parsed.result?.errorText ?? "", ...(parsed.errors ?? [])].join("\n");
  return /\b401\b|unauthorized|failed to authenticate|re-authenticate|not logged in|token (has )?expired|please log in/i.test(text);
}

export function hitUsageLimit(parsed) {
  const text = [parsed.result?.errorText ?? "", ...(parsed.errors ?? [])].join("\n");
  return /usage limit|rate limit|limit reached|quota|too many requests|\b429\b/i.test(text);
}
