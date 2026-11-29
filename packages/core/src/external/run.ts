import { spawn, type ChildProcess } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import { killProcessTree } from "./cleanup.js";

export interface RunToolOptions {
  cwd?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  /** Extra environment variables. Only PATH/HOME/LANG/TMPDIR are forwarded by default. */
  env?: Record<string, string | undefined>;
  /** Called with the child process right after it was started. */
  onSpawn?: (child: ChildProcess) => void;
}

/**
 * After a timeout, how long to wait for the child's output pipes to close
 * before giving up on them: a grandchild that holds the pipes must not hold
 * up the caller.
 */
export const KILL_GRACE_MS = 2000;

export interface RunToolResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  truncated: boolean;
  /** The signal that ended the tool, when it was killed by one (not by our timeout). */
  signal?: string;
}

/**
 * How a tool run ended, for a warning: `exited with code 2`, or `was killed
 * by signal SIGSEGV` (the exit code is then -1, which says nothing).
 */
export function exitDescription(result: { exitCode: number; signal?: string }): string {
  return result.signal ? `was killed by signal ${result.signal}` : `exited with code ${result.exitCode}`;
}

const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024;
const FORWARDED_ENV_KEYS = ["PATH", "HOME", "LANG", "TMPDIR"] as const;

/**
 * Build a minimal environment. Secrets and unrelated variables in the parent
 * environment are intentionally not forwarded to external scanners.
 */
export function minimalEnv(
  extra: Record<string, string | undefined> = {},
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of FORWARDED_ENV_KEYS) {
    const value = process.env[key];
    if (typeof value === "string") env[key] = value;
  }
  for (const [key, value] of Object.entries(extra)) {
    if (typeof value === "string") env[key] = value;
  }
  return env;
}

/**
 * Run an external tool with an argument array and `shell: false`.
 *
 * The command is never assembled into a string, so arguments containing spaces
 * or shell metacharacters are passed through verbatim. Output is capped and the
 * process is killed after the timeout.
 */
export function runTool(
  toolPath: string,
  args: string[],
  options: RunToolOptions = {},
): Promise<RunToolResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxOutputBytes = options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;

  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let truncated = false;
    let timedOut = false;
    let settled = false;

    const finish = (exitCode: number, signal?: string): void => {
      if (settled) return;
      settled = true;
      resolve({ exitCode, stdout, stderr, timedOut, truncated, ...(signal ? { signal } : {}) });
    };

    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(toolPath, args, {
        cwd: options.cwd,
        shell: false,
        windowsHide: true,
        // No `timeout` here: the timer below kills the tool together with
        // everything it started (a SIGTERM to the tool alone would orphan
        // its children first).
        env: minimalEnv(options.env),
      });
      options.onSpawn?.(child);
    } catch (error) {
      resolve({
        exitCode: -1,
        stdout: "",
        stderr: error instanceof Error ? error.message : String(error),
        timedOut: false,
        truncated: false,
      });
      return;
    }

    // One decoder per stream: a multi-byte character split across two chunks
    // (a non-ASCII path in `git ls-files -z` output) must not be mangled.
    const makeAppender = (): ((chunk: Buffer, current: string, currentBytes: number) => {
      text: string;
      bytes: number;
      truncated: boolean;
    }) => {
      const decoder = new StringDecoder("utf8");
      return (chunk, current, currentBytes) => {
        if (currentBytes >= maxOutputBytes) {
          return { text: current, bytes: currentBytes, truncated: true };
        }
        const room = maxOutputBytes - currentBytes;
        if (chunk.length > room) {
          return {
            text: current + decoder.write(chunk.subarray(0, room)),
            bytes: maxOutputBytes,
            truncated: true,
          };
        }
        return {
          text: current + decoder.write(chunk),
          bytes: currentBytes + chunk.length,
          truncated: false,
        };
      };
    };
    const appendStdout = makeAppender();
    const appendStderr = makeAppender();

    child.stdout?.on("data", (chunk: Buffer) => {
      const result = appendStdout(chunk, stdout, stdoutBytes);
      stdout = result.text;
      stdoutBytes = result.bytes;
      truncated = truncated || result.truncated;
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      const result = appendStderr(chunk, stderr, stderrBytes);
      stderr = result.text;
      stderrBytes = result.bytes;
      truncated = truncated || result.truncated;
    });

    const timer = setTimeout(() => {
      timedOut = true;
      // The tool and its descendants (it stays in code-audit's process
      // group, so a host that kills that group takes it down as well).
      killProcessTree(child);
      // Do not wait for ever on pipes that another process still holds.
      const grace = setTimeout(() => {
        child.stdout?.destroy();
        child.stderr?.destroy();
        finish(-1);
      }, KILL_GRACE_MS);
      if (typeof grace.unref === "function") grace.unref();
    }, timeoutMs);
    if (typeof timer.unref === "function") timer.unref();

    child.on("error", (error) => {
      clearTimeout(timer);
      if (!settled) {
        stderr += `${stderr ? "\n" : ""}${error instanceof Error ? error.message : String(error)}`;
      }
      finish(-1);
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (timedOut) {
        finish(-1);
        return;
      }
      if (typeof code === "number") {
        finish(code);
        return;
      }
      // Killed by a signal without our timeout: report a non-zero exit and
      // the signal's name.
      finish(-1, typeof signal === "string" && /^SIG[A-Z0-9]{1,12}$/.test(signal) ? signal : undefined);
    });
  });
}