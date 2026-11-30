import type { ScanPhase, ScanProgress } from "@s2stech/code-audit-core";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

/** What `code-audit scan` shows a person at a terminal, apart from the counts. */

const PROGRESS_TEXT: Record<ScanPhase, string> = {
  inventory: "listing files",
  rules: "matching rules",
  secrets: "looking for secrets",
  external: "running external tools",
  dependencies: "checking dependencies",
  report: "writing reports",
};

const SPINNER = ["|", "/", "-", "\\"];

/**
 * The progress line of a scan: one line on stderr, rewritten in place, and
 * removed when the scan ends: the step, a bar of the steps done, the
 * seconds since the start and a spinner. Only on a terminal (never in CI
 * or when stderr is a file or a pipe), so nothing a script reads changes.
 */
export function scanProgressLine(
  wanted: boolean,
  stream: { isTTY?: boolean; write(text: string): unknown } = process.stderr,
  env: NodeJS.ProcessEnv = process.env,
): { update(progress: ScanProgress): void; done(): void } {
  const active = wanted && stream.isTTY === true && !env.CI && env.TERM !== "dumb";
  let shown = false;
  let last: ScanProgress | undefined;
  let frame = 0;
  let timer: ReturnType<typeof setInterval> | undefined;
  const startedMs = Date.now();
  const draw = (): void => {
    if (!last) return;
    const width = 12;
    const within =
      last.done !== undefined && last.count ? Math.min(1, Math.max(0, last.done / last.count)) : 0;
    const filled = Math.floor(((last.step - 1 + within) / last.steps) * width);
    const bar = `${"#".repeat(filled)}${"-".repeat(width - filled)}`;
    const count =
      last.count === undefined
        ? ""
        : last.phase === "external"
          ? ` (${last.count})`
          : last.done !== undefined
            ? ` (${last.done}/${last.count} files)`
            : ` (${last.count} files)`;
    const seconds = Math.floor((Date.now() - startedMs) / 1000);
    // A spinner at the end turns with every redraw: the sign that it is alive.
    const spinner = SPINNER[frame % SPINNER.length];
    frame += 1;
    stream.write(
      `\r\x1b[2K[${bar}] ${last.step}/${last.steps} ${PROGRESS_TEXT[last.phase]}${count}... ${seconds}s ${spinner}`,
    );
    shown = true;
  };
  return {
    update(progress) {
      if (!active) return;
      last = progress;
      draw();
      // The seconds and the spinner keep going while a step waits for a tool or the network.
      if (!timer) {
        timer = setInterval(draw, 150);
        timer.unref();
      }
    },
    done() {
      if (timer) clearInterval(timer);
      timer = undefined;
      last = undefined;
      if (shown) stream.write("\r\x1b[2K");
      shown = false;
    },
  };
}

/** Where to read the result: the page when the run has one, else report.md. */
export function reportLocationLines(runDir: string): string[] {
  for (const name of ["report.html", "report.md"]) {
    const file = path.join(runDir, name);
    if (fs.existsSync(file)) {
      return [`Report: ${file}`, `Open:   ${pathToFileURL(file).href}`];
    }
  }
  return [];
}

const WARNINGS_SHOWN = 20;

/**
 * The warnings a person sees after a scan: the missing external tools as one
 * line, then the first twenty of the rest. All of them are in the report and in
 * run.json.
 */
export function terminalWarnings(warnings: readonly string[]): string[] {
  const missing: string[] = [];
  const rest: string[] = [];
  for (const warning of warnings) {
    const sast = /^external SAST tool not found \(([^)]+)\); skipped$/.exec(warning);
    const tool = /^external tool not found: (\S+) \(skipped\)$/.exec(warning);
    if (sast) missing.push(sast[1] as string);
    else if (tool) missing.push(tool[1] as string);
    else rest.push(warning);
  }
  const lines: string[] = [];
  if (missing.length > 0) {
    lines.push(
      `external tools not installed, skipped: ${missing.join(", ")} (see \`code-audit doctor\`)`,
    );
  }
  lines.push(...rest.slice(0, WARNINGS_SHOWN));
  if (rest.length > WARNINGS_SHOWN) {
    lines.push(`${rest.length - WARNINGS_SHOWN} more warnings: see "Coverage and Limitations" in the report, or run.json`);
  }
  return lines;
}
